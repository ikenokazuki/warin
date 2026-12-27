import type { Database } from "bun:sqlite";
import { zipSync } from "fflate";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../crypto/canonicalization.ts";
import { sha256Hex, sha384Hex, uuidv7 } from "../crypto/hashing.ts";
import { enqueueBitcoinAnchor } from "./bitcoin/anchor-store.ts";
import { signerKeyFingerprint } from "../crypto/pqc/mldsa.ts";
import type { SigningIntentV4 } from "../contracts/workflow.ts";
import { findConfirmation } from "../email/store.ts";
import type { EncryptedBlobStore, StoredBlobRef } from "../storage/encrypted-blob-store.ts";
import { appendAuditEvent, auditRowsOf, verifyAuditChain, type RedactedAuditRange, type StoredAuditEvent } from "./audit-chain.ts";
import { contractAuditEventIds } from "./contract-audit-scope.ts";
import { EMAIL_CONFIRMATION_FILE_NAMES } from "./signer-consent.ts";
import { issueCompletionCertificate } from "./completion-certificate.ts";
import { getPdfTimestamp } from "./long-term.ts";
import { buildSaltedCoreCommitment, requestAndRecordTimestamp } from "./tsa.ts";
import { resolveActiveTsa, type TsaContext, type TsaKind } from "./tsa-settings.ts";

/** Passkey consent of one signer; the files live under signer-consents/<seq6>-<signer_id>/. */
export interface SignerConsentManifest {
  intent_id: string;
  /** SHA-256 of intent.json (the canonical intent bytes the WebAuthn challenge was derived from). */
  intent_sha256: string;
  stamps_config_sha256: string;
  credential_id: string;
  /** SHA-256 of the COSE public key bytes; the same passkey yields the same value in every package. */
  credential_public_key_sha256: string;
  /** SHA-256 of mldsa65-public-key.bin (the ML-DSA-65 key derived from the passkey PRF in the signer's browser). */
  mldsa65_public_key_sha256: string;
  /** signerKeyFingerprint of both public keys: what the intent names and what a verifier pins. */
  signer_key_fingerprint: string;
  /** SHA-256 of webauthn-credential.json (registration record: AAGUID, backup flags, where and when). */
  credential_record_sha256: string;
  rp_id: string;
  origin: string;
  confirmed_at: string;
  registered_in_contract_id: string;
  registered_at: string;
  /** A passkey of the same email group was revoked (issuer reset) before this one was registered. */
  registered_after_reset: boolean;
}

/** The signer's intent on the confirmation mail; when confirmed, the files are email-confirmation.eml and email-dkim-key.txt. */
export type ManifestEmailConfirmation =
  | {
      status: "confirmed";
      name_class: "domain" | "workspace";
      dkim_domain: string;
      dkim_selector: string;
      mail_sha256: string;
      dkim_key_record_sha256: string;
      received_at: string;
      email: string;
    }
  | { status: "skipped"; reason: "signer_cannot_send" }
  | { status: "not_applicable" };

export interface EvidenceManifest {
  protocol_version: string;
  canonicalization: "rfc8949-core-deterministic";
  document_hash_algorithms: ["sha256", "sha384"];
  contract_id: string;
  tenant_id: string;
  document_version: number;
  final_pdf: {
    filename: string;
    size_bytes: number;
    sha256: string;
    sha384: string;
    doc_timestamp_status: "attached" | "failed" | "not_requested";
    doc_timestamp_failure_code: string | null;
    doc_timestamp: {
      gen_time: string;
      accredited: { service_id: string; service_name: string; list_date: string } | null;
      revocation_status: "included" | "missing";
    } | null;
  };
  frozen_pdf: {
    size_bytes: number;
    sha256: string;
  };
  creator: {
    user_id: string;
    display_name: string;
  };
  signers: Array<{
    signer_id: string;
    sequence: number;
    display_name: string;
    organization_name: string;
    title: string;
    identity_assurance_method: string;
    declared_name: string | null;
    declared_organization: string | null;
    declared_title: string | null;
    intent_event_id: string;
    auth_method: string;
    agreed_at: string;
    consent: SignerConsentManifest;
    /** Absent in jp-contract-evidence-v4, and for a signer whose intent is contract-sign-intent-v3 (consented before v5). */
    email_confirmation?: ManifestEmailConfirmation;
  }>;
  completion_certificate: {
    certificate_id: string;
    certificate_version: number;
    json_sha256: string;
    pdf_sha256: string;
  };
  audit_chain: {
    root_hash: string;
    event_count: number;
    disclosed_event_count: number;
  };
  tsa: {
    attached: boolean;
    provider_id: string | null;
    status: string;
    gen_time: string | null;
    token_sha256: string | null;
    kind: TsaKind | null;
    display_name: string | null;
    cert_not_after: string | null;
    accredited: { service_id: string; service_name: string; list_date: string } | null;
    commitment_version: number;
    commitment_salt_b64: string;
    message_imprint: string;
  };
  sealed_at_server_utc: string;
}

export interface SealedEvidencePackage {
  id: string;
  contractId: string;
  documentVersion: number;
  manifestSha256: string;
  zipBytes: Uint8Array;
}

interface SignerConsentEvidence {
  manifest: SignerConsentManifest;
  files: Record<string, Uint8Array>;
  emailConfirmation: ManifestEmailConfirmation | undefined;
}

/** The intent's confirmation mail and the key it verified with; never the raw mail, never a mail other than the intent's. */
function loadEmailConfirmationEvidence(
  db: Database,
  blobStore: EncryptedBlobStore,
  tenantId: string,
  intent: SigningIntentV4
): { manifest: ManifestEmailConfirmation; files: Record<string, Uint8Array> } {
  const c = intent.emailConfirmation;
  if (c.status === "skipped") return { manifest: { status: c.status, reason: c.reason }, files: {} };
  if (c.status === "not_applicable") return { manifest: { status: c.status }, files: {} };
  const row = findConfirmation(db, tenantId, intent.signer.email, intent.signer.keyFingerprint);
  if (!row) throw new Error(`EMAIL_CONFIRMATION_EVIDENCE_MISSING: ${intent.signer.signerId}`);
  const ref = JSON.parse(row.minimizedBlobJson) as StoredBlobRef;
  const mail = blobStore.getBlob(
    ref.storageKey,
    ref.wrappedDekJson,
    { tenantId, objectId: row.id, version: 2, contentType: "message/rfc822" },
    undefined,
    ref.keyVersion
  );
  const mailSha256 = sha256Hex(mail);
  if (mailSha256 !== row.minimizedSha256 || mailSha256 !== c.mailSha256) {
    throw new Error(`EMAIL_CONFIRMATION_MAIL_MISMATCH: ${intent.signer.signerId}`);
  }
  const keyRecord = new Uint8Array(Buffer.from(row.dkimKeyRecord, "utf8"));
  return {
    manifest: {
      status: "confirmed",
      name_class: c.nameClass,
      dkim_domain: c.dkimDomain,
      dkim_selector: c.dkimSelector,
      mail_sha256: mailSha256,
      dkim_key_record_sha256: sha256Hex(keyRecord),
      received_at: c.receivedAt,
      email: intent.signer.email,
    },
    files: { [EMAIL_CONFIRMATION_FILE_NAMES.mail]: mail, [EMAIL_CONFIRMATION_FILE_NAMES.keyRecord]: keyRecord },
  };
}

/**
 * Passes every record on (to the chain check) and writes the package's lines to `out`: the contract's own
 * records in full, each run of other records as one range. A range also ends at each of `chainPoints`.
 */
function* exportAuditLines(
  rows: Iterable<StoredAuditEvent>,
  own: ReadonlySet<string>,
  chainPoints: ReadonlySet<string>,
  out: string[]
): Generator<StoredAuditEvent> {
  let range: RedactedAuditRange | null = null;
  for (const ev of rows) {
    yield ev;
    if (!own.has(ev.id)) {
      if (range) {
        range.last_sequence = ev.sequence;
        range.last_event_hash = ev.event_hash;
      } else {
        range = { redacted_range: true, first_sequence: ev.sequence, last_sequence: ev.sequence, previous_hash: ev.previous_hash, last_event_hash: ev.event_hash };
      }
      if (chainPoints.has(ev.event_hash)) {
        out.push(JSON.stringify(range));
        range = null;
      }
      continue;
    }
    if (range) out.push(JSON.stringify(range));
    range = null;
    out.push(
      JSON.stringify({
        sequence: ev.sequence,
        id: ev.id,
        tenant_id: ev.tenant_id,
        schema_version: ev.schema_version,
        actor_id: ev.actor_id,
        actor_role: ev.actor_role,
        auth_method: ev.auth_method,
        event_type: ev.event_type,
        object_type: ev.object_type,
        object_id: ev.object_id,
        document_version: ev.document_version,
        document_sha256: ev.document_sha256,
        intent_event_id: ev.intent_event_id,
        time_source: ev.time_source,
        event_cbor_b64: Buffer.from(ev.event_cbor).toString("base64"),
        previous_hash: ev.previous_hash,
        event_hash: ev.event_hash,
        created_at: ev.created_at,
      })
    );
  }
  if (range) out.push(JSON.stringify(range));
}

/** Loads the raw passkey consent of the signer's consumed intent, and its confirmation mail; every field must be present. */
function loadSignerConsentEvidence(db: Database, blobStore: EncryptedBlobStore, contractSignerId: string): SignerConsentEvidence {
  const intent = db
    .query(
      `SELECT id, canonical_intent_json, stamps_config_sha256, stamps_config_canonical_json, confirmed_at,
              webauthn_credential_id, webauthn_client_data_json, webauthn_authenticator_data, webauthn_signature,
              mldsa65_signature
       FROM signature_intents
       WHERE contract_signer_id = ?1 AND confirmed_at IS NOT NULL AND consumed_at IS NOT NULL
       ORDER BY consumed_at DESC LIMIT 1`
    )
    .get(contractSignerId) as {
    id: string;
    canonical_intent_json: string;
    stamps_config_sha256: string;
    stamps_config_canonical_json: string | null;
    confirmed_at: string;
    webauthn_credential_id: string | null;
    webauthn_client_data_json: Uint8Array | null;
    webauthn_authenticator_data: Uint8Array | null;
    webauthn_signature: Uint8Array | null;
    mldsa65_signature: Uint8Array | null;
  } | null;
  const challenge = intent
    ? (db
        .query(
          `SELECT expected_rp_id, expected_origin FROM webauthn_challenges
           WHERE intent_id = ?1 AND flow_type = 'sign_intent' AND consumed_at IS NOT NULL
           ORDER BY consumed_at DESC LIMIT 1`
        )
        .get(intent.id) as { expected_rp_id: string; expected_origin: string } | null)
    : null;
  const cred = intent?.webauthn_credential_id
    ? (db
        .query(
          `SELECT wc.credential_id, wc.public_key, wc.mldsa65_public_key, wc.aaguid, wc.backup_eligible, wc.backup_state, wc.created_at,
                  si.tenant_id, si.email_normalized, cs.contract_id AS registered_in_contract_id
           FROM webauthn_credentials wc
           JOIN signer_identities si ON si.id = wc.signer_identity_id
           JOIN contract_signers cs ON cs.signer_identity_id = si.id
           WHERE wc.credential_id = ?1`
        )
        .get(intent.webauthn_credential_id) as {
        credential_id: string;
        public_key: Uint8Array;
        mldsa65_public_key: Uint8Array | null;
        aaguid: string | null;
        backup_eligible: number;
        backup_state: number;
        created_at: string;
        tenant_id: string;
        email_normalized: string | null;
        registered_in_contract_id: string;
      } | null)
    : null;

  if (
    !intent ||
    !intent.stamps_config_canonical_json ||
    !intent.webauthn_client_data_json ||
    !intent.webauthn_authenticator_data ||
    !intent.webauthn_signature ||
    !intent.mldsa65_signature ||
    !challenge ||
    !cred?.mldsa65_public_key
  ) {
    throw new Error(`SIGNER_CONSENT_EVIDENCE_MISSING: ${contractSignerId}`);
  }

  const registeredAfterReset =
    cred.email_normalized !== null &&
    db
      .query(
        `SELECT 1 FROM webauthn_credentials wc
         JOIN signer_identities si ON si.id = wc.signer_identity_id
         WHERE si.tenant_id = ?1 AND si.email_normalized = ?2
           AND wc.revoked_at IS NOT NULL AND wc.revoked_at <= ?3
           AND wc.mldsa65_public_key IS NOT NULL
         LIMIT 1`
      )
      .get(cred.tenant_id, cred.email_normalized, cred.created_at) !== null;

  const intentBytes = Buffer.from(intent.canonical_intent_json, "utf8");
  const publicKey = new Uint8Array(cred.public_key);
  const mldsa65PublicKey = new Uint8Array(cred.mldsa65_public_key);
  const credentialRecord = new Uint8Array(
    Buffer.from(
      JSON.stringify(
        {
          credentialId: cred.credential_id,
          aaguid: cred.aaguid,
          backupEligible: cred.backup_eligible === 1,
          backupState: cred.backup_state === 1,
          registeredAt: cred.created_at,
          registeredInContractId: cred.registered_in_contract_id,
          registeredAfterReset,
        },
        null,
        2
      ),
      "utf8"
    )
  );
  const manifest: SignerConsentManifest = {
    intent_id: intent.id,
    intent_sha256: sha256Hex(intentBytes),
    stamps_config_sha256: intent.stamps_config_sha256,
    credential_id: cred.credential_id,
    credential_public_key_sha256: sha256Hex(publicKey),
    mldsa65_public_key_sha256: sha256Hex(mldsa65PublicKey),
    signer_key_fingerprint: signerKeyFingerprint(publicKey, mldsa65PublicKey),
    credential_record_sha256: sha256Hex(credentialRecord),
    rp_id: challenge.expected_rp_id,
    origin: challenge.expected_origin,
    confirmed_at: intent.confirmed_at,
    registered_in_contract_id: cred.registered_in_contract_id,
    registered_at: cred.created_at,
    registered_after_reset: registeredAfterReset,
  };
  // A v3 intent (consented before the upgrade) says nothing about a confirmation mail.
  const sealedIntent = JSON.parse(intent.canonical_intent_json) as SigningIntentV4 | { protocol: "contract-sign-intent-v3" };
  const email = sealedIntent.protocol === "contract-sign-intent-v4" ? loadEmailConfirmationEvidence(db, blobStore, cred.tenant_id, sealedIntent) : undefined;
  return {
    manifest,
    emailConfirmation: email?.manifest,
    files: {
      ...email?.files,
      "intent.json": new Uint8Array(intentBytes),
      "stamps-config.json": new Uint8Array(Buffer.from(intent.stamps_config_canonical_json, "utf8")),
      "webauthn-client-data.json": new Uint8Array(intent.webauthn_client_data_json),
      "webauthn-authenticator-data.bin": new Uint8Array(intent.webauthn_authenticator_data),
      "webauthn-signature.bin": new Uint8Array(intent.webauthn_signature),
      "webauthn-credential-public-key.cose": publicKey,
      "webauthn-credential.json": credentialRecord,
      "mldsa65-public-key.bin": mldsa65PublicKey,
      "mldsa65-signature.bin": new Uint8Array(intent.mldsa65_signature),
    },
  };
}

/**
 * Seals the final Evidence Package in strict 27.9 non-circular order:
 * Core Commitment -> optional TSA -> Completion Certificate -> Evidence Manifest -> ZIP.
 * Nothing is signed with an operator key: what makes the package trustworthy is the signers' own
 * passkey and ML-DSA-65 signatures, checked against an anchor held outside this server.
 */
export async function sealEvidencePackage(
  db: Database,
  blobStore: EncryptedBlobStore,
  opts: {
    contractId: string;
    actorUserId: string;
    actorRole: string;
    tsa: TsaContext;
  }
): Promise<SealedEvidencePackage> {
  const contract = db
    .query("SELECT * FROM contracts WHERE id = ?1")
    .get(opts.contractId) as {
    id: string;
    tenant_id: string;
    status: string;
    current_version: number;
    created_by_user_id: string;
  } | null;

  if (!contract) throw new Error("CONTRACT_NOT_FOUND");
  if (contract.status !== "SIGNED") {
    throw new Error("CONTRACT_NOT_SIGNED_CANNOT_SEAL");
  }

  // Return existing sealed package idempotently if already sealed for this document version
  const existingPkg = db
    .query("SELECT * FROM evidence_packages WHERE contract_id = ?1 AND document_version = ?2")
    .get(opts.contractId, contract.current_version) as {
    id: string;
    manifest_sha256: string;
    package_storage_key: string;
    package_wrapped_dek_json: string;
  } | null;

  if (existingPkg) {
    const zipBytes = blobStore.getBlob(
      existingPkg.package_storage_key,
      existingPkg.package_wrapped_dek_json,
      {
        tenantId: contract.tenant_id,
        objectId: existingPkg.id,
        version: contract.current_version,
        contentType: "application/zip",
      }
    );
    return {
      id: existingPkg.id,
      contractId: opts.contractId,
      documentVersion: contract.current_version,
      manifestSha256: existingPkg.manifest_sha256,
      zipBytes,
    };
  }

  const creator = db
    .query("SELECT id, display_name FROM users WHERE id = ?1")
    .get(contract.created_by_user_id) as { id: string; display_name: string };

  const docRow = db
    .query("SELECT original_filename FROM contract_documents WHERE contract_id = ?1 AND version = ?2")
    .get(opts.contractId, contract.current_version) as { original_filename: string };

  const finalDoc = db
    .query(
      "SELECT final_pdf_sha256, final_storage_key, final_wrapped_dek_json FROM contract_documents WHERE contract_id = ?1 AND version = ?2"
    )
    .get(opts.contractId, contract.current_version) as {
    final_pdf_sha256: string | null;
    final_storage_key: string | null;
    final_wrapped_dek_json: string | null;
  } | null;
  if (!finalDoc?.final_pdf_sha256 || !finalDoc.final_storage_key || !finalDoc.final_wrapped_dek_json) {
    throw new Error("FINAL_PDF_NOT_FOUND");
  }
  const finalPdfBytes = blobStore.getBlob(
    finalDoc.final_storage_key,
    finalDoc.final_wrapped_dek_json,
    {
      tenantId: contract.tenant_id,
      objectId: opts.contractId,
      version: contract.current_version,
      contentType: "application/pdf",
    },
    finalDoc.final_pdf_sha256
  );

  const frozenDoc = db
    .query(
      "SELECT frozen_storage_key, frozen_wrapped_dek_json, frozen_pdf_sha256, encryption_key_version FROM contract_documents WHERE contract_id = ?1 AND version = ?2"
    )
    .get(opts.contractId, contract.current_version) as {
    frozen_storage_key: string;
    frozen_wrapped_dek_json: string;
    frozen_pdf_sha256: string;
    encryption_key_version: number;
  };
  const frozenPdfBytes = blobStore.getBlob(
    frozenDoc.frozen_storage_key,
    frozenDoc.frozen_wrapped_dek_json,
    {
      tenantId: contract.tenant_id,
      objectId: opts.contractId,
      version: contract.current_version,
      contentType: "application/pdf-frozen",
    },
    frozenDoc.frozen_pdf_sha256,
    frozenDoc.encryption_key_version
  );

  // The document timestamp of the final PDF as completed (version 0), or the failure recorded at completion.
  const docTimestamp = getPdfTimestamp(db, opts.contractId, contract.current_version, 0);
  const docTimestampFailure = docTimestamp
    ? null
    : (db
        .query(
          `SELECT event_cbor FROM audit_events
           WHERE tenant_id = ?1 AND event_type = 'TSA_DOC_TIMESTAMP_FAILED' AND object_type = 'contract' AND object_id = ?2 AND document_version = ?3
           ORDER BY sequence DESC LIMIT 1`
        )
        .get(contract.tenant_id, opts.contractId, contract.current_version) as { event_cbor: Uint8Array } | null);

  // Fail before any TSA request or certificate if a signer's passkey consent cannot be exported.
  const signerIdsInOrder = (
    db
      .query("SELECT id FROM contract_signers WHERE contract_id = ?1 ORDER BY sequence ASC")
      .all(opts.contractId) as Array<{ id: string }>
  ).map((r) => r.id);
  const consentBySigner = new Map(signerIdsInOrder.map((id) => [id, loadSignerConsentEvidence(db, blobStore, id)]));

  // Read the organization's log one record at a time: it grows with every contract.
  const auditPreCheck = verifyAuditChain(auditRowsOf(db, contract.tenant_id));
  if (!auditPreCheck.valid) {
    throw new Error(`AUDIT_CHAIN_BROKEN_BEFORE_SEAL: ${auditPreCheck.error}`);
  }

  // Step 1 & 2 (27.9): Build salted Evidence Core Commitment & optionally submit to the configured RFC 3161 TSA
  const commitment = buildSaltedCoreCommitment({
    contractId: opts.contractId,
    documentVersion: contract.current_version,
    finalPdfSha256: finalDoc.final_pdf_sha256,
    frozenPdfSha256: frozenDoc.frozen_pdf_sha256,
    signerIntentSha256: signerIdsInOrder.map((id) => consentBySigner.get(id)!.manifest.intent_sha256),
    auditChainRoot: auditPreCheck.rootHash,
  });

  const activeTsa = resolveActiveTsa(db, opts.tsa);
  const tsaReceipt = activeTsa
    ? await requestAndRecordTimestamp(db, { contractId: opts.contractId, commitment, active: activeTsa })
    : null;
  if (tsaReceipt) {
    appendAuditEvent(db, {
      tenantId: contract.tenant_id,
      actorId: opts.actorUserId,
      actorRole: opts.actorRole,
      eventType:
        tsaReceipt.status === "attached" ? "TSA_TIMESTAMP_ATTACHED" : "TSA_TIMESTAMP_FAILED",
      objectType: "timestamp_receipt",
      objectId: tsaReceipt.id,
      documentVersion: contract.current_version,
      documentSha256: finalDoc.final_pdf_sha256,
      metadata: {
        status: tsaReceipt.status,
        genTime: tsaReceipt.gen_time,
        failureCode: tsaReceipt.failure_code,
      },
    });
  }

  // Step 3 (27.9): Issue Completion Certificate (without final manifest hash)
  const cert = await issueCompletionCertificate(db, blobStore, {
    contractId: opts.contractId,
    issuedByUserId: opts.actorUserId,
    issuedByRole: opts.actorRole,
  });

  // Collect signer summaries & active keys
  const signers = db
    .query(
      `SELECT cs.*, si.display_name, si.organization_name, si.title, si.identity_assurance_method
       FROM contract_signers cs
       JOIN signer_identities si ON si.id = cs.signer_identity_id
       WHERE cs.contract_id = ?1 ORDER BY cs.sequence ASC`
    )
    .all(opts.contractId) as Array<{
    id: string;
    sequence: number;
    declared_name: string | null;
    declared_organization: string | null;
    declared_title: string | null;
    signed_at: string | null;
    display_name: string;
    organization_name: string;
    title: string;
    identity_assurance_method: string;
  }>;

  // Re-read the chain AFTER certificate issuance & TSA logging so manifest points to exact exported audit root.
  // Root hash and commitment cover the full chain; other contracts' records are exported as ranges.
  const ownAuditIds = contractAuditEventIds(db, contract.tenant_id, opts.contractId);
  const auditLines: string[] = [];
  // The chain points the package names: the certificate's, and the TSA commitment's when tsa/meta.json is written.
  const chainPoints = new Set([cert.canonicalPayload.auditChain.rootHash, ...(tsaReceipt ? [auditPreCheck.rootHash] : [])]);
  const auditVerified = verifyAuditChain(exportAuditLines(auditRowsOf(db, contract.tenant_id), ownAuditIds, chainPoints, auditLines));
  if (!auditVerified.valid) {
    throw new Error(`AUDIT_CHAIN_INVALID: ${auditVerified.error}`);
  }

  // Step 4 (27.9): Build the Evidence Manifest
  const manifest: EvidenceManifest = {
    protocol_version: APP_PROTOCOL_CONSTANTS.EVIDENCE_MANIFEST_PROTOCOL_VERSION,
    canonicalization: "rfc8949-core-deterministic",
    document_hash_algorithms: ["sha256", "sha384"],
    contract_id: opts.contractId,
    tenant_id: contract.tenant_id,
    document_version: contract.current_version,
    final_pdf: {
      filename: docRow.original_filename,
      size_bytes: finalPdfBytes.length,
      sha256: sha256Hex(finalPdfBytes),
      sha384: sha384Hex(finalPdfBytes),
      doc_timestamp_status: docTimestamp ? "attached" : docTimestampFailure ? "failed" : "not_requested",
      doc_timestamp_failure_code: docTimestampFailure
        ? decodeStrictCbor<{ metadata: { failureCode: string } }>(docTimestampFailure.event_cbor).metadata.failureCode
        : null,
      doc_timestamp: docTimestamp
        ? {
            gen_time: docTimestamp.gen_time,
            accredited: docTimestamp.accredited_service_id
              ? {
                  service_id: docTimestamp.accredited_service_id,
                  service_name: docTimestamp.accredited_service_name ?? "",
                  list_date: docTimestamp.accredited_list_date ?? "",
                }
              : null,
            revocation_status: docTimestamp.revocation_status,
          }
        : null,
    },
    frozen_pdf: {
      size_bytes: frozenPdfBytes.length,
      sha256: sha256Hex(frozenPdfBytes),
    },
    creator: {
      user_id: creator.id,
      display_name: creator.display_name,
    },
    signers: signers.map((s) => {
      const intent = db
        .query(
          "SELECT id, auth_method, confirmed_at FROM signature_intents WHERE contract_signer_id = ?1 AND confirmed_at IS NOT NULL AND consumed_at IS NOT NULL ORDER BY consumed_at DESC LIMIT 1"
        )
        .get(s.id) as {
        id: string;
        auth_method: string;
        confirmed_at: string;
      } | null;
      const evidence = consentBySigner.get(s.id)!;
      return {
        signer_id: s.id,
        sequence: s.sequence,
        display_name: s.display_name,
        organization_name: s.organization_name,
        title: s.title,
        identity_assurance_method: s.identity_assurance_method,
        declared_name: s.declared_name,
        declared_organization: s.declared_organization,
        declared_title: s.declared_title,
        intent_event_id: intent?.id ?? "",
        auth_method: intent?.auth_method ?? "unknown",
        agreed_at: intent?.confirmed_at ?? s.signed_at ?? new Date().toISOString(),
        consent: evidence.manifest,
        ...(evidence.emailConfirmation ? { email_confirmation: evidence.emailConfirmation } : {}),
      };
    }),
    completion_certificate: {
      certificate_id: cert.id,
      certificate_version: cert.certificateVersion,
      json_sha256: cert.canonicalPayloadSha256,
      pdf_sha256: cert.certificatePdfSha256,
    },
    audit_chain: {
      root_hash: auditVerified.rootHash,
      event_count: auditVerified.checkedCount,
      disclosed_event_count: ownAuditIds.size,
    },
    tsa: {
      attached: tsaReceipt?.status === "attached" && tsaReceipt.token_blob !== null,
      provider_id: tsaReceipt?.provider_id ?? null,
      status: tsaReceipt?.status ?? "not_requested",
      gen_time: tsaReceipt?.gen_time ?? null,
      token_sha256: tsaReceipt?.token_blob ? sha256Hex(tsaReceipt.token_blob) : null,
      kind: (tsaReceipt?.tsa_kind as TsaKind | null | undefined) ?? null,
      display_name: tsaReceipt?.tsa_display_name ?? null,
      cert_not_after: tsaReceipt?.tsa_cert_not_after ?? null,
      accredited: tsaReceipt?.accredited_service_id
        ? {
            service_id: tsaReceipt.accredited_service_id,
            service_name: tsaReceipt.accredited_service_name ?? "",
            list_date: tsaReceipt.accredited_list_date ?? "",
          }
        : null,
      commitment_version: commitment.commitmentVersion,
      commitment_salt_b64: Buffer.from(commitment.salt).toString("base64"),
      message_imprint: Buffer.from(commitment.messageImprint).toString("hex"),
    },
    sealed_at_server_utc: new Date().toISOString(),
  };

  const manifestCbor = encodeCanonicalCbor(manifest);
  const manifestSha256 = sha256Hex(manifestCbor);

  const pkgId = uuidv7();
  // Build verification-report.json snapshot
  const initialReport = {
    generatedAt: new Date().toISOString(),
    softwareVersion: "0.10.0",
    pdfSha256: manifest.final_pdf.sha256,
    auditChainValid: auditVerified.valid,
    tsaStatus: manifest.tsa.status,
  };

  // Assemble ZIP entries
  const zipEntries: Record<string, Uint8Array> = {
    // The frozen PDF is the first frozen_pdf.size_bytes bytes of document.pdf, so it is not stored twice.
    "document.pdf": finalPdfBytes,
    "completion-certificate.pdf": cert.certificatePdfBytes,
    "completion-certificate.json": cert.canonicalJsonBytes,
    "evidence.cbor": manifestCbor,
    "audit-events.jsonl": Buffer.from(auditLines.join("\n") + "\n", "utf8"),
    "verification-report.json": Buffer.from(JSON.stringify(initialReport, null, 2), "utf8"),
  };

  for (const s of signers) {
    const dir = `signer-consents/${String(s.sequence).padStart(6, "0")}-${s.id}/`;
    for (const [name, bytes] of Object.entries(consentBySigner.get(s.id)!.files)) {
      zipEntries[dir + name] = bytes;
    }
  }

  if (tsaReceipt) {
    zipEntries["tsa/request.tsq"] = new Uint8Array(tsaReceipt.request_blob);
    if (tsaReceipt.token_blob) {
      zipEntries["tsa/response.tsr"] = new Uint8Array(tsaReceipt.token_blob);
    }
    zipEntries["tsa/meta.json"] = Buffer.from(
      JSON.stringify(
        {
          providerId: tsaReceipt.provider_id,
          commitmentVersion: tsaReceipt.commitment_version,
          commitmentSaltB64: Buffer.from(tsaReceipt.commitment_salt).toString("base64"),
          messageImprint: tsaReceipt.message_imprint,
          nonce: tsaReceipt.nonce,
          genTime: tsaReceipt.gen_time,
          status: tsaReceipt.status,
          coreInput: {
            contractId: opts.contractId,
            documentVersion: contract.current_version,
            finalPdfSha256: finalDoc.final_pdf_sha256,
            frozenPdfSha256: frozenDoc.frozen_pdf_sha256,
            signerIntentSha256: signerIdsInOrder.map((id) => consentBySigner.get(id)!.manifest.intent_sha256),
            auditChainRoot: auditPreCheck.rootHash,
          },
        },
        null,
        2
      ),
      "utf8"
    );
  }

  const zipBytes = zipSync(zipEntries, { level: 6 });
  const zipBlob = blobStore.putBlob(zipBytes, {
    tenantId: contract.tenant_id,
    objectId: pkgId,
    version: contract.current_version,
    contentType: "application/zip",
  });

  const createdAt = new Date().toISOString();
  db.query(
    `INSERT INTO evidence_packages (
      id, contract_id, document_version, pdf_sha256, manifest_cbor, manifest_sha256,
      package_storage_key, package_wrapped_dek_json, created_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`
  ).run(
    pkgId,
    opts.contractId,
    contract.current_version,
    manifest.final_pdf.sha256,
    manifestCbor,
    manifestSha256,
    zipBlob.storageKey,
    zipBlob.wrappedDekJson,
    createdAt
  );

  db.query(
    "UPDATE agreement_completion_certificates SET evidence_package_id = ?1 WHERE id = ?2"
  ).run(pkgId, cert.id);

  appendAuditEvent(db, {
    tenantId: contract.tenant_id,
    actorId: opts.actorUserId,
    actorRole: opts.actorRole,
    eventType: "EVIDENCE_PACKAGE_SEALED",
    objectType: "evidence_package",
    objectId: pkgId,
    documentVersion: contract.current_version,
    documentSha256: manifest.final_pdf.sha256,
    metadata: {
      manifestSha256,
      certificateId: cert.id,
    },
  });

  enqueueBitcoinAnchor(db, {
    tenantId: contract.tenant_id,
    contractId: opts.contractId,
    evidencePackageId: pkgId,
    zipSha256: sha256Hex(zipBytes),
  });

  return {
    id: pkgId,
    contractId: opts.contractId,
    documentVersion: contract.current_version,
    manifestSha256,
    zipBytes,
  };
}
