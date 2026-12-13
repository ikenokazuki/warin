import type { Database } from "bun:sqlite";
import { zipSync } from "fflate";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { encodeCanonicalCbor } from "../crypto/canonicalization.ts";
import { sha256Hex, sha384Hex, uuidv7 } from "../crypto/hashing.ts";
import { signerKeyFingerprint } from "../crypto/pqc/mldsa.ts";
import { validatePdfSignaturesOffline } from "../pdf/signing/validation.ts";
import type { SignerClient } from "../process/uds-client.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";
import { appendAuditEvent, verifyAuditChain, type StoredAuditEvent } from "./audit-chain.ts";
import { issueCompletionCertificate } from "./completion-certificate.ts";
import { buildSaltedCoreCommitment, requestAndRecordTimestamp } from "./tsa.ts";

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
  }>;
  pades_signatures: Array<{
    signature_operation_id: string;
    revision: number;
    algorithm: string;
    certificate_fingerprint: string;
    byte_range: [number, number, number, number];
    signed_pdf_sha256: string;
  }>;
  stage_attestations: Array<{
    event_id: string;
    sequence: number;
    payload_sha256: string;
    signing_key_id: string;
    signing_key_version: number;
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
  };
  tsa: {
    attached: boolean;
    provider_id: string | null;
    status: string;
    gen_time: string | null;
    token_sha256: string | null;
    commitment_version: number;
    commitment_salt_b64: string;
    message_imprint: string;
  };
  signing_keys: {
    pades_key_id: string;
    pades_key_version: number;
    pqc_key_id: string;
    pqc_key_version: number;
    pqc_algorithm: "ML-DSA-65";
    pqc_public_key_fingerprint: string;
  };
  sealed_at_server_utc: string;
}

export interface SealedEvidencePackage {
  id: string;
  contractId: string;
  documentVersion: number;
  manifestSha256: string;
  pqcSignatureB64: string;
  zipBytes: Uint8Array;
}

interface SignerConsentEvidence {
  manifest: SignerConsentManifest;
  files: Record<string, Uint8Array>;
}

/** Loads the raw passkey consent of the signer's consumed intent; every field must be present. */
function loadSignerConsentEvidence(db: Database, contractSignerId: string): SignerConsentEvidence {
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
  return {
    manifest,
    files: {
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
 * Core Commitment -> optional TSA -> Completion Certificate -> Evidence Manifest -> ML-DSA-65 sign -> ZIP.
 */
export async function sealEvidencePackage(
  db: Database,
  blobStore: EncryptedBlobStore,
  signerClient: SignerClient,
  opts: {
    contractId: string;
    actorUserId: string;
    actorRole: string;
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
    pqc_signature_b64: string;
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
      pqcSignatureB64: existingPkg.pqc_signature_b64,
      zipBytes,
    };
  }

  const creator = db
    .query("SELECT id, display_name FROM users WHERE id = ?1")
    .get(contract.created_by_user_id) as { id: string; display_name: string };

  const docRow = db
    .query("SELECT original_filename FROM contract_documents WHERE contract_id = ?1 AND version = ?2")
    .get(opts.contractId, contract.current_version) as { original_filename: string };

  const pdfSigs = db
    .query(
      "SELECT * FROM pdf_signatures WHERE contract_id = ?1 AND document_version = ?2 ORDER BY pdf_revision ASC"
    )
    .all(opts.contractId, contract.current_version) as Array<{
    signature_operation_id: string;
    algorithm: string;
    certificate_fingerprint: string;
    pdf_revision: number;
    byte_range_json: string;
    signed_pdf_sha256: string;
    signed_pdf_storage_key: string;
    signed_pdf_wrapped_dek_json: string;
  }>;

  if (pdfSigs.length === 0) throw new Error("NO_PDF_SIGNATURES_FOUND");
  const lastSig = pdfSigs[pdfSigs.length - 1]!;
  const finalPdfBytes = blobStore.getBlob(
    lastSig.signed_pdf_storage_key,
    lastSig.signed_pdf_wrapped_dek_json,
    {
      tenantId: contract.tenant_id,
      objectId: opts.contractId,
      version: contract.current_version,
      contentType: "application/pdf",
    },
    lastSig.signed_pdf_sha256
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

  // Fail before any TSA request or certificate if a signer's passkey consent cannot be exported.
  const signerIdsInOrder = (
    db
      .query("SELECT id FROM contract_signers WHERE contract_id = ?1 ORDER BY sequence ASC")
      .all(opts.contractId) as Array<{ id: string }>
  ).map((r) => r.id);
  const consentBySigner = new Map(signerIdsInOrder.map((id) => [id, loadSignerConsentEvidence(db, id)]));

  const stageAtts = db
    .query(
      `SELECT sa.*, ae.sequence
       FROM stage_attestations sa
       JOIN audit_events ae ON ae.id = sa.event_id
       WHERE sa.contract_id = ?1 AND sa.document_version = ?2
       ORDER BY ae.sequence ASC`
    )
    .all(opts.contractId, contract.current_version) as Array<{
    event_id: string;
    sequence: number;
    canonical_payload_cbor: Uint8Array;
    payload_sha256: string;
    signature_b64: string;
    signing_key_id: string;
    signing_key_version: number;
  }>;

  const auditEventsPre = db
    .query("SELECT * FROM audit_events WHERE tenant_id = ?1 ORDER BY sequence ASC")
    .all(contract.tenant_id) as StoredAuditEvent[];
  const auditPreCheck = verifyAuditChain(auditEventsPre);
  if (!auditPreCheck.valid) {
    throw new Error(`AUDIT_CHAIN_BROKEN_BEFORE_SEAL: ${auditPreCheck.error}`);
  }

  // Step 1 & 2 (27.9): Build salted Evidence Core Commitment & optionally submit to configured RFC 3161 TSA (DigiCert)
  const commitment = buildSaltedCoreCommitment({
    contractId: opts.contractId,
    documentVersion: contract.current_version,
    finalPdfSha256: lastSig.signed_pdf_sha256,
    padesSignaturesSha256: pdfSigs.map((s) => s.signed_pdf_sha256),
    stageAttestationHashes: stageAtts.map((a) => a.payload_sha256),
    auditChainRoot: auditPreCheck.rootHash,
  });

  const tsaReceipt = await requestAndRecordTimestamp(db, {
    contractId: opts.contractId,
    commitment,
  });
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
      documentSha256: lastSig.signed_pdf_sha256,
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

  const padesKey = db
    .query(
      "SELECT id, key_version, certificate_pem FROM crypto_keys WHERE key_purpose = 'pades-signing' AND retired_at IS NULL ORDER BY key_version DESC LIMIT 1"
    )
    .get() as { id: string; key_version: number; certificate_pem: string };
  const caKey = db
    .query(
      "SELECT certificate_pem FROM crypto_keys WHERE key_purpose = 'local-ca' AND retired_at IS NULL ORDER BY key_version DESC LIMIT 1"
    )
    .get() as { certificate_pem: string };
  const pqcKey = db
    .query(
      "SELECT id, key_version, public_key_b64, public_key_fingerprint FROM crypto_keys WHERE key_purpose = 'pqc-evidence-signing' AND retired_at IS NULL ORDER BY key_version DESC LIMIT 1"
    )
    .get() as {
    id: string;
    key_version: number;
    public_key_b64: string;
    public_key_fingerprint: string;
  };

  // Re-fetch audit chain AFTER certificate issuance & TSA logging so manifest points to exact exported audit root
  const allAuditEvents = db
    .query("SELECT * FROM audit_events WHERE tenant_id = ?1 ORDER BY sequence ASC")
    .all(contract.tenant_id) as StoredAuditEvent[];
  const auditVerified = verifyAuditChain(allAuditEvents);
  if (!auditVerified.valid) {
    throw new Error(`AUDIT_CHAIN_INVALID: ${auditVerified.error}`);
  }

  // Step 4 (27.9): Build & ML-DSA-65 Sign Evidence Manifest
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
        consent: consentBySigner.get(s.id)!.manifest,
      };
    }),
    pades_signatures: pdfSigs.map((p) => ({
      signature_operation_id: p.signature_operation_id,
      revision: p.pdf_revision,
      algorithm: p.algorithm,
      certificate_fingerprint: p.certificate_fingerprint,
      byte_range: JSON.parse(p.byte_range_json) as [number, number, number, number],
      signed_pdf_sha256: p.signed_pdf_sha256,
    })),
    stage_attestations: stageAtts.map((a) => ({
      event_id: a.event_id,
      sequence: a.sequence,
      payload_sha256: a.payload_sha256,
      signing_key_id: a.signing_key_id,
      signing_key_version: a.signing_key_version,
    })),
    completion_certificate: {
      certificate_id: cert.id,
      certificate_version: cert.certificateVersion,
      json_sha256: cert.canonicalPayloadSha256,
      pdf_sha256: cert.certificatePdfSha256,
    },
    audit_chain: {
      root_hash: auditVerified.rootHash,
      event_count: auditVerified.checkedCount,
    },
    tsa: {
      attached: tsaReceipt?.status === "attached" && tsaReceipt.token_blob !== null,
      provider_id: tsaReceipt?.provider_id ?? null,
      status: tsaReceipt?.status ?? "not_requested",
      gen_time: tsaReceipt?.gen_time ?? null,
      token_sha256: tsaReceipt?.token_blob ? sha256Hex(tsaReceipt.token_blob) : null,
      commitment_version: commitment.commitmentVersion,
      commitment_salt_b64: Buffer.from(commitment.salt).toString("base64"),
      message_imprint: Buffer.from(commitment.messageImprint).toString("hex"),
    },
    signing_keys: {
      pades_key_id: padesKey.id,
      pades_key_version: padesKey.key_version,
      pqc_key_id: pqcKey.id,
      pqc_key_version: pqcKey.key_version,
      pqc_algorithm: "ML-DSA-65",
      pqc_public_key_fingerprint: pqcKey.public_key_fingerprint,
    },
    sealed_at_server_utc: new Date().toISOString(),
  };

  const manifestCbor = encodeCanonicalCbor(manifest);
  const manifestSha256 = sha256Hex(manifestCbor);

  const pkgId = uuidv7();
  const signResp = await signerClient.send({
    op: "sign-evidence-manifest",
    protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
    operationId: `seal-manifest-${pkgId}`,
    requestNonce: uuidv7() + "-seal",
    contractId: opts.contractId,
    documentVersion: contract.current_version,
    documentSha256: manifestSha256,
    signerId: opts.actorUserId,
    action: "EVIDENCE_PACKAGE_SEALED",
    intentEventId: pkgId,
    keyId: pqcKey.id,
    keyVersion: pqcKey.key_version,
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    payloadLength: manifestCbor.length,
    payloadBase64: Buffer.from(manifestCbor).toString("base64"),
  });

  if (!signResp.ok || signResp.op !== "sign-evidence-manifest") {
    throw new Error(
      `MANIFEST_SIGN_FAILED: ${signResp.ok ? "unexpected op" : signResp.message}`
    );
  }

  // Build verification-report.json snapshot
  const padesOffline = await validatePdfSignaturesOffline(finalPdfBytes, [caKey.certificate_pem]);
  const initialReport = {
    generatedAt: new Date().toISOString(),
    softwareVersion: "0.2.1",
    pdfSha256: manifest.final_pdf.sha256,
    padesCryptographicValid: padesOffline.overallCryptographicValid,
    padesCertificateTrustNote:
      "Local/self-signed CA certificates are marked trusted ONLY against the local CA bundle; external PDF viewers require manual trust store import.",
    mldsaAlgorithm: "ML-DSA-65",
    mldsaPublicKeyFingerprint: pqcKey.public_key_fingerprint,
    auditChainValid: auditVerified.valid,
    tsaStatus: manifest.tsa.status,
  };

  // Assemble ZIP entries
  const zipEntries: Record<string, Uint8Array> = {
    "document.pdf": finalPdfBytes,
    "document-frozen.pdf": frozenPdfBytes,
    "completion-certificate.pdf": cert.certificatePdfBytes,
    "completion-certificate.json": cert.canonicalJsonBytes,
    "evidence.cbor": manifestCbor,
    "evidence.mldsa.sig": new Uint8Array(Buffer.from(signResp.signatureB64, "base64")),
    "evidence-public-key.bin": new Uint8Array(Buffer.from(pqcKey.public_key_b64, "base64")),
    "signer-certificates/ca.pem": Buffer.from(caKey.certificate_pem, "utf8"),
    "signer-certificates/signer.pem": Buffer.from(padesKey.certificate_pem, "utf8"),
    "audit-events.jsonl": Buffer.from(
      allAuditEvents
        .map((ev) =>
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
        )
        .join("\n") + "\n",
      "utf8"
    ),
    "verification-report.json": Buffer.from(JSON.stringify(initialReport, null, 2), "utf8"),
  };

  for (const s of signers) {
    const dir = `signer-consents/${String(s.sequence).padStart(6, "0")}-${s.id}/`;
    for (const [name, bytes] of Object.entries(consentBySigner.get(s.id)!.files)) {
      zipEntries[dir + name] = bytes;
    }
  }

  for (const sa of stageAtts) {
    const prefix = `stage-attestations/${String(sa.sequence).padStart(6, "0")}-${sa.event_id}`;
    zipEntries[`${prefix}.cbor`] = new Uint8Array(sa.canonical_payload_cbor);
    zipEntries[`${prefix}.sig`] = new Uint8Array(Buffer.from(sa.signature_b64, "base64"));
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
            finalPdfSha256: lastSig.signed_pdf_sha256,
            padesSignaturesSha256: pdfSigs.map((s) => s.signed_pdf_sha256),
            stageAttestationHashes: stageAtts.map((a) => a.payload_sha256),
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
      pqc_algorithm, pqc_key_id, pqc_key_version, pqc_signature_b64,
      package_storage_key, package_wrapped_dek_json, created_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)`
  ).run(
    pkgId,
    opts.contractId,
    contract.current_version,
    manifest.final_pdf.sha256,
    manifestCbor,
    manifestSha256,
    "ML-DSA-65",
    pqcKey.id,
    pqcKey.key_version,
    signResp.signatureB64,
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
      pqcKeyId: pqcKey.id,
      pqcKeyVersion: pqcKey.key_version,
    },
  });

  return {
    id: pkgId,
    contractId: opts.contractId,
    documentVersion: contract.current_version,
    manifestSha256,
    pqcSignatureB64: signResp.signatureB64,
    zipBytes,
  };
}
