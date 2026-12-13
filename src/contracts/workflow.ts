import type { Database } from "bun:sqlite";
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { zipSync } from "fflate";
import { PDFDocument } from "pdf-lib";
import {
  lookupActiveInvite,
  markInviteUsed,
} from "../auth/invitations.ts";
import {
  createWebAuthnAuthenticationChallenge,
  createWebAuthnRegistrationChallenge,
  listActiveSignerGroupCredentials,
  verifyAndStoreWebAuthnRegistration,
  verifyWebAuthnAssertion,
} from "../auth/webauthn.ts";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { canonicalizeJcs } from "../crypto/canonicalization.ts";
import { randomTokenBase64Url, sha256Hex, uuidv7 } from "../crypto/hashing.ts";
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  PQ_CONTEXTS,
  signerKeyFingerprint,
  verifyMlDsa65,
} from "../crypto/pqc/mldsa.ts";
import { appendAuditEvent, type StoredAuditEvent } from "../evidence/audit-chain.ts";
import { sealEvidencePackage } from "../evidence/package.ts";
import { createAndSignStageAttestation } from "../evidence/stage-attestation.ts";
import { normalizedToPdfRect } from "../pdf/coordinates.ts";
import { renderPreparedContractPdf, type StampFieldRecord } from "../pdf/render.ts";
import {
  appendVisualStampsIncremental,
  type IncrementalVisualStamp,
} from "../pdf/signing/incremental.ts";
import type { SignerClient } from "../process/uds-client.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";
import {
  assertContractTransition,
  assertDraftMutable,
  assertSignerTransition,
  type ContractStatus,
  type SignerStatus,
} from "./state-machine.ts";

export interface WorkflowDeps {
  db: Database;
  blobStore: EncryptedBlobStore;
  signerClient: SignerClient;
  dataMwk32: Uint8Array;
  rpId: string;
  expectedOrigin: string;
  rpName: string;
}

/** Syncs public key metadata from Signer Worker into SQLite crypto_keys (NO private keys). */
export interface ChatContact {
  service: string;
  id: string;
}

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

export async function syncPublicKeysFromWorker(
  db: Database,
  signerClient: SignerClient,
  tenantId: string | null = null
): Promise<void> {
  const res = await signerClient.send({
    op: "get-public-key-info",
    protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
  });
  if (!res.ok || res.op !== "get-public-key-info") {
    throw new Error(`FAILED_TO_SYNC_WORKER_KEYS: ${res.ok ? "bad op" : res.message}`);
  }
  const tx = db.transaction(() => {
    for (const k of res.keys) {
      db.query(
        `INSERT INTO crypto_keys (
          id, tenant_id, key_purpose, algorithm, public_key_b64, public_key_fingerprint,
          certificate_pem, key_version, created_at, retired_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
        ON CONFLICT(id, key_version) DO UPDATE SET retired_at = excluded.retired_at`
      ).run(
        `${k.keyId}`,
        tenantId,
        k.keyPurpose,
        k.algorithm,
        k.publicKeyB64,
        k.publicKeyFingerprint,
        k.certificatePem,
        k.keyVersion,
        k.createdAt,
        k.retiredAt
      );
    }
  });
  tx();
}

function getActivePqcKeyMeta(db: Database): { id: string; key_version: number } {
  const row = db
    .query(
      "SELECT id, key_version FROM crypto_keys WHERE key_purpose = 'pqc-evidence-signing' AND retired_at IS NULL ORDER BY key_version DESC LIMIT 1"
    )
    .get() as { id: string; key_version: number } | null;
  if (!row) throw new Error("ACTIVE_PQC_KEY_NOT_FOUND");
  return row;
}

function getActivePadesKeyMeta(db: Database): { id: string; key_version: number } {
  const row = db
    .query(
      "SELECT id, key_version FROM crypto_keys WHERE key_purpose = 'pades-signing' AND retired_at IS NULL ORDER BY key_version DESC LIMIT 1"
    )
    .get() as { id: string; key_version: number } | null;
  if (!row) throw new Error("ACTIVE_PADES_KEY_NOT_FOUND");
  return row;
}

export async function initializeTenantAndOwner(
  deps: WorkflowDeps,
  opts: {
    tenantName: string;
    ownerDisplayName: string;
    ownerEmailNormalized: string;
  }
): Promise<{ tenantId: string; ownerUserId: string }> {
  const existing = deps.db.query("SELECT id FROM tenants LIMIT 1").get();
  if (existing) {
    throw new Error("TENANT_ALREADY_INITIALIZED");
  }

  await syncPublicKeysFromWorker(deps.db, deps.signerClient, null);

  const tenantId = uuidv7();
  const ownerUserId = uuidv7();
  const nowIso = new Date().toISOString();

  const tx = deps.db.transaction(() => {
    deps.db.query("INSERT INTO tenants (id, name, created_at) VALUES (?1, ?2, ?3)").run(
      tenantId,
      opts.tenantName,
      nowIso
    );
    deps.db
      .query(
        `INSERT INTO users (id, tenant_id, email_normalized, display_name, role, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, 'owner', 'active', ?5, ?5)`
      )
      .run(ownerUserId, tenantId, normalizeEmail(opts.ownerEmailNormalized), opts.ownerDisplayName, nowIso);

    appendAuditEvent(deps.db, {
      tenantId,
      actorId: ownerUserId,
      actorRole: "owner",
      eventType: "TENANT_INITIALIZED",
      objectType: "tenant",
      objectId: tenantId,
      metadata: { tenantName: opts.tenantName },
    });
  });
  tx();

  return { tenantId, ownerUserId };
}

export function createDraftContract(
  deps: WorkflowDeps,
  opts: {
    tenantId: string;
    createdByUserId: string;
    actorRole: string;
    title: string;
    contractNumber?: string;
    contractType?: string;
    counterpartyName: string;
    transactionDate: string; // YYYY-MM-DD
    amountMinor?: number | null;
    currency?: string;
    supersedesContractId?: string | null;
    correctionReason?: string | null;
    senderChat?: ChatContact;
  }
): { contractId: string } {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(opts.transactionDate)) {
    throw new Error("INVALID_TRANSACTION_DATE_FORMAT");
  }
  if (
    opts.amountMinor !== undefined &&
    opts.amountMinor !== null &&
    !Number.isInteger(opts.amountMinor)
  ) {
    throw new Error("AMOUNT_MUST_BE_INTEGER_MINOR_UNITS");
  }

  const contractId = uuidv7();
  const nowIso = new Date().toISOString();

  const tx = deps.db.transaction(() => {
    if (opts.supersedesContractId) {
      const prev = deps.db
        .query("SELECT status FROM contracts WHERE id = ?1 AND tenant_id = ?2")
        .get(opts.supersedesContractId, opts.tenantId) as { status: ContractStatus } | null;
      if (!prev) throw new Error("SUPERSEDED_CONTRACT_NOT_FOUND");
      assertContractTransition(prev.status, "SUPERSEDED");
      deps.db.query("UPDATE contracts SET status = 'SUPERSEDED', updated_at = ?1 WHERE id = ?2").run(
        nowIso,
        opts.supersedesContractId
      );
      appendAuditEvent(deps.db, {
        tenantId: opts.tenantId,
        actorId: opts.createdByUserId,
        actorRole: opts.actorRole,
        eventType: "CONTRACT_SUPERSEDED",
        objectType: "contract",
        objectId: opts.supersedesContractId,
        metadata: { supersededByContractId: contractId, reason: opts.correctionReason ?? null },
      });
    }

    deps.db
      .query(
        `INSERT INTO contracts (
          id, tenant_id, title, contract_number, contract_type, counterparty_name,
          transaction_date, amount_minor, currency, status, current_version,
          supersedes_contract_id, correction_reason, created_by_user_id, created_at, updated_at,
          sender_chat_service, sender_chat_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'DRAFT', 1, ?10, ?11, ?12, ?13, ?13, ?14, ?15)`
      )
      .run(
        contractId,
        opts.tenantId,
        opts.title,
        opts.contractNumber ?? "",
        opts.contractType ?? "general",
        opts.counterpartyName,
        opts.transactionDate,
        opts.amountMinor ?? null,
        opts.currency ?? "JPY",
        opts.supersedesContractId ?? null,
        opts.correctionReason ?? null,
        opts.createdByUserId,
        nowIso,
        opts.senderChat?.service ?? null,
        opts.senderChat?.id ?? null
      );

    appendAuditEvent(deps.db, {
      tenantId: opts.tenantId,
      actorId: opts.createdByUserId,
      actorRole: opts.actorRole,
      eventType: "CONTRACT_CREATED",
      objectType: "contract",
      objectId: contractId,
      documentVersion: 1,
      metadata: {
        title: opts.title,
        counterpartyName: opts.counterpartyName,
        transactionDate: opts.transactionDate,
        amountMinor: opts.amountMinor ?? null,
      },
    });
  });
  tx();

  return { contractId };
}

export function uploadContractPdf(
  deps: WorkflowDeps,
  opts: {
    tenantId: string;
    contractId: string;
    actorUserId: string;
    actorRole: string;
    filename: string;
    pdfBytes: Uint8Array;
  }
): { documentId: string; version: number; sha256: string } {
  if (
    opts.pdfBytes.length < 8 ||
    opts.pdfBytes.length > APP_PROTOCOL_CONSTANTS.MAX_PDF_BYTES ||
    Buffer.from(opts.pdfBytes.subarray(0, 5)).toString("ascii") !== "%PDF-"
  ) {
    throw new Error("INVALID_PDF_UPLOAD");
  }

  const contract = deps.db
    .query("SELECT status, current_version FROM contracts WHERE id = ?1 AND tenant_id = ?2")
    .get(opts.contractId, opts.tenantId) as {
    status: ContractStatus;
    current_version: number;
  } | null;

  if (!contract) throw new Error("CONTRACT_NOT_FOUND");
  assertDraftMutable(contract.status);

  const existingDoc = deps.db
    .query("SELECT MAX(version) AS max_ver FROM contract_documents WHERE contract_id = ?1")
    .get(opts.contractId) as { max_ver: number | null };
  const nextVer = (existingDoc.max_ver ?? 0) + 1;

  const docId = uuidv7();
  const blob = deps.blobStore.putBlob(opts.pdfBytes, {
    tenantId: opts.tenantId,
    objectId: opts.contractId,
    version: nextVer,
    contentType: "application/pdf",
  });
  const nowIso = new Date().toISOString();

  const tx = deps.db.transaction(() => {
    deps.db
      .query(
        `INSERT INTO contract_documents (
          id, contract_id, version, original_filename, mime_type, size_bytes,
          sha256, storage_key, wrapped_dek_json, encryption_key_version, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'application/pdf', ?5, ?6, ?7, ?8, ?9, ?10)`
      )
      .run(
        docId,
        opts.contractId,
        nextVer,
        opts.filename.replace(/[^\w.\-\u3000-\u9FFF]/g, "_"),
        blob.sizeBytes,
        blob.sha256,
        blob.storageKey,
        blob.wrappedDekJson,
        blob.keyVersion,
        nowIso
      );

    deps.db
      .query("UPDATE contracts SET current_version = ?1, updated_at = ?2 WHERE id = ?3")
      .run(nextVer, nowIso, opts.contractId);

    appendAuditEvent(deps.db, {
      tenantId: opts.tenantId,
      actorId: opts.actorUserId,
      actorRole: opts.actorRole,
      eventType: "DOCUMENT_UPLOADED",
      objectType: "contract_document",
      objectId: docId,
      documentVersion: nextVer,
      documentSha256: blob.sha256,
      metadata: { filename: opts.filename, sizeBytes: blob.sizeBytes },
    });
  });
  tx();

  return { documentId: docId, version: nextVer, sha256: blob.sha256 };
}

export function saveStampFields(
  deps: WorkflowDeps,
  opts: {
    tenantId: string;
    contractId: string;
    fields: StampFieldRecord[];
  }
): void {
  const contract = deps.db
    .query("SELECT status, current_version FROM contracts WHERE id = ?1 AND tenant_id = ?2")
    .get(opts.contractId, opts.tenantId) as {
    status: ContractStatus;
    current_version: number;
  } | null;
  if (!contract) throw new Error("CONTRACT_NOT_FOUND");
  assertDraftMutable(contract.status);

  const nowIso = new Date().toISOString();
  const tx = deps.db.transaction(() => {
    deps.db
      .query("DELETE FROM stamp_fields WHERE contract_id = ?1 AND document_version = ?2 AND frozen_at IS NULL")
      .run(opts.contractId, contract.current_version);

    for (const f of opts.fields) {
      deps.db
        .query(
          `INSERT INTO stamp_fields (
            field_id, contract_id, document_version, page_index, field_type, signer_id,
            x_norm, y_norm, width_norm, height_norm, rotation_deg, required,
            appearance_config_json, created_at, updated_at
          ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?13, ?13)`
        )
        .run(
          f.fieldId || uuidv7(),
          opts.contractId,
          contract.current_version,
          f.pageIndex,
          f.fieldType,
          f.signerId,
          f.xNorm,
          f.yNorm,
          f.widthNorm,
          f.heightNorm,
          f.rotationDeg,
          JSON.stringify(f.appearanceConfig ?? {}),
          nowIso
        );
    }
  });
  tx();
}

export function addContractSigner(
  deps: WorkflowDeps,
  opts: {
    tenantId: string;
    contractId: string;
    sequence: number;
    roleLabel: string;
    displayName: string;
    organizationName: string;
    title?: string;
    emailNormalized: string;
    chat?: ChatContact;
    identityAssuranceMethod: string;
    identityAssuranceNote: string;
    checkedByUserId: string;
  }
): { contractSignerId: string; signerIdentityId: string } {
  const contract = deps.db
    .query("SELECT status FROM contracts WHERE id = ?1 AND tenant_id = ?2")
    .get(opts.contractId, opts.tenantId) as { status: ContractStatus } | null;
  if (!contract) throw new Error("CONTRACT_NOT_FOUND");
  assertDraftMutable(contract.status);

  const nowIso = new Date().toISOString();
  const signerIdentityId = uuidv7();
  const contractSignerId = uuidv7();

  const tx = deps.db.transaction(() => {
    deps.db
      .query(
        `INSERT INTO signer_identities (
          id, tenant_id, display_name, organization_name, title, email_normalized,
          identity_assurance_method, identity_assurance_note, identity_checked_by_user_id,
          identity_checked_at, created_at, chat_service, chat_id
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11, ?12)`
      )
      .run(
        signerIdentityId,
        opts.tenantId,
        opts.displayName,
        opts.organizationName,
        opts.title ?? "",
        normalizeEmail(opts.emailNormalized),
        opts.identityAssuranceMethod,
        opts.identityAssuranceNote,
        opts.checkedByUserId,
        nowIso,
        opts.chat?.service ?? null,
        opts.chat?.id ?? null
      );

    deps.db
      .query(
        `INSERT INTO contract_signers (
          id, contract_id, signer_identity_id, sequence, role_label, signer_status
        ) VALUES (?1, ?2, ?3, ?4, ?5, 'PENDING')`
      )
      .run(contractSignerId, opts.contractId, signerIdentityId, opts.sequence, opts.roleLabel);
  });
  tx();

  return { contractSignerId, signerIdentityId };
}

type StampFieldRow = {
  field_id: string;
  page_index: number;
  field_type: StampFieldRecord["fieldType"];
  signer_id: string;
  x_norm: number;
  y_norm: number;
  width_norm: number;
  height_norm: number;
  rotation_deg: number;
  appearance_config_json: string;
};

function readStampFieldRecords(db: Database, contractId: string, documentVersion: number): StampFieldRecord[] {
  const rows = db
    .query(
      "SELECT * FROM stamp_fields WHERE contract_id = ?1 AND document_version = ?2 ORDER BY page_index ASC, field_id ASC"
    )
    .all(contractId, documentVersion) as StampFieldRow[];
  return rows.map((r) => ({
    fieldId: r.field_id,
    pageIndex: r.page_index,
    fieldType: r.field_type,
    signerId: r.signer_id,
    xNorm: r.x_norm,
    yNorm: r.y_norm,
    widthNorm: r.width_norm,
    heightNorm: r.height_norm,
    rotationDeg: r.rotation_deg,
    appearanceConfig: JSON.parse(r.appearance_config_json) as StampFieldRecord["appearanceConfig"],
  }));
}

function canonicalStampsConfig(records: StampFieldRecord[]): { canonicalJson: string; sha256: string } {
  const canonicalJson = canonicalizeJcs(records, { rejectNonIntegerNumbers: false });
  return { canonicalJson, sha256: sha256Hex(canonicalJson) };
}

/** JCS of every stamp field of the version (incl. rendered PNGs) and its SHA-256. */
export function loadStampsConfigCanonical(
  db: Database,
  contractId: string,
  documentVersion: number
): { canonicalJson: string; sha256: string } {
  return canonicalStampsConfig(readStampFieldRecords(db, contractId, documentVersion));
}

/**
 * Finalizes the draft PDF (burns visual stamps, inserts Signature1 placeholder, saves useObjectStreams:false),
 * freezes stamp fields, records DOCUMENT_FROZEN / SENDER_REVIEW_CONFIRMED / SEND_INTENT_CONFIRMED + Stage Attestations.
 */
export async function prepareAndFreezeContract(
  deps: WorkflowDeps,
  opts: {
    tenantId: string;
    contractId: string;
    actorUserId: string;
    actorRole: string;
  }
): Promise<{ frozenPdfSha256: string; stampsConfigSha256: string }> {
  const contract = deps.db
    .query("SELECT * FROM contracts WHERE id = ?1 AND tenant_id = ?2")
    .get(opts.contractId, opts.tenantId) as {
    id: string;
    status: ContractStatus;
    current_version: number;
  } | null;
  if (!contract) throw new Error("CONTRACT_NOT_FOUND");
  assertContractTransition(contract.status, "READY_FOR_SIGNATURE");

  const signersCount = (
    deps.db
      .query("SELECT COUNT(*) AS cnt FROM contract_signers WHERE contract_id = ?1")
      .get(opts.contractId) as { cnt: number }
  ).cnt;
  if (signersCount === 0) throw new Error("AT_LEAST_ONE_SIGNER_REQUIRED");

  const docRow = deps.db
    .query("SELECT * FROM contract_documents WHERE contract_id = ?1 AND version = ?2")
    .get(opts.contractId, contract.current_version) as {
    id: string;
    storage_key: string;
    wrapped_dek_json: string;
    sha256: string;
    encryption_key_version: number;
  } | null;
  if (!docRow) throw new Error("CONTRACT_DOCUMENT_NOT_FOUND");

  const rawPdf = deps.blobStore.getBlob(
    docRow.storage_key,
    docRow.wrapped_dek_json,
    {
      tenantId: opts.tenantId,
      objectId: opts.contractId,
      version: contract.current_version,
      contentType: "application/pdf",
    },
    docRow.sha256,
    docRow.encryption_key_version
  );

  const stampFields = readStampFieldRecords(deps.db, opts.contractId, contract.current_version);
  const stampsConfigSha256 = canonicalStampsConfig(stampFields).sha256;

  const firstSigner = deps.db
    .query(
      `SELECT cs.id, si.display_name FROM contract_signers cs
       JOIN signer_identities si ON si.id = cs.signer_identity_id
       WHERE cs.contract_id = ?1 ORDER BY cs.sequence ASC LIMIT 1`
    )
    .get(opts.contractId) as { id: string; display_name: string };

  const preparedPdf = await renderPreparedContractPdf({
    sourcePdfBytes: rawPdf,
    // Defer burning visual stamps until each signer actually signs.
    stampFields: [],
    firstSignatureMeta: {
      reason: `Agreement signing (${firstSigner.display_name})`,
      location: "Japan",
      contactInfo: "contract-witness",
      signerName: "Self-Hosted Witness Signer",
      signingTime: new Date(),
    },
  });

  const frozenBlob = deps.blobStore.putBlob(preparedPdf, {
    tenantId: opts.tenantId,
    objectId: opts.contractId,
    version: contract.current_version,
    contentType: "application/pdf-frozen",
  });

  const nowIso = new Date().toISOString();
  const pqcKey = getActivePqcKeyMeta(deps.db);

  let frozenAuditEv!: StoredAuditEvent;
  let sendAuditEv!: StoredAuditEvent;

  const tx = deps.db.transaction(() => {
    deps.db
      .query(
        `UPDATE contract_documents
         SET is_frozen = 1, frozen_pdf_sha256 = ?1, frozen_storage_key = ?2,
             frozen_wrapped_dek_json = ?3, stamps_config_sha256 = ?4
         WHERE id = ?5`
      )
      .run(
        frozenBlob.sha256,
        frozenBlob.storageKey,
        frozenBlob.wrappedDekJson,
        stampsConfigSha256,
        docRow.id
      );

    deps.db
      .query(
        "UPDATE stamp_fields SET frozen_at = ?1 WHERE contract_id = ?2 AND document_version = ?3"
      )
      .run(nowIso, opts.contractId, contract.current_version);

    deps.db
      .query("UPDATE contracts SET status = 'READY_FOR_SIGNATURE', updated_at = ?1 WHERE id = ?2")
      .run(nowIso, opts.contractId);

    frozenAuditEv = appendAuditEvent(deps.db, {
      tenantId: opts.tenantId,
      actorId: opts.actorUserId,
      actorRole: opts.actorRole,
      eventType: "DOCUMENT_FROZEN",
      objectType: "contract",
      objectId: opts.contractId,
      documentVersion: contract.current_version,
      documentSha256: frozenBlob.sha256,
      metadata: { stampsConfigSha256, originalPdfSha256: docRow.sha256 },
    });

    appendAuditEvent(deps.db, {
      tenantId: opts.tenantId,
      actorId: opts.actorUserId,
      actorRole: opts.actorRole,
      eventType: "SENDER_REVIEW_CONFIRMED",
      objectType: "contract",
      objectId: opts.contractId,
      documentVersion: contract.current_version,
      documentSha256: frozenBlob.sha256,
    });

    sendAuditEv = appendAuditEvent(deps.db, {
      tenantId: opts.tenantId,
      actorId: opts.actorUserId,
      actorRole: opts.actorRole,
      eventType: "SEND_INTENT_CONFIRMED",
      objectType: "contract",
      objectId: opts.contractId,
      documentVersion: contract.current_version,
      documentSha256: frozenBlob.sha256,
    });
  });
  tx();

  // Sign Stage Attestations for DOCUMENT_FROZEN & SEND_INTENT_CONFIRMED via Signer Worker
  await createAndSignStageAttestation(deps.db, deps.signerClient, {
    auditEvent: frozenAuditEv,
    contractId: opts.contractId,
    documentVersion: contract.current_version,
    documentSha256: frozenBlob.sha256,
    signerId: null,
    action: "DOCUMENT_FROZEN",
    result: "frozen",
    signingKeyId: pqcKey.id,
    signingKeyVersion: pqcKey.key_version,
  });

  await createAndSignStageAttestation(deps.db, deps.signerClient, {
    auditEvent: sendAuditEv,
    contractId: opts.contractId,
    documentVersion: contract.current_version,
    documentSha256: frozenBlob.sha256,
    signerId: null,
    action: "SEND_INTENT_CONFIRMED",
    result: "ready",
    signingKeyId: pqcKey.id,
    signingKeyVersion: pqcKey.key_version,
  });

  return { frozenPdfSha256: frozenBlob.sha256, stampsConfigSha256 };
}

export function declareSignerIdentityAndReview(
  deps: WorkflowDeps,
  opts: {
    inviteToken: string;
    declaredName: string;
    declaredOrganization: string;
    declaredTitle: string;
  }
): { contractId: string; contractSignerId: string; signerIdentityId: string } {
  const invite = lookupActiveInvite(deps.db, opts.inviteToken);
  const contract = deps.db
    .query("SELECT tenant_id, status, current_version FROM contracts WHERE id = ?1")
    .get(invite.contractId) as {
    tenant_id: string;
    status: ContractStatus;
    current_version: number;
  };
  const docRow = deps.db
    .query("SELECT frozen_pdf_sha256 FROM contract_documents WHERE contract_id = ?1 AND version = ?2")
    .get(invite.contractId, contract.current_version) as { frozen_pdf_sha256: string | null };
  const signer = deps.db
    .query("SELECT signer_status FROM contract_signers WHERE id = ?1")
    .get(invite.contractSignerId) as { signer_status: SignerStatus };
  // The passkey-signed intent carries the declared identity; it must not drift after consent.
  if (signer.signer_status === "SIGNED") throw new Error("SIGNER_ALREADY_SIGNED");
  if (signer.signer_status === "INTENT_CONFIRMED") throw new Error("SIGNER_INTENT_ALREADY_CONFIRMED");

  const nowIso = new Date().toISOString();
  const tx = deps.db.transaction(() => {
    if (signer.signer_status === "INVITED") {
      assertSignerTransition(signer.signer_status, "REVIEWED");
      deps.db
        .query(
          `UPDATE contract_signers
           SET signer_status = 'REVIEWED', declared_name = ?1, declared_organization = ?2,
               declared_title = ?3, viewed_at = COALESCE(viewed_at, ?4)
           WHERE id = ?5`
        )
        .run(
          opts.declaredName,
          opts.declaredOrganization,
          opts.declaredTitle,
          nowIso,
          invite.contractSignerId
        );
    } else {
      deps.db
        .query(
          `UPDATE contract_signers
           SET declared_name = ?1, declared_organization = ?2, declared_title = ?3
           WHERE id = ?4`
        )
        .run(
          opts.declaredName,
          opts.declaredOrganization,
          opts.declaredTitle,
          invite.contractSignerId
        );
    }

    if (contract.status === "READY_FOR_SIGNATURE") {
      deps.db
        .query("UPDATE contracts SET status = 'SIGNER_REVIEWED', updated_at = ?1 WHERE id = ?2")
        .run(nowIso, invite.contractId);
    }

    appendAuditEvent(deps.db, {
      tenantId: contract.tenant_id,
      actorId: invite.signerIdentityId,
      actorRole: "external_signer",
      eventType: "SIGNER_IDENTITY_DECLARED",
      objectType: "contract_signer",
      objectId: invite.contractSignerId,
      documentVersion: contract.current_version,
      documentSha256: docRow.frozen_pdf_sha256,
      metadata: {
        declaredName: opts.declaredName,
        declaredOrganization: opts.declaredOrganization,
        declaredTitle: opts.declaredTitle,
      },
    });

    appendAuditEvent(deps.db, {
      tenantId: contract.tenant_id,
      actorId: invite.signerIdentityId,
      actorRole: "external_signer",
      eventType: "DOCUMENT_REVIEWED",
      objectType: "contract",
      objectId: invite.contractId,
      documentVersion: contract.current_version,
      documentSha256: docRow.frozen_pdf_sha256,
    });
  });
  tx();

  return {
    contractId: invite.contractId,
    contractSignerId: invite.contractSignerId,
    signerIdentityId: invite.signerIdentityId,
  };
}

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const MAX_STAMP_PNG_BYTES = 256 * 1024;

export interface SignerStampUpdateInput {
  fieldId: string;
  label?: string | undefined;
  subLabel?: string | undefined;
  dateText?: string | undefined;
  textValue?: string | undefined;
  checked?: boolean | undefined;
  renderedPngBase64?: string | undefined;
}

export function updateSignerOwnStampFields(
  deps: WorkflowDeps,
  opts: {
    inviteToken: string;
    fields: SignerStampUpdateInput[];
  }
): { updatedCount: number; stampsConfigSha256: string } {
  const invite = lookupActiveInvite(deps.db, opts.inviteToken);
  const signer = deps.db
    .query("SELECT signer_status FROM contract_signers WHERE id = ?1")
    .get(invite.contractSignerId) as { signer_status: SignerStatus } | null;
  if (!signer) throw new Error("SIGNER_NOT_FOUND");
  if (signer.signer_status === "SIGNED") {
    throw new Error("SIGNER_ALREADY_SIGNED");
  }
  if (signer.signer_status === "INTENT_CONFIRMED") {
    throw new Error("SIGNER_INTENT_ALREADY_CONFIRMED");
  }

  const contract = deps.db
    .query("SELECT id, tenant_id, current_version FROM contracts WHERE id = ?1")
    .get(invite.contractId) as {
    id: string;
    tenant_id: string;
    current_version: number;
  };

  let stampsConfigSha256 = "";
  const tx = deps.db.transaction(() => {
    for (const input of opts.fields) {
      const existingRow = deps.db
        .query(
          "SELECT signer_id, appearance_config_json FROM stamp_fields WHERE contract_id = ?1 AND document_version = ?2 AND field_id = ?3"
        )
        .get(contract.id, contract.current_version, input.fieldId) as {
        signer_id: string;
        appearance_config_json: string;
      } | null;

      if (!existingRow || existingRow.signer_id !== invite.contractSignerId) {
        throw new Error("STAMP_FIELD_FORBIDDEN");
      }

      if (input.renderedPngBase64 !== undefined) {
        const pngBuf = Buffer.from(input.renderedPngBase64, "base64");
        if (
          pngBuf.length < 8 ||
          pngBuf.length > MAX_STAMP_PNG_BYTES ||
          !pngBuf.subarray(0, 8).equals(PNG_MAGIC)
        ) {
          throw new Error("INVALID_STAMP_PNG");
        }
      }

      const prevCfg = JSON.parse(
        existingRow.appearance_config_json
      ) as StampFieldRecord["appearanceConfig"];
      const nextCfg: StampFieldRecord["appearanceConfig"] = {
        ...prevCfg,
        ...(input.label !== undefined ? { label: input.label } : {}),
        ...(input.subLabel !== undefined ? { subLabel: input.subLabel } : {}),
        ...(input.dateText !== undefined ? { dateText: input.dateText } : {}),
        ...(input.textValue !== undefined ? { textValue: input.textValue } : {}),
        ...(input.checked !== undefined ? { checked: input.checked } : {}),
        ...(input.renderedPngBase64 !== undefined
          ? { renderedPngBase64: input.renderedPngBase64 }
          : {}),
      };

      deps.db
        .query(
          "UPDATE stamp_fields SET appearance_config_json = ?1 WHERE contract_id = ?2 AND document_version = ?3 AND field_id = ?4"
        )
        .run(
          JSON.stringify(nextCfg),
          contract.id,
          contract.current_version,
          input.fieldId
        );
    }

    stampsConfigSha256 = loadStampsConfigCanonical(deps.db, contract.id, contract.current_version).sha256;

    deps.db
      .query(
        "UPDATE contract_documents SET stamps_config_sha256 = ?1 WHERE contract_id = ?2 AND version = ?3"
      )
      .run(stampsConfigSha256, contract.id, contract.current_version);

    appendAuditEvent(deps.db, {
      tenantId: contract.tenant_id,
      actorId: invite.signerIdentityId,
      actorRole: "external_signer",
      eventType: "SIGNER_FIELDS_FINALIZED",
      objectType: "contract",
      objectId: contract.id,
      documentVersion: contract.current_version,
      metadata: {
        contractSignerId: invite.contractSignerId,
        fieldIds: opts.fields.map((f) => f.fieldId),
      },
    });
  });
  tx.immediate();

  return {
    updatedCount: opts.fields.length,
    stampsConfigSha256,
  };
}

export async function createInviteSignerWebAuthnRegOptions(
  deps: WorkflowDeps,
  inviteToken: string
) {
  const invite = lookupActiveInvite(deps.db, inviteToken);
  const identity = deps.db
    .query("SELECT display_name, email_normalized FROM signer_identities WHERE id = ?1")
    .get(invite.signerIdentityId) as {
    display_name: string;
    email_normalized: string | null;
  };
  if (!identity.email_normalized) throw new Error("SIGNER_EMAIL_REQUIRED");
  // One passkey per counterparty email; a lost one is replaced only after the issuer resets it.
  // A passkey whose ML-DSA key was never enrolled cannot sign, so a new registration replaces it.
  const active = listActiveSignerGroupCredentials(deps.db, invite.signerIdentityId);
  if (active.some((c) => c.mldsa65_public_key !== null)) {
    throw new Error("SIGNER_PASSKEY_ALREADY_REGISTERED");
  }
  const nowIso = new Date().toISOString();
  for (const c of active) {
    deps.db.query("UPDATE webauthn_credentials SET revoked_at = ?1 WHERE id = ?2 AND mldsa65_public_key IS NULL").run(nowIso, c.id);
  }

  return createWebAuthnRegistrationChallenge(deps.db, {
    flowType: "register_signer",
    rpName: deps.rpName,
    rpId: deps.rpId,
    expectedOrigin: deps.expectedOrigin,
    signerIdentityId: invite.signerIdentityId,
    userName: identity.email_normalized,
    userDisplayName: identity.display_name,
  });
}

/** Revokes every active passkey of the signer's email group (issuer-side recovery for a lost device). */
export function resetSignerPasskeys(
  deps: WorkflowDeps,
  opts: {
    tenantId: string;
    contractId: string;
    contractSignerId: string;
    actorId: string;
    actorRole: string;
    authMethod: string;
  }
): { revokedCredentialIds: string[] } {
  const signer = deps.db
    .query(
      `SELECT cs.signer_identity_id, si.email_normalized
       FROM contract_signers cs
       JOIN contracts c ON c.id = cs.contract_id
       JOIN signer_identities si ON si.id = cs.signer_identity_id
       WHERE cs.id = ?1 AND c.id = ?2 AND c.tenant_id = ?3`
    )
    .get(opts.contractSignerId, opts.contractId, opts.tenantId) as {
    signer_identity_id: string;
    email_normalized: string | null;
  } | null;
  if (!signer) throw new Error("SIGNER_NOT_FOUND");

  const nowIso = new Date().toISOString();
  let revokedCredentialIds: string[] = [];
  const tx = deps.db.transaction(() => {
    const creds = listActiveSignerGroupCredentials(deps.db, signer.signer_identity_id);
    revokedCredentialIds = creds.map((c) => c.credential_id);
    for (const c of creds) {
      deps.db.query("UPDATE webauthn_credentials SET revoked_at = ?1 WHERE id = ?2").run(nowIso, c.id);
    }
    appendAuditEvent(deps.db, {
      tenantId: opts.tenantId,
      actorId: opts.actorId,
      actorRole: opts.actorRole,
      authMethod: opts.authMethod,
      eventType: "SIGNER_PASSKEYS_RESET",
      objectType: "contract_signer",
      objectId: opts.contractSignerId,
      metadata: { email: signer.email_normalized, revokedCredentialIds },
    });
  });
  tx();
  return { revokedCredentialIds };
}

export async function verifyInviteSignerWebAuthnReg(
  deps: WorkflowDeps,
  opts: {
    inviteToken: string;
    challengeId: string;
    response: RegistrationResponseJSON;
  }
) {
  const invite = lookupActiveInvite(deps.db, opts.inviteToken);
  return verifyAndStoreWebAuthnRegistration(deps.db, {
    challengeId: opts.challengeId,
    flowType: "register_signer",
    response: opts.response,
  });
}

/** Asks the signer's only passkey for an assertion plus its PRF output, to enroll the derived ML-DSA-65 key. */
export async function createPqEnrollChallenge(
  deps: WorkflowDeps,
  inviteToken: string
): Promise<{ challengeId: string; options: PublicKeyCredentialRequestOptionsJSON }> {
  const invite = lookupActiveInvite(deps.db, inviteToken);
  const active = listActiveSignerGroupCredentials(deps.db, invite.signerIdentityId);
  if (active.length === 0) throw new Error("NO_WEBAUTHN_CREDENTIALS_REGISTERED");
  if (active.some((c) => c.mldsa65_public_key !== null)) throw new Error("PQ_KEY_ALREADY_ENROLLED");
  const ch = await createWebAuthnAuthenticationChallenge(deps.db, {
    flowType: "enroll_pq",
    rpId: deps.rpId,
    expectedOrigin: deps.expectedOrigin,
    signerIdentityId: invite.signerIdentityId,
  });
  return { challengeId: ch.challengeId, options: ch.options };
}

/** Stores the ML-DSA-65 public key after checking the passkey assertion and an ML-DSA signature over its challenge. */
export async function verifyPqEnroll(
  deps: WorkflowDeps,
  opts: {
    inviteToken: string;
    challengeId: string;
    webauthnResponse: AuthenticationResponseJSON;
    mldsa65PublicKeyB64: string;
    mldsa65SignatureB64: string;
  }
): Promise<{ signerKeyFingerprint: string }> {
  const invite = lookupActiveInvite(deps.db, opts.inviteToken);
  const ext = opts.webauthnResponse.clientExtensionResults as { prf?: { results?: unknown } } | undefined;
  if (ext?.prf?.results !== undefined) throw new Error("PRF_OUTPUT_MUST_NOT_BE_SENT");

  const summary = await verifyWebAuthnAssertion(deps.db, {
    challengeId: opts.challengeId,
    flowType: "enroll_pq",
    response: opts.webauthnResponse,
  });
  if (summary.signerIdentityId !== invite.signerIdentityId) throw new Error("WEBAUTHN_CREDENTIAL_OWNER_MISMATCH");
  const cred = listActiveSignerGroupCredentials(deps.db, invite.signerIdentityId).find(
    (c) => c.credential_id === summary.credentialId
  );
  if (!cred) throw new Error("WEBAUTHN_CREDENTIAL_OWNER_MISMATCH");

  const publicKey = new Uint8Array(Buffer.from(opts.mldsa65PublicKeyB64, "base64"));
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_BYTES) throw new Error("PQ_PUBLIC_KEY_INVALID");
  const signature = new Uint8Array(Buffer.from(opts.mldsa65SignatureB64, "base64"));
  const challengeBytes = new Uint8Array(Buffer.from(summary.challenge, "base64url"));
  if (!verifyMlDsa65(signature, challengeBytes, publicKey, PQ_CONTEXTS.PQ_ENROLL)) {
    throw new Error("PQ_ENROLL_SIGNATURE_INVALID");
  }

  const fingerprint = signerKeyFingerprint(new Uint8Array(cred.public_key), publicKey);
  const contract = deps.db
    .query("SELECT tenant_id FROM contracts WHERE id = ?1")
    .get(invite.contractId) as { tenant_id: string };
  deps.db.transaction(() => {
    const res = deps.db
      .query(
        "UPDATE webauthn_credentials SET mldsa65_public_key = ?1 WHERE id = ?2 AND revoked_at IS NULL AND mldsa65_public_key IS NULL"
      )
      .run(publicKey, cred.id);
    if (res.changes !== 1) throw new Error("PQ_KEY_ALREADY_ENROLLED");
    appendAuditEvent(deps.db, {
      tenantId: contract.tenant_id,
      actorId: invite.signerIdentityId,
      actorRole: "external_signer",
      authMethod: "webauthn_passkey",
      eventType: "SIGNER_PQ_KEY_ENROLLED",
      objectType: "contract_signer",
      objectId: invite.contractSignerId,
      metadata: { credentialId: summary.credentialId, signerKeyFingerprint: fingerprint },
    });
  })();
  return { signerKeyFingerprint: fingerprint };
}

export interface SigningIntentParty {
  sequence: number;
  displayName: string;
  organizationName: string;
  email: string;
  chat: ChatContact | null;
}

export interface SigningIntentV3 {
  protocol: "contract-sign-intent-v3";
  envelopeId: string;
  contractTitle: string;
  documentVersion: number;
  documentSha256: string;
  stampsConfigSha256: string;
  issuer: {
    organizationName: string;
    userDisplayName: string;
    email: string;
    chat: ChatContact | null;
  };
  /** keyFingerprint: signerKeyFingerprint of the passkey and the ML-DSA-65 key that sign this intent. */
  signer: SigningIntentParty & { signerId: string; keyFingerprint: string };
  otherSigners: SigningIntentParty[];
  counterpartyName: string;
  action: "APPROVE_AND_SIGN";
  rpId: string;
  nonce: string;
  expiresAt: string;
}

function chatOrNull(service: string | null, id: string | null): ChatContact | null {
  return service && id ? { service, id } : null;
}

/** Builds the v3 intent the signer's passkey and ML-DSA-65 key sign over. Every party must have an email. */
export function buildSigningIntentV3(
  db: Database,
  opts: {
    contractId: string;
    contractSignerId: string;
    rpId: string;
    nonce: string;
    expiresAt: string;
    stampsConfigSha256: string;
    signerKeyFingerprint: string;
  }
): SigningIntentV3 {
  const contract = db
    .query(
      `SELECT c.title, c.counterparty_name, c.current_version, c.sender_chat_service, c.sender_chat_id,
              t.name AS tenant_name, u.display_name AS creator_name, u.email_normalized AS creator_email,
              cd.frozen_pdf_sha256
       FROM contracts c
       JOIN tenants t ON t.id = c.tenant_id
       LEFT JOIN users u ON u.id = c.created_by_user_id
       LEFT JOIN contract_documents cd ON cd.contract_id = c.id AND cd.version = c.current_version
       WHERE c.id = ?1`
    )
    .get(opts.contractId) as {
    title: string;
    counterparty_name: string;
    current_version: number;
    sender_chat_service: string | null;
    sender_chat_id: string | null;
    tenant_name: string;
    creator_name: string | null;
    creator_email: string | null;
    frozen_pdf_sha256: string | null;
  } | null;
  if (!contract) throw new Error("CONTRACT_NOT_FOUND");
  if (!contract.frozen_pdf_sha256) throw new Error("CONTRACT_NOT_FROZEN");
  if (!contract.creator_email) throw new Error("CREATOR_EMAIL_REQUIRED");

  const signerRows = db
    .query(
      `SELECT cs.id, cs.sequence, cs.declared_name, cs.declared_organization,
              si.display_name, si.organization_name, si.email_normalized, si.chat_service, si.chat_id
       FROM contract_signers cs JOIN signer_identities si ON si.id = cs.signer_identity_id
       WHERE cs.contract_id = ?1 ORDER BY cs.sequence ASC`
    )
    .all(opts.contractId) as Array<{
    id: string;
    sequence: number;
    declared_name: string | null;
    declared_organization: string | null;
    display_name: string;
    organization_name: string;
    email_normalized: string | null;
    chat_service: string | null;
    chat_id: string | null;
  }>;

  const toParty = (r: (typeof signerRows)[number]): SigningIntentParty => {
    if (!r.email_normalized) throw new Error("SIGNER_EMAIL_REQUIRED");
    return {
      sequence: r.sequence,
      displayName: r.declared_name || r.display_name,
      organizationName: r.declared_organization || r.organization_name,
      email: r.email_normalized,
      chat: chatOrNull(r.chat_service, r.chat_id),
    };
  };

  const self = signerRows.find((r) => r.id === opts.contractSignerId);
  if (!self) throw new Error("SIGNER_NOT_FOUND");

  return {
    protocol: "contract-sign-intent-v3",
    envelopeId: opts.contractId,
    contractTitle: contract.title,
    documentVersion: contract.current_version,
    documentSha256: contract.frozen_pdf_sha256,
    stampsConfigSha256: opts.stampsConfigSha256,
    issuer: {
      organizationName: contract.tenant_name,
      userDisplayName: contract.creator_name ?? "",
      email: contract.creator_email,
      chat: chatOrNull(contract.sender_chat_service, contract.sender_chat_id),
    },
    signer: { signerId: self.id, ...toParty(self), keyFingerprint: opts.signerKeyFingerprint },
    otherSigners: signerRows.filter((r) => r.id !== self.id).map(toParty),
    counterpartyName: contract.counterparty_name,
    action: "APPROVE_AND_SIGN",
    rpId: opts.rpId,
    nonce: opts.nonce,
    expiresAt: opts.expiresAt,
  };
}

export async function createSigningIntentChallenge(
  deps: WorkflowDeps,
  opts: { inviteToken: string }
) {
  const invite = lookupActiveInvite(deps.db, opts.inviteToken);
  const signerState = deps.db
    .query("SELECT signer_status FROM contract_signers WHERE id = ?1")
    .get(invite.contractSignerId) as { signer_status: SignerStatus } | null;
  // A confirmed intent stays usable for /complete; a new one would prompt for the passkey and then fail.
  if (signerState?.signer_status === "INTENT_CONFIRMED") throw new Error("SIGNER_INTENT_ALREADY_CONFIRMED");
  const contract = deps.db
    .query("SELECT current_version FROM contracts WHERE id = ?1")
    .get(invite.contractId) as { current_version: number };

  const doc = deps.db
    .query(
      "SELECT is_frozen, frozen_pdf_sha256 FROM contract_documents WHERE contract_id = ?1 AND version = ?2"
    )
    .get(invite.contractId, contract.current_version) as {
    is_frozen: number;
    frozen_pdf_sha256: string | null;
  } | null;
  if (!doc || doc.is_frozen !== 1 || !doc.frozen_pdf_sha256) {
    throw new Error("CONTRACT_NOT_FROZEN");
  }

  // The signer's group holds one active passkey; it must carry an enrolled ML-DSA-65 key.
  const cred = listActiveSignerGroupCredentials(deps.db, invite.signerIdentityId).find(
    (c) => c.mldsa65_public_key !== null
  );
  if (!cred?.mldsa65_public_key) throw new Error("SIGNER_PQ_KEY_NOT_ENROLLED");
  const pqPublicKey = new Uint8Array(cred.mldsa65_public_key);

  const stamps = loadStampsConfigCanonical(deps.db, invite.contractId, contract.current_version);
  const nowMs = Date.now();
  const expiresAt = new Date(nowMs + APP_PROTOCOL_CONSTANTS.CHALLENGE_TTL_MS).toISOString();
  const intentId = uuidv7();
  const intentObj = buildSigningIntentV3(deps.db, {
    contractId: invite.contractId,
    contractSignerId: invite.contractSignerId,
    rpId: deps.rpId,
    nonce: randomTokenBase64Url(16),
    expiresAt,
    stampsConfigSha256: stamps.sha256,
    signerKeyFingerprint: signerKeyFingerprint(new Uint8Array(cred.public_key), pqPublicKey),
  });
  const canonicalIntentJson = canonicalizeJcs(intentObj);
  const canonicalIntentHash = sha256Hex(canonicalIntentJson);

  const webauthnData = await createWebAuthnAuthenticationChallenge(deps.db, {
    flowType: "sign_intent",
    rpId: deps.rpId,
    expectedOrigin: deps.expectedOrigin,
    signerIdentityId: invite.signerIdentityId,
    intentId,
    challenge: new Uint8Array(Buffer.from(canonicalIntentHash, "hex")),
    nowMs,
  });

  // Only the newest intent can be confirmed; drop older snapshots so repeated attempts do not pile up.
  deps.db
    .query(
      "UPDATE signature_intents SET stamps_config_canonical_json = NULL WHERE contract_signer_id = ?1 AND confirmed_at IS NULL"
    )
    .run(invite.contractSignerId);
  deps.db
    .query(
      `INSERT INTO signature_intents (
        id, contract_signer_id, document_version, document_sha256, stamps_config_sha256,
        canonical_intent_json, canonical_intent_hash, webauthn_challenge_hash,
        auth_method, auth_result_json, expires_at, created_at, stamps_config_canonical_json
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'webauthn', '{}', ?9, ?10, ?11)`
    )
    .run(
      intentId,
      invite.contractSignerId,
      contract.current_version,
      doc.frozen_pdf_sha256,
      stamps.sha256,
      canonicalIntentJson,
      canonicalIntentHash,
      webauthnData.challengeHash,
      expiresAt,
      new Date(nowMs).toISOString(),
      stamps.canonicalJson
    );

  return {
    intentId,
    canonicalIntentHash,
    intentPayload: intentObj,
    /** Lets the browser check that the passkey it used derives the enrolled ML-DSA key. */
    pqPublicKeySha256: sha256Hex(pqPublicKey),
    expiresAt,
    webauthn: { challengeId: webauthnData.challengeId, options: webauthnData.options },
  };
}

export async function confirmSigningIntent(
  deps: WorkflowDeps,
  opts: {
    inviteToken: string;
    intentId: string;
    webauthnChallengeId: string;
    webauthnResponse: AuthenticationResponseJSON;
    /** ML-DSA-65 signature (base64) over the 32-byte canonical intent hash, context warin-signer-consent-v1. */
    mldsa65SignatureB64: string;
    nowMs?: number;
  }
): Promise<{ intentId: string; confirmedAt: string }> {
  const nowMs = opts.nowMs ?? Date.now();
  const invite = lookupActiveInvite(deps.db, opts.inviteToken, nowMs);

  const ext = opts.webauthnResponse.clientExtensionResults as { prf?: { results?: unknown } } | undefined;
  if (ext?.prf?.results !== undefined) throw new Error("PRF_OUTPUT_MUST_NOT_BE_SENT");

  const intentRow = deps.db
    .query("SELECT * FROM signature_intents WHERE id = ?1 AND contract_signer_id = ?2")
    .get(opts.intentId, invite.contractSignerId) as {
    id: string;
    canonical_intent_json: string;
    canonical_intent_hash: string;
    document_version: number;
    document_sha256: string;
    stamps_config_sha256: string;
    stamps_config_canonical_json: string | null;
    confirmed_at: string | null;
    consumed_at: string | null;
    expires_at: string;
  } | null;

  if (!intentRow) throw new Error("INTENT_NOT_FOUND");
  if (intentRow.confirmed_at !== null || intentRow.consumed_at !== null) {
    throw new Error("INTENT_ALREADY_CONFIRMED_OR_CONSUMED");
  }
  if (intentRow.stamps_config_canonical_json === null) throw new Error("INTENT_SUPERSEDED");
  if (nowMs > Date.parse(intentRow.expires_at)) {
    throw new Error("INTENT_EXPIRED");
  }

  const contract = deps.db
    .query("SELECT tenant_id, current_version FROM contracts WHERE id = ?1")
    .get(invite.contractId) as { tenant_id: string; current_version: number };
  const doc = deps.db
    .query("SELECT frozen_pdf_sha256 FROM contract_documents WHERE contract_id = ?1 AND version = ?2")
    .get(invite.contractId, contract.current_version) as { frozen_pdf_sha256: string | null };
  const currentStamps = loadStampsConfigCanonical(deps.db, invite.contractId, contract.current_version);

  if (
    contract.current_version !== intentRow.document_version ||
    doc.frozen_pdf_sha256 !== intentRow.document_sha256 ||
    currentStamps.sha256 !== intentRow.stamps_config_sha256
  ) {
    throw new Error("DOCUMENT_CHANGED_AFTER_INTENT_ISSUED");
  }

  const summary = await verifyWebAuthnAssertion(deps.db, {
    challengeId: opts.webauthnChallengeId,
    flowType: "sign_intent",
    response: opts.webauthnResponse,
    nowMs,
  });
  if (summary.intentId !== intentRow.id) {
    throw new Error("CHALLENGE_INTENT_BINDING_MISMATCH");
  }

  const cred = listActiveSignerGroupCredentials(deps.db, invite.signerIdentityId).find(
    (c) => c.credential_id === summary.credentialId
  );
  if (!cred?.mldsa65_public_key) throw new Error("SIGNER_PQ_KEY_NOT_ENROLLED");
  const pqPublicKey = new Uint8Array(cred.mldsa65_public_key);
  const mldsa65Signature = new Uint8Array(Buffer.from(opts.mldsa65SignatureB64, "base64"));
  const intentHashBytes = new Uint8Array(Buffer.from(intentRow.canonical_intent_hash, "hex"));
  if (!verifyMlDsa65(mldsa65Signature, intentHashBytes, pqPublicKey, PQ_CONTEXTS.SIGNER_CONSENT)) {
    throw new Error("PQ_SIGNATURE_INVALID");
  }
  const keyFingerprint = signerKeyFingerprint(new Uint8Array(cred.public_key), pqPublicKey);
  const intentPayload = JSON.parse(intentRow.canonical_intent_json) as SigningIntentV3;
  if (intentPayload.signer.keyFingerprint !== keyFingerprint) {
    throw new Error("SIGNER_KEY_CHANGED_AFTER_INTENT_ISSUED");
  }

  const authMethod = "webauthn";
  const authResultSummary: Record<string, unknown> = {
    method: authMethod,
    credentialId: summary.credentialId,
    userVerified: summary.userVerified,
    rpId: summary.expectedRpId,
    origin: summary.expectedOrigin,
    challengeHash: summary.challengeHash,
    counterAnomalyWarning: summary.counterAnomalyWarning,
    signerKeyFingerprint: keyFingerprint,
  };

  const confirmedAt = new Date(nowMs).toISOString();
  const pqcKey = getActivePqcKeyMeta(deps.db);
  let authAuditEv!: StoredAuditEvent;
  let intentAuditEv!: StoredAuditEvent;

  const tx = deps.db.transaction(() => {
    const upd = deps.db
      .query(
        `UPDATE signature_intents SET auth_method = ?1, auth_result_json = ?2, confirmed_at = ?3,
           webauthn_credential_id = ?4, webauthn_client_data_json = ?5, webauthn_authenticator_data = ?6,
           webauthn_signature = ?7, webauthn_user_handle = ?8, mldsa65_signature = ?10
         WHERE id = ?9 AND confirmed_at IS NULL`
      )
      .run(
        authMethod,
        JSON.stringify(authResultSummary),
        confirmedAt,
        summary.credentialId,
        summary.rawClientDataJson,
        summary.rawAuthenticatorData,
        summary.rawSignature,
        summary.userHandle,
        intentRow.id,
        mldsa65Signature
      );
    if (upd.changes !== 1) throw new Error("INTENT_ALREADY_CONFIRMED");

    const signer = deps.db
      .query("SELECT signer_status FROM contract_signers WHERE id = ?1")
      .get(invite.contractSignerId) as { signer_status: SignerStatus };
    assertSignerTransition(signer.signer_status, "INTENT_CONFIRMED");

    deps.db
      .query("UPDATE contract_signers SET signer_status = 'INTENT_CONFIRMED', intent_document_sha256 = ?1 WHERE id = ?2")
      .run(intentRow.document_sha256, invite.contractSignerId);

    authAuditEv = appendAuditEvent(deps.db, {
      tenantId: contract.tenant_id,
      actorId: invite.signerIdentityId,
      actorRole: "external_signer",
      authMethod,
      eventType: "SIGNER_AUTHENTICATED",
      objectType: "contract_signer",
      objectId: invite.contractSignerId,
      documentVersion: contract.current_version,
      documentSha256: intentRow.document_sha256,
      intentEventId: intentRow.id,
      metadata: authResultSummary,
    });

    intentAuditEv = appendAuditEvent(deps.db, {
      tenantId: contract.tenant_id,
      actorId: invite.signerIdentityId,
      actorRole: "external_signer",
      authMethod,
      eventType: "SIGNING_INTENT_CONFIRMED",
      objectType: "signature_intent",
      objectId: intentRow.id,
      documentVersion: contract.current_version,
      documentSha256: intentRow.document_sha256,
      intentEventId: intentRow.id,
    });
  });
  tx();

  await createAndSignStageAttestation(deps.db, deps.signerClient, {
    auditEvent: authAuditEv,
    contractId: invite.contractId,
    documentVersion: contract.current_version,
    documentSha256: intentRow.document_sha256,
    signerId: invite.contractSignerId,
    action: "SIGNER_AUTHENTICATED",
    result: authMethod,
    signingKeyId: pqcKey.id,
    signingKeyVersion: pqcKey.key_version,
  });

  await createAndSignStageAttestation(deps.db, deps.signerClient, {
    auditEvent: intentAuditEv,
    contractId: invite.contractId,
    documentVersion: contract.current_version,
    documentSha256: intentRow.document_sha256,
    signerId: invite.contractSignerId,
    action: "SIGNING_INTENT_CONFIRMED",
    result: "confirmed",
    signingKeyId: pqcKey.id,
    signingKeyVersion: pqcKey.key_version,
  });

  return { intentId: intentRow.id, confirmedAt };
}

/**
 * Executes server-side PAdES signing via the isolated Signer Worker.
 * Idempotent per intentId; when all signers complete, seals Completion Certificate & Evidence Package.
 */
export async function completeSignerSignature(
  deps: WorkflowDeps,
  opts: {
    inviteToken: string;
    intentId: string;
  }
): Promise<{
  signedPdfSha256: string;
  contractCompleted: boolean;
  evidencePackageId?: string;
}> {
  // Check if this intent already completed a signature operation (idempotent retry)
  const existingIntent = deps.db
    .query("SELECT * FROM signature_intents WHERE id = ?1")
    .get(opts.intentId) as {
    id: string;
    contract_signer_id: string;
    document_version: number;
    document_sha256: string;
    stamps_config_canonical_json: string | null;
    confirmed_at: string | null;
    consumed_at: string | null;
  } | null;

  if (!existingIntent) throw new Error("INTENT_NOT_FOUND");
  if (!existingIntent.confirmed_at) throw new Error("INTENT_NOT_CONFIRMED");

  const existingOp = deps.db
    .query("SELECT * FROM signing_operations WHERE intent_event_id = ?1 AND operation_type = 'sign-pades'")
    .get(existingIntent.id) as {
    operation_id: string;
    contract_id: string;
    status: string;
    result_sha256: string | null;
  } | null;

  if (existingOp && existingOp.status === "COMPLETED" && existingOp.result_sha256) {
    const pkg = deps.db
      .query("SELECT id FROM evidence_packages WHERE contract_id = ?1 AND document_version = ?2")
      .get(existingOp.contract_id, existingIntent.document_version) as { id: string } | null;
    return {
      signedPdfSha256: existingOp.result_sha256,
      contractCompleted: pkg !== null,
      ...(pkg ? { evidencePackageId: pkg.id } : {}),
    };
  }

  const invite = lookupActiveInvite(deps.db, opts.inviteToken);
  if (invite.contractSignerId !== existingIntent.contract_signer_id) {
    throw new Error("INVITE_INTENT_SIGNER_MISMATCH");
  }

  const contract = deps.db
    .query("SELECT * FROM contracts WHERE id = ?1")
    .get(invite.contractId) as {
    id: string;
    tenant_id: string;
    status: ContractStatus;
    current_version: number;
    created_by_user_id: string;
  };

  const signerRow = deps.db
    .query(
      `SELECT cs.*, si.display_name, si.email_normalized
       FROM contract_signers cs JOIN signer_identities si ON si.id = cs.signer_identity_id
       WHERE cs.id = ?1`
    )
    .get(invite.contractSignerId) as {
    id: string;
    sequence: number;
    signer_status: SignerStatus;
    declared_name: string | null;
    display_name: string;
    email_normalized: string | null;
  };

  const docRow = deps.db
    .query("SELECT * FROM contract_documents WHERE contract_id = ?1 AND version = ?2")
    .get(contract.id, contract.current_version) as {
    storage_key: string;
    wrapped_dek_json: string;
    sha256: string;
    frozen_pdf_sha256: string;
    frozen_storage_key: string;
    frozen_wrapped_dek_json: string;
    encryption_key_version: number;
  };

  if (docRow.frozen_pdf_sha256 !== existingIntent.document_sha256) {
    throw new Error("DOCUMENT_HASH_CHANGED");
  }

  const padesKey = getActivePadesKeyMeta(deps.db);
  const pqcKey = getActivePqcKeyMeta(deps.db);
  const operationId = existingOp?.operation_id ?? `pades-${existingIntent.id}`;
  const nowIso = new Date().toISOString();

  let alreadyCompletedResult: {
    signedPdfSha256: string;
    contractCompleted: boolean;
    evidencePackageId?: string;
  } | null = null;
  let hasExistingSignatures = false;
  let nextRevision = 1;
  let inputPdfBytes!: Uint8Array;
  let inputPdfSha256 = "";

  // Atomically validate sequence order, acquire SERVER_SIGNING contract lock,
  // snapshot the latest PDF revision, consume intent, and authorize operation.
  const preTx = deps.db.transaction(() => {
    const opRow = deps.db
      .query(
        "SELECT operation_id, status, result_sha256 FROM signing_operations WHERE intent_event_id = ?1 AND operation_type = 'sign-pades'"
      )
      .get(existingIntent.id) as {
      operation_id: string;
      status: string;
      result_sha256: string | null;
    } | null;

    if (opRow && opRow.status === "COMPLETED" && opRow.result_sha256) {
      const pkg = deps.db
        .query("SELECT id FROM evidence_packages WHERE contract_id = ?1 AND document_version = ?2")
        .get(contract.id, existingIntent.document_version) as { id: string } | null;
      alreadyCompletedResult = {
        signedPdfSha256: opRow.result_sha256,
        contractCompleted: pkg !== null,
        ...(pkg ? { evidencePackageId: pkg.id } : {}),
      };
      return;
    }

    if (opRow && opRow.status === "PENDING") {
      throw new Error("SIGNING_OPERATION_IN_PROGRESS_CONFLICT");
    }

    const currentContract = deps.db
      .query("SELECT status FROM contracts WHERE id = ?1")
      .get(contract.id) as { status: ContractStatus };

    if (currentContract.status === "SERVER_SIGNING") {
      throw new Error("CONTRACT_SIGNING_IN_PROGRESS_CONFLICT");
    }
    if (
      currentContract.status !== "READY_FOR_SIGNATURE" &&
      currentContract.status !== "SIGNER_REVIEWED" &&
      currentContract.status !== "INTENT_CONFIRMED"
    ) {
      throw new Error(`INVALID_CONTRACT_TRANSITION: ${currentContract.status} -> SERVER_SIGNING`);
    }

    const priorPending = (
      deps.db
        .query(
          "SELECT COUNT(*) AS cnt FROM contract_signers WHERE contract_id = ?1 AND sequence < ?2 AND signer_status != 'SIGNED'"
        )
        .get(contract.id, signerRow.sequence) as { cnt: number }
    ).cnt;
    if (priorPending > 0) {
      throw new Error("PRIOR_SIGNER_NOT_COMPLETED_CONFLICT");
    }

    const lockRes = deps.db
      .query(
        "UPDATE contracts SET status = 'SERVER_SIGNING', updated_at = ?1 WHERE id = ?2 AND status IN ('READY_FOR_SIGNATURE', 'SIGNER_REVIEWED', 'INTENT_CONFIRMED')"
      )
      .run(nowIso, contract.id);
    if (lockRes.changes !== 1) {
      throw new Error("CONTRACT_SIGNING_IN_PROGRESS_CONFLICT");
    }

    // Pick input PDF inside IMMEDIATE lock: latest signed revision if previous signer signed, else frozen draft
    const prevSigs = deps.db
      .query(
        "SELECT * FROM pdf_signatures WHERE contract_id = ?1 AND document_version = ?2 ORDER BY pdf_revision DESC LIMIT 1"
      )
      .all(contract.id, contract.current_version) as Array<{
      pdf_revision: number;
      signed_pdf_sha256: string;
      signed_pdf_storage_key: string;
      signed_pdf_wrapped_dek_json: string;
    }>;

    hasExistingSignatures = prevSigs.length > 0;
    nextRevision = hasExistingSignatures ? prevSigs[0]!.pdf_revision + 1 : 1;
    inputPdfBytes = hasExistingSignatures
      ? deps.blobStore.getBlob(
          prevSigs[0]!.signed_pdf_storage_key,
          prevSigs[0]!.signed_pdf_wrapped_dek_json,
          {
            tenantId: contract.tenant_id,
            objectId: contract.id,
            version: contract.current_version,
            contentType: "application/pdf",
          },
          prevSigs[0]!.signed_pdf_sha256
        )
      : deps.blobStore.getBlob(
          docRow.frozen_storage_key,
          docRow.frozen_wrapped_dek_json,
          {
            tenantId: contract.tenant_id,
            objectId: contract.id,
            version: contract.current_version,
            contentType: "application/pdf-frozen",
          },
          docRow.frozen_pdf_sha256,
          docRow.encryption_key_version
        );
    inputPdfSha256 = sha256Hex(inputPdfBytes);

    const consumeRes = deps.db
      .query("UPDATE signature_intents SET consumed_at = ?1 WHERE id = ?2 AND consumed_at IS NULL")
      .run(nowIso, existingIntent.id);
    if (consumeRes.changes !== 1 && !opRow) {
      throw new Error("INTENT_ALREADY_CONSUMED");
    }

    if (!opRow) {
      deps.db
        .query(
          `INSERT INTO signing_operations (
            operation_id, contract_id, document_version, signer_id, intent_event_id,
            operation_type, requested_document_sha256, key_id, key_version, status, requested_at
          ) VALUES (?1, ?2, ?3, ?4, ?5, 'sign-pades', ?6, ?7, ?8, 'PENDING', ?9)`
        )
        .run(
          operationId,
          contract.id,
          contract.current_version,
          signerRow.id,
          existingIntent.id,
          inputPdfSha256,
          padesKey.id,
          padesKey.key_version,
          nowIso
        );
    } else {
      deps.db
        .query(
          `UPDATE signing_operations
           SET status = 'PENDING', failure_code = NULL, requested_document_sha256 = ?1, requested_at = ?2
           WHERE operation_id = ?3`
        )
        .run(inputPdfSha256, nowIso, operationId);
    }

    appendAuditEvent(deps.db, {
      tenantId: contract.tenant_id,
      actorId: invite.signerIdentityId,
      actorRole: "external_signer",
      eventType: "SIGNATURE_OPERATION_AUTHORIZED",
      objectType: "signing_operation",
      objectId: operationId,
      documentVersion: contract.current_version,
      documentSha256: inputPdfSha256,
      intentEventId: existingIntent.id,
    });
  });
  preTx.immediate();

  if (alreadyCompletedResult) {
    return alreadyCompletedResult;
  }

  let verifiedOutSha = "";
  let serverSigEv!: StoredAuditEvent;
  let signerAcceptedEv!: StoredAuditEvent;
  let allCompletedEv: StoredAuditEvent | null = null;
  let allSigned = false;

  try {
    // Render exactly what the signer consented to, not the live stamp_fields rows.
    if (!existingIntent.stamps_config_canonical_json) throw new Error("INTENT_STAMPS_SNAPSHOT_MISSING");
    const signerStampFields = (
      JSON.parse(existingIntent.stamps_config_canonical_json) as StampFieldRecord[]
    ).filter((f) => f.signerId === signerRow.id);

    if (!hasExistingSignatures) {
      if (signerStampFields.length > 0) {
        const rawPdf = deps.blobStore.getBlob(
          docRow.storage_key,
          docRow.wrapped_dek_json,
          {
            tenantId: contract.tenant_id,
            objectId: contract.id,
            version: contract.current_version,
            contentType: "application/pdf",
          },
          docRow.sha256,
          docRow.encryption_key_version
        );
        const preparedWithStamps = await renderPreparedContractPdf({
          sourcePdfBytes: rawPdf,
          stampFields: signerStampFields,
          firstSignatureMeta: {
            reason: `Agreed by ${signerRow.declared_name ?? signerRow.display_name} (${existingIntent.id})`,
            location: "Japan",
            contactInfo: signerRow.email_normalized ?? "witness-signer",
            signerName: "Self-Hosted Witness Signer",
            signingTime: new Date(nowIso),
          },
        });
        inputPdfBytes = new Uint8Array(preparedWithStamps);
        inputPdfSha256 = sha256Hex(inputPdfBytes);
        deps.db
          .query("UPDATE signing_operations SET requested_document_sha256 = ?1 WHERE operation_id = ?2")
          .run(inputPdfSha256, operationId);
      }
    } else if (signerStampFields.length > 0) {
      const pdfDoc = await PDFDocument.load(inputPdfBytes);
      const pages = pdfDoc.getPages();
      const visualStamps: IncrementalVisualStamp[] = [];
      for (const field of signerStampFields) {
        const pngB64 =
          field.appearanceConfig.renderedPngBase64 ?? field.appearanceConfig.pngBase64;
        if (!pngB64) continue;
        const page = pages[field.pageIndex];
        if (!page) throw new Error(`INVALID_PAGE_INDEX: ${field.pageIndex}`);
        const rotAngle = page.getRotation().angle;
        if (rotAngle !== 0 && rotAngle !== 90 && rotAngle !== 180 && rotAngle !== 270) {
          throw new Error(`UNSUPPORTED_PAGE_ROTATION: ${rotAngle}`);
        }
        const rect = normalizedToPdfRect(
          {
            xNorm: field.xNorm,
            yNorm: field.yNorm,
            widthNorm: field.widthNorm,
            heightNorm: field.heightNorm,
            rotationDeg: field.rotationDeg,
          },
          {
            mediaBox: page.getMediaBox(),
            cropBox: page.getCropBox(),
            rotation: rotAngle,
          }
        );
        visualStamps.push({
          pageIndex: field.pageIndex,
          rect: [rect.x, rect.y, rect.x + rect.width, rect.y + rect.height],
          pngBytes: Buffer.from(pngB64, "base64"),
        });
      }
      if (visualStamps.length > 0) {
        const stampedBuf = appendVisualStampsIncremental(
          Buffer.from(inputPdfBytes),
          visualStamps
        );
        inputPdfBytes = new Uint8Array(stampedBuf);
        inputPdfSha256 = sha256Hex(inputPdfBytes);
        deps.db
          .query("UPDATE signing_operations SET requested_document_sha256 = ?1 WHERE operation_id = ?2")
          .run(inputPdfSha256, operationId);
      }
    }

    // Call isolated Signer Worker
    const workerResp = await deps.signerClient.send({
      op: "sign-pades",
      protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
      operationId,
      requestNonce: randomTokenBase64Url(16),
      contractId: contract.id,
      documentVersion: contract.current_version,
      documentSha256: inputPdfSha256,
      signerId: signerRow.id,
      action: "APPROVE_AND_SIGN",
      intentEventId: existingIntent.id,
      keyId: padesKey.id,
      keyVersion: padesKey.key_version,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      payloadLength: inputPdfBytes.length,
      payloadBase64: Buffer.from(inputPdfBytes).toString("base64"),
      signatureMeta: {
        fieldName: `Signature${nextRevision}`,
        reason: `Agreed by ${signerRow.declared_name ?? signerRow.display_name} (${existingIntent.id})`,
        location: "Japan",
        contactInfo: signerRow.email_normalized ?? "witness-signer",
        signerName: "Self-Hosted Witness Signer",
        signingTimeIso: nowIso,
        hasExistingSignatures,
      },
    });

    if (!workerResp.ok || workerResp.op !== "sign-pades") {
      const failureCode = workerResp.ok ? "BAD_OP" : workerResp.errorCode;
      deps.db
        .query("UPDATE signing_operations SET status = 'FAILED', failure_code = ?1 WHERE operation_id = ?2")
        .run(failureCode, operationId);
      throw new Error(
        `PADES_SIGN_FAILED: ${workerResp.ok ? "bad op" : workerResp.message}`
      );
    }

    const signedPdfBytes = new Uint8Array(Buffer.from(workerResp.signedPdfBase64, "base64"));
    verifiedOutSha = sha256Hex(signedPdfBytes);
    if (verifiedOutSha !== workerResp.signedPdfSha256) {
      throw new Error("WORKER_SIGNED_PDF_SHA_MISMATCH");
    }

    const signedBlob = deps.blobStore.putBlob(signedPdfBytes, {
      tenantId: contract.tenant_id,
      objectId: contract.id,
      version: contract.current_version,
      contentType: "application/pdf",
    });

    const completedAt = new Date().toISOString();
    const postTx = deps.db.transaction(() => {
      deps.db
        .query(
          "UPDATE signing_operations SET status = 'COMPLETED', result_sha256 = ?1, completed_at = ?2 WHERE operation_id = ?3"
        )
        .run(verifiedOutSha, completedAt, operationId);

      deps.db
        .query(
          `INSERT INTO pdf_signatures (
            id, contract_id, document_version, contract_signer_id, signature_operation_id,
            signature_type, algorithm, certificate_fingerprint, pdf_revision, byte_range_json,
            signed_pdf_sha256, signed_pdf_storage_key, signed_pdf_wrapped_dek_json,
            validation_status, created_at
          ) VALUES (?1, ?2, ?3, ?4, ?5, 'pades-b-b', 'RSA-3072', ?6, ?7, ?8, ?9, ?10, ?11, 'valid', ?12)`
        )
        .run(
          uuidv7(),
          contract.id,
          contract.current_version,
          signerRow.id,
          operationId,
          workerResp.certificateFingerprint,
          nextRevision,
          JSON.stringify(workerResp.byteRange),
          verifiedOutSha,
          signedBlob.storageKey,
          signedBlob.wrappedDekJson,
          completedAt
        );

      markInviteUsed(deps.db, invite.inviteId);
      deps.db
        .query("UPDATE contract_signers SET signer_status = 'SIGNED', signed_at = ?1 WHERE id = ?2")
        .run(completedAt, signerRow.id);

      serverSigEv = appendAuditEvent(deps.db, {
        tenantId: contract.tenant_id,
        actorId: invite.signerIdentityId,
        actorRole: "external_signer",
        eventType: "SERVER_SIGNATURE_CREATED",
        objectType: "signing_operation",
        objectId: operationId,
        documentVersion: contract.current_version,
        documentSha256: verifiedOutSha,
        intentEventId: existingIntent.id,
        metadata: {
          pdfRevision: nextRevision,
          byteRange: workerResp.byteRange,
          certificateFingerprint: workerResp.certificateFingerprint,
        },
      });

      signerAcceptedEv = appendAuditEvent(deps.db, {
        tenantId: contract.tenant_id,
        actorId: invite.signerIdentityId,
        actorRole: "external_signer",
        eventType: "SIGNER_ACCEPTED",
        objectType: "contract_signer",
        objectId: signerRow.id,
        documentVersion: contract.current_version,
        documentSha256: verifiedOutSha,
        intentEventId: existingIntent.id,
      });

      const remaining = (
        deps.db
          .query("SELECT COUNT(*) AS cnt FROM contract_signers WHERE contract_id = ?1 AND signer_status != 'SIGNED'")
          .get(contract.id) as { cnt: number }
      ).cnt;

      if (remaining === 0) {
        allSigned = true;
        deps.db
          .query("UPDATE contracts SET status = 'SIGNED', completed_at = ?1, updated_at = ?1 WHERE id = ?2")
          .run(completedAt, contract.id);

        allCompletedEv = appendAuditEvent(deps.db, {
          tenantId: contract.tenant_id,
          actorId: contract.created_by_user_id,
          actorRole: "system",
          eventType: "ALL_PARTIES_COMPLETED",
          objectType: "contract",
          objectId: contract.id,
          documentVersion: contract.current_version,
          documentSha256: verifiedOutSha,
        });
      } else {
        deps.db
          .query("UPDATE contracts SET status = 'READY_FOR_SIGNATURE', updated_at = ?1 WHERE id = ?2")
          .run(completedAt, contract.id);
      }
    });
    postTx.immediate();
  } catch (err) {
    const failIso = new Date().toISOString();
    const failCode = err instanceof Error ? err.message.slice(0, 120) : "SIGNING_FAILED";
    const rollbackTx = deps.db.transaction(() => {
      deps.db
        .query(
          "UPDATE signing_operations SET status = 'FAILED', failure_code = COALESCE(failure_code, ?1) WHERE operation_id = ?2 AND status = 'PENDING'"
        )
        .run(failCode, operationId);
      deps.db
        .query(
          "UPDATE contracts SET status = 'READY_FOR_SIGNATURE', updated_at = ?1 WHERE id = ?2 AND status = 'SERVER_SIGNING'"
        )
        .run(failIso, contract.id);
    });
    rollbackTx.immediate();
    throw err;
  }

  await createAndSignStageAttestation(deps.db, deps.signerClient, {
    auditEvent: serverSigEv,
    contractId: contract.id,
    documentVersion: contract.current_version,
    documentSha256: verifiedOutSha,
    signerId: signerRow.id,
    action: "SERVER_SIGNATURE_CREATED",
    result: "signed",
    signatureOperationId: operationId,
    signingKeyId: pqcKey.id,
    signingKeyVersion: pqcKey.key_version,
  });

  await createAndSignStageAttestation(deps.db, deps.signerClient, {
    auditEvent: signerAcceptedEv,
    contractId: contract.id,
    documentVersion: contract.current_version,
    documentSha256: verifiedOutSha,
    signerId: signerRow.id,
    action: "SIGNER_ACCEPTED",
    result: "accepted",
    signatureOperationId: operationId,
    signingKeyId: pqcKey.id,
    signingKeyVersion: pqcKey.key_version,
  });

  if (allSigned && allCompletedEv) {
    await createAndSignStageAttestation(deps.db, deps.signerClient, {
      auditEvent: allCompletedEv,
      contractId: contract.id,
      documentVersion: contract.current_version,
      documentSha256: verifiedOutSha,
      signerId: null,
      action: "ALL_PARTIES_COMPLETED",
      result: "completed",
      signingKeyId: pqcKey.id,
      signingKeyVersion: pqcKey.key_version,
    });

    const sealed = await sealEvidencePackage(deps.db, deps.blobStore, deps.signerClient, {
      contractId: contract.id,
      actorUserId: contract.created_by_user_id,
      actorRole: "system",
    });
    return {
      signedPdfSha256: verifiedOutSha,
      contractCompleted: true,
      evidencePackageId: sealed.id,
    };
  }

  return {
    signedPdfSha256: verifiedOutSha,
    contractCompleted: false,
  };
}

export interface ContractSearchQuery {
  tenantId: string;
  combinator?: "AND" | "OR";
  dateFrom?: string;
  dateTo?: string;
  amountMin?: number;
  amountMax?: number;
  counterpartyName?: string;
  contractNumber?: string;
  contractType?: string;
  title?: string;
  status?: ContractStatus;
  limit?: number;
  offset?: number;
}

export interface ContractRowSummary {
  id: string;
  title: string;
  contract_number: string;
  contract_type: string;
  counterparty_name: string;
  transaction_date: string;
  amount_minor: number | null;
  currency: string;
  status: ContractStatus;
  current_version: number;
  created_at: string;
  completed_at: string | null;
}

/**
 * Electronic Bookkeeping Act compliant search: always scopes by tenant_id first,
 * supports date range, amount range, counterparty, and AND/OR combinations with pagination.
 */
export function searchContracts(
  db: Database,
  q: ContractSearchQuery
): { items: ContractRowSummary[]; total: number } {
  const clauses: string[] = [];
  const params: Array<string | number> = [q.tenantId];

  const pushParam = (val: string | number): string => {
    params.push(val);
    return `?${params.length}`;
  };

  if (q.dateFrom && q.dateTo) {
    clauses.push(`(transaction_date >= ${pushParam(q.dateFrom)} AND transaction_date <= ${pushParam(q.dateTo)})`);
  } else if (q.dateFrom) {
    clauses.push(`transaction_date >= ${pushParam(q.dateFrom)}`);
  } else if (q.dateTo) {
    clauses.push(`transaction_date <= ${pushParam(q.dateTo)}`);
  }

  if (q.amountMin !== undefined && q.amountMax !== undefined) {
    clauses.push(`(amount_minor >= ${pushParam(q.amountMin)} AND amount_minor <= ${pushParam(q.amountMax)})`);
  } else if (q.amountMin !== undefined) {
    clauses.push(`amount_minor >= ${pushParam(q.amountMin)}`);
  } else if (q.amountMax !== undefined) {
    clauses.push(`amount_minor <= ${pushParam(q.amountMax)}`);
  }

  if (q.counterpartyName) {
    clauses.push(`counterparty_name LIKE ${pushParam(`%${q.counterpartyName}%`)}`);
  }
  if (q.contractNumber) {
    clauses.push(`contract_number LIKE ${pushParam(`%${q.contractNumber}%`)}`);
  }
  if (q.contractType) {
    clauses.push(`contract_type = ${pushParam(q.contractType)}`);
  }
  if (q.title) {
    clauses.push(`title LIKE ${pushParam(`%${q.title}%`)}`);
  }
  if (q.status) {
    clauses.push(`status = ${pushParam(q.status)}`);
  }

  const joiner = q.combinator === "OR" ? " OR " : " AND ";
  const whereSql =
    clauses.length > 0 ? `tenant_id = ?1 AND (${clauses.join(joiner)})` : "tenant_id = ?1";

  const totalRow = db
    .query(`SELECT COUNT(*) AS cnt FROM contracts WHERE ${whereSql}`)
    .get(...params) as { cnt: number };

  const limit = Math.min(Math.max(q.limit ?? 50, 1), 200);
  const offset = Math.max(q.offset ?? 0, 0);
  const items = db
    .query(
      `SELECT id, title, contract_number, contract_type, counterparty_name,
              transaction_date, amount_minor, currency, status, current_version,
              created_at, completed_at
       FROM contracts
       WHERE ${whereSql}
       ORDER BY transaction_date DESC, created_at DESC
       LIMIT ${limit} OFFSET ${offset}`
    )
    .all(...params) as ContractRowSummary[];

  return { items, total: totalRow.cnt };
}

function escapeCsvField(val: string | number | null): string {
  if (val === null) return "";
  const s = String(val);
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function exportContractsCsv(items: ContractRowSummary[]): string {
  const header = [
    "contract_id",
    "title",
    "contract_number",
    "contract_type",
    "counterparty_name",
    "transaction_date",
    "amount_minor",
    "currency",
    "status",
    "current_version",
    "created_at",
    "completed_at",
  ].join(",");

  const rows = items.map((r) =>
    [
      r.id,
      r.title,
      r.contract_number,
      r.contract_type,
      r.counterparty_name,
      r.transaction_date,
      r.amount_minor,
      r.currency,
      r.status,
      r.current_version,
      r.created_at,
      r.completed_at,
    ]
      .map(escapeCsvField)
      .join(",")
  );

  return [header, ...rows].join("\r\n") + "\r\n";
}

export function exportContractsBulkZip(
  db: Database,
  blobStore: EncryptedBlobStore,
  query: ContractSearchQuery
): Uint8Array {
  const { items } = searchContracts(db, { ...query, limit: 200, offset: 0 });
  const csv = exportContractsCsv(items);
  const entries: Record<string, Uint8Array> = {
    "contracts.csv": Buffer.from(csv, "utf8"),
  };

  const hashList: Array<{ path: string; sha256: string }> = [
    { path: "contracts.csv", sha256: sha256Hex(csv) },
  ];

  for (const item of items) {
    const pkg = db
      .query("SELECT * FROM evidence_packages WHERE contract_id = ?1 AND document_version = ?2")
      .get(item.id, item.current_version) as {
      id: string;
      package_storage_key: string;
      package_wrapped_dek_json: string;
    } | null;
    if (pkg) {
      const pkgBytes = blobStore.getBlob(
        pkg.package_storage_key,
        pkg.package_wrapped_dek_json,
        {
          tenantId: query.tenantId,
          objectId: pkg.id,
          version: item.current_version,
          contentType: "application/zip",
        }
      );
      const entryPath = `evidence/contract-${item.id}-v${item.current_version}.zip`;
      entries[entryPath] = pkgBytes;
      hashList.push({ path: entryPath, sha256: sha256Hex(pkgBytes) });
    }
  }

  entries["manifest.json"] = Buffer.from(
    JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        tenantId: query.tenantId,
        count: items.length,
        files: hashList,
      },
      null,
      2
    ),
    "utf8"
  );

  return zipSync(entries, { level: 6 });
}
