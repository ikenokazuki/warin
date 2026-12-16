import type { Database } from "bun:sqlite";
import { PDFDocument, rgb, type PDFFont } from "pdf-lib";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { canonicalizeJcs } from "../crypto/canonicalization.ts";
import { sha256Hex, uuidv7 } from "../crypto/hashing.ts";
import { signerKeyFingerprint } from "../crypto/pqc/mldsa.ts";
import { loadJapanesePdfFont } from "../pdf/font.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";
import { sealedEmailConfirmation, shownEmailConfirmation, type EmailConfirmationShown } from "../contracts/email-confirmation.ts";
import { formatJapanTime } from "../contracts/messages.ts";
import { appendAuditEvent } from "./audit-chain.ts";
import { accreditationLabel, type AccreditationResult } from "./accredited-tsa.ts";

export const COMPLETION_CERT_LEGAL_NOTICE =
  "本合意締結証明書は本システムが記録した手続事実を示す説明資料であり、国・認証局・第三者が発行する公的証明書、認定タイムスタンプ証明、または電子署名法第3条の推定効を保証する法定証明書ではありません。時刻はサーバー記録時刻と第三者TSAのgenTime（付与時のみ）を区別して記載しています。";

export interface CompletionCertificateParty {
  signerId: string;
  sequence: number;
  roleLabel: string;
  organizationVerified: {
    displayName: string;
    organizationName: string;
    title: string;
    identityAssuranceMethod: string;
    identityAssuranceNote: string;
  };
  signerDeclared: {
    declaredName: string | null;
    declaredOrganization: string | null;
    declaredTitle: string | null;
  };
  authMethod: string;
  /** signerKeyFingerprint of the passkey and the ML-DSA-65 key ("" if none), as passed to the verifier's --signer-fingerprint. */
  signerKeyFingerprint: string;
  agreedServerRecordedAt: string;
  intentEventId: string;
  /** What the signer's sealed intent says about the confirmation mail. */
  emailConfirmation: EmailConfirmationShown & { status: "confirmed" | "skipped" | "not_applicable" };
}

/**
 * Canonical completion certificate JSON payload.
 * Per 27.9, intentionally OMITS final Evidence Manifest hash to avoid circular reference.
 */
export interface CompletionCertificatePayload {
  schemaVersion: number;
  certificateId: string;
  certificateVersion: number;
  supersedesCertificateId: string | null;
  issueReason: string | null;
  issuedAtServerUtc: string;
  issuedBy: string;
  contract: {
    contractId: string;
    title: string;
    contractNumber: string;
    documentVersion: number;
    finalPdfFilename: string;
    finalPdfSizeBytes: number;
    finalPdfSha256: string;
  };
  parties: CompletionCertificateParty[];
  auditChain: {
    rootHash: string;
    eventCount: number;
  };
  /** Evidence package format the verifier checks; each signer signs with a passkey and an ML-DSA-65 key. */
  verifierSpecVersion: string;
  tsa: {
    attached: boolean;
    providerId: string | null;
    isJapaneseAccreditedTsa: boolean;
    displayName: string | null;
    accredited: AccreditationResult | null;
    tokenSha256: string | null;
    genTime: string | null;
    status: string;
    failureCode?: string | null;
    note: string;
  };
  legalNotice: string;
}

export interface IssuedCompletionCertificate {
  id: string;
  contractId: string;
  certificateVersion: number;
  canonicalPayload: CompletionCertificatePayload;
  canonicalJsonBytes: Uint8Array;
  canonicalPayloadSha256: string;
  certificatePdfBytes: Uint8Array;
  certificatePdfSha256: string;
  jsonBlobKey: string;
  jsonWrappedDek: string;
  pdfBlobKey: string;
  pdfWrappedDek: string;
}

function safeAscii(text: string): string {
  return text.replace(/[^\x20-\x7E]/g, "?");
}

function wrapPdfLine(text: string, font: PDFFont, size: number, maxWidth: number): string[] {
  if (!text) return [""];
  const chunks: string[] = [];
  let current = "";
  for (const ch of text) {
    const next = current + ch;
    if (current.length > 0 && font.widthOfTextAtSize(next, size) > maxWidth) {
      chunks.push(current);
      current = ch;
    } else {
      current = next;
    }
  }
  if (current.length > 0) chunks.push(current);
  return chunks;
}

async function renderCertificatePdf(payload: CompletionCertificatePayload): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const { font, supportsUnicode } = await loadJapanesePdfFont(doc);

  let page = doc.addPage([595.28, 841.89]);
  let y = 795;

  const writeLine = (text: string, size = 9.5, boldColor = false) => {
    const safe = supportsUnicode ? text : safeAscii(text);
    const wrapped = wrapPdfLine(safe, font, size, 510);
    for (const line of wrapped) {
      if (y < 50) {
        page = doc.addPage([595.28, 841.89]);
        y = 795;
      }
      page.drawText(line, {
        x: 42,
        y,
        size,
        font,
        color: boldColor ? rgb(0.1, 0.15, 0.35) : rgb(0.15, 0.15, 0.15),
      });
      y -= size + 5;
    }
  };

  writeLine("AGREEMENT COMPLETION CERTIFICATE / 合意締結証明書 (System Record)", 14, true);
  y -= 4;
  writeLine(`Certificate ID: ${payload.certificateId} (v${payload.certificateVersion})`);
  writeLine(`Issued At (Server UTC): ${payload.issuedAtServerUtc}`);
  if (payload.supersedesCertificateId) {
    writeLine(`Supersedes Cert ID: ${payload.supersedesCertificateId} (${payload.issueReason ?? "reissued"})`);
  }
  y -= 4;
  writeLine(`Contract ID: ${payload.contract.contractId}`);
  writeLine(`Title: ${payload.contract.title} | No: ${payload.contract.contractNumber || "-"}`);
  writeLine(`Final Signed PDF: ${payload.contract.finalPdfFilename} (${payload.contract.finalPdfSizeBytes} bytes)`);
  writeLine(`Final PDF SHA-256: ${payload.contract.finalPdfSha256}`, 8.5);
  y -= 6;

  writeLine("Parties & Consent Records (Server Recorded Time):", 11, true);
  for (const p of payload.parties) {
    writeLine(
      `#${p.sequence} [${p.roleLabel}] Verified: ${p.organizationVerified.displayName} / ${p.organizationVerified.organizationName} (${p.organizationVerified.identityAssuranceMethod})`
    );
    writeLine(
      `   Declared: ${p.signerDeclared.declaredName ?? "-"} / ${p.signerDeclared.declaredOrganization ?? "-"} / ${p.signerDeclared.declaredTitle ?? "-"}`,
      8.5
    );
    writeLine(
      `   Auth: ${p.authMethod} | Agreed (Server UTC): ${p.agreedServerRecordedAt}`,
      8.5
    );
    writeLine(
      `   同意の署名（パスキーと耐量子の鍵）: ${p.signerKeyFingerprint ? `あり（鍵の指紋 ${p.signerKeyFingerprint}）` : "なし"}`,
      8.5
    );
    writeLine(`   メールアドレスの確認: ${p.emailConfirmation.label}`, 8.5);
    writeLine(`   Intent Event: ${p.intentEventId}`, 8);
  }
  y -= 6;

  writeLine("Cryptographic & Audit Evidence:", 11, true);
  writeLine(`Signer keys: passkey + ML-DSA-65 (evidence format ${payload.verifierSpecVersion})`, 8.5);
  writeLine(`Audit Chain Root: ${payload.auditChain.rootHash} (events=${payload.auditChain.eventCount})`, 8.5);
  y -= 4;

  writeLine("Third-Party Timestamp (TSA):", 11, true);
  if (payload.tsa.attached) {
    writeLine(`Provider: ${payload.tsa.providerId} | TSA genTime: ${payload.tsa.genTime} | Status: ${payload.tsa.status}`, 8.5);
    writeLine(`TSA Token SHA-256: ${payload.tsa.tokenSha256 ?? "-"}`, 8);
    if (supportsUnicode && payload.tsa.genTime) {
      writeLine(
        `時刻証明: ${formatJapanTime(payload.tsa.genTime)}（${
          payload.tsa.accredited
            ? accreditationLabel(payload.tsa.accredited)
            : `認定でない TSA: ${payload.tsa.displayName ?? payload.tsa.providerId ?? "-"}`
        }）`,
        8.5
      );
    }
  } else if (
    payload.tsa.status === "failed" ||
    payload.tsa.status === "verification_failed"
  ) {
    writeLine(
      `TSA Request Failed / 第三者TSA取得失敗 (${payload.tsa.providerId ?? "tsa"}: ${payload.tsa.status}${payload.tsa.failureCode ? ` - ${payload.tsa.failureCode}` : ""})`,
      8.5
    );
  } else {
    writeLine(`No Third-Party TSA Timestamp / 第三者TSA時刻証明なし (${payload.tsa.status})`, 8.5);
  }
  y -= 8;

  writeLine("Notice / Legal Scope:", 10, true);
  if (supportsUnicode) {
    writeLine(COMPLETION_CERT_LEGAL_NOTICE, 8);
  }
  writeLine(
    "This system-generated certificate records server timestamps and verification metadata. It is NOT a statutory certificate or legal guarantee under Japanese Electronic Signatures Act Art. 3.",
    8
  );

  return new Uint8Array(await doc.save());
}

/**
 * Generates and persists an immutable versioned Completion Certificate after all parties complete signing.
 */
export async function issueCompletionCertificate(
  db: Database,
  blobStore: EncryptedBlobStore,
  opts: {
    contractId: string;
    issuedByUserId: string;
    issuedByRole: string;
    supersedesCertificateId?: string | null;
    issueReason?: string | null;
    evidencePackageId?: string | null;
  }
): Promise<IssuedCompletionCertificate> {
  const contract = db
    .query("SELECT * FROM contracts WHERE id = ?1")
    .get(opts.contractId) as {
    id: string;
    tenant_id: string;
    title: string;
    contract_number: string;
    status: string;
    current_version: number;
  } | null;

  if (!contract) throw new Error("CONTRACT_NOT_FOUND");
  if (contract.status !== "SIGNED") {
    throw new Error("CONTRACT_NOT_SIGNED_CANNOT_ISSUE_CERTIFICATE");
  }

  const signers = db
    .query(
      `SELECT cs.*, si.display_name, si.organization_name, si.title AS identity_title,
              si.identity_assurance_method, si.identity_assurance_note
       FROM contract_signers cs
       JOIN signer_identities si ON si.id = cs.signer_identity_id
       WHERE cs.contract_id = ?1
       ORDER BY cs.sequence ASC`
    )
    .all(opts.contractId) as Array<{
    id: string;
    sequence: number;
    role_label: string;
    signer_status: string;
    declared_name: string | null;
    declared_organization: string | null;
    declared_title: string | null;
    signed_at: string | null;
    display_name: string;
    organization_name: string;
    identity_title: string;
    identity_assurance_method: string;
    identity_assurance_note: string;
  }>;

  if (signers.length === 0 || signers.some((s) => s.signer_status !== "SIGNED")) {
    throw new Error("ALL_SIGNERS_MUST_BE_SIGNED");
  }

  // Idempotent return if initial issuance already exists and no reissue requested
  if (!opts.supersedesCertificateId) {
    const existing = db
      .query(
        "SELECT * FROM agreement_completion_certificates WHERE contract_id = ?1 ORDER BY certificate_version DESC LIMIT 1"
      )
      .get(opts.contractId) as {
      id: string;
      certificate_version: number;
      document_version: number;
      certificate_json_blob_ref: string;
      certificate_json_wrapped_dek: string;
      certificate_pdf_blob_ref: string;
      certificate_pdf_wrapped_dek: string;
      canonical_payload_sha256: string;
      certificate_pdf_sha256: string;
    } | null;
    if (existing) {
      const jsonBytes = blobStore.getBlob(
        existing.certificate_json_blob_ref,
        existing.certificate_json_wrapped_dek,
        {
          tenantId: contract.tenant_id,
          objectId: existing.id,
          version: existing.certificate_version,
          contentType: "application/json",
        },
        existing.canonical_payload_sha256
      );
      const pdfBytes = blobStore.getBlob(
        existing.certificate_pdf_blob_ref,
        existing.certificate_pdf_wrapped_dek,
        {
          tenantId: contract.tenant_id,
          objectId: existing.id,
          version: existing.certificate_version,
          contentType: "application/pdf",
        },
        existing.certificate_pdf_sha256
      );
      const parsedPayload = JSON.parse(
        Buffer.from(jsonBytes).toString("utf8")
      ) as CompletionCertificatePayload;
      return {
        id: existing.id,
        contractId: opts.contractId,
        certificateVersion: existing.certificate_version,
        canonicalPayload: parsedPayload,
        canonicalJsonBytes: jsonBytes,
        canonicalPayloadSha256: existing.canonical_payload_sha256,
        certificatePdfBytes: pdfBytes,
        certificatePdfSha256: existing.certificate_pdf_sha256,
        jsonBlobKey: existing.certificate_json_blob_ref,
        jsonWrappedDek: existing.certificate_json_wrapped_dek,
        pdfBlobKey: existing.certificate_pdf_blob_ref,
        pdfWrappedDek: existing.certificate_pdf_wrapped_dek,
      };
    }
  }

  const docRow = db
    .query("SELECT * FROM contract_documents WHERE contract_id = ?1 AND version = ?2")
    .get(opts.contractId, contract.current_version) as {
    original_filename: string;
  };

  const finalDoc = db
    .query(
      "SELECT final_storage_key, final_wrapped_dek_json, final_pdf_sha256 FROM contract_documents WHERE contract_id = ?1 AND version = ?2"
    )
    .get(opts.contractId, contract.current_version) as {
    final_storage_key: string | null;
    final_wrapped_dek_json: string | null;
    final_pdf_sha256: string | null;
  } | null;
  if (!finalDoc?.final_storage_key || !finalDoc.final_wrapped_dek_json || !finalDoc.final_pdf_sha256) {
    throw new Error("FINAL_PDF_NOT_FOUND");
  }
  const finalPdfBlob = blobStore.getBlob(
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

  const auditSummary = db
    .query(
      "SELECT COUNT(*) AS cnt, COALESCE((SELECT event_hash FROM audit_events WHERE tenant_id = ?1 ORDER BY sequence DESC LIMIT 1), '') AS root_hash FROM audit_events WHERE tenant_id = ?1"
    )
    .get(contract.tenant_id) as { cnt: number; root_hash: string };

  const tsaRow = db
    .query(
      "SELECT * FROM timestamp_receipts WHERE contract_id = ?1 ORDER BY created_at DESC LIMIT 1"
    )
    .get(opts.contractId) as {
    provider_id: string;
    token_blob: Uint8Array | null;
    gen_time: string | null;
    tsa_display_name: string | null;
    accredited_service_id: string | null;
    accredited_service_name: string | null;
    accredited_list_date: string | null;
    status: string;
    failure_code: string | null;
  } | null;

  const parties: CompletionCertificateParty[] = signers.map((s) => {
    const intent = db
      .query(
        `SELECT i.id, i.auth_method, i.confirmed_at, i.canonical_intent_json, wc.public_key, wc.mldsa65_public_key
         FROM signature_intents i
         LEFT JOIN webauthn_credentials wc ON wc.credential_id = i.webauthn_credential_id
         WHERE i.contract_signer_id = ?1 AND i.confirmed_at IS NOT NULL AND i.consumed_at IS NOT NULL
         ORDER BY i.consumed_at DESC LIMIT 1`
      )
      .get(s.id) as {
      id: string;
      auth_method: string;
      confirmed_at: string;
      canonical_intent_json: string;
      public_key: Uint8Array | null;
      mldsa65_public_key: Uint8Array | null;
    } | null;

    return {
      signerId: s.id,
      sequence: s.sequence,
      roleLabel: s.role_label,
      organizationVerified: {
        displayName: s.display_name,
        organizationName: s.organization_name,
        title: s.identity_title,
        identityAssuranceMethod: s.identity_assurance_method,
        identityAssuranceNote: s.identity_assurance_note,
      },
      signerDeclared: {
        declaredName: s.declared_name,
        declaredOrganization: s.declared_organization,
        declaredTitle: s.declared_title,
      },
      authMethod: intent?.auth_method ?? "unknown",
      signerKeyFingerprint:
        intent?.public_key && intent.mldsa65_public_key
          ? signerKeyFingerprint(new Uint8Array(intent.public_key), new Uint8Array(intent.mldsa65_public_key))
          : "",
      agreedServerRecordedAt: intent?.confirmed_at ?? s.signed_at ?? new Date().toISOString(),
      intentEventId: intent?.id ?? "",
      emailConfirmation: shownEmailConfirmation(sealedEmailConfirmation(intent?.canonical_intent_json)) as CompletionCertificateParty["emailConfirmation"],
    };
  });

  const maxVerRow = db
    .query(
      "SELECT COALESCE(MAX(certificate_version), 0) AS max_ver FROM agreement_completion_certificates WHERE contract_id = ?1"
    )
    .get(opts.contractId) as { max_ver: number };
  const certVersion = maxVerRow.max_ver + 1;
  const certId = uuidv7();
  const issuedAt = new Date().toISOString();

  const accredited: AccreditationResult | null =
    tsaRow?.status === "attached" && tsaRow.accredited_service_id
      ? {
          serviceId: tsaRow.accredited_service_id,
          serviceName: tsaRow.accredited_service_name ?? "",
          listDate: tsaRow.accredited_list_date ?? "",
        }
      : null;

  const payload: CompletionCertificatePayload = {
    schemaVersion: APP_PROTOCOL_CONSTANTS.COMPLETION_CERT_SCHEMA_VERSION,
    certificateId: certId,
    certificateVersion: certVersion,
    supersedesCertificateId: opts.supersedesCertificateId ?? null,
    issueReason: opts.issueReason ?? null,
    issuedAtServerUtc: issuedAt,
    issuedBy: opts.issuedByUserId,
    contract: {
      contractId: contract.id,
      title: contract.title,
      contractNumber: contract.contract_number,
      documentVersion: contract.current_version,
      finalPdfFilename: docRow.original_filename,
      finalPdfSizeBytes: finalPdfBlob.length,
      finalPdfSha256: finalDoc.final_pdf_sha256,
    },
    parties,
    auditChain: {
      rootHash: auditSummary.root_hash,
      eventCount: auditSummary.cnt,
    },
    verifierSpecVersion: APP_PROTOCOL_CONSTANTS.EVIDENCE_MANIFEST_PROTOCOL_VERSION,
    tsa: {
      attached: tsaRow?.status === "attached" && tsaRow.token_blob !== null,
      providerId: tsaRow?.provider_id ?? null,
      isJapaneseAccreditedTsa: accredited !== null,
      displayName: tsaRow?.tsa_display_name ?? null,
      accredited,
      tokenSha256: tsaRow?.token_blob ? sha256Hex(tsaRow.token_blob) : null,
      genTime: tsaRow?.gen_time ?? null,
      status: tsaRow?.status ?? "not_requested",
      failureCode: tsaRow?.failure_code ?? null,
      note:
        tsaRow?.status === "attached"
          ? accreditationLabel(accredited)
          : tsaRow && (tsaRow.status === "failed" || tsaRow.status === "verification_failed")
            ? `TSA取得失敗 (${tsaRow.status}${tsaRow.failure_code ? `: ${tsaRow.failure_code}` : ""})`
            : "第三者TSA時刻証明なし",
    },
    legalNotice: COMPLETION_CERT_LEGAL_NOTICE,
  };

  const canonicalJsonStr = canonicalizeJcs(payload, { rejectNonIntegerNumbers: false });
  const canonicalJsonBytes = new Uint8Array(Buffer.from(canonicalJsonStr, "utf8"));
  const canonicalPayloadSha256 = sha256Hex(canonicalJsonBytes);

  const certificatePdfBytes = await renderCertificatePdf(payload);
  const certificatePdfSha256 = sha256Hex(certificatePdfBytes);

  const jsonBlob = blobStore.putBlob(canonicalJsonBytes, {
    tenantId: contract.tenant_id,
    objectId: certId,
    version: certVersion,
    contentType: "application/json",
  });
  const pdfBlob = blobStore.putBlob(certificatePdfBytes, {
    tenantId: contract.tenant_id,
    objectId: certId,
    version: certVersion,
    contentType: "application/pdf",
  });

  db.query(
    `INSERT INTO agreement_completion_certificates (
      id, contract_id, evidence_package_id, certificate_version, document_version,
      document_sha256, certificate_json_blob_ref, certificate_json_wrapped_dek,
      certificate_pdf_blob_ref, certificate_pdf_wrapped_dek,
      canonical_payload_sha256, certificate_pdf_sha256, issued_at, issued_by,
      supersedes_certificate_id, issue_reason
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)`
  ).run(
    certId,
    opts.contractId,
    opts.evidencePackageId ?? null,
    certVersion,
    contract.current_version,
    finalDoc.final_pdf_sha256,
    jsonBlob.storageKey,
    jsonBlob.wrappedDekJson,
    pdfBlob.storageKey,
    pdfBlob.wrappedDekJson,
    canonicalPayloadSha256,
    certificatePdfSha256,
    issuedAt,
    opts.issuedByUserId,
    opts.supersedesCertificateId ?? null,
    opts.issueReason ?? null
  );

  appendAuditEvent(db, {
    tenantId: contract.tenant_id,
    actorId: opts.issuedByUserId,
    actorRole: opts.issuedByRole,
    eventType: opts.supersedesCertificateId
      ? "CERTIFICATE_REISSUED"
      : "COMPLETION_CERTIFICATE_ISSUED",
    objectType: "completion_certificate",
    objectId: certId,
    documentVersion: contract.current_version,
    documentSha256: finalDoc.final_pdf_sha256,
    metadata: {
      certificateVersion: certVersion,
      supersedesCertificateId: opts.supersedesCertificateId ?? null,
      issueReason: opts.issueReason ?? null,
      canonicalPayloadSha256,
      certificatePdfSha256,
    },
  });

  return {
    id: certId,
    contractId: opts.contractId,
    certificateVersion: certVersion,
    canonicalPayload: payload,
    canonicalJsonBytes,
    canonicalPayloadSha256,
    certificatePdfBytes,
    certificatePdfSha256,
    jsonBlobKey: jsonBlob.storageKey,
    jsonWrappedDek: jsonBlob.wrappedDekJson,
    pdfBlobKey: pdfBlob.storageKey,
    pdfWrappedDek: pdfBlob.wrappedDekJson,
  };
}
