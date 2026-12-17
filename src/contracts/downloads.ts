import type { Database } from "bun:sqlite";
import { sha256Hex } from "../crypto/hashing.ts";
import { getBitcoinAnchorRow } from "../evidence/bitcoin/anchor-store.ts";
import { decodeStrictCbor } from "../crypto/canonicalization.ts";
import type { EvidenceManifest } from "../evidence/package.ts";
import type { ApiServices } from "../api/types.ts";

type Deps = Pick<ApiServices, "db" | "blobStore">;

/**
 * The latest final PDF of a completed contract's document version: the highest final_pdf_versions row
 * (versionNo n >= 1, renewed with a further document timestamp), else version 0 (contract_documents.final_*).
 */
export function latestFinalPdf(
  deps: Deps,
  contractId: string,
  documentVersion?: number
): { bytes: Uint8Array; sha256: string; versionNo: number; filename: string } | null {
  const contract = deps.db.query("SELECT tenant_id, current_version FROM contracts WHERE id = ?1").get(contractId) as {
    tenant_id: string;
    current_version: number;
  } | null;
  if (!contract) return null;
  const version = documentVersion ?? contract.current_version;
  const doc = deps.db
    .query(
      "SELECT original_filename, final_pdf_sha256, final_storage_key, final_wrapped_dek_json FROM contract_documents WHERE contract_id = ?1 AND version = ?2"
    )
    .get(contractId, version) as {
    original_filename: string;
    final_pdf_sha256: string | null;
    final_storage_key: string | null;
    final_wrapped_dek_json: string | null;
  } | null;
  if (!doc?.final_pdf_sha256 || !doc.final_storage_key || !doc.final_wrapped_dek_json) return null;
  const later = deps.db
    .query(
      `SELECT version_no, sha256, storage_key, wrapped_dek_json FROM final_pdf_versions
       WHERE contract_id = ?1 AND document_version = ?2 ORDER BY version_no DESC LIMIT 1`
    )
    .get(contractId, version) as { version_no: number; sha256: string; storage_key: string; wrapped_dek_json: string } | null;
  if (later) {
    const bytes = deps.blobStore.getBlob(
      later.storage_key,
      later.wrapped_dek_json,
      { tenantId: contract.tenant_id, objectId: `${contractId}#final-v${later.version_no}`, version, contentType: "application/pdf" },
      later.sha256
    );
    return { bytes, sha256: later.sha256, versionNo: later.version_no, filename: doc.original_filename };
  }
  const bytes = deps.blobStore.getBlob(
    doc.final_storage_key,
    doc.final_wrapped_dek_json,
    { tenantId: contract.tenant_id, objectId: contractId, version, contentType: "application/pdf" },
    doc.final_pdf_sha256
  );
  return { bytes, sha256: doc.final_pdf_sha256, versionNo: 0, filename: doc.original_filename };
}

/** The sealed evidence ZIP of the contract's current document version. */
export function sealedEvidenceZip(
  deps: Deps,
  contractId: string
): { bytes: Uint8Array; sha256: string; filename: string } | null {
  const contract = deps.db.query("SELECT tenant_id, current_version FROM contracts WHERE id = ?1").get(contractId) as {
    tenant_id: string;
    current_version: number;
  } | null;
  if (!contract) return null;
  const pkg = deps.db
    .query("SELECT id, package_storage_key, package_wrapped_dek_json FROM evidence_packages WHERE contract_id = ?1 AND document_version = ?2")
    .get(contractId, contract.current_version) as { id: string; package_storage_key: string; package_wrapped_dek_json: string } | null;
  if (!pkg) return null;
  const bytes = deps.blobStore.getBlob(pkg.package_storage_key, pkg.package_wrapped_dek_json, {
    tenantId: contract.tenant_id,
    objectId: pkg.id,
    version: contract.current_version,
    contentType: "application/zip",
  });
  return { bytes, sha256: sha256Hex(bytes), filename: `evidence-contract-${contractId}.zip` };
}

/** The latest completion certificate PDF of the contract, if one was issued. */
export function latestCompletionCertificatePdf(
  deps: Deps,
  contractId: string
): { bytes: Uint8Array; sha256: string; certificateVersion: number } | null {
  const c = deps.db
    .query(
      `SELECT ct.id, ct.certificate_version, ct.certificate_pdf_blob_ref, ct.certificate_pdf_wrapped_dek, ct.certificate_pdf_sha256, k.tenant_id
       FROM agreement_completion_certificates ct JOIN contracts k ON k.id = ct.contract_id
       WHERE ct.contract_id = ?1 ORDER BY ct.certificate_version DESC LIMIT 1`
    )
    .get(contractId) as {
    id: string;
    certificate_version: number;
    certificate_pdf_blob_ref: string;
    certificate_pdf_wrapped_dek: string;
    certificate_pdf_sha256: string;
    tenant_id: string;
  } | null;
  if (!c) return null;
  const bytes = deps.blobStore.getBlob(
    c.certificate_pdf_blob_ref,
    c.certificate_pdf_wrapped_dek,
    { tenantId: c.tenant_id, objectId: c.id, version: c.certificate_version, contentType: "application/pdf" },
    c.certificate_pdf_sha256
  );
  return { bytes, sha256: c.certificate_pdf_sha256, certificateVersion: c.certificate_version };
}

/** The OpenTimestamps proof of the contract's current evidence package, if the anchor has one. */
export function bitcoinProofOf(db: Database, contractId: string): Uint8Array | null {
  const contract = db.query("SELECT current_version FROM contracts WHERE id = ?1").get(contractId) as { current_version: number } | null;
  if (!contract) return null;
  const proof = getBitcoinAnchorRow(db, contractId, contract.current_version)?.proof_ots;
  return proof ? new Uint8Array(proof) : null;
}

/** The RFC 4998 evidence record kept beside the sealed ZIP of the contract's current document version, if any. */
export function evidenceRecordOf(db: Database, contractId: string): Uint8Array | null {
  const row = db
    .query(
      "SELECT r.record_der FROM evidence_records r JOIN contracts c ON c.id = r.contract_id AND c.current_version = r.document_version WHERE r.contract_id = ?1"
    )
    .get(contractId) as { record_der: Uint8Array } | null;
  return row ? new Uint8Array(row.record_der) : null;
}

/** What the completion notice says, from the sealed manifest; null until the evidence package exists. */
export function completionNoticeParts(deps: Deps, contractId: string, dashboardUrl: string) {
  const contract = deps.db.query("SELECT title, current_version FROM contracts WHERE id = ?1").get(contractId) as { title: string; current_version: number } | null;
  const zip = contract ? sealedEvidenceZip(deps, contractId) : null;
  if (!contract || !zip) return null;
  const pkg = deps.db
    .query("SELECT manifest_cbor FROM evidence_packages WHERE contract_id = ?1 AND document_version = ?2")
    .get(contractId, contract.current_version) as { manifest_cbor: Uint8Array };
  const manifest = decodeStrictCbor<EvidenceManifest>(new Uint8Array(pkg.manifest_cbor));
  const emails = new Map(
    (
      deps.db
        .query("SELECT cs.id, si.email_normalized FROM contract_signers cs JOIN signer_identities si ON si.id = cs.signer_identity_id WHERE cs.contract_id = ?1")
        .all(contractId) as Array<{ id: string; email_normalized: string | null }>
    ).map((r) => [r.id, r.email_normalized ?? ""])
  );
  return {
    zip,
    input: {
      contractTitle: contract.title,
      finalPdfSha256: manifest.final_pdf.sha256,
      frozenPdfSha256: manifest.frozen_pdf.sha256,
      evidenceZipSha256: zip.sha256,
      dashboardUrl,
      signers: manifest.signers.map((s) => ({
        displayName: s.declared_name || s.display_name,
        email: emails.get(s.signer_id) ?? "",
        confirmedAt: s.consent.confirmed_at,
        signerKeyFingerprint: s.consent.signer_key_fingerprint,
      })),
    },
  };
}
