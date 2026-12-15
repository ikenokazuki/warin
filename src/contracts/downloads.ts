import type { Database } from "bun:sqlite";
import { sha256Hex } from "../crypto/hashing.ts";
import { getBitcoinAnchorRow } from "../evidence/bitcoin/anchor-store.ts";
import type { ApiServices } from "../api/types.ts";

type Deps = Pick<ApiServices, "db" | "blobStore">;

/** The final PDF of a completed contract (version 0 = the one sealed at completion; re-stamped versions come later). */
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

/** The OpenTimestamps proof of the contract's current evidence package, if the anchor has one. */
export function bitcoinProofOf(db: Database, contractId: string): Uint8Array | null {
  const contract = db.query("SELECT current_version FROM contracts WHERE id = ?1").get(contractId) as { current_version: number } | null;
  if (!contract) return null;
  const proof = getBitcoinAnchorRow(db, contractId, contract.current_version)?.proof_ots;
  return proof ? new Uint8Array(proof) : null;
}
