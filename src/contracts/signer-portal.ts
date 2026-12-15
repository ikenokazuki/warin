import type { Database } from "bun:sqlite";
import { signerGroupIdentityIds } from "../auth/webauthn.ts";
import { accreditationLabel } from "../evidence/accredited-tsa.ts";
import { sealedEvidenceZip } from "./downloads.ts";
import type { ApiServices } from "../api/types.ts";
import type { ContractStatus, SignerStatus } from "./state-machine.ts";

export interface SignerInviteStatus {
  title: string;
  signedAt: string;
  signedCount: number;
  signerCount: number;
  contractStatus: ContractStatus;
  completedAt: string | null;
}

export function inviteStatusOf(db: Database, contractSignerId: string): SignerInviteStatus {
  const row = db
    .query(
      `SELECT c.title, c.status, c.completed_at, cs.signed_at,
              (SELECT COUNT(*) FROM contract_signers x WHERE x.contract_id = c.id AND x.signer_status <> 'REVOKED') AS signer_count,
              (SELECT COUNT(*) FROM contract_signers x WHERE x.contract_id = c.id AND x.signer_status = 'SIGNED') AS signed_count
       FROM contract_signers cs JOIN contracts c ON c.id = cs.contract_id
       WHERE cs.id = ?1`
    )
    .get(contractSignerId) as {
    title: string;
    status: ContractStatus;
    completed_at: string | null;
    signed_at: string | null;
    signer_count: number;
    signed_count: number;
  } | null;
  if (!row) throw new Error("SIGNER_NOT_FOUND");
  return {
    title: row.title,
    signedAt: row.signed_at ?? "",
    signedCount: row.signed_count,
    signerCount: row.signer_count,
    contractStatus: row.status,
    completedAt: row.completed_at,
  };
}

/** SQL on a `cs` (contract_signers) alias: the signer was invited (not a PENDING draft row) and not revoked. */
export const INVITED_SIGNER_SQL = "cs.signer_status NOT IN ('PENDING', 'REVOKED')";

/** A contract that was completed: signed, or signed and later superseded by a correction. */
export const isCompletedStatus = (status: string): boolean => status === "SIGNED" || status === "SUPERSEDED";

export interface SignerPortalContract {
  contractId: string;
  title: string;
  ownStatus: SignerStatus;
  ownSignedAt: string | null;
  signedCount: number;
  signerCount: number;
  contractStatus: ContractStatus;
  completedAt: string | null;
  downloads: null | {
    zipSha256: string;
    ots: boolean;
    ers: boolean;
    tsa: { genTime: string | null; label: string | null };
    bitcoinStatus: string | null;
  };
}

/** The contracts the signer's group takes part in, newest first. Only the fields of SignerPortalContract leave. */
export function listSignerPortalContracts(
  deps: Pick<ApiServices, "db" | "blobStore">,
  signerIdentityId: string
): SignerPortalContract[] {
  const { db } = deps;
  const ids = signerGroupIdentityIds(db, signerIdentityId);
  if (ids.length === 0) return [];
  const rows = db
    .query(
      `SELECT c.id, c.title, c.status, c.completed_at, cs.signer_status, cs.signed_at,
              (SELECT COUNT(*) FROM contract_signers x WHERE x.contract_id = c.id AND x.signer_status <> 'REVOKED') AS signer_count,
              (SELECT COUNT(*) FROM contract_signers x WHERE x.contract_id = c.id AND x.signer_status = 'SIGNED') AS signed_count,
              (SELECT ba.status FROM bitcoin_anchors ba JOIN evidence_packages ep ON ep.id = ba.evidence_package_id
                WHERE ba.contract_id = c.id AND ep.document_version = c.current_version) AS bitcoin_status,
              (SELECT ba.proof_ots IS NOT NULL FROM bitcoin_anchors ba JOIN evidence_packages ep ON ep.id = ba.evidence_package_id
                WHERE ba.contract_id = c.id AND ep.document_version = c.current_version) AS has_ots,
              EXISTS (SELECT 1 FROM evidence_records er WHERE er.contract_id = c.id AND er.document_version = c.current_version) AS has_ers,
              (SELECT gen_time FROM timestamp_receipts t WHERE t.contract_id = c.id AND t.status = 'attached' ORDER BY created_at DESC LIMIT 1) AS tsa_gen_time,
              (SELECT accredited_service_name FROM timestamp_receipts t WHERE t.contract_id = c.id AND t.status = 'attached' ORDER BY created_at DESC LIMIT 1) AS tsa_service_name,
              (SELECT accredited_list_date FROM timestamp_receipts t WHERE t.contract_id = c.id AND t.status = 'attached' ORDER BY created_at DESC LIMIT 1) AS tsa_list_date,
              (SELECT COUNT(*) FROM timestamp_receipts t WHERE t.contract_id = c.id AND t.status = 'attached') AS tsa_attached
       FROM contract_signers cs
       JOIN contracts c ON c.id = cs.contract_id
       JOIN signer_identities si ON si.id = cs.signer_identity_id AND si.tenant_id = c.tenant_id
       WHERE cs.signer_identity_id IN (${ids.map((_, i) => `?${i + 1}`).join(",")}) AND ${INVITED_SIGNER_SQL}
       GROUP BY c.id
       ORDER BY c.created_at DESC, c.id DESC`
    )
    .all(...ids) as Array<{
    id: string;
    title: string;
    status: ContractStatus;
    completed_at: string | null;
    signer_status: SignerStatus;
    signed_at: string | null;
    signer_count: number;
    signed_count: number;
    bitcoin_status: string | null;
    has_ots: number | null;
    has_ers: number;
    tsa_gen_time: string | null;
    tsa_service_name: string | null;
    tsa_list_date: string | null;
    tsa_attached: number;
  }>;
  return rows.map((r) => {
    const zip = isCompletedStatus(r.status) ? sealedEvidenceZip(deps, r.id) : null;
    return {
      contractId: r.id,
      title: r.title,
      ownStatus: r.signer_status,
      ownSignedAt: r.signed_at,
      signedCount: r.signed_count,
      signerCount: r.signer_count,
      contractStatus: r.status,
      completedAt: r.completed_at,
      downloads: zip
        ? {
            zipSha256: zip.sha256,
            ots: r.has_ots === 1,
            ers: r.has_ers === 1,
            tsa: { genTime: r.tsa_gen_time, label:
                r.tsa_attached === 0
                  ? null
                  : accreditationLabel(
                      r.tsa_service_name !== null
                        ? { serviceId: "", serviceName: r.tsa_service_name, listDate: r.tsa_list_date ?? "" }
                        : null
                    ),
            },
            bitcoinStatus: r.bitcoin_status,
          }
        : null,
    };
  });
}
