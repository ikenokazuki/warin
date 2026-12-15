import type { Database } from "bun:sqlite";
import type { ContractStatus } from "./state-machine.ts";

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
