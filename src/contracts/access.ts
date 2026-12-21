import type { Database } from "bun:sqlite";
import { HttpError } from "../api/middleware/security.ts";
import type { SessionRecord } from "../auth/sessions.ts";
import type { ContractStatus } from "./state-machine.ts";

export type ContractAccess = "read" | "act";

/** Owners, admins and auditors see every contract of their tenant; an operator only those assigned to them. */
export function seesAllContracts(role: SessionRecord["role"]): boolean {
  return role === "owner" || role === "admin" || role === "auditor";
}

/** The assignee a contract list must be narrowed to, or undefined when the session sees every contract. */
export function assigneeFilterOf(session: SessionRecord): string | undefined {
  return seesAllContracts(session.role) ? undefined : session.userId;
}

/**
 * The contract, if the session may read it (or act on it). Another tenant's contract, or (for an operator) one assigned
 * to someone else, gets the same 404 as a missing one, so that its existence is not told.
 */
export function requireContractAccess(
  db: Database,
  session: SessionRecord,
  contractId: string,
  access: ContractAccess
): { id: string; tenant_id: string; status: ContractStatus; assignee_user_id: string; created_by_user_id: string; current_version: number } {
  const row = db
    .query("SELECT id, tenant_id, status, assignee_user_id, created_by_user_id, current_version FROM contracts WHERE id = ?1 AND tenant_id = ?2")
    .get(contractId, session.tenantId) as ReturnType<typeof requireContractAccess> | null;
  const assignee = assigneeFilterOf(session);
  if (!row || (assignee !== undefined && row.assignee_user_id !== assignee)) {
    throw new HttpError(404, "CONTRACT_NOT_FOUND", "Contract not found");
  }
  if (access === "act" && session.role === "auditor") throw new HttpError(403, "FORBIDDEN", "Insufficient role privileges");
  return row;
}
