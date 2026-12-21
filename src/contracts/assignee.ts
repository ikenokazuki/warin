import type { Database } from "bun:sqlite";
import { HttpError } from "../api/middleware/security.ts";
import { appendAuditEvent } from "../evidence/audit-chain.ts";

/** The user a contract may be handed to: active, in the tenant, and an owner, admin or operator (never an auditor). */
export function assertAssignableUser(db: Database, tenantId: string, userId: string): { id: string; displayName: string; email: string | null } {
  const u = db
    .query("SELECT id, display_name, email_normalized, role, status FROM users WHERE id = ?1 AND tenant_id = ?2")
    .get(userId, tenantId) as { id: string; display_name: string; email_normalized: string | null; role: string; status: string } | null;
  if (!u || u.status !== "active" || !["owner", "admin", "operator"].includes(u.role)) {
    throw new HttpError(400, "INVALID_ASSIGNEE", "担当者にできるのは、この組織の有効な所有者・管理者・担当者だけです。");
  }
  return { id: u.id, displayName: u.display_name, email: u.email_normalized };
}

export interface AssigneeView { id: string; displayName: string; email: string | null; status: "active" | "disabled" }

/** The assignee as the API shows it (a disabled one is still shown, with its status). */
export function assigneeView(db: Database, userId: string): AssigneeView | null {
  const u = db.query("SELECT id, display_name, email_normalized, status FROM users WHERE id = ?1").get(userId) as { id: string; display_name: string; email_normalized: string | null; status: string } | null;
  return u ? { id: u.id, displayName: u.display_name, email: u.email_normalized, status: u.status === "active" ? "active" : "disabled" } : null;
}

/** Moves a contract to another assignee and records it. Callers check the target with assertAssignableUser first. */
export function reassignContract(db: Database, i: { tenantId: string; contractId: string; toUserId: string; actorUserId: string; nowMs?: number }): void {
  db.transaction(() => {
    const c = db.query("SELECT assignee_user_id FROM contracts WHERE id = ?1 AND tenant_id = ?2").get(i.contractId, i.tenantId) as { assignee_user_id: string } | null;
    if (!c) throw new HttpError(404, "CONTRACT_NOT_FOUND", "Contract not found");
    if (c.assignee_user_id === i.toUserId) return;
    const actor = db.query("SELECT role FROM users WHERE id = ?1").get(i.actorUserId) as { role: string } | null;
    const now = new Date(i.nowMs ?? Date.now()).toISOString();
    db.query("UPDATE contracts SET assignee_user_id = ?1, updated_at = ?2 WHERE id = ?3").run(i.toUserId, now, i.contractId);
    appendAuditEvent(db, {
      tenantId: i.tenantId,
      actorId: i.actorUserId,
      actorRole: actor?.role ?? "unknown",
      eventType: "CONTRACT_ASSIGNEE_CHANGED",
      objectType: "contract",
      objectId: i.contractId,
      metadata: { fromUserId: c.assignee_user_id, toUserId: i.toUserId },
    });
  })();
}
