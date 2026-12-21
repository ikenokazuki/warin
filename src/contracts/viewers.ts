import type { Database } from "bun:sqlite";
import { HttpError } from "../api/middleware/security.ts";
import type { SessionRecord } from "../auth/sessions.ts";
import { uuidv7 } from "../crypto/hashing.ts";
import { appendAuditEvent } from "../evidence/audit-chain.ts";

/** A view-only recipient: gets the completion notice, is never a party (not in the signing intent, certificate or manifest). */
export interface ContractViewer { id: string; email: string; displayName: string | null; addedByUserId: string; createdAt: string }

export const MAX_VIEWERS = 10;
const EDITABLE = new Set(["DRAFT", "READY_FOR_SIGNATURE", "SIGNER_REVIEWED"]);

const toViewer = (r: { id: string; email_normalized: string; display_name: string | null; added_by_user_id: string; created_at: string }): ContractViewer => ({
  id: r.id, email: r.email_normalized, displayName: r.display_name, addedByUserId: r.added_by_user_id, createdAt: r.created_at,
});

export function listViewers(db: Database, contractId: string): ContractViewer[] {
  return (db.query("SELECT * FROM contract_viewers WHERE contract_id = ?1 ORDER BY created_at ASC, id ASC").all(contractId) as Parameters<typeof toViewer>[0][]).map(toViewer);
}

function assertEditable(db: Database, tenantId: string, contractId: string): void {
  const c = db.query("SELECT status FROM contracts WHERE id = ?1 AND tenant_id = ?2").get(contractId, tenantId) as { status: string } | null;
  if (!c) throw new HttpError(404, "CONTRACT_NOT_FOUND", "Contract not found");
  if (!EDITABLE.has(c.status)) throw new HttpError(409, "VIEWER_LOCKED", "署名が始まった（または終わった）契約では、受取人を変えられません。");
}

function audit(db: Database, actor: SessionRecord, contractId: string, type: "CONTRACT_VIEWER_ADDED" | "CONTRACT_VIEWER_REMOVED", email: string): void {
  appendAuditEvent(db, { tenantId: actor.tenantId, actorId: actor.userId, actorRole: actor.role, eventType: type, objectType: "contract", objectId: contractId, metadata: { email } });
}

/** True when the address is already a signer or the assignee (whatever the assignee's status) of the contract. */
export function isPartyAddress(db: Database, contractId: string, email: string): boolean {
  return !!db
    .query(
      `SELECT 1 FROM contract_signers cs JOIN signer_identities si ON si.id = cs.signer_identity_id WHERE cs.contract_id = ?1 AND si.email_normalized = ?2
       UNION SELECT 1 FROM contracts c JOIN users u ON u.id = c.assignee_user_id WHERE c.id = ?1 AND u.email_normalized = ?2`
    )
    .get(contractId, email);
}

export function addViewer(db: Database, actor: SessionRecord, contractId: string, v: { email: string; displayName: string | null }): ContractViewer {
  const email = v.email.trim().toLowerCase();
  return db.transaction(() => {
    assertEditable(db, actor.tenantId, contractId);
    if (listViewers(db, contractId).length >= MAX_VIEWERS) throw new HttpError(409, "VIEWER_LIMIT", `受取人は ${MAX_VIEWERS} 人までです。`);
    if (isPartyAddress(db, contractId, email) || db.query("SELECT 1 FROM contract_viewers WHERE contract_id = ?1 AND email_normalized = ?2").get(contractId, email)) {
      throw new HttpError(409, "VIEWER_CONFLICT", "このメールアドレスは、署名者・担当者・受取人にすでにいます。");
    }
    const row = { id: uuidv7(), email_normalized: email, display_name: v.displayName, added_by_user_id: actor.userId, created_at: new Date().toISOString() };
    db.query("INSERT INTO contract_viewers (id, tenant_id, contract_id, email_normalized, display_name, added_by_user_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
      .run(row.id, actor.tenantId, contractId, email, v.displayName, actor.userId, row.created_at);
    audit(db, actor, contractId, "CONTRACT_VIEWER_ADDED", email);
    return toViewer(row);
  })();
}

export function removeViewer(db: Database, actor: SessionRecord, contractId: string, viewerId: string): void {
  db.transaction(() => {
    assertEditable(db, actor.tenantId, contractId);
    const v = db.query("SELECT email_normalized FROM contract_viewers WHERE id = ?1 AND contract_id = ?2").get(viewerId, contractId) as { email_normalized: string } | null;
    if (!v) throw new HttpError(404, "VIEWER_NOT_FOUND", "Viewer not found");
    db.query("DELETE FROM contract_viewers WHERE id = ?1").run(viewerId);
    audit(db, actor, contractId, "CONTRACT_VIEWER_REMOVED", v.email_normalized);
  })();
}

/** Copies the recipients of a superseded contract to its replacement (audited on the new contract). Returns how many. */
export function copyViewers(db: Database, fromContractId: string, toContractId: string, actorUserId: string): number {
  const actor = db.query("SELECT tenant_id, role FROM users WHERE id = ?1").get(actorUserId) as { tenant_id: string; role: string };
  const now = new Date().toISOString();
  const rows = db.query("SELECT * FROM contract_viewers WHERE contract_id = ?1 ORDER BY created_at ASC, id ASC").all(fromContractId) as Array<{ tenant_id: string; email_normalized: string; display_name: string | null }>;
  for (const r of rows) {
    db.query("INSERT INTO contract_viewers (id, tenant_id, contract_id, email_normalized, display_name, added_by_user_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
      .run(uuidv7(), r.tenant_id, toContractId, r.email_normalized, r.display_name, actorUserId, now);
    appendAuditEvent(db, { tenantId: actor.tenant_id, actorId: actorUserId, actorRole: actor.role, eventType: "CONTRACT_VIEWER_ADDED", objectType: "contract", objectId: toContractId, metadata: { email: r.email_normalized } });
  }
  return rows.length;
}
