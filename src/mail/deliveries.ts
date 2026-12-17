// Delivery records: one row per send attempt. Rows left "sending" by a crash become "unknown" at startup.
import type { Database } from "bun:sqlite";
import { uuidv7 } from "../crypto/hashing.ts";
import type { SendOutcome } from "./sender.ts";

export type MailKind = "invite" | "completion" | "evidence" | "test";
export interface DeliveryRow {
  id: string;
  kind: MailKind;
  toAddress: string;
  status: "sending" | "sent" | "failed" | "unknown";
  command: string | null;
  response: string | null;
  createdAt: string;
  finishedAt: string | null;
}

export function startDelivery(
  db: Database,
  r: { tenantId: string; contractId: string | null; contractSignerId: string | null; kind: MailKind; to: string },
  now: Date,
): string {
  const id = uuidv7();
  db.query(
    "INSERT INTO mail_deliveries (id, tenant_id, contract_id, contract_signer_id, kind, to_address, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'sending', ?)"
  ).run(id, r.tenantId, r.contractId, r.contractSignerId, r.kind, r.to, now.toISOString());
  return id;
}

export function finishDelivery(db: Database, id: string, outcome: SendOutcome, now: Date): void {
  if (outcome.ok) {
    db.query("UPDATE mail_deliveries SET status = 'sent', message_id = ?, finished_at = ? WHERE id = ?").run(outcome.messageId, now.toISOString(), id);
  } else {
    db.query("UPDATE mail_deliveries SET status = 'failed', command = ?, response = ?, finished_at = ? WHERE id = ?")
      .run(outcome.command, outcome.response.slice(0, 500), now.toISOString(), id);
  }
}

function where(q: { contractSignerId?: string; contractId?: string; kind: MailKind }): { sql: string; args: string[] } {
  const parts = ["kind = ?"];
  const args: string[] = [q.kind];
  if (q.contractSignerId !== undefined) { parts.push("contract_signer_id = ?"); args.push(q.contractSignerId); }
  if (q.contractId !== undefined) { parts.push("contract_id = ?"); args.push(q.contractId); }
  return { sql: parts.join(" AND "), args };
}

export function latestDelivery(
  db: Database,
  q: { contractSignerId?: string; contractId?: string; kind: MailKind; to?: string },
): DeliveryRow | null {
  const w = where(q);
  if (q.to !== undefined) { w.sql += " AND to_address = ?"; w.args.push(q.to); }
  const r = db.query(`SELECT * FROM mail_deliveries WHERE ${w.sql} ORDER BY created_at DESC, id DESC LIMIT 1`).get(...w.args) as Record<string, unknown> | null;
  if (!r) return null;
  return {
    id: r["id"] as string,
    kind: r["kind"] as MailKind,
    toAddress: r["to_address"] as string,
    status: r["status"] as DeliveryRow["status"],
    command: r["command"] as string | null,
    response: r["response"] as string | null,
    createdAt: r["created_at"] as string,
    finishedAt: r["finished_at"] as string | null,
  };
}

export function countDeliveriesSince(
  db: Database,
  q: { contractSignerId?: string; contractId?: string; kind: MailKind; sinceIso: string },
): number {
  const w = where(q);
  const r = db.query(`SELECT COUNT(*) AS n FROM mail_deliveries WHERE ${w.sql} AND created_at >= ?`).get(...w.args, q.sinceIso) as { n: number };
  return r.n;
}

export function hasDelivery(db: Database, contractId: string, kind: MailKind): boolean {
  return db.query("SELECT 1 FROM mail_deliveries WHERE contract_id = ? AND kind = ? AND status IN ('sent', 'sending', 'unknown') LIMIT 1").get(contractId, kind) !== null;
}

export function markStaleSending(db: Database, now: Date): number {
  return db.query("UPDATE mail_deliveries SET status = 'unknown', finished_at = ? WHERE status = 'sending'").run(now.toISOString()).changes;
}
