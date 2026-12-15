import type { Database } from "bun:sqlite";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { randomTokenBase64Url, sha256Hex, uuidv7 } from "../crypto/hashing.ts";

export interface SignerSessionRecord {
  id: string;
  tenantId: string;
  signerIdentityId: string;
  csrfSecret: string;
  lastActiveAt: string;
  expiresAt: string;
}

export function createSignerSession(
  db: Database,
  opts: { tenantId: string; signerIdentityId: string; nowMs?: number }
): { rawToken: string; session: SignerSessionRecord } {
  const nowMs = opts.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + APP_PROTOCOL_CONSTANTS.SESSION_MAX_TTL_MS).toISOString();
  const rawToken = randomTokenBase64Url(32);
  const csrfSecret = randomTokenBase64Url(24);
  const id = uuidv7();
  db.query(
    `INSERT INTO signer_sessions (id, tenant_id, signer_identity_id, token_hash, csrf_secret, last_active_at, expires_at, created_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?6)`
  ).run(id, opts.tenantId, opts.signerIdentityId, sha256Hex(rawToken), csrfSecret, nowIso, expiresAt);
  return {
    rawToken,
    session: { id, tenantId: opts.tenantId, signerIdentityId: opts.signerIdentityId, csrfSecret, lastActiveAt: nowIso, expiresAt },
  };
}

export function verifySignerSession(db: Database, rawToken: string, nowMs: number = Date.now()): SignerSessionRecord | null {
  if (!rawToken || rawToken.length < 16) return null;
  const row = db
    .query(
      `SELECT id, tenant_id, signer_identity_id, csrf_secret, last_active_at, expires_at, revoked_at
       FROM signer_sessions WHERE token_hash = ?1`
    )
    .get(sha256Hex(rawToken)) as {
    id: string;
    tenant_id: string;
    signer_identity_id: string;
    csrf_secret: string;
    last_active_at: string;
    expires_at: string;
    revoked_at: string | null;
  } | null;
  if (!row || row.revoked_at !== null) return null;
  if (nowMs > Date.parse(row.expires_at) || nowMs - Date.parse(row.last_active_at) > APP_PROTOCOL_CONSTANTS.SESSION_IDLE_TTL_MS) {
    revokeSignerSession(db, row.id, nowMs);
    return null;
  }
  const nowIso = new Date(nowMs).toISOString();
  db.query("UPDATE signer_sessions SET last_active_at = ?1 WHERE id = ?2").run(nowIso, row.id);
  return {
    id: row.id,
    tenantId: row.tenant_id,
    signerIdentityId: row.signer_identity_id,
    csrfSecret: row.csrf_secret,
    lastActiveAt: nowIso,
    expiresAt: row.expires_at,
  };
}

export function revokeSignerSession(db: Database, id: string, nowMs: number = Date.now()): void {
  db.query("UPDATE signer_sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL").run(new Date(nowMs).toISOString(), id);
}
