import type { Database } from "bun:sqlite";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { randomTokenBase64Url, sha256Hex, uuidv7 } from "../crypto/hashing.ts";

export interface SessionRecord {
  id: string;
  userId: string;
  tenantId: string;
  role: "owner" | "admin" | "operator" | "auditor";
  displayName: string;
  csrfSecret: string;
  authMethod: string;
  lastReauthAt: string;
  lastActiveAt: string;
  expiresAt: string;
}

export interface IssuedSession {
  rawToken: string;
  session: SessionRecord;
}

export function createSession(
  db: Database,
  opts: {
    userId: string;
    tenantId: string;
    authMethod: string;
    nowMs?: number;
  }
): IssuedSession {
  const nowMs = opts.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + APP_PROTOCOL_CONSTANTS.SESSION_MAX_TTL_MS).toISOString();

  const user = db
    .query("SELECT role, display_name, status FROM users WHERE id = ?1 AND tenant_id = ?2")
    .get(opts.userId, opts.tenantId) as {
    role: SessionRecord["role"];
    display_name: string;
    status: string;
  } | null;

  if (!user || user.status !== "active") {
    throw new Error("USER_NOT_ACTIVE");
  }

  const rawToken = randomTokenBase64Url(32);
  const tokenHash = sha256Hex(rawToken);
  const csrfSecret = randomTokenBase64Url(24);
  const id = uuidv7();

  db.query(
    `INSERT INTO sessions (
      id, user_id, tenant_id, token_hash, csrf_secret, auth_method,
      last_reauth_at, last_active_at, expires_at, created_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)`
  ).run(
    id,
    opts.userId,
    opts.tenantId,
    tokenHash,
    csrfSecret,
    opts.authMethod,
    nowIso,
    nowIso,
    expiresAt,
    nowIso
  );

  return {
    rawToken,
    session: {
      id,
      userId: opts.userId,
      tenantId: opts.tenantId,
      role: user.role,
      displayName: user.display_name,
      csrfSecret,
      authMethod: opts.authMethod,
      lastReauthAt: nowIso,
      lastActiveAt: nowIso,
      expiresAt,
    },
  };
}

export function verifySession(
  db: Database,
  rawToken: string,
  nowMs: number = Date.now()
): SessionRecord | null {
  if (!rawToken || rawToken.length < 16) return null;
  const tokenHash = sha256Hex(rawToken);

  const row = db
    .query(
      `SELECT s.id, s.user_id, s.tenant_id, s.csrf_secret, s.auth_method,
              s.last_reauth_at, s.last_active_at, s.expires_at, s.revoked_at,
              u.role, u.display_name, u.status AS user_status
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?1`
    )
    .get(tokenHash) as {
    id: string;
    user_id: string;
    tenant_id: string;
    csrf_secret: string;
    auth_method: string;
    last_reauth_at: string;
    last_active_at: string;
    expires_at: string;
    revoked_at: string | null;
    role: SessionRecord["role"];
    display_name: string;
    user_status: string;
  } | null;

  if (!row || row.revoked_at !== null || row.user_status !== "active") {
    return null;
  }

  const expiresMs = Date.parse(row.expires_at);
  const lastActiveMs = Date.parse(row.last_active_at);
  if (
    nowMs > expiresMs ||
    nowMs - lastActiveMs > APP_PROTOCOL_CONSTANTS.SESSION_IDLE_TTL_MS
  ) {
    revokeSessionById(db, row.id, nowMs);
    return null;
  }

  const nowIso = new Date(nowMs).toISOString();
  db.query("UPDATE sessions SET last_active_at = ?1 WHERE id = ?2").run(nowIso, row.id);

  return {
    id: row.id,
    userId: row.user_id,
    tenantId: row.tenant_id,
    role: row.role,
    displayName: row.display_name,
    csrfSecret: row.csrf_secret,
    authMethod: row.auth_method,
    lastReauthAt: row.last_reauth_at,
    lastActiveAt: nowIso,
    expiresAt: row.expires_at,
  };
}

export function rotateSession(
  db: Database,
  oldSessionId: string,
  authMethod: string,
  nowMs: number = Date.now()
): IssuedSession {
  const existing = db
    .query("SELECT user_id, tenant_id FROM sessions WHERE id = ?1 AND revoked_at IS NULL")
    .get(oldSessionId) as { user_id: string; tenant_id: string } | null;

  if (!existing) {
    throw new Error("SESSION_NOT_FOUND");
  }
  revokeSessionById(db, oldSessionId, nowMs);
  return createSession(db, {
    userId: existing.user_id,
    tenantId: existing.tenant_id,
    authMethod,
    nowMs,
  });
}

export function revokeSessionById(
  db: Database,
  sessionId: string,
  nowMs: number = Date.now()
): void {
  db.query("UPDATE sessions SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL").run(
    new Date(nowMs).toISOString(),
    sessionId
  );
}

export function requireRecentReauth(
  session: SessionRecord,
  maxAgeMs = 5 * 60 * 1000,
  nowMs: number = Date.now()
): void {
  const reauthMs = Date.parse(session.lastReauthAt);
  if (!Number.isFinite(reauthMs) || nowMs - reauthMs > maxAgeMs) {
    throw new Error("REAUTH_REQUIRED");
  }
}
