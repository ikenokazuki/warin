// Invites for users who join with a passkey. Only the token's SHA-256 is stored; the token and its URL never reach logs or audit rows.
import type { Database } from "bun:sqlite";
import { HttpError } from "../api/middleware/security.ts";
import { createSession, type IssuedSession, type SessionRecord } from "../auth/sessions.ts";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { randomTokenBase64Url, sha256Hex, uuidv7 } from "../crypto/hashing.ts";
import { appendAuditEvent } from "../evidence/audit-chain.ts";

export const ROLE_LABEL: Record<SessionRecord["role"], string> = { owner: "所有者", admin: "管理者", operator: "担当者", auditor: "監査" };

export class UserInviteError extends HttpError {}

export interface UserInviteRow {
  id: string;
  tenantId: string;
  email: string;
  displayName: string;
  role: SessionRecord["role"];
  targetUserId: string | null;
  newUserId: string;
  expiresAt: string;
  usedAt: string | null;
  revokedAt: string | null;
  createdByUserId: string;
  createdAt: string;
}

// For a passkey reissue, role is the user's current role (what the session will get), not the one stored at creation:
// the creator checks (canGrant, owner-only) must judge the role the invite grants now. Select FROM user_invites unaliased.
export const USER_INVITE_COLUMNS = `id, tenant_id AS tenantId, email_normalized AS email, display_name AS displayName,
  COALESCE((SELECT u.role FROM users u WHERE u.id = user_invites.target_user_id), user_invites.role) AS role,
  target_user_id AS targetUserId, new_user_id AS newUserId, expires_at AS expiresAt, used_at AS usedAt,
  revoked_at AS revokedAt, created_by_user_id AS createdByUserId, created_at AS createdAt`;

const USED = "この招待はすでに使われています。";
const REVOKED = "この招待は取り消されています。招いた人に出し直しを頼んでください。";

/** Revokes the earlier unused invites (same address, or for a passkey reissue the same user), then issues a new one. */
export function createUserInvite(
  db: Database,
  i: { tenantId: string; email: string; displayName: string; role: SessionRecord["role"]; targetUserId: string | null; createdByUserId: string; nowMs?: number }
): { invite: UserInviteRow; rawToken: string } {
  const nowMs = i.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const email = i.email.trim().toLowerCase();
  return db.transaction(() => {
    if (i.targetUserId === null) {
      const existing = db.query("SELECT status FROM users WHERE tenant_id = ?1 AND email_normalized = ?2").get(i.tenantId, email) as { status: string } | null;
      if (existing?.status === "active") throw new UserInviteError(409, "USER_EXISTS", "このメールアドレスの人はすでにユーザーです。");
      if (existing) {
        throw new UserInviteError(409, "USER_DISABLED_EXISTS", "この人は停止中です。再開してください（パスキーを失くしているならパスキーの作り直しを出してください）。");
      }
      db.query("UPDATE user_invites SET revoked_at = ?1 WHERE tenant_id = ?2 AND email_normalized = ?3 AND used_at IS NULL AND revoked_at IS NULL").run(nowIso, i.tenantId, email);
    } else {
      db.query("UPDATE user_invites SET revoked_at = ?1 WHERE target_user_id = ?2 AND used_at IS NULL AND revoked_at IS NULL").run(nowIso, i.targetUserId);
    }
    const rawToken = randomTokenBase64Url(32);
    const invite: UserInviteRow = {
      id: uuidv7(),
      tenantId: i.tenantId,
      email,
      displayName: i.displayName,
      role: i.role,
      targetUserId: i.targetUserId,
      newUserId: i.targetUserId ?? uuidv7(),
      expiresAt: new Date(nowMs + APP_PROTOCOL_CONSTANTS.INVITE_DEFAULT_TTL_MS).toISOString(),
      usedAt: null,
      revokedAt: null,
      createdByUserId: i.createdByUserId,
      createdAt: nowIso,
    };
    db.query(
      `INSERT INTO user_invites (id, tenant_id, email_normalized, display_name, role, target_user_id, new_user_id, token_hash, expires_at, created_by_user_id, created_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`
    ).run(invite.id, invite.tenantId, email, invite.displayName, invite.role, invite.targetUserId, invite.newUserId, sha256Hex(rawToken), invite.expiresAt, invite.createdByUserId, nowIso);
    return { invite, rawToken };
  })();
}

/** The invite behind a token, if it can still be accepted. An invite whose creator may no longer grant its role counts as revoked. */
export function findUserInviteByToken(db: Database, rawToken: string, nowMs: number = Date.now()): UserInviteRow {
  const invite = db.query(`SELECT ${USER_INVITE_COLUMNS} FROM user_invites WHERE token_hash = ?1`).get(sha256Hex(rawToken)) as UserInviteRow | null;
  if (!invite) throw new UserInviteError(404, "INVITE_NOT_FOUND", "この招待は見つかりません。URL を確かめてください。");
  if (invite.usedAt !== null) throw new UserInviteError(410, "INVITE_USED", USED);
  const creator = db.query("SELECT role, status FROM users WHERE id = ?1").get(invite.createdByUserId) as { role: string; status: string } | null;
  const canGrant = creator?.status === "active" && (creator.role === "owner" || (creator.role === "admin" && invite.role !== "owner"));
  if (invite.revokedAt !== null || !canGrant) throw new UserInviteError(410, "INVITE_REVOKED", REVOKED);
  if (nowMs > Date.parse(invite.expiresAt)) throw new UserInviteError(410, "INVITE_EXPIRED", "この招待は期限が切れています。招いた人に出し直しを頼んでください。");
  return invite;
}

/** For registering the passkey: also refuses a passkey reissue while its user is disabled (the invite stays unused). */
export function findAcceptableUserInvite(db: Database, rawToken: string, nowMs: number = Date.now()): UserInviteRow {
  const invite = findUserInviteByToken(db, rawToken, nowMs);
  if (invite.targetUserId !== null) {
    const user = db.query("SELECT status FROM users WHERE id = ?1").get(invite.targetUserId) as { status: string } | null;
    if (user?.status !== "active") throw new UserInviteError(409, "USER_DISABLED", "この人は停止中です。管理者に再開を頼んでください。");
  }
  return invite;
}

/**
 * Call inside the passkey's write transaction: checks the invite again, claims it once for this challenge,
 * creates a new person's user row and the session. A reissue keeps the user's current role.
 */
export function acceptUserInvite(db: Database, rawToken: string, challengeId: string, nowMs: number = Date.now()): IssuedSession {
  const invite = findAcceptableUserInvite(db, rawToken, nowMs);
  const nowIso = new Date(nowMs).toISOString();
  const claimed = db
    .query("UPDATE user_invites SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL AND revoked_at IS NULL AND challenge_id = ?3")
    .run(nowIso, invite.id, challengeId);
  // No change: another tab asked for a newer challenge, or another request claimed the invite first.
  if (claimed.changes !== 1) throw new UserInviteError(410, "INVITE_USED", USED);
  if (invite.targetUserId === null) {
    db.query(
      "INSERT INTO users (id, tenant_id, email_normalized, display_name, role, status, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?6)"
    ).run(invite.newUserId, invite.tenantId, invite.email, invite.displayName, invite.role, nowIso);
  }
  const issued = createSession(db, { userId: invite.newUserId, tenantId: invite.tenantId, authMethod: "webauthn", nowMs });
  appendAuditEvent(db, {
    tenantId: invite.tenantId,
    actorId: invite.newUserId,
    actorRole: issued.session.role,
    authMethod: "webauthn",
    eventType: "USER_INVITE_ACCEPTED",
    objectType: "user_invite",
    objectId: invite.id,
    metadata: { userId: invite.newUserId, role: issued.session.role, kind: invite.targetUserId === null ? "new" : "reissue" },
  });
  return issued;
}

export function revokeUserInvite(db: Database, inviteId: string, nowMs: number = Date.now()): void {
  db.query("UPDATE user_invites SET revoked_at = ?1 WHERE id = ?2 AND used_at IS NULL AND revoked_at IS NULL").run(new Date(nowMs).toISOString(), inviteId);
}
