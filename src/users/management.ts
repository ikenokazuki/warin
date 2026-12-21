// Role changes, disabling, passkey reissue and contract handover. Each runs in one transaction that also counts the owners.
import type { Database } from "bun:sqlite";
import { HttpError } from "../api/middleware/security.ts";
import type { SessionRecord } from "../auth/sessions.ts";
import { assertAssignableUser, reassignContract } from "../contracts/assignee.ts";
import { appendAuditEvent, type AuditEventType } from "../evidence/audit-chain.ts";
import { createUserInvite, type UserInviteRow } from "./invites.ts";

export class UserManagementError extends HttpError {}

type Role = SessionRecord["role"];
interface Target { id: string; email: string; displayName: string; role: Role; status: "active" | "disabled" }

const OWNER_ONLY = "所有者を変える・止める・パスキーを作り直す・誰かを所有者にするのは、所有者だけができます。";

/** owner or admin; owner when an owner is involved (the target's role or the role being given). */
function requireMayManage(role: string | undefined, involved: Role[]): void {
  if (role !== "owner" && role !== "admin") throw new UserManagementError(403, "FORBIDDEN", "Insufficient role privileges");
  if (involved.includes("owner") && role !== "owner") throw new UserManagementError(403, "OWNER_ONLY", OWNER_ONLY);
}

/**
 * The checks every operation shares, then `apply`, all in one IMMEDIATE transaction. The session's role is checked
 * first; after the owner count, the actor's role and status are read again, so an actor demoted or disabled while
 * this request was in flight cannot act.
 */
function manage<T>(
  db: Database,
  actor: SessionRecord,
  userId: string,
  o: { newRole?: Role; dropsOwner?: (t: Target) => boolean },
  apply: (t: Target, nowIso: string) => T
): T {
  return db
    .transaction((): T => {
      if (userId === actor.userId) throw new UserManagementError(409, "SELF_CHANGE_FORBIDDEN", "自分自身の役割の変更・停止・パスキーの作り直し・担当の移し替えはできません。");
      const t = db
        .query("SELECT id, email_normalized AS email, display_name AS displayName, role, status FROM users WHERE id = ?1 AND tenant_id = ?2")
        .get(userId, actor.tenantId) as Target | null;
      if (!t) throw new UserManagementError(404, "USER_NOT_FOUND", "ユーザーが見つかりません。");
      const involved = o.newRole ? [t.role, o.newRole] : [t.role];
      requireMayManage(actor.role, involved);
      if (o.dropsOwner?.(t)) {
        const others = db
          .query("SELECT COUNT(*) AS n FROM users WHERE tenant_id = ?1 AND role = 'owner' AND status = 'active' AND id != ?2")
          .get(actor.tenantId, t.id) as { n: number };
        if (others.n === 0) throw new UserManagementError(409, "LAST_OWNER", "有効な所有者が 1 人もいなくなるため、できません。");
      }
      const me = db.query("SELECT role, status FROM users WHERE id = ?1 AND tenant_id = ?2").get(actor.userId, actor.tenantId) as { role: Role; status: string } | null;
      requireMayManage(me?.status === "active" ? me.role : undefined, involved);
      return apply(t, new Date().toISOString());
    })
    .immediate();
}

const audit = (db: Database, actor: SessionRecord, eventType: AuditEventType, userId: string, metadata?: Record<string, unknown>) =>
  appendAuditEvent(db, {
    tenantId: actor.tenantId,
    actorId: actor.userId,
    actorRole: actor.role,
    authMethod: actor.authMethod,
    eventType,
    objectType: "user",
    objectId: userId,
    ...(metadata ? { metadata } : {}),
  });

const activeOwner = (t: Target) => t.role === "owner" && t.status === "active";

export function changeUserRole(db: Database, actor: SessionRecord, userId: string, role: Role): void {
  manage(db, actor, userId, { newRole: role, dropsOwner: (t) => activeOwner(t) && role !== "owner" }, (t, now) => {
    if (t.role === role) return;
    db.query("UPDATE users SET role = ?1, updated_at = ?2 WHERE id = ?3").run(role, now, t.id);
    audit(db, actor, "USER_ROLE_CHANGED", t.id, { from: t.role, to: role });
  });
}

/** Keeps the passkeys (a resume brings them back); ends the sessions so a resume does not revive them. */
export function disableUser(db: Database, actor: SessionRecord, userId: string): void {
  manage(db, actor, userId, { dropsOwner: activeOwner }, (t, now) => {
    if (t.status === "disabled") return;
    db.query("UPDATE users SET status = 'disabled', disabled_at = ?1, updated_at = ?1 WHERE id = ?2").run(now, t.id);
    db.query("UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL").run(now, t.id);
    db.query("UPDATE user_invites SET revoked_at = ?1 WHERE target_user_id = ?2 AND used_at IS NULL AND revoked_at IS NULL").run(now, t.id);
    audit(db, actor, "USER_DISABLED", t.id);
  });
}

export function enableUser(db: Database, actor: SessionRecord, userId: string): void {
  manage(db, actor, userId, {}, (t, now) => {
    if (t.status === "active") return;
    db.query("UPDATE users SET status = 'active', disabled_at = NULL, updated_at = ?1 WHERE id = ?2").run(now, t.id);
    audit(db, actor, "USER_ENABLED", t.id);
  });
}

/** For a lost or stolen passkey: ends every passkey and session of the user, then issues the invite. Works on a disabled user too. */
export function reissuePasskey(db: Database, actor: SessionRecord, userId: string): { invite: UserInviteRow; rawToken: string } {
  return manage(db, actor, userId, {}, (t, now) => {
    const passkeys = db.query("UPDATE webauthn_credentials SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL").run(now, t.id).changes;
    const sessions = db.query("UPDATE sessions SET revoked_at = ?1 WHERE user_id = ?2 AND revoked_at IS NULL").run(now, t.id).changes;
    const issued = createUserInvite(db, { tenantId: actor.tenantId, email: t.email, displayName: t.displayName, role: t.role, targetUserId: t.id, createdByUserId: actor.userId });
    audit(db, actor, "USER_PASSKEY_REISSUED", t.id, { inviteId: issued.invite.id, passkeys, sessions });
    return issued;
  });
}

/** Moves every contract assigned to fromUserId; each move is audited as CONTRACT_ASSIGNEE_CHANGED. */
export function transferContracts(db: Database, actor: SessionRecord, fromUserId: string, toUserId: string): number {
  return manage(db, actor, fromUserId, {}, (t) => {
    assertAssignableUser(db, actor.tenantId, toUserId);
    if (toUserId === t.id) return 0;
    const ids = db.query("SELECT id FROM contracts WHERE tenant_id = ?1 AND assignee_user_id = ?2 ORDER BY created_at, id").all(actor.tenantId, t.id) as Array<{ id: string }>;
    for (const { id } of ids) reassignContract(db, { tenantId: actor.tenantId, contractId: id, toUserId, actorUserId: actor.userId });
    return ids.length;
  });
}
