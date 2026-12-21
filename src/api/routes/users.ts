import { Hono, type Context } from "hono";
import { z } from "zod";
import { requireRecentReauth, type SessionRecord } from "../../auth/sessions.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { assertUserInviteMailable } from "../../mail/notifier.ts";
import { createUserInvite, revokeUserInvite, USER_INVITE_COLUMNS, type UserInviteRow } from "../../users/invites.ts";
import { changeUserRole, disableUser, enableUser, reissuePasskey, transferContracts } from "../../users/management.ts";
import { HttpError, requireSession } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";
import { mailHttpError } from "./contracts.ts";

const ROLES = ["owner", "admin", "operator", "auditor"] as const;
const OWNER_ONLY = "所有者の招待と、その取り消し・出し直しは、所有者だけができます。";

/** What the list and the create response show of an invite: never the token or its URL. */
const inviteView = (i: UserInviteRow) => ({
  id: i.id,
  email: i.email,
  displayName: i.displayName,
  role: i.role,
  kind: i.targetUserId === null ? "new" : "reissue",
  expiresAt: i.expiresAt,
  createdAt: i.createdAt,
});

export function createUserRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();
  const { db } = services;

  const requireManager = (c: Context<HonoAppEnv>): SessionRecord => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    return session;
  };
  const requireOwnerFor = (session: SessionRecord, role: string) => {
    if (role === "owner" && session.role !== "owner") throw new HttpError(403, "OWNER_ONLY", OWNER_ONLY);
  };
  /** An unused, unrevoked invite of the session's tenant (expired ones can still be reissued). */
  const liveInvite = (session: SessionRecord, id: string): UserInviteRow => {
    const invite = db
      .query(`SELECT ${USER_INVITE_COLUMNS} FROM user_invites WHERE id = ?1 AND tenant_id = ?2 AND used_at IS NULL AND revoked_at IS NULL`)
      .get(id, session.tenantId) as UserInviteRow | null;
    if (!invite) throw new HttpError(404, "INVITE_NOT_FOUND", "招待が見つかりません。");
    requireOwnerFor(session, invite.role);
    return invite;
  };

  /** Creates the invite (and its audit) with `create`; with sendMail, checks the mail first and mails it. The URL appears only in this response. */
  const issue = async (
    c: Context<HonoAppEnv>,
    session: SessionRecord,
    email: string,
    sendMail: boolean | undefined,
    create: () => { invite: UserInviteRow; rawToken: string }
  ) => {
    const notifier = services.mailNotifier;
    if (sendMail) {
      if (!notifier) throw new HttpError(409, "MAIL_SENDING_DISABLED", "メールの送信は有効になっていません。");
      try {
        assertUserInviteMailable(db, services.dataMwk32, email.trim().toLowerCase());
      } catch (e) {
        throw mailHttpError(e);
      }
    }
    const { invite, rawToken } = create();
    const actor = { tenantId: session.tenantId, userId: session.userId, role: session.role, authMethod: session.authMethod };
    let delivery: { ok: true } | { ok: false; command: string | null; response: string } | undefined;
    if (sendMail && notifier) {
      try {
        const outcome = await notifier.sendUserInvite({ inviteId: invite.id, rawToken, actor });
        delivery = outcome.ok ? { ok: true } : { ok: false, command: outcome.command, response: outcome.response };
      } catch (e) {
        throw mailHttpError(e);
      }
    }
    return c.json({ invite: inviteView(invite), url: `${services.config.expectedOrigin}/join/${rawToken}`, ...(delivery ? { delivery } : {}) }, 201);
  };

  /** A new-person invite or an invite reissue, audited as USER_INVITED. */
  const inviteAndAudit = (session: SessionRecord, i: { email: string; displayName: string; role: SessionRecord["role"]; targetUserId: string | null }) => () => {
    const issued = createUserInvite(db, { tenantId: session.tenantId, ...i, createdByUserId: session.userId });
    appendAuditEvent(db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType: "USER_INVITED",
      objectType: "user_invite",
      objectId: issued.invite.id,
      metadata: { email: issued.invite.email, role: issued.invite.role, kind: inviteView(issued.invite).kind },
    });
    return issued;
  };

  r.get("/", (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    const users = db
      .query(
        `SELECT u.id, u.display_name AS displayName, u.email_normalized AS email, u.role, u.status,
                (SELECT COUNT(*) FROM webauthn_credentials w WHERE w.user_id = u.id AND w.revoked_at IS NULL) AS passkeys,
                (SELECT MAX(s.created_at) FROM sessions s WHERE s.user_id = u.id) AS lastLoginAt,
                (SELECT COUNT(*) FROM contracts k WHERE k.assignee_user_id = u.id) AS assignedContracts
         FROM users u WHERE u.tenant_id = ?1 ORDER BY u.created_at, u.id`
      )
      .all(session.tenantId);
    const invites = (
      db
        .query(
          `SELECT ${USER_INVITE_COLUMNS} FROM user_invites
           WHERE tenant_id = ?1 AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?2 ORDER BY created_at, id`
        )
        .all(session.tenantId, new Date().toISOString()) as UserInviteRow[]
    ).map(inviteView);
    return c.json({ users, invites });
  });

  r.post("/invites", async (c) => {
    const session = requireManager(c);
    const body = z
      .object({
        email: z.string().trim().toLowerCase().email().max(255),
        displayName: z.string().trim().min(1).max(120),
        role: z.enum(ROLES),
        sendMail: z.boolean().optional(),
      })
      .parse(await c.req.json());
    requireOwnerFor(session, body.role);
    return issue(c, session, body.email, body.sendMail, inviteAndAudit(session, { email: body.email, displayName: body.displayName, role: body.role, targetUserId: null }));
  });

  r.post("/invites/:id/reissue", async (c) => {
    const session = requireManager(c);
    const body = z.object({ sendMail: z.boolean().optional() }).parse(await c.req.json().catch(() => ({})));
    const old = liveInvite(session, c.req.param("id"));
    return issue(c, session, old.email, body.sendMail, inviteAndAudit(session, { email: old.email, displayName: old.displayName, role: old.role, targetUserId: old.targetUserId }));
  });

  r.post("/invites/:id/revoke", (c) => {
    const session = requireManager(c);
    const invite = liveInvite(session, c.req.param("id"));
    revokeUserInvite(db, invite.id);
    appendAuditEvent(db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType: "USER_INVITE_REVOKED",
      objectType: "user_invite",
      objectId: invite.id,
      metadata: { email: invite.email, role: invite.role },
    });
    return c.body(null, 204);
  });

  r.put("/:id/role", async (c) => {
    const session = requireManager(c);
    const body = z.object({ role: z.enum(ROLES) }).parse(await c.req.json());
    changeUserRole(db, session, c.req.param("id"), body.role);
    return c.body(null, 204);
  });

  r.post("/:id/disable", (c) => {
    disableUser(db, requireManager(c), c.req.param("id"));
    return c.body(null, 204);
  });

  r.post("/:id/enable", (c) => {
    enableUser(db, requireManager(c), c.req.param("id"));
    return c.body(null, 204);
  });

  r.post("/:id/passkey-reissue", async (c) => {
    const session = requireManager(c);
    const body = z.object({ sendMail: z.boolean().optional() }).parse(await c.req.json().catch(() => ({})));
    const userId = c.req.param("id");
    const user = db.query("SELECT email_normalized AS email FROM users WHERE id = ?1 AND tenant_id = ?2").get(userId, session.tenantId) as { email: string } | null;
    if (!user) throw new HttpError(404, "USER_NOT_FOUND", "ユーザーが見つかりません。");
    // The mail is checked before reissuePasskey revokes anything: a refusal leaves the passkeys and sessions alone.
    return issue(c, session, user.email, body.sendMail, () => reissuePasskey(db, session, userId));
  });

  r.post("/:id/transfer-contracts", async (c) => {
    const session = requireManager(c);
    const body = z.object({ toUserId: z.string().min(1) }).parse(await c.req.json());
    return c.json({ moved: transferContracts(db, session, c.req.param("id"), body.toUserId) });
  });

  return r;
}
