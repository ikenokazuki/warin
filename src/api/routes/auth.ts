import { Hono, type Context } from "hono";
import { deleteCookie, setCookie } from "hono/cookie";
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { z } from "zod";
import {
  createSession,
  requireRecentReauth,
  revokeSessionById,
  type SessionRecord,
} from "../../auth/sessions.ts";
import {
  createWebAuthnAuthenticationChallenge,
  createWebAuthnRegistrationChallenge,
  verifyAndStoreWebAuthnRegistration,
  verifyWebAuthnAssertion,
} from "../../auth/webauthn.ts";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { acceptUserInvite, findAcceptableUserInvite, findUserInviteByToken } from "../../users/invites.ts";
import { HttpError, requireSession, SESSION_COOKIE_NAME } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

export function createAuthRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

  // A stolen session must not add a lasting passkey: adding to an account that already has one needs a recent login,
  // checked at both steps so the challenge's own lifetime does not stretch the window.
  const requireReauthToAddPasskey = (session: SessionRecord) => {
    const hasPasskey = services.db
      .query("SELECT 1 FROM webauthn_credentials WHERE user_id = ?1 AND revoked_at IS NULL LIMIT 1")
      .get(session.userId);
    if (hasPasskey) requireRecentReauth(session);
  };

  const setSessionCookie = (c: Context<HonoAppEnv>, rawToken: string) =>
    setCookie(c, SESSION_COOKIE_NAME, rawToken, {
      httpOnly: true,
      secure: services.config.secureCookies,
      sameSite: "Lax",
      path: "/",
      maxAge: Math.floor(APP_PROTOCOL_CONSTANTS.SESSION_MAX_TTL_MS / 1000),
    });

  r.get("/me", (c) => {
    const session = c.get("session");
    if (!session) {
      return c.json({ authenticated: false }, 200);
    }
    const tenant = services.db
      .query("SELECT name FROM tenants WHERE id = ?1")
      .get(session.tenantId) as { name: string } | null;
    const userRow = services.db
      .query("SELECT email_normalized FROM users WHERE id = ?1")
      .get(session.userId) as { email_normalized: string | null } | null;
    return c.json({
      authenticated: true,
      user: {
        id: session.userId,
        tenantId: session.tenantId,
        tenantName: tenant?.name ?? "",
        role: session.role,
        displayName: session.displayName,
        emailNormalized: userRow?.email_normalized ?? null,
        authMethod: session.authMethod,
      },
      csrfToken: session.csrfSecret,
    });
  });

  r.post("/webauthn/register/options", async (c) => {
    const session = requireSession(c);
    requireReauthToAddPasskey(session);
    const user = services.db
      .query("SELECT id, display_name, email_normalized FROM users WHERE id = ?1")
      .get(session.userId) as {
      id: string;
      display_name: string;
      email_normalized: string | null;
    };

    const res = await createWebAuthnRegistrationChallenge(services.db, {
      flowType: "register_user",
      rpName: services.config.rpName,
      rpId: services.config.rpId,
      expectedOrigin: services.config.expectedOrigin,
      userId: user.id,
      userName: user.email_normalized ?? `user-${user.id}`,
      userDisplayName: user.display_name,
    });
    return c.json(res);
  });

  r.post("/webauthn/register/verify", async (c) => {
    const session = requireSession(c);
    requireReauthToAddPasskey(session);
    const body = z
      .object({
        challengeId: z.string().min(1),
        response: z.unknown(),
      })
      .parse(await c.req.json());

    const verified = await verifyAndStoreWebAuthnRegistration(services.db, {
      challengeId: body.challengeId,
      flowType: "register_user",
      response: body.response as RegistrationResponseJSON,
      credentialUserId: session.userId,
      // The session ended during the await (the user was disabled or got a passkey reissue): store nothing.
      beforeStore: () => {
        if (!services.db.query("SELECT 1 FROM sessions WHERE id = ?1 AND revoked_at IS NULL").get(session.id)) {
          throw new HttpError(401, "UNAUTHORIZED", "Authentication required");
        }
      },
    });

    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: "webauthn",
      eventType: "WEBAUTHN_REGISTERED",
      objectType: "webauthn_credential",
      objectId: verified.credentialRecordId,
    });

    return c.json(verified);
  });

  r.post("/webauthn/authenticate/options", async (c) => {
    const body = z
      .object({
        email: z.string().email().optional(),
        userId: z.string().optional(),
      })
      .parse(await c.req.json().catch(() => ({})));

    const user = body.userId
      ? (services.db
          .query("SELECT id, tenant_id FROM users WHERE id = ?1 AND status = 'active'")
          .get(body.userId) as { id: string; tenant_id: string } | null)
      : body.email
        ? (services.db
            .query("SELECT id, tenant_id FROM users WHERE email_normalized = ?1 AND status = 'active'")
            .get(body.email.trim().toLowerCase()) as { id: string; tenant_id: string } | null)
        : (services.db
            .query("SELECT id, tenant_id FROM users WHERE role = 'owner' AND status = 'active' LIMIT 1")
            .get() as { id: string; tenant_id: string } | null);

    if (!user) {
      throw new HttpError(404, "USER_NOT_FOUND", "Active user not found");
    }

    const res = await createWebAuthnAuthenticationChallenge(services.db, {
      flowType: "auth_user",
      rpId: services.config.rpId,
      expectedOrigin: services.config.expectedOrigin,
      userId: user.id,
    });
    return c.json({ ...res, userId: user.id });
  });

  r.post("/webauthn/authenticate/verify", async (c) => {
    const body = z
      .object({
        challengeId: z.string().min(1),
        response: z.unknown(),
      })
      .parse(await c.req.json());

    const summary = await verifyWebAuthnAssertion(services.db, {
      challengeId: body.challengeId,
      flowType: "auth_user",
      response: body.response as AuthenticationResponseJSON,
    });

    if (!summary.userId) {
      throw new HttpError(400, "USER_ID_MISSING", "Credential is not bound to an internal user");
    }

    const user = services.db
      .query("SELECT id, tenant_id, role, display_name, status FROM users WHERE id = ?1")
      .get(summary.userId) as {
      id: string;
      tenant_id: string;
      role: string;
      display_name: string;
      status: string;
    };
    // Disabled after the challenge was issued: refuse before touching any session.
    if (user.status !== "active") throw new HttpError(403, "USER_DISABLED", "このユーザーは停止中です。管理者に再開を頼んでください。");

    // The session goes to the passkey's owner, never to whoever was logged in before.
    const existingSession = c.get("session");
    if (existingSession) revokeSessionById(services.db, existingSession.id);
    const issued = createSession(services.db, {
      userId: user.id,
      tenantId: user.tenant_id,
      authMethod: "webauthn",
    });

    setSessionCookie(c, issued.rawToken);

    appendAuditEvent(services.db, {
      tenantId: user.tenant_id,
      actorId: user.id,
      actorRole: user.role,
      authMethod: "webauthn",
      eventType: "USER_LOGIN",
      objectType: "session",
      objectId: issued.session.id,
      metadata: {
        credentialId: summary.credentialId,
        counterAnomalyWarning: summary.counterAnomalyWarning,
      },
    });

    return c.json({
      authenticated: true,
      user: {
        id: user.id,
        tenantId: user.tenant_id,
        role: user.role,
        displayName: user.display_name,
      },
      csrfToken: issued.session.csrfSecret,
    });
  });

  // Invites (before login): the token in the path is the credential, so it never reaches a log line or audit row.
  r.get("/invites/:token", (c) => {
    const invite = findUserInviteByToken(services.db, c.req.param("token"));
    const names = services.db
      .query("SELECT t.name AS tenantName, u.display_name AS invitedBy FROM tenants t JOIN users u ON u.id = ?2 WHERE t.id = ?1")
      .get(invite.tenantId, invite.createdByUserId) as { tenantName: string; invitedBy: string };
    return c.json({
      ...names,
      role: invite.role,
      email: invite.email,
      displayName: invite.displayName,
      kind: invite.targetUserId === null ? "new" : "reissue",
      expiresAt: invite.expiresAt,
    });
  });

  r.post("/invites/:token/register/options", async (c) => {
    const invite = findAcceptableUserInvite(services.db, c.req.param("token"));
    const res = await createWebAuthnRegistrationChallenge(services.db, {
      flowType: "register_user",
      rpName: services.config.rpName,
      rpId: services.config.rpId,
      expectedOrigin: services.config.expectedOrigin,
      ...(invite.targetUserId ? { userId: invite.targetUserId } : {}),
      userName: invite.email,
      userDisplayName: invite.displayName,
    });
    // Only the newest challenge can accept the invite (see acceptUserInvite).
    services.db.query("UPDATE user_invites SET challenge_id = ?1 WHERE id = ?2").run(res.challengeId, invite.id);
    return c.json({ challengeId: res.challengeId, options: res.options });
  });

  r.post("/invites/:token/register/verify", async (c) => {
    const token = c.req.param("token");
    const body = z.object({ challengeId: z.string().min(1), response: z.unknown() }).parse(await c.req.json());
    const invite = findAcceptableUserInvite(services.db, token);
    // The checks above run before the passkey's verification is awaited; the claim, the user, the passkey
    // and the session are written in one transaction after it, so only one of two concurrent requests wins.
    let issued: ReturnType<typeof acceptUserInvite> | undefined;
    const verified = await verifyAndStoreWebAuthnRegistration(services.db, {
      challengeId: body.challengeId,
      flowType: "register_user",
      response: body.response as RegistrationResponseJSON,
      credentialUserId: invite.newUserId,
      beforeStore: () => {
        issued = acceptUserInvite(services.db, token, body.challengeId);
      },
    });
    const { session, rawToken } = issued!;
    const existingSession = c.get("session");
    if (existingSession) revokeSessionById(services.db, existingSession.id);
    setSessionCookie(c, rawToken);
    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: "webauthn",
      eventType: "WEBAUTHN_REGISTERED",
      objectType: "webauthn_credential",
      objectId: verified.credentialRecordId,
    });
    return c.json({ userId: session.userId, role: session.role, csrfToken: session.csrfSecret });
  });

  r.post("/logout", (c) => {
    const session = c.get("session");
    if (session) {
      revokeSessionById(services.db, session.id);
      appendAuditEvent(services.db, {
        tenantId: session.tenantId,
        actorId: session.userId,
        actorRole: session.role,
        eventType: "USER_LOGOUT",
        objectType: "session",
        objectId: session.id,
      });
    }
    deleteCookie(c, SESSION_COOKIE_NAME, { path: "/" });
    return c.json({ ok: true });
  });

  return r;
}
