import { Hono } from "hono";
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
} from "../../auth/sessions.ts";
import {
  confirmTotpEnrollment,
  enrollTotp,
  verifyConfirmedTotpOrRecovery,
} from "../../auth/totp.ts";
import {
  createWebAuthnAuthenticationChallenge,
  createWebAuthnRegistrationChallenge,
  verifyAndStoreWebAuthnRegistration,
  verifyWebAuthnAssertion,
} from "../../auth/webauthn.ts";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { HttpError, requireSession, SESSION_COOKIE_NAME } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

export function createAuthRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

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

  // Signing intents need the issuer's email; installs set up before it was required can add it here.
  r.put("/me/email", async (c) => {
    const session = requireSession(c);
    requireRecentReauth(session);
    const { email } = z
      .object({ email: z.string().trim().toLowerCase().email().max(254) })
      .parse(await c.req.json());
    const taken = services.db
      .query("SELECT 1 FROM users WHERE tenant_id = ?1 AND email_normalized = ?2 AND id <> ?3")
      .get(session.tenantId, email, session.userId);
    if (taken) throw new HttpError(409, "USER_EMAIL_ALREADY_USED", "Another user already has this email");
    const before = services.db
      .query("SELECT email_normalized FROM users WHERE id = ?1")
      .get(session.userId) as { email_normalized: string | null } | null;
    services.db
      .query("UPDATE users SET email_normalized = ?1, updated_at = ?2 WHERE id = ?3")
      .run(email, new Date().toISOString(), session.userId);
    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType: "USER_EMAIL_UPDATED",
      objectType: "user",
      objectId: session.userId,
      metadata: { previousEmail: before?.email_normalized ?? null, email },
    });
    return c.json({ emailNormalized: email });
  });

  r.post("/webauthn/register/options", async (c) => {
    const session = requireSession(c);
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
      .query("SELECT id, tenant_id, role, display_name FROM users WHERE id = ?1")
      .get(summary.userId) as {
      id: string;
      tenant_id: string;
      role: string;
      display_name: string;
    };

    // The session goes to the passkey's owner, never to whoever was logged in before.
    const existingSession = c.get("session");
    if (existingSession) revokeSessionById(services.db, existingSession.id);
    const issued = createSession(services.db, {
      userId: user.id,
      tenantId: user.tenant_id,
      authMethod: "webauthn",
    });

    setCookie(c, SESSION_COOKIE_NAME, issued.rawToken, {
      httpOnly: true,
      secure: services.config.secureCookies,
      sameSite: "Lax",
      path: "/",
      maxAge: Math.floor(APP_PROTOCOL_CONSTANTS.SESSION_MAX_TTL_MS / 1000),
    });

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

  r.post("/totp/enroll", (c) => {
    const session = requireSession(c);
    const enrolled = enrollTotp(services.db, services.dataMwk32, {
      userId: session.userId,
      accountLabel: session.displayName,
    });
    return c.json(enrolled);
  });

  r.post("/totp/confirm", async (c) => {
    const session = requireSession(c);
    const body = z
      .object({
        totpCredentialId: z.string().min(1),
        code: z.string().length(6),
      })
      .parse(await c.req.json());

    const ok = confirmTotpEnrollment(
      services.db,
      services.dataMwk32,
      body.totpCredentialId,
      body.code
    );
    if (!ok) {
      throw new HttpError(400, "TOTP_INVALID_CODE", "Invalid confirmation code");
    }

    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType: "TOTP_ENROLLED",
      objectType: "totp_credential",
      objectId: body.totpCredentialId,
    });
    return c.json({ confirmed: true });
  });

  r.post("/totp/authenticate", async (c) => {
    const body = z
      .object({
        email: z.string().email().optional(),
        userId: z.string().optional(),
        code: z.string().min(6).max(32),
      })
      .parse(await c.req.json());

    const user = body.userId
      ? (services.db
          .query("SELECT id, tenant_id, role, display_name FROM users WHERE id = ?1 AND status = 'active'")
          .get(body.userId) as { id: string; tenant_id: string; role: string; display_name: string } | null)
      : (services.db
          .query(
            "SELECT id, tenant_id, role, display_name FROM users WHERE email_normalized = ?1 AND status = 'active'"
          )
          .get((body.email ?? "").trim().toLowerCase()) as {
          id: string;
          tenant_id: string;
          role: string;
          display_name: string;
        } | null);

    if (!user) throw new HttpError(401, "AUTH_FAILED", "Invalid credentials");

    const check = verifyConfirmedTotpOrRecovery(services.db, services.dataMwk32, {
      userId: user.id,
      code: body.code,
    });
    if (!check.ok || !check.method) {
      appendAuditEvent(services.db, {
        tenantId: user.tenant_id,
        actorId: user.id,
        actorRole: user.role,
        authMethod: "totp",
        eventType: "AUTH_FAILED",
        objectType: "user",
        objectId: user.id,
      });
      throw new HttpError(401, "AUTH_FAILED", "Invalid TOTP or recovery code");
    }

    const issued = createSession(services.db, {
      userId: user.id,
      tenantId: user.tenant_id,
      authMethod: check.method,
    });
    setCookie(c, SESSION_COOKIE_NAME, issued.rawToken, {
      httpOnly: true,
      secure: services.config.secureCookies,
      sameSite: "Lax",
      path: "/",
      maxAge: Math.floor(APP_PROTOCOL_CONSTANTS.SESSION_MAX_TTL_MS / 1000),
    });

    appendAuditEvent(services.db, {
      tenantId: user.tenant_id,
      actorId: user.id,
      actorRole: user.role,
      authMethod: check.method,
      eventType: "USER_LOGIN",
      objectType: "session",
      objectId: issued.session.id,
    });

    return c.json({
      authenticated: true,
      authMethod: check.method,
      csrfToken: issued.session.csrfSecret,
    });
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
