import { Hono, type Context } from "hono";
import { deleteCookie, setCookie } from "hono/cookie";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { z } from "zod";
import { createSignerSession, revokeSignerSession } from "../../auth/signer-sessions.ts";
import { createWebAuthnAuthenticationChallenge, verifyWebAuthnAssertion } from "../../auth/webauthn.ts";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { HttpError, requireSignerSession, SIGNER_SESSION_COOKIE_NAME } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

const VerifyBody = z.object({ challengeId: z.string().min(1), response: z.unknown() });

/**
 * Checks a signer-login assertion and starts the signer session (cookie + audit event).
 * `invitedSignerIdentityId` is set when the challenge was bound to an invite; without it the passkey picks the signer.
 */
export async function verifyAndStartSignerSession(
  services: ApiServices,
  c: Context<HonoAppEnv>,
  body: z.infer<typeof VerifyBody>,
  invitedSignerIdentityId?: string
) {
  const summary = await verifyWebAuthnAssertion(services.db, {
    challengeId: body.challengeId,
    flowType: "auth_signer",
    response: body.response as AuthenticationResponseJSON,
  });
  if (!summary.userVerified) throw new HttpError(400, "WEBAUTHN_USER_VERIFICATION_REQUIRED", "User verification is required");
  if (invitedSignerIdentityId && summary.signerIdentityId !== invitedSignerIdentityId) {
    throw new HttpError(400, "WEBAUTHN_CREDENTIAL_OWNER_MISMATCH", "Challenge does not belong to this invite");
  }
  const signerIdentityId =
    invitedSignerIdentityId ??
    (
      services.db
        .query("SELECT signer_identity_id FROM webauthn_credentials WHERE credential_id = ?1")
        .get(summary.credentialId) as { signer_identity_id: string }
    ).signer_identity_id;
  const identity = services.db
    .query("SELECT tenant_id FROM signer_identities WHERE id = ?1")
    .get(signerIdentityId) as { tenant_id: string } | null;
  if (!identity) throw new HttpError(404, "SIGNER_NOT_FOUND", "Signer not found");

  const issued = createSignerSession(services.db, { tenantId: identity.tenant_id, signerIdentityId });
  setCookie(c, SIGNER_SESSION_COOKIE_NAME, issued.rawToken, {
    httpOnly: true,
    secure: services.config.secureCookies,
    sameSite: "Lax",
    path: "/",
    maxAge: Math.floor(APP_PROTOCOL_CONSTANTS.SESSION_MAX_TTL_MS / 1000),
  });
  appendAuditEvent(services.db, {
    tenantId: identity.tenant_id,
    actorId: signerIdentityId,
    actorRole: "signer",
    authMethod: "passkey",
    eventType: "SIGNER_PORTAL_LOGIN",
    objectType: "signer_identity",
    objectId: signerIdentityId,
    metadata: {
      entry: invitedSignerIdentityId ? "invite" : "dashboard",
      credentialId: summary.credentialId,
      counterAnomalyWarning: summary.counterAnomalyWarning,
    },
  });
  return c.json({ csrfToken: issued.session.csrfSecret });
}

export function createSignerPortalRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

  // Entry from the dashboard URL: usernameless login, no invite, so no session is required.
  r.post("/login/options", async (c) => {
    const res = await createWebAuthnAuthenticationChallenge(services.db, {
      flowType: "auth_signer",
      discoverable: true,
      rpId: services.config.rpId,
      expectedOrigin: services.config.expectedOrigin,
    });
    return c.json({ challengeId: res.challengeId, options: res.options });
  });

  r.post("/login/verify", async (c) => verifyAndStartSignerSession(services, c, VerifyBody.parse(await c.req.json())));

  r.get("/session", (c) => {
    const session = requireSignerSession(c, services.db);
    const row = services.db
      .query("SELECT display_name FROM signer_identities WHERE id = ?1")
      .get(session.signerIdentityId) as { display_name: string };
    return c.json({ csrfToken: session.csrfSecret, signerName: row.display_name });
  });

  r.post("/logout", (c) => {
    const session = requireSignerSession(c, services.db);
    revokeSignerSession(services.db, session.id);
    deleteCookie(c, SIGNER_SESSION_COOKIE_NAME, { path: "/" });
    return c.json({ ok: true });
  });

  return r;
}
