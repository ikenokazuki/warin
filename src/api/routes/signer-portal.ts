import { Hono, type Context } from "hono";
import { deleteCookie, setCookie } from "hono/cookie";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { z } from "zod";
import { createSignerSession, revokeSignerSession } from "../../auth/signer-sessions.ts";
import { createWebAuthnAuthenticationChallenge, signerGroupIdentityIds, verifyWebAuthnAssertion } from "../../auth/webauthn.ts";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { bitcoinProofOf, evidenceRecordOf, latestFinalPdf, sealedEvidenceZip } from "../../contracts/downloads.ts";
import { INVITED_SIGNER_SQL, isCompletedStatus, listSignerPortalContracts } from "../../contracts/signer-portal.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { formatContentDisposition, HttpError, requireSignerSession, SIGNER_SESSION_COOKIE_NAME } from "../middleware/security.ts";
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

  r.get("/contracts", (c) => {
    const session = requireSignerSession(c, services.db);
    return c.json({ contracts: listSignerPortalContracts(services, session.signerIdentityId) });
  });

  // Tenant and group are checked first so a 409 never reveals a contract the signer is not part of.
  const download = (
    kind: "pdf" | "zip" | "ots" | "ers" | "document",
    content: (id: string, tenantId: string) => { bytes: Uint8Array; type: string; disposition: string } | null,
    { requireCompleted = true }: { requireCompleted?: boolean } = {}
  ) =>
    (c: Context<HonoAppEnv>) => {
      const session = requireSignerSession(c, services.db);
      const id = c.req.param("id") ?? "";
      const ids = signerGroupIdentityIds(services.db, session.signerIdentityId);
      const contract = services.db
        .query(
          `SELECT c.status FROM contracts c WHERE c.id = ?1 AND c.tenant_id = ?2 AND EXISTS (
             SELECT 1 FROM contract_signers cs WHERE cs.contract_id = c.id AND ${INVITED_SIGNER_SQL}
               AND cs.signer_identity_id IN (${ids.map((_, i) => `?${i + 3}`).join(",")}))`
        )
        .get(id, session.tenantId, ...ids) as { status: string } | null;
      if (!contract) throw new HttpError(404, "CONTRACT_NOT_FOUND", "Contract not found");
      if (requireCompleted && !isCompletedStatus(contract.status)) {
        throw new HttpError(409, "CONTRACT_NOT_COMPLETED", "Contract is not completed yet");
      }
      const file = content(id, session.tenantId);
      if (!file) throw new HttpError(404, "FILE_NOT_FOUND", "File not available");
      appendAuditEvent(services.db, {
        tenantId: session.tenantId,
        actorId: session.signerIdentityId,
        actorRole: "signer",
        authMethod: "passkey",
        eventType: "SIGNER_PORTAL_DOWNLOAD",
        objectType: "contract",
        objectId: id,
        metadata: { kind },
      });
      return new Response(file.bytes.slice().buffer, {
        status: 200,
        headers: { "Content-Type": file.type, "Content-Disposition": file.disposition },
      });
    };

  r.get(
    "/contracts/:id/final.pdf",
    download("pdf", (id) => {
      const f = latestFinalPdf(services, id);
      return f && { bytes: f.bytes, type: "application/pdf", disposition: formatContentDisposition("attachment", f.filename) };
    })
  );
  // What the signer is asked to sign: the current version's frozen PDF, before or after completion, no stamps.
  r.get(
    "/contracts/:id/document.pdf",
    download(
      "document",
      (id, tenantId) => {
        const d = services.db
          .query(
            `SELECT d.version, d.original_filename, d.is_frozen, d.frozen_pdf_sha256, d.frozen_storage_key, d.frozen_wrapped_dek_json,
               d.encryption_key_version
             FROM contract_documents d JOIN contracts c ON c.id = d.contract_id AND d.version = c.current_version WHERE c.id = ?1`
          )
          .get(id) as {
          version: number;
          original_filename: string;
          is_frozen: number;
          frozen_pdf_sha256: string | null;
          frozen_storage_key: string | null;
          frozen_wrapped_dek_json: string | null;
          encryption_key_version: number;
        } | null;
        if (!d?.is_frozen || !d.frozen_storage_key || !d.frozen_wrapped_dek_json) return null;
        const bytes = services.blobStore.getBlob(
          d.frozen_storage_key,
          d.frozen_wrapped_dek_json,
          { tenantId, objectId: id, version: d.version, contentType: "application/pdf-frozen" },
          d.frozen_pdf_sha256 ?? undefined,
          d.encryption_key_version
        );
        return { bytes, type: "application/pdf", disposition: formatContentDisposition("inline", d.original_filename) };
      },
      { requireCompleted: false }
    )
  );
  r.get(
    "/contracts/:id/evidence.zip",
    download("zip", (id) => {
      const f = sealedEvidenceZip(services, id);
      return f && { bytes: f.bytes, type: "application/zip", disposition: `attachment; filename="${f.filename}"` };
    })
  );
  r.get(
    "/contracts/:id/evidence.zip.ots",
    download("ots", (id) => {
      const p = bitcoinProofOf(services.db, id);
      return p && { bytes: p, type: "application/octet-stream", disposition: `attachment; filename="evidence-contract-${id}.zip.ots"` };
    })
  );
  r.get(
    "/contracts/:id/evidence.zip.ers",
    download("ers", (id) => {
      const p = evidenceRecordOf(services.db, id);
      return p && { bytes: p, type: "application/octet-stream", disposition: `attachment; filename="evidence-contract-${id}.zip.ers"` };
    })
  );

  return r;
}
