import { Hono } from "hono";
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { z } from "zod";
import { lookupActiveInvite, lookupSignedInvite } from "../../auth/invitations.ts";
import { createWebAuthnAuthenticationChallenge, listActiveSignerGroupCredentials } from "../../auth/webauthn.ts";
import {
  assertContractOpenForConsent,
  confirmSigningIntent,
  createInviteSignerWebAuthnRegOptions,
  createPqEnrollChallenge,
  createSigningIntentChallenge,
  declareSignerIdentityAndReview,
  updateSignerOwnStampFields,
  verifyInviteSignerWebAuthnReg,
  verifyPqEnroll,
  type WorkflowDeps,
} from "../../contracts/workflow.ts";
import { composeLinksOf, providerOf, signerEmailStateForInvite, signerKeyOf } from "../../contracts/email-confirmation.ts";
import { buildConfirmationMail } from "../../email/confirmation-mail.ts";
import { createSignerConfirmRequest, latestRequestFor, recordSkip } from "../../email/store.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { inviteStatusOf } from "../../contracts/signer-portal.ts";
import { formatContentDisposition, HttpError } from "../middleware/security.ts";
import { verifyAndStartSignerSession } from "./signer-portal.ts";
import { tsaContextOf } from "../../evidence/tsa-settings.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

function toWorkflowDeps(services: ApiServices): WorkflowDeps {
  return {
    db: services.db,
    blobStore: services.blobStore,
    dataMwk32: services.dataMwk32,
    rpId: services.config.rpId,
    expectedOrigin: services.config.expectedOrigin,
    rpName: services.config.rpName,
    tsa: tsaContextOf(services),
    ...(services.mailNotifier ? { mail: services.mailNotifier } : {}),
  };
}

export function createPublicSigningRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

  r.get("/:token", (c) => {
    const token = c.req.param("token");
    const signed = lookupSignedInvite(services.db, token);
    if (signed) return c.json({ mode: "status", status: inviteStatusOf(services.db, signed.contractSignerId) });
    const invite = lookupActiveInvite(services.db, token);

    const info = services.db
      .query(
        `SELECT c.id AS contract_id, c.title, c.counterparty_name, c.transaction_date,
                c.current_version, c.status AS contract_status,
                cd.original_filename, cd.frozen_pdf_sha256,
                cs.sequence, cs.role_label, cs.signer_status,
                cs.declared_name, cs.declared_organization, cs.declared_title,
                si.display_name AS invited_name, si.organization_name AS invited_org, si.email_normalized AS invited_email,
                si.identity_assurance_method
         FROM contract_signers cs
         JOIN contracts c ON c.id = cs.contract_id
         JOIN signer_identities si ON si.id = cs.signer_identity_id
         LEFT JOIN contract_documents cd ON cd.contract_id = c.id AND cd.version = c.current_version
         WHERE cs.id = ?1`
      )
      .get(invite.contractSignerId) as Record<string, unknown> | null;

    if (!info) throw new HttpError(404, "SIGNER_NOT_FOUND", "Invitation target not found");

    const creds = listActiveSignerGroupCredentials(services.db, invite.signerIdentityId);
    const passkeyState: "none" | "needs_pq_enroll" | "ready" =
      creds.length === 0 ? "none" : creds.some((cr) => cr.mldsa65_public_key !== null) ? "ready" : "needs_pq_enroll";
    const stampFields = services.db
      .query(
        `SELECT sf.field_id, sf.page_index, sf.field_type, sf.signer_id, sf.x_norm, sf.y_norm,
                sf.width_norm, sf.height_norm, sf.rotation_deg, sf.appearance_config_json,
                cs_f.signer_status
         FROM stamp_fields sf
         JOIN contract_signers cs_f ON cs_f.id = sf.signer_id
         WHERE sf.contract_id = ?1 AND sf.document_version = ?2
         ORDER BY sf.page_index ASC, sf.field_id ASC`
      )
      .all(invite.contractId, info["current_version"] as number);

    return c.json({
      mode: "sign",
      contractId: info["contract_id"],
      title: info["title"],
      counterpartyName: info["counterparty_name"],
      transactionDate: info["transaction_date"],
      documentVersion: info["current_version"],
      originalFilename: info["original_filename"],
      documentSha256: info["frozen_pdf_sha256"],
      contractStatus: info["contract_status"],
      signerId: invite.contractSignerId,
      roleLabel: info["role_label"],
      signerStatus: info["signer_status"],
      invitedName: info["invited_name"],
      invitedOrganization: info["invited_org"],
      invitedEmail: info["invited_email"],
      identityAssuranceMethod: info["identity_assurance_method"],
      declaredName: info["declared_name"],
      declaredOrganization: info["declared_organization"],
      declaredTitle: info["declared_title"],
      passkeyState,
      emailConfirmation: signerEmailStateForInvite(services.db, invite.contractSignerId, invite.signerIdentityId),
      stampFields,
      expiresAt: invite.expiresAt,
      notice:
        "WebAuthnパスキーによる認証は認証器の所持・ユーザー検証を示すものであり、単独で自然人の実名・代表権を証明するものではありません。招待者の確認根拠とあわせて証跡に記録されます。",
    });
  });

  // Signer dashboard login from a signed invite URL: the passkey of the invited signer's group.
  r.post("/:token/portal/options", async (c) => {
    const signed = lookupSignedInvite(services.db, c.req.param("token"));
    if (!signed) throw new HttpError(409, "INVITE_NOT_SIGNED", "This invitation has not been signed yet");
    if (listActiveSignerGroupCredentials(services.db, signed.signerIdentityId).length === 0) {
      throw new HttpError(409, "NO_SIGNER_PASSKEY", "No active passkey for this signer");
    }
    const res = await createWebAuthnAuthenticationChallenge(services.db, {
      flowType: "auth_signer",
      rpId: services.config.rpId,
      expectedOrigin: services.config.expectedOrigin,
      signerIdentityId: signed.signerIdentityId,
    });
    return c.json({ challengeId: res.challengeId, options: res.options });
  });

  r.post("/:token/portal/verify", async (c) => {
    const signed = lookupSignedInvite(services.db, c.req.param("token"));
    if (!signed) throw new HttpError(409, "INVITE_NOT_SIGNED", "This invitation has not been signed yet");
    const body = z.object({ challengeId: z.string().min(1), response: z.unknown() }).parse(await c.req.json());
    return verifyAndStartSignerSession(services, c, body, signed.signerIdentityId);
  });

  r.get("/:token/document", (c) => {
    const token = c.req.param("token");
    const invite = lookupActiveInvite(services.db, token);

    const row = services.db
      .query(
        `SELECT c.tenant_id, c.current_version, cd.original_filename,
                cd.frozen_storage_key, cd.frozen_wrapped_dek_json, cd.frozen_pdf_sha256, cd.encryption_key_version,
                cd.final_pdf_sha256, cd.final_storage_key, cd.final_wrapped_dek_json
         FROM contracts c
         JOIN contract_documents cd ON cd.contract_id = c.id AND cd.version = c.current_version
         WHERE c.id = ?1`
      )
      .get(invite.contractId) as {
      tenant_id: string;
      current_version: number;
      original_filename: string;
      frozen_storage_key: string | null;
      frozen_wrapped_dek_json: string | null;
      frozen_pdf_sha256: string | null;
      encryption_key_version: number;
      final_pdf_sha256: string | null;
      final_storage_key: string | null;
      final_wrapped_dek_json: string | null;
    } | null;

    if (!row || !row.frozen_storage_key || !row.frozen_wrapped_dek_json) {
      throw new HttpError(404, "DOCUMENT_NOT_PREPARED", "Prepared PDF not found");
    }

    const pdfBytes =
      row.final_pdf_sha256 && row.final_storage_key && row.final_wrapped_dek_json
        ? services.blobStore.getBlob(
            row.final_storage_key,
            row.final_wrapped_dek_json,
            {
              tenantId: row.tenant_id,
              objectId: invite.contractId,
              version: row.current_version,
              contentType: "application/pdf",
            },
            row.final_pdf_sha256
          )
        : services.blobStore.getBlob(
            row.frozen_storage_key,
            row.frozen_wrapped_dek_json,
            {
              tenantId: row.tenant_id,
              objectId: invite.contractId,
              version: row.current_version,
              contentType: "application/pdf-frozen",
            },
            row.frozen_pdf_sha256 ?? undefined,
            row.encryption_key_version
          );

    return new Response(pdfBytes.slice().buffer, {
      status: 200,
      headers: {
        "Content-Type": "application/pdf",
        "Content-Disposition": formatContentDisposition("inline", row.original_filename),
      },
    });
  });

  r.put("/:token/stamps", async (c) => {
    const token = c.req.param("token");
    const body = z
      .object({
        fields: z
          .array(
            z.object({
              fieldId: z.string().min(1),
              label: z.string().max(60).optional(),
              subLabel: z.string().max(60).optional(),
              dateText: z.string().max(30).optional(),
              textValue: z.string().max(200).optional(),
              checked: z.boolean().optional(),
              renderedPngBase64: z.string().max(400_000).optional(),
            })
          )
          .max(50),
      })
      .parse(await c.req.json());

    try {
      const res = updateSignerOwnStampFields(toWorkflowDeps(services), {
        inviteToken: token,
        fields: body.fields,
      });
      return c.json(res);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg === "STAMP_FIELD_FORBIDDEN") {
        throw new HttpError(403, "STAMP_FIELD_FORBIDDEN", "他の署名者の押印欄は編集できません");
      }
      if (msg === "SIGNER_ALREADY_SIGNED") {
        throw new HttpError(409, "SIGNER_ALREADY_SIGNED", "署名完了後は押印内容を変更できません");
      }
      if (msg === "INVALID_STAMP_PNG") {
        throw new HttpError(400, "INVALID_STAMP_PNG", "印影PNG画像が不正またはサイズ超過です");
      }
      throw err;
    }
  });

  r.post("/:token/identity", async (c) => {
    const token = c.req.param("token");
    const body = z
      .object({
        declaredName: z.string().min(1).max(120),
        declaredOrganization: z.string().max(120).default(""),
        declaredTitle: z.string().max(120).default(""),
      })
      .parse(await c.req.json());

    const res = declareSignerIdentityAndReview(toWorkflowDeps(services), {
      inviteToken: token,
      declaredName: body.declaredName,
      declaredOrganization: body.declaredOrganization,
      declaredTitle: body.declaredTitle,
    });
    return c.json(res);
  });

  r.post("/:token/webauthn/register/options", async (c) => {
    const token = c.req.param("token");
    const res = await createInviteSignerWebAuthnRegOptions(toWorkflowDeps(services), token);
    return c.json(res);
  });

  r.post("/:token/webauthn/register/verify", async (c) => {
    const token = c.req.param("token");
    const body = z
      .object({
        challengeId: z.string().min(1),
        response: z.unknown(),
      })
      .parse(await c.req.json());

    const res = await verifyInviteSignerWebAuthnReg(toWorkflowDeps(services), {
      inviteToken: token,
      challengeId: body.challengeId,
      response: body.response as RegistrationResponseJSON,
    });
    return c.json(res);
  });

  r.post("/:token/pq/enroll/options", async (c) => {
    const res = await createPqEnrollChallenge(toWorkflowDeps(services), c.req.param("token"));
    return c.json(res);
  });

  r.post("/:token/pq/enroll/verify", async (c) => {
    const body = z
      .object({
        challengeId: z.string().min(1),
        response: z.unknown(),
        mldsa65PublicKey: z.string().min(1).max(4096),
        mldsa65Signature: z.string().min(1).max(8192),
      })
      .parse(await c.req.json());
    const res = await verifyPqEnroll(toWorkflowDeps(services), {
      inviteToken: c.req.param("token"),
      challengeId: body.challengeId,
      webauthnResponse: body.response as AuthenticationResponseJSON,
      mldsa65PublicKeyB64: body.mldsa65PublicKey,
      mldsa65SignatureB64: body.mldsa65Signature,
    });
    return c.json(res);
  });

  r.post("/:token/email-confirmation/start", async (c) => {
    const invite = lookupActiveInvite(services.db, c.req.param("token"));
    assertContractOpenForConsent(services.db, invite.contractId);
    const key = signerKeyOf(services.db, invite.contractSignerId, invite.signerIdentityId);
    const st = signerEmailStateForInvite(services.db, invite.contractSignerId, invite.signerIdentityId);
    if (st.state !== "needed" || !key.fingerprint) {
      throw new HttpError(409, "EMAIL_CONFIRMATION_NOT_NEEDED", "Email confirmation is not needed");
    }
    const request = createSignerConfirmRequest(services.db, {
      tenantId: key.tenantId,
      contractSignerId: invite.contractSignerId,
      emailNormalized: key.emailNormalized,
      signerKeyFingerprint: key.fingerprint,
      now: new Date(),
    });
    const { subject, body } = buildConfirmationMail({
      serviceHost: new URL(services.config.expectedOrigin).host,
      number: request.confirmationNumber,
    });
    const to = `${request.token}@${request.receiveDomain}`;
    const provider = await providerOf(key.emailNormalized, services.mail.resolveMx);
    return c.json({
      to, subject, body, number: request.confirmationNumber, provider,
      ...composeLinksOf({ provider, invitedEmail: key.emailNormalized, to, subject, body }),
      expiresAt: request.expiresAt,
    });
  });

  r.get("/:token/email-confirmation", (c) => {
    const invite = lookupActiveInvite(services.db, c.req.param("token"));
    const key = signerKeyOf(services.db, invite.contractSignerId, invite.signerIdentityId);
    const req = key.fingerprint ? latestRequestFor(services.db, invite.contractSignerId, key.fingerprint) : null;
    return c.json({
      emailConfirmation: signerEmailStateForInvite(services.db, invite.contractSignerId, invite.signerIdentityId),
      lastError: req?.lastErrorCode && req.lastErrorAt ? { code: req.lastErrorCode, at: req.lastErrorAt } : null,
    });
  });

  r.post("/:token/email-confirmation/skip", async (c) => {
    const invite = lookupActiveInvite(services.db, c.req.param("token"));
    assertContractOpenForConsent(services.db, invite.contractId);
    z.object({ confirm: z.literal(true) }).strict().parse(await c.req.json());
    const st = signerEmailStateForInvite(services.db, invite.contractSignerId, invite.signerIdentityId);
    if (st.state !== "needed") throw new HttpError(409, "EMAIL_CONFIRMATION_NOT_NEEDED", "Email confirmation is not needed");
    const tenantId = (services.db.query("SELECT tenant_id FROM contracts WHERE id = ?").get(invite.contractId) as { tenant_id: string }).tenant_id;
    services.db.transaction(() => {
      recordSkip(services.db, invite.contractSignerId, new Date());
      appendAuditEvent(services.db, {
        tenantId,
        actorId: invite.signerIdentityId,
        actorRole: "external_signer",
        authMethod: "invite_token",
        eventType: "EMAIL_CONFIRMATION_SKIPPED",
        objectType: "contract",
        objectId: invite.contractId,
        metadata: { signerId: invite.contractSignerId, reason: "signer_cannot_send" },
      });
    })();
    return c.json({ emailConfirmation: { state: "skipped" } });
  });

  r.post("/:token/intent", async (c) => {
    const token = c.req.param("token");
    const res = await createSigningIntentChallenge(toWorkflowDeps(services), { inviteToken: token });
    return c.json(res);
  });

  r.post("/:token/intent/confirm", async (c) => {
    const token = c.req.param("token");
    const body = z
      .object({
        intentId: z.string().min(1),
        webauthnChallengeId: z.string().min(1),
        webauthnResponse: z.object({ id: z.string().min(1) }).loose(),
        mldsa65SignatureB64: z.string().min(1).max(8192),
      })
      .parse(await c.req.json());

    const res = await confirmSigningIntent(toWorkflowDeps(services), {
      inviteToken: token,
      intentId: body.intentId,
      webauthnChallengeId: body.webauthnChallengeId,
      webauthnResponse: body.webauthnResponse as unknown as AuthenticationResponseJSON,
      mldsa65SignatureB64: body.mldsa65SignatureB64,
    });
    return c.json(res);
  });

  return r;
}
