import { Hono, type Context } from "hono";
import { setCookie } from "hono/cookie";
import { unzipSync } from "fflate";
import { z } from "zod";
import { createSession, requireRecentReauth } from "../../auth/sessions.ts";
import {
  createBackupArchive,
  validateAndRestoreBackup,
} from "../../backup/backup-service.ts";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { initializeTenantAndOwner } from "../../contracts/workflow.ts";
import { revocationUrlsOf } from "../../evidence/revocation.ts";
import { setupStage, setupTokenMatches } from "../../auth/setup-token.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { accreditationLabel, classifyAccreditation, loadAccreditedTsaList } from "../../evidence/accredited-tsa.ts";
import { listRenewalWarnings } from "../../evidence/renewal-job.ts";
import {
  buildRfc3161TimeStampReq,
  buildSaltedCoreCommitment,
  bundledTsaRootPems,
  certificateFromDer,
  certificateFromPem,
  dnString,
  singleCertificatePem,
  timeStampTokenFromResponse,
  verifyTimeStampToken,
  verifyTimestampResponseOffline,
  type CoreCommitmentInput,
} from "../../evidence/tsa.ts";
import {
  getTsaSettings,
  registeredCustomTsaRootPems,
  resolveActiveTsa,
  tsaContextOf,
  tsaSecretsPresence,
} from "../../evidence/tsa-settings.ts";
import {
  BITCOIN_CONSENT_TEXT,
  BITCOIN_CONSENT_VERSION,
  OTS_PROVIDER_ID,
} from "../../evidence/bitcoin/anchor-store.ts";
import { DEFAULT_BITCOIN_NETWORK } from "../../evidence/bitcoin/network.ts";
import { createHash, randomBytes } from "node:crypto";
import { join } from "node:path";
import { existsSync, readFileSync } from "node:fs";
import {
  createAdminTestRequest, EmailConfirmNotTestedError, getEmailConfirmSettings, latestAdminTestRequest,
  setEmailConfirmEnabled, setReceiveDomain,
} from "../../email/store.ts";
import { buildConfirmationMail } from "../../email/confirmation-mail.ts";
import { starttlsSupported } from "../../email/smtp-receiver.ts";
import { HttpError, requireSession, SESSION_COOKIE_NAME } from "../middleware/security.ts";
import { assigneeFilterOf } from "../../contracts/access.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

const InitializeSchema = z.object({
  tenantName: z.string().min(1).max(120),
  ownerDisplayName: z.string().min(1).max(120),
  ownerEmailNormalized: z.string().trim().toLowerCase().email().max(255),
  setupToken: z.string().max(256).optional(),
});

const ResumeSchema = z.object({
  setupToken: z.string().max(256),
});

const isHttpUrlWithoutCredentials = (raw: string) => {
  try {
    const u = new URL(raw);
    return (u.protocol === "http:" || u.protocol === "https:") && !u.username && !u.password;
  } catch {
    return false;
  }
};

const isCertificatePem = (pem: string) => {
  try {
    certificateFromPem(pem);
    return true;
  } catch {
    return false;
  }
};

const TsaSettingSchema = z.object({
  kind: z.enum(["accredited", "custom", "digicert"]),
  accreditedServiceId: z.string().max(128).optional(),
  displayName: z.string().trim().max(100).optional(),
  endpoint: z
    .string()
    .max(2048)
    .refine(isHttpUrlWithoutCredentials, "接続先は http または https の URL で入れてください（利用者名やパスワードは URL に含めず、秘密のファイルに置いてください）"),
  authMethod: z.enum(["none", "basic", "client_cert"]),
  trustedRootPem: z.string().max(65536).refine(isCertificatePem, "ルート証明書を PEM の証明書として読めません").optional(),
  enabled: z.boolean(),
  consented: z.boolean(),
});

const TSA_CONSENT_VERSION = "tsa-v1";
const TSA_NOTICE =
  "選んだ TSA へは、PDF の本文ではなくハッシュだけを送ります。" +
  "総務大臣の認定を受けた時刻認証業務によるタイムスタンプかどうかは、TSA の証明書の SHA-256 が認定の一覧と一致するかだけで判定します。";

const BitcoinAnchorSettingSchema = z.object({
  enabled: z.boolean(),
  consented: z.boolean(),
  consentVersion: z.string().min(1).max(32).optional(),
});

/** Host names of the OCSP/CRL URLs in the chain (nothing is fetched). */
function revocationHostsOf(chainDer: Uint8Array[]): string[] {
  const u = revocationUrlsOf(chainDer);
  const hosts = new Set<string>();
  for (const url of [...u.ocsp, ...u.crl]) {
    try {
      hosts.add(new URL(url).host);
    } catch {
      // not a URL
    }
  }
  return [...hosts];
}

export function createSystemRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

  /** The owner's session for finishing setup (registering the first passkey), set as the session cookie. */
  const issueSetupSession = (c: Context<HonoAppEnv>, userId: string, tenantId: string) => {
    const issued = createSession(services.db, { userId, tenantId, authMethod: "setup_bootstrap" });
    setCookie(c, SESSION_COOKIE_NAME, issued.rawToken, {
      httpOnly: true,
      secure: services.config.secureCookies,
      sameSite: "Lax",
      path: "/",
      maxAge: Math.floor(APP_PROTOCOL_CONSTANTS.SESSION_MAX_TTL_MS / 1000),
    });
    return issued;
  };

  r.get("/health", (c) => {
    const dbCheck = services.db.query("SELECT 1 AS ok").get() as { ok: number } | null;
    return c.json({
      status: dbCheck?.ok === 1 ? "ok" : "degraded",
      dbOk: dbCheck?.ok === 1,
      requestId: c.get("requestId"),
    });
  });

  r.get("/system/status", (c) => {
    const tenant = services.db.query("SELECT id, name, created_at FROM tenants LIMIT 1").get() as {
      id: string;
      name: string;
      created_at: string;
    } | null;
    const ownerHasCred = tenant
      ? Boolean(
          services.db
            .query(
              "SELECT wc.id FROM webauthn_credentials wc JOIN users u ON u.id = wc.user_id WHERE u.tenant_id = ?1 AND wc.revoked_at IS NULL LIMIT 1"
            )
            .get(tenant.id)
        )
      : false;
    const tsa = getTsaSettings(services.db);

    return c.json({
      initialized: tenant !== null,
      ownerPasskeyRegistered: ownerHasCred,
      setupResumable: setupStage(services.db) === "resume",
      httpsExpected: services.config.expectedOrigin.startsWith("https://"),
      expectedOrigin: services.config.expectedOrigin,
      rpId: services.config.rpId,
      tsa: {
        kind: tsa.kind,
        displayName: tsa.displayName,
        enabled: tsa.enabled && tsa.adminConsentedAt !== null,
        endpoint: tsa.endpoint,
        consentedAt: tsa.adminConsentedAt,
      },
    });
  });

  r.post("/setup/initialize", async (c) => {
    const body = InitializeSchema.parse(await c.req.json());
    if (!setupTokenMatches(body.setupToken, services.setupToken)) {
      throw new HttpError(403, "SETUP_TOKEN_INVALID", "初期設定のトークンが違います。サーバーの起動ログに出ているトークンを入力してください。");
    }
    const { tenantId, ownerUserId } = await initializeTenantAndOwner(
      {
        db: services.db,
        blobStore: services.blobStore,
        dataMwk32: services.dataMwk32,
        rpId: services.config.rpId,
        expectedOrigin: services.config.expectedOrigin,
        rpName: services.config.rpName,
        tsa: tsaContextOf(services),
      },
      {
        tenantName: body.tenantName,
        ownerDisplayName: body.ownerDisplayName,
        ownerEmailNormalized: body.ownerEmailNormalized,
      }
    );

    const issued = issueSetupSession(c, ownerUserId, tenantId);

    return c.json(
      {
        tenantId,
        ownerUserId,
        csrfToken: issued.session.csrfSecret,
        keyBackupNotice:
          "DATA_MWKはPodman secret等により別経路でバックアップしてください。紛失すると暗号化したデータを復号できません。",
      },
      201
    );
  });

  // No active owner passkey (the setup session was lost before the first one, or the operator ran
  // reset-owner-passkeys): the startup token brings the setup back.
  // No rate limit, as for /setup/initialize: the token is 32 random bytes.
  r.post("/setup/resume", async (c) => {
    const body = ResumeSchema.parse(await c.req.json());
    if (!setupTokenMatches(body.setupToken, services.setupToken)) {
      throw new HttpError(403, "SETUP_TOKEN_INVALID", "初期設定のトークンが違います。サーバーの起動ログに出ているトークンを入力してください。");
    }
    const stage = setupStage(services.db);
    if (stage === "initialize") {
      throw new HttpError(409, "SETUP_NOT_STARTED", "まだ初期設定が行われていません。初期設定から始めてください。");
    }
    if (stage === null) {
      throw new HttpError(409, "SETUP_ALREADY_COMPLETED", "管理者のパスキーが登録済みのため、初期設定の再開はできません。パスキーでログインしてください。");
    }
    const owner = services.db
      .query(
        "SELECT u.id, u.tenant_id FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.role = 'owner' AND u.status = 'active' ORDER BY u.created_at LIMIT 1"
      )
      .get() as { id: string; tenant_id: string } | null;
    if (!owner) throw new HttpError(409, "SETUP_NOT_STARTED", "初期管理者が見つかりません。");

    const issued = issueSetupSession(c, owner.id, owner.tenant_id);
    appendAuditEvent(services.db, {
      tenantId: owner.tenant_id,
      actorId: owner.id,
      actorRole: "owner",
      authMethod: "setup_token",
      eventType: "SETUP_RESUMED",
      objectType: "session",
      objectId: issued.session.id,
    });
    return c.json({ tenantId: owner.tenant_id, ownerUserId: owner.id, csrfToken: issued.session.csrfSecret });
  });

  r.get("/settings", (c) => {
    const session = requireSession(c, ["owner", "admin", "auditor"]);
    const tenant = services.db
      .query("SELECT id, name, settings_json, created_at FROM tenants WHERE id = ?1")
      .get(session.tenantId) as {
      id: string;
      name: string;
      settings_json: string;
      created_at: string;
    };
    return c.json({ tenant });
  });

  r.put("/settings", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    const body = z
      .object({
        tenantName: z.string().min(1).max(120).optional(),
        settings: z.record(z.string(), z.unknown()).optional(),
      })
      .parse(await c.req.json());

    if (body.tenantName) {
      services.db.query("UPDATE tenants SET name = ?1 WHERE id = ?2").run(
        body.tenantName,
        session.tenantId
      );
    }
    if (body.settings) {
      services.db.query("UPDATE tenants SET settings_json = ?1 WHERE id = ?2").run(
        JSON.stringify(body.settings),
        session.tenantId
      );
    }
    return c.json({ ok: true });
  });

  // Receipts may predate a change of TSA: accept the bundled roots and every custom one ever registered.
  const verifyRootPems = () => [...bundledTsaRootPems(), ...registeredCustomTsaRootPems(services.db)];
  const accreditedListOf = () => services.tsa?.accreditedList ?? loadAccreditedTsaList(services.config.dataDir);

  r.get("/settings/timestamp", (c) => {
    requireSession(c, ["owner", "admin", "operator", "auditor"]);
    const list = accreditedListOf();
    return c.json({
      settings: getTsaSettings(services.db),
      secrets: tsaSecretsPresence(services.config.tsaSecretsDir),
      accreditedServices: list.services.map(({ id, name, provider }) => ({ id, name, provider })),
      accreditedListDate: list.listDate,
      notice: TSA_NOTICE,
    });
  });

  r.put("/settings/timestamp", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    const body = TsaSettingSchema.parse(await c.req.json());

    if (body.kind === "custom" && !body.trustedRootPem) {
      throw new HttpError(400, "TSA_ROOT_REQUIRED", "独自の TSA にはルート証明書（PEM）が必要です");
    }
    // Only the certificate, made afresh, is stored: tsa_custom_roots keeps every value for good.
    const trustedRootPem = body.kind === "custom" ? singleCertificatePem(body.trustedRootPem!) : null;
    if (body.kind === "custom" && !trustedRootPem) {
      throw new HttpError(
        400,
        "TSA_ROOT_NOT_CERTIFICATE",
        "ルート証明書は CERTIFICATE の PEM を 1 つだけ入れてください（秘密鍵などほかの PEM は入れないでください）"
      );
    }
    if (body.authMethod !== "none" && new URL(body.endpoint).protocol !== "https:") {
      throw new HttpError(
        400,
        "TSA_HTTPS_REQUIRED",
        "認証を使う TSA の接続先は https の URL にしてください（http ではパスワードや証明書のやり取りが暗号化されません）"
      );
    }
    let displayName = "DigiCert";
    if (body.kind === "accredited") {
      const service = accreditedListOf().services.find((s) => s.id === body.accreditedServiceId);
      if (!service) {
        throw new HttpError(400, "TSA_SERVICE_UNKNOWN", "選んだサービスは認定の一覧にありません");
      }
      displayName = service.name;
    } else if (body.kind === "custom") {
      displayName = body.displayName || new URL(body.endpoint).host;
    }
    if (body.enabled && !body.consented) {
      throw new HttpError(400, "ADMIN_CONSENT_REQUIRED", "外部の TSA への通信には管理者の明示の同意が必要です");
    }

    const nowIso = new Date().toISOString();
    const serviceId = body.kind === "accredited" ? body.accreditedServiceId! : null;
    services.db
      .query(
        `UPDATE tsa_settings
         SET kind = ?1, accredited_service_id = ?2, display_name = ?3, endpoint = ?4, auth_method = ?5,
             trusted_root_pem = ?6, enabled = ?7, admin_consented_at = ?8, consent_version = ?9, updated_at = ?10
         WHERE id = 1`
      )
      .run(
        body.kind,
        serviceId,
        displayName,
        body.endpoint,
        body.authMethod,
        trustedRootPem,
        body.enabled ? 1 : 0,
        body.consented ? nowIso : null,
        body.consented ? TSA_CONSENT_VERSION : null,
        nowIso
      );
    // Saving a working TSA lets renewals that stopped after repeated failures start again.
    if (body.enabled) {
      services.db.query("UPDATE timestamp_renewals SET failure_count = 0, stopped_at = NULL WHERE stopped_at IS NOT NULL").run();
    }

    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType: "TSA_CONSENT_UPDATED",
      objectType: "timestamp_provider",
      objectId: "tsa",
      metadata: {
        kind: body.kind,
        serviceId,
        endpointHost: new URL(body.endpoint).host,
        authMethod: body.authMethod,
        enabled: body.enabled,
      },
    });

    return c.json({ ok: true, settings: getTsaSettings(services.db) });
  });

  const emailConfirmAudit = (session: ReturnType<typeof requireSession>) => {
    const s = getEmailConfirmSettings(services.db);
    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType: "EMAIL_CONFIRMATION_SETTINGS_CHANGED",
      objectType: "email_confirmation",
      objectId: "settings",
      metadata: { receiveDomain: s.receiveDomain, enabled: s.enabled },
    });
  };

  r.get("/settings/email-confirmation", (c) => {
    requireSession(c, ["owner", "admin"]);
    const s = getEmailConfirmSettings(services.db);
    const { smtpPort, tlsCertFile, tlsKeyFile } = services.config.mail;
    const t = latestAdminTestRequest(services.db);
    const now = new Date().toISOString();
    let test: Record<string, unknown> = { state: "none" };
    if (t && t.receiveDomain === s.receiveDomain) {
      const live = {
        to: `${t.token}@${t.receiveDomain}`,
        ...buildConfirmationMail({ serviceHost: new URL(services.config.expectedOrigin).host, number: t.confirmationNumber }),
        number: t.confirmationNumber,
        expiresAt: t.expiresAt,
      };
      if (t.status === "confirmed") {
        const r = (t.result ?? {}) as { from?: string; nameClass?: string; dkimDomain?: string };
        test = { state: "passed", from: r.from, nameClass: r.nameClass, dkimDomain: r.dkimDomain };
      } else if (t.status === "pending" && t.expiresAt > now) {
        test = t.lastErrorCode === null ? { state: "pending", ...live } : { state: "failed", errorCode: t.lastErrorCode, ...live };
      }
    }
    return c.json({
      ...s,
      entrances: {
        // Presence only: the certificate and key files are never read here.
        smtp: { configured: smtpPort !== null, port: smtpPort, starttls: existsSync(tlsCertFile) && existsSync(tlsKeyFile) && starttlsSupported(Bun.version) },
        https: { configured: services.mail.inboundSecret !== undefined, path: "/inbound/mail" },
      },
      mxHost: new URL(services.config.expectedOrigin).hostname,
      test,
    });
  });

  r.put("/settings/email-confirmation", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    const body = z.object({ receiveDomain: z.string().max(253).nullable() }).parse(await c.req.json());
    try {
      setReceiveDomain(services.db, body.receiveDomain, new Date());
    } catch {
      throw new HttpError(400, "EMAIL_CONFIRM_DOMAIN_INVALID", "受け取り用のドメインはホスト名の形（例: confirm.example.jp）で入れてください");
    }
    emailConfirmAudit(session);
    return c.json({ ok: true });
  });

  r.post("/settings/email-confirmation/test", (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    if (getEmailConfirmSettings(services.db).receiveDomain === null) {
      throw new HttpError(409, "EMAIL_CONFIRM_DOMAIN_REQUIRED", "先に受け取り用のドメインを保存してください。");
    }
    const t = createAdminTestRequest(services.db, { tenantId: session.tenantId, now: new Date() });
    const mail = buildConfirmationMail({ serviceHost: new URL(services.config.expectedOrigin).host, number: t.confirmationNumber });
    return c.json({ to: `${t.token}@${t.receiveDomain}`, ...mail, number: t.confirmationNumber, expiresAt: t.expiresAt });
  });

  r.put("/settings/email-confirmation/enabled", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    const body = z.object({ enabled: z.boolean() }).parse(await c.req.json());
    try {
      setEmailConfirmEnabled(services.db, body.enabled, new Date());
    } catch (e) {
      if (e instanceof EmailConfirmNotTestedError) {
        throw new HttpError(409, "EMAIL_CONFIRM_NOT_TESTED", "テスト用のアドレスへの送信が確認できるまで有効にできません。");
      }
      throw e;
    }
    emailConfirmAudit(session);
    return c.json({ ok: true });
  });

  r.post("/settings/timestamp/test", async (c) => {
    requireSession(c, ["owner", "admin"]);
    const active = resolveActiveTsa(services.db, tsaContextOf(services));
    if (!active) {
      throw new HttpError(409, "TSA_NOT_ENABLED", "TSA が有効になっていません。設定を保存して有効にしてから試してください。");
    }
    const imprint = new Uint8Array(createHash("sha256").update(randomBytes(32)).digest());
    const { tsqDer, nonceHex } = buildRfc3161TimeStampReq(imprint);
    let tokenDer: Uint8Array;
    try {
      tokenDer = timeStampTokenFromResponse(await active.provider.submit(tsqDer));
    } catch (err) {
      return c.json({
        status: "failed",
        reason: err instanceof Error ? err.message : "TSA_SUBMIT_FAILED",
        genTime: null,
        signerSubject: null,
        signerNotAfter: null,
        label: null,
        listMaybeStale: false,
        revocationHosts: [],
      });
    }
    const v = await verifyTimeStampToken({
      tokenDer,
      expectedMessageImprint: imprint,
      expectedNonceHex: nonceHex,
      trustedRootPems: active.trustedRootPems,
    });
    const valid = v.status === "valid" && v.signerCertificateDer !== undefined && v.genTimeIso !== undefined;
    const accreditation = valid
      ? classifyAccreditation(active.accreditedList, v.signerCertificateDer!, new Date(v.genTimeIso!))
      : null;
    return c.json({
      status: v.status,
      ...(v.status !== "valid" ? { reason: v.reason } : {}),
      genTime: v.genTimeIso ?? null,
      signerSubject: v.signerCertificateDer ? dnString(certificateFromDer(v.signerCertificateDer).subject) : null,
      signerNotAfter: v.signerNotAfterIso ?? null,
      label: accreditationLabel(accreditation),
      listMaybeStale: valid && active.settings.kind === "accredited" && accreditation === null,
      revocationHosts: valid ? revocationHostsOf(v.chainDer ?? []) : [],
    });
  });

  r.get("/settings/bitcoin-anchor", (c) => {
    requireSession(c, ["owner", "admin", "operator", "auditor"]);
    const row = services.db
      .query(
        "SELECT enabled, admin_consented_at, consent_version FROM timestamp_provider_settings WHERE provider_id = ?1"
      )
      .get(OTS_PROVIDER_ID) as { enabled: number; admin_consented_at: string | null; consent_version: string | null } | null;
    const network = services.bitcoinNetwork ?? DEFAULT_BITCOIN_NETWORK;
    return c.json({
      enabled: row?.enabled === 1 && row.admin_consented_at !== null,
      adminConsentedAt: row?.admin_consented_at ?? null,
      consentVersion: row?.consent_version ?? null,
      calendars: [...network.calendars],
      explorers: network.explorers.map((e) => ({ name: e.name, apiBase: e.apiBase })),
      consentText: [...BITCOIN_CONSENT_TEXT],
    });
  });

  r.put("/settings/bitcoin-anchor", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    const body = BitcoinAnchorSettingSchema.parse(await c.req.json());

    if (body.enabled && !body.consented) {
      throw new HttpError(
        400,
        "ADMIN_CONSENT_REQUIRED",
        "Bitcoin への記録（OpenTimestamps）には管理者の明示の同意が必要です"
      );
    }

    const nowIso = new Date().toISOString();
    services.db
      .query(
        `UPDATE timestamp_provider_settings
         SET enabled = ?1,
             admin_consented_at = CASE WHEN ?1 = 1 THEN ?2 ELSE NULL END,
             consent_version = CASE WHEN ?1 = 1 THEN ?3 ELSE NULL END,
             updated_at = ?2
         WHERE provider_id = ?4`
      )
      .run(body.enabled ? 1 : 0, nowIso, body.consentVersion ?? BITCOIN_CONSENT_VERSION, OTS_PROVIDER_ID);

    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType: "BITCOIN_ANCHOR_CONSENT_UPDATED",
      objectType: "bitcoin_anchor",
      objectId: OTS_PROVIDER_ID,
      metadata: { enabled: body.enabled, consented: body.consented },
    });

    return c.json({ ok: true, enabled: body.enabled });
  });

  r.get("/timestamps/renewal-status", (c) => {
    const session = requireSession(c, ["owner", "admin", "operator", "auditor"]);
    const tsa = getTsaSettings(services.db);
    const warnings = listRenewalWarnings(services.db, new Date(), tsa.enabled && tsa.adminConsentedAt !== null);
    const own = new Set(
      (
        services.db
          .query("SELECT id FROM contracts WHERE tenant_id = ?1 AND (?2 IS NULL OR assignee_user_id = ?2)")
          .all(session.tenantId, assigneeFilterOf(session) ?? null) as Array<{ id: string }>
      ).map((r) => r.id)
    );
    return c.json({
      failing: warnings.failing.filter((w) => own.has(w.contractId)),
      dueWithoutTsa: warnings.dueWithoutTsa.filter((w) => own.has(w.contractId)),
    });
  });

  r.get("/timestamps/:receiptId/verify", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator", "auditor"]);
    const receiptId = c.req.param("receiptId");
    const receipt = services.db
      .query(
        `SELECT tr.* FROM timestamp_receipts tr
         JOIN contracts ct ON ct.id = tr.contract_id
         WHERE tr.id = ?1 AND ct.tenant_id = ?2 AND (?3 IS NULL OR ct.assignee_user_id = ?3)`
      )
      // A receipt of a contract the operator is not assigned answers as an unknown one.
      .get(receiptId, session.tenantId, assigneeFilterOf(session) ?? null) as {
      id: string;
      contract_id: string;
      commitment_salt: Uint8Array;
      commitment_preimage_blob: Uint8Array | null;
      message_imprint: string;
      nonce: string | null;
      token_blob: Uint8Array | null;
      status: string;
    } | null;
    if (!receipt) throw new HttpError(404, "RECEIPT_NOT_FOUND", "Receipt not found");
    if (!receipt.token_blob) {
      return c.json({ status: "indeterminate", reason: `No token stored (${receipt.status})` });
    }

    let commitmentPreimage: Uint8Array | null =
      receipt.commitment_preimage_blob && receipt.commitment_preimage_blob.length > 0
        ? new Uint8Array(receipt.commitment_preimage_blob)
        : null;

    if (!commitmentPreimage) {
      const pkg = services.db
        .query(
          `SELECT id, document_version, package_storage_key, package_wrapped_dek_json
           FROM evidence_packages WHERE contract_id = ?1 ORDER BY document_version DESC LIMIT 1`
        )
        .get(receipt.contract_id) as {
        id: string;
        document_version: number;
        package_storage_key: string;
        package_wrapped_dek_json: string;
      } | null;

      if (pkg) {
        const zipBytes = services.blobStore.getBlob(
          pkg.package_storage_key,
          pkg.package_wrapped_dek_json,
          {
            tenantId: session.tenantId,
            objectId: pkg.id,
            version: pkg.document_version,
            contentType: "application/zip",
          }
        );
        const entries = unzipSync(zipBytes);
        const metaBytes = entries["tsa/meta.json"];
        if (metaBytes) {
          const meta = JSON.parse(Buffer.from(metaBytes).toString("utf8")) as {
            commitmentSaltB64: string;
            coreInput: CoreCommitmentInput;
          };
          commitmentPreimage = buildSaltedCoreCommitment(
            meta.coreInput,
            new Uint8Array(Buffer.from(meta.commitmentSaltB64, "base64"))
          ).preimageBytes;
        }
      }
    }

    if (!commitmentPreimage) {
      return c.json({ status: "indeterminate", reason: "MISSING_COMMITMENT_PREIMAGE" });
    }

    const res = await verifyTimestampResponseOffline({
      tsrDer: new Uint8Array(receipt.token_blob),
      commitmentPreimage,
      expectedMessageImprint: new Uint8Array(Buffer.from(receipt.message_imprint, "hex")),
      expectedNonceHex: receipt.nonce,
      trustedRootPems: services.tsa?.trustedRootPems ?? verifyRootPems(),
    });
    return c.json(res);
  });

  r.post("/backup/create", (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    const dest = join(services.config.backupsDir, `backup-${Date.now()}.zip`);
    const created = createBackupArchive({
      db: services.db,
      blobsDir: services.config.blobsDir,
      workTmpDir: join(services.config.backupsDir, ".tmp"),
      destinationZipPath: dest,
    });
    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      eventType: "BACKUP_CREATED",
      objectType: "backup",
      objectId: dest,
      metadata: { fileCount: created.manifest.files.length },
    });
    const bytes = readFileSync(created.zipPath);
    return new Response(bytes, {
      status: 200,
      headers: {
        "Content-Type": "application/zip",
        "Content-Disposition": `attachment; filename="japanese-contract-backup.zip"`,
      },
    });
  });

  r.post("/backup/restore/validate", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    const body = z
      .object({
        backupZipBase64: z.string().min(1),
      })
      .parse(await c.req.json());

    const zipBytes = new Uint8Array(Buffer.from(body.backupZipBase64, "base64"));
    const targetDir = join(services.config.backupsDir, `restore-verify-${Date.now()}`);
    const report = await validateAndRestoreBackup({
      backupZipBytes: zipBytes,
      targetDir,
      dataMwk32: services.dataMwk32,
    });
    void session;
    return c.json(report);
  });

  return r;
}
