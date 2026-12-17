// Admin API for outgoing mail: relay, DKIM key, DNS check, send test and the on/off switches.
// Secrets (SMTP password, DKIM private key, test code) never leave the server in a response, log or audit row.
import { Hono } from "hono";
import { z } from "zod";
import { requireRecentReauth } from "../../auth/sessions.ts";
import { sha256Hex } from "../../crypto/hashing.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { getEmailConfirmSettings } from "../../email/store.ts";
import { countDeliveriesSince, finishDelivery, startDelivery } from "../../mail/deliveries.ts";
import { checkMailDns, mailDnsRecords } from "../../mail/dns-records.ts";
import { createSmtpSender } from "../../mail/sender.ts";
import {
  checkSendTestCode, createDkimKey, getMailSendView, MailNotReadyError, saveRelay, sendConfigOf,
  setAttachmentsEnabled, setSendingEnabled, startSendTest,
} from "../../mail/settings.ts";
import { HttpError, requireSession, SlidingWindowRateLimiter } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

const HOST = /^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const host = z.string().regex(HOST, "ホスト名の形で入れてください");
const relayBody = z.object({
  host,
  port: z.number().int().min(1).max(65535),
  security: z.enum(["starttls", "tls"]),
  username: z.string().max(255).nullable(),
  password: z.string().max(1024).nullable().optional(),
  spfInclude: host.nullable(),
});
const switchBody = z.object({ enabled: z.boolean(), consent: z.boolean() });

const NOT_READY_MESSAGES = {
  MAIL_NOT_TESTED: "テストメールの確認が済むまで有効にできません。",
  MAIL_DKIM_DNS: "DKIM の公開鍵が DNS に見つかりません。TXT レコードを登録してから確かめてください。",
  MAIL_CONSENT_REQUIRED: "同意が必要です。",
  MAIL_NOT_CONFIGURED: "中継先と DKIM 鍵を設定してください。",
} as const;

export function createMailSettingsRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();
  const dnsLimiter = new SlidingWindowRateLimiter(6, 60_000);
  const { db } = services;

  const domainOf = () => getEmailConfirmSettings(db).receiveDomain;
  const recordsOf = (domain: string) =>
    mailDnsRecords({
      domain,
      mxHost: services.config.mail.smtpPort !== null ? new URL(services.config.expectedOrigin).hostname : null,
      dkim: getMailSendView(db).dkim,
      spfInclude: getMailSendView(db).spfInclude,
    });

  const audit = (session: ReturnType<typeof requireSession>, changed: string[], eventType: "MAIL_SENDING_SETTINGS_CHANGED" | "MAIL_DKIM_KEY_CREATED" = "MAIL_SENDING_SETTINGS_CHANGED", extra: Record<string, string> = {}) => {
    const v = getMailSendView(db);
    appendAuditEvent(db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType,
      objectType: "mail_sending",
      objectId: "settings",
      metadata: {
        changed, host: v.relay?.host ?? null, port: v.relay?.port ?? null, security: v.relay?.security ?? null,
        enabled: v.enabled, attachEnabled: v.attachEnabled, ...extra,
      },
    });
  };

  const notReady = (e: unknown): never => {
    if (e instanceof MailNotReadyError) {
      throw new HttpError(e.code === "MAIL_CONSENT_REQUIRED" ? 400 : 409, e.code, NOT_READY_MESSAGES[e.code]);
    }
    throw e;
  };

  r.get("/", (c) => {
    requireSession(c, ["owner", "admin"]);
    const domain = domainOf();
    return c.json({
      domain,
      fromAddress: domain === null ? null : `no-reply@${domain}`,
      view: getMailSendView(db),
      records: domain === null ? [] : recordsOf(domain),
    });
  });

  r.put("/relay", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    const body = relayBody.parse(await c.req.json());
    const { password, ...rest } = body;
    saveRelay(db, services.dataMwk32, password === undefined ? rest : { ...rest, password }, new Date());
    audit(session, ["relay", ...(body.password !== undefined ? ["password"] : [])]);
    return c.json({ ok: true });
  });

  r.post("/dkim", (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    if (domainOf() === null) {
      throw new HttpError(409, "MAIL_DOMAIN_REQUIRED", "先にメール確認の受け取り用ドメインを設定してください。");
    }
    const key = createDkimKey(db, services.dataMwk32, new Date());
    audit(session, ["dkim"], "MAIL_DKIM_KEY_CREATED", { selector: key.selector, publicKeySha256: sha256Hex(key.publicKeyB64) });
    return c.json(key);
  });

  r.post("/dns-check", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    if (!dnsLimiter.allow(`dns:${session.tenantId}`)) {
      throw new HttpError(429, "RATE_LIMITED", "DNS の確認は 1 分に 6 回までです。少し待ってからやり直してください。");
    }
    const domain = domainOf();
    if (domain === null) throw new HttpError(409, "MAIL_DOMAIN_REQUIRED", "先にメール確認の受け取り用ドメインを設定してください。");
    return c.json(await checkMailDns(recordsOf(domain), services.mail));
  });

  r.post("/test", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    const domain = domainOf();
    const tenant = db.query("SELECT name FROM tenants WHERE id = ?").get(session.tenantId) as { name: string } | null;
    const cfg = domain === null ? null : sendConfigOf(db, services.dataMwk32, { receiveDomain: domain, fromName: tenant?.name ?? "" });
    if (cfg === null) throw new HttpError(409, "MAIL_NOT_CONFIGURED", "中継先・DKIM 鍵・受け取り用ドメインを設定してください。");
    const user = db.query("SELECT email_normalized FROM users WHERE id = ?").get(session.userId) as { email_normalized: string | null } | null;
    const to = user?.email_normalized;
    if (!to) throw new HttpError(409, "MAIL_USER_NO_ADDRESS", "ログイン中の利用者にメールアドレスがないため、テストメールを送れません。");
    const now = new Date();
    if (countDeliveriesSince(db, { kind: "test", sinceIso: new Date(now.getTime() - 60_000).toISOString() }) > 0) {
      throw new HttpError(429, "RATE_LIMITED", "テストメールは 60 秒に 1 通までです。少し待ってからやり直してください。");
    }
    const { code } = startSendTest(db, now);
    const id = startDelivery(db, { tenantId: session.tenantId, contractId: null, contractSignerId: null, kind: "test", to }, now);
    const send = (services.mail.createSender ?? createSmtpSender)(cfg);
    const outcome = await send({
      to, replyTo: null, attachments: [],
      subject: "【テスト】メールの送信の確認",
      text: `確認番号: ${code}\n\nこの番号を管理画面に入れてください。\n`,
    });
    finishDelivery(db, id, outcome, new Date());
    return c.json(outcome.ok ? { sent: true } : { sent: false, command: outcome.command, response: outcome.response });
  });

  r.post("/test/verify", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    const { code } = z.object({ code: z.string().regex(/^\d{6}$/) }).parse(await c.req.json());
    const passed = checkSendTestCode(db, code, new Date());
    if (passed) audit(session, ["test"]);
    return c.json({ passed });
  });

  r.put("/enabled", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    const body = switchBody.parse(await c.req.json());
    try {
      let dkimDnsOk = false;
      const domain = domainOf();
      if (body.enabled && domain !== null) {
        const dkim = recordsOf(domain).filter((x) => x.purpose === "dkim");
        dkimDnsOk = dkim.length > 0 && (await checkMailDns(dkim, services.mail)).every((x) => x.state === "ok");
      }
      setSendingEnabled(db, { ...body, dkimDnsOk }, new Date());
    } catch (e) {
      notReady(e);
    }
    audit(session, ["enabled"]);
    return c.json({ ok: true, view: getMailSendView(db) });
  });

  r.put("/attachments", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    requireRecentReauth(session);
    const body = switchBody.parse(await c.req.json());
    try {
      setAttachmentsEnabled(db, body, new Date());
    } catch (e) {
      notReady(e);
    }
    audit(session, ["attachEnabled"]);
    return c.json({ ok: true, view: getMailSendView(db) });
  });

  return r;
}
