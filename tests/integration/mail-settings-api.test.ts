import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import type { OutgoingMail, SendOutcome } from "../../src/mail/sender.ts";
import { addUser, callApi, createTestEnv, initHttpSession, sessionFor, type HttpSession, type TestEnv } from "../helpers/app-fixture.ts";

const PASSWORD = "relay-secret-pw-123";
const RELAY = { host: "smtp.example.jp", port: 587, security: "starttls", username: "relay-user", password: PASSWORD, spfInclude: null };
const OK: SendOutcome = { ok: true, messageId: "<t@example.jp>" };

async function setup(opts: { outcome?: SendOutcome; txt?: (name: string) => string[] } = {}) {
  const sent: OutgoingMail[] = [];
  const txt = { fn: opts.txt ?? (() => [] as string[]) };
  const env = await createTestEnv("mail-api", {
    mail: { resolveTxt: async (n: string) => txt.fn(n), resolveMx: async () => [] },
    mailSender: async (m) => {
      sent.push(m);
      return opts.outcome ?? OK;
    },
  });
  const session = await initHttpSession(env.app);
  const api = (path: string, method: string, body?: unknown, s: HttpSession = session) =>
    callApi(env.app, `/settings/mail${path}`, { method, session: s, ...(body !== undefined ? { body } : {}) });
  expect((await callApi(env.app, "/settings/email-confirmation", { method: "PUT", session, body: { receiveDomain: "confirm.example.jp" } })).status).toBe(200);
  return { env, session, sent, api, txt };
}
const configure = async (api: Awaited<ReturnType<typeof setup>>["api"]) => {
  expect((await api("/relay", "PUT", RELAY)).status).toBe(200);
  return (await (await api("/dkim", "POST")).json()) as { selector: string; publicKeyB64: string };
};
const codeOf = (m: OutgoingMail) => m.text.match(/\d{6}/)![0];

describe("mail settings API", () => {
  test("never returns the password or the private key", async () => {
    const { env, api } = await setup();
    try {
      await configure(api);
      const text = await (await api("", "GET")).text();
      expect(text).not.toContain(PASSWORD);
      expect(text).not.toContain("PRIVATE KEY");
      const v = JSON.parse(text) as { records: { purpose: string }[]; view: { relay: { passwordSet: boolean } } };
      expect(v.view.relay.passwordSet).toBe(true);
      expect(v.records.map((x) => x.purpose)).toEqual(expect.arrayContaining(["dkim", "dmarc"]));
    } finally {
      env.close();
    }
  });

  test("test mail goes to the signed-in admin and the code passes the test", async () => {
    const { env, sent, api } = await setup();
    try {
      await configure(api);
      const res = await api("/test", "POST");
      expect(await res.json()).toEqual({ sent: true });
      expect(sent).toHaveLength(1);
      expect(sent[0]!.to).toBe("owner@example.jp");
      expect(sent[0]!.subject).toBe("【テスト】メールの送信の確認");
      const code = codeOf(sent[0]!);
      const wrong = code === "000000" ? "111111" : "000000";
      expect(await (await api("/test/verify", "POST", { code: wrong })).json()).toEqual({ passed: false });
      expect(await (await api("/test/verify", "POST", { code })).json()).toEqual({ passed: true });
      expect((await api("/test", "POST")).status).toBe(429);
    } finally {
      env.close();
    }
  });

  test("enabling needs the test, the DKIM record and consent", async () => {
    const { env, sent, api, txt } = await setup();
    try {
      const key = await configure(api);
      const enable = (consent: boolean) => api("/enabled", "PUT", { enabled: true, consent });
      let res = await enable(true);
      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe("MAIL_NOT_TESTED");
      await api("/test", "POST");
      await api("/test/verify", "POST", { code: codeOf(sent[0]!) });
      res = await enable(true);
      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe("MAIL_DKIM_DNS");
      txt.fn = (n) => (n === `${key.selector}._domainkey.confirm.example.jp` ? [`v=DKIM1; k=rsa; p=${key.publicKeyB64}`] : []);
      expect((await enable(false)).status).toBe(400);
      res = await enable(true);
      expect(res.status).toBe(200);
      expect(((await res.json()) as { view: { enabled: boolean } }).view.enabled).toBe(true);
    } finally {
      env.close();
    }
  });

  test("operators cannot change mail settings", async () => {
    const { env, session, api } = await setup();
    try {
      const op = sessionFor(env, session.tenantId, addUser(env, session.tenantId, "operator", "op@example.jp"));
      expect((await api("/relay", "PUT", RELAY, op)).status).toBe(403);
    } finally {
      env.close();
    }
  });

  test("changing routes refuse a stale re-authentication", async () => {
    const { env, api } = await setup();
    try {
      await configure(api);
      env.db.query("UPDATE sessions SET last_reauth_at = ?1").run(new Date(Date.now() - 60 * 60 * 1000).toISOString());
      const calls: Array<[string, string, unknown?]> = [
        ["/relay", "PUT", RELAY],
        ["/dkim", "POST"],
        ["/enabled", "PUT", { enabled: true, consent: true }],
        ["/attachments", "PUT", { enabled: true, consent: true }],
      ];
      for (const [path, method, body] of calls) {
        const res = await api(path, method, body);
        expect(res.status).toBe(400);
        expect(((await res.json()) as { error: string }).error).toBe("REAUTH_REQUIRED");
      }
    } finally {
      env.close();
    }
  });

  test("audit records the change without secrets", async () => {
    const { env, api } = await setup();
    try {
      const key = await configure(api);
      const rows = env.db.query("SELECT event_type, event_cbor FROM audit_events WHERE event_type LIKE 'MAIL_%'").all() as { event_type: string; event_cbor: Uint8Array }[];
      const metaOf = (r: { event_cbor: Uint8Array }) => decodeStrictCbor<{ metadata: Record<string, unknown> }>(r.event_cbor).metadata;
      const changed = rows.filter((r) => r.event_type === "MAIL_SENDING_SETTINGS_CHANGED");
      expect(changed.length).toBeGreaterThan(0);
      expect(JSON.stringify(rows.map(metaOf))).not.toContain(PASSWORD);
      const created = rows.find((r) => r.event_type === "MAIL_DKIM_KEY_CREATED")!;
      expect(metaOf(created)).toMatchObject({
        selector: key.selector,
        publicKeySha256: createHash("sha256").update(key.publicKeyB64).digest("hex"),
      });
    } finally {
      env.close();
    }
  });

  test("a test send failure is shown with the relay's answer", async () => {
    const { env, api } = await setup({ outcome: { ok: false, command: "AUTH", response: "535 5.7.8 Authentication failed", retryable: false } });
    try {
      await configure(api);
      const body = (await (await api("/test", "POST")).json()) as Record<string, unknown>;
      expect(body).toMatchObject({ sent: false, command: "AUTH", response: "535 5.7.8 Authentication failed" });
    } finally {
      env.close();
    }
  });
});
