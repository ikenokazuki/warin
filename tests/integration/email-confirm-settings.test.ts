import { describe, expect, test } from "bun:test";
import { buildConfirmationMail, CONFIRMATION_SUBJECT } from "../../src/email/confirmation-mail.ts";
import { receiveInboundMail } from "../../src/email/inbound.ts";
import { dkimTxtForTest, signMailForTest } from "../helpers/dkim-sign.ts";
import { addUser, callApi, createTestEnv, initHttpSession, sessionFor, TEST_ORIGIN, type TestEnv } from "../helpers/app-fixture.ts";

const SECRET = "s".repeat(40);
const URL_PATH = "/settings/email-confirmation";
type View = {
  enabled: boolean; receiveDomain: string | null; testPassedAt: string | null; mxHost: string;
  test: { state: string; from?: string; dkimDomain?: string; to?: string; subject?: string; body?: string };
};

const get = async (env: TestEnv, session: Awaited<ReturnType<typeof initHttpSession>>) =>
  (await (await callApi(env.app, URL_PATH, { session })).json()) as View;
const setDomain = (env: TestEnv, session: Awaited<ReturnType<typeof initHttpSession>>, receiveDomain: string | null) =>
  callApi(env.app, URL_PATH, { method: "PUT", session, body: { receiveDomain } });
const setEnabled = (env: TestEnv, session: Awaited<ReturnType<typeof initHttpSession>>, enabled: boolean) =>
  callApi(env.app, `${URL_PATH}/enabled`, { method: "PUT", session, body: { enabled } });
const startTest = async (env: TestEnv, session: Awaited<ReturnType<typeof initHttpSession>>) =>
  (await (await callApi(env.app, `${URL_PATH}/test`, { method: "POST", session })).json()) as { to: string; subject: string; body: string; number: string; expiresAt: string };

describe("email confirmation settings", () => {
  test("hides secrets", async () => {
    const env = await createTestEnv("ecs-secrets", { mail: { resolveTxt: async () => [], resolveMx: async () => [], inboundSecret: SECRET } });
    try {
      const session = await initHttpSession(env.app);
      const res = await callApi(env.app, URL_PATH, { session });
      const text = await res.text();
      expect(text).not.toContain(SECRET);
      expect(text).not.toContain("mail-inbound-secret");
      const v = JSON.parse(text) as { entrances: { https: { configured: boolean; path: string }; smtp: { configured: boolean } }; mxHost: string };
      expect(v.entrances.https).toEqual({ configured: true, path: "/inbound/mail" });
      expect(v.entrances.smtp.configured).toBe(false);
      expect(v.mxHost.length).toBeGreaterThan(0);
    } finally {
      env.close();
    }
  });

  test("refuses to enable before the test passes", async () => {
    const env = await createTestEnv("ecs-notest");
    try {
      const session = await initHttpSession(env.app);
      expect((await setDomain(env, session, "Confirm.Example.jp")).status).toBe(200);
      expect((await get(env, session)).receiveDomain).toBe("confirm.example.jp");
      const res = await setEnabled(env, session, true);
      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe("EMAIL_CONFIRM_NOT_TESTED");
      expect((await get(env, session)).enabled).toBe(false);
      expect((await setDomain(env, session, "not a host")).status).toBe(400);
      const bare = await createTestEnv("ecs-nodomain");
      try {
        const s2 = await initHttpSession(bare.app);
        expect((await callApi(bare.app, `${URL_PATH}/test`, { method: "POST", session: s2 })).status).toBe(409);
      } finally {
        bare.close();
      }
    } finally {
      env.close();
    }
  });

  test("enables after a test mail arrives", async () => {
    const key = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const txt = await dkimTxtForTest(key.publicKey, "ed25519-sha256");
    const resolveTxt = async (name: string) => {
      if (name !== "sel._domainkey.example.jp") throw new Error("ENOTFOUND");
      return [txt];
    };
    const env = await createTestEnv("ecs-enable", { mail: { resolveTxt, resolveMx: async () => [], inboundSecret: SECRET } });
    try {
      const session = await initHttpSession(env.app);
      await setDomain(env, session, "confirm.example.jp");
      expect((await get(env, session)).test.state).toBe("none");
      const t = await startTest(env, session);
      expect(t.to.endsWith("@confirm.example.jp")).toBe(true);
      // A reload of the card shows the same mail.
      expect((await get(env, session)).test).toMatchObject({ state: "pending", to: t.to, subject: t.subject, body: t.body });

      const body = t.body;
      expect(body).toBe(buildConfirmationMail({ serviceHost: new URL(TEST_ORIGIN).host, number: t.number }).body);
      const raw =
        `From: anyone@example.jp\r\nTo: ${t.to}\r\nSubject: =?UTF-8?B?${Buffer.from(CONFIRMATION_SUBJECT).toString("base64")}?=\r\n` +
        `Content-Type: text/plain; charset=utf-8\r\n\r\n${Buffer.from(body, "utf8").toString("latin1")}\r\n`;
      const signed = await signMailForTest(raw, { d: "example.jp", s: "sel", key: key.privateKey, alg: "ed25519-sha256" });
      const out = await receiveInboundMail({ db: env.db, blobStore: env.deps.blobStore, resolveTxt }, { envelopeTo: t.to, raw: Buffer.from(signed, "latin1"), entrance: "https" });
      expect(out).toMatchObject({ kind: "processed", result: "test_passed" });

      const v = await get(env, session);
      expect(v.test).toMatchObject({ state: "passed", from: "anyone@example.jp", dkimDomain: "example.jp" });
      expect((await setEnabled(env, session, true)).status).toBe(200);
      expect((await get(env, session)).enabled).toBe(true);
    } finally {
      env.close();
    }
  });

  test("changing the domain disables and resets the test", async () => {
    const env = await createTestEnv("ecs-reset");
    try {
      const session = await initHttpSession(env.app);
      await setDomain(env, session, "confirm.example.jp");
      env.db.query("UPDATE email_confirm_settings SET test_passed_at = ?, enabled = 1 WHERE id = 1").run(new Date().toISOString());
      expect((await setDomain(env, session, "mail.example.com")).status).toBe(200);
      const v = await get(env, session);
      expect(v).toMatchObject({ enabled: false, testPassedAt: null, receiveDomain: "mail.example.com" });
      expect(v.test.state).toBe("none");
    } finally {
      env.close();
    }
  });

  test("needs owner or admin", async () => {
    const env = await createTestEnv("ecs-roles");
    try {
      const session = await initHttpSession(env.app);
      const op = sessionFor(env, session.tenantId, addUser(env, session.tenantId, "operator", "operator@example.jp"));
      expect((await callApi(env.app, URL_PATH, { session: op })).status).toBe(403);
      expect((await setDomain(env, op, "confirm.example.jp")).status).toBe(403);
      expect((await callApi(env.app, `${URL_PATH}/test`, { method: "POST", session: op })).status).toBe(403);
      expect((await setEnabled(env, op, false)).status).toBe(403);
    } finally {
      env.close();
    }
  });
});
