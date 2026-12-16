import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import { resetSignerPasskeys } from "../../src/contracts/workflow.ts";
import { auditRowsOf } from "../../src/evidence/audit-chain.ts";
import { buildConfirmationMail, CONFIRMATION_SUBJECT } from "../../src/email/confirmation-mail.ts";
import { receiveInboundMail } from "../../src/email/inbound.ts";
import {
  createAdminTestRequest, recordAdminTestResult, setEmailConfirmEnabled, setReceiveDomain,
} from "../../src/email/store.ts";
import { dkimTxtForTest, signMailForTest } from "../helpers/dkim-sign.ts";
import {
  addFrozenContract, callApi, createFrozenContract, createTestEnv, registerSignerPasskey, sessionFor, type FrozenContract, type TestEnv,
} from "../helpers/app-fixture.ts";

const encodedWord = (s: string) => `=?UTF-8?B?${Buffer.from(s, "utf8").toString("base64")}?=`;
const A = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

type StartRes = { to: string; subject: string; body: string; number: string; provider: string; composeUrl: string | null; mailtoUrl: string; expiresAt: string };
type StateRes = { emailConfirmation: { state: string; previouslySkipped?: boolean }; lastError: { code: string; at: string } | null };

describe("signer email confirmation", () => {
  let key: CryptoKeyPair;
  let txt: string;
  const lookups: string[] = [];
  let mx: string[] | Error = [];

  async function setup(name: string, enable: boolean) {
    key = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    txt = await dkimTxtForTest(key.publicKey, "ed25519-sha256");
    const env = await createTestEnv(name, {
      mail: {
        resolveTxt: async (n) => {
          lookups.push(n);
          if (n !== "sel._domainkey.example.jp") throw new Error("ENOTFOUND");
          return [txt];
        },
        resolveMx: async () => {
          lookups.push("mx");
          if (mx instanceof Error) throw mx;
          return mx;
        },
      },
    });
    const fc = await createFrozenContract(env, { parties: [A] });
    if (enable) {
      setReceiveDomain(env.db, "confirm.example.jp", new Date());
      const t = createAdminTestRequest(env.db, { tenantId: fc.tenantId, now: new Date() });
      recordAdminTestResult(env.db, t.id, { from: "x@example.jp", nameClass: "domain", dkimDomain: "example.jp", entrance: "https", receivedAt: new Date().toISOString() }, new Date());
      setEmailConfirmEnabled(env.db, true, new Date());
    }
    return { env, fc };
  }
  const get = async (env: TestEnv, path: string) => callApi(env.app, path);
  const post = (env: TestEnv, path: string, body?: unknown) => callApi(env.app, path, { method: "POST", ...(body !== undefined ? { body } : {}) });
  const state = async (env: TestEnv, token: string) =>
    ((await (await get(env, `/sign/${token}`)).json()) as { emailConfirmation: { state: string; previouslySkipped?: boolean } }).emailConfirmation;
  const start = async (env: TestEnv, token: string) => (await (await post(env, `/sign/${token}/email-confirmation/start`)).json()) as StartRes;

  async function send(env: TestEnv, from: string, s: StartRes) {
    const raw =
      `From: ${from}\r\nTo: ${s.to}\r\nSubject: ${encodedWord(CONFIRMATION_SUBJECT)}\r\n` +
      `Content-Type: text/plain; charset=utf-8\r\n\r\n${Buffer.from(s.body, "utf8").toString("latin1")}\r\n`;
    const signed = await signMailForTest(raw, { d: "example.jp", s: "sel", key: key.privateKey, alg: "ed25519-sha256" });
    return receiveInboundMail(
      { db: env.db, blobStore: env.deps.blobStore, resolveTxt: async () => [txt] },
      { envelopeTo: s.to, raw: Buffer.from(signed, "latin1"), entrance: "https" },
    );
  }
  const confirmed = async (env: TestEnv, fc: FrozenContract, idx = 0) => {
    const s = await start(env, fc.signers[idx]!.inviteToken);
    await send(env, "sato@example.jp", s);
  };
  const intent = (env: TestEnv, token: string) => post(env, `/sign/${token}/intent`);

  test("is not applicable while the feature is off", async () => {
    const { env, fc } = await setup("sec-off", false);
    try {
      const t = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, t);
      expect((await state(env, t)).state).toBe("not_applicable");
      expect((await intent(env, t)).status).toBe(200);
    } finally { env.close(); }
  });

  test("blocks the intent until the mail arrives", async () => {
    const { env, fc } = await setup("sec-block", true);
    try {
      const t = fc.signers[0]!.inviteToken;
      expect((await state(env, t)).state).toBe("after_passkey");
      await registerSignerPasskey(env, t);
      expect(await state(env, t)).toEqual({ state: "needed", previouslySkipped: false });
      expect(((await (await get(env, `/sign/${t}`)).json()) as { invitedEmail: string }).invitedEmail).toBe("sato@example.jp");
      const blocked = await intent(env, t);
      expect(blocked.status).toBe(409);
      expect(((await blocked.json()) as { error: string }).error).toBe("EMAIL_CONFIRMATION_REQUIRED");
      const s = await start(env, t);
      expect(s.to.endsWith("@confirm.example.jp")).toBe(true);
      expect(s.body).toContain(s.number);
      expect((await start(env, t)).to).toBe(s.to);
      const pending = env.db.query("SELECT COUNT(*) AS n FROM email_confirm_requests WHERE purpose = 'signer' AND status = 'pending'").get();
      expect(pending).toEqual({ n: 1 });
      expect(await send(env, "sato@example.jp", s)).toMatchObject({ result: "confirmed" });
      const poll = (await (await get(env, `/sign/${t}/email-confirmation`)).json()) as StateRes;
      expect(poll.emailConfirmation.state).toBe("confirmed");
      expect(poll.lastError).toBeNull();
      expect((await intent(env, t)).status).toBe(200);
      expect((await post(env, `/sign/${t}/email-confirmation/start`)).status).toBe(409);
    } finally { env.close(); }
  });

  test("does not look anything up on GET /sign/:token", async () => {
    const { env, fc } = await setup("sec-nodns", true);
    try {
      const t = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, t);
      lookups.length = 0;
      await state(env, t);
      await get(env, `/sign/${t}/email-confirmation`);
      expect(lookups).toEqual([]);
    } finally { env.close(); }
  });

  test("does not ask again for the same address and fingerprint", async () => {
    const { env, fc } = await setup("sec-same", true);
    try {
      await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      await confirmed(env, fc);
      const fc2 = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [A] });
      expect((await state(env, fc2.signers[0]!.inviteToken)).state).toBe("confirmed");
    } finally { env.close(); }
  });

  test("asks again after the passkey is recreated", async () => {
    const { env, fc } = await setup("sec-recreate", true);
    try {
      await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      await confirmed(env, fc);
      resetSignerPasskeys(env.deps, {
        tenantId: fc.tenantId, contractId: fc.contractId, contractSignerId: fc.signers[0]!.contractSignerId,
        actorId: fc.ownerUserId, actorRole: "owner", authMethod: "test",
      });
      const fc2 = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [A] });
      await registerSignerPasskey(env, fc2.signers[0]!.inviteToken);
      expect((await state(env, fc2.signers[0]!.inviteToken)).state).toBe("needed");
    } finally { env.close(); }
  });

  test("lets the signer skip and asks again next contract", async () => {
    const { env, fc } = await setup("sec-skip", true);
    try {
      const t = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, t);
      expect((await post(env, `/sign/${t}/email-confirmation/skip`, { confirm: false })).status).toBe(400);
      expect((await post(env, `/sign/${t}/email-confirmation/skip`, {})).status).toBe(400);
      const res = await post(env, `/sign/${t}/email-confirmation/skip`, { confirm: true });
      expect(await res.json()).toEqual({ emailConfirmation: { state: "skipped" } });
      expect((await post(env, `/sign/${t}/email-confirmation/skip`, { confirm: true })).status).toBe(409);
      expect((await intent(env, t)).status).toBe(200);
      const ev = [...auditRowsOf(env.db, fc.tenantId)].filter((e) => e.event_type === "EMAIL_CONFIRMATION_SKIPPED");
      expect(ev).toHaveLength(1);
      expect(ev[0]!.object_id).toBe(fc.contractId);
      const meta = decodeStrictCbor<{ metadata: Record<string, unknown> }>(new Uint8Array(ev[0]!.event_cbor)).metadata;
      expect(meta).toEqual({ signerId: fc.signers[0]!.contractSignerId, reason: "signer_cannot_send" });
      const fc2 = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [A] });
      expect((await state(env, fc2.signers[0]!.inviteToken)).state).toBe("needed");
    } finally { env.close(); }
  });

  test("a confirmed signer cannot skip", async () => {
    const { env, fc } = await setup("sec-skip-confirmed", true);
    try {
      await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      await confirmed(env, fc);
      const t = fc.signers[0]!.inviteToken;
      const res = await post(env, `/sign/${t}/email-confirmation/skip`, { confirm: true });
      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe("EMAIL_CONFIRMATION_NOT_NEEDED");
      expect((await state(env, t)).state).toBe("confirmed");
    } finally { env.close(); }
  });

  test("disabling the feature keeps confirmations and lifts the gate", async () => {
    const { env, fc } = await setup("sec-disable", true);
    try {
      const fcB = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [{ ...A, email: "b@example.jp" }] });
      const a = fc.signers[0]!.inviteToken;
      const b = fcB.signers[0]!.inviteToken;
      await registerSignerPasskey(env, a);
      await registerSignerPasskey(env, b);
      await confirmed(env, fc);
      setEmailConfirmEnabled(env.db, false, new Date());
      expect((await state(env, a)).state).toBe("confirmed");
      expect((await state(env, b)).state).toBe("not_applicable");
      expect((await intent(env, b)).status).toBe(200);
    } finally { env.close(); }
  });

  test("shows the latest error", async () => {
    const { env, fc } = await setup("sec-error", true);
    try {
      const t = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, t);
      await send(env, "other@example.jp", await start(env, t));
      const poll = (await (await get(env, `/sign/${t}/email-confirmation`)).json()) as StateRes;
      expect(poll.lastError?.code).toBe("FROM_MISMATCH");
      expect(poll.emailConfirmation.state).toBe("needed");
    } finally { env.close(); }
  });

  test("flags an earlier skip for the same address", async () => {
    const { env, fc } = await setup("sec-prevskip", true);
    try {
      const other = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [{ ...A, email: "z@example.jp" }] });
      await registerSignerPasskey(env, other.signers[0]!.inviteToken);
      await post(env, `/sign/${other.signers[0]!.inviteToken}/email-confirmation/skip`, { confirm: true });

      await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      await post(env, `/sign/${fc.signers[0]!.inviteToken}/email-confirmation/skip`, { confirm: true });
      const fc2 = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [A] });
      expect(await state(env, fc2.signers[0]!.inviteToken)).toEqual({ state: "needed", previouslySkipped: true });
      await confirmed(env, fc2);

      resetSignerPasskeys(env.deps, {
        tenantId: fc.tenantId, contractId: fc.contractId, contractSignerId: fc.signers[0]!.contractSignerId,
        actorId: fc.ownerUserId, actorRole: "owner", authMethod: "test",
      });
      const fc3 = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [A] });
      await registerSignerPasskey(env, fc3.signers[0]!.inviteToken);
      expect(await state(env, fc3.signers[0]!.inviteToken)).toEqual({ state: "needed", previouslySkipped: false });

      // The other address's skip never marked this one: a fresh address with no skips of its own.
      const fc4 = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [{ ...A, email: "y@example.jp" }] });
      await registerSignerPasskey(env, fc4.signers[0]!.inviteToken);
      expect(await state(env, fc4.signers[0]!.inviteToken)).toEqual({ state: "needed", previouslySkipped: false });
    } finally { env.close(); }
  });

  test("asks the issuer's own signer too", async () => {
    const { env, fc } = await setup("sec-issuer", true);
    try {
      const own = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [{ ...A, email: "owner@example.jp", organizationName: "株式会社テスト" }] });
      await registerSignerPasskey(env, own.signers[0]!.inviteToken);
      expect((await state(env, own.signers[0]!.inviteToken)).state).toBe("needed");
    } finally { env.close(); }
  });

  test("answers 409, not 500, to a signer who is no longer active", async () => {
    const { env, fc } = await setup("sec-inactive", true);
    try {
      const t = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, t);
      for (const status of ["REVOKED", "DECLINED"]) {
        env.db.query("UPDATE contract_signers SET signer_status = ?1 WHERE id = ?2").run(status, fc.signers[0]!.contractSignerId);
        for (const path of [`/sign/${t}/email-confirmation`, `/sign/${t}`]) {
          const res = await get(env, path);
          expect(res.status).toBe(409);
          expect(((await res.json()) as { error: string }).error).toBe("SIGNER_NOT_ACTIVE");
        }
      }
    } finally { env.close(); }
  });

  test("start and skip are refused on a cancelled contract", async () => {
    const { env, fc } = await setup("sec-cancelled", true);
    try {
      const t = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, t);
      const cancel = await callApi(env.app, `/contracts/${fc.contractId}/cancel`, { session: sessionFor(env, fc.tenantId, fc.ownerUserId), body: {} });
      expect(cancel.status).toBe(200);
      const requestsBefore = env.db.query("SELECT COUNT(*) AS n FROM email_confirm_requests WHERE purpose = 'signer'").get();
      const skipsBefore = [...auditRowsOf(env.db, fc.tenantId)].filter((e) => e.event_type === "EMAIL_CONFIRMATION_SKIPPED").length;
      const started = await post(env, `/sign/${t}/email-confirmation/start`);
      expect(started.status).toBe(409);
      expect(((await started.json()) as { error: string }).error).toBe("INVALID_CONTRACT_TRANSITION");
      const skipped = await post(env, `/sign/${t}/email-confirmation/skip`, { confirm: true });
      expect(skipped.status).toBe(409);
      expect(env.db.query("SELECT COUNT(*) AS n FROM email_confirm_requests WHERE purpose = 'signer'").get()).toEqual(requestsBefore);
      expect([...auditRowsOf(env.db, fc.tenantId)].filter((e) => e.event_type === "EMAIL_CONFIRMATION_SKIPPED")).toHaveLength(skipsBefore);
    } finally { env.close(); }
  });

  test("picks the provider from MX", async () => {
    const { env, fc } = await setup("sec-mx", true);
    try {
      const t = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, t);
      mx = ["aspmx.l.google.com"];
      let s = await start(env, t);
      expect(s.provider).toBe("gmail");
      expect(s.composeUrl).toContain("authuser=sato%40example.jp");
      expect(s.mailtoUrl.startsWith(`mailto:${s.to}?subject=`)).toBe(true);
      mx = ["example.mail.protection.outlook.com"];
      s = await start(env, t);
      expect(s.provider).toBe("outlook_work");
      expect(s.composeUrl).toContain("outlook.office.com");
      mx = new Error("SERVFAIL");
      s = await start(env, t);
      expect(s.provider).toBe("other");
      expect(s.composeUrl).toBeNull();
    } finally { mx = []; env.close(); }
  });
});
