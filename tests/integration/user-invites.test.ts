import { describe, expect, test } from "bun:test";
import type { OutgoingMail } from "../../src/mail/sender.ts";
import { createUserInvite } from "../../src/users/invites.ts";
import { addUser, callApi, createTestEnv, enableMailForTest, initHttpSession, sessionFor, TEST_ORIGIN, TEST_RP_ID, type HttpSession, type TestEnv } from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

type InviteJson = { invite: { id: string; email: string; role: string; kind: string }; url: string; delivery?: { ok: boolean } };

async function setup(opts: { mail?: boolean } = {}) {
  const sent: OutgoingMail[] = [];
  const env = await createTestEnv("user-invites", { mailSender: async (m) => (sent.push(m), { ok: true, messageId: "<m@example.jp>" }) });
  if (opts.mail) enableMailForTest(env);
  const owner = await initHttpSession(env.app);
  const invite = (session: HttpSession, body: Record<string, unknown>) => callApi(env.app, "/users/invites", { session, body });
  const create = async (body: Record<string, unknown> = {}) => {
    const res = await invite(owner, { email: "new@example.jp", displayName: "新人 花子", role: "operator", ...body });
    expect(res.status).toBe(201);
    const json = (await res.json()) as InviteJson;
    return { ...json, token: tokenOf(json.url) };
  };
  return { env, owner, sent, invite, create };
}

const tokenOf = (s: string) => s.match(/\/join\/([A-Za-z0-9_-]{43})/)![1]!;
const errorOf = async (res: Response) => (await res.json()) as { error: string; message: string };

async function newAuth(): Promise<TestVirtualAuthenticator> {
  const auth = new TestVirtualAuthenticator();
  await auth.init();
  return auth;
}

async function options(env: TestEnv, token: string): Promise<{ challengeId: string; options: { challenge: string } }> {
  const res = await callApi(env.app, `/auth/invites/${token}/register/options`, { body: {} });
  expect(res.status).toBe(200);
  return (await res.json()) as { challengeId: string; options: { challenge: string } };
}

async function verify(env: TestEnv, token: string, o: { challengeId: string; options: { challenge: string } }, auth: TestVirtualAuthenticator) {
  return callApi(env.app, `/auth/invites/${token}/register/verify`, {
    body: { challengeId: o.challengeId, response: await auth.register(o.options.challenge, TEST_ORIGIN, TEST_RP_ID) },
  });
}

async function accept(env: TestEnv, token: string) {
  return verify(env, token, await options(env, token), await newAuth());
}

describe("user-invites", () => {
  test("invites a new user who registers a passkey and is logged in", async () => {
    const { env, create } = await setup();
    try {
      const { invite, token, url } = await create();
      expect(url).toBe(`${TEST_ORIGIN}/join/${token}`);
      expect(invite).toMatchObject({ email: "new@example.jp", role: "operator", kind: "new" });

      const info = await callApi(env.app, `/auth/invites/${token}`);
      expect(info.status).toBe(200);
      expect(await info.json()).toMatchObject({ tenantName: "株式会社テスト", invitedBy: "管理者", role: "operator", email: "new@example.jp", displayName: "新人 花子", kind: "new" });

      const res = await accept(env, token);
      expect(res.status).toBe(200);
      const json = (await res.json()) as { userId: string; role: string; csrfToken: string };
      expect(json.role).toBe("operator");
      const user = env.db.query("SELECT id, display_name, role, status FROM users WHERE email_normalized = 'new@example.jp'").get();
      expect(user).toEqual({ id: json.userId, display_name: "新人 花子", role: "operator", status: "active" });
      expect(env.db.query("SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?1").get(json.userId)).toEqual({ n: 1 });

      const cookie = (res.headers.get("set-cookie") ?? "").split(";")[0]!;
      const me = (await (await callApi(env.app, "/auth/me", { session: { tenantId: "", ownerUserId: "", cookie, csrfToken: json.csrfToken } })).json()) as { user: { id: string; role: string } };
      expect(me.user).toMatchObject({ id: json.userId, role: "operator" });
      expect(env.db.query("SELECT event_type FROM audit_events WHERE event_type IN ('USER_INVITED', 'USER_INVITE_ACCEPTED', 'WEBAUTHN_REGISTERED') ORDER BY sequence").all()).toEqual([
        { event_type: "USER_INVITED" },
        { event_type: "USER_INVITE_ACCEPTED" },
        { event_type: "WEBAUTHN_REGISTERED" },
      ]);
    } finally {
      env.close();
    }
  });

  test("accepts an invite in a browser that holds another user's session, without its CSRF token, and ends that session", async () => {
    const { env, owner, create } = await setup();
    try {
      const { token } = await create();
      // The join page has no loader, so on a fresh load it never learns the other session's CSRF token.
      const other = { ...owner, csrfToken: "" };
      const res = await callApi(env.app, `/auth/invites/${token}/register/options`, { session: other, body: {} });
      expect(res.status).toBe(200);
      const o = (await res.json()) as { challengeId: string; options: { challenge: string } };
      const response = await (await newAuth()).register(o.options.challenge, TEST_ORIGIN, TEST_RP_ID);
      const done = await callApi(env.app, `/auth/invites/${token}/register/verify`, { session: other, body: { challengeId: o.challengeId, response } });
      expect(done.status).toBe(200);
      expect(((await done.json()) as { role: string }).role).toBe("operator");
      expect(await (await callApi(env.app, "/auth/me", { session: owner })).json()).toEqual({ authenticated: false });
      expect(env.db.query("SELECT revoked_at IS NOT NULL AS revoked FROM sessions WHERE user_id = ?1").all(owner.ownerUserId)).toEqual([{ revoked: 1 }]);
    } finally {
      env.close();
    }
  });

  test("accepting one invite twice at once creates one user", async () => {
    const { env, create } = await setup();
    try {
      const { token } = await create();
      // One challenge, two authenticators: both registrations are valid for it, and both verify calls are in flight together.
      const o = await options(env, token);
      const bodies = await Promise.all([newAuth(), newAuth()].map(async (a) => ({ challengeId: o.challengeId, response: await (await a).register(o.options.challenge, TEST_ORIGIN, TEST_RP_ID) })));
      const results = await Promise.all(bodies.map((body) => callApi(env.app, `/auth/invites/${token}/register/verify`, { body })));
      // The challenge is spent synchronously before the passkey's verification is awaited, so the later call is refused
      // as a replayed challenge; the invite's own claim (used_at, challenge_id) backs this up inside the write transaction.
      expect(results.map((r) => r.status).sort()).toEqual([200, 400]);
      expect((await errorOf(results.find((r) => r.status === 400)!)).error).toBe("WEBAUTHN_CHALLENGE_REPLAYED");
      expect(env.db.query("SELECT COUNT(*) AS n FROM users WHERE email_normalized = 'new@example.jp'").get()).toEqual({ n: 1 });
      expect(env.db.query("SELECT COUNT(*) AS n FROM webauthn_credentials wc JOIN users u ON u.id = wc.user_id WHERE u.email_normalized = 'new@example.jp'").get()).toEqual({ n: 1 });
      expect(env.db.query("SELECT COUNT(*) AS n FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.email_normalized = 'new@example.jp'").get()).toEqual({ n: 1 });
    } finally {
      env.close();
    }
  });

  test("only the newest challenge can accept an invite", async () => {
    const { env, create } = await setup();
    try {
      const { token } = await create();
      // Two tabs: each asks for its own challenge; the second request made the first one stale.
      const first = await options(env, token);
      const second = await options(env, token);
      const stale = await verify(env, token, first, await newAuth());
      expect(stale.status).toBe(410);
      expect((await errorOf(stale)).error).toBe("INVITE_USED");
      expect(env.db.query("SELECT COUNT(*) AS n FROM users WHERE email_normalized = 'new@example.jp'").get()).toEqual({ n: 0 });
      expect((await verify(env, token, second, await newAuth())).status).toBe(200);
      expect(env.db.query("SELECT COUNT(*) AS n FROM users WHERE email_normalized = 'new@example.jp'").get()).toEqual({ n: 1 });
    } finally {
      env.close();
    }
  });

  test("refuses expired, used and revoked invite tokens with Japanese messages", async () => {
    const { env, owner, create } = await setup();
    try {
      const expired = await create({ email: "expired@example.jp" });
      env.db.query("UPDATE user_invites SET expires_at = '2020-01-01T00:00:00.000Z' WHERE id = ?1").run(expired.invite.id);
      const used = await create({ email: "used@example.jp" });
      expect((await accept(env, used.token)).status).toBe(200);
      const revoked = await create({ email: "revoked@example.jp" });
      expect((await callApi(env.app, `/users/invites/${revoked.invite.id}/revoke`, { session: owner, body: {} })).status).toBe(204);

      for (const [token, code] of [[expired.token, "INVITE_EXPIRED"], [used.token, "INVITE_USED"], [revoked.token, "INVITE_REVOKED"]] as const) {
        for (const res of [await callApi(env.app, `/auth/invites/${token}`), await callApi(env.app, `/auth/invites/${token}/register/options`, { body: {} })]) {
          expect(res.status).toBe(410);
          const e = await errorOf(res);
          expect(e.error).toBe(code);
          expect(e.message).toMatch(/[ぁ-ん]/);
        }
      }
      const missing = await callApi(env.app, `/auth/invites/${"x".repeat(43)}`);
      expect(missing.status).toBe(404);
      expect((await errorOf(missing)).error).toBe("INVITE_NOT_FOUND");
      expect(env.db.query("SELECT event_type FROM audit_events WHERE event_type = 'USER_INVITE_REVOKED'").all()).toHaveLength(1);
    } finally {
      env.close();
    }
  });

  test("refuses an invite for an active user's address and points a disabled user's address to resume", async () => {
    const { env, owner, invite } = await setup();
    try {
      const active = await invite(owner, { email: "Owner@Example.jp", displayName: "重複", role: "operator" });
      expect(active.status).toBe(409);
      expect((await errorOf(active)).error).toBe("USER_EXISTS");

      const id = addUser(env, owner.tenantId, "operator", "stopped@example.jp");
      env.db.query("UPDATE users SET status = 'disabled' WHERE id = ?1").run(id);
      const disabled = await invite(owner, { email: "stopped@example.jp", displayName: "停止中", role: "operator" });
      expect(disabled.status).toBe(409);
      const e = await errorOf(disabled);
      expect(e.error).toBe("USER_DISABLED_EXISTS");
      expect(e.message).toContain("再開");
      expect(env.db.query("SELECT COUNT(*) AS n FROM user_invites").get()).toEqual({ n: 0 });
    } finally {
      env.close();
    }
  });

  test("lets only owners invite owners", async () => {
    const { env, owner, invite, create } = await setup();
    try {
      const admin = sessionFor(env, owner.tenantId, addUser(env, owner.tenantId, "admin", "admin@example.jp"));
      const ownerOnly = await invite(admin, { email: "boss@example.jp", displayName: "社長", role: "owner" });
      expect(ownerOnly.status).toBe(403);
      expect((await errorOf(ownerOnly)).error).toBe("OWNER_ONLY");
      expect((await invite(admin, { email: "op@example.jp", displayName: "担当", role: "operator" })).status).toBe(201);

      const ownerInvite = await create({ email: "boss@example.jp", role: "owner" });
      for (const action of ["revoke", "reissue"]) {
        const res = await callApi(env.app, `/users/invites/${ownerInvite.invite.id}/${action}`, { session: admin, body: {} });
        expect(res.status).toBe(403);
        expect((await errorOf(res)).error).toBe("OWNER_ONLY");
      }

      for (const role of ["operator", "auditor"]) {
        const s = sessionFor(env, owner.tenantId, addUser(env, owner.tenantId, role, `${role}@example.jp`));
        expect((await invite(s, { email: "x@example.jp", displayName: "x", role: "operator" })).status).toBe(403);
        expect((await callApi(env.app, "/users", { session: s })).status).toBe(403);
      }
    } finally {
      env.close();
    }
  });

  test("needs a recent reauth to invite", async () => {
    const { env, owner, invite } = await setup();
    try {
      const sixMinutesAgo = new Date(Date.now() - 6 * 60_000).toISOString();
      env.db.query("UPDATE sessions SET last_reauth_at = ?1 WHERE user_id = ?2").run(sixMinutesAgo, owner.ownerUserId);
      const res = await invite(owner, { email: "new@example.jp", displayName: "新人", role: "operator" });
      expect(res.status).toBe(400);
      expect((await errorOf(res)).error).toBe("REAUTH_REQUIRED");
      expect(env.db.query("SELECT COUNT(*) AS n FROM user_invites").get()).toEqual({ n: 0 });
    } finally {
      env.close();
    }
  });

  test("never logs or audits the invite token or url", async () => {
    const { env, owner, create } = await setup({ mail: true });
    const output: string[] = [];
    const saved = { log: console.log, error: console.error, warn: console.warn, info: console.info, debug: console.debug };
    for (const k of Object.keys(saved) as Array<keyof typeof saved>) console[k] = (...args: unknown[]) => void output.push(args.map(String).join(" "));
    try {
      const first = await create({ sendMail: true });
      const again = await callApi(env.app, `/users/invites/${first.invite.id}/reissue`, { session: owner, body: {} });
      expect(again.status).toBe(201);
      const second = tokenOf(((await again.json()) as InviteJson).url);
      expect((await accept(env, second)).status).toBe(200);
      const list = await (await callApi(env.app, "/users", { session: owner })).text();

      const cbor = (env.db.query("SELECT event_cbor FROM audit_events").all() as Array<{ event_cbor: Uint8Array }>).map((r) => Buffer.from(r.event_cbor).toString("latin1"));
      const deliveries = env.db.query("SELECT command, response FROM mail_deliveries").all().map((r) => JSON.stringify(r));
      expect(output.some((l) => l.includes("[mail]"))).toBe(true);
      for (const text of [...output, ...cbor, ...deliveries, list]) {
        for (const secret of [first.token, second, "/join/"]) expect(text).not.toContain(secret);
      }
    } finally {
      Object.assign(console, saved);
      env.close();
    }
  });

  test("mails an invite when sending is on and reissues it on resend", async () => {
    const { env, owner, sent, create } = await setup({ mail: true });
    try {
      const first = await create({ sendMail: true });
      expect(first.delivery).toEqual({ ok: true });
      expect(sent).toHaveLength(1);
      expect(sent[0]!.to).toBe("new@example.jp");
      expect(sent[0]!.subject).toBe("【Warin へのご招待】株式会社テスト");
      expect(sent[0]!.text).toContain(first.url);
      expect(sent[0]!.text).toContain("担当者");
      expect(sent[0]!.text).toContain("（日本時間）");
      expect(env.db.query("SELECT kind, to_address, status, contract_id FROM mail_deliveries").all()).toEqual([
        { kind: "user_invite", to_address: "new@example.jp", status: "sent", contract_id: null },
      ]);

      env.db.query("UPDATE mail_deliveries SET created_at = ?1").run(new Date(Date.now() - 2 * 60_000).toISOString());
      const res = await callApi(env.app, `/users/invites/${first.invite.id}/reissue`, { session: owner, body: { sendMail: true } });
      expect(res.status).toBe(201);
      const reissued = (await res.json()) as InviteJson;
      expect(sent).toHaveLength(2);
      const token = tokenOf(sent[1]!.text);
      expect(token).toBe(tokenOf(reissued.url));
      expect(token).not.toBe(first.token);
      const old = await callApi(env.app, `/auth/invites/${first.token}`);
      expect(old.status).toBe(410);
      expect((await errorOf(old)).error).toBe("INVITE_REVOKED");
      expect((await callApi(env.app, `/auth/invites/${token}`)).status).toBe(200);

      const tooSoon = await callApi(env.app, `/users/invites/${reissued.invite.id}/reissue`, { session: owner, body: { sendMail: true } });
      expect(tooSoon.status).toBe(429);
      expect((await errorOf(tooSoon)).error).toBe("MAIL_RESEND_LIMIT");
      expect(sent).toHaveLength(2);
      expect((await callApi(env.app, `/auth/invites/${token}`)).status).toBe(200);
    } finally {
      env.close();
    }
  });

  test("refuses sendMail while sending is off", async () => {
    const { env, owner, sent, invite } = await setup();
    try {
      const res = await invite(owner, { email: "new@example.jp", displayName: "新人", role: "operator", sendMail: true });
      expect(res.status).toBe(409);
      expect((await errorOf(res)).error).toBe("MAIL_SENDING_DISABLED");
      expect(env.db.query("SELECT COUNT(*) AS n FROM user_invites").get()).toEqual({ n: 0 });
      expect(sent).toHaveLength(0);
    } finally {
      env.close();
    }
  });

  test("refuses an owner invite once its creator is no longer an owner", async () => {
    const { env, owner, create } = await setup();
    try {
      const { token } = await create({ email: "boss@example.jp", role: "owner" });
      env.db.query("UPDATE users SET role = 'admin' WHERE id = ?1").run(owner.ownerUserId);
      for (const res of [await callApi(env.app, `/auth/invites/${token}`), await callApi(env.app, `/auth/invites/${token}/register/options`, { body: {} })]) {
        expect(res.status).toBe(410);
        expect((await errorOf(res)).error).toBe("INVITE_REVOKED");
      }
    } finally {
      env.close();
    }
  });

  test("refuses an admin's passkey reissue once its user has become an owner", async () => {
    const { env, owner } = await setup();
    try {
      const adminId = addUser(env, owner.tenantId, "admin", "admin@example.jp");
      const userId = addUser(env, owner.tenantId, "operator", "member@example.jp");
      const { invite, rawToken } = createUserInvite(env.db, { tenantId: owner.tenantId, email: "member@example.jp", displayName: "operator", role: "operator", targetUserId: userId, createdByUserId: adminId });
      const early = await options(env, rawToken);
      env.db.query("UPDATE users SET role = 'owner' WHERE id = ?1").run(userId);

      for (const res of [
        await callApi(env.app, `/auth/invites/${rawToken}`),
        await callApi(env.app, `/auth/invites/${rawToken}/register/options`, { body: {} }),
        await verify(env, rawToken, early, await newAuth()),
      ]) {
        expect(res.status).toBe(410);
        expect((await errorOf(res)).error).toBe("INVITE_REVOKED");
      }
      expect(env.db.query("SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?1").get(userId)).toEqual({ n: 0 });
      expect(env.db.query("SELECT used_at FROM user_invites WHERE id = ?1").get(invite.id)).toEqual({ used_at: null });

      const admin = sessionFor(env, owner.tenantId, adminId);
      for (const action of ["revoke", "reissue"]) {
        const res = await callApi(env.app, `/users/invites/${invite.id}/${action}`, { session: admin, body: {} });
        expect(res.status).toBe(403);
        expect((await errorOf(res)).error).toBe("OWNER_ONLY");
      }
    } finally {
      env.close();
    }
  });

  test("a passkey reissue attaches the passkey to the existing user, keeps the role and waits while the user is disabled", async () => {
    const { env, owner } = await setup();
    try {
      const userId = addUser(env, owner.tenantId, "operator", "member@example.jp");
      const { rawToken } = createUserInvite(env.db, { tenantId: owner.tenantId, email: "member@example.jp", displayName: "operator", role: "operator", targetUserId: userId, createdByUserId: owner.ownerUserId });
      env.db.query("UPDATE users SET status = 'disabled', role = 'auditor' WHERE id = ?1").run(userId);
      const refused = await callApi(env.app, `/auth/invites/${rawToken}/register/options`, { body: {} });
      expect(refused.status).toBe(409);
      expect((await errorOf(refused)).error).toBe("USER_DISABLED");

      env.db.query("UPDATE users SET status = 'active' WHERE id = ?1").run(userId);
      const res = await accept(env, rawToken);
      expect(res.status).toBe(200);
      expect(await res.json()).toMatchObject({ userId, role: "auditor" });
      expect(env.db.query("SELECT COUNT(*) AS n FROM users WHERE email_normalized = 'member@example.jp'").get()).toEqual({ n: 1 });
      expect(env.db.query("SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?1").get(userId)).toEqual({ n: 1 });
    } finally {
      env.close();
    }
  });
});
