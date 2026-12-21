import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { setupStage } from "../../src/auth/setup-token.ts";
import { verifySession, type SessionRecord } from "../../src/auth/sessions.ts";
import { createDraftContract } from "../../src/contracts/workflow.ts";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import type { OutgoingMail } from "../../src/mail/sender.ts";
import { createDkimKey } from "../../src/mail/settings.ts";
import { resetOwnerPasskeys } from "../../src/reset-owner-passkeys.ts";
import { createUserInvite } from "../../src/users/invites.ts";
import { changeUserRole, disableUser } from "../../src/users/management.ts";
import {
  addUser,
  callApi,
  createTestEnv,
  enableMailForTest,
  initHttpSession,
  sessionFor,
  TEST_ORIGIN,
  TEST_RP_ID,
  TEST_SETUP_TOKEN,
  type HttpSession,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

async function setup() {
  const sent: OutgoingMail[] = [];
  const env = await createTestEnv("user-management", { mailSender: async (m) => (sent.push(m), { ok: true, messageId: "<m@example.jp>" }) });
  const owner = await initHttpSession(env.app);
  const user = (role: string, email: string) => {
    const id = addUser(env, owner.tenantId, role, email);
    return { id, session: sessionFor(env, owner.tenantId, id) };
  };
  const act = (session: HttpSession, userId: string, action: string, body: Record<string, unknown> = {}) =>
    callApi(env.app, `/users/${userId}/${action}`, { session, body });
  const setRole = (session: HttpSession, userId: string, role: string) => callApi(env.app, `/users/${userId}/role`, { method: "PUT", session, body: { role } });
  return { env, owner, sent, user, act, setRole };
}

const errorOf = async (res: Response) => ((await res.json()) as { error: string }).error;
const signedIn = async (env: TestEnv, session: HttpSession) => (await callApi(env.app, "/contracts", { session })).status === 200;
const activePasskeys = (env: TestEnv, userId: string) =>
  (env.db.query("SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?1 AND revoked_at IS NULL").get(userId) as { n: number }).n;
const auditMetadata = (env: TestEnv, eventType: string) =>
  (env.db.query("SELECT event_cbor FROM audit_events WHERE event_type = ?1 ORDER BY sequence").all(eventType) as Array<{ event_cbor: Uint8Array }>).map(
    (r) => decodeStrictCbor<{ metadata: unknown }>(new Uint8Array(r.event_cbor)).metadata
  );

async function registerPasskey(env: TestEnv, session: HttpSession): Promise<TestVirtualAuthenticator> {
  const auth = new TestVirtualAuthenticator();
  await auth.init();
  const opts = (await (await callApi(env.app, "/auth/webauthn/register/options", { session, body: {} })).json()) as { challengeId: string; options: { challenge: string } };
  const res = await callApi(env.app, "/auth/webauthn/register/verify", {
    session,
    body: { challengeId: opts.challengeId, response: await auth.register(opts.options.challenge, TEST_ORIGIN, TEST_RP_ID) },
  });
  expect(res.status).toBe(200);
  return auth;
}

async function loginOptions(env: TestEnv, email: string) {
  return callApi(env.app, "/auth/webauthn/authenticate/options", { body: { email } });
}

async function loginVerify(env: TestEnv, o: { challengeId: string; options: { challenge: string } }, auth: TestVirtualAuthenticator) {
  return callApi(env.app, "/auth/webauthn/authenticate/verify", {
    body: { challengeId: o.challengeId, response: await auth.authenticate(o.options.challenge, TEST_ORIGIN, TEST_RP_ID) },
  });
}

async function login(env: TestEnv, email: string, auth: TestVirtualAuthenticator): Promise<Response> {
  const o = await loginOptions(env, email);
  expect(o.status).toBe(200);
  return loginVerify(env, (await o.json()) as { challengeId: string; options: { challenge: string } }, auth);
}

describe("user-management", () => {
  test("a disabled user's open session is refused at once", async () => {
    const { env, owner, user, act } = await setup();
    try {
      const member = user("operator", "member@example.jp");
      const auth = await registerPasskey(env, member.session);
      const pending = createUserInvite(env.db, { tenantId: owner.tenantId, email: "member@example.jp", displayName: "operator", role: "operator", targetUserId: member.id, createdByUserId: owner.ownerUserId });
      // A login that had already started before the user was disabled.
      const early = (await (await loginOptions(env, "member@example.jp")).json()) as { challengeId: string; options: { challenge: string } };

      expect((await act(owner, member.id, "disable")).status).toBe(204);

      expect((await callApi(env.app, "/contracts", { session: member.session })).status).toBe(401);
      const refused = await loginOptions(env, "member@example.jp");
      expect(refused.status).toBe(404);
      const late = await loginVerify(env, early, auth);
      expect(late.status).toBe(403);
      expect(await errorOf(late)).toBe("USER_DISABLED");
      expect(env.db.query("SELECT status, disabled_at IS NOT NULL AS stamped FROM users WHERE id = ?1").get(member.id)).toEqual({ status: "disabled", stamped: 1 });
      expect(env.db.query("SELECT revoked_at IS NOT NULL AS revoked FROM user_invites WHERE id = ?1").get(pending.invite.id)).toEqual({ revoked: 1 });
      expect(activePasskeys(env, member.id)).toBe(1);

      expect((await act(owner, member.id, "enable")).status).toBe(204);
      const res = await login(env, "member@example.jp", auth);
      expect(res.status).toBe(200);
      expect(((await res.json()) as { user: { id: string } }).user.id).toBe(member.id);
      // The session from before the stop does not come back with the resume.
      expect(await signedIn(env, member.session)).toBe(false);
      expect(env.db.query("SELECT status, disabled_at FROM users WHERE id = ?1").get(member.id)).toEqual({ status: "active", disabled_at: null });
      expect(env.db.query("SELECT event_type, object_type, object_id FROM audit_events WHERE event_type IN ('USER_DISABLED', 'USER_ENABLED') ORDER BY sequence").all()).toEqual([
        { event_type: "USER_DISABLED", object_type: "user", object_id: member.id },
        { event_type: "USER_ENABLED", object_type: "user", object_id: member.id },
      ]);
    } finally {
      env.close();
    }
  });

  test("a role change applies to the open session", async () => {
    const { env, owner, user, setRole } = await setup();
    try {
      const admin = user("admin", "admin@example.jp");
      expect((await callApi(env.app, "/audit/events", { session: admin.session })).status).toBe(200);
      expect((await setRole(owner, admin.id, "operator")).status).toBe(204);
      expect((await callApi(env.app, "/audit/events", { session: admin.session })).status).toBe(403);
      expect(auditMetadata(env, "USER_ROLE_CHANGED")).toEqual([{ from: "admin", to: "operator" }]);
    } finally {
      env.close();
    }
  });

  test("keeps one owner when two owners demote each other at once", async () => {
    const { env, owner, user } = await setup();
    try {
      const second = user("owner", "second@example.jp");
      const demote = (session: HttpSession, userId: string) =>
        new Request(`${TEST_ORIGIN}/api/v1/users/${userId}/role`, {
          method: "PUT",
          headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json", Cookie: session.cookie, "X-CSRF-Token": session.csrfToken },
          body: JSON.stringify({ role: "operator" }),
        });
      const a = demote(owner, second.id);
      const b = demote(second.session, owner.ownerUserId);
      const results = await Promise.all([env.app.fetch(a, { peerIp: "127.0.0.1" }), env.app.fetch(b, { peerIp: "127.0.0.1" })]);

      expect(results.map((r) => r.status).sort()).toEqual([204, 409]);
      expect(await errorOf(results.find((r) => r.status === 409)!)).toBe("LAST_OWNER");
      expect(env.db.query("SELECT COUNT(*) AS n FROM users WHERE role = 'owner' AND status = 'active'").get()).toEqual({ n: 1 });
    } finally {
      env.close();
    }
  });

  test("keeps one owner when two owners disable each other at once", async () => {
    const { env, owner, user } = await setup();
    try {
      const second = user("owner", "second@example.jp");
      const disable = (session: HttpSession, userId: string) =>
        new Request(`${TEST_ORIGIN}/api/v1/users/${userId}/disable`, {
          method: "POST",
          headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json", Cookie: session.cookie, "X-CSRF-Token": session.csrfToken },
          body: "{}",
        });
      const a = disable(owner, second.id);
      const b = disable(second.session, owner.ownerUserId);
      const results = await Promise.all([env.app.fetch(a, { peerIp: "127.0.0.1" }), env.app.fetch(b, { peerIp: "127.0.0.1" })]);

      expect(results.map((r) => r.status).sort()).toEqual([204, 409]);
      expect(await errorOf(results.find((r) => r.status === 409)!)).toBe("LAST_OWNER");
      expect(env.db.query("SELECT COUNT(*) AS n FROM users WHERE role = 'owner' AND status = 'active'").get()).toEqual({ n: 1 });
    } finally {
      env.close();
    }
  });

  test("refuses changing or disabling yourself", async () => {
    const { env, owner, user, act, setRole } = await setup();
    try {
      const other = user("operator", "other@example.jp");
      const admin = user("admin", "admin@example.jp");
      for (const [session, self] of [[owner, owner.ownerUserId], [admin.session, admin.id]] as const) {
        for (const res of [
          await setRole(session, self, "auditor"),
          await act(session, self, "disable"),
          await act(session, self, "enable"),
          await act(session, self, "passkey-reissue"),
          await act(session, self, "transfer-contracts", { toUserId: other.id }),
        ]) {
          expect(res.status).toBe(409);
          expect(await errorOf(res)).toBe("SELF_CHANGE_FORBIDDEN");
        }
      }
      expect(env.db.query("SELECT role, status FROM users WHERE id IN (?1, ?2) ORDER BY role").all(owner.ownerUserId, admin.id)).toEqual([
        { role: "admin", status: "active" },
        { role: "owner", status: "active" },
      ]);
    } finally {
      env.close();
    }
  });

  test("lets only owners touch owners", async () => {
    const { env, owner, user, act, setRole } = await setup();
    try {
      const admin = user("admin", "admin@example.jp");
      const member = user("operator", "member@example.jp");
      const ownerAuth = await registerPasskey(env, owner);
      for (const res of [
        await setRole(admin.session, owner.ownerUserId, "operator"),
        await act(admin.session, owner.ownerUserId, "disable"),
        await act(admin.session, owner.ownerUserId, "passkey-reissue"),
        await act(admin.session, owner.ownerUserId, "transfer-contracts", { toUserId: member.id }),
        await setRole(admin.session, member.id, "owner"),
      ]) {
        expect(res.status).toBe(403);
        expect(await errorOf(res)).toBe("OWNER_ONLY");
      }
      expect(env.db.query("SELECT role, status FROM users WHERE id = ?1").get(owner.ownerUserId)).toEqual({ role: "owner", status: "active" });
      expect(env.db.query("SELECT role FROM users WHERE id = ?1").get(member.id)).toEqual({ role: "operator" });
      expect(activePasskeys(env, owner.ownerUserId)).toBe(1);
      expect((await login(env, "owner@example.jp", ownerAuth)).status).toBe(200);

      // Below owner, an admin manages people; operators and auditors manage no one.
      expect((await setRole(admin.session, member.id, "auditor")).status).toBe(204);
      for (const role of ["operator", "auditor"]) {
        const s = user(role, `${role}2@example.jp`).session;
        expect((await setRole(s, member.id, "operator")).status).toBe(403);
        expect((await act(s, member.id, "disable")).status).toBe(403);
      }
    } finally {
      env.close();
    }
  });

  test("refuses an actor demoted or disabled after its session was read", async () => {
    const { env, user } = await setup();
    try {
      const admin = user("admin", "admin@example.jp");
      const member = user("operator", "member@example.jp");
      // The session as the middleware read it, before another owner changed this admin mid-request.
      const stale = verifySession(env.db, admin.session.cookie.split("=")[1]!) as SessionRecord;
      env.db.query("UPDATE users SET role = 'operator' WHERE id = ?1").run(admin.id);
      expect(() => changeUserRole(env.db, stale, member.id, "admin")).toThrow(expect.objectContaining({ status: 403, code: "FORBIDDEN" }));
      env.db.query("UPDATE users SET role = 'admin', status = 'disabled' WHERE id = ?1").run(admin.id);
      expect(() => disableUser(env.db, stale, member.id)).toThrow(expect.objectContaining({ status: 403, code: "FORBIDDEN" }));

      const staleOwner = verifySession(env.db, user("owner", "second@example.jp").session.cookie.split("=")[1]!) as SessionRecord;
      env.db.query("UPDATE users SET role = 'admin' WHERE id = ?1").run(staleOwner.userId);
      expect(() => changeUserRole(env.db, staleOwner, member.id, "owner")).toThrow(expect.objectContaining({ status: 403, code: "OWNER_ONLY" }));
      expect(env.db.query("SELECT role, status FROM users WHERE id = ?1").get(member.id)).toEqual({ role: "operator", status: "active" });
      expect(env.db.query("SELECT COUNT(*) AS n FROM audit_events WHERE event_type IN ('USER_ROLE_CHANGED', 'USER_DISABLED')").get()).toEqual({ n: 0 });
    } finally {
      env.close();
    }
  });

  test("passkey reissue revokes the user's passkeys and sessions before the new invite", async () => {
    const { env, owner, user, act } = await setup();
    try {
      const member = user("operator", "member@example.jp");
      const oldAuth = await registerPasskey(env, member.session);
      const early = (await (await loginOptions(env, "member@example.jp")).json()) as { challengeId: string; options: { challenge: string } };

      const res = await act(owner, member.id, "passkey-reissue");
      expect(res.status).toBe(201);
      const json = (await res.json()) as { invite: { email: string; role: string; kind: string }; url: string };
      expect(json.invite).toMatchObject({ email: "member@example.jp", role: "operator", kind: "reissue" });
      const token = json.url.match(/\/join\/([A-Za-z0-9_-]{43})$/)![1]!;

      expect(await signedIn(env, member.session)).toBe(false);
      expect(activePasskeys(env, member.id)).toBe(0);
      expect((await loginVerify(env, early, oldAuth)).status).toBe(404);
      expect(await errorOf(await loginOptions(env, "member@example.jp"))).toBe("NO_WEBAUTHN_CREDENTIALS_REGISTERED");

      const newAuth = new TestVirtualAuthenticator();
      await newAuth.init();
      const o = (await (await callApi(env.app, `/auth/invites/${token}/register/options`, { body: {} })).json()) as { challengeId: string; options: { challenge: string } };
      const accepted = await callApi(env.app, `/auth/invites/${token}/register/verify`, {
        body: { challengeId: o.challengeId, response: await newAuth.register(o.options.challenge, TEST_ORIGIN, TEST_RP_ID) },
      });
      expect(accepted.status).toBe(200);
      expect(((await accepted.json()) as { userId: string }).userId).toBe(member.id);
      const relogin = await login(env, "member@example.jp", newAuth);
      expect(relogin.status).toBe(200);
      expect(((await relogin.json()) as { user: { id: string } }).user.id).toBe(member.id);

      const [meta] = auditMetadata(env, "USER_PASSKEY_REISSUED") as Array<Record<string, unknown>>;
      expect(meta).toMatchObject({ passkeys: 1, sessions: 1 });
      expect(JSON.stringify(meta)).not.toContain(token);
      expect(JSON.stringify(meta)).not.toContain("/join/");

      // A disabled user can get one too (used together with the resume).
      const stopped = user("operator", "stopped@example.jp");
      expect((await act(owner, stopped.id, "disable")).status).toBe(204);
      expect((await act(owner, stopped.id, "passkey-reissue")).status).toBe(201);
    } finally {
      env.close();
    }
  });

  test("a login or a passkey being added while the passkey is reissued is not kept", async () => {
    const { env, owner, user } = await setup();
    try {
      const member = user("operator", "member@example.jp");
      const oldAuth = await registerPasskey(env, member.session);
      const post = (path: string, body: unknown, session?: HttpSession) =>
        new Request(`${TEST_ORIGIN}/api/v1${path}`, {
          method: "POST",
          headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json", ...(session ? { Cookie: session.cookie, "X-CSRF-Token": session.csrfToken } : {}) },
          body: JSON.stringify(body),
        });
      // Both requests are built first, then sent together: the reissue commits while the passkey check is awaited.
      const together = (a: Request, b: Request) => Promise.all([env.app.fetch(a, { peerIp: "127.0.0.1" }), env.app.fetch(b, { peerIp: "127.0.0.1" })]);

      const lo = (await (await loginOptions(env, "member@example.jp")).json()) as { challengeId: string; options: { challenge: string } };
      const loginReq = post("/auth/webauthn/authenticate/verify", { challengeId: lo.challengeId, response: await oldAuth.authenticate(lo.options.challenge, TEST_ORIGIN, TEST_RP_ID) });
      const [login, first] = await together(loginReq, post(`/users/${member.id}/passkey-reissue`, {}, owner));
      expect(first.status).toBe(201);
      expect(login.status).toBe(404);
      expect(env.db.query("SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?1 AND revoked_at IS NULL").get(member.id)).toEqual({ n: 0 });

      const thief = sessionFor(env, owner.tenantId, member.id);
      const extra = new TestVirtualAuthenticator();
      await extra.init();
      const ro = (await (await callApi(env.app, "/auth/webauthn/register/options", { session: thief, body: {} })).json()) as { challengeId: string; options: { challenge: string } };
      const regReq = post("/auth/webauthn/register/verify", { challengeId: ro.challengeId, response: await extra.register(ro.options.challenge, TEST_ORIGIN, TEST_RP_ID) }, thief);
      const [reg, second] = await together(regReq, post(`/users/${member.id}/passkey-reissue`, {}, owner));
      expect(second.status).toBe(201);
      expect(reg.status).toBe(401);
      expect(activePasskeys(env, member.id)).toBe(0);
    } finally {
      env.close();
    }
  });

  test("checks the mail configuration before a passkey reissue revokes anything", async () => {
    const { env, owner, sent, user, act } = await setup();
    try {
      const member = user("operator", "member@example.jp");
      await registerPasskey(env, member.session);
      const untouched = async () => {
        expect(await signedIn(env, member.session)).toBe(true);
        expect(activePasskeys(env, member.id)).toBe(1);
        expect(env.db.query("SELECT COUNT(*) AS n FROM user_invites").get()).toEqual({ n: 0 });
        expect(sent).toHaveLength(0);
      };

      // Sending is on, but the DKIM key was sealed with another DATA_MWK: it cannot be read.
      enableMailForTest(env);
      createDkimKey(env.db, new Uint8Array(randomBytes(32)), new Date());
      env.db.query("UPDATE mail_send_settings SET test_passed_at = ?1, enabled = 1 WHERE id = 1").run(new Date().toISOString());
      const saved = console.error;
      console.error = () => {};
      try {
        expect((await act(owner, member.id, "passkey-reissue", { sendMail: true })).status).toBe(500);
      } finally {
        console.error = saved;
      }
      await untouched();

      // Sending is on, but the DKIM key is gone.
      env.db.query("UPDATE mail_send_settings SET dkim_selector = NULL WHERE id = 1").run();
      for (const res of [
        await act(owner, member.id, "passkey-reissue", { sendMail: true }),
        await callApi(env.app, "/users/invites", { session: owner, body: { email: "new@example.jp", displayName: "新人", role: "operator", sendMail: true } }),
      ]) {
        expect(res.status).toBe(409);
        expect(await errorOf(res)).toBe("MAIL_SENDING_DISABLED");
      }
      await untouched();

      enableMailForTest(env);
      const res = await act(owner, member.id, "passkey-reissue", { sendMail: true });
      expect(res.status).toBe(201);
      const json = (await res.json()) as { url: string; delivery: { ok: boolean } };
      expect(json.delivery).toEqual({ ok: true });
      expect(sent.map((m) => m.to)).toEqual(["member@example.jp"]);
      expect(sent[0]!.text).toContain(json.url);
      expect(activePasskeys(env, member.id)).toBe(0);
    } finally {
      env.close();
    }
  });

  test("moves every assigned contract to another user", async () => {
    const { env, owner, user, act } = await setup();
    try {
      const from = user("operator", "from@example.jp");
      const to = user("operator", "to@example.jp");
      const auditor = user("auditor", "auditor@example.jp");
      const draft = (createdByUserId: string) =>
        createDraftContract(env.deps, { tenantId: owner.tenantId, createdByUserId, actorRole: "operator", title: "業務委託契約", counterpartyName: "相手株式会社", transactionDate: "2026-12-22" }).contractId;
      const moved = [draft(from.id), draft(from.id), draft(from.id)];
      const kept = draft(owner.ownerUserId);

      const toAuditor = await act(owner, from.id, "transfer-contracts", { toUserId: auditor.id });
      expect(toAuditor.status).toBe(400);
      expect(await errorOf(toAuditor)).toBe("INVALID_ASSIGNEE");

      const res = await act(owner, from.id, "transfer-contracts", { toUserId: to.id });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ moved: 3 });
      const assignee = (id: string) => (env.db.query("SELECT assignee_user_id AS a FROM contracts WHERE id = ?1").get(id) as { a: string }).a;
      expect(moved.map(assignee)).toEqual([to.id, to.id, to.id]);
      expect(assignee(kept)).toBe(owner.ownerUserId);
      expect(env.db.query("SELECT object_id FROM audit_events WHERE event_type = 'CONTRACT_ASSIGNEE_CHANGED' ORDER BY object_id").all()).toEqual(
        [...moved].sort().map((object_id) => ({ object_id }))
      );
      expect(auditMetadata(env, "CONTRACT_ASSIGNEE_CHANGED")).toEqual(moved.map(() => ({ fromUserId: from.id, toUserId: to.id })));
    } finally {
      env.close();
    }
  });

  test("resets owner passkeys when there are two owners", async () => {
    const { env, owner, user, act } = await setup();
    try {
      const second = user("owner", "second@example.jp");
      await registerPasskey(env, owner);
      await registerPasskey(env, second.session);
      // The first owner (the one setup made) is stopped, so resume must pick an owner who is still active.
      expect((await act(second.session, owner.ownerUserId, "disable")).status).toBe(204);

      expect(resetOwnerPasskeys(env.db).passkeys).toBe(2);
      expect(activePasskeys(env, owner.ownerUserId) + activePasskeys(env, second.id)).toBe(0);
      expect(setupStage(env.db)).toBe("resume");

      const res = await callApi(env.app, "/setup/resume", { body: { setupToken: TEST_SETUP_TOKEN } });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { tenantId: string; ownerUserId: string; csrfToken: string };
      expect(body.ownerUserId).toBe(second.id);
      const cookie = (res.headers.get("set-cookie") ?? "").split(";")[0]!;
      await registerPasskey(env, { tenantId: body.tenantId, ownerUserId: body.ownerUserId, cookie, csrfToken: body.csrfToken });
      expect(setupStage(env.db)).toBeNull();
    } finally {
      env.close();
    }
  });
});
