import { describe, expect, test } from "bun:test";
import {
  addUser,
  callApi,
  createTestEnv,
  initHttpSession,
  sessionFor,
  TEST_ORIGIN,
  TEST_RP_ID,
  type HttpSession,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

async function registerUserPasskey(env: TestEnv, session: HttpSession): Promise<TestVirtualAuthenticator> {
  const auth = new TestVirtualAuthenticator();
  await auth.init();
  const opts = (await (await callApi(env.app, "/auth/webauthn/register/options", { session, body: {} })).json()) as {
    challengeId: string;
    options: { challenge: string };
  };
  const res = await callApi(env.app, "/auth/webauthn/register/verify", {
    session,
    body: { challengeId: opts.challengeId, response: await auth.register(opts.options.challenge, TEST_ORIGIN, TEST_RP_ID) },
  });
  expect(res.status).toBe(200);
  return auth;
}

/** Passkey login while a session cookie is present (the re-login the app asks for before sensitive changes). */
async function loginWithPasskey(env: TestEnv, current: HttpSession, email: string, auth: TestVirtualAuthenticator) {
  const opts = (await (await callApi(env.app, "/auth/webauthn/authenticate/options", { session: current, body: { email } })).json()) as {
    challengeId: string;
    options: { challenge: string };
  };
  const res = await callApi(env.app, "/auth/webauthn/authenticate/verify", {
    session: current,
    body: { challengeId: opts.challengeId, response: await auth.authenticate(opts.options.challenge, TEST_ORIGIN, TEST_RP_ID) },
  });
  expect(res.status).toBe(200);
  const json = (await res.json()) as { csrfToken: string };
  const cookie = (res.headers.get("set-cookie") ?? "").split(";")[0]!;
  return { ...current, cookie, csrfToken: json.csrfToken };
}

async function whoAmI(env: TestEnv, session: HttpSession): Promise<string | null> {
  const me = (await (await callApi(env.app, "/auth/me", { session })).json()) as { user?: { id: string } };
  return me.user?.id ?? null;
}

describe("passkey login with an existing session", () => {
  test("another user's passkey gives that user's session and ends the current one", async () => {
    const env = await createTestEnv("login-other-user");
    try {
      const owner = await initHttpSession(env.app);
      const memberId = addUser(env, owner.tenantId, "operator", "member@example.jp");
      const memberAuth = await registerUserPasskey(env, sessionFor(env, owner.tenantId, memberId));

      const next = await loginWithPasskey(env, owner, "member@example.jp", memberAuth);

      expect(await whoAmI(env, next)).toBe(memberId);
      expect(await whoAmI(env, owner)).toBeNull();
    } finally {
      env.close();
    }
  });

  test("the user's own passkey renews the session and ends the old one", async () => {
    const env = await createTestEnv("login-same-user");
    try {
      const owner = await initHttpSession(env.app);
      const ownerAuth = await registerUserPasskey(env, owner);

      const next = await loginWithPasskey(env, owner, "owner@example.jp", ownerAuth);

      expect(next.cookie).not.toBe(owner.cookie);
      expect(await whoAmI(env, next)).toBe(owner.ownerUserId);
      expect(await whoAmI(env, owner)).toBeNull();
    } finally {
      env.close();
    }
  });
});

describe("administrator login is passkey-only", () => {
  test("the TOTP login is gone", async () => {
    const env = await createTestEnv("login-no-totp");
    try {
      await initHttpSession(env.app);
      const res = await callApi(env.app, "/auth/totp/authenticate", { body: { email: "owner@example.jp", code: "123456" } });
      expect(res.status).toBe(404);
    } finally {
      env.close();
    }
  });
});

describe("adding an administrator passkey", () => {
  const makeStale = (env: TestEnv, session: HttpSession) =>
    env.db
      .query("UPDATE sessions SET last_reauth_at = ?1 WHERE user_id = ?2")
      .run(new Date(Date.now() - 10 * 60_000).toISOString(), session.ownerUserId);

  test("a second passkey needs a recent re-login, and works after one", async () => {
    const env = await createTestEnv("add-passkey-reauth");
    try {
      const owner = await initHttpSession(env.app);
      const first = await registerUserPasskey(env, owner);
      makeStale(env, owner);
      const refused = await callApi(env.app, "/auth/webauthn/register/options", { session: owner, body: {} });
      expect(refused.status).toBe(400);
      expect(((await refused.json()) as { error: string }).error).toBe("REAUTH_REQUIRED");

      const fresh = await loginWithPasskey(env, owner, "owner@example.jp", first);
      await registerUserPasskey(env, fresh);
      const active = env.db
        .query("SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?1 AND revoked_at IS NULL")
        .get(owner.ownerUserId) as { n: number };
      expect(active.n).toBe(2);
    } finally {
      env.close();
    }
  });

  test("the re-login must still be recent when the new passkey is verified", async () => {
    const env = await createTestEnv("add-passkey-reauth-verify");
    try {
      const owner = await initHttpSession(env.app);
      await registerUserPasskey(env, owner);
      const opts = (await (await callApi(env.app, "/auth/webauthn/register/options", { session: owner, body: {} })).json()) as {
        challengeId: string;
        options: { challenge: string };
      };
      makeStale(env, owner);
      const second = new TestVirtualAuthenticator();
      await second.init();
      const res = await callApi(env.app, "/auth/webauthn/register/verify", {
        session: owner,
        body: { challengeId: opts.challengeId, response: await second.register(opts.options.challenge, TEST_ORIGIN, TEST_RP_ID) },
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("REAUTH_REQUIRED");
    } finally {
      env.close();
    }
  });

  test("the first passkey needs no re-login", async () => {
    const env = await createTestEnv("add-passkey-first");
    try {
      const owner = await initHttpSession(env.app);
      makeStale(env, owner);
      await registerUserPasskey(env, owner);
    } finally {
      env.close();
    }
  });
});
