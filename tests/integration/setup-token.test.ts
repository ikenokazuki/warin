import { describe, expect, test } from "bun:test";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { issueSetupToken, setupStage } from "../../src/auth/setup-token.ts";
import { resetOwnerPasskeys } from "../../src/reset-owner-passkeys.ts";
import { initializeTenantAndOwner } from "../../src/contracts/workflow.ts";
import { openDatabase } from "../../src/db/database.ts";
import { appendAuditEvent, verifyAuditChain, type StoredAuditEvent } from "../../src/evidence/audit-chain.ts";
import { callApi, createTestEnv, initHttpSession, TEST_ORIGIN, TEST_RP_ID, TEST_SETUP_TOKEN, type HttpSession } from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

function setupBody(setupToken?: string): Record<string, string> {
  return {
    tenantName: "Setup Token Co",
    ownerDisplayName: "Owner",
    ownerEmailNormalized: "owner@example.jp",
    ...(setupToken !== undefined ? { setupToken } : {}),
  };
}

async function initialized(env: Awaited<ReturnType<typeof createTestEnv>>): Promise<boolean> {
  const res = await callApi(env.app, "/system/status");
  return ((await res.json()) as { initialized: boolean }).initialized;
}

describe("initial setup requires the startup token", () => {
  test("setup without the token is refused and nothing is created", async () => {
    const env = await createTestEnv("setup-token-missing");
    try {
      const res = await callApi(env.app, "/setup/initialize", { body: setupBody() });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe("SETUP_TOKEN_INVALID");
      expect(await initialized(env)).toBe(false);
    } finally {
      env.close();
    }
  });

  test("setup with a wrong token is refused", async () => {
    const env = await createTestEnv("setup-token-wrong");
    try {
      const res = await callApi(env.app, "/setup/initialize", { body: setupBody(`${TEST_SETUP_TOKEN}x`) });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe("SETUP_TOKEN_INVALID");
      expect(await initialized(env)).toBe(false);
    } finally {
      env.close();
    }
  });

  test("setup with the startup token succeeds", async () => {
    const env = await createTestEnv("setup-token-ok");
    try {
      const res = await callApi(env.app, "/setup/initialize", { body: setupBody(TEST_SETUP_TOKEN) });
      expect(res.status).toBe(201);
      expect(await initialized(env)).toBe(true);
    } finally {
      env.close();
    }
  });

  test("an app started without a token refuses setup", async () => {
    const env = await createTestEnv("setup-token-none", { setupToken: undefined });
    try {
      const res = await callApi(env.app, "/setup/initialize", { body: setupBody("anything") });
      expect(res.status).toBe(403);
      expect(await initialized(env)).toBe(false);
    } finally {
      env.close();
    }
  });
});

describe("issueSetupToken", () => {
  test("issues a fresh random token, also after setup while no passkey is registered", async () => {
    const env = await createTestEnv("setup-token-issue");
    try {
      const a = issueSetupToken(env.db);
      const b = issueSetupToken(env.db);
      expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(b).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(a).not.toBe(b);
      await initializeTenantAndOwner(env.deps, {
        tenantName: "Issued Co",
        ownerDisplayName: "Owner",
        ownerEmailNormalized: "owner@example.jp",
      });
      // Setup is not finished until the first passkey (see "resuming setup before the first passkey").
      expect(issueSetupToken(env.db)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    } finally {
      env.close();
    }
  });
});

type Env = Awaited<ReturnType<typeof createTestEnv>>;

/** A passkey row for an organization user or for a signer, inserted directly (no WebAuthn ceremony). */
function addPasskey(env: Env, owner: { userId?: string; signerOf?: string }, revoked = false): void {
  const now = new Date().toISOString();
  let signerIdentityId: string | null = null;
  if (owner.signerOf) {
    signerIdentityId = randomUUID();
    env.db
      .query("INSERT INTO signer_identities (id, tenant_id, display_name, identity_assurance_method, created_at) VALUES (?1, ?2, ?3, ?4, ?5)")
      .run(signerIdentityId, owner.signerOf, "Signer", "known_contact_verified", now);
  }
  env.db
    .query(
      "INSERT INTO webauthn_credentials (id, user_id, signer_identity_id, credential_id, public_key, created_at, revoked_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
    )
    .run(randomUUID(), owner.userId ?? null, signerIdentityId, randomUUID(), new Uint8Array([1]), now, revoked ? now : null);
}

const resume = (env: Env, setupToken: string) => callApi(env.app, "/setup/resume", { body: { setupToken } });
const errorOf = async (res: Response) => ((await res.json()) as { error: string }).error;
const signedIn = async (env: Env, session: Awaited<ReturnType<typeof initHttpSession>>) =>
  ((await (await callApi(env.app, "/auth/me", { session })).json()) as { authenticated: boolean }).authenticated;
const resumable = async (env: Env) =>
  ((await (await callApi(env.app, "/system/status")).json()) as { setupResumable: boolean }).setupResumable;

describe("resuming setup before the first passkey", () => {
  test("setupStage and the startup token follow the organization's passkeys", async () => {
    const env = await createTestEnv("setup-resume-stage");
    try {
      expect(setupStage(env.db)).toBe("initialize");
      const s = await initHttpSession(env.app);
      expect(setupStage(env.db)).toBe("resume");
      expect(issueSetupToken(env.db)).toMatch(/^[A-Za-z0-9_-]{43}$/);
      addPasskey(env, { userId: s.ownerUserId });
      expect(setupStage(env.db)).toBeNull();
      expect(issueSetupToken(env.db)).toBeUndefined();
    } finally {
      env.close();
    }
  });

  test("a revoked passkey does not count, so setup can be resumed", async () => {
    const env = await createTestEnv("setup-resume-revoked");
    try {
      const s = await initHttpSession(env.app);
      addPasskey(env, { userId: s.ownerUserId }, true);
      expect(setupStage(env.db)).toBe("resume");
      expect(issueSetupToken(env.db)).toMatch(/^[A-Za-z0-9_-]{43}$/);
      const res = await resume(env, TEST_SETUP_TOKEN);
      expect(res.status).toBe(200);
    } finally {
      env.close();
    }
  });

  test("a signer's passkey does not count", async () => {
    const env = await createTestEnv("setup-resume-signer");
    try {
      const s = await initHttpSession(env.app);
      addPasskey(env, { signerOf: s.tenantId });
      expect(setupStage(env.db)).toBe("resume");
    } finally {
      env.close();
    }
  });

  test("losing the setup session before the passkey can be recovered with the token", async () => {
    const env = await createTestEnv("setup-resume-flow");
    try {
      const s = await initHttpSession(env.app);
      // The browser lost the setup session: registration needs a session.
      expect((await callApi(env.app, "/auth/webauthn/register/options", { body: {} })).status).toBe(401);
      const res = await resume(env, TEST_SETUP_TOKEN);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { tenantId: string; ownerUserId: string; csrfToken: string };
      expect(body.tenantId).toBe(s.tenantId);
      expect(body.ownerUserId).toBe(s.ownerUserId);
      expect(body.csrfToken.length).toBeGreaterThan(0);
      const cookie = (res.headers.get("set-cookie") ?? "").split(";")[0]!;
      expect(cookie.length).toBeGreaterThan(0);
      const session = { tenantId: body.tenantId, ownerUserId: body.ownerUserId, cookie, csrfToken: body.csrfToken };
      expect((await callApi(env.app, "/auth/webauthn/register/options", { body: {}, session })).status).toBe(200);
      const audit = env.db.query("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'SETUP_RESUMED'").get() as { n: number };
      expect(audit.n).toBe(1);
    } finally {
      env.close();
    }
  });

  test("resume refuses a wrong token, an uninitialized server and a finished setup", async () => {
    const env = await createTestEnv("setup-resume-refused");
    try {
      const before = await resume(env, TEST_SETUP_TOKEN);
      expect(before.status).toBe(409);
      expect(await errorOf(before)).toBe("SETUP_NOT_STARTED");
      const s = await initHttpSession(env.app);
      const wrong = await resume(env, `${TEST_SETUP_TOKEN}x`);
      expect(wrong.status).toBe(403);
      expect(await errorOf(wrong)).toBe("SETUP_TOKEN_INVALID");
      addPasskey(env, { userId: s.ownerUserId });
      const done = await resume(env, TEST_SETUP_TOKEN);
      expect(done.status).toBe(409);
      expect(await errorOf(done)).toBe("SETUP_ALREADY_COMPLETED");
    } finally {
      env.close();
    }
  });

  test("a leftover session cookie does not block resume", async () => {
    const env = await createTestEnv("setup-resume-cookie");
    try {
      const s = await initHttpSession(env.app);
      // A live session cookie but no CSRF header (callApi would add one).
      const res = await env.app.fetch(
        new Request(`${TEST_ORIGIN}/api/v1/setup/resume`, {
          method: "POST",
          headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json", Cookie: s.cookie },
          body: JSON.stringify({ setupToken: TEST_SETUP_TOKEN }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(res.status).toBe(200);
    } finally {
      env.close();
    }
  });

  test("/system/status says whether setup can be resumed", async () => {
    const env = await createTestEnv("setup-resume-status");
    try {
      expect(await resumable(env)).toBe(false);
      const s = await initHttpSession(env.app);
      expect(await resumable(env)).toBe(true);
      addPasskey(env, { userId: s.ownerUserId });
      expect(await resumable(env)).toBe(false);
    } finally {
      env.close();
    }
  });
});

describe("operator reset of the owner's passkeys (lost passkey)", () => {
  test("revokes the owner's passkeys and sessions, keeps signers' passkeys, and lets setup be resumed", async () => {
    const env = await createTestEnv("setup-reset-owner");
    try {
      const s = await initHttpSession(env.app);
      addPasskey(env, { userId: s.ownerUserId });
      addPasskey(env, { signerOf: s.tenantId });
      expect(setupStage(env.db)).toBeNull();
      expect(await signedIn(env, s)).toBe(true);

      expect(resetOwnerPasskeys(env.db)).toEqual({ passkeys: 1, sessions: 1 });

      expect(setupStage(env.db)).toBe("resume");
      expect(await signedIn(env, s)).toBe(false);
      const activeSigner = env.db
        .query("SELECT COUNT(*) AS n FROM webauthn_credentials WHERE signer_identity_id IS NOT NULL AND revoked_at IS NULL")
        .get() as { n: number };
      expect(activeSigner.n).toBe(1);
      const audit = env.db
        .query("SELECT actor_role FROM audit_events WHERE event_type = 'USER_PASSKEYS_RESET'")
        .all() as Array<{ actor_role: string }>;
      expect(audit).toEqual([{ actor_role: "system" }]);

      const res = await resume(env, TEST_SETUP_TOKEN);
      expect(res.status).toBe(200);
      const body = (await res.json()) as { tenantId: string; ownerUserId: string; csrfToken: string };
      const cookie = (res.headers.get("set-cookie") ?? "").split(";")[0]!;
      const session = { tenantId: body.tenantId, ownerUserId: body.ownerUserId, cookie, csrfToken: body.csrfToken };
      expect((await callApi(env.app, "/auth/webauthn/register/options", { body: {}, session })).status).toBe(200);
    } finally {
      env.close();
    }
  });

  test("refuses before the initial setup", async () => {
    const env = await createTestEnv("setup-reset-owner-none");
    try {
      expect(() => resetOwnerPasskeys(env.db)).toThrow("SETUP_NOT_STARTED");
    } finally {
      env.close();
    }
  });

  test("after the reset the old passkey cannot log in, and a new passkey closes resume again", async () => {
    const env = await createTestEnv("setup-reset-relogin");
    try {
      const s = await initHttpSession(env.app);
      const oldAuth = await registerRealPasskey(env, s);
      resetOwnerPasskeys(env.db);

      // No active passkey is left to log in with.
      const refused = await callApi(env.app, "/auth/webauthn/authenticate/options", { body: { email: "owner@example.jp" } });
      expect(refused.status).toBe(400);
      expect(await errorOf(refused)).toBe("NO_WEBAUTHN_CREDENTIALS_REGISTERED");

      const resumed = await resume(env, TEST_SETUP_TOKEN);
      expect(resumed.status).toBe(200);
      const body = (await resumed.json()) as { tenantId: string; ownerUserId: string; csrfToken: string };
      const cookie = (resumed.headers.get("set-cookie") ?? "").split(";")[0]!;
      await registerRealPasskey(env, { tenantId: body.tenantId, ownerUserId: body.ownerUserId, cookie, csrfToken: body.csrfToken });
      expect(setupStage(env.db)).toBeNull();
      const again = await resume(env, TEST_SETUP_TOKEN);
      expect(again.status).toBe(409);
      expect(await errorOf(again)).toBe("SETUP_ALREADY_COMPLETED");

      // With the new passkey registered, the old one is still refused.
      const opts = (await (await callApi(env.app, "/auth/webauthn/authenticate/options", { body: { email: "owner@example.jp" } })).json()) as {
        challengeId: string;
        options: { challenge: string };
      };
      const login = await callApi(env.app, "/auth/webauthn/authenticate/verify", {
        body: { challengeId: opts.challengeId, response: await oldAuth.authenticate(opts.options.challenge, TEST_ORIGIN, TEST_RP_ID) },
      });
      expect(login.status).toBe(404);
      expect(await errorOf(login)).toBe("WEBAUTHN_CREDENTIAL_NOT_FOUND");
    } finally {
      env.close();
    }
  });

  test("the command and the server writing from two connections never fork the audit chain", async () => {
    const env = await createTestEnv("setup-reset-two-connections");
    const cli = openDatabase(join(env.dir, "db.sqlite"));
    try {
      const s = await initHttpSession(env.app);
      // The server read the chain's last event, then the command committed its own event from another connection.
      env.db.exec("BEGIN");
      env.db.query("SELECT sequence FROM audit_events ORDER BY sequence DESC LIMIT 1").get();
      resetOwnerPasskeys(cli);
      expect(() =>
        appendAuditEvent(env.db, {
          tenantId: s.tenantId,
          actorId: s.ownerUserId,
          actorRole: "owner",
          eventType: "USER_LOGOUT",
          objectType: "session",
          objectId: "late-write",
        })
      ).toThrow(/database is locked/);
      env.db.exec("ROLLBACK");

      const events = env.db.query("SELECT * FROM audit_events ORDER BY sequence ASC").all() as StoredAuditEvent[];
      expect(verifyAuditChain(events).valid).toBe(true);
      expect(events.map((e) => e.event_type)).toEqual(["TENANT_INITIALIZED", "USER_PASSKEYS_RESET"]);
    } finally {
      cli.close();
      env.close();
    }
  });
});

/** Registers a passkey made by a fresh virtual authenticator (a full WebAuthn ceremony). */
async function registerRealPasskey(env: Env, session: HttpSession): Promise<TestVirtualAuthenticator> {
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
