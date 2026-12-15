import { describe, expect, test } from "bun:test";
import { createSignerSession, revokeSignerSession, verifySignerSession } from "../../src/auth/signer-sessions.ts";
import { resetSignerPasskeys } from "../../src/contracts/workflow.ts";
import { uuidv7 } from "../../src/crypto/hashing.ts";
import {
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  registerSignerPasskey,
  sessionFor,
  TEST_ORIGIN,
  TEST_RP_ID,
  type FrozenContract,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import type { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

const PARTIES = [
  { displayName: "甲 太郎", organizationName: "甲株式会社", email: "a@example.jp" },
  { displayName: "乙 花子", organizationName: "乙株式会社", email: "b@example.jp" },
];

async function post(env: TestEnv, path: string, body: unknown, headers: Record<string, string> = {}): Promise<Response> {
  return env.app.fetch(
    new Request(`${TEST_ORIGIN}/api/v1${path}`, {
      method: "POST",
      headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body ?? {}),
    }),
    { peerIp: "127.0.0.1" }
  );
}

async function get(env: TestEnv, path: string, headers: Record<string, string>): Promise<Response> {
  return env.app.fetch(new Request(`${TEST_ORIGIN}/api/v1${path}`, { headers: { Origin: TEST_ORIGIN, ...headers } }), {
    peerIp: "127.0.0.1",
  });
}

async function setup(): Promise<{ env: TestEnv; fc: FrozenContract; auth: TestVirtualAuthenticator; authB: TestVirtualAuthenticator }> {
  const env = await createTestEnv("signer-portal");
  const fc = await createFrozenContract(env, { parties: PARTIES });
  const auth = await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
  await confirmIntentWithPasskey(env, fc.signers[0]!.inviteToken, auth);
  const authB = await registerSignerPasskey(env, fc.signers[1]!.inviteToken);
  return { env, fc, auth, authB };
}

async function inviteLogin(env: TestEnv, token: string, auth: TestVirtualAuthenticator): Promise<Response> {
  const opts = await post(env, `/sign/${token}/portal/options`, {});
  expect(opts.status).toBe(200);
  const { challengeId, options } = (await opts.json()) as { challengeId: string; options: { challenge: string } };
  return post(env, `/sign/${token}/portal/verify`, {
    challengeId,
    response: await auth.authenticate(options.challenge, TEST_ORIGIN, TEST_RP_ID),
  });
}

async function dashboardLogin(env: TestEnv, auth: TestVirtualAuthenticator, uv = true): Promise<Response> {
  const opts = await post(env, "/signer-portal/login/options", {});
  expect(opts.status).toBe(200);
  const { challengeId, options } = (await opts.json()) as { challengeId: string; options: { challenge: string } };
  return post(env, "/signer-portal/login/verify", {
    challengeId,
    response: await auth.authenticate(options.challenge, TEST_ORIGIN, TEST_RP_ID, uv),
  });
}

const cookieOf = (res: Response): string => (res.headers.get("set-cookie") ?? "").split(";")[0]!;

describe("signer portal login", () => {
  test("a signed invite logs in with the passkey and audits it", async () => {
    const { env, fc, auth } = await setup();
    try {
      const res = await inviteLogin(env, fc.signers[0]!.inviteToken, auth);
      expect(res.status).toBe(200);
      const setCookie = res.headers.get("set-cookie") ?? "";
      expect(setCookie).toContain("jc_signer_session=");
      expect(setCookie).toContain("HttpOnly");
      expect(setCookie).toContain("SameSite=Lax");
      const { csrfToken } = (await res.json()) as { csrfToken: string };
      expect(csrfToken.length).toBeGreaterThan(10);
      const rows = env.db
        .query("SELECT actor_id, object_type, event_cbor FROM audit_events WHERE event_type = 'SIGNER_PORTAL_LOGIN'")
        .all() as Array<{ actor_id: string; object_type: string }>;
      expect(rows.length).toBe(1);
      expect(rows[0]!.actor_id).toBe(fc.signers[0]!.signerIdentityId);
      expect(rows[0]!.object_type).toBe("signer_identity");
      const me = await get(env, "/signer-portal/session", { Cookie: cookieOf(res) });
      expect(me.status).toBe(200);
      expect(((await me.json()) as { signerName: string }).signerName).toBe("甲 太郎");
    } finally {
      env.close();
    }
  });

  test("an unsigned invite is refused", async () => {
    const { env, fc } = await setup();
    try {
      const res = await post(env, `/sign/${fc.signers[1]!.inviteToken}/portal/options`, {});
      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe("INVITE_NOT_SIGNED");
    } finally {
      env.close();
    }
  });

  test("no passkey left after the issuer resets them", async () => {
    const { env, fc } = await setup();
    try {
      resetSignerPasskeys(env.deps, {
        tenantId: fc.tenantId,
        contractId: fc.contractId,
        contractSignerId: fc.signers[0]!.contractSignerId,
        actorId: fc.ownerUserId,
        actorRole: "owner",
        authMethod: "test",
      });
      const res = await post(env, `/sign/${fc.signers[0]!.inviteToken}/portal/options`, {});
      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe("NO_SIGNER_PASSKEY");
    } finally {
      env.close();
    }
  });

  test("another signer's passkey cannot log in through this invite", async () => {
    const { env, fc, authB } = await setup();
    try {
      const res = await inviteLogin(env, fc.signers[0]!.inviteToken, authB);
      expect([400, 403]).toContain(res.status);
      expect(((await res.json()) as { error: string }).error).toBe("WEBAUTHN_CREDENTIAL_OWNER_MISMATCH");
    } finally {
      env.close();
    }
  });

  test("the user must be verified", async () => {
    const { env, auth } = await setup();
    try {
      const res = await dashboardLogin(env, auth, false);
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect(res.headers.get("set-cookie")).toBeNull();
    } finally {
      env.close();
    }
  });
});

describe("cookie separation", () => {
  test("the signer cookie never reaches admin APIs", async () => {
    const { env, fc, auth } = await setup();
    try {
      const cookie = cookieOf(await inviteLogin(env, fc.signers[0]!.inviteToken, auth));
      expect(cookie).toStartWith("jc_signer_session=");
      for (const p of ["/contracts", "/settings"]) {
        expect((await get(env, p, { Cookie: cookie })).status).toBe(401);
      }
      // /auth/me answers 200 {authenticated:false} for any visitor without an admin session
      const me = await get(env, "/auth/me", { Cookie: cookie });
      expect(((await me.json()) as { authenticated: boolean }).authenticated).toBe(false);
    } finally {
      env.close();
    }
  });

  test("the admin cookie never reaches signer APIs", async () => {
    const { env, fc } = await setup();
    try {
      const admin = sessionFor(env, fc.tenantId, fc.ownerUserId);
      expect((await get(env, "/signer-portal/session", { Cookie: admin.cookie })).status).toBe(401);
    } finally {
      env.close();
    }
  });

  test("both cookies in one browser, each with its own CSRF", async () => {
    const { env, fc, auth } = await setup();
    try {
      const admin = sessionFor(env, fc.tenantId, fc.ownerUserId);
      const res = await inviteLogin(env, fc.signers[0]!.inviteToken, auth);
      const signerCookie = cookieOf(res);
      const { csrfToken } = (await res.json()) as { csrfToken: string };
      const both = `${admin.cookie}; ${signerCookie}`;

      const put = await env.app.fetch(
        new Request(`${TEST_ORIGIN}/api/v1/settings`, {
          method: "PUT",
          headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json", Cookie: both, "X-CSRF-Token": admin.csrfToken },
          body: JSON.stringify({ tenantName: "株式会社テスト" }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(put.status).toBe(200);

      const wrong = await post(env, "/signer-portal/logout", {}, { Cookie: both, "X-CSRF-Token": admin.csrfToken });
      expect(wrong.status).toBe(403);
      expect(((await wrong.json()) as { error: string }).error).toBe("CSRF_TOKEN_INVALID");

      // the signer's CSRF must not pass the admin check either
      const crossed = await env.app.fetch(
        new Request(`${TEST_ORIGIN}/api/v1/settings`, {
          method: "PUT",
          headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json", Cookie: both, "X-CSRF-Token": csrfToken },
          body: JSON.stringify({ tenantName: "x" }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(crossed.status).toBe(403);

      const out = await post(env, "/signer-portal/logout", {}, { Cookie: both, "X-CSRF-Token": csrfToken });
      expect(out.status).toBe(200);
      expect((await get(env, "/signer-portal/session", { Cookie: signerCookie })).status).toBe(401);
    } finally {
      env.close();
    }
  });
});

describe("login from the dashboard URL", () => {
  test("a discoverable signer passkey logs in; admin and revoked passkeys do not", async () => {
    const { env, fc, auth } = await setup();
    try {
      const opts = await post(env, "/signer-portal/login/options", {});
      const body = (await opts.json()) as { options: { allowCredentials?: unknown[] } };
      expect(body.options.allowCredentials ?? []).toEqual([]);

      const res = await dashboardLogin(env, auth);
      expect(res.status).toBe(200);
      expect(res.headers.get("set-cookie")).toContain("jc_signer_session=");
      const raw = decodeURIComponent(cookieOf(res).split("=")[1]!);
      const session = verifySignerSession(env.db, raw);
      expect(session?.signerIdentityId).toBe(fc.signers[0]!.signerIdentityId);
      const ev = env.db
        .query("SELECT event_cbor FROM audit_events WHERE event_type = 'SIGNER_PORTAL_LOGIN'")
        .all();
      expect(ev.length).toBe(1);
      const { decodeStrictCbor } = await import("../../src/crypto/canonicalization.ts");
      const decoded = decodeStrictCbor((ev[0] as { event_cbor: Uint8Array }).event_cbor) as Record<string, any>;
      const meta = decoded.metadata ?? decoded.get?.("metadata");
      expect(meta.entry ?? meta.get?.("entry")).toBe("dashboard");

      // an admin passkey
      const { TestVirtualAuthenticator } = await import("../helpers/virtual-authenticator.ts");
      const adminAuth = new TestVirtualAuthenticator();
      await adminAuth.init();
      env.db
        .query(
          `INSERT INTO webauthn_credentials (id, user_id, credential_id, public_key, counter, transports_json, created_at)
           VALUES (?1, ?2, ?3, ?4, 0, '[]', ?5)`
        )
        .run(uuidv7(), fc.ownerUserId, Buffer.from(adminAuth.credentialId).toString("base64url"), adminAuth.publicKeyCose(), new Date().toISOString());
      const adminRes = await dashboardLogin(env, adminAuth);
      expect(adminRes.status).toBe(403);
      expect(((await adminRes.json()) as { error: string }).error).toBe("NOT_A_SIGNER_PASSKEY");

      resetSignerPasskeys(env.deps, {
        tenantId: fc.tenantId,
        contractId: fc.contractId,
        contractSignerId: fc.signers[0]!.contractSignerId,
        actorId: fc.ownerUserId,
        actorRole: "owner",
        authMethod: "test",
      });
      const revoked = await dashboardLogin(env, auth);
      expect(revoked.status).toBe(404);
      expect(((await revoked.json()) as { error: string }).error).toBe("WEBAUTHN_CREDENTIAL_NOT_FOUND");
    } finally {
      env.close();
    }
  });

  test("options work in an organisation with no signers", async () => {
    const env = await createTestEnv("signer-portal-empty");
    try {
      const res = await post(env, "/signer-portal/login/options", {});
      expect(res.status).toBe(200);
    } finally {
      env.close();
    }
  });
});

describe("passkey reset", () => {
  test("the issuer's reset ends the signer's open sessions", async () => {
    const { env, fc, auth } = await setup();
    try {
      const res = await inviteLogin(env, fc.signers[0]!.inviteToken, auth);
      const cookie = cookieOf(res);
      expect((await get(env, "/signer-portal/session", { Cookie: cookie })).status).toBe(200);

      const admin = sessionFor(env, fc.tenantId, fc.ownerUserId);
      const reset = await callApi(env.app, `/contracts/${fc.contractId}/signers/${fc.signers[0]!.contractSignerId}/passkeys/reset`, {
        method: "POST",
        session: admin,
        body: {},
      });
      expect(reset.status).toBe(200);

      expect((await get(env, "/signer-portal/session", { Cookie: cookie })).status).toBe(401);
      expect(verifySignerSession(env.db, decodeURIComponent(cookie.split("=")[1]!))).toBeNull();
    } finally {
      env.close();
    }
  });
});

describe("signer session lifetime", () => {
  test("idle, max and logout all end the session", async () => {
    const { env, fc } = await setup();
    try {
      const mk = (t: number) =>
        createSignerSession(env.db, { tenantId: fc.tenantId, signerIdentityId: fc.signers[0]!.signerIdentityId, nowMs: t });
      const t0 = Date.now();
      const a = mk(t0);
      expect(verifySignerSession(env.db, a.rawToken, t0 + 31 * 60_000)).toBeNull();

      const b = mk(t0);
      for (let m = 20; m <= 720; m += 20) expect(verifySignerSession(env.db, b.rawToken, t0 + m * 60_000)).not.toBeNull();
      expect(verifySignerSession(env.db, b.rawToken, t0 + 721 * 60_000)).toBeNull();

      const c = mk(t0);
      revokeSignerSession(env.db, c.session.id);
      expect(verifySignerSession(env.db, c.rawToken, t0 + 1000)).toBeNull();
    } finally {
      env.close();
    }
  });
});
