import { describe, expect, test } from "bun:test";
import { createSignerSession, revokeSignerSession, verifySignerSession } from "../../src/auth/signer-sessions.ts";
import { addContractSigner, createDraftContract, resetSignerPasskeys } from "../../src/contracts/workflow.ts";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex, uuidv7 } from "../../src/crypto/hashing.ts";
import {
  addFrozenContract,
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

describe("signer dashboard API", () => {
  async function dashboard() {
    const { env, fc, auth, authB } = await setup();
    await confirmIntentWithPasskey(env, fc.signers[1]!.inviteToken, authB);
    // Same email as party A, still unsigned; plus a contract of other people.
    const pending = await addFrozenContract(env, {
      tenantId: fc.tenantId,
      ownerUserId: fc.ownerUserId,
      parties: [PARTIES[0]!, { displayName: "丙 秘密", organizationName: "丙株式会社", email: "c@example.jp" }],
    });
    const other = await addFrozenContract(env, {
      tenantId: fc.tenantId,
      ownerUserId: fc.ownerUserId,
      parties: [
        { displayName: "丁 一郎", organizationName: "丁株式会社", email: "d@example.jp" },
        { displayName: "戊 二郎", organizationName: "戊株式会社", email: "e@example.jp" },
      ],
    });
    // Same email, signer row still PENDING: the owner's unsent draft.
    const { contractId: draftId } = createDraftContract(env.deps, {
      tenantId: fc.tenantId,
      createdByUserId: fc.ownerUserId,
      actorRole: "owner",
      title: "下書き契約",
      counterpartyName: "甲株式会社",
      transactionDate: "2026-12-14",
    });
    addContractSigner(env.deps, {
      tenantId: fc.tenantId,
      contractId: draftId,
      sequence: 1,
      roleLabel: "甲",
      displayName: PARTIES[0]!.displayName,
      organizationName: PARTIES[0]!.organizationName,
      emailNormalized: PARTIES[0]!.email,
      identityAssuranceMethod: "known_contact_verified",
      identityAssuranceNote: "確認済み",
      checkedByUserId: fc.ownerUserId,
    });
    const cookie = cookieOf(await dashboardLogin(env, auth));
    return { env, fc, pending, other, draftId, cookie, admin: sessionFor(env, fc.tenantId, fc.ownerUserId) };
  }
  const audit = (env: TestEnv, contractId: string) =>
    env.db
      .query("SELECT event_cbor FROM audit_events WHERE event_type = 'SIGNER_PORTAL_DOWNLOAD' AND object_id = ?1")
      .all(contractId) as Array<{ event_cbor: Uint8Array }>;

  test("lists the group's contracts only, without other signers' details", async () => {
    const { env, fc, pending, other, draftId, cookie } = await dashboard();
    try {
      const res = await get(env, "/signer-portal/contracts", { Cookie: cookie });
      expect(res.status).toBe(200);
      const text = await res.text();
      expect(text).not.toContain("丙 秘密");
      expect(text).not.toContain("c@example.jp");
      const { contracts } = JSON.parse(text) as { contracts: Array<Record<string, any>> };
      expect(contracts.map((x) => x.contractId).sort()).toEqual([fc.contractId, pending.contractId].sort());
      expect(contracts.map((x) => x.contractId)).not.toContain(other.contractId);
      expect(contracts.map((x) => x.contractId)).not.toContain(draftId);
      const done = contracts.find((x) => x.contractId === fc.contractId)!;
      const wait = contracts.find((x) => x.contractId === pending.contractId)!;
      expect(done.contractStatus).toBe("SIGNED");
      expect(done.signedCount).toBe(2);
      expect(done.signerCount).toBe(2);
      expect(done.ownStatus).toBe("SIGNED");
      expect(done.downloads.zipSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(done.downloads.ers).toBe(false);
      expect(done.downloads.tsa.label).toBeNull();
      expect(wait.downloads).toBeNull();
      expect(wait.signedCount).toBe(0);
      expect(Object.keys(wait).sort()).toEqual(
        ["completedAt", "contractId", "contractStatus", "downloads", "ownSignedAt", "ownStatus", "signedCount", "signerCount", "title"]
      );
    } finally {
      env.close();
    }
  });

  test("a completed contract's files match the admin downloads and are audited", async () => {
    const { env, fc, cookie, admin } = await dashboard();
    try {
      const pdf = await get(env, `/signer-portal/contracts/${fc.contractId}/final.pdf`, { Cookie: cookie });
      expect(pdf.status).toBe(200);
      const row = env.db.query("SELECT final_pdf_sha256 FROM contract_documents WHERE contract_id = ?1").get(fc.contractId) as {
        final_pdf_sha256: string;
      };
      expect(sha256Hex(new Uint8Array(await pdf.arrayBuffer()))).toBe(row.final_pdf_sha256);

      const zip = new Uint8Array(await (await get(env, `/signer-portal/contracts/${fc.contractId}/evidence.zip`, { Cookie: cookie })).arrayBuffer());
      const adminZip = new Uint8Array(await (await callApi(env.app, `/contracts/${fc.contractId}/evidence`, { session: admin })).arrayBuffer());
      expect(zip).toEqual(adminZip);

      expect(audit(env, fc.contractId).map((a) => (decodeStrictCbor(a.event_cbor) as any).metadata.kind)).toEqual(["pdf", "zip"]);
      const stages = (await (await callApi(env.app, `/contracts/${fc.contractId}/stages`, { session: admin })).json()) as {
        events: Array<{ event_type: string }>;
      };
      expect(stages.events.map((e) => e.event_type)).toContain("SIGNER_PORTAL_DOWNLOAD");
    } finally {
      env.close();
    }
  });

  test("the evidence record is listed and served once it exists", async () => {
    const { env, fc, cookie } = await dashboard();
    try {
      const url = `/signer-portal/contracts/${fc.contractId}/evidence.zip.ers`;
      expect((await get(env, url, {})).status).toBe(401);
      expect((await get(env, url, { Cookie: cookie })).status).toBe(404);
      const der = new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01]);
      env.db
        .query("INSERT INTO evidence_records SELECT id, current_version, 'x', ?2, '2026-12-15T00:00:00Z', '2027-12-15T00:00:00Z', 0, '2026-12-15T00:00:00Z' FROM contracts WHERE id = ?1")
        .run(fc.contractId, der);
      const res = await get(env, url, { Cookie: cookie });
      expect(res.status).toBe(200);
      expect(new Uint8Array(await res.arrayBuffer())).toEqual(der);
      const { contracts } = (await (await get(env, "/signer-portal/contracts", { Cookie: cookie })).json()) as {
        contracts: Array<{ contractId: string; downloads: { ers: boolean } }>;
      };
      expect(contracts.find((x) => x.contractId === fc.contractId)!.downloads.ers).toBe(true);
    } finally {
      env.close();
    }
  });

  test("the frozen document is served before completion and audited", async () => {
    const { env, fc, pending, cookie } = await dashboard();
    const frozenSha = (contractId: string) =>
      (
        env.db
          .query("SELECT d.frozen_pdf_sha256 FROM contract_documents d JOIN contracts c ON c.id = d.contract_id AND c.current_version = d.version WHERE c.id = ?1")
          .get(contractId) as { frozen_pdf_sha256: string }
      ).frozen_pdf_sha256;
    const kinds = (contractId: string) => audit(env, contractId).map((a) => (decodeStrictCbor(a.event_cbor) as any).metadata.kind);
    try {
      for (const contractId of [pending.contractId, fc.contractId]) {
        const res = await get(env, `/signer-portal/contracts/${contractId}/document.pdf`, { Cookie: cookie });
        expect(res.status).toBe(200);
        expect(res.headers.get("content-type")).toBe("application/pdf");
        expect(res.headers.get("content-disposition")).toStartWith("inline");
        expect(sha256Hex(new Uint8Array(await res.arrayBuffer()))).toBe(frozenSha(contractId));
        expect(kinds(contractId)).toEqual(["document"]);
      }
    } finally {
      env.close();
    }
  });

  test("the frozen document is 404 for foreign and uninvited contracts and unfrozen versions, 401 without a session", async () => {
    const { env, pending, other, draftId, cookie } = await dashboard();
    const code = async (r: Response) => ((await r.json()) as { error: string }).error;
    try {
      for (const id of [other.contractId, draftId]) {
        const nf = await get(env, `/signer-portal/contracts/${id}/document.pdf`, { Cookie: cookie });
        expect(nf.status).toBe(404);
        expect(await code(nf)).toBe("CONTRACT_NOT_FOUND");
      }
      expect((await get(env, `/signer-portal/contracts/${pending.contractId}/document.pdf`, {})).status).toBe(401);
      env.db
        .query("UPDATE contract_documents SET is_frozen = 0, frozen_storage_key = NULL, frozen_wrapped_dek_json = NULL WHERE contract_id = ?1")
        .run(pending.contractId);
      const unfrozen = await get(env, `/signer-portal/contracts/${pending.contractId}/document.pdf`, { Cookie: cookie });
      expect(unfrozen.status).toBe(404);
      expect(await code(unfrozen)).toBe("FILE_NOT_FOUND");
      expect(audit(env, other.contractId)).toHaveLength(0);
      expect(audit(env, draftId)).toHaveLength(0);
      expect(audit(env, pending.contractId)).toHaveLength(0);
    } finally {
      env.close();
    }
  });

  test("foreign contracts are 404, unfinished ones 409, no session 401", async () => {
    const { env, fc, pending, other, draftId, cookie } = await dashboard();
    const code = async (r: Response) => ((await r.json()) as { error: string }).error;
    try {
      for (const file of ["final.pdf", "evidence.zip", "evidence.zip.ots"]) {
        for (const id of [other.contractId, draftId]) {
          const nf = await get(env, `/signer-portal/contracts/${id}/${file}`, { Cookie: cookie });
          expect(nf.status).toBe(404);
          expect(await code(nf)).toBe("CONTRACT_NOT_FOUND");
        }
        const r = await get(env, `/signer-portal/contracts/${pending.contractId}/${file}`, { Cookie: cookie });
        expect(r.status).toBe(409);
        expect(await code(r)).toBe("CONTRACT_NOT_COMPLETED");
        expect((await get(env, `/signer-portal/contracts/${fc.contractId}/${file}`, {})).status).toBe(401);
      }
      expect(audit(env, other.contractId)).toHaveLength(0);
      expect(audit(env, pending.contractId)).toHaveLength(0);
    } finally {
      env.close();
    }
  });

  test("a superseded (once completed) contract still has its downloads", async () => {
    const { env, fc, cookie } = await dashboard();
    try {
      createDraftContract(env.deps, {
        tenantId: fc.tenantId,
        createdByUserId: fc.ownerUserId,
        actorRole: "owner",
        title: "訂正契約",
        counterpartyName: "甲株式会社",
        transactionDate: "2026-12-15",
        supersedesContractId: fc.contractId,
      });
      const { contracts } = (await (await get(env, "/signer-portal/contracts", { Cookie: cookie })).json()) as {
        contracts: Array<{ contractId: string; contractStatus: string; downloads: unknown }>;
      };
      const entry = contracts.find((x) => x.contractId === fc.contractId)!;
      expect(entry.contractStatus).toBe("SUPERSEDED");
      expect(entry.downloads).not.toBeNull();
      expect((await get(env, `/signer-portal/contracts/${fc.contractId}/final.pdf`, { Cookie: cookie })).status).toBe(200);
    } finally {
      env.close();
    }
  });
});
