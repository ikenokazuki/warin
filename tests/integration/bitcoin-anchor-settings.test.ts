import { describe, expect, test } from "bun:test";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { sealEvidencePackage } from "../../src/evidence/package.ts";
import {
  addUser,
  callApi,
  createFrozenContract,
  createTestEnv,
  initHttpSession,
  sessionFor,
  signAllParties,
  type FrozenContract,
  type HttpSession,
  type TestEnv,
} from "../helpers/app-fixture.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

const anchorRows = (env: TestEnv) =>
  env.db.query("SELECT contract_id, evidence_package_id, zip_sha256, status FROM bitcoin_anchors").all() as Array<{
    contract_id: string;
    evidence_package_id: string;
    zip_sha256: string;
    status: string;
  }>;

const setBitcoin = (env: TestEnv, session: HttpSession, body: Record<string, unknown>) =>
  callApi(env.app, "/settings/bitcoin-anchor", { method: "PUT", session, body });

async function ownerWithContract(env: TestEnv): Promise<{ fc: FrozenContract; session: HttpSession }> {
  const fc = await createFrozenContract(env, { parties: [sato] });
  return { fc, session: sessionFor(env, fc.tenantId, fc.ownerUserId) };
}

describe("Bitcoin anchor setting", () => {
  test("enabling without consent is refused", async () => {
    const env = await createTestEnv("btc-settings-noconsent");
    try {
      const session = await initHttpSession(env.app);
      const res = await setBitcoin(env, session, { enabled: true, consented: false });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("ADMIN_CONSENT_REQUIRED");
    } finally {
      env.close();
    }
  });

  test("operator cannot change the setting", async () => {
    const env = await createTestEnv("btc-settings-operator");
    try {
      const owner = await initHttpSession(env.app);
      const operatorId = addUser(env, owner.tenantId, "operator", "operator@example.jp");
      const res = await setBitcoin(env, sessionFor(env, owner.tenantId, operatorId), { enabled: true, consented: true });
      expect(res.status).toBe(403);
    } finally {
      env.close();
    }
  });

  test("enable and disable are audited", async () => {
    const env = await createTestEnv("btc-settings-audit");
    try {
      const session = await initHttpSession(env.app);
      expect((await setBitcoin(env, session, { enabled: true, consented: true })).status).toBe(200);
      const on = (await (await callApi(env.app, "/settings/bitcoin-anchor", { session })).json()) as {
        enabled: boolean;
        consentVersion: string | null;
        adminConsentedAt: string | null;
      };
      expect(on.enabled).toBe(true);
      expect(on.consentVersion).toBe("bitcoin-v1");
      expect(on.adminConsentedAt).not.toBeNull();

      expect((await setBitcoin(env, session, { enabled: false, consented: false })).status).toBe(200);
      const off = (await (await callApi(env.app, "/settings/bitcoin-anchor", { session })).json()) as { enabled: boolean };
      expect(off.enabled).toBe(false);

      const events = env.db
        .query("SELECT object_type, event_cbor FROM audit_events WHERE event_type = 'BITCOIN_ANCHOR_CONSENT_UPDATED' ORDER BY sequence")
        .all() as Array<{ object_type: string; event_cbor: Uint8Array }>;
      const metadataOf = (cbor: Uint8Array) => decodeStrictCbor<{ metadata: unknown }>(new Uint8Array(cbor)).metadata;
      expect(events.map((e) => [e.object_type, metadataOf(e.event_cbor)])).toEqual([
        ["bitcoin_anchor", { enabled: true, consented: true }],
        ["bitcoin_anchor", { enabled: false, consented: false }],
      ]);
    } finally {
      env.close();
    }
  });

  test("disabled by default and nothing is queued on completion", async () => {
    const env = await createTestEnv("btc-settings-default");
    try {
      const { fc } = await ownerWithContract(env);
      await signAllParties(env, fc);
      expect(anchorRows(env)).toEqual([]);
    } finally {
      env.close();
    }
  });

  test("completion while enabled queues the stored ZIP hash", async () => {
    const env = await createTestEnv("btc-settings-queue");
    try {
      const { fc, session } = await ownerWithContract(env);
      expect((await setBitcoin(env, session, { enabled: true, consented: true })).status).toBe(200);
      const pkgId = await signAllParties(env, fc);
      const zip = new Uint8Array(await (await callApi(env.app, `/contracts/${fc.contractId}/evidence`, { session })).arrayBuffer());
      expect(anchorRows(env)).toEqual([
        { contract_id: fc.contractId, evidence_package_id: pkgId, zip_sha256: sha256Hex(zip), status: "queued" },
      ]);
    } finally {
      env.close();
    }
  });

  test("sealing twice enqueues one anchor", async () => {
    const env = await createTestEnv("btc-settings-twice");
    try {
      const { fc, session } = await ownerWithContract(env);
      expect((await setBitcoin(env, session, { enabled: true, consented: true })).status).toBe(200);
      await signAllParties(env, fc);
      await sealEvidencePackage(env.db, env.deps.blobStore, { contractId: fc.contractId, actorUserId: fc.ownerUserId, actorRole: "owner" });
      await sealEvidencePackage(env.db, env.deps.blobStore, { contractId: fc.contractId, actorUserId: fc.ownerUserId, actorRole: "owner" });
      expect(anchorRows(env)).toHaveLength(1);
    } finally {
      env.close();
    }
  });

  test("completed while disabled is not queued later", async () => {
    const env = await createTestEnv("btc-settings-later");
    try {
      const { fc, session } = await ownerWithContract(env);
      await signAllParties(env, fc);
      expect((await setBitcoin(env, session, { enabled: true, consented: true })).status).toBe(200);
      expect(anchorRows(env)).toEqual([]);
    } finally {
      env.close();
    }
  });

  test("GET lists the fixed destinations and consent text", async () => {
    const env = await createTestEnv("btc-settings-get");
    try {
      const session = await initHttpSession(env.app);
      const res = await callApi(env.app, "/settings/bitcoin-anchor", { session });
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        enabled: boolean;
        calendars: string[];
        explorers: Array<{ name: string; apiBase: string }>;
        consentText: string[];
      };
      expect(body.enabled).toBe(false);
      expect(body.calendars).toHaveLength(3);
      expect(body.explorers.map((e) => e.name)).toEqual(["mempool.space", "Blockstream"]);
      expect(body.consentText.some((line) => line.includes("認定タイムスタンプではない"))).toBe(true);
    } finally {
      env.close();
    }
  });
});
