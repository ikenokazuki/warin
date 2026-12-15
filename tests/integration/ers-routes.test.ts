import { afterEach, describe, expect, test } from "bun:test";
import { addTenant, callApi, createFrozenContract, createTestEnv, sessionFor } from "../helpers/app-fixture.ts";

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
});

describe("evidence record download (owner)", () => {
  test("serves the stored record, 404 without one or for another tenant", async () => {
    const env = await createTestEnv("ers-owner");
    cleanups.push(() => env.close());
    const fc = await createFrozenContract(env, { parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }] });
    const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
    const path = `/contracts/${fc.contractId}/evidence.ers`;
    expect((await callApi(env.app, path)).status).toBe(401);
    expect((await callApi(env.app, path, { session })).status).toBe(404);
    const der = new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01]);
    const v = (env.db.query("SELECT current_version v FROM contracts WHERE id = ?1").get(fc.contractId) as { v: number }).v;
    env.db
      .query("INSERT INTO evidence_records VALUES (?1, ?2, 'x', ?3, '2026-12-15T00:00:00Z', '2027-12-15T00:00:00Z', 0, '2026-12-15T00:00:00Z')")
      .run(fc.contractId, v, der);
    const res = await callApi(env.app, path, { session });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/octet-stream");
    expect(res.headers.get("content-disposition")).toBe(`attachment; filename="evidence-contract-${fc.contractId}.zip.ers"`);
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(der);
    const other = addTenant(env, "別の会社", "other@example.jp");
    expect((await callApi(env.app, path, { session: sessionFor(env, other.tenantId, other.ownerUserId) })).status).toBe(404);
  });
});
