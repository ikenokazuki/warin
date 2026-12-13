import { afterEach, describe, expect, test } from "bun:test";
import { unzipSync } from "fflate";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import type { BitcoinAnchorRow } from "../../src/evidence/bitcoin/anchor-store.ts";
import { runBitcoinAnchorJobOnce } from "../../src/evidence/bitcoin/job.ts";
import { HeaderCache } from "../../src/evidence/bitcoin/network.ts";
import {
  addTenant,
  callApi,
  createFrozenContract,
  createTestEnv,
  sessionFor,
  signAllParties,
  type FrozenContract,
  type HttpSession,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { startFakeBitcoin } from "../helpers/fake-bitcoin.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
});

type Stage = "none" | "pending" | "verified";

/** A completed contract whose Bitcoin record has been driven to `stage` by the job against a local stand-in. */
async function contractAt(prefix: string, stage: Stage): Promise<{ env: TestEnv; fc: FrozenContract; session: HttpSession; row: () => BitcoinAnchorRow }> {
  const env = await createTestEnv(prefix);
  cleanups.push(() => env.close());
  const fc = await createFrozenContract(env, { parties: [sato] });
  const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
  if (stage !== "none") {
    const res = await callApi(env.app, "/settings/bitcoin-anchor", { method: "PUT", session, body: { enabled: true, consented: true } });
    expect(res.status).toBe(200);
  }
  await signAllParties(env, fc);
  if (stage !== "none") {
    const f = startFakeBitcoin();
    cleanups.push(() => f.stop());
    const clock = { now: new Date() };
    const deps = {
      db: env.db,
      network: { calendars: [f.calendarUrl], explorers: [f.explorer], timeoutMs: 2000 },
      now: () => clock.now,
      headerCache: new HeaderCache(),
    };
    await runBitcoinAnchorJobOnce(deps);
    if (stage === "verified") {
      f.confirm(900000);
      clock.now = new Date(clock.now.getTime() + 31 * 60 * 1000);
      await runBitcoinAnchorJobOnce(deps);
      await runBitcoinAnchorJobOnce(deps);
    }
  }
  return { env, fc, session, row: () => env.db.query("SELECT * FROM bitcoin_anchors").get() as BitcoinAnchorRow };
}

describe("Bitcoin anchor on the contract API", () => {
  test("detail shows the summary with links", async () => {
    const { env, fc, session, row } = await contractAt("btc-api-detail", "verified");
    const body = (await (await callApi(env.app, `/contracts/${fc.contractId}`, { session })).json()) as {
      bitcoinAnchor: {
        status: string;
        matchedHeight: number;
        hasProof: boolean;
        links: { block: Array<{ name: string; url: string }>; tx: Array<{ name: string; url: string }> };
      };
    };
    expect(body.bitcoinAnchor).toMatchObject({ status: "verified", matchedHeight: 900000, hasProof: true });
    expect(body.bitcoinAnchor.links.block[0]!.url).toBe(`https://mempool.space/block/${row().block_hash}`);
    expect(body.bitcoinAnchor.links.tx).toHaveLength(2);
  });

  test("ots download needs a session of the same tenant", async () => {
    const { env, fc, session, row } = await contractAt("btc-api-download", "verified");
    const path = `/contracts/${fc.contractId}/evidence.ots`;
    expect((await callApi(env.app, path)).status).toBe(401);
    const other = addTenant(env, "別の会社", "other@example.jp");
    expect((await callApi(env.app, path, { session: sessionFor(env, other.tenantId, other.ownerUserId) })).status).toBe(404);
    const res = await callApi(env.app, path, { session });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-disposition")).toBe(`attachment; filename="evidence-contract-${fc.contractId}.zip.ots"`);
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(new Uint8Array(row().proof_ots!));
  });

  test("pending proof can be downloaded", async () => {
    const { env, fc, session, row } = await contractAt("btc-api-pending", "pending");
    expect(row().status).toBe("pending");
    expect((await callApi(env.app, `/contracts/${fc.contractId}/evidence.ots`, { session })).status).toBe(200);
  });

  test("no anchor gives 404", async () => {
    const { env, fc, session } = await contractAt("btc-api-none", "none");
    const res = await callApi(env.app, `/contracts/${fc.contractId}/evidence.ots`, { session });
    expect(res.status).toBe(404);
    expect(((await res.json()) as { error: string }).error).toBe("BITCOIN_PROOF_NOT_FOUND");
    const detail = (await (await callApi(env.app, `/contracts/${fc.contractId}`, { session })).json()) as { bitcoinAnchor: unknown };
    expect(detail.bitcoinAnchor).toBeNull();
  });

  test("bulk export includes the proof", async () => {
    const { env, fc, session, row } = await contractAt("btc-api-export", "verified");
    const zip = unzipSync(new Uint8Array(await (await callApi(env.app, "/contracts/export/zip", { session })).arrayBuffer()));
    const path = `evidence/contract-${fc.contractId}-v1.zip.ots`;
    expect(zip[path]).toEqual(new Uint8Array(row().proof_ots!));
    const manifest = JSON.parse(Buffer.from(zip["manifest.json"]!).toString("utf8")) as { files: Array<{ path: string; sha256: string }> };
    expect(manifest.files).toContainEqual({ path, sha256: sha256Hex(zip[path]!) });
  });

  test("stages include bitcoin events", async () => {
    const { env, fc, session } = await contractAt("btc-api-stages", "pending");
    const body = (await (await callApi(env.app, `/contracts/${fc.contractId}/stages`, { session })).json()) as {
      events: Array<{ event_type: string }>;
    };
    expect(body.events.map((e) => e.event_type)).toContain("BITCOIN_ANCHOR_SUBMITTED");
  });
});
