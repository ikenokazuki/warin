import { afterEach, describe, expect, test } from "bun:test";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import type { BitcoinAnchorRow } from "../../src/evidence/bitcoin/anchor-store.ts";
import { runBitcoinAnchorJobOnce, type BitcoinAnchorJobDeps } from "../../src/evidence/bitcoin/job.ts";
import { HeaderCache, type BitcoinNetworkConfig } from "../../src/evidence/bitcoin/network.ts";
import { parseOtsFile, serializeOtsFile } from "../../src/evidence/bitcoin/ots.ts";
import {
  callApi,
  createFrozenContract,
  createTestEnv,
  sessionFor,
  signAllParties,
  type HttpSession,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { startFakeBitcoin, type FakeBitcoin } from "../helpers/fake-bitcoin.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
});

function fake(opts: Parameters<typeof startFakeBitcoin>[0] = {}): FakeBitcoin {
  const f = startFakeBitcoin(opts);
  cleanups.push(() => f.stop());
  return f;
}

interface Scenario {
  env: TestEnv;
  session: HttpSession;
  clock: { now: Date };
  deps: (network: Partial<BitcoinNetworkConfig> & Pick<BitcoinNetworkConfig, "calendars">) => BitcoinAnchorJobDeps;
  row: () => BitcoinAnchorRow;
  setEnabled: (on: boolean) => Promise<void>;
  advance: (ms: number) => void;
}

/** A tenant whose one contract completed while the feature was on (or off), with a clock the job reads. */
async function completed(prefix: string, enabled = true): Promise<Scenario> {
  const env = await createTestEnv(prefix);
  cleanups.push(() => env.close());
  const fc = await createFrozenContract(env, { parties: [sato] });
  const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
  const setEnabled = async (on: boolean) => {
    const res = await callApi(env.app, "/settings/bitcoin-anchor", { method: "PUT", session, body: { enabled: on, consented: on } });
    expect(res.status).toBe(200);
  };
  if (enabled) await setEnabled(true);
  await signAllParties(env, fc);
  const clock = { now: new Date() };
  const cache = new HeaderCache();
  return {
    env,
    session,
    clock,
    deps: (network) => ({
      db: env.db,
      network: { explorers: [], timeoutMs: 2000, ...network },
      now: () => clock.now,
      headerCache: cache,
    }),
    row: () => env.db.query("SELECT * FROM bitcoin_anchors").get() as BitcoinAnchorRow,
    setEnabled,
    advance: (ms) => {
      clock.now = new Date(clock.now.getTime() + ms);
    },
  };
}

function auditMetadata(env: TestEnv, eventType: string): unknown[] {
  const rows = env.db
    .query("SELECT event_cbor, actor_role FROM audit_events WHERE event_type = ?1 ORDER BY sequence")
    .all(eventType) as Array<{ event_cbor: Uint8Array; actor_role: string }>;
  for (const r of rows) expect(r.actor_role).toBe("system");
  return rows.map((r) => decodeStrictCbor<{ metadata: unknown }>(new Uint8Array(r.event_cbor)).metadata);
}

describe("Bitcoin anchor job", () => {
  test("queued becomes pending after one tick", async () => {
    const s = await completed("btc-job-submit");
    const f = fake();
    expect((await runBitcoinAnchorJobOnce(s.deps({ calendars: [f.calendarUrl] }))).processed).toBe(1);
    const row = s.row();
    expect(row.status).toBe("pending");
    expect(Buffer.from(parseOtsFile(new Uint8Array(row.proof_ots!)).digest).toString("hex")).toBe(row.zip_sha256);
    expect(auditMetadata(s.env, "BITCOIN_ANCHOR_SUBMITTED")).toEqual([{ calendars: [f.calendarUrl] }]);
  });

  test("pending becomes anchored then verified", async () => {
    const s = await completed("btc-job-verify");
    const f = fake();
    const deps = s.deps({ calendars: [f.calendarUrl], explorers: [f.explorer] });
    await runBitcoinAnchorJobOnce(deps);
    f.confirm(900000);
    s.advance(31 * MIN);
    await runBitcoinAnchorJobOnce(deps);
    expect(s.row()).toMatchObject({ status: "anchored", lowest_height: 900000 });
    expect(s.row().txid).toMatch(/^[0-9a-f]{64}$/);
    await runBitcoinAnchorJobOnce(deps);
    const row = s.row();
    expect(row).toMatchObject({ status: "verified", matched_height: 900000, block_time: "2026-12-13T15:09:07.000Z" });
    expect(JSON.parse(row.checked_with_json!)).toEqual([f.explorer.name]);
    expect(auditMetadata(s.env, "BITCOIN_ANCHOR_COMPLETED")).toEqual([{ height: 900000 }]);
    expect(auditMetadata(s.env, "BITCOIN_ANCHOR_CHECKED")).toEqual([{ result: "verified", explorers: [f.explorer.name] }]);
  });

  test("calendars down: retries then fails after 24 hours", async () => {
    const s = await completed("btc-job-down");
    const f = fake({ calendarStatus: 503 });
    const deps = s.deps({ calendars: [f.calendarUrl] });
    await runBitcoinAnchorJobOnce(deps);
    expect(s.row()).toMatchObject({ status: "queued", attempt_count: 1 });
    s.advance(1 * MIN);
    await runBitcoinAnchorJobOnce(deps);
    expect(s.row()).toMatchObject({ status: "queued", attempt_count: 2 });
    s.advance(24 * HOUR);
    await runBitcoinAnchorJobOnce(deps);
    expect(s.row()).toMatchObject({ status: "failed", failure_code: "SUBMIT_DEADLINE" });
    expect(auditMetadata(s.env, "BITCOIN_ANCHOR_FAILED")).toEqual([{ code: "SUBMIT_DEADLINE" }]);
  });

  test("no bitcoin attestation for 30 days fails", async () => {
    const s = await completed("btc-job-nopoll");
    const f = fake();
    const deps = s.deps({ calendars: [f.calendarUrl] });
    await runBitcoinAnchorJobOnce(deps);
    s.advance(30 * DAY + MIN);
    await runBitcoinAnchorJobOnce(deps);
    expect(s.row()).toMatchObject({ status: "failed", failure_code: "NO_BITCOIN_ATTESTATION" });
  });

  test("explorer silent for 7 days becomes unverifiable", async () => {
    const s = await completed("btc-job-silent");
    const f = fake({ explorerDown: true });
    const deps = s.deps({ calendars: [f.calendarUrl], explorers: [f.explorer] });
    await runBitcoinAnchorJobOnce(deps);
    f.confirm(900000);
    s.advance(31 * MIN);
    await runBitcoinAnchorJobOnce(deps);
    await runBitcoinAnchorJobOnce(deps);
    expect(s.row().status).toBe("anchored");
    s.advance(7 * DAY + MIN);
    await runBitcoinAnchorJobOnce(deps);
    expect(s.row().status).toBe("unverifiable");
    expect(auditMetadata(s.env, "BITCOIN_ANCHOR_CHECKED")).toEqual([{ result: "unverifiable", explorers: [] }]);
  });

  test("explorers disagree becomes conflict", async () => {
    const s = await completed("btc-job-conflict");
    const f = fake();
    const deps = s.deps({ calendars: [f.calendarUrl], explorers: [f.explorer, f.wrongExplorer] });
    await runBitcoinAnchorJobOnce(deps);
    f.confirm(900000);
    s.advance(31 * MIN);
    await runBitcoinAnchorJobOnce(deps);
    await runBitcoinAnchorJobOnce(deps);
    expect(s.row().status).toBe("conflict");
    expect(JSON.parse(s.row().check_result_json!).detail).toBe("CONFLICT");
  });

  test("unknown pending URL in the proof is never asked", async () => {
    const s = await completed("btc-job-unknown");
    const f = fake();
    const outsider = fake();
    const deps = s.deps({ calendars: [f.calendarUrl] });
    await runBitcoinAnchorJobOnce(deps);
    const file = parseOtsFile(new Uint8Array(s.row().proof_ots!));
    file.timestamp.attestations.push({ kind: "pending", uri: outsider.calendarUrl });
    s.env.db.query("UPDATE bitcoin_anchors SET proof_ots = ?1").run(serializeOtsFile(file));
    for (let i = 0; i < 3; i++) {
      s.advance(7 * HOUR);
      await runBitcoinAnchorJobOnce(deps);
    }
    expect(f.requests.filter((r) => r.startsWith("GET /timestamp/")).length).toBe(3);
    expect(outsider.requests).toEqual([]);
  });

  test("disabled: no traffic at all", async () => {
    const s = await completed("btc-job-disabled");
    const f = fake();
    await s.setEnabled(false);
    expect((await runBitcoinAnchorJobOnce(s.deps({ calendars: [f.calendarUrl], explorers: [f.explorer] }))).processed).toBe(0);
    expect(f.requests).toEqual([]);
    expect(s.row().status).toBe("queued");
  });

  test("re-enabled after the deadline fails without traffic", async () => {
    const s = await completed("btc-job-late");
    const f = fake();
    await s.setEnabled(false);
    s.advance(25 * HOUR);
    await s.setEnabled(true);
    await runBitcoinAnchorJobOnce(s.deps({ calendars: [f.calendarUrl] }));
    expect(s.row()).toMatchObject({ status: "failed", failure_code: "SUBMIT_DEADLINE" });
    expect(f.requests).toEqual([]);
  });

  test("re-enabled within the deadline resumes", async () => {
    const s = await completed("btc-job-resume");
    const f = fake();
    await s.setEnabled(false);
    s.advance(1 * HOUR);
    await s.setEnabled(true);
    await runBitcoinAnchorJobOnce(s.deps({ calendars: [f.calendarUrl] }));
    expect(s.row().status).toBe("pending");
  });

  test("overlapping ticks submit once", async () => {
    const s = await completed("btc-job-overlap");
    const f = fake({ calendarDelayMs: 200 });
    const deps = s.deps({ calendars: [f.calendarUrl] });
    await Promise.all([runBitcoinAnchorJobOnce(deps), runBitcoinAnchorJobOnce(deps)]);
    expect(f.requests.filter((r) => r === "POST /digest")).toHaveLength(1);
    expect(s.row().status).toBe("pending");
  });
});
