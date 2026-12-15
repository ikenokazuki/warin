import { describe, expect, test } from "bun:test";
import { heapStats } from "bun:jsc";
import { appendAuditEvent } from "../../src/evidence/audit-chain.ts";
import { sealEvidencePackage } from "../../src/evidence/package.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import {
  addFrozenContract,
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  registerSignerPasskey,
  sealedPackageId,
  sessionFor,
  type FrozenContract,
  type TestEnv,
} from "../helpers/app-fixture.ts";

const EVENTS = 50_000;
/** One redacted line of the old package format (one per record); a loaded record weighs more. */
const REDACTED_LINE_BYTES = 198;

/** What a host root could do: lift the append-only triggers and change one record's hash. */
function breakChainAt(env: TestEnv, sequence: number): void {
  const triggers = env.db
    .query("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_events'")
    .all() as Array<{ name: string }>;
  for (const { name } of triggers) env.db.run(`DROP TRIGGER ${name}`);
  env.db.query("UPDATE audit_events SET event_hash = ?1 WHERE sequence = ?2").run("f".repeat(64), sequence);
}

/** Appends n organization-wide records (logins) in one transaction, chained like any other record. */
function appendLogins(env: TestEnv, tenantId: string, n: number): void {
  env.db.transaction(() => {
    for (let i = 0; i < n; i++) {
      appendAuditEvent(env.db, { tenantId, actorId: null, actorRole: "owner", eventType: "USER_LOGIN", objectType: "session", objectId: `s${i}` });
    }
  })();
}

/** Live heap after a full GC (process.memoryUsage().heapUsed keeps freed memory and is too noisy). */
function liveHeap(): number {
  Bun.gc(true);
  return heapStats().heapSize;
}

/** Rows of an iterate() between two samples. */
const SAMPLE_EVERY_ROWS = 5_000;

/**
 * Signs the contract; the last consent seals it. Returns how far the live heap rose above its level before
 * that consent. It is sampled whenever the code reads the audit log through db.query or db.prepare: when the
 * statement is made, after all/get/values return (their result is still held), and every SAMPLE_EVERY_ROWS
 * rows of iterate (rows a reader collects are still held).
 */
async function sealAndMeasureHeap(env: TestEnv, fc: FrozenContract): Promise<number> {
  const auths = [];
  for (const s of fc.signers) auths.push(await registerSignerPasskey(env, s.inviteToken));
  for (const [i, s] of fc.signers.slice(0, -1).entries()) await confirmIntentWithPasskey(env, s.inviteToken, auths[i]!);
  const { query, prepare } = env.db;
  const base = liveHeap();
  let peak = base;
  let samples = 0;
  const sample = () => {
    samples += 1;
    peak = Math.max(peak, liveHeap());
  };
  const watched = <T extends object>(st: T): T =>
    new Proxy(st, {
      get(target, key) {
        const value = Reflect.get(target, key, target) as unknown;
        if (typeof value !== "function") return value;
        if (key === "all" || key === "get" || key === "values") {
          return (...args: unknown[]) => {
            const result = value.apply(target, args) as unknown;
            sample();
            return result;
          };
        }
        if (key === "iterate") {
          return function* (...args: unknown[]) {
            let n = 0;
            for (const row of value.apply(target, args) as Iterable<unknown>) {
              if (++n % SAMPLE_EVERY_ROWS === 0) sample();
              yield row;
            }
          };
        }
        return value.bind(target);
      },
    });
  const watch = <F extends (sql: string, ...rest: never[]) => object>(make: F): F =>
    ((sql: string, ...rest: never[]) => {
      const st = make.call(env.db, sql, ...rest);
      if (!sql.includes("audit_events")) return st;
      sample();
      return watched(st);
    }) as F;
  env.db.query = watch(query);
  env.db.prepare = watch(prepare);
  try {
    const last = fc.signers.at(-1)!;
    await confirmIntentWithPasskey(env, last.inviteToken, auths.at(-1)!);
  } finally {
    env.db.query = query;
    env.db.prepare = prepare;
  }
  expect(samples).toBeGreaterThan(0);
  return peak - base;
}

describe("Audit log at scale", () => {
  test("seals a contract in a tenant with 50,000 audit events without loading the log", async () => {
    const env = await createTestEnv("audit-log-50k");
    try {
      const first = await createFrozenContract(env, {
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      const more = { tenantId: first.tenantId, ownerUserId: first.ownerUserId };
      const a = await addFrozenContract(env, { ...more, parties: [{ displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" }] });
      const b = await addFrozenContract(env, { ...more, parties: [{ displayName: "高橋 次郎", organizationName: "取引先株式会社", email: "takahashi@example.jp" }] });
      // The first seal loads what every seal needs once (fonts, modules); then a seal over a small log.
      await sealAndMeasureHeap(env, first);
      const small = await sealAndMeasureHeap(env, a);
      appendLogins(env, first.tenantId, EVENTS);
      const large = await sealAndMeasureHeap(env, b);
      console.log(`heap growth while sealing: small log ${(small / 1048576).toFixed(1)} MiB, +${EVENTS} events ${(large / 1048576).toFixed(1)} MiB`);

      const { zipBytes } = loadEvidenceZip(env, sealedPackageId(env, b.contractId));
      const report = await verifyEvidencePackageOffline({ zipBytes }, {});
      expect(report.checks.auditChain.status).toBe("valid");
      expect(report.checks.auditChain.eventCount).toBeGreaterThan(EVENTS);
      // Half of what the 50,000 records weigh even in their smallest form (4.7 MiB); loading them costs far more.
      expect(large - small).toBeLessThan((EVENTS * REDACTED_LINE_BYTES) / 2);
    } finally {
      env.close();
    }
  }, 120_000);

  test("GET /audit/events returns pages newest first and continues with beforeSequence", async () => {
    const env = await createTestEnv("audit-log-pages");
    try {
      const fc = await createFrozenContract(env, {
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      appendLogins(env, fc.tenantId, 450);
      const total = (env.db.query("SELECT COUNT(*) AS n FROM audit_events").get() as { n: number }).n;
      type Page = { chainStatus: { valid: boolean; checkedCount: number }; events: Array<{ sequence: number }>; hasMore: boolean };
      const get = (q: string) => callApi(env.app, `/audit/events${q}`, { session });
      const down = (from: number, to: number) => Array.from({ length: from - to + 1 }, (_, i) => from - i);

      const first = (await (await get("")).json()) as Page;
      expect(first.chainStatus).toMatchObject({ valid: true, checkedCount: total });
      expect(first.events.map((e) => e.sequence)).toEqual(down(total, total - 199));
      expect(first.hasMore).toBe(true);

      const next = (await (await get(`?beforeSequence=${total - 199}&limit=100`)).json()) as Page;
      expect(next.events.map((e) => e.sequence)).toEqual(down(total - 200, total - 299));
      expect(next.hasMore).toBe(true);

      const rest = (await (await get(`?beforeSequence=${total - 299}&limit=1000`)).json()) as Page;
      expect(rest.events.map((e) => e.sequence)).toEqual(down(total - 300, 1));
      expect(rest.hasMore).toBe(false);

      expect((await get("?limit=1001")).status).toBe(400);
      expect((await get("?limit=0")).status).toBe(400);
      expect((await get("?beforeSequence=abc")).status).toBe(400);
    } finally {
      env.close();
    }
  });

  test("a broken chain is reported on every read, and does not jam the next one", async () => {
    const env = await createTestEnv("audit-log-broken");
    try {
      const fc = await createFrozenContract(env, {
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      // The first seal fails when it writes the ZIP, so the contract waits for a retried seal.
      const store = env.deps.blobStore;
      const put = store.putBlob.bind(store);
      store.putBlob = (...args: Parameters<typeof put>) => {
        if (args[1].contentType === "application/zip") throw new Error("DISK_FULL");
        return put(...args);
      };
      const auth = await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      expect((await confirmIntentWithPasskey(env, fc.signers[0]!.inviteToken, auth)).confirmed.finalizeError).toBe("FINALIZE_FAILED");
      store.putBlob = put;

      breakChainAt(env, 3);
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      // A long-running server keeps the log's statement in Bun's query cache; the test's cache is full, so empty it.
      env.db.clearQueryCache();
      for (const _ of [1, 2]) {
        const res = await callApi(env.app, "/audit/events", { session });
        expect(res.status).toBe(200);
        expect(((await res.json()) as { chainStatus: { valid: boolean; error: string } }).chainStatus).toMatchObject({
          valid: false,
          error: "EVENT_HASH_MISMATCH at sequence=3",
        });
      }
      const seal = () =>
        sealEvidencePackage(env.db, env.deps.blobStore, { contractId: fc.contractId, actorUserId: fc.ownerUserId, actorRole: "owner", tsa: env.deps.tsa }).then(
          () => "sealed",
          (err: unknown) => (err instanceof Error ? err.message : String(err))
        );
      env.db.clearQueryCache();
      expect(await seal()).toStartWith("AUDIT_CHAIN_BROKEN_BEFORE_SEAL");
      expect(await seal()).toStartWith("AUDIT_CHAIN_BROKEN_BEFORE_SEAL");
      expect((await callApi(env.app, "/audit/events", { session })).status).toBe(200);
    } finally {
      env.close();
    }
  });
});
