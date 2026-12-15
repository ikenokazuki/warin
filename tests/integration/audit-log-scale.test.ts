import { describe, expect, test } from "bun:test";
import { heapStats } from "bun:jsc";
import { appendAuditEvent } from "../../src/evidence/audit-chain.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import {
  addFrozenContract,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  registerSignerPasskey,
  sealedPackageId,
  type FrozenContract,
  type TestEnv,
} from "../helpers/app-fixture.ts";

const EVENTS = 50_000;
/** One redacted line of the old package format (one per record); a loaded record weighs more. */
const REDACTED_LINE_BYTES = 198;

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

/**
 * Signs the contract; the last consent seals it. Returns how far the live heap rose above its level before
 * that consent, sampled each time the code touches the audit log.
 */
async function sealAndMeasureHeap(env: TestEnv, fc: FrozenContract): Promise<number> {
  const auths = [];
  for (const s of fc.signers) auths.push(await registerSignerPasskey(env, s.inviteToken));
  for (const [i, s] of fc.signers.slice(0, -1).entries()) await confirmIntentWithPasskey(env, s.inviteToken, auths[i]!);
  const query = env.db.query.bind(env.db);
  const base = liveHeap();
  let peak = base;
  env.db.query = ((sql: string) => {
    if (sql.includes("audit_events")) peak = Math.max(peak, liveHeap());
    return query(sql);
  }) as typeof env.db.query;
  try {
    const last = fc.signers.at(-1)!;
    await confirmIntentWithPasskey(env, last.inviteToken, auths.at(-1)!);
  } finally {
    env.db.query = query;
  }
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
});
