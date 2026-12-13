import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Bytes } from "../../src/crypto/hashing.ts";
import { runBitcoinAnchorJobOnce } from "../../src/evidence/bitcoin/job.ts";
import { fetchHeaderAnswers, HeaderCache, type BitcoinNetworkConfig } from "../../src/evidence/bitcoin/network.ts";
import { serializeOtsFile } from "../../src/evidence/bitcoin/ots.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import {
  callApi,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  sessionFor,
  signAllParties,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { startFakeBitcoin, type FakeBitcoin } from "../helpers/fake-bitcoin.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const fixtureOts = new Uint8Array(readFileSync(join(import.meta.dir, "../fixtures/ots/complete.ots")));
const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()!();
});

function fake(): FakeBitcoin {
  const f = startFakeBitcoin();
  cleanups.push(() => f.stop());
  return f;
}

/** A completed contract (feature on or off) and its sealed ZIP; with a network, the app is pointed at it. */
async function sealed(prefix: string, opts: { enabled: boolean; network?: BitcoinNetworkConfig }) {
  const env: TestEnv = await createTestEnv(prefix, opts.network ? { bitcoinNetwork: opts.network } : {});
  cleanups.push(() => env.close());
  const fc = await createFrozenContract(env, { parties: [sato] });
  const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
  if (opts.enabled) {
    const res = await callApi(env.app, "/settings/bitcoin-anchor", { method: "PUT", session, body: { enabled: true, consented: true } });
    expect(res.status).toBe(200);
  }
  const pkgId = await signAllParties(env, fc);
  return { env, fc, zipBytes: loadEvidenceZip(env, pkgId).zipBytes };
}

const verifyApi = (env: TestEnv, body: Record<string, unknown>) => callApi(env.app, "/verify/package", { body });
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");

describe("Bitcoin anchor in verification", () => {
  test("report has bitcoinAnchor NOT_PROVIDED and the overall status is unchanged", async () => {
    const { zipBytes } = await sealed("btc-verify-none", { enabled: false });
    const report = await verifyEvidencePackageOffline({ zipBytes });
    expect(report.checks.bitcoinAnchor.detail).toBe("NOT_PROVIDED");
    expect(report.overallStatus).toBe("indeterminate");
    expect(report.unverifiedItems.some((u) => /bitcoin/i.test(u))).toBe(false);
  });

  test("a proof for another ZIP makes the package invalid", async () => {
    const { zipBytes } = await sealed("btc-verify-other", { enabled: false });
    const report = await verifyEvidencePackageOffline({ zipBytes }, {}, { otsProof: fixtureOts });
    expect(report.checks.bitcoinAnchor).toMatchObject({ status: "invalid", detail: "ZIP_SHA256_MISMATCH" });
    expect(report.overallStatus).toBe("invalid");
  });

  test("a matching proof with headers is valid and does not change an indeterminate overall", async () => {
    const f = fake();
    const network = { calendars: [f.calendarUrl], explorers: [f.explorer], timeoutMs: 2000 };
    const { env, zipBytes } = await sealed("btc-verify-valid", { enabled: true, network });
    const clock = { now: new Date() };
    const deps = { db: env.db, network, now: () => clock.now, headerCache: new HeaderCache() };
    await runBitcoinAnchorJobOnce(deps);
    f.confirm(900000);
    clock.now = new Date(clock.now.getTime() + 31 * 60 * 1000);
    await runBitcoinAnchorJobOnce(deps);
    const proof = new Uint8Array((env.db.query("SELECT proof_ots FROM bitcoin_anchors").get() as { proof_ots: Uint8Array }).proof_ots);
    const headerAnswers = await fetchHeaderAnswers([900000], [f.explorer], { timeoutMs: 2000 });
    const report = await verifyEvidencePackageOffline({ zipBytes }, {}, { otsProof: proof, headerAnswers });
    expect(report.checks.bitcoinAnchor).toMatchObject({ status: "valid", detail: "MATCHED" });
    expect(report.overallStatus).toBe("indeterminate");
  });

  test("API accepts otsProofBase64 and caps its size", async () => {
    const { env, zipBytes } = await sealed("btc-verify-cap", { enabled: false });
    const big = await verifyApi(env, { packageZipBase64: b64(zipBytes), otsProofBase64: b64(new Uint8Array(65_537)) });
    expect(big.status).toBe(413);
    expect(((await big.json()) as { error: string }).error).toBe("OTS_PROOF_TOO_LARGE");
    const ok = await verifyApi(env, { packageZipBase64: b64(zipBytes), otsProofBase64: b64(fixtureOts) });
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { checks: { bitcoinAnchor: { detail: string } } }).checks.bitcoinAnchor.detail).toBe(
      "ZIP_SHA256_MISMATCH"
    );
  });

  test("lookup on a disabled server makes no request", async () => {
    const f = fake();
    const network = { calendars: [f.calendarUrl], explorers: [f.explorer], timeoutMs: 2000 };
    const { env, zipBytes } = await sealed("btc-verify-disabled", { enabled: false, network });
    const res = await verifyApi(env, { packageZipBase64: b64(zipBytes), otsProofBase64: b64(fixtureOts), bitcoinLookup: true });
    expect(res.status).toBe(200);
    const report = (await res.json()) as { checks: { bitcoinAnchor: { notes: string[] } } };
    expect(report.checks.bitcoinAnchor.notes).toContain("BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER");
    expect(f.requests).toEqual([]);
  });

  test("lookup on an enabled server asks at most three heights", async () => {
    const f = fake();
    const network = { calendars: [f.calendarUrl], explorers: [f.explorer], timeoutMs: 2000 };
    const { env, zipBytes } = await sealed("btc-verify-three", { enabled: true, network });
    const digest = sha256Bytes(zipBytes);
    const proof = serializeOtsFile({
      digest,
      timestamp: {
        msg: digest,
        attestations: [11, 12, 13, 14, 15].map((height) => ({ kind: "bitcoin" as const, height })),
        ops: [],
      },
    });
    const res = await verifyApi(env, { packageZipBase64: b64(zipBytes), otsProofBase64: b64(proof), bitcoinLookup: true });
    expect(res.status).toBe(200);
    const asked = new Set(f.requests.filter((r) => r.startsWith("GET /api/block-height/")));
    expect([...asked].sort()).toEqual(["GET /api/block-height/11", "GET /api/block-height/12", "GET /api/block-height/13"]);
  });

  test("cli reads --ots without any network", async () => {
    const { zipBytes } = await sealed("btc-verify-cli", { enabled: false });
    const dir = mkdtempSync(join(tmpdir(), "btc-cli-"));
    try {
      writeFileSync(join(dir, "evidence.zip"), zipBytes);
      writeFileSync(join(dir, "evidence.zip.ots"), fixtureOts);
      const run = spawnSync(
        "bun",
        ["run", "cli/verify.ts", "--package", join(dir, "evidence.zip"), "--ots", join(dir, "evidence.zip.ots"), "--json"],
        { cwd: process.cwd(), encoding: "utf8" }
      );
      expect(run.status).toBe(1);
      const report = JSON.parse(run.stdout) as { checks: { bitcoinAnchor: { lowestHeight: number; detail: string } } };
      expect(report.checks.bitcoinAnchor.lowestHeight).toBe(979994);
      expect(report.checks.bitcoinAnchor.detail).toBe("ZIP_SHA256_MISMATCH");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
