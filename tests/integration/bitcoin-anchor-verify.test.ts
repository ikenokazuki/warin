import { afterEach, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { unzipSync } from "fflate";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { sha256Bytes } from "../../src/crypto/hashing.ts";
import { runBitcoinAnchorJobOnce } from "../../src/evidence/bitcoin/job.ts";
import { fetchHeaderAnswers, HeaderCache, type BitcoinNetworkConfig } from "../../src/evidence/bitcoin/network.ts";
import { serializeOtsFile } from "../../src/evidence/bitcoin/ots.ts";
import { claimBitcoinLookup } from "../../src/api/routes/verify.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import {
  callApi,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  sessionFor,
  signAllParties,
  verifyForm,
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

/** Runs the CLI without blocking this process, so the stand-in explorer served from here can answer and count requests. */
async function runCliAsync(args: string[]): Promise<{ status: number; stdout: string }> {
  const proc = Bun.spawn(["bun", "run", "cli/verify.ts", ...args], { cwd: process.cwd(), stdout: "pipe", stderr: "pipe" });
  const stdout = await new Response(proc.stdout).text();
  return { status: await proc.exited, stdout };
}

const verifyApi = (env: TestEnv, parts: Parameters<typeof verifyForm>[0]) => callApi(env.app, "/verify/package", { body: verifyForm(parts) });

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

  test("API accepts the ots part and caps its size", async () => {
    const { env, zipBytes } = await sealed("btc-verify-cap", { enabled: false });
    const big = await verifyApi(env, { package: zipBytes, ots: new Uint8Array(65_537) });
    expect(big.status).toBe(413);
    expect(((await big.json()) as { error: string }).error).toBe("OTS_PROOF_TOO_LARGE");
    const ok = await verifyApi(env, { package: zipBytes, ots: fixtureOts });
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { checks: { bitcoinAnchor: { detail: string } } }).checks.bitcoinAnchor.detail).toBe(
      "ZIP_SHA256_MISMATCH"
    );
  });

  test("lookup on a disabled server makes no request", async () => {
    const f = fake();
    const network = { calendars: [f.calendarUrl], explorers: [f.explorer], timeoutMs: 2000 };
    const { env, zipBytes } = await sealed("btc-verify-disabled", { enabled: false, network });
    const res = await verifyApi(env, { package: zipBytes, ots: fixtureOts, bitcoinLookup: "true" });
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
    const res = await verifyApi(env, { package: zipBytes, ots: proof, bitcoinLookup: "true" });
    expect(res.status).toBe(200);
    const asked = new Set(f.requests.filter((r) => r.startsWith("GET /api/block-height/")));
    expect([...asked].sort()).toEqual(["GET /api/block-height/11", "GET /api/block-height/12", "GET /api/block-height/13"]);
  });

  test("a lookup asked while another runs is skipped, not queued, and leaves the overall status alone", async () => {
    const f = fake();
    const network = { calendars: [f.calendarUrl], explorers: [f.explorer], timeoutMs: 2000 };
    const { env, zipBytes } = await sealed("btc-verify-lookup-busy", { enabled: true, network });
    const digest = sha256Bytes(zipBytes);
    const proof = serializeOtsFile({ digest, timestamp: { msg: digest, attestations: [{ kind: "bitcoin" as const, height: 11 }], ops: [] } });
    const parts = { package: zipBytes, packageSha256: Buffer.from(digest).toString("hex"), ots: proof, bitcoinLookup: "true" };
    const heightRequests = () => f.requests.filter((r) => r.startsWith("GET /api/block-height/"));

    const release = claimBitcoinLookup(); // another request is looking up
    expect(release).not.toBeNull();
    try {
      const res = await verifyApi(env, parts);
      expect(res.status).toBe(200);
      const report = (await res.json()) as { overallStatus: string; checks: { bitcoinAnchor: { status: string; notes: string[] } } };
      expect(report.checks.bitcoinAnchor.notes).toContain("BITCOIN_LOOKUP_BUSY");
      expect(report.checks.bitcoinAnchor.status).toBe("indeterminate");
      expect(report.overallStatus).toBe("valid");
      expect(heightRequests()).toEqual([]);
    } finally {
      release!();
    }

    // Freed again after a lookup that ran.
    expect((await verifyApi(env, parts)).status).toBe(200);
    expect(heightRequests()).toEqual(["GET /api/block-height/11"]);
    const free = claimBitcoinLookup();
    expect(free).not.toBeNull();
    free!();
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

  test("lookup with a proof for another ZIP makes no request", async () => {
    const f = fake();
    const network = { calendars: [f.calendarUrl], explorers: [f.explorer], timeoutMs: 2000 };
    const { env, zipBytes } = await sealed("btc-verify-other-zip", { enabled: true, network });
    const res = await verifyApi(env, { package: zipBytes, ots: fixtureOts, bitcoinLookup: "true" });
    expect(res.status).toBe(200);
    const report = (await res.json()) as { checks: { bitcoinAnchor: { detail: string } } };
    expect(report.checks.bitcoinAnchor.detail).toBe("ZIP_SHA256_MISMATCH");
    expect(f.requests.filter((r) => r.startsWith("GET /api/block-height/"))).toEqual([]);
  });

  test("cli asks no explorer for another ZIP's proof", async () => {
    const f = fake();
    const { zipBytes } = await sealed("btc-verify-cli-other", { enabled: false });
    const dir = mkdtempSync(join(tmpdir(), "btc-cli-other-"));
    try {
      writeFileSync(join(dir, "evidence.zip"), zipBytes);
      writeFileSync(join(dir, "evidence.zip.ots"), fixtureOts);
      const run = await runCliAsync([
        "--package", join(dir, "evidence.zip"), "--ots", join(dir, "evidence.zip.ots"), "--bitcoin-esplora", f.explorer.apiBase, "--json",
      ]);
      const report = JSON.parse(run.stdout) as { checks: { bitcoinAnchor: { detail: string } } };
      expect(report.checks.bitcoinAnchor.detail).toBe("ZIP_SHA256_MISMATCH");
      expect(f.requests.filter((r) => r.startsWith("GET /api/block-height/"))).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("cli prints no ots hint for a directory package", async () => {
    const f = fake();
    const { zipBytes } = await sealed("btc-verify-cli-dir", { enabled: false });
    const digest = sha256Bytes(zipBytes);
    // A proof for this ZIP with a block height: a folder has no ZIP file to run `ots verify -f` on, and without the
    // ZIP's SHA-256 the explorer's answer could not be used.
    const proof = serializeOtsFile({
      digest,
      timestamp: { msg: digest, attestations: [{ kind: "bitcoin" as const, height: 11 }], ops: [] },
    });
    const dir = mkdtempSync(join(tmpdir(), "btc-cli-dir-"));
    try {
      const pkgDir = join(dir, "evidence");
      for (const [name, bytes] of Object.entries(unzipSync(zipBytes))) {
        if (name.endsWith("/")) continue;
        mkdirSync(dirname(join(pkgDir, name)), { recursive: true });
        writeFileSync(join(pkgDir, name), bytes);
      }
      writeFileSync(join(dir, "evidence.zip.ots"), proof);
      const run = await runCliAsync(["--package", pkgDir, "--ots", join(dir, "evidence.zip.ots"), "--bitcoin-esplora", f.explorer.apiBase]);
      expect(run.stdout).toContain("- Bitcoin:");
      expect(run.stdout).not.toContain("ots verify");
      expect(f.requests.filter((r) => r.startsWith("GET /api/block-height/"))).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
