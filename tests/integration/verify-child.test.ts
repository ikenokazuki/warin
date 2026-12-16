import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { DEFAULT_VERIFY_CHILD_LIMITS, runInChild, verifyPackageInChild, type ChildLimits } from "../../src/evidence/verify-child.ts";
import { verifyEvidencePackageOffline, type EvidenceVerificationReport } from "../../src/evidence/verifier.ts";
import { callApi, createFrozenContract, createTestEnv, loadEvidenceZip, signAllParties, verifyForm, type TestEnv } from "../helpers/app-fixture.ts";
import { pdfLibBombZip } from "../helpers/pdf-lib-bomb.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const suzuki = { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" };

async function sealedTwoPartyZip(env: TestEnv): Promise<Uint8Array> {
  return loadEvidenceZip(env, await signAllParties(env, await createFrozenContract(env, { parties: [sato, suzuki] }))).zipBytes;
}

async function verifyThroughApi(env: TestEnv, zipBytes: Uint8Array) {
  const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: zipBytes, packageSha256: sha256Hex(zipBytes) }) });
  return { status: res.status, body: (await res.json()) as EvidenceVerificationReport };
}

const unchecked = (body: EvidenceVerificationReport) => {
  expect(body.overallStatus).toBe("indeterminate");
  expect(body.checks.packageStructure.status).toBe("indeterminate");
  expect(body.checks.packageStructure.detail).toStartWith("VERIFY_RESOURCE_LIMIT");
  expect(body.checks.packageStructure.detail).toEndWith("verify it with the command-line verifier (cli/verify.ts), which has no such cap");
};

const rssMiB = () => process.memoryUsage().rss / 1024 / 1024;

describe("an uploaded package is verified in a disposable child process", () => {
  test("a genuine package gives the same report through the child as in process", async () => {
    const env = await createTestEnv("child-same");
    try {
      const zipBytes = await sealedTwoPartyZip(env);
      const args: Parameters<typeof verifyEvidencePackageOffline> = [{ zipBytes }, { packageSha256: sha256Hex(zipBytes) }, {}, {}, { capInflatedSize: true }];
      const { verifiedAt: _a, ...inProcess } = await verifyEvidencePackageOffline(...args);
      const { verifiedAt: _b, ...inChild } = await verifyPackageInChild(args);
      expect(inChild).toEqual(inProcess);
      expect(inChild.overallStatus).toBe("valid");
    } finally {
      env.close();
    }
  }, 60_000);

  test("over the memory limit, or over the time limit, is unchecked, and the next request is verified", async () => {
    const limits: ChildLimits = { ...DEFAULT_VERIFY_CHILD_LIMITS };
    const env = await createTestEnv("child-limits", { verifyLimits: limits });
    try {
      const zipBytes = await sealedTwoPartyZip(env);
      limits.memoryBytes = 1024 * 1024; // smaller than any bun process
      const overMemory = await verifyThroughApi(env, zipBytes);
      expect(overMemory.status).toBe(200);
      unchecked(overMemory.body);

      limits.memoryBytes = DEFAULT_VERIFY_CHILD_LIMITS.memoryBytes;
      limits.timeMs = 1;
      const overTime = await verifyThroughApi(env, zipBytes);
      expect(overTime.status).toBe(200);
      unchecked(overTime.body);

      limits.timeMs = DEFAULT_VERIFY_CHILD_LIMITS.timeMs;
      const next = await verifyThroughApi(env, zipBytes);
      expect(next.status).toBe(200);
      expect(next.body.overallStatus).toBe("valid");
    } finally {
      env.close();
    }
  }, 60_000);

  test("a ZIP of about 17 KiB that makes pdf-lib inflate 1 GiB is unchecked, and the server's memory stays put", async () => {
    const env = await createTestEnv("child-bomb");
    try {
      const bomb = pdfLibBombZip();
      expect(bomb.length).toBeLessThan(32 * 1024);
      Bun.gc(true);
      const before = rssMiB();
      const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: bomb }) });
      expect(res.status).toBe(200);
      unchecked((await res.json()) as EvidenceVerificationReport);
      Bun.gc(true);
      expect(rssMiB() - before).toBeLessThan(64);
    } finally {
      env.close();
    }
  }, 120_000);

  test("an error the verifier throws still fails the request, through the child", async () => {
    const env = await createTestEnv("child-throws");
    try {
      const zipBytes = await sealedTwoPartyZip(env);
      // A registered custom root that is not a PEM certificate: the server's input, not the package's.
      env.db.query("INSERT INTO tsa_custom_roots (pem, registered_at) VALUES ('not a certificate', ?1)").run(new Date().toISOString());
      const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: zipBytes }) });
      expect(res.status).toBe(500);
      const thrown = await verifyPackageInChild([{ zipBytes }, { trustedTsaRootPems: ["not a certificate"] }, {}, {}, { capInflatedSize: true }]).then(
        () => "",
        (err: Error) => err.message
      );
      expect(thrown).toStartWith("TRUSTED_TSA_ROOT_UNREADABLE");
    } finally {
      env.close();
    }
  }, 60_000);

  test("the child does not see the server's environment", async () => {
    process.env.WARIN_CHILD_ENV_PROBE = "a value only the parent has";
    try {
      const names = (await runInChild(join(import.meta.dir, "../fixtures/child-env.ts"), null, DEFAULT_VERIFY_CHILD_LIMITS)) as string[];
      expect(names).not.toContain("WARIN_CHILD_ENV_PROBE");
      expect(names).not.toContain("DATA_MWK_FILE");
    } finally {
      delete process.env.WARIN_CHILD_ENV_PROBE;
    }
  });
});
