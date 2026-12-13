import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Hex } from "../../src/crypto/hashing.ts";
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

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const suzuki = { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" };

async function sealedTwoPartyZip(env: TestEnv): Promise<{ zipBytes: Uint8Array; files: Record<string, Uint8Array> }> {
  const fc = await createFrozenContract(env, { parties: [sato, suzuki] });
  return loadEvidenceZip(env, await signAllParties(env, fc));
}

describe("Evidence v3: valid only with an anchor from outside the operator's server", () => {
  test("package without an anchor is indeterminate even when every check passes", async () => {
    const env = await createTestEnv("v3-no-anchor");
    try {
      const { zipBytes } = await sealedTwoPartyZip(env);
      const report = await verifyEvidencePackageOffline({ zipBytes }, {});
      expect(report.overallStatus).toBe("indeterminate");
      expect(report.checks.externalAnchor.status).toBe("indeterminate");
      expect(report.packageSha256).toBe(sha256Hex(zipBytes));
      for (const key of ["packageStructure", "documentHash", "finalPdfRendering", "completionCertificate", "auditChain"] as const) {
        expect(report.checks[key].status).toBe("valid");
      }
      expect(report.checks.signerConsents.every((c) => c.status === "valid")).toBe(true);
    } finally {
      env.close();
    }
  });

  test("matching package sha256 makes it valid", async () => {
    const env = await createTestEnv("v3-sha-match");
    try {
      const { zipBytes } = await sealedTwoPartyZip(env);
      const report = await verifyEvidencePackageOffline({ zipBytes }, { packageSha256: sha256Hex(zipBytes) });
      expect(report.checks.externalAnchor.status).toBe("valid");
      expect(report.overallStatus).toBe("valid");
    } finally {
      env.close();
    }
  });

  test("mismatching package sha256 is invalid", async () => {
    const env = await createTestEnv("v3-sha-mismatch");
    try {
      const { zipBytes } = await sealedTwoPartyZip(env);
      const report = await verifyEvidencePackageOffline({ zipBytes }, { packageSha256: "0".repeat(64) });
      expect(report.checks.externalAnchor.status).toBe("invalid");
      expect(report.overallStatus).toBe("invalid");
    } finally {
      env.close();
    }
  });

  test("all signer fingerprints make it valid, one of two is indeterminate", async () => {
    const env = await createTestEnv("v3-fingerprints");
    try {
      const { zipBytes } = await sealedTwoPartyZip(env);
      const fps = (await verifyEvidencePackageOffline({ zipBytes }, {})).checks.signerConsents.map(
        (c) => c.signerKeyFingerprint
      );
      expect(fps).toHaveLength(2);
      const both = await verifyEvidencePackageOffline({ zipBytes }, { trustedSignerKeyFingerprints: fps });
      expect(both.checks.externalAnchor.status).toBe("valid");
      expect(both.overallStatus).toBe("valid");
      const one = await verifyEvidencePackageOffline({ zipBytes }, { trustedSignerKeyFingerprints: [fps[0]!] });
      expect(one.checks.externalAnchor.status).toBe("indeterminate");
      expect(one.overallStatus).toBe("indeterminate");
    } finally {
      env.close();
    }
  });

  test("zip has no operator key or attestation files", async () => {
    const env = await createTestEnv("v3-zip-files");
    try {
      const { files } = await sealedTwoPartyZip(env);
      const names = Object.keys(files);
      expect(names).not.toContain("evidence.mldsa.sig");
      expect(names).not.toContain("evidence-public-key.bin");
      expect(names.some((n) => n.startsWith("signer-certificates/"))).toBe(false);
      expect(names.some((n) => n.startsWith("stage-attestations/"))).toBe(false);
    } finally {
      env.close();
    }
  });

  test("removed endpoints are gone", async () => {
    const env = await createTestEnv("v3-removed-endpoints");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      expect((await callApi(env.app, "/keys/rotate", { session, body: {} })).status).toBe(404);
      expect((await callApi(env.app, "/audit/checkpoint", { session, body: {} })).status).toBe(404);
      expect((await callApi(env.app, `/contracts/${fc.contractId}/evidence/verify`, { session })).status).toBe(404);
    } finally {
      env.close();
    }
  });

  test("cli exits valid with --package-sha256", async () => {
    const env = await createTestEnv("v3-cli");
    const dir = mkdtempSync(join(tmpdir(), "v3-cli-"));
    try {
      const { zipBytes } = await sealedTwoPartyZip(env);
      const zipPath = join(dir, "evidence.zip");
      writeFileSync(zipPath, zipBytes);
      const run = spawnSync(
        "bun",
        ["run", "cli/verify.ts", "--package", zipPath, "--package-sha256", sha256Hex(zipBytes), "--json"],
        { cwd: process.cwd(), encoding: "utf8" }
      );
      expect(run.status).toBe(0);
      expect((JSON.parse(run.stdout) as { overallStatus: string }).overallStatus).toBe("valid");
    } finally {
      rmSync(dir, { recursive: true, force: true });
      env.close();
    }
  });
});
