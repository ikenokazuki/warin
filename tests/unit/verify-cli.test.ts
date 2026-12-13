import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function runCli(args: string[]) {
  return spawnSync("bun", ["run", "cli/verify.ts", "--package", "/nonexistent/evidence.zip", ...args], {
    cwd: process.cwd(),
    encoding: "utf8",
  });
}

describe("verifier CLI fingerprint arguments", () => {
  test("a signer fingerprint that is not 64 hex characters is refused", () => {
    const run = runCli(["--signer-fingerprint", "0123456789abcdef"]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain("0123456789abcdef");
    expect(run.stderr).toContain("64");
  });

  test("a malformed fingerprint in the trust bundle is refused", () => {
    const dir = mkdtempSync(join(tmpdir(), "verify-cli-"));
    try {
      const bundle = join(dir, "trust.json");
      writeFileSync(bundle, JSON.stringify({ trustedSignerKeyFingerprints: ["not-a-hash"] }));
      const run = runCli(["--trust-bundle", bundle]);
      expect(run.status).toBe(2);
      expect(run.stderr).toContain("not-a-hash");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("--bitcoin-check without --ots is refused", () => {
    const run = runCli(["--bitcoin-check"]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain("--ots");
  });

  test("--bitcoin-esplora accepts only http and https", () => {
    const run = runCli(["--ots", "/nonexistent/evidence.zip.ots", "--bitcoin-esplora", "ftp://x"]);
    expect(run.status).toBe(2);
    expect(run.stderr).toContain("ftp://x");
  });
});
