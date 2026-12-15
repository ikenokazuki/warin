import { describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { renewedContracts } from "../helpers/renewal-fixture.ts";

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

describe("verifier CLI evidence record and renewed PDF", () => {
  test("--ers and --pdf are read and checked", async () => {
    const r = await renewedContracts("verify-cli-ers");
    const dir = mkdtempSync(join(tmpdir(), "verify-cli-ers-"));
    try {
      const write = (name: string, bytes: Uint8Array | string) => {
        writeFileSync(join(dir, name), bytes);
        return join(dir, name);
      };
      const zip = write("evidence.zip", r.a.zipBytes);
      const trust = write("trust.json", JSON.stringify({ trustedTsaRootPem: r.tsaRootPem }));
      const ers = write("evidence.zip.ers", r.a.ers);
      const pdf = write("final.pdf", r.a.pdf);
      const run = (args: string[]) =>
        spawnSync("bun", ["run", "cli/verify.ts", "--package", zip, "--package-sha256", sha256Hex(r.a.zipBytes), "--trust-bundle", trust, ...args], {
          cwd: process.cwd(),
          encoding: "utf8",
        });

      const json = run(["--ers", ers, "--pdf", pdf, "--json"]);
      expect(json.status).toBe(0);
      const report = JSON.parse(json.stdout) as { checks: { evidenceRecord: { status: string; chain: unknown[] }; pdfPrefix: { status: string } } };
      expect(report.checks.evidenceRecord.status).toBe("valid");
      expect(report.checks.evidenceRecord.chain).toHaveLength(1);
      expect(report.checks.pdfPrefix.status).toBe("valid");

      const text = run(["--ers", ers, "--pdf", pdf]);
      expect(text.status).toBe(0);
      expect(text.stdout).toContain("取り直しの記録: 有効（1 回、最後は ");
      expect(text.stdout).toContain("（日本時間）、認定でない TSA）");
      expect(text.stdout).toContain("PDF: 締結時の完成 PDF の後ろに追記したもの（先頭が一致）");
      expect(text.stdout).toContain("TSA at seal:  認定でない TSA");

      // Without the ZIP SHA-256 nothing covers the manifest's claim: only the verifier's own judgement is printed.
      const unanchored = spawnSync("bun", ["run", "cli/verify.ts", "--package", zip, "--trust-bundle", trust], { cwd: process.cwd(), encoding: "utf8" });
      expect(unanchored.stdout).toContain("Overall Status: INDETERMINATE");
      expect(unanchored.stdout).not.toContain("TSA at seal");
      expect(unanchored.stdout).toContain("TSA now:      認定でない TSA");

      // The documented array form of trust.json works the same.
      const array = write("trust-array.json", JSON.stringify({ trustedTsaRootPems: [r.tsaRootPem] }));
      const viaArray = spawnSync("bun", ["run", "cli/verify.ts", "--package", zip, "--package-sha256", sha256Hex(r.a.zipBytes), "--trust-bundle", array], {
        cwd: process.cwd(),
        encoding: "utf8",
      });
      expect(viaArray.stdout).toContain("Overall Status: VALID");
      expect(viaArray.stdout).toContain("- TSA Token:    valid");

      const other = run(["--ers", write("other.ers", r.b.ers), "--pdf", write("other.pdf", r.b.pdf)]);
      expect(other.status).toBe(1);
      expect(other.stdout).toContain("ZIP_HASH_MISMATCH");
      expect(other.stdout).toContain("PDF_PREFIX_MISMATCH");
    } finally {
      rmSync(dir, { recursive: true, force: true });
      r.env.close();
    }
  });
});
