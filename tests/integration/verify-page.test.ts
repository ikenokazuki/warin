import { describe, expect, spyOn, test } from "bun:test";
import { unzipSync, zipSync } from "fflate";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { createAdminTestRequest, recordAdminTestResult, setEmailConfirmEnabled, setReceiveDomain } from "../../src/email/store.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import type { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import { runPageVerification, type PageVerifyInput } from "../../web/src/verify/run.ts";
import { callApi, createFrozenContract, createTestEnv, loadEvidenceZip, NO_DNS_MAIL, signAllParties, type TestEnv } from "../helpers/app-fixture.ts";
import { asOwner, verifyAsPage } from "../helpers/page-verify.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const sealedZip = async (env: TestEnv) => loadEvidenceZip(env, await signAllParties(env, await createFrozenContract(env, { parties: [sato] }))).zipBytes;
const noLookup = () => Promise.reject(new Error("no lookup expected"));

describe("what the verify page asks the server", () => {
  test("the routes need a login, and the one that took packages is gone", async () => {
    const env = await createTestEnv("verify-page-login");
    try {
      expect((await callApi(env.app, "/verify/settings")).status).toBe(401);
      expect((await callApi(env.app, "/verify/bitcoin-headers", { body: { heights: [1] } })).status).toBe(401);
      expect((await callApi(env.app, "/verify/dkim-keys", { body: { names: ["s._domainkey.example.jp"] } })).status).toBe(401);
      expect((await callApi(env.app, "/verify/package", { body: {} })).status).toBe(404);
    } finally {
      env.close();
    }
  });

  test("dkim-keys looks up DKIM key names only, at most 16, and nothing while the feature is off", async () => {
    const asked: string[] = [];
    const env = await createTestEnv("verify-page-dkim", { mail: { ...NO_DNS_MAIL, resolveTxt: async (name) => (asked.push(name), ["v=DKIM1; p=AAAA"]) } });
    try {
      const { tenantId } = await createFrozenContract(env, { parties: [sato] });
      const name = "sel._domainkey.example.jp";
      expect(await asOwner(env, "/verify/dkim-keys", { names: [name] })).toEqual({ answers: null });
      setReceiveDomain(env.db, "confirm.example.jp", new Date());
      const t = createAdminTestRequest(env.db, { tenantId, now: new Date() });
      recordAdminTestResult(env.db, t.id, { from: "x@example.jp", nameClass: "domain", dkimDomain: "example.jp", entrance: "https", receivedAt: new Date().toISOString() }, new Date());
      setEmailConfirmEnabled(env.db, true, new Date());
      for (const bad of ["example.jp", "_domainkey.example.jp", "sel._domainkey.localhost", "sel._domainkey.example.jp.", "a b._domainkey.example.jp"]) {
        await expect(asOwner(env, "/verify/dkim-keys", { names: [bad] })).rejects.toThrow("HTTP 400");
      }
      await expect(asOwner(env, "/verify/dkim-keys", { names: Array(17).fill(name) })).rejects.toThrow("HTTP 400");
      expect(asked).toEqual([]);
      expect(await asOwner(env, "/verify/dkim-keys", { names: [name] })).toEqual({ answers: [{ name, records: ["v=DKIM1; p=AAAA"] }] });
      expect(asked).toEqual([name]);
    } finally {
      env.close();
    }
  });
});

describe("what a browser cannot do is unchecked, not invalid", () => {
  const input = (zipBytes: Uint8Array): PageVerifyInput => ({ settings: { trustedTsaRootPems: [], accreditedList: { listDate: "2000-01-01", sourceUrl: "", services: [] } }, zipBytes });

  test("a verifier that ran out of memory is unchecked, not invalid", async () => {
    for (const thrown of [new RangeError("Array buffer allocation failed"), new RangeError("Out of memory"), "out of memory"]) {
      const report = await runPageVerification(input(new Uint8Array(1)), noLookup, async () => {
        throw thrown;
      });
      expect(report.overallStatus).toBe("indeterminate");
      expect(report.checks.packageStructure.detail).toStartWith("VERIFY_RESOURCE_LIMIT");
      expect(report.checks.packageStructure.detail).toContain("cli/verify.ts");
    }
  });

  test("a package whose own text says so is still invalid", async () => {
    const env = await createTestEnv("verify-page-memory-words");
    try {
      const files = unzipSync(await sealedZip(env));
      const manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      manifest.signers[0]!.signer_id = "x out of memory";
      const report = await verifyAsPage(env, { zipBytes: zipSync({ ...files, "evidence.cbor": encodeCanonicalCbor(manifest) }) });
      expect(report.checks.finalPdfRendering).toMatchObject({ status: "invalid", detail: expect.stringContaining("out of memory") });
      expect(report.overallStatus).toBe("invalid");
    } finally {
      env.close();
    }
  });

  test("a browser without Ed25519 says so before it reads the package", async () => {
    const generateKey = spyOn(crypto.subtle, "generateKey").mockRejectedValue(new Error("Unrecognized name."));
    try {
      const report = await runPageVerification(input(new Uint8Array(1)), noLookup);
      expect(report.overallStatus).toBe("indeterminate");
      expect(report.checks.packageStructure.detail).toStartWith("VERIFY_BROWSER_UNSUPPORTED");
    } finally {
      generateKey.mockRestore();
    }
  });

  test("an error of the verifier's own is not a verdict", async () => {
    const broken = (async () => {
      throw new Error("TRUSTED_TSA_ROOT_UNREADABLE: x");
    }) as typeof verifyEvidencePackageOffline;
    await expect(runPageVerification(input(new Uint8Array(1)), noLookup, broken)).rejects.toThrow("TRUSTED_TSA_ROOT_UNREADABLE");
  });
});
