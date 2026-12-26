import { afterAll, beforeAll, describe, expect, spyOn, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { unzipSync, zipSync } from "fflate";
import { updateSignerOwnStampFields } from "../../src/contracts/workflow.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Bytes, sha256Hex } from "../../src/crypto/hashing.ts";
import { loadBundledAccreditedTsaList } from "../../src/evidence/accredited-tsa.ts";
import { serializeOtsFile } from "../../src/evidence/bitcoin/ots.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { bundledTsaRootPems } from "../../src/evidence/tsa.ts";
import { runPageVerification, type PageVerifyInput } from "../../web/src/verify/run.ts";
import { createFrozenContract, createTestEnv, loadEvidenceZip, signAllParties } from "../helpers/app-fixture.ts";
import { renewedContracts } from "../helpers/renewal-fixture.ts";
import { reportsOf } from "../helpers/verify-worker.ts";

const PNG_1X1 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

/** The browser build swaps Node's Buffer, crypto, path and util for its own: every report must stay the same. */
describe("the verify page's worker reports what the verifier reports", () => {
  let r: Awaited<ReturnType<typeof renewedContracts>>;
  let full: PageVerifyInput;
  beforeAll(async () => {
    r = await renewedContracts("verify-worker");
    const { zipBytes, ers, pdf } = r.a;
    const digest = sha256Bytes(zipBytes);
    full = {
      settings: { trustedTsaRootPems: [...bundledTsaRootPems(), r.tsaRootPem], accreditedList: loadBundledAccreditedTsaList() },
      zipBytes,
      packageSha256: sha256Hex(zipBytes),
      otsProof: serializeOtsFile({ digest, timestamp: { msg: digest, attestations: [{ kind: "bitcoin", height: 11 }], ops: [] } }),
      bitcoinLookup: true,
      evidenceRecord: ers,
      pdf,
    };
  });
  afterAll(() => r.env.close());

  test("a genuine package with a time-stamped PDF, an .ots, an .ers and the renewed PDF", async () => {
    const { worker, direct } = await reportsOf(full);
    expect(worker).toEqual(direct);
    expect(worker).toMatchObject({
      overallStatus: "valid",
      checks: {
        bitcoinAnchor: { status: "indeterminate", notes: ["BITCOIN_LOOKUP_FAILED"] },
        evidenceRecord: { status: "valid" },
        pdfPrefix: { status: "valid" },
        tsaTimestamp: { status: "valid" },
      },
    });
  });

  test("the same package without an outside value, and with another ZIP's SHA-256", async () => {
    const { packageSha256: _, ...noAnchor } = full;
    for (const [input, overallStatus] of [
      [noAnchor, "indeterminate"],
      [{ ...full, packageSha256: "0".repeat(64) }, "invalid"],
    ] as const) {
      const { worker, direct } = await reportsOf(input);
      expect(worker).toEqual(direct);
      expect(worker).toMatchObject({ overallStatus });
    }
  });

  test("a changed byte in each file of the package", async () => {
    // One detail quotes the runtime's own TypeError, which the browser's Buffer words differently.
    const words = (report: unknown) => JSON.parse(JSON.stringify(report).replace(/The first argument must be [^"]*/g, "(TypeError)"));
    const files = unzipSync(full.zipBytes);
    for (const name of Object.keys(files)) {
      const changed = files[name]!.slice();
      changed[changed.length >> 1]! ^= 1;
      const { worker, direct } = await reportsOf({ settings: full.settings, zipBytes: zipSync({ ...files, [name]: changed }) });
      expect({ name, report: words(worker) }).toEqual({ name, report: words(direct) });
    }
  });

  test("a hash in the manifest that is not hex", async () => {
    // "1g" is what a lenient parser reads as the byte 01.
    const files = unzipSync(new Uint8Array(readFileSync(join(import.meta.dir, "../fixtures/evidence/v4/package.zip"))));
    const manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
    manifest.final_pdf.sha384 = manifest.final_pdf.sha384.replace(/^((?:..)*?)01/, "$11g");
    const { worker, direct } = await reportsOf({ settings: full.settings, zipBytes: zipSync({ ...files, "evidence.cbor": encodeCanonicalCbor(manifest) }) });
    expect(worker).toEqual(direct);
    expect(worker).toMatchObject({ overallStatus: "invalid", checks: { documentHash: { status: "invalid" } } });
  });

  test("a package whose signer drew a stamp image; running out of memory on it is no verdict", async () => {
    const env = await createTestEnv("verify-worker-stamp");
    try {
      const fc = await createFrozenContract(env, { parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }] });
      const { inviteToken, stampFieldId } = fc.signers[0]!;
      updateSignerOwnStampFields(env.deps, { inviteToken, fields: [{ fieldId: stampFieldId, label: "佐藤", renderedPngBase64: PNG_1X1 }] });
      const { zipBytes } = loadEvidenceZip(env, await signAllParties(env, fc));
      const input = { settings: full.settings, zipBytes, packageSha256: sha256Hex(zipBytes) };
      const { worker, direct } = await reportsOf(input);
      expect(worker).toEqual(direct);
      expect(worker).toMatchObject({ overallStatus: "valid", checks: { finalPdfRendering: { status: "valid" } } });

      const alloc = spyOn(Buffer, "alloc").mockImplementation(() => {
        throw new RangeError("Array buffer allocation failed");
      });
      const report = await runPageVerification(input, () => Promise.reject(new Error("offline"))).finally(() => alloc.mockRestore());
      expect(report.overallStatus).toBe("indeterminate");
      expect(report.checks.packageStructure.detail).toStartWith("VERIFY_RESOURCE_LIMIT");
    } finally {
      env.close();
    }
  });

  test("running out of memory on the renewed PDF is no verdict either", async () => {
    const documentPdf = unzipSync(full.zipBytes)["document.pdf"]!;
    const concat = Buffer.concat;
    const mock = spyOn(Buffer, "concat").mockImplementation((list, total) => {
      if (list.reduce((sum, b) => sum + b.length, 0) > documentPdf.length) throw new RangeError("Array buffer allocation failed");
      return concat.call(Buffer, list, total);
    });
    const report = await runPageVerification(full, () => Promise.reject(new Error("offline"))).finally(() => mock.mockRestore());
    expect(report.overallStatus).toBe("indeterminate");
    expect(report.checks.packageStructure.detail).toStartWith("VERIFY_RESOURCE_LIMIT");
  });

  test("a file that is not a ZIP", async () => {
    const { worker, direct } = await reportsOf({ settings: full.settings, zipBytes: new Uint8Array(100) });
    expect(worker).toEqual(direct);
    expect(worker).toMatchObject({ overallStatus: "invalid" });
  });
});
