import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { unzipSync, zipSync } from "fflate";
import { sha256Bytes, sha256Hex } from "../../src/crypto/hashing.ts";
import { loadBundledAccreditedTsaList } from "../../src/evidence/accredited-tsa.ts";
import { serializeOtsFile } from "../../src/evidence/bitcoin/ots.ts";
import { bundledTsaRootPems } from "../../src/evidence/tsa.ts";
import type { PageVerifyInput } from "../../web/src/verify/run.ts";
import { renewedContracts } from "../helpers/renewal-fixture.ts";
import { reportsOf } from "../helpers/verify-worker.ts";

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

  test("a file that is not a ZIP", async () => {
    const { worker, direct } = await reportsOf({ settings: full.settings, zipBytes: new Uint8Array(100) });
    expect(worker).toEqual(direct);
    expect(worker).toMatchObject({ overallStatus: "invalid" });
  });
});
