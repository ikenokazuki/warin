import { describe, expect, test } from "bun:test";
import { heapStats } from "bun:jsc";
import * as UPNGNamespace from "@pdf-lib/upng";
import { unzipSync, zipSync } from "fflate";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { APP_PROTOCOL_CONSTANTS } from "../../src/config/env.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { signerKeyFingerprint } from "../../src/crypto/pqc/mldsa.ts";
import { updateSignerOwnStampFields } from "../../src/contracts/workflow.ts";
import type { AccreditedTsaList } from "../../src/evidence/accredited-tsa.ts";
import { buildEvidenceRecord } from "../../src/evidence/ers.ts";
import { serializeOtsFile } from "../../src/evidence/bitcoin/ots.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import {
  MAX_AUDIT_LINE_BYTES,
  MAX_AUDIT_LINES,
  MAX_EVIDENCE_ENTRIES,
  MAX_EVIDENCE_UNCOMPRESSED_BYTES,
  MAX_PARSED_ENTRY_BYTES,
  MAX_PARSED_TOTAL_BYTES,
  MAX_STAMPS_CONFIG_BYTES,
  MAX_STAMPS_CONFIG_MARKS,
  verifyEvidencePackageOffline,
  type EvidenceVerificationReport,
  type VerifierTrustBundle,
} from "../../src/evidence/verifier.ts";
import { DOC_TIMESTAMP_RESERVED_BYTES, appendDocTimestamp, appendDss, listDocTimestamps } from "../../src/pdf/doc-timestamp.ts";
import {
  buildIncrementalPdfAppend,
  getPageObjectNumbers,
  parsePdfXrefChain,
  parseRefNum,
  readIndirectObjectDict,
} from "../../src/pdf/incremental.ts";
import {
  addFrozenContract,
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  registerSignerPasskey,
  sealedPackageId,
  sessionFor,
  signAllParties,
  verifyForm,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { renewedContracts } from "../helpers/renewal-fixture.ts";
import { createTestCa, createTestTsa } from "../helpers/test-tsa.ts";

const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ?? UPNGNamespace) as typeof UPNGNamespace;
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

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");

/** An incremental update that is not a timestamp step: page 1 gets new content. */
function appendContentChange(pdf: Uint8Array): Uint8Array {
  const buf = Buffer.from(pdf);
  const state = parsePdfXrefChain(buf);
  const text = buf.toString("latin1");
  const pageNum = getPageObjectNumbers(text, state.objects, parseRefNum(state.rootRef))[0]!;
  const page = readIndirectObjectDict(text, state.objects.get(pageNum)!).dict;
  const content = "BT /F1 24 Tf 72 72 Td (changed) Tj ET";
  const streamNum = state.size;
  const out = buildIncrementalPdfAppend(
    buf,
    state,
    state.size + 1,
    [
      { objNum: streamNum, rawBody: Buffer.from(`<< /Length ${content.length} >>\nstream\n${content}\nendstream`, "latin1") },
      { objNum: pageNum, rawBody: Buffer.from(page.replace(/\/Contents\s+(\d+\s+\d+\s+R|\[[^\]]*\])/, `/Contents ${streamNum} 0 R`), "latin1") },
    ],
    state.trailerExtra
  );
  return new Uint8Array(out);
}

describe("Evidence v3: the evidence record and the renewed PDF", () => {
  test("a record and a renewed PDF of this contract are valid; another contract's are invalid; absent ones change nothing", async () => {
    const r = await renewedContracts("v3-long-term");
    try {
      const { a, b } = r;
      const trust: VerifierTrustBundle = { trustedTsaRootPem: r.tsaRootPem, packageSha256: sha256Hex(a.zipBytes) };

      const ok = await verifyEvidencePackageOffline({ zipBytes: a.zipBytes }, trust, {}, { evidenceRecord: a.ers, pdf: a.pdf });
      expect(ok.checks.evidenceRecord.status).toBe("valid");
      expect(ok.checks.evidenceRecord.chain).toHaveLength(1);
      expect(ok.checks.pdfPrefix).toEqual({ status: "valid", detail: expect.any(String) });
      expect(ok.overallStatus).toBe("valid");

      const otherErs = await verifyEvidencePackageOffline({ zipBytes: a.zipBytes }, trust, {}, { evidenceRecord: b.ers });
      expect(otherErs.checks.evidenceRecord).toMatchObject({ status: "invalid", detail: "ZIP_HASH_MISMATCH" });
      expect(otherErs.overallStatus).toBe("invalid");

      const otherPdf = await verifyEvidencePackageOffline({ zipBytes: a.zipBytes }, trust, {}, { pdf: b.pdf });
      expect(otherPdf.checks.pdfPrefix).toEqual({ status: "invalid", detail: "PDF_PREFIX_MISMATCH" });
      expect(otherPdf.overallStatus).toBe("invalid");

      const none = await verifyEvidencePackageOffline({ zipBytes: a.zipBytes }, trust);
      expect(none.checks.evidenceRecord).toEqual({ status: "indeterminate", detail: "not provided", chain: [] });
      expect(none.checks.pdfPrefix).toEqual({ status: "indeterminate", detail: "not provided" });
      expect(none.overallStatus).toBe("valid");
      const unanchored = await verifyEvidencePackageOffline({ zipBytes: a.zipBytes }, { trustedTsaRootPem: r.tsaRootPem });
      expect(unanchored.overallStatus).toBe("indeterminate");
    } finally {
      r.env.close();
    }
  });

  test("the PDF is valid only as document.pdf plus timestamp steps", async () => {
    const r = await renewedContracts("v3-pdf-steps");
    try {
      const { a } = r;
      const verifyPdf = async (pdf: Uint8Array) =>
        (await verifyEvidencePackageOffline({ zipBytes: a.zipBytes }, { packageSha256: sha256Hex(a.zipBytes) }, {}, { pdf })).checks.pdfPrefix;

      expect((await verifyPdf(a.documentPdf)).status).toBe("valid");
      expect((await verifyPdf(a.pdf)).status).toBe("valid");

      const twice = await r.renewAgain();
      expect(listDocTimestamps(twice.pdf).length - listDocTimestamps(a.documentPdf).length).toBe(2);
      expect((await verifyPdf(twice.pdf)).status).toBe("valid");

      const changed = appendContentChange(twice.pdf);
      expect(await verifyPdf(changed)).toEqual({ status: "invalid", detail: "PDF_APPENDED_CONTENT_NOT_TIMESTAMPS" });

      // A content change followed by a timestamp step is not a timestamp step either.
      const token = listDocTimestamps(a.pdf).at(-1)!.tokenDer;
      const restamped = appendDss(await appendDocTimestamp(appendContentChange(a.pdf), async () => token), { certs: [], ocsps: [], crls: [] });
      expect(await verifyPdf(restamped)).toEqual({ status: "invalid", detail: "PDF_APPENDED_CONTENT_NOT_TIMESTAMPS" });

      expect(await verifyPdf(a.pdf.subarray(1))).toEqual({ status: "invalid", detail: "PDF_PREFIX_MISMATCH" });
      expect(await verifyPdf(a.documentPdf.subarray(0, a.documentPdf.length - 1))).toEqual({ status: "invalid", detail: "PDF_PREFIX_MISMATCH" });
    } finally {
      r.env.close();
    }
  });

  test("a PDF with more than 100 appended timestamp steps is left unchecked; exactly 100 is still rebuilt", async () => {
    const r = await renewedContracts("v3-pdf-cap");
    try {
      const { a } = r;
      const trust: VerifierTrustBundle = { trustedTsaRootPem: r.tsaRootPem, packageSha256: sha256Hex(a.zipBytes) };
      const verifyPdf = (pdf?: Uint8Array) => verifyEvidencePackageOffline({ zipBytes: a.zipBytes }, trust, {}, pdf ? { pdf } : {});
      // Further steps written as the renewal job writes them; the token's signature is not checked here.
      const token = listDocTimestamps(a.pdf).at(-1)!.tokenDer;
      const step = async (pdf: Uint8Array) => appendDss(await appendDocTimestamp(pdf, async () => token), { certs: [], ocsps: [], crls: [] });
      let hundred = a.pdf;
      while (listDocTimestamps(hundred).length - listDocTimestamps(a.documentPdf).length < 100) hundred = await step(hundred);

      const atCap = await verifyPdf(hundred);
      expect(atCap.checks.pdfPrefix.status).toBe("valid");
      expect((await verifyPdf(appendContentChange(hundred))).checks.pdfPrefix).toEqual({ status: "invalid", detail: "PDF_APPENDED_CONTENT_NOT_TIMESTAMPS" });

      const overCap = await verifyPdf(await step(hundred));
      expect(overCap.checks.pdfPrefix).toEqual({ status: "indeterminate", detail: "PDF_TOO_MANY_TIMESTAMPS" });
      expect(overCap.overallStatus).toBe((await verifyPdf()).overallStatus);
      expect(overCap.overallStatus).toBe("valid");
    } finally {
      r.env.close();
    }
  });

  test("the record is checked against the expiry of the ZIP's own verified token", async () => {
    const r = await renewedContracts("v3-ers-inner");
    try {
      const { a } = r;
      const sha = (zip: Uint8Array) => new Uint8Array(createHash("sha256").update(zip).digest());
      const trust: VerifierTrustBundle = { trustedTsaRootPem: r.tsaRootPem };
      // A first archive timestamp made at the very moment the ZIP's token certificate expires.
      const late = await buildEvidenceRecord(sha(a.zipBytes), r.stampAt(r.certNotAfter));
      const report = await verifyEvidencePackageOffline({ zipBytes: a.zipBytes }, trust, {}, { evidenceRecord: late });
      expect(report.checks.tsaTimestamp.status).toBe("valid");
      expect(report.checks.evidenceRecord).toMatchObject({ status: "invalid", detail: "RENEWAL_AFTER_EXPIRY at 0" });

      // The same ZIP with only its own token broken; the record's tokens still verify. Its manifest still states the
      // certificate expiry, but an unverified token gives none, so the same late record is valid.
      const files = unzipSync(a.zipBytes);
      const tsr = files["tsa/response.tsr"]!.slice();
      tsr[tsr.length - 1] = tsr[tsr.length - 1]! ^ 0xff;
      const broken = zipSync({ ...files, "tsa/response.tsr": tsr });
      const lateOverBroken = await buildEvidenceRecord(sha(broken), r.stampAt(r.certNotAfter));
      const brokenReport = await verifyEvidencePackageOffline({ zipBytes: broken }, trust, {}, { evidenceRecord: lateOverBroken });
      expect(brokenReport.checks.tsaTimestamp.status).toBe("invalid");
      expect(brokenReport.checks.evidenceRecord).toMatchObject({ status: "valid", chain: [{ genTime: new Date(r.certNotAfter).toISOString() }] });
    } finally {
      r.env.close();
    }
  });

  test("the record's accreditation comes from the verifier's list, and a malformed entry is hidden", async () => {
    const r = await renewedContracts("v3-ers-accredited");
    try {
      const { a } = r;
      const signerSha = createHash("sha256").update(r.tsaSignerCertDer).digest("hex");
      const list = (name: string): AccreditedTsaList =>
        ({
          listDate: "2000-01-01",
          services: [{ id: "svc-1", name, provider: "p", certificates: [{ sha256: signerSha, firstListed: "2000-01-01", lastListed: null }] }],
        }) as unknown as AccreditedTsaList;
      const check = async (accreditedList?: AccreditedTsaList) =>
        (
          await verifyEvidencePackageOffline(
            { zipBytes: a.zipBytes },
            { trustedTsaRootPem: r.tsaRootPem, ...(accreditedList ? { accreditedList } : {}) },
            {},
            { evidenceRecord: a.ers }
          )
        ).checks.evidenceRecord;
      expect((await check(list("認定サービス"))).chain[0]!.accredited).toEqual({ serviceId: "svc-1", serviceName: "認定サービス", listDate: "2000-01-01" });
      expect((await check(list(""))).chain[0]!.accredited).toBeNull();
      expect((await check()).chain[0]!.accredited).toBeNull();
    } finally {
      r.env.close();
    }
  });

  test("the API takes the record and the PDF, and refuses a record over 1 MiB", async () => {
    const r = await renewedContracts("v3-long-term-api");
    try {
      const { a } = r;
      r.env.db.query("UPDATE tsa_settings SET kind = 'custom', trusted_root_pem = ?1 WHERE id = 1").run(r.tsaRootPem);
      const res = await callApi(r.env.app, "/verify/package", {
        body: verifyForm({ package: a.zipBytes, packageSha256: sha256Hex(a.zipBytes), evidenceRecord: a.ers, pdf: a.pdf }),
      });
      expect(res.status).toBe(200);
      const report = (await res.json()) as { overallStatus: string; checks: { evidenceRecord: { status: string; chain: unknown[] }; pdfPrefix: { status: string } } };
      expect(report.checks.evidenceRecord.status).toBe("valid");
      expect(report.checks.evidenceRecord.chain).toHaveLength(1);
      expect(report.checks.pdfPrefix.status).toBe("valid");
      expect(report.overallStatus).toBe("valid");

      for (const [size, status] of [[1024 * 1024 + 1, 413], [1024 * 1024, 200]] as const) {
        const res2 = await callApi(r.env.app, "/verify/package", { body: verifyForm({ package: a.zipBytes, evidenceRecord: new Uint8Array(size) }) });
        expect({ size, status: res2.status }).toEqual({ size, status });
        if (status === 413) expect(((await res2.json()) as { error: string }).error).toBe("EVIDENCE_RECORD_TOO_LARGE");
      }
    } finally {
      r.env.close();
    }
  });

  test("accepts the package as multipart", async () => {
    const r = await renewedContracts("v3-multipart");
    try {
      const { a } = r;
      r.env.db.query("UPDATE tsa_settings SET kind = 'custom', trusted_root_pem = ?1 WHERE id = 1").run(r.tsaRootPem);
      const packageSha256 = sha256Hex(a.zipBytes);
      const fps = (await verifyEvidencePackageOffline({ zipBytes: a.zipBytes })).checks.signerConsents.map((c) => c.signerKeyFingerprint);
      const digest = new Uint8Array(createHash("sha256").update(a.zipBytes).digest());
      const ots = serializeOtsFile({ digest, timestamp: { msg: digest, attestations: [{ kind: "bitcoin", height: 11 }], ops: [] } });

      // Every part at once: the ZIP, the trust values, the .ots (Bitcoin anchoring is off here), the .ers and the PDF.
      const res = await callApi(r.env.app, "/verify/package", {
        body: verifyForm({ package: a.zipBytes, packageSha256, trustedSignerKeyFingerprints: fps, ots, bitcoinLookup: "true", evidenceRecord: a.ers, pdf: a.pdf }),
      });
      expect(res.status).toBe(200);
      const report = (await res.json()) as EvidenceVerificationReport;
      // The verdict the JSON route gave: the verifier's own, with the same inputs.
      const direct = await verifyEvidencePackageOffline(
        { zipBytes: a.zipBytes },
        { trustedTsaRootPem: r.tsaRootPem, packageSha256, trustedSignerKeyFingerprints: fps },
        { otsProof: ots },
        { evidenceRecord: a.ers, pdf: a.pdf }
      );
      const verdict = (rep: EvidenceVerificationReport) => ({
        overall: rep.overallStatus,
        ...Object.fromEntries(
          Object.entries(rep.checks).map(([k, v]) => [k, Array.isArray(v) ? v.map((c) => [c.status, c.detail]) : [v.status, v.detail]])
        ),
      });
      expect(verdict(report)).toEqual(verdict(direct));
      expect(report.overallStatus).toBe("valid");
      expect(report.checks.bitcoinAnchor.notes).toContain("BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER");
      expect(report.packageSha256).toBe(packageSha256);

      // base64 in JSON is no longer taken.
      const json = await callApi(r.env.app, "/verify/package", { body: { packageZipBase64: b64(a.zipBytes), packageSha256 } });
      expect(json.status).toBe(415);
      expect(((await json.json()) as { error: string }).error).toBe("UNSUPPORTED_MEDIA_TYPE");
    } finally {
      r.env.close();
    }
  });
});

/** How much longer the verifier takes with this PDF than without it, and its pdfPrefix check. */
async function timedPdfCheck(zipBytes: Uint8Array, pdf: Uint8Array) {
  const t0 = performance.now();
  await verifyEvidencePackageOffline({ zipBytes });
  const t1 = performance.now();
  const report = await verifyEvidencePackageOffline({ zipBytes }, {}, {}, { pdf });
  return { check: report.checks.pdfPrefix, extraMs: performance.now() - t1 - (t1 - t0) };
}

describe("Evidence v3: a hostile PDF stays cheap to check", () => {
  test("a few MiB of DocTimeStamp markers with no '>' after document.pdf are judged quickly", async () => {
    const env = await createTestEnv("v3-pdf-junk");
    try {
      const { zipBytes, files } = await sealedTwoPartyZip(env);
      const junk = Buffer.from("/Type/DocTimeStamp".repeat(Math.ceil((3 * 1024 * 1024) / 18)), "latin1");
      const { check, extraMs } = await timedPdfCheck(zipBytes, new Uint8Array(Buffer.concat([files["document.pdf"]!, junk])));
      expect(["invalid", "indeterminate"]).toContain(check.status);
      expect(extraMs).toBeLessThan(2000);
    } finally {
      env.close();
    }
  });

  test("many DocTimeStamp entries pointing at one range are judged quickly", async () => {
    const env = await createTestEnv("v3-pdf-one-range");
    try {
      const { zipBytes, files } = await sealedTwoPartyZip(env);
      const doc = files["document.pdf"]!;
      // A range far over the reserved size, and one of exactly the reserved size that every entry shares.
      for (const [hexChars, entries] of [[4 * 1024 * 1024, 2_000], [2 * DOC_TIMESTAMP_RESERVED_BYTES, 100_000]] as const) {
        const range = ` <${"0".repeat(hexChars)}>`;
        const entry = `/Type/DocTimeStamp/ByteRange[0 ${doc.length + 1} ${doc.length + range.length} 0]`;
        const pdf = new Uint8Array(Buffer.concat([doc, Buffer.from(range + entry.repeat(entries), "latin1")]));
        const { check, extraMs } = await timedPdfCheck(zipBytes, pdf);
        expect(["invalid", "indeterminate"]).toContain(check.status);
        expect(extraMs).toBeLessThan(2000);
      }
    } finally {
      env.close();
    }
  });
});

/**
 * The growth of the live heap (after a full GC) while `run` runs, sampled when JSON.parse returns (its result still held)
 * at calls 1, 2, 4, 8, … (a log has millions of lines), and at the end.
 */
async function sampledHeapGrowth<T>(run: () => Promise<T>): Promise<{ result: T; growthMiB: number }> {
  const liveHeap = () => {
    Bun.gc(true);
    return heapStats().heapSize;
  };
  const parse = JSON.parse;
  const before = liveHeap();
  let peak = before;
  let calls = 0;
  let nextSample = 1;
  JSON.parse = ((...args: Parameters<typeof parse>) => {
    const result = parse(...args) as unknown;
    if (++calls === nextSample) {
      nextSample *= 2;
      peak = Math.max(peak, liveHeap());
    }
    return result;
  }) as typeof JSON.parse;
  try {
    const result = await run();
    peak = Math.max(peak, liveHeap());
    return { result, growthMiB: Math.round((peak - before) / (1024 * 1024)) };
  } finally {
    JSON.parse = parse;
  }
}

describe("Evidence v3: a zip bomb is refused before it is inflated", () => {
  const serverCap = { capInflatedSize: true };
  // Unchecked, not proven bad: indeterminate, pointing at the CLI, which has no cap.
  const refused = (report: { overallStatus: string; checks: { packageStructure: { status: string; detail: string } } }) => {
    expect(report.overallStatus).toBe("indeterminate");
    expect(report.checks.packageStructure.status).toBe("indeterminate");
    expect(report.checks.packageStructure.detail).toStartWith("ARCHIVE_TOO_LARGE");
    expect(report.checks.packageStructure.detail).toContain("cli/verify.ts");
  };

  test("entries that inflate past the cap together, and too many entries, are left unchecked at once by the API and the verifier", async () => {
    // Two real deflate bombs, each under the cap alone: about 130 KiB on disk.
    const zeros = new Uint8Array(Math.floor(MAX_EVIDENCE_UNCOMPRESSED_BYTES / 2) + 1);
    const bomb = zipSync({ "document.pdf": zeros, "completion-certificate.pdf": zeros }, { level: 1 });
    expect(bomb.length).toBeLessThan(512 * 1024);
    const t0 = performance.now();
    refused(await verifyEvidencePackageOffline({ zipBytes: bomb }, {}, {}, {}, serverCap));
    expect(performance.now() - t0).toBeLessThan(1000);

    const many = zipSync(Object.fromEntries(Array.from({ length: MAX_EVIDENCE_ENTRIES + 1 }, (_, i) => [`f${i}`, new Uint8Array(0)])));
    refused(await verifyEvidencePackageOffline({ zipBytes: many }, {}, {}, {}, serverCap));

    const env = await createTestEnv("v3-zip-bomb");
    try {
      const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: bomb }) });
      expect(res.status).toBe(200);
      refused((await res.json()) as Parameters<typeof refused>[0]);
    } finally {
      env.close();
    }
  });

  test("a genuine package over the server's cap is left unchecked by the API and verifies with the CLI", async () => {
    const env = await createTestEnv("v3-over-cap-cli");
    const dir = mkdtempSync(join(tmpdir(), "v3-over-cap-"));
    try {
      const { zipBytes } = await sealedTwoPartyZip(env);
      // Entries the verifier does not read take the real package past the entry cap.
      const padding = Object.fromEntries(Array.from({ length: MAX_EVIDENCE_ENTRIES }, (_, i) => [`padding/${i}`, new Uint8Array(0)]));
      const padded = zipSync({ ...unzipSync(zipBytes), ...padding });
      const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: padded, packageSha256: sha256Hex(padded) }) });
      expect(res.status).toBe(200);
      refused((await res.json()) as Parameters<typeof refused>[0]);

      const path = join(dir, "evidence.zip");
      writeFileSync(path, padded);
      const run = spawnSync("bun", ["run", "cli/verify.ts", "--package", path, "--package-sha256", sha256Hex(padded)], {
        cwd: process.cwd(),
        encoding: "utf8",
      });
      expect(run.stdout).toContain("Overall Status: VALID");
      expect(run.status).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
      env.close();
    }
  });

  test("a crafted ZIP of about 100 KiB keeps the heap of one verification bounded on the server", async () => {
    const MiB = 1024 * 1024;
    const inflated = MAX_EVIDENCE_UNCOMPRESSED_BYTES - MiB;
    const repeat = (unit: string, total = inflated) => Buffer.from(unit.repeat(Math.floor(total / unit.length)));
    const hex = "0".repeat(64);
    const base = {
      "document.pdf": new Uint8Array([0x25]),
      "completion-certificate.pdf": new Uint8Array([0x25]),
      "completion-certificate.json": Buffer.from("{}"),
      "evidence.cbor": encodeCanonicalCbor({
        protocol_version: APP_PROTOCOL_CONSTANTS.EVIDENCE_MANIFEST_PROTOCOL_VERSION,
        canonicalization: "rfc8949-core-deterministic",
        contract_id: "c",
        document_version: 1,
        final_pdf: { sha256: hex, sha384: hex, size_bytes: 1 },
        frozen_pdf: { sha256: hex, size_bytes: 1 },
        completion_certificate: { json_sha256: hex, pdf_sha256: hex },
        audit_chain: { root_hash: hex, event_count: 0, disclosed_event_count: 0 },
        tsa: { status: "not_requested" },
        signers: [],
      }),
      "audit-events.jsonl": new Uint8Array(0),
    };
    // 4 MiB of CBOR: a list of empty maps, an object per byte once decoded.
    const cborList = new Uint8Array(4 * MiB).fill(0xa0);
    cborList.set([0x9a, 0, 0x3f, 0xff, 0xfb]);
    // Made one at a time: each holds 82 MiB until it is zipped.
    const crafted: Record<string, () => Record<string, Uint8Array>> = {
      // The logs just under the parse budget, so that they are read (a line at a time) rather than refused.
      'lines of {"redacted_range":0}': () => ({ ...base, "audit-events.jsonl": repeat('{"redacted_range":0}\n', MAX_PARSED_TOTAL_BYTES - MiB) }),
      "lines of {}": () => ({ ...base, "audit-events.jsonl": repeat("{}\n", MAX_PARSED_TOTAL_BYTES - MiB) }),
      "completion-certificate.json of [{},{},…]": () => ({ ...base, "completion-certificate.json": Buffer.concat([Buffer.from("["), repeat("{},", inflated - 3), Buffer.from("{}]")]) }),
      "evidence.cbor of a list of empty maps": () => ({ ...base, "evidence.cbor": cborList }),
    };
    const seen: Array<{ name: string; overall: string; growthMiB: number }> = [];
    for (const [name, make] of Object.entries(crafted)) {
      const zipBytes = zipSync(make(), { level: 9 });
      expect(zipBytes.length).toBeLessThan(256 * 1024);
      const { result: report, growthMiB } = await sampledHeapGrowth(() => verifyEvidencePackageOffline({ zipBytes }, {}, {}, {}, { capInflatedSize: true }));
      seen.push({ name, overall: report.overallStatus, growthMiB });
    }
    console.log(`heap growth per crafted ZIP: ${seen.map((s) => `${s.name} ${s.growthMiB} MiB`).join(", ")}`);
    // The two big parses are refused unchecked (as over the inflation cap); the logs stop at their first line.
    const expected = { 'lines of {"redacted_range":0}': "invalid", "lines of {}": "invalid", "completion-certificate.json of [{},{},…]": "indeterminate", "evidence.cbor of a list of empty maps": "indeterminate" };
    expect(seen.map(({ name, overall }) => ({ name, overall }))).toEqual(Object.entries(expected).map(([name, overall]) => ({ name, overall })));
    // The inflated entries are held while the log is read (81 MiB here): growth stays within them plus 32 MiB, where parsing
    // the whole log or the certificate grew it by 0.5 to 2.2 GiB.
    const bound = Math.round(inflated / MiB) + 32;
    for (const s of seen) expect({ name: s.name, withinBound: s.growthMiB < bound }).toEqual({ name: s.name, withinBound: true });
  }, 180_000);

  test("a log over its lines or with a line too long, and stamps-config.json files of too many values or bytes, are left unchecked on the server only", async () => {
    const env = await createTestEnv("v3-parse-bounds");
    try {
      const { files } = await sealedTwoPartyZip(env);
      // Ranges that all link, one more than the server reads.
      let prev = "0".repeat(64);
      const ranges = Array.from({ length: MAX_AUDIT_LINES + 1 }, (_, i) => {
        const hash = sha256Hex(String(i));
        const line = JSON.stringify({ redacted_range: true, first_sequence: i + 1, last_sequence: i + 1, previous_hash: prev, last_event_hash: hash });
        prev = hash;
        return line;
      });
      const stamps = Object.keys(files).find((name) => name.endsWith("/stamps-config.json"))!;
      // One long string each, with a character beyond Latin-1 so that the text is parsed as two bytes a character.
      const stampFiles = Object.keys(files).filter((name) => name.endsWith("/stamps-config.json"));
      const each = Math.ceil(MAX_STAMPS_CONFIG_BYTES / stampFiles.length);
      const longStamps = Object.fromEntries(stampFiles.map((name) => [name, Buffer.from(JSON.stringify([{ label: "印", renderedPngBase64: "A".repeat(each) }]))]));
      const cases = {
        "too many lines": { ...files, "audit-events.jsonl": Buffer.from(ranges.join("\n") + "\n") },
        "a line too long": { ...files, "audit-events.jsonl": Buffer.from(" ".repeat(MAX_AUDIT_LINE_BYTES + 1) + "\n") },
        "too many values": { ...files, [stamps]: Buffer.from("[" + "0,".repeat(MAX_STAMPS_CONFIG_MARKS) + "0]") },
        "too many bytes together": { ...files, ...longStamps },
      };
      for (const [name, entries] of Object.entries(cases)) {
        const zipBytes = zipSync(entries);
        refused(await verifyEvidencePackageOffline({ zipBytes }, {}, {}, {}, serverCap));
        // The CLI reads them all, and finds them bad.
        expect({ name, cli: (await verifyEvidencePackageOffline({ zipBytes }, {})).overallStatus }).toEqual({ name, cli: "invalid" });
      }
    } finally {
      env.close();
    }
  });

  test("consent files of small values for many signers, and a crafted .ers part, are left unchecked on the server with the heap bounded", async () => {
    const MiB = 1024 * 1024;
    // The re-review's shape, about 340 KiB zipped: 161 signers whose webauthn-client-data.json is [{},{},…] just under 512 KiB.
    const tiny = new Uint8Array([1]);
    const clientData = Buffer.from("[" + "{},".repeat(174_756) + "{}]");
    const count = Math.floor((MAX_EVIDENCE_UNCOMPRESSED_BYTES - MiB) / (clientData.length + 600));
    const files: Record<string, Uint8Array> = {
      "document.pdf": Buffer.from("x"),
      "completion-certificate.pdf": new Uint8Array(1),
      "completion-certificate.json": Buffer.from("{}"),
      "audit-events.jsonl": new Uint8Array(0),
    };
    const signers = Array.from({ length: count }, (_, k) => {
      const dir = `signer-consents/${String(k + 1).padStart(6, "0")}-s${k + 1}/`;
      for (const name of ["intent.json", "webauthn-authenticator-data.bin", "webauthn-signature.bin", "webauthn-credential-public-key.cose", "webauthn-credential.json", "mldsa65-public-key.bin", "mldsa65-signature.bin"]) {
        files[dir + name] = tiny;
      }
      files[dir + "stamps-config.json"] = Buffer.from("[]");
      files[dir + "webauthn-client-data.json"] = clientData;
      // Hashes that match, so that the consent check reaches the client data.
      const consent = { credential_public_key_sha256: sha256Hex(tiny), mldsa65_public_key_sha256: sha256Hex(tiny), signer_key_fingerprint: signerKeyFingerprint(tiny, tiny), credential_record_sha256: sha256Hex(tiny), intent_sha256: sha256Hex(tiny) };
      return { sequence: k + 1, signer_id: `s${k + 1}`, consent };
    });
    const hex = "0".repeat(64);
    files["evidence.cbor"] = encodeCanonicalCbor({
      protocol_version: APP_PROTOCOL_CONSTANTS.EVIDENCE_MANIFEST_PROTOCOL_VERSION,
      canonicalization: "rfc8949-core-deterministic",
      contract_id: "c",
      document_version: 1,
      final_pdf: { sha256: sha256Hex(files["document.pdf"]!), sha384: hex, size_bytes: 1 },
      frozen_pdf: { sha256: sha256Hex(files["document.pdf"]!), size_bytes: 1 },
      completion_certificate: { json_sha256: hex, pdf_sha256: hex },
      audit_chain: { root_hash: hex, event_count: 0, disclosed_event_count: 0 },
      tsa: { status: "not_requested" },
      signers,
    });
    const zipBytes = zipSync(files, { level: 9 });
    expect(zipBytes.length).toBeLessThan(512 * 1024);
    const { result: report, growthMiB } = await sampledHeapGrowth(() => verifyEvidencePackageOffline({ zipBytes }, {}, {}, {}, serverCap));
    console.log(`heap growth for ${count} signers' large client data: ${growthMiB} MiB`);
    refused(report);
    // The inflated entries are held while it is checked (81 MiB): parsing every client data grew it by about 350 MiB.
    expect(growthMiB).toBeLessThan(Math.round(MAX_EVIDENCE_UNCOMPRESSED_BYTES / MiB) + 32);

    // A 1 MiB .ers (the part's cap) that is one DER SEQUENCE of NULLs: an ASN.1 object per two bytes.
    const n = Math.floor((MiB - 8) / 2);
    const ers = new Uint8Array(6 + n * 2);
    ers.set([0x30, 0x84, (n * 2) >>> 24, ((n * 2) >>> 16) & 0xff, ((n * 2) >>> 8) & 0xff, (n * 2) & 0xff]);
    for (let i = 0; i < n; i++) ers.set([0x05, 0x00], 6 + i * 2);
    const env = await createTestEnv("v3-ers-bound");
    try {
      const genuine = (await sealedTwoPartyZip(env)).zipBytes;
      const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: genuine, packageSha256: sha256Hex(genuine), evidenceRecord: ers }) });
      const body = (await res.json()) as EvidenceVerificationReport;
      // Unchecked, not bad: the package stays valid.
      expect(body.overallStatus).toBe("valid");
      expect(body.checks.evidenceRecord.status).toBe("indeterminate");
      expect(body.checks.evidenceRecord.detail).toStartWith("ARCHIVE_TOO_LARGE");
      expect(body.checks.evidenceRecord.detail).toContain("cli/verify.ts");
      // The CLI reads it, and finds it malformed.
      const cli = await verifyEvidencePackageOffline({ zipBytes: genuine }, { packageSha256: sha256Hex(genuine) }, {}, { evidenceRecord: ers });
      expect(cli.checks.evidenceRecord.detail).toStartWith("MALFORMED_RECORD");
    } finally {
      env.close();
    }
  }, 180_000);

  test("the parse budget admits a genuine package of 20 signers with stamp images, and leaves one over it unchecked", async () => {
    const env = await createTestEnv("v3-parse-budget");
    try {
      const parties = Array.from({ length: 20 }, (_, i) => ({ displayName: `署名者 ${i + 1}`, organizationName: `組織 ${i + 1} 株式会社`, email: `signer${i + 1}@example.jp` }));
      const fc = await createFrozenContract(env, { parties });
      const rgba = new Uint8Array(64 * 64 * 4).map((_, i) => (i * 37) & 0xff);
      const png = Buffer.from(UPNG.encode([rgba.buffer], 64, 64, 0)).toString("base64");
      // Each signer sets an image before consenting, so each stamps-config.json holds the images set so far.
      for (const s of fc.signers) {
        const auth = await registerSignerPasskey(env, s.inviteToken);
        updateSignerOwnStampFields(env.deps, { inviteToken: s.inviteToken, fields: [{ fieldId: s.stampFieldId, label: "印", renderedPngBase64: png }] });
        await confirmIntentWithPasskey(env, s.inviteToken, auth);
      }
      const { zipBytes, files } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: zipBytes, packageSha256: sha256Hex(zipBytes) }) });
      const body = (await res.json()) as EvidenceVerificationReport;
      expect(body.overallStatus).toBe("valid");
      expect(body.checks.finalPdfRendering.status).toBe("valid");

      // Entries of the largest size each, until the parsed files together pass the budget.
      const parsed = Object.entries(files).filter(([name]) => !name.endsWith(".pdf") && !name.endsWith("/stamps-config.json")).reduce((n, [, b]) => n + b.length, 0);
      const pads = Math.ceil((MAX_PARSED_TOTAL_BYTES - parsed + 1) / MAX_PARSED_ENTRY_BYTES);
      const padding = Object.fromEntries(Array.from({ length: pads }, (_, i) => [`padding/${i}.json`, new Uint8Array(MAX_PARSED_ENTRY_BYTES)]));
      refused(await verifyEvidencePackageOffline({ zipBytes: zipSync({ ...files, ...padding }) }, {}, {}, {}, serverCap));
    } finally {
      env.close();
    }
  }, 180_000);

  test("a request body over the limit on the verify API points at the CLI", async () => {
    const env = await createTestEnv("v3-verify-body-limit");
    try {
      const res = await callApi(env.app, "/verify/package", {
        body: verifyForm({ package: new Uint8Array(APP_PROTOCOL_CONSTANTS.MAX_EVIDENCE_PACKAGE_BYTES) }),
      });
      expect(res.status).toBe(413);
      expect(((await res.json()) as { message: string }).message).toContain("cli/verify.ts");
    } finally {
      env.close();
    }
  });
});

describe("Evidence v4: the TSA files and the disclosed records are the package's own", () => {
  test("refuses another contract's TSA files", async () => {
    const tsa = await createTestTsa();
    const env = await createTestEnv("v4-tsa-swap", { tsa: { provider: tsa.provider, trustedRootPems: [tsa.rootPem] } });
    try {
      env.db.query("UPDATE tsa_settings SET enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
      // Two contracts of one organization, both sealed with the TSA
      const a = await createFrozenContract(env, { parties: [sato] });
      const b = await addFrozenContract(env, { tenantId: a.tenantId, ownerUserId: a.ownerUserId, parties: [suzuki] });
      const zipA = loadEvidenceZip(env, await signAllParties(env, a));
      const zipB = loadEvidenceZip(env, await signAllParties(env, b));
      const fingerprints = (await verifyEvidencePackageOffline({ zipBytes: zipB.zipBytes }, {})).checks.signerConsents.map((c) => c.signerKeyFingerprint);
      // Anchored by B's signer key fingerprints only: nothing from outside covers the ZIP's other bytes.
      const verifyB = (zipBytes: Uint8Array) =>
        verifyEvidencePackageOffline({ zipBytes }, { trustedTsaRootPem: tsa.rootPem, trustedSignerKeyFingerprints: fingerprints });

      const own = await verifyB(zipB.zipBytes);
      expect(own.overallStatus).toBe("valid");
      expect(own.checks.tsaTimestamp.status).toBe("valid");

      const tsaOfA = Object.fromEntries(Object.entries(zipA.files).filter(([name]) => name.startsWith("tsa/")));
      expect(Object.keys(tsaOfA).sort()).toEqual(["tsa/meta.json", "tsa/request.tsq", "tsa/response.tsr"]);
      const swapped = await verifyB(zipSync({ ...zipB.files, ...tsaOfA }));
      expect(swapped.checks.tsaTimestamp.status).toBe("invalid");
      expect(swapped.checks.tsaTimestamp.detail).toStartWith("TSA_NOT_OF_THIS_PACKAGE: contractId");
      expect(swapped.overallStatus).toBe("invalid");

      // The manifest's record of the token must be what the token says.
      const m = decodeStrictCbor<EvidenceManifest>(zipB.files["evidence.cbor"]!);
      const other = "2001-01-01T00:00:00.000Z";
      for (const [key, value] of [
        ["gen_time", other],
        ["cert_not_after", other],
        ["token_sha256", "0".repeat(64)],
        ["message_imprint", "0".repeat(64)],
        ["commitment_salt_b64", Buffer.alloc(32).toString("base64")],
        ["commitment_version", 1],
      ] as const) {
        const forged = await verifyB(zipSync({ ...zipB.files, "evidence.cbor": encodeCanonicalCbor({ ...m, tsa: { ...m.tsa, [key]: value } }) }));
        expect({ key, tsa: forged.checks.tsaTimestamp.status, overall: forged.overallStatus }).toEqual({ key, tsa: "invalid", overall: "invalid" });
      }
    } finally {
      env.close();
    }
  });

  test("refuses an altered disclosed audit column", async () => {
    const env = await createTestEnv("v4-audit-columns");
    try {
      const { zipBytes, files } = await sealedTwoPartyZip(env);
      const fingerprints = (await verifyEvidencePackageOffline({ zipBytes }, {})).checks.signerConsents.map((c) => c.signerKeyFingerprint);
      const verify = (zip: Uint8Array) => verifyEvidencePackageOffline({ zipBytes: zip }, { trustedSignerKeyFingerprints: fingerprints });
      expect((await verify(zipBytes)).overallStatus).toBe("valid");

      const lines = Buffer.from(files["audit-events.jsonl"]!).toString("utf8").trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
      const at = lines.findIndex((l) => l["redacted_range"] !== true);
      const altered = (v: unknown) => (typeof v === "number" ? v + 1 : typeof v === "string" ? `${v}0` : "0".repeat(64));
      // Every column of a full line but the chain's own fields, each of which the chain check already covers
      const columns = Object.keys(lines[at]!).filter((k) => !["event_cbor_b64", "previous_hash", "event_hash"].includes(k));
      expect(columns).toContain("auth_method");
      for (const column of columns) {
        const ls = lines.map((l, i) => (i === at ? { ...l, [column]: altered(l[column]) } : l));
        const zip = zipSync({ ...files, "audit-events.jsonl": Buffer.from(ls.map((l) => JSON.stringify(l)).join("\n") + "\n") });
        const report = await verify(zip);
        expect({ column, audit: report.checks.auditChain.status, overall: report.overallStatus }).toEqual({ column, audit: "invalid", overall: "invalid" });
      }
    } finally {
      env.close();
    }
  });

  test("a JSONL line that is not an object, and a manifest without frozen_pdf or final_pdf, are invalid on the API and in the CLI", async () => {
    const env = await createTestEnv("v4-malformed");
    const dir = mkdtempSync(join(tmpdir(), "v4-malformed-"));
    try {
      const { files } = await sealedTwoPartyZip(env);
      const audit = Buffer.from(files["audit-events.jsonl"]!).toString("utf8");
      const m = decodeStrictCbor<Record<string, unknown>>(files["evidence.cbor"]!);
      const without = (key: string) => encodeCanonicalCbor(Object.fromEntries(Object.entries(m).filter(([k]) => k !== key)));
      const cases = {
        "a null line": zipSync({ ...files, "audit-events.jsonl": Buffer.from(audit + "null\n") }),
        "a number line": zipSync({ ...files, "audit-events.jsonl": Buffer.from("5\n" + audit) }),
        "no frozen_pdf": zipSync({ ...files, "evidence.cbor": without("frozen_pdf") }),
        "no final_pdf": zipSync({ ...files, "evidence.cbor": without("final_pdf") }),
        "a record whose CBOR does not decode": zipSync({ ...files, "audit-events.jsonl": Buffer.from(audit.replace(/"event_cbor_b64":"[^"]*"/, '"event_cbor_b64":"AAAA"')) }),
        "a record whose CBOR is null": zipSync({ ...files, "audit-events.jsonl": Buffer.from(audit.replace(/"event_cbor_b64":"[^"]*"/, '"event_cbor_b64":"9g=="')) }),
        "a record with a null hash": zipSync({ ...files, "audit-events.jsonl": Buffer.from(audit.replace(/"event_hash":"[0-9a-f]*"/, '"event_hash":null')) }),
      };
      const path = join(dir, "evidence.zip");
      for (const [name, zip] of Object.entries(cases)) {
        const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: zip }) });
        const overall = res.status === 200 ? ((await res.json()) as { overallStatus: string }).overallStatus : null;
        writeFileSync(path, zip);
        const run = spawnSync("bun", ["run", "cli/verify.ts", "--package", path], { cwd: process.cwd(), encoding: "utf8" });
        expect({ name, http: res.status, overall, cliExit: run.status }).toEqual({ name, http: 200, overall: "invalid", cliExit: 1 });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
      env.close();
    }
  });

  test("a manifest hash that is not a string, and a tsa/meta.json not in the shape Warin writes, are invalid on the API and in the CLI", async () => {
    const env = await createTestEnv("v4-malformed-shapes");
    const dir = mkdtempSync(join(tmpdir(), "v4-malformed-shapes-"));
    try {
      const { files } = await sealedTwoPartyZip(env);
      const m = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      const { sha256: _, ...finalPdfWithoutHash } = m.final_pdf;
      const meta = {
        commitmentSaltB64: "",
        messageImprint: "",
        nonce: null,
        coreInput: { contractId: m.contract_id, documentVersion: 1, finalPdfSha256: "", frozenPdfSha256: "", signerIntentSha256: [], auditChainRoot: "" },
      };
      // A token is there, so tsa/meta.json is read.
      const withMeta = (text: string) => zipSync({ ...files, "tsa/response.tsr": new Uint8Array([0x30, 0]), "tsa/meta.json": Buffer.from(text) });
      const cases: Record<string, { zip: Uint8Array; check: "documentHash" | "tsaTimestamp"; code?: string }> = {
        "final_pdf without its sha256": { zip: zipSync({ ...files, "evidence.cbor": encodeCanonicalCbor({ ...m, final_pdf: finalPdfWithoutHash }) }), check: "documentHash" },
        "tsa/meta.json that is not JSON": { zip: withMeta("{"), check: "tsaTimestamp", code: "TSA_META_MALFORMED" },
        "tsa/meta.json that is null": { zip: withMeta("null"), check: "tsaTimestamp", code: "TSA_META_MALFORMED" },
        "tsa/meta.json without coreInput": { zip: withMeta(JSON.stringify({ ...meta, coreInput: undefined })), check: "tsaTimestamp", code: "TSA_META_MALFORMED" },
        "tsa/meta.json whose coreInput is not an object": { zip: withMeta(JSON.stringify({ ...meta, coreInput: "x" })), check: "tsaTimestamp", code: "TSA_META_MALFORMED" },
        "tsa/meta.json whose coreInput has no fields": { zip: withMeta(JSON.stringify({ ...meta, coreInput: {} })), check: "tsaTimestamp", code: "TSA_META_MALFORMED" },
        "tsa/meta.json whose salt is not a string": { zip: withMeta(JSON.stringify({ ...meta, commitmentSaltB64: 5 })), check: "tsaTimestamp", code: "TSA_META_MALFORMED" },
        "tsa/meta.json whose imprint is not a string": { zip: withMeta(JSON.stringify({ ...meta, messageImprint: null })), check: "tsaTimestamp", code: "TSA_META_MALFORMED" },
      };
      const seen = [];
      for (const [name, c] of Object.entries(cases)) {
        const report = await verifyEvidencePackageOffline({ zipBytes: c.zip }, {}).catch((err: unknown) => null);
        const item = report?.checks[c.check];
        const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: c.zip }) });
        seen.push({ name, overall: report?.overallStatus ?? "threw", item: item?.status, code: c.code ? item?.detail.startsWith(c.code) : true, http: res.status });
      }
      expect(seen).toEqual(Object.keys(cases).map((name) => ({ name, overall: "invalid", item: "invalid", code: true, http: 200 })));
      const cli = ["final_pdf without its sha256", "tsa/meta.json that is not JSON"].map((name) => {
        writeFileSync(join(dir, "evidence.zip"), cases[name]!.zip);
        return { name, exit: spawnSync("bun", ["run", "cli/verify.ts", "--package", join(dir, "evidence.zip")], { cwd: process.cwd(), encoding: "utf8" }).status };
      });
      expect(cli).toEqual(cli.map(({ name }) => ({ name, exit: 1 })));
    } finally {
      rmSync(dir, { recursive: true, force: true });
      env.close();
    }
  });

  test("a trusted TSA root that is not a PEM certificate stops the verifier, and the CLI names the entry", async () => {
    const tsa = await createTestTsa();
    const env = await createTestEnv("v4-bad-root", { tsa: { provider: tsa.provider, trustedRootPems: [tsa.rootPem] } });
    const dir = mkdtempSync(join(tmpdir(), "v4-bad-root-"));
    try {
      env.db.query("UPDATE tsa_settings SET enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
      const { zipBytes } = loadEvidenceZip(env, await signAllParties(env, await createFrozenContract(env, { parties: [sato] })));
      const packageSha256 = sha256Hex(zipBytes);
      expect((await verifyEvidencePackageOffline({ zipBytes }, { trustedTsaRootPems: [tsa.rootPem], packageSha256 })).overallStatus).toBe("valid");
      // The old root pasted into trust.json with its newlines written as the two characters \ and n: the person's input, not the package's.
      const bundle = { trustedTsaRootPems: [tsa.rootPem, tsa.rootPem.replace(/\n/g, "\\n")], packageSha256 };
      const outcome = await verifyEvidencePackageOffline({ zipBytes }, bundle).then(
        (r) => r.overallStatus,
        () => "threw"
      );
      expect(outcome).toBe("threw");

      writeFileSync(join(dir, "evidence.zip"), zipBytes);
      writeFileSync(join(dir, "trust.json"), JSON.stringify(bundle));
      const run = spawnSync("bun", ["run", "cli/verify.ts", "--package", join(dir, "evidence.zip"), "--trust-bundle", join(dir, "trust.json")], {
        cwd: process.cwd(),
        encoding: "utf8",
      });
      expect({ exit: run.status, entry: run.stderr.includes("trustedTsaRootPems[1]") }).toEqual({ exit: 2, entry: true });
    } finally {
      rmSync(dir, { recursive: true, force: true });
      env.close();
    }
  });

  test("an error that does not come from the package fails the verifier instead of making the package invalid", async () => {
    const tsa = await createTestTsa();
    const env = await createTestEnv("v4-not-the-package", { tsa: { provider: tsa.provider, trustedRootPems: [tsa.rootPem] } });
    const dir = mkdtempSync(join(tmpdir(), "v4-not-the-package-"));
    try {
      env.db.query("UPDATE tsa_settings SET enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
      const { zipBytes } = loadEvidenceZip(env, await signAllParties(env, await createFrozenContract(env, { parties: [sato] })));
      // A genuine package; the verifier's own input is malformed (an accredited list without its services).
      const bundle = { trustedTsaRootPem: tsa.rootPem, accreditedList: {} as AccreditedTsaList };
      const outcome = await verifyEvidencePackageOffline({ zipBytes }, bundle).then(
        (r) => r.overallStatus,
        () => "threw"
      );
      expect(outcome).toBe("threw");

      writeFileSync(join(dir, "evidence.zip"), zipBytes);
      writeFileSync(join(dir, "trust.json"), JSON.stringify(bundle));
      const run = spawnSync("bun", ["run", "cli/verify.ts", "--package", join(dir, "evidence.zip"), "--trust-bundle", join(dir, "trust.json")], {
        cwd: process.cwd(),
        encoding: "utf8",
      });
      expect({ exit: run.status, fatal: run.stderr.includes("Verifier fatal error") }).toEqual({ exit: 2, fatal: true });
    } finally {
      rmSync(dir, { recursive: true, force: true });
      env.close();
    }
  });
});

describe("Evidence v4: a TSA token that did not verify at seal", () => {
  const notVerifiedItem = "第三者RFC 3161タイムスタンプ未検証（封印時にも検証できなかったトークン）";

  test("is indeterminate, not invalid, and reads as attached when it verifies with the person's own root", async () => {
    const tsa = await createTestTsa();
    // The server trusts another root, as after the TSA moved to a CA the bundled anchors do not cover: the token is kept, marked verification_failed.
    const elsewhere = await createTestCa({ cn: "Another TSA Root" });
    const env = await createTestEnv("v4-tsa-unverified", { tsa: { provider: tsa.provider, trustedRootPems: [elsewhere.pem] } });
    const dir = mkdtempSync(join(tmpdir(), "v4-tsa-unverified-"));
    try {
      env.db.query("UPDATE tsa_settings SET enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
      const { zipBytes, files } = loadEvidenceZip(env, await signAllParties(env, await createFrozenContract(env, { parties: [sato] })));
      expect(decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!).tsa.status).toBe("verification_failed");
      expect(files["tsa/response.tsr"]).toBeDefined();
      const packageSha256 = sha256Hex(zipBytes);

      const report = await verifyEvidencePackageOffline({ zipBytes }, { packageSha256 });
      expect({ tsa: report.checks.tsaTimestamp.status, overall: report.overallStatus }).toEqual({ tsa: "indeterminate", overall: "valid" });
      expect(report.checks.tsaTimestamp.detail).toStartWith("TSA_NOT_VERIFIED_AT_SEAL");
      expect(report.unverifiedItems).toContain(notVerifiedItem);

      const own = await verifyEvidencePackageOffline({ zipBytes }, { packageSha256, trustedTsaRootPem: tsa.rootPem });
      expect({ tsa: own.checks.tsaTimestamp.status, overall: own.overallStatus }).toEqual({ tsa: "valid", overall: "valid" });
      expect(own.unverifiedItems).not.toContain(notVerifiedItem);

      writeFileSync(join(dir, "evidence.zip"), zipBytes);
      const run = spawnSync("bun", ["run", "cli/verify.ts", "--package", join(dir, "evidence.zip"), "--package-sha256", packageSha256], { cwd: process.cwd(), encoding: "utf8" });
      expect({ exit: run.status, japanese: run.stdout.includes(notVerifiedItem) }).toEqual({ exit: 0, japanese: true });
    } finally {
      rmSync(dir, { recursive: true, force: true });
      env.close();
    }
  });

  test("a manifest edited to verification_failed only downgrades: a tampered token never reads valid", async () => {
    const tsa = await createTestTsa();
    const env = await createTestEnv("v4-tsa-status-edit", { tsa: { provider: tsa.provider, trustedRootPems: [tsa.rootPem] } });
    try {
      env.db.query("UPDATE tsa_settings SET enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
      const { zipBytes, files } = loadEvidenceZip(env, await signAllParties(env, await createFrozenContract(env, { parties: [sato] })));
      const m = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      expect(m.tsa.status).toBe("attached");
      const fingerprints = (await verifyEvidencePackageOffline({ zipBytes }, {})).checks.signerConsents.map((c) => c.signerKeyFingerprint);
      // The last byte of the response is the token's signature; the manifest is made to name the changed token.
      const tsr = new Uint8Array(files["tsa/response.tsr"]!);
      tsr[tsr.length - 1] = tsr.at(-1)! ^ 0xff;
      const zipWith = (status: string, token: Uint8Array) =>
        zipSync({ ...files, "tsa/response.tsr": token, "evidence.cbor": encodeCanonicalCbor({ ...m, tsa: { ...m.tsa, status, token_sha256: sha256Hex(token) } }) });
      const tsaOf = async (zip: Uint8Array, bundle: VerifierTrustBundle) => {
        const r = await verifyEvidencePackageOffline({ zipBytes: zip }, { trustedTsaRootPem: tsa.rootPem, ...bundle });
        return { tsa: r.checks.tsaTimestamp.status, overall: r.overallStatus };
      };
      const byFingerprints = { trustedSignerKeyFingerprints: fingerprints };
      expect(await tsaOf(zipWith("attached", tsr), byFingerprints)).toEqual({ tsa: "invalid", overall: "invalid" });
      expect((await tsaOf(zipWith("verification_failed", tsr), byFingerprints)).tsa).toBe("indeterminate");
      expect(await tsaOf(zipWith("verification_failed", tsr), { packageSha256: sha256Hex(zipBytes) })).toEqual({ tsa: "indeterminate", overall: "invalid" });
      // An untouched token verifies whatever the manifest says about the seal.
      expect((await tsaOf(zipWith("verification_failed", files["tsa/response.tsr"]!), byFingerprints)).tsa).toBe("valid");
      // The binding still fails as before: another contract's values, or a time that is not the token's.
      for (const edit of [{ contract_id: "other" }, { tsa: { ...m.tsa, gen_time: "2001-01-01T00:00:00.000Z" } }]) {
        const forged = { ...m, ...edit, tsa: { ...m.tsa, ...edit.tsa, status: "verification_failed" } };
        expect((await tsaOf(zipSync({ ...files, "evidence.cbor": encodeCanonicalCbor(forged) }), byFingerprints)).tsa).toBe("invalid");
      }
    } finally {
      env.close();
    }
  });
});
