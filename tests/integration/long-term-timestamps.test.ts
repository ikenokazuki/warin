import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { zipSync } from "fflate";
import { createSignerSession } from "../../src/auth/signer-sessions.ts";
import { evidenceRecordOf, latestFinalPdf } from "../../src/contracts/downloads.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { signerKeyFingerprint } from "../../src/crypto/pqc/mldsa.ts";
import { verifyEvidenceRecord } from "../../src/evidence/ers.ts";
import { addMonthsClamped, listRenewalWarnings, renewalDueAt, runTimestampRenewalOnce, startTimestampRenewalJob } from "../../src/evidence/renewal-job.ts";
import type { RevocationFetcher } from "../../src/evidence/revocation.ts";
import type { TimestampProvider } from "../../src/evidence/tsa.ts";
import { verifyEvidencePackageOffline, type VerifierTrustBundle } from "../../src/evidence/verifier.ts";
import { listDocTimestamps } from "../../src/pdf/doc-timestamp.ts";
import {
  addFrozenContract,
  callApi,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  sessionFor,
  signAllParties,
  TEST_ORIGIN,
  type FrozenContract,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { createTestOcspResponse, createTestTsa, type TestTsa } from "../helpers/test-tsa.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

interface FinalPdfManifest {
  sha256: string;
  doc_timestamp_status: string;
  doc_timestamp_failure_code: string | null;
  doc_timestamp: {
    gen_time: string;
    accredited: { service_id: string; service_name: string; list_date: string } | null;
    revocation_status: "included" | "missing";
  } | null;
}

/** Completes a one-signer contract with the test TSA (enabled or not), the given revocation fetcher and optionally a provider wrapping it. */
async function complete(tsa: TestTsa, opts: { enabled: boolean; revocation?: RevocationFetcher; provider?: TimestampProvider }) {
  const env = await createTestEnv("long-term", {
    tsa: {
      provider: opts.provider ?? tsa.provider,
      trustedRootPems: [tsa.rootPem],
      ...(opts.revocation ? { revocation: opts.revocation } : {}),
    },
  });
  if (opts.enabled) {
    env.db.query("UPDATE tsa_settings SET enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
  }
  const fc = await createFrozenContract(env, { parties: [sato] });
  const pkgId = await signAllParties(env, fc);
  const { zipBytes, files } = loadEvidenceZip(env, pkgId);
  const manifest = decodeStrictCbor<{ final_pdf: FinalPdfManifest; tsa: { status: string } }>(files["evidence.cbor"]!);
  const finalPdf = latestFinalPdf(env.deps, fc.contractId)!;
  const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
  const auditTypes = (
    env.db
      .query("SELECT event_type FROM audit_events WHERE object_type = 'contract' AND object_id = ?1 ORDER BY sequence")
      .all(fc.contractId) as Array<{ event_type: string }>
  ).map((r) => r.event_type);
  const pdfTimestamp = env.db
    .query("SELECT version_no, gen_time, revocation_status FROM pdf_timestamps WHERE contract_id = ?1")
    .get(fc.contractId) as { version_no: number; gen_time: string; revocation_status: string } | null;
  return { env, fc, zipBytes, files, manifest, finalPdf, session, auditTypes, pdfTimestamp };
}

describe("document timestamp at completion", () => {
  test("a completed PDF carries a document timestamp", async () => {
    const tsa = await createTestTsa({ ocspUrl: "http://ocsp.test.invalid/" });
    const ocsp = await createTestOcspResponse(tsa, tsa.signerCertDer);
    const { env, fc, files, manifest, finalPdf, session, auditTypes, pdfTimestamp } = await complete(tsa, {
      enabled: true,
      revocation: { fetch: async () => ocsp },
    });
    try {
      expect(finalPdf.versionNo).toBe(0);
      expect(listDocTimestamps(finalPdf.bytes)).toHaveLength(1);
      expect(Buffer.from(finalPdf.bytes).toString("latin1")).toMatch(/\/OCSPs \[ \d+ 0 R \]/);

      const pdfSha = sha256Hex(finalPdf.bytes);
      const stored = env.db
        .query("SELECT final_pdf_sha256 FROM contract_documents WHERE contract_id = ?1")
        .get(fc.contractId) as { final_pdf_sha256: string };
      expect(stored.final_pdf_sha256).toBe(pdfSha);
      expect(manifest.final_pdf.sha256).toBe(pdfSha);
      expect(sha256Hex(files["document.pdf"]!)).toBe(pdfSha);
      const notice = await callApi(env.app, `/contracts/${fc.contractId}/completion-notice`, { session });
      expect(((await notice.json()) as { message: string }).message).toContain(pdfSha);

      expect(files["tsa/response.tsr"]).toBeDefined();
      expect(tsa.provider.calls).toBe(2);

      expect(pdfTimestamp).toEqual({ version_no: 0, gen_time: expect.any(String), revocation_status: "included" });
      expect(auditTypes).toContain("TSA_DOC_TIMESTAMP_ATTACHED");
      expect(manifest.final_pdf.doc_timestamp_status).toBe("attached");
      expect(manifest.final_pdf.doc_timestamp_failure_code).toBeNull();
      expect(manifest.final_pdf.doc_timestamp).toEqual({
        gen_time: pdfTimestamp!.gen_time,
        accredited: null,
        revocation_status: "included",
      });

      const detail = (await (await callApi(env.app, `/contracts/${fc.contractId}`, { session })).json()) as {
        docTimestamp: { genTime: string; label: string; revocationStatus: string } | null;
      };
      expect(detail.docTimestamp).toEqual({ genTime: pdfTimestamp!.gen_time, label: "認定でない TSA", revocationStatus: "included" });

      // A later final-PDF version (version_no 1) is what latestFinalPdf returns once it exists.
      const contract = env.db.query("SELECT tenant_id, current_version FROM contracts WHERE id = ?1").get(fc.contractId) as {
        tenant_id: string;
        current_version: number;
      };
      const v1 = new Uint8Array([...finalPdf.bytes, 0x0a]);
      const blob = env.deps.blobStore.putBlob(v1, {
        tenantId: contract.tenant_id,
        objectId: `${fc.contractId}#final-v1`,
        version: contract.current_version,
        contentType: "application/pdf",
      });
      env.db
        .query(
          `INSERT INTO final_pdf_versions (contract_id, document_version, version_no, sha256, size_bytes, storage_key, wrapped_dek_json, created_at)
           VALUES (?1, ?2, 1, ?3, ?4, ?5, ?6, ?7)`
        )
        .run(fc.contractId, contract.current_version, blob.sha256, v1.length, blob.storageKey, blob.wrappedDekJson, new Date().toISOString());
      const latest = latestFinalPdf(env.deps, fc.contractId)!;
      expect(latest.versionNo).toBe(1);
      expect(latest.sha256).toBe(sha256Hex(v1));
      expect(Buffer.from(latest.bytes).equals(Buffer.from(v1))).toBe(true);
    } finally {
      env.close();
    }
  });

  test("a package whose final PDF carries a document timestamp verifies", async () => {
    const tsa = await createTestTsa();
    const { env, zipBytes, finalPdf } = await complete(tsa, { enabled: true });
    try {
      expect(listDocTimestamps(finalPdf.bytes)).toHaveLength(1);
      const report = await verifyEvidencePackageOffline({ zipBytes }, { trustedTsaRootPem: tsa.rootPem, packageSha256: sha256Hex(zipBytes) });
      expect(report.checks.finalPdfRendering).toEqual({
        status: "valid",
        detail: "document.pdf equals the frozen PDF with the consented stamps drawn and its document timestamp",
      });
      expect(report.overallStatus).toBe("valid");
    } finally {
      env.close();
    }
  });

  test("verifies a package without document-frozen.pdf", async () => {
    const tsa = await createTestTsa();
    const { env, fc, zipBytes, files } = await complete(tsa, { enabled: true });
    try {
      expect(Object.keys(files)).not.toContain("document-frozen.pdf");
      const doc = files["document.pdf"]!;
      expect(listDocTimestamps(doc)).toHaveLength(1);
      const report = await verifyEvidencePackageOffline({ zipBytes }, { trustedTsaRootPem: tsa.rootPem, packageSha256: sha256Hex(zipBytes) });
      for (const key of ["packageStructure", "documentHash", "finalPdfRendering", "completionCertificate", "auditChain", "tsaTimestamp"] as const) {
        expect({ key, status: report.checks[key].status }).toEqual({ key, status: "valid" });
      }
      expect(report.checks.signerConsents.map((c) => c.status)).toEqual(["valid"]);
      expect(report.overallStatus).toBe("valid");

      // The first byte of document.pdf changed, with the manifest's final-PDF hashes made to match: only the frozen PDF's
      // own hash (the prefix) is left to catch it. The manifest changed, so the anchor is the signer's key fingerprint.
      const m = decodeStrictCbor<{ final_pdf: { sha256: string; sha384: string } }>(files["evidence.cbor"]!);
      const tampered = doc.slice();
      tampered[0] = tampered[0]! ^ 0x01;
      m.final_pdf.sha256 = sha256Hex(tampered);
      m.final_pdf.sha384 = createHash("sha384").update(tampered).digest("hex");
      const forged = zipSync({ ...files, "document.pdf": tampered, "evidence.cbor": encodeCanonicalCbor(m) });
      const dir = `signer-consents/000001-${fc.signers[0]!.contractSignerId}/`;
      const fingerprint = signerKeyFingerprint(files[dir + "webauthn-credential-public-key.cose"]!, files[dir + "mldsa65-public-key.bin"]!);
      const bad = await verifyEvidencePackageOffline({ zipBytes: forged }, { trustedTsaRootPem: tsa.rootPem, trustedSignerKeyFingerprints: [fingerprint] });
      expect(bad.checks.documentHash.status).toBe("invalid");
      // Never rendered from a start that is not the frozen PDF: that would rebuild the forged document.pdf itself.
      expect(bad.checks.finalPdfRendering.status).toBe("invalid");
      expect(bad.checks.finalPdfRendering.detail).toStartWith("FROZEN_PDF_MISMATCH");
      expect(bad.overallStatus).toBe("invalid");

      // A size that is no byte count of document.pdf (CBOR decodes one of 2^53 or more as a BigInt) is invalid, not a crash.
      for (const size of [2n ** 60n, 0, -1, 1.5, doc.length + 1]) {
        const mf = decodeStrictCbor<{ frozen_pdf: { size_bytes: number | bigint } }>(files["evidence.cbor"]!);
        mf.frozen_pdf.size_bytes = size;
        const zip = zipSync({ ...files, "evidence.cbor": encodeCanonicalCbor(mf) });
        const sized = await verifyEvidencePackageOffline({ zipBytes: zip }, { trustedTsaRootPem: tsa.rootPem, trustedSignerKeyFingerprints: [fingerprint] });
        expect({ size: String(size), hash: sized.checks.documentHash.status, render: sized.checks.finalPdfRendering.detail.split(":")[0] }).toEqual({
          size: String(size),
          hash: "invalid",
          render: "FROZEN_PDF_MISMATCH",
        });
        expect(sized.overallStatus).toBe("invalid");
      }
    } finally {
      env.close();
    }
  });

  test("the verify report gives the manifest's doc timestamp only for a valid result anchored by the ZIP SHA-256", async () => {
    const tsa = await createTestTsa();
    const { env, fc, zipBytes, files, manifest } = await complete(tsa, { enabled: true });
    try {
      const verify = (zip: Uint8Array, bundle: VerifierTrustBundle) =>
        verifyEvidencePackageOffline({ zipBytes: zip }, { trustedTsaRootPem: tsa.rootPem, ...bundle });

      const anchored = await verify(zipBytes, { packageSha256: sha256Hex(zipBytes) });
      expect(anchored.overallStatus).toBe("valid");
      expect(anchored.checks.documentHash.docTimestamp).toEqual(manifest.final_pdf.doc_timestamp!);

      const unanchored = await verify(zipBytes, {});
      expect(unanchored.overallStatus).toBe("indeterminate");
      expect(unanchored.checks.documentHash.docTimestamp).toBeUndefined();

      // Signer key fingerprints make the result valid but do not cover the manifest's doc_timestamp.
      const dir = `signer-consents/000001-${fc.signers[0]!.contractSignerId}/`;
      const fingerprint = signerKeyFingerprint(files[dir + "webauthn-credential-public-key.cose"]!, files[dir + "mldsa65-public-key.bin"]!);
      const byKeys = await verify(zipBytes, { trustedSignerKeyFingerprints: [fingerprint] });
      expect(byKeys.overallStatus).toBe("valid");
      expect(byKeys.checks.documentHash.docTimestamp).toBeUndefined();

      // A malformed accreditation claim is never shown, even in an anchored ZIP.
      const m = decodeStrictCbor<{ final_pdf: FinalPdfManifest }>(files["evidence.cbor"]!);
      m.final_pdf.doc_timestamp!.accredited = { service_id: "svc-x", service_name: "", list_date: "2026-12-01" };
      const forged = zipSync({ ...files, "evidence.cbor": encodeCanonicalCbor(m) });
      const forgedReport = await verify(forged, { packageSha256: sha256Hex(forged) });
      expect(forgedReport.overallStatus).toBe("valid");
      expect(forgedReport.checks.documentHash.docTimestamp).toBeUndefined();
    } finally {
      env.close();
    }
  });

  test("a stamp that throws an error without a message still records the failure", async () => {
    const tsa = await createTestTsa();
    let first = true;
    const provider: TimestampProvider = {
      providerId: tsa.provider.providerId,
      async submit(tsq) {
        if (first) {
          first = false;
          throw new Error();
        }
        return tsa.provider.submit(tsq);
      },
    };
    const { env, manifest, finalPdf, auditTypes } = await complete(tsa, { enabled: true, provider });
    try {
      expect(listDocTimestamps(finalPdf.bytes)).toHaveLength(0);
      expect(auditTypes).toContain("TSA_DOC_TIMESTAMP_FAILED");
      expect(manifest.final_pdf.doc_timestamp_status).toBe("failed");
      expect(manifest.final_pdf.doc_timestamp_failure_code).toBe("TSA_DOC_TIMESTAMP_FAILED");
    } finally {
      env.close();
    }
  });

  test("no document timestamp when the TSA is disabled", async () => {
    const tsa = await createTestTsa();
    const { env, manifest, finalPdf, auditTypes, pdfTimestamp } = await complete(tsa, { enabled: false });
    try {
      expect(auditTypes).toContain("ALL_PARTIES_COMPLETED");
      expect(listDocTimestamps(finalPdf.bytes)).toHaveLength(0);
      expect(tsa.provider.calls).toBe(0);
      expect(pdfTimestamp).toBeNull();
      expect(manifest.final_pdf.doc_timestamp).toBeNull();
      expect(manifest.final_pdf.doc_timestamp_status).toBe("not_requested");
      expect(manifest.final_pdf.doc_timestamp_failure_code).toBeNull();
    } finally {
      env.close();
    }
  });

  test("a failed document timestamp does not stop completion", async () => {
    const tsa = await createTestTsa();
    tsa.provider.failNext(1);
    const { env, files, manifest, finalPdf, auditTypes, pdfTimestamp } = await complete(tsa, { enabled: true });
    try {
      expect(auditTypes).toContain("ALL_PARTIES_COMPLETED");
      expect(auditTypes).toContain("TSA_DOC_TIMESTAMP_FAILED");
      expect(auditTypes).not.toContain("TSA_DOC_TIMESTAMP_ATTACHED");
      expect(listDocTimestamps(finalPdf.bytes)).toHaveLength(0);
      expect(pdfTimestamp).toBeNull();
      expect(manifest.final_pdf.sha256).toBe(sha256Hex(finalPdf.bytes));
      expect(manifest.final_pdf.doc_timestamp_status).toBe("failed");
      expect(manifest.final_pdf.doc_timestamp_failure_code).toBe("TSA_HTTP_503");
      expect(manifest.final_pdf.doc_timestamp).toBeNull();
      // The evidence seal still gets its own timestamp.
      expect(manifest.tsa.status).toBe("attached");
      expect(files["tsa/response.tsr"]).toBeDefined();
    } finally {
      env.close();
    }
  });

  test("a throwing revocation fetcher leaves the timestamp in, marked missing", async () => {
    const tsa = await createTestTsa({ ocspUrl: "http://ocsp.test.invalid/", crlUrl: "http://crl.test.invalid/crl" });
    const { env, fc, manifest, finalPdf, session, pdfTimestamp } = await complete(tsa, {
      enabled: true,
      revocation: {
        fetch: async () => {
          throw new Error("REVOCATION_HTTP_500");
        },
      },
    });
    try {
      expect(listDocTimestamps(finalPdf.bytes)).toHaveLength(1);
      expect(pdfTimestamp?.revocation_status).toBe("missing");
      expect(manifest.final_pdf.doc_timestamp_status).toBe("attached");
      expect(manifest.final_pdf.doc_timestamp?.revocation_status).toBe("missing");
      const detail = (await (await callApi(env.app, `/contracts/${fc.contractId}`, { session })).json()) as {
        docTimestamp: { revocationStatus: string } | null;
      };
      expect(detail.docTimestamp?.revocationStatus).toBe("missing");
    } finally {
      env.close();
    }
  });
});

const DAY = 86_400_000;

/**
 * A test TSA whose certificate lives 15 years from a base the test fixes, and whose genTime is the test's clock.
 * The revocation fetcher is a stub, so nothing leaves the process.
 */
async function renewalSetup(opts: { provider?: (tsa: TestTsa) => TimestampProvider } = {}) {
  const base = new Date(Math.floor(Date.now() / 1000) * 1000);
  let t = base.getTime();
  const now = () => new Date(t);
  const tsa = await createTestTsa({ ocspUrl: "http://ocsp.test.invalid/", notAfter: addMonthsClamped(base, 15 * 12), genTime: now });
  let revocationCalls = 0;
  const roots = [tsa.rootPem];
  const env = await createTestEnv("renewal", {
    tsa: {
      provider: opts.provider?.(tsa) ?? tsa.provider,
      trustedRootPems: roots,
      revocation: {
        fetch: async () => {
          revocationCalls++;
          throw new Error("REVOCATION_OFFLINE");
        },
      },
    },
  });
  const setTsa = (on: boolean) =>
    env.db.query("UPDATE tsa_settings SET enabled = ?1, admin_consented_at = ?2 WHERE id = 1").run(on ? 1 : 0, on ? new Date().toISOString() : null);
  return {
    env,
    tsa,
    setTsa,
    roots,
    now,
    base: base.getTime(),
    /** The due date of a contract stamped at the base: 9 years 11 months later (the certificate outlives it). */
    due: addMonthsClamped(base, 119).getTime(),
    at: (ms: number) => {
      t = ms;
    },
    run: () => runTimestampRenewalOnce({ db: env.db, blobStore: env.deps.blobStore, tsa: env.deps.tsa, now }),
    revocationCalls: () => revocationCalls,
  };
}

/** Polls until cond() holds; throws after ms so a test never hangs. */
async function waitFor(cond: () => boolean, ms = 10_000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error("waitFor timed out");
    await Bun.sleep(5);
  }
}

const renewalRow = (env: TestEnv, contractId: string) =>
  env.db.query("SELECT failure_count, last_failure_code, stopped_at FROM timestamp_renewals WHERE contract_id = ?1").get(contractId) as {
    failure_count: number;
    last_failure_code: string | null;
    stopped_at: string | null;
  } | null;

const auditMetadata = (env: TestEnv, contractId: string, eventType: string) =>
  (
    env.db
      .query("SELECT event_cbor FROM audit_events WHERE event_type = ?1 AND object_id = ?2 ORDER BY sequence")
      .all(eventType, contractId) as Array<{ event_cbor: Uint8Array }>
  ).map((r) => decodeStrictCbor<{ metadata: Record<string, unknown> }>(r.event_cbor).metadata);

const zipOf = (env: TestEnv, contractId: string) =>
  loadEvidenceZip(env, (env.db.query("SELECT id FROM evidence_packages WHERE contract_id = ?1").get(contractId) as { id: string }).id).zipBytes;

const innerTokenNotAfter = (env: TestEnv, contractId: string) =>
  (
    env.db.query("SELECT tsa_cert_not_after FROM timestamp_receipts WHERE contract_id = ?1 AND status = 'attached'").get(contractId) as {
      tsa_cert_not_after: string;
    }
  ).tsa_cert_not_after;

const pdfVersions = (env: TestEnv, contractId: string) =>
  (env.db.query("SELECT COUNT(*) AS n FROM final_pdf_versions WHERE contract_id = ?1").get(contractId) as { n: number }).n;

describe("timestamp renewal job", () => {
  test("renews the PDF and the package on the due date, not a day before", async () => {
    const s = await renewalSetup();
    try {
      s.setTsa(true);
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      const zipBefore = sha256Hex(zipOf(s.env, fc.contractId));
      const v0 = latestFinalPdf(s.env.deps, fc.contractId)!;
      const calls = s.tsa.provider.calls;

      s.at(s.due - DAY);
      expect(await s.run()).toEqual({ renewed: 0, failed: 0, skippedNoTsa: 0 });
      expect(s.tsa.provider.calls).toBe(calls);

      s.at(s.due);
      expect(await s.run()).toEqual({ renewed: 1, failed: 0, skippedNoTsa: 0 });
      expect(s.tsa.provider.calls).toBe(calls + 2);
      expect(s.revocationCalls()).toBeGreaterThan(0);

      const v1 = latestFinalPdf(s.env.deps, fc.contractId)!;
      expect(v1.versionNo).toBe(1);
      expect(Buffer.from(v1.bytes.subarray(0, v0.bytes.length)).equals(Buffer.from(v0.bytes))).toBe(true);
      expect(listDocTimestamps(v1.bytes)).toHaveLength(2);
      const ts1 = s.env.db
        .query("SELECT gen_time FROM pdf_timestamps WHERE contract_id = ?1 AND version_no = 1")
        .get(fc.contractId) as { gen_time: string };
      expect(ts1.gen_time).toBe(new Date(s.due).toISOString());

      const zip = zipOf(s.env, fc.contractId);
      expect(sha256Hex(zip)).toBe(zipBefore);
      const record = evidenceRecordOf(s.env.db, fc.contractId)!;
      const verified = await verifyEvidenceRecord(record, new Uint8Array(createHash("sha256").update(zip).digest()), {
        trustedRootPems: [s.tsa.rootPem],
        innerTokenNotAfter: innerTokenNotAfter(s.env, fc.contractId),
      });
      expect(verified.status).toBe("valid");
      expect(verified.chain.map((e) => e.genTime)).toEqual([new Date(s.due).toISOString()]);

      const session = sessionFor(s.env, fc.tenantId, fc.ownerUserId);
      const adminPdf = await callApi(s.env.app, `/contracts/${fc.contractId}/documents/1`, { session });
      expect(sha256Hex(new Uint8Array(await adminPdf.arrayBuffer()))).toBe(v1.sha256);
      const signer = createSignerSession(s.env.db, { tenantId: fc.tenantId, signerIdentityId: fc.signers[0]!.signerIdentityId });
      const signerPdf = await s.env.app.fetch(
        new Request(`${TEST_ORIGIN}/api/v1/signer-portal/contracts/${fc.contractId}/final.pdf`, {
          headers: { Origin: TEST_ORIGIN, Cookie: `jc_signer_session=${signer.rawToken}` },
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(signerPdf.status).toBe(200);
      expect(sha256Hex(new Uint8Array(await signerPdf.arrayBuffer()))).toBe(v1.sha256);

      const genTime = new Date(s.due).toISOString();
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWED")).toEqual([
        { target: "pdf", genTime, tsa: "DigiCert", accredited: null },
        { target: "zip", genTime, tsa: "DigiCert", accredited: null },
      ]);
      const detail = (await (await callApi(s.env.app, `/contracts/${fc.contractId}`, { session })).json()) as {
        latestDocTimestamp: { versionNo: number; genTime: string } | null;
      };
      expect(detail.latestDocTimestamp).toEqual({ versionNo: 1, genTime });

      // Nothing more is due until a month before the certificate expires; then both are renewed again.
      expect(await s.run()).toEqual({ renewed: 0, failed: 0, skippedNoTsa: 0 });
      const next = addMonthsClamped(addMonthsClamped(new Date(s.base), 15 * 12), -1).getTime();
      s.at(next - DAY);
      expect(await s.run()).toEqual({ renewed: 0, failed: 0, skippedNoTsa: 0 });
      s.at(next);
      // The certificate has a month left, so the new timestamps are due again at once: kept, but counted as a failure.
      expect(await s.run()).toEqual({ renewed: 0, failed: 1, skippedNoTsa: 0 });
      const v2 = latestFinalPdf(s.env.deps, fc.contractId)!;
      expect(v2.versionNo).toBe(2);
      expect(Buffer.from(v2.bytes.subarray(0, v1.bytes.length)).equals(Buffer.from(v1.bytes))).toBe(true);
      expect(listDocTimestamps(v2.bytes)).toHaveLength(3);
      expect(sha256Hex(zipOf(s.env, fc.contractId))).toBe(zipBefore);
      const renewedTwice = await verifyEvidenceRecord(evidenceRecordOf(s.env.db, fc.contractId)!, new Uint8Array(createHash("sha256").update(zip).digest()), {
        trustedRootPems: [s.tsa.rootPem],
        innerTokenNotAfter: innerTokenNotAfter(s.env, fc.contractId),
      });
      expect(renewedTwice.status).toBe("valid");
      expect(renewedTwice.chain.map((e) => e.genTime)).toEqual([genTime, new Date(next).toISOString()]);
      expect(renewalRow(s.env, fc.contractId)).toEqual({ failure_count: 1, last_failure_code: "NEW_TIMESTAMP_EXPIRES_TOO_SOON", stopped_at: null });
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWAL_FAILED")).toEqual([
        { target: "pdf", tsa: "DigiCert", failureCode: "NEW_TIMESTAMP_EXPIRES_TOO_SOON" },
        { target: "zip", tsa: "DigiCert", failureCode: "NEW_TIMESTAMP_EXPIRES_TOO_SOON" },
      ]);
      // The next pass does not renew it again.
      s.at(next + 6 * 3_600_000);
      expect(await s.run()).toEqual({ renewed: 0, failed: 0, skippedNoTsa: 0 });
      expect(latestFinalPdf(s.env.deps, fc.contractId)!.versionNo).toBe(2);
    } finally {
      s.env.close();
    }
  });

  test("stops after six failures in a row, waits 24 hours between tries and starts again when the TSA is saved", async () => {
    const s = await renewalSetup();
    try {
      s.setTsa(true);
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      const session = sessionFor(s.env, fc.tenantId, fc.ownerUserId);
      s.tsa.provider.failNext(1_000);

      s.at(s.due);
      expect(await s.run()).toEqual({ renewed: 0, failed: 1, skippedNoTsa: 0 });
      expect(renewalRow(s.env, fc.contractId)).toEqual({ failure_count: 1, last_failure_code: "TSA_HTTP_503", stopped_at: null });
      let calls = s.tsa.provider.calls;
      s.at(s.due + 23 * 3_600_000);
      expect(await s.run()).toEqual({ renewed: 0, failed: 0, skippedNoTsa: 0 });
      expect(s.tsa.provider.calls).toBe(calls);

      for (let day = 1; day <= 5; day++) {
        s.at(s.due + day * DAY);
        expect(await s.run()).toEqual({ renewed: 0, failed: 1, skippedNoTsa: 0 });
      }
      const stopped = renewalRow(s.env, fc.contractId)!;
      expect(stopped.failure_count).toBe(6);
      expect(stopped.stopped_at).not.toBeNull();
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWAL_FAILED")).toHaveLength(12);
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWAL_FAILED")[0]).toEqual({ target: "pdf", tsa: "DigiCert", failureCode: "TSA_HTTP_503" });

      calls = s.tsa.provider.calls;
      s.at(s.due + 6 * DAY);
      expect(await s.run()).toEqual({ renewed: 0, failed: 0, skippedNoTsa: 0 });
      expect(s.tsa.provider.calls).toBe(calls);

      const status = (await (await callApi(s.env.app, "/timestamps/renewal-status", { session })).json()) as ReturnType<typeof listRenewalWarnings>;
      expect(status).toEqual({
        failing: [{ contractId: fc.contractId, title: "業務委託契約", failureCount: 6, lastFailureCode: "TSA_HTTP_503", stopped: true }],
        dueWithoutTsa: [],
      });

      const saved = await callApi(s.env.app, "/settings/timestamp", {
        method: "PUT",
        session,
        body: { kind: "custom", displayName: "試験 TSA", endpoint: "https://tsa.test.invalid/tsr", authMethod: "none", trustedRootPem: s.tsa.rootPem, enabled: true, consented: true },
      });
      expect(saved.status).toBe(200);
      expect(renewalRow(s.env, fc.contractId)).toMatchObject({ failure_count: 0, stopped_at: null });

      s.tsa.provider.failNext(0);
      expect(await s.run()).toEqual({ renewed: 1, failed: 0, skippedNoTsa: 0 });
      expect(latestFinalPdf(s.env.deps, fc.contractId)!.versionNo).toBe(1);
      expect(evidenceRecordOf(s.env.db, fc.contractId)).not.toBeNull();
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWED").map((m) => m["tsa"])).toEqual(["試験 TSA", "試験 TSA"]);
    } finally {
      s.env.close();
    }
  });

  test("warns about a renewal due within 120 days while no TSA is enabled", async () => {
    const s = await renewalSetup();
    try {
      s.setTsa(true);
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      s.setTsa(false);

      const dueAt = new Date(s.due).toISOString();
      expect(listRenewalWarnings(s.env.db, new Date(s.due - 120 * DAY), false).dueWithoutTsa).toEqual([
        { contractId: fc.contractId, title: "業務委託契約", dueAt },
      ]);
      expect(listRenewalWarnings(s.env.db, new Date(s.due - 121 * DAY), false).dueWithoutTsa).toEqual([]);
      expect(listRenewalWarnings(s.env.db, new Date(s.due - 120 * DAY), true).dueWithoutTsa).toEqual([]);

      const calls = s.tsa.provider.calls;
      s.at(s.due);
      expect(await s.run()).toEqual({ renewed: 0, failed: 0, skippedNoTsa: 1 });
      expect(s.tsa.provider.calls).toBe(calls);
    } finally {
      s.env.close();
    }
  });

  test("backfills a contract completed while the TSA was off", async () => {
    const s = await renewalSetup();
    try {
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      expect(listDocTimestamps(latestFinalPdf(s.env.deps, fc.contractId)!.bytes)).toHaveLength(0);
      expect(listRenewalWarnings(s.env.db, new Date(), false).dueWithoutTsa.map((w) => w.contractId)).toEqual([fc.contractId]);

      s.setTsa(true);
      expect(await s.run()).toEqual({ renewed: 1, failed: 0, skippedNoTsa: 0 });
      const v1 = latestFinalPdf(s.env.deps, fc.contractId)!;
      expect(v1.versionNo).toBe(1);
      expect(listDocTimestamps(v1.bytes)).toHaveLength(1);
      const zip = zipOf(s.env, fc.contractId);
      const verified = await verifyEvidenceRecord(evidenceRecordOf(s.env.db, fc.contractId)!, new Uint8Array(createHash("sha256").update(zip).digest()), {
        trustedRootPems: [s.tsa.rootPem],
      });
      expect(verified.status).toBe("valid");
      expect(await s.run()).toEqual({ renewed: 0, failed: 0, skippedNoTsa: 0 });
    } finally {
      s.env.close();
    }
  });

  test("a PDF with a document timestamp and a package without a token gets only the evidence record", async () => {
    // The second request at completion (the package's own timestamp) fails.
    const s = await renewalSetup({
      provider: (tsa) => {
        let n = 0;
        return {
          providerId: tsa.provider.providerId,
          submit: async (tsq) => {
            if (++n === 2) throw new Error("TSA_HTTP_503");
            return tsa.provider.submit(tsq);
          },
        };
      },
    });
    try {
      s.setTsa(true);
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      expect(listDocTimestamps(latestFinalPdf(s.env.deps, fc.contractId)!.bytes)).toHaveLength(1);
      expect(evidenceRecordOf(s.env.db, fc.contractId)).toBeNull();

      expect(await s.run()).toEqual({ renewed: 1, failed: 0, skippedNoTsa: 0 });
      expect(pdfVersions(s.env, fc.contractId)).toBe(0);
      expect(evidenceRecordOf(s.env.db, fc.contractId)).not.toBeNull();
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWED").map((m) => m["target"])).toEqual(["zip"]);
    } finally {
      s.env.close();
    }
  });

  test("does not extend a timestamp whose certificate has already expired", async () => {
    const s = await renewalSetup();
    try {
      s.setTsa(true);
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      const calls = s.tsa.provider.calls;

      // The 15-year certificate of both earlier timestamps has run out.
      s.at(addMonthsClamped(new Date(s.base), 15 * 12).getTime() + DAY);
      expect(await s.run()).toEqual({ renewed: 0, failed: 1, skippedNoTsa: 0 });
      expect(s.tsa.provider.calls).toBe(calls);
      expect(renewalRow(s.env, fc.contractId)).toEqual({ failure_count: 1, last_failure_code: "PREVIOUS_TIMESTAMP_EXPIRED", stopped_at: null });
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWAL_FAILED")).toEqual([
        { target: "pdf", tsa: "DigiCert", failureCode: "PREVIOUS_TIMESTAMP_EXPIRED" },
        { target: "zip", tsa: "DigiCert", failureCode: "PREVIOUS_TIMESTAMP_EXPIRED" },
      ]);
      expect(pdfVersions(s.env, fc.contractId)).toBe(0);
      expect(evidenceRecordOf(s.env.db, fc.contractId)).toBeNull();
      expect(listRenewalWarnings(s.env.db, new Date(), true).failing).toMatchObject([
        { contractId: fc.contractId, failureCount: 1, lastFailureCode: "PREVIOUS_TIMESTAMP_EXPIRED", stopped: false },
      ]);
    } finally {
      s.env.close();
    }
  });

  test("processes at most 20 contracts per run", async () => {
    const s = await renewalSetup();
    try {
      s.setTsa(true);
      const first = await createFrozenContract(s.env, { parties: [sato] });
      const contracts: FrozenContract[] = [first];
      for (let i = 1; i < 25; i++) {
        const party = { ...sato, email: `sato${i}@example.jp` };
        contracts.push(await addFrozenContract(s.env, { tenantId: first.tenantId, ownerUserId: first.ownerUserId, parties: [party] }));
      }
      // Contract i is stamped i minutes after the base; the run must take the 20 earliest due dates.
      for (const [i, fc] of contracts.entries()) {
        s.at(s.base + i * 60_000);
        await signAllParties(s.env, fc);
      }
      const dueOf = (fc: FrozenContract) => {
        const r = s.env.db
          .query("SELECT gen_time, tsa_cert_not_after FROM pdf_timestamps WHERE contract_id = ?1 AND version_no = 0")
          .get(fc.contractId) as { gen_time: string; tsa_cert_not_after: string };
        return renewalDueAt({ genTime: new Date(r.gen_time), certNotAfter: new Date(r.tsa_cert_not_after) }).getTime();
      };
      const byDue = [...contracts].sort((a, b) => dueOf(a) - dueOf(b));
      s.at(Math.max(...contracts.map(dueOf)));
      expect(await s.run()).toEqual({ renewed: 20, failed: 0, skippedNoTsa: 0 });
      expect(byDue.map((fc) => pdfVersions(s.env, fc.contractId))).toEqual([...Array(20).fill(1), ...Array(5).fill(0)]);
      expect(await s.run()).toEqual({ renewed: 5, failed: 0, skippedNoTsa: 0 });
      expect(contracts.map((fc) => pdfVersions(s.env, fc.contractId))).toEqual(Array(25).fill(1));
    } finally {
      s.env.close();
    }
  }, 180_000);

  test("the job never runs two passes at once", async () => {
    let release = () => {};
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    let entered = 0;
    const s = await renewalSetup({
      provider: (tsa) => ({
        providerId: tsa.provider.providerId,
        submit: async (tsq) => {
          if (++entered === 1) await held;
          return tsa.provider.submit(tsq);
        },
      }),
    });
    try {
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      s.setTsa(true);
      const job = startTimestampRenewalJob({ db: s.env.db, blobStore: s.env.deps.blobStore, tsa: s.env.deps.tsa }, 5, 5);
      let enteredWhileHeld = 0;
      try {
        await waitFor(() => entered === 1);
        // Many 5 ms ticks pass while the first pass is held at the TSA; another pass would reach the TSA too.
        await Bun.sleep(100);
        enteredWhileHeld = entered;
      } finally {
        release();
        job.stop();
      }
      await waitFor(() => evidenceRecordOf(s.env.db, fc.contractId) !== null);
      expect(enteredWhileHeld).toBe(1);
      expect(latestFinalPdf(s.env.deps, fc.contractId)!.versionNo).toBe(1);
    } finally {
      s.env.close();
    }
  });

  test("the first pass runs soon after start, and stop() clears both timers", async () => {
    const s = await renewalSetup();
    try {
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      s.setTsa(true);
      const deps = { db: s.env.db, blobStore: s.env.deps.blobStore, tsa: s.env.deps.tsa };
      const HOUR = 3_600_000;
      // Stopped before the first pass or the interval fires: nothing runs.
      startTimestampRenewalJob(deps, HOUR, 20).stop();
      startTimestampRenewalJob(deps, 20, HOUR).stop();
      await Bun.sleep(150);
      expect(s.tsa.provider.calls).toBe(0);

      const job = startTimestampRenewalJob(deps, HOUR, 10);
      try {
        await waitFor(() => evidenceRecordOf(s.env.db, fc.contractId) !== null);
      } finally {
        job.stop();
      }
      expect(latestFinalPdf(s.env.deps, fc.contractId)!.versionNo).toBe(1);
      expect(s.tsa.provider.calls).toBe(2);
    } finally {
      s.env.close();
    }
  });

  test("retries a failed target that is not due on its own, then clears the failure", async () => {
    // Submits are numbered from 1; those in failAt throw. The second at completion is the package's own timestamp.
    const failAt = new Set([2]);
    let n = 0;
    const s = await renewalSetup({
      provider: (tsa) => ({
        providerId: tsa.provider.providerId,
        submit: async (tsq) => {
          if (failAt.has(++n)) throw new Error("TSA_HTTP_503");
          return tsa.provider.submit(tsq);
        },
      }),
    });
    try {
      s.setTsa(true);
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      // The package gets its first timestamp 30 days later, so it is due 30 days after the PDF.
      s.at(s.base + 30 * DAY);
      expect(await s.run()).toEqual({ renewed: 1, failed: 0, skippedNoTsa: 0 });

      // On the PDF's due date both are renewed: the PDF succeeds, the package (not due on its own) fails.
      failAt.add(n + 2);
      s.at(s.due);
      expect(await s.run()).toEqual({ renewed: 0, failed: 1, skippedNoTsa: 0 });
      expect(pdfVersions(s.env, fc.contractId)).toBe(1);
      expect(renewalRow(s.env, fc.contractId)).toMatchObject({ failure_count: 1, last_failure_code: "TSA_HTTP_503" });

      s.at(s.due + DAY);
      expect(await s.run()).toEqual({ renewed: 1, failed: 0, skippedNoTsa: 0 });
      expect(pdfVersions(s.env, fc.contractId)).toBe(1);
      expect(renewalRow(s.env, fc.contractId)).toMatchObject({ failure_count: 0, last_failure_code: null });
      expect(listRenewalWarnings(s.env.db, new Date(s.due + DAY), true).failing).toEqual([]);
      const zip = zipOf(s.env, fc.contractId);
      const verified = await verifyEvidenceRecord(evidenceRecordOf(s.env.db, fc.contractId)!, new Uint8Array(createHash("sha256").update(zip).digest()), {
        trustedRootPems: [s.tsa.rootPem],
      });
      expect(verified.chain.map((e) => e.genTime)).toEqual([new Date(s.base + 30 * DAY).toISOString(), new Date(s.due + DAY).toISOString()]);
    } finally {
      s.env.close();
    }
  });

  test("does not store a renewal whose TSA time falls on or after the previous certificate's expiry", async () => {
    let renewer: TestTsa | null = null;
    const s = await renewalSetup({
      provider: (tsa) => ({ providerId: tsa.provider.providerId, submit: (tsq) => (renewer ?? tsa).provider.submit(tsq) }),
    });
    try {
      s.setTsa(true);
      const fc = await createFrozenContract(s.env, { parties: [sato] });
      await signAllParties(s.env, fc);
      // A second TSA, with a longer certificate, whose clock runs two days ahead of the run.
      renewer = await createTestTsa({ notAfter: addMonthsClamped(new Date(s.base), 20 * 12), genTime: () => new Date(s.now().getTime() + 2 * DAY) });
      s.roots.push(renewer.rootPem);

      // At the run's start the earlier certificate still has a day; at the TSA's time it has run out.
      s.at(addMonthsClamped(new Date(s.base), 15 * 12).getTime() - DAY);
      expect(await s.run()).toEqual({ renewed: 0, failed: 1, skippedNoTsa: 0 });
      expect(renewer.provider.calls).toBe(2);
      expect(pdfVersions(s.env, fc.contractId)).toBe(0);
      expect(evidenceRecordOf(s.env.db, fc.contractId)).toBeNull();
      expect(renewalRow(s.env, fc.contractId)).toEqual({ failure_count: 1, last_failure_code: "PREVIOUS_TIMESTAMP_EXPIRED", stopped_at: null });
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWED")).toEqual([]);
      expect(auditMetadata(s.env, fc.contractId, "TIMESTAMP_RENEWAL_FAILED").map((m) => m["failureCode"])).toEqual([
        "PREVIOUS_TIMESTAMP_EXPIRED",
        "PREVIOUS_TIMESTAMP_EXPIRED",
      ]);
    } finally {
      s.env.close();
    }
  });

  test("the manual TSA retry endpoint is gone", async () => {
    const env = await createTestEnv("renewal-retry");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      expect((await callApi(env.app, "/timestamps/any-receipt/retry", { method: "POST", session })).status).toBe(404);
    } finally {
      env.close();
    }
  });
});
