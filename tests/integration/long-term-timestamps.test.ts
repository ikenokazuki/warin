import { describe, expect, test } from "bun:test";
import { zipSync } from "fflate";
import { latestFinalPdf } from "../../src/contracts/downloads.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { signerKeyFingerprint } from "../../src/crypto/pqc/mldsa.ts";
import type { RevocationFetcher } from "../../src/evidence/revocation.ts";
import type { TimestampProvider } from "../../src/evidence/tsa.ts";
import { verifyEvidencePackageOffline, type VerifierTrustBundle } from "../../src/evidence/verifier.ts";
import { listDocTimestamps } from "../../src/pdf/doc-timestamp.ts";
import {
  callApi,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  sessionFor,
  signAllParties,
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
