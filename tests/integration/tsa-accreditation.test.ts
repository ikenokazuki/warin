import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";
import { zipSync } from "fflate";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { formatJapanTime } from "../../src/contracts/messages.ts";
import { listSignerPortalContracts } from "../../src/contracts/signer-portal.ts";
import type { AccreditedTsaList } from "../../src/evidence/accredited-tsa.ts";
import { verifyEvidencePackageOffline, type VerifierTrustBundle } from "../../src/evidence/verifier.ts";
import { createFrozenContract, createTestEnv, loadEvidenceZip, signAllParties, type TestEnv } from "../helpers/app-fixture.ts";
import { createTestTsa } from "../helpers/test-tsa.ts";

const LABEL = "総務大臣の認定を受けた時刻認証業務（試験サービス）によるタイムスタンプ";
const party = (n: string, email: string) => ({ displayName: n, organizationName: `${n}株式会社`, email });

function listFor(signerCertDer: Uint8Array | null): AccreditedTsaList {
  return {
    listDate: "2026-12-01",
    sourceUrl: "https://example.invalid/list",
    services: [
      {
        id: "svc-test",
        name: "試験サービス",
        provider: "試験株式会社",
        certificates: signerCertDer
          ? [
              {
                sha256: createHash("sha256").update(signerCertDer).digest("hex"),
                subject: "CN=Test TSA Signer",
                notAfter: "2099-12-31",
                firstListed: "2026-01-01",
                lastListed: null,
              },
            ]
          : [],
      },
    ],
  };
}

async function sealed(listed: boolean) {
  const tsa = await createTestTsa();
  const list = listFor(listed ? tsa.signerCertDer : null);
  const env = await createTestEnv("tsa-accreditation", {
    tsa: { provider: tsa.provider, trustedRootPems: [tsa.rootPem], accreditedList: list },
  });
  env.db
    .query(
      "UPDATE tsa_settings SET kind = 'accredited', accredited_service_id = 'svc-test', display_name = '試験サービス', enabled = 1, admin_consented_at = ?1 WHERE id = 1"
    )
    .run(new Date().toISOString());
  const fc = await createFrozenContract(env, { parties: [party("佐藤", "sato@example.jp"), party("鈴木", "suzuki@example.jp")] });
  const pkgId = await signAllParties(env, fc);
  const { zipBytes, files } = loadEvidenceZip(env, pkgId);
  const manifest = decodeStrictCbor<{
    tsa: { kind: string | null; display_name: string | null; cert_not_after: string | null; accredited: { service_id: string; service_name: string; list_date: string } | null };
  }>(files["evidence.cbor"]!);
  const cert = JSON.parse(Buffer.from(files["completion-certificate.json"]!).toString("utf8")) as { tsa: { genTime: string | null } };
  const pdf = await getDocument({ data: new Uint8Array(files["completion-certificate.pdf"]!), useSystemFonts: true }).promise;
  let pdfText = "";
  for (let i = 1; i <= pdf.numPages; i++) {
    pdfText += (await (await pdf.getPage(i)).getTextContent()).items.map((it) => ("str" in it ? it.str : "")).join("");
  }
  return { env, tsa, fc, zipBytes, manifest, cert, pdfText };
}

/** Anchored by the ZIP SHA-256, as from the completion notice: the only case that returns the seal-time claim. */
const verifyTsa = async (env: TestEnv, zipBytes: Uint8Array, rootPem: string, list: AccreditedTsaList) =>
  (await verifyEvidencePackageOffline({ zipBytes }, { trustedTsaRootPem: rootPem, accreditedList: list, packageSha256: sha256Hex(zipBytes) }, {}))
    .checks.tsaTimestamp as unknown as {
    status: string;
    accreditedAtSeal: { serviceId: string } | null;
    accreditedNow: { serviceId: string } | null;
    accreditationMismatch: boolean;
  };

describe("TSA accreditation at seal time", () => {
  test("a listed TSA is sealed as accredited: manifest, certificate, verifier, signer dashboard", async () => {
    const { env, tsa, fc, zipBytes, manifest, cert, pdfText } = await sealed(true);
    try {
      expect(manifest.tsa.kind).toBe("accredited");
      expect(manifest.tsa.display_name).toBe("試験サービス");
      expect(manifest.tsa.cert_not_after).not.toBeNull();
      expect(manifest.tsa.accredited).toEqual({ service_id: "svc-test", service_name: "試験サービス", list_date: "2026-12-01" });
      expect(pdfText).toContain(LABEL);

      const row = env.db.query("SELECT gen_time FROM timestamp_receipts WHERE contract_id = ?1").get(fc.contractId) as { gen_time: string };
      expect(cert.tsa.genTime).toBe(row.gen_time);
      expect(pdfText).toContain(formatJapanTime(row.gen_time));

      const run = (list: AccreditedTsaList) =>
        verifyEvidencePackageOffline({ zipBytes }, { trustedTsaRootPem: tsa.rootPem, accreditedList: list }, {});
      const overallSame = (await run(listFor(tsa.signerCertDer))).overallStatus;
      expect((await run(listFor(null))).overallStatus).toBe(overallSame);
      const same = await verifyTsa(env, zipBytes, tsa.rootPem, listFor(tsa.signerCertDer));
      expect(same.status).toBe("valid");
      expect(same.accreditedAtSeal?.serviceId).toBe("svc-test");
      expect(same.accreditedNow?.serviceId).toBe("svc-test");
      expect(same.accreditationMismatch).toBe(false);

      const empty = await verifyTsa(env, zipBytes, tsa.rootPem, listFor(null));
      expect(empty.status).toBe("valid");
      expect(empty.accreditedAtSeal?.serviceId).toBe("svc-test");
      expect(empty.accreditedNow).toBeNull();
      expect(empty.accreditationMismatch).toBe(true);

      const identityId = (env.db.query("SELECT signer_identity_id AS id FROM contract_signers WHERE contract_id = ?1").get(fc.contractId) as { id: string }).id;
      const listed = listSignerPortalContracts(env.deps, identityId).find((c) => c.contractId === fc.contractId)!;
      expect(listed.downloads?.tsa.label).toBe(LABEL);
      expect(listed.downloads?.tsa.genTime).toBe(row.gen_time);
    } finally {
      env.close();
    }
  });

  test("an unlisted TSA is sealed as not accredited", async () => {
    const { env, manifest, pdfText, fc } = await sealed(false);
    try {
      expect(manifest.tsa.kind).toBe("accredited");
      expect(manifest.tsa.accredited).toBeNull();
      expect(pdfText).toContain("認定でない TSA");
      expect(pdfText).not.toContain(LABEL);
      const identityId = (env.db.query("SELECT signer_identity_id AS id FROM contract_signers WHERE contract_id = ?1").get(fc.contractId) as { id: string }).id;
      const listed = listSignerPortalContracts(env.deps, identityId).find((c) => c.contractId === fc.contractId)!;
      expect(listed.downloads?.tsa.label).toBe("認定でない TSA");
    } finally {
      env.close();
    }
  });

  const tampered = (zipBytes: Uint8Array, files: Record<string, Uint8Array>, accredited: unknown) => {
    const m = decodeStrictCbor<{ tsa: Record<string, unknown> }>(files["evidence.cbor"]!);
    m.tsa.accredited = accredited;
    return zipSync({ ...files, "evidence.cbor": encodeCanonicalCbor(m) });
  };
  type Tsa = { status: string; accreditedAtSeal?: unknown; accreditedNow?: unknown; accreditationMismatch?: boolean };
  const tsaOf = async (zip: Uint8Array, root: string, list: AccreditedTsaList, anchored = true) =>
    (await verifyEvidencePackageOffline({ zipBytes: zip }, { trustedTsaRootPem: root, accreditedList: list, ...(anchored ? { packageSha256: sha256Hex(zip) } : {}) }, {}))
      .checks.tsaTimestamp as unknown as Tsa;

  test("a forged accredited claim is flagged, and no claim is shown for a token that is not valid", async () => {
    const { env, tsa, zipBytes } = await sealed(false);
    try {
      const { files } = { files: (await import("fflate")).unzipSync(zipBytes) };
      const list = listFor(null);
      for (const forged of [
        { service_name: "X", list_date: "2026-12-01" },
        { service_id: null, service_name: "X", list_date: "2026-12-01" },
        { service_id: "svc-test", service_name: "", list_date: "2026-12-01" },
        { service_id: "svc-test", service_name: "X", list_date: "2026-12-01" },
      ]) {
        const r = await tsaOf(tampered(zipBytes, files, forged), tsa.rootPem, list);
        expect(r.status).toBe("valid");
        expect(r.accreditationMismatch).toBe(true);
      }
      // A well-formed claim the list does not confirm is a mismatch too.
      const claim = { service_id: "svc-test", service_name: "試験サービス", list_date: "2026-12-01" };
      expect((await tsaOf(tampered(zipBytes, files, claim), tsa.rootPem, list)).accreditationMismatch).toBe(true);
      // Same id, different name: flagged even though the list knows the id.
      const listed = listFor(tsa.signerCertDer);
      expect((await tsaOf(tampered(zipBytes, files, { ...claim, service_name: "X" }), tsa.rootPem, listed)).accreditationMismatch).toBe(true);
      expect((await tsaOf(tampered(zipBytes, files, claim), tsa.rootPem, listed)).accreditationMismatch).toBe(false);

      // Invalid token (wrong root): no accreditation fields at all.
      const other = await createTestTsa();
      const bad = await tsaOf(tampered(zipBytes, files, claim), other.rootPem, listed);
      expect(bad.status).toBe("invalid");
      expect("accreditedAtSeal" in bad).toBe(false);
      expect("accreditedNow" in bad).toBe(false);
      expect(bad.accreditationMismatch).toBeUndefined();
    } finally {
      env.close();
    }
  });

  test("the seal-time claim is returned only for a valid result anchored by the ZIP SHA-256; the verifier's own judgement always", async () => {
    const { env, tsa, zipBytes } = await sealed(true);
    try {
      const list = listFor(tsa.signerCertDer);
      const run = (trust: VerifierTrustBundle) =>
        verifyEvidencePackageOffline({ zipBytes }, { trustedTsaRootPem: tsa.rootPem, accreditedList: list, ...trust }, {});
      const shown = await run({ packageSha256: sha256Hex(zipBytes) });
      expect(shown.overallStatus).toBe("valid");
      expect(shown.checks.tsaTimestamp).toMatchObject({ status: "valid", accreditedAtSeal: { serviceId: "svc-test" }, accreditationMismatch: false });

      const fingerprints = shown.checks.signerConsents.map((c) => c.signerKeyFingerprint);
      // No anchor (indeterminate), signer keys only (valid, but they do not cover the manifest), a wrong ZIP SHA-256 (invalid).
      for (const [trust, overall] of [
        [{}, "indeterminate"],
        [{ trustedSignerKeyFingerprints: fingerprints }, "valid"],
        [{ packageSha256: "0".repeat(64) }, "invalid"],
      ] as const) {
        const report = await run(trust);
        expect(report.overallStatus).toBe(overall);
        const t = report.checks.tsaTimestamp;
        expect(t.status).toBe("valid");
        expect("accreditedAtSeal" in t).toBe(false);
        expect("accreditationMismatch" in t).toBe(false);
        expect(t.accreditedNow?.serviceId).toBe("svc-test");
      }

      // A forged claim in an unanchored package is not returned either.
      const files = (await import("fflate")).unzipSync(zipBytes);
      const forged = await tsaOf(tampered(zipBytes, files, { service_id: "svc-x", service_name: "X", list_date: "2026-12-01" }), tsa.rootPem, listFor(null), false);
      expect(forged.status).toBe("valid");
      expect("accreditedAtSeal" in forged).toBe(false);
      expect(forged.accreditedNow).toBeNull();
    } finally {
      env.close();
    }
  });
});
