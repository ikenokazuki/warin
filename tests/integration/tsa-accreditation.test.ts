import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import { formatJapanTime } from "../../src/contracts/messages.ts";
import { listSignerPortalContracts } from "../../src/contracts/signer-portal.ts";
import type { AccreditedTsaList } from "../../src/evidence/accredited-tsa.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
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

const verifyTsa = async (env: TestEnv, zipBytes: Uint8Array, rootPem: string, list: AccreditedTsaList) =>
  (await verifyEvidencePackageOffline({ zipBytes }, { trustedTsaRootPem: rootPem, accreditedList: list }, {})).checks.tsaTimestamp as unknown as {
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
});
