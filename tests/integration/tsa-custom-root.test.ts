import { describe, expect, test } from "bun:test";
import { zipSync } from "fflate";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { verifyEvidencePackageOffline, type VerifierTrustBundle } from "../../src/evidence/verifier.ts";
import { createFrozenContract, createTestEnv, loadEvidenceZip, signAllParties } from "../helpers/app-fixture.ts";
import { renewedContracts } from "../helpers/renewal-fixture.ts";
import { createTestCa, createTestTsa, type TestTsa } from "../helpers/test-tsa.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const notGivenItem = "第三者RFC 3161タイムスタンプ未検証（独自の TSA の証明書が渡されていない）";

/** A package sealed with `tsa` as the operator's custom TSA, the server trusting `serverRootPem`. */
async function customSealed(prefix: string, tsa: TestTsa, serverRootPem: string) {
  const env = await createTestEnv(prefix, { tsa: { provider: tsa.provider, trustedRootPems: [serverRootPem] } });
  try {
    env.db.query("UPDATE tsa_settings SET kind = 'custom', enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
    const { zipBytes, files } = loadEvidenceZip(env, await signAllParties(env, await createFrozenContract(env, { parties: [sato] })));
    return { zipBytes, files, manifest: decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!) };
  } finally {
    env.close();
  }
}

/** The same package with its manifest's TSA record edited, and optionally another token. */
function edited(p: Awaited<ReturnType<typeof customSealed>>, tsa: Partial<EvidenceManifest["tsa"]>, token = p.files["tsa/response.tsr"]!) {
  const manifest = { ...p.manifest, tsa: { ...p.manifest.tsa, ...tsa, token_sha256: sha256Hex(token) } };
  return zipSync({ ...p.files, "tsa/response.tsr": token, "evidence.cbor": encodeCanonicalCbor(manifest) });
}

describe("Evidence v4: a token from a custom TSA whose root was not given", () => {
  test("is indeterminate without the operator's certificate and valid with it; under another kind it stays invalid", async () => {
    const tsa = await createTestTsa();
    const p = await customSealed("custom-root-not-given", tsa, tsa.rootPem);
    expect({ kind: p.manifest.tsa.kind, status: p.manifest.tsa.status }).toEqual({ kind: "custom", status: "attached" });
    const packageSha256 = sha256Hex(p.zipBytes);

    const without = await verifyEvidencePackageOffline({ zipBytes: p.zipBytes }, { packageSha256 });
    expect({ tsa: without.checks.tsaTimestamp.status, overall: without.overallStatus }).toEqual({ tsa: "indeterminate", overall: "valid" });
    expect(without.checks.tsaTimestamp.detail).toStartWith("TSA_CUSTOM_ROOT_NOT_GIVEN");
    expect(without.checks.tsaTimestamp.detail).toContain("--trust-bundle");
    expect(without.unverifiedItems).toContain(notGivenItem);

    const given = await verifyEvidencePackageOffline({ zipBytes: p.zipBytes }, { packageSha256, trustedTsaRootPem: tsa.rootPem });
    expect({ tsa: given.checks.tsaTimestamp.status, overall: given.overallStatus }).toEqual({ tsa: "valid", overall: "valid" });
    expect(given.unverifiedItems).not.toContain(notGivenItem);

    for (const kind of ["digicert", "accredited"] as const) {
      const other = await verifyEvidencePackageOffline({ zipBytes: edited(p, { kind }) }, {});
      expect({ kind, tsa: other.checks.tsaTimestamp.status }).toEqual({ kind, tsa: "invalid" });
      expect(other.checks.tsaTimestamp.detail).toStartWith("TSA_CHAIN_INVALID");
    }
  }, 60_000);

  test("manifest times that are not the token's stay invalid without the operator's certificate", async () => {
    const tsa = await createTestTsa();
    const p = await customSealed("custom-root-times", tsa, tsa.rootPem);
    for (const edit of [{ gen_time: "2001-01-01T00:00:00.000Z" }, { cert_not_after: "2001-01-01T00:00:00.000Z" }]) {
      const zip = edited(p, edit);
      const r = await verifyEvidencePackageOffline({ zipBytes: zip }, { packageSha256: sha256Hex(zip) });
      expect({ edit, tsa: r.checks.tsaTimestamp.status, overall: r.overallStatus }).toEqual({ edit, tsa: "invalid", overall: "invalid" });
      expect(r.checks.tsaTimestamp.detail).toStartWith("TSA_NOT_OF_THIS_PACKAGE");
    }
  }, 60_000);

  test("a bad signature, or a path to the given root through an expired intermediate, stays invalid", async () => {
    const tsa = await createTestTsa();
    const p = await customSealed("custom-root-bad-signature", tsa, tsa.rootPem);
    // The last byte of the response is the token's signature.
    const tsr = new Uint8Array(p.files["tsa/response.tsr"]!);
    tsr[tsr.length - 1] = tsr.at(-1)! ^ 0xff;
    const badSignature = await verifyEvidencePackageOffline({ zipBytes: edited(p, {}, tsr) }, {});
    expect(badSignature.checks.tsaTimestamp).toMatchObject({ status: "invalid", detail: "TSA_CMS_SIGNATURE_INVALID" });

    const root = await createTestCa({ cn: "Custom TSA Root" });
    const day = 24 * 3600_000;
    const expired = await createTestCa({ cn: "Custom TSA Intermediate", issuer: root, notBefore: new Date(Date.now() - 2 * day), notAfter: new Date(Date.now() - day) });
    const viaExpired = await createTestTsa({ issuer: expired });
    // The server could not verify it at seal either; the manifest is made to say it did, so only the token's own check decides.
    const q = await customSealed("custom-root-expired-intermediate", viaExpired, root.pem);
    const zip = edited(q, { kind: "custom", status: "attached" });
    const tsaOf = async (bundle: VerifierTrustBundle) => (await verifyEvidencePackageOffline({ zipBytes: zip }, bundle)).checks.tsaTimestamp;
    const reachesRoot = await tsaOf({ trustedTsaRootPem: root.pem });
    expect(reachesRoot.status).toBe("invalid");
    expect(reachesRoot.detail).toStartWith("TSA_CHAIN_INVALID");
    // Without that root there is no path at all: unchecked.
    expect((await tsaOf({})).detail).toStartWith("TSA_CUSTOM_ROOT_NOT_GIVEN");
  }, 60_000);

  test("an evidence record whose renewal token reaches no given root is indeterminate at that token", async () => {
    const r = await renewedContracts("custom-root-ers");
    try {
      const without = await verifyEvidencePackageOffline({ zipBytes: r.a.zipBytes }, {}, {}, { evidenceRecord: r.a.ers });
      expect(without.checks.evidenceRecord).toMatchObject({ status: "indeterminate", detail: "TSA_CUSTOM_ROOT_NOT_GIVEN at 0" });
      const given = await verifyEvidencePackageOffline({ zipBytes: r.a.zipBytes }, { trustedTsaRootPem: r.tsaRootPem }, {}, { evidenceRecord: r.a.ers });
      expect(given.checks.evidenceRecord.status).toBe("valid");
    } finally {
      r.env.close();
    }
  }, 60_000);
});
