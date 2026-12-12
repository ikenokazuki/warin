import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { unzipSync, zipSync } from "fflate";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import {
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  signAllParties,
  type TestEnv,
} from "../helpers/app-fixture.ts";

let env: TestEnv;
let zipBytes: Uint8Array;
let manifest: EvidenceManifest;
let pqcFingerprint: string;
let consentDirs: string[];

function rezip(mutate: (files: Record<string, Uint8Array>) => void): Uint8Array {
  const files = unzipSync(zipBytes);
  mutate(files);
  return zipSync(files);
}

function flipMiddleByte(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes);
  const i = Math.floor(out.length / 2);
  out[i] = out[i]! ^ 0x01;
  return out;
}

beforeAll(async () => {
  env = await createTestEnv("signer-consent-verify");
  const fc = await createFrozenContract(env, {
    parties: [
      { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" },
      { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" },
    ],
  });
  const pkgId = await signAllParties(env, fc);
  const loaded = loadEvidenceZip(env, pkgId);
  zipBytes = loaded.zipBytes;
  manifest = decodeStrictCbor<EvidenceManifest>(loaded.files["evidence.cbor"]!);
  pqcFingerprint = manifest.signing_keys.pqc_public_key_fingerprint;
  consentDirs = fc.signers.map((s, i) => `signer-consents/${String(i + 1).padStart(6, "0")}-${s.contractSignerId}/`);
});

afterAll(() => env.close());

describe("Passkey consent verification (offline)", () => {
  test("consent verifies as indeterminate without fingerprint", async () => {
    const report = await verifyEvidencePackageOffline({ zipBytes }, { trustedPqcFingerprints: [pqcFingerprint] });
    expect(report.checks.signerConsents).toHaveLength(2);
    for (const c of report.checks.signerConsents) {
      expect(c.status).toBe("indeterminate");
      expect(c.detail).toContain("公開鍵と本人の結び付けは外部で確かめていない");
    }
    expect(report.overallStatus).toBe("valid");
    expect(report.unverifiedItems.some((u) => u.includes("#1"))).toBe(true);
  });

  test("consent verifies as valid with fingerprint", async () => {
    const files = unzipSync(zipBytes);
    const fps = consentDirs.map((d) => sha256Hex(files[d + "webauthn-credential-public-key.cose"]!));
    const report = await verifyEvidencePackageOffline(
      { zipBytes },
      { trustedPqcFingerprints: [pqcFingerprint], trustedSignerCredentialFingerprints: fps }
    );
    expect(report.checks.signerConsents.map((c) => c.status)).toEqual(["valid", "valid"]);
    expect(report.checks.signerConsents[0]!.credentialPublicKeyFingerprint).toBe(fps[0]!);
    expect(report.overallStatus).toBe("valid");
  });

  test("tampering any consent file is invalid", async () => {
    const targets = [
      "intent.json",
      "webauthn-client-data.json",
      "webauthn-authenticator-data.bin",
      "webauthn-signature.bin",
      "stamps-config.json",
    ];
    for (const name of targets) {
      const tampered = rezip((f) => {
        f[consentDirs[0]! + name] = flipMiddleByte(f[consentDirs[0]! + name]!);
      });
      const report = await verifyEvidencePackageOffline({ zipBytes: tampered }, { trustedPqcFingerprints: [pqcFingerprint] });
      expect({ name, consent: report.checks.signerConsents[0]?.status }).toEqual({ name, consent: "invalid" });
      expect(report.overallStatus).toBe("invalid");
    }
    const frozenTampered = rezip((f) => {
      f["document-frozen.pdf"] = flipMiddleByte(f["document-frozen.pdf"]!);
    });
    const frozenReport = await verifyEvidencePackageOffline(
      { zipBytes: frozenTampered },
      { trustedPqcFingerprints: [pqcFingerprint] }
    );
    expect(frozenReport.overallStatus).toBe("invalid");
  });

  test("re-serialized intent.json is invalid", async () => {
    const tampered = rezip((f) => {
      const key = consentDirs[0]! + "intent.json";
      const pretty = JSON.stringify(JSON.parse(Buffer.from(f[key]!).toString("utf8")), null, 2);
      f[key] = new Uint8Array(Buffer.from(pretty, "utf8"));
    });
    const report = await verifyEvidencePackageOffline({ zipBytes: tampered }, { trustedPqcFingerprints: [pqcFingerprint] });
    expect(report.checks.signerConsents[0]!.status).toBe("invalid");
    expect(report.overallStatus).toBe("invalid");
  });

  test("v1 manifest is unsupported", async () => {
    const tampered = rezip((f) => {
      f["evidence.cbor"] = encodeCanonicalCbor({ ...manifest, protocol_version: "jp-contract-evidence-v1" });
    });
    const report = await verifyEvidencePackageOffline({ zipBytes: tampered }, {});
    expect(report.overallStatus).toBe("invalid");
    expect(report.checks.packageStructure.detail).toContain("UNSUPPORTED_PROTOCOL_VERSION");
  });
});
