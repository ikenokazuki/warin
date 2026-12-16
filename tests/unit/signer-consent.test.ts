import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { unzipSync, zipSync } from "fflate";
import { canonicalizeJcs, decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { signerKeyFingerprint } from "../../src/crypto/pqc/mldsa.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { verifySignerConsentOffline } from "../../src/evidence/signer-consent.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import {
  callApi,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  signAllParties,
  verifyForm,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { derivePqConsentKey, PQ_PRF_SALT, signPqConsent } from "../../web/src/lib/pq-consent-key.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

let env: TestEnv;
let zipBytes: Uint8Array;
let manifest: EvidenceManifest;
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
  consentDirs = fc.signers.map((s, i) => `signer-consents/${String(i + 1).padStart(6, "0")}-${s.contractSignerId}/`);
});

afterAll(() => env.close());

describe("Passkey consent verification (offline)", () => {
  test("consents verify without a fingerprint, but the package stays indeterminate", async () => {
    const report = await verifyEvidencePackageOffline({ zipBytes }, {});
    expect(report.checks.signerConsents.map((c) => c.status)).toEqual(["valid", "valid"]);
    expect(report.checks.externalAnchor.status).toBe("indeterminate");
    expect(report.overallStatus).toBe("indeterminate");
  });

  test("consent verifies as valid with fingerprint", async () => {
    const files = unzipSync(zipBytes);
    const fps = consentDirs.map((d) =>
      signerKeyFingerprint(files[d + "webauthn-credential-public-key.cose"]!, files[d + "mldsa65-public-key.bin"]!)
    );
    const report = await verifyEvidencePackageOffline(
      { zipBytes },
      { trustedSignerKeyFingerprints: fps }
    );
    expect(report.checks.signerConsents.map((c) => c.status)).toEqual(["valid", "valid"]);
    expect(report.checks.externalAnchor.status).toBe("valid");
    expect(report.checks.signerConsents[0]!.signerKeyFingerprint).toBe(fps[0]!);
    expect(report.overallStatus).toBe("valid");
  });

  test("the verify API takes signer fingerprints and refuses malformed ones", async () => {
    const files = unzipSync(zipBytes);
    const fps = consentDirs.map((d) =>
      signerKeyFingerprint(files[d + "webauthn-credential-public-key.cose"]!, files[d + "mldsa65-public-key.bin"]!)
    );
    const res = await callApi(env.app, "/verify/package", { body: verifyForm({ package: zipBytes, trustedSignerKeyFingerprints: fps }) });
    expect(res.status).toBe(200);
    const report = (await res.json()) as { overallStatus: string; checks: { externalAnchor: { status: string } } };
    expect(report.checks.externalAnchor.status).toBe("valid");
    expect(report.overallStatus).toBe("valid");

    const prefix = await callApi(env.app, "/verify/package", {
      body: verifyForm({ package: zipBytes, trustedSignerKeyFingerprints: [fps[0]!.slice(0, 16)] }),
    });
    expect(prefix.status).toBe(400);
  });

  test("tampering any consent file is invalid", async () => {
    const targets = [
      "intent.json",
      "webauthn-client-data.json",
      "webauthn-authenticator-data.bin",
      "webauthn-signature.bin",
      "stamps-config.json",
      "webauthn-credential.json",
      "mldsa65-public-key.bin",
      "mldsa65-signature.bin",
    ];
    for (const name of targets) {
      const tampered = rezip((f) => {
        f[consentDirs[0]! + name] = flipMiddleByte(f[consentDirs[0]! + name]!);
      });
      const report = await verifyEvidencePackageOffline({ zipBytes: tampered }, {});
      expect({ name, consent: report.checks.signerConsents[0]?.status }).toEqual({ name, consent: "invalid" });
      expect(report.overallStatus).toBe("invalid");
    }
  });

  test("a package with one signer removed is invalid even with the remaining fingerprint", async () => {
    const files = unzipSync(zipBytes);
    const keptFp = signerKeyFingerprint(
      files[consentDirs[0]! + "webauthn-credential-public-key.cose"]!,
      files[consentDirs[0]! + "mldsa65-public-key.bin"]!
    );
    const tampered = rezip((f) => {
      for (const name of Object.keys(f)) if (name.startsWith(consentDirs[1]!)) delete f[name];
      f["evidence.cbor"] = new Uint8Array(
        encodeCanonicalCbor({ ...manifest, signers: manifest.signers.filter((s) => s.sequence === 1) })
      );
    });
    const report = await verifyEvidencePackageOffline(
      { zipBytes: tampered },
      { trustedSignerKeyFingerprints: [keptFp] }
    );
    expect(report.checks.signerConsents.map((c) => c.detail ?? c.status)).toEqual([
      expect.stringContaining("SIGNER_SET_MISMATCH"),
    ]);
    expect(report.overallStatus).toBe("invalid");
  });

  test("re-serialized intent.json is invalid", async () => {
    const tampered = rezip((f) => {
      const key = consentDirs[0]! + "intent.json";
      const pretty = JSON.stringify(JSON.parse(Buffer.from(f[key]!).toString("utf8")), null, 2);
      f[key] = new Uint8Array(Buffer.from(pretty, "utf8"));
    });
    const report = await verifyEvidencePackageOffline({ zipBytes: tampered }, {});
    expect(report.checks.signerConsents[0]!.status).toBe("invalid");
    expect(report.overallStatus).toBe("invalid");
  });

  test("a package in an earlier Warin format is unchecked here, with the release that verifies it", async () => {
    for (const [version, release] of [
      ["jp-contract-evidence-v1", "v0.1.0"],
      ["jp-contract-evidence-v2", "v0.2.1"],
      ["jp-contract-evidence-v3", "v0.5.0"],
    ] as const) {
      const older = rezip((f) => {
        f["evidence.cbor"] = new Uint8Array(encodeCanonicalCbor({ ...manifest, protocol_version: version }));
      });
      const report = await verifyEvidencePackageOffline({ zipBytes: older }, {});
      expect(report.overallStatus).toBe("indeterminate");
      expect(report.checks.packageStructure.status).toBe("indeterminate");
      expect(report.checks.packageStructure.detail).toStartWith(`OLDER_EVIDENCE_FORMAT: ${version}`);
      expect(report.checks.packageStructure.detail).toContain(`Warin ${release}`);
    }
  });

  test("a manifest in a format Warin never wrote is unsupported", async () => {
    for (const version of [
      "jp-contract-evidence-v6",
      "jp-contract-evidence-v0",
      "something-else",
      "__proto__",
      "constructor",
      ["jp-contract-evidence-v3"],
      3,
    ]) {
      const tampered = rezip((f) => {
        f["evidence.cbor"] = new Uint8Array(encodeCanonicalCbor({ ...manifest, protocol_version: version }));
      });
      const report = await verifyEvidencePackageOffline({ zipBytes: tampered }, {});
      expect(report.overallStatus).toBe("invalid");
      expect(report.checks.packageStructure.detail).toStartWith("UNSUPPORTED_PROTOCOL_VERSION");
    }
  });
});

/**
 * Signs intentText with a fresh passkey and its PRF-derived ML-DSA key (the intent's key fingerprint is
 * swapped for theirs) and verifies it as signer #1's consent, so the checks after the signatures
 * (intent content, canonical form) can be exercised on their own.
 */
async function verifyCraftedIntent(rawIntentText: string) {
  const files = unzipSync(zipBytes);
  const dir = consentDirs[0]!;
  const consent = manifest.signers[0]!.consent;
  const auth = new TestVirtualAuthenticator();
  await auth.init();
  const pq = await derivePqConsentKey(auth.prf(PQ_PRF_SALT));
  const keyFingerprint = signerKeyFingerprint(auth.publicKeyCose(), pq.publicKey);
  const intentText = rawIntentText.replace(consent.signer_key_fingerprint, keyFingerprint);
  const intentBytes = new Uint8Array(Buffer.from(intentText, "utf8"));
  const intentSha256 = sha256Hex(intentBytes);
  const assertion = await auth.authenticate(Buffer.from(intentSha256, "hex").toString("base64url"), consent.origin, consent.rp_id);
  const cose = auth.publicKeyCose();
  const fromB64 = (v: string) => new Uint8Array(Buffer.from(v, "base64url"));
  return verifySignerConsentOffline({
    files: {
      intentJson: intentBytes,
      stampsConfigJson: files[dir + "stamps-config.json"]!,
      clientDataJson: fromB64(assertion.response.clientDataJSON),
      authenticatorData: fromB64(assertion.response.authenticatorData),
      signature: fromB64(assertion.response.signature),
      credentialPublicKeyCose: cose,
      credentialRecordJson: files[dir + "webauthn-credential.json"]!,
      mldsa65PublicKey: pq.publicKey,
      mldsa65Signature: signPqConsent(pq.secretKey, intentSha256),
    },
    manifest: {
      ...consent,
      intent_sha256: intentSha256,
      credential_id: assertion.id,
      credential_public_key_sha256: sha256Hex(cose),
      mldsa65_public_key_sha256: sha256Hex(pq.publicKey),
      signer_key_fingerprint: keyFingerprint,
    },
    signerId: manifest.signers[0]!.signer_id,
    sequence: 1,
    frozenPdfSha256: manifest.frozen_pdf.sha256,
    contractId: manifest.contract_id,
    documentVersion: manifest.document_version,
    signerSequences: manifest.signers.map((s) => s.sequence),
    expectedIntentProtocol: "contract-sign-intent-v4",
  });
}

function realIntentText(): string {
  return Buffer.from(unzipSync(zipBytes)[consentDirs[0]! + "intent.json"]!).toString("utf8");
}

describe("Passkey consent: intent content checks", () => {
  test("a correctly signed canonical intent is accepted", async () => {
    expect((await verifyCraftedIntent(realIntentText())).status).toBe("valid");
  });

  test("an intent for another contract or document version is invalid", async () => {
    const intent = JSON.parse(realIntentText()) as { envelopeId: string; documentVersion: number };
    const otherContract = await verifyCraftedIntent(canonicalizeJcs({ ...intent, envelopeId: "other-contract" }));
    expect(otherContract).toMatchObject({ status: "invalid", reason: "INTENT_ENVELOPE_MISMATCH" });
    const otherVersion = await verifyCraftedIntent(canonicalizeJcs({ ...intent, documentVersion: intent.documentVersion + 1 }));
    expect(otherVersion).toMatchObject({ status: "invalid", reason: "INTENT_DOCUMENT_VERSION_MISMATCH" });
  });

  test("an intent.json that is not canonical JCS is invalid even when signed", async () => {
    const text = realIntentText();
    const pretty = JSON.stringify(JSON.parse(text), null, 2);
    expect(await verifyCraftedIntent(pretty)).toMatchObject({ status: "invalid", reason: "INTENT_NOT_CANONICAL_JCS" });
    // Same compact layout, one non-ASCII character written as a \u escape: parses the same, bytes differ.
    const escaped = text.replace(/[^\x00-\x7f]/, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
    expect(escaped).not.toBe(text);
    expect(JSON.parse(escaped)).toEqual(JSON.parse(text));
    expect(await verifyCraftedIntent(escaped)).toMatchObject({ status: "invalid", reason: "INTENT_NOT_CANONICAL_JCS" });
  });
});
