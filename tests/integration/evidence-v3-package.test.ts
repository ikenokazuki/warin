import { describe, expect, test } from "bun:test";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { createFrozenContract, createTestEnv, loadEvidenceZip, signAllParties } from "../helpers/app-fixture.ts";

const CONSENT_FILES = [
  "intent.json",
  "stamps-config.json",
  "webauthn-client-data.json",
  "webauthn-authenticator-data.bin",
  "webauthn-signature.bin",
  "webauthn-credential-public-key.cose",
  "webauthn-credential.json",
];

describe("Evidence package v3", () => {
  test("v3 package contains frozen pdf and consent files", async () => {
    const env = await createTestEnv("evidence-v3-package");
    try {
      const fc = await createFrozenContract(env, {
        parties: [
          { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" },
          { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" },
        ],
      });
      const pkgId = await signAllParties(env, fc);
      const { files } = loadEvidenceZip(env, pkgId);

      const frozen = env.db
        .query("SELECT frozen_pdf_sha256 FROM contract_documents WHERE contract_id = ?1 AND version = 1")
        .get(fc.contractId) as { frozen_pdf_sha256: string };
      expect(files["document-frozen.pdf"]).toBeDefined();
      expect(sha256Hex(files["document-frozen.pdf"]!)).toBe(frozen.frozen_pdf_sha256);

      const manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      expect(manifest.protocol_version).toBe("jp-contract-evidence-v3");
      expect(manifest.frozen_pdf).toEqual({
        size_bytes: files["document-frozen.pdf"]!.length,
        sha256: frozen.frozen_pdf_sha256,
      });

      for (const [i, signer] of fc.signers.entries()) {
        const dir = `signer-consents/${String(i + 1).padStart(6, "0")}-${signer.contractSignerId}/`;
        for (const name of CONSENT_FILES) expect(files[dir + name]).toBeDefined();
        const consent = manifest.signers[i]!.consent;
        expect(consent.intent_sha256).toBe(sha256Hex(files[dir + "intent.json"]!));
        expect(consent.stamps_config_sha256).toBe(sha256Hex(files[dir + "stamps-config.json"]!));
        expect(consent.credential_public_key_sha256).toBe(sha256Hex(files[dir + "webauthn-credential-public-key.cose"]!));
        expect(consent.credential_record_sha256).toBe(sha256Hex(files[dir + "webauthn-credential.json"]!));
        expect(consent.registered_in_contract_id).toBe(fc.contractId);
        expect(consent.registered_after_reset).toBe(false);
        expect(consent.origin).toBe("http://127.0.0.1");
      }
      expect("webauthn_summary" in manifest.signers[0]!).toBe(false);
    } finally {
      env.close();
    }
  });
});
