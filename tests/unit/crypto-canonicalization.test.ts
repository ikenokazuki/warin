import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { redactForLog } from "../../src/config/env.ts";
import {
  canonicalizeJcs,
  decodeStrictCbor,
  encodeCanonicalCbor,
} from "../../src/crypto/canonicalization.ts";
import {
  decryptAes256Gcm,
  deriveKeyScrypt,
  encryptAes256Gcm,
  unwrapDek,
  unwrapSigningKey,
  wrapDek,
  wrapSigningKey,
} from "../../src/crypto/encryption.ts";
import { sha256Hex, timingSafeEqualHex, uuidv7 } from "../../src/crypto/hashing.ts";
import {
  generateMlDsaKeyPair,
  PQC_CONTEXTS,
  publicKeyFingerprintSha256,
  signMlDsa65,
  verifyMlDsa65,
  verifyWithTrustBundle,
} from "../../src/crypto/pqc/mldsa.ts";

describe("Phase A Unit: Crypto, Canonicalization, Key Separation, ML-DSA", () => {
  test("AES-256-GCM enforces AAD and tag integrity; DATA_MWK and SIGNING_KEK domains cannot cross-unwrap", () => {
    const mwk = new Uint8Array(crypto.randomBytes(32));
    const kek = new Uint8Array(crypto.randomBytes(32));
    const dek = new Uint8Array(crypto.randomBytes(32));

    const env = encryptAes256Gcm(Buffer.from("secret-contract"), dek, "aad-1");
    expect(Buffer.from(decryptAes256Gcm(env, dek, "aad-1")).toString("utf8")).toBe(
      "secret-contract"
    );
    expect(() => decryptAes256Gcm(env, dek, "aad-wrong")).toThrow();

    const wrappedDek = wrapDek(dek, mwk, {
      tenantId: "t1",
      objectId: "doc1",
      version: 1,
      keyVersion: 1,
    });
    expect(
      Buffer.from(
        unwrapDek(wrappedDek, mwk, { tenantId: "t1", objectId: "doc1", version: 1, keyVersion: 1 })
      ).equals(Buffer.from(dek))
    ).toBe(true);
    expect(() =>
      unwrapDek(wrappedDek, mwk, { tenantId: "t1", objectId: "doc2", version: 1, keyVersion: 1 })
    ).toThrow();

    const signingSecret = new Uint8Array(crypto.randomBytes(64));
    const wrappedSk = wrapSigningKey(signingSecret, kek, {
      keyId: "k1",
      keyPurpose: "pades-signing",
      algorithm: "RSA-3072",
      keyVersion: 1,
    });
    // Using DATA_MWK or wrong purpose fails
    expect(() =>
      unwrapSigningKey(wrappedSk, mwk, {
        keyId: "k1",
        keyPurpose: "pades-signing",
        algorithm: "RSA-3072",
        keyVersion: 1,
      })
    ).toThrow();
    expect(() =>
      unwrapSigningKey(wrappedSk, kek, {
        keyId: "k1",
        keyPurpose: "pqc-evidence-signing",
        algorithm: "RSA-3072",
        keyVersion: 1,
      })
    ).toThrow();
  });

  test("scrypt KDF, UUIDv7 ordering, timingSafeEqualHex, and log redaction", () => {
    const salt = new Uint8Array(crypto.randomBytes(16));
    const k1 = deriveKeyScrypt("correct-horse-battery", salt, { N: 1024, r: 8, p: 1, dkLen: 32 });
    const k2 = deriveKeyScrypt("correct-horse-battery", salt, { N: 1024, r: 8, p: 1, dkLen: 32 });
    expect(Buffer.from(k1).equals(Buffer.from(k2))).toBe(true);

    const id1 = uuidv7();
    const id2 = uuidv7();
    expect(id1).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    expect(id1).not.toBe(id2);

    const h = sha256Hex("hello");
    expect(timingSafeEqualHex(h, h)).toBe(true);
    expect(timingSafeEqualHex(h, "0".repeat(64))).toBe(false);

    const redacted = redactForLog({
      contractId: "c1",
      inviteToken: "secret-tok",
      nested: { signingKek: "abcd", okField: 123 },
    }) as Record<string, unknown>;
    expect(redacted["inviteToken"]).toBe("[REDACTED]");
    expect((redacted["nested"] as Record<string, unknown>)["signingKek"]).toBe("[REDACTED]");
    expect((redacted["nested"] as Record<string, unknown>)["okField"]).toBe(123);
  });

  test("RFC 8949 deterministic CBOR and RFC 8785 JCS canonicalization", () => {
    const a = { b: 1, a: "日本語", c: { y: 2, x: true } };
    const b = { c: { x: true, y: 2 }, a: "日本語", b: 1 };
    const cborA = encodeCanonicalCbor(a);
    const cborB = encodeCanonicalCbor(b);
    expect(Buffer.from(cborA).equals(Buffer.from(cborB))).toBe(true);
    expect(decodeStrictCbor<typeof a>(cborA)).toEqual(a);

    expect(canonicalizeJcs(a)).toBe(canonicalizeJcs(b));
    expect(() => canonicalizeJcs({ amount: 12.34 })).toThrow(/Non-integer/);
  });

  test("ML-DSA-65 sign/verify with domain context and Trust Bundle 3-state output", () => {
    const kp = generateMlDsaKeyPair();
    const msg = new TextEncoder().encode("manifest-bytes");
    const sig = signMlDsa65(msg, kp.secretKey, PQC_CONTEXTS.EVIDENCE_MANIFEST);
    expect(verifyMlDsa65(sig, msg, kp.publicKey, PQC_CONTEXTS.EVIDENCE_MANIFEST)).toBe(true);
    expect(verifyMlDsa65(sig, msg, kp.publicKey, PQC_CONTEXTS.STAGE_ATTESTATION)).toBe(false);

    const fp = publicKeyFingerprintSha256(kp.publicKey);
    expect(
      verifyWithTrustBundle({
        signature: sig,
        message: msg,
        publicKey: kp.publicKey,
        context: PQC_CONTEXTS.EVIDENCE_MANIFEST,
        trustedFingerprintsHex: new Set([fp]),
      }).status
    ).toBe("valid");

    expect(
      verifyWithTrustBundle({
        signature: sig,
        message: msg,
        publicKey: kp.publicKey,
        context: PQC_CONTEXTS.EVIDENCE_MANIFEST,
        trustedFingerprintsHex: new Set(["f".repeat(64)]),
      }).status
    ).toBe("indeterminate");

    const badSig = new Uint8Array(sig);
    badSig[10] = (badSig[10] ?? 0) ^ 0xff;
    expect(
      verifyWithTrustBundle({
        signature: badSig,
        message: msg,
        publicKey: kp.publicKey,
        context: PQC_CONTEXTS.EVIDENCE_MANIFEST,
        trustedFingerprintsHex: new Set([fp]),
      }).status
    ).toBe("invalid");
  });
});
