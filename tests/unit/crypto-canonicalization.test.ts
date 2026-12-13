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
  wrapDek,
} from "../../src/crypto/encryption.ts";
import { sha256Hex, timingSafeEqualHex, uuidv7 } from "../../src/crypto/hashing.ts";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { PQ_CONTEXTS, verifyMlDsa65 } from "../../src/crypto/pqc/mldsa.ts";

describe("Phase A Unit: Crypto, Canonicalization, Key Separation, ML-DSA", () => {
  test("AES-256-GCM enforces AAD and tag integrity; a DEK wrapped by DATA_MWK is bound to its object", () => {
    const mwk = new Uint8Array(crypto.randomBytes(32));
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

  test("ML-DSA-65 verification is bound to its domain context", () => {
    const kp = ml_dsa65.keygen();
    const msg = new TextEncoder().encode("intent-hash");
    const sig = ml_dsa65.sign(msg, kp.secretKey, { context: PQ_CONTEXTS.SIGNER_CONSENT });
    expect(verifyMlDsa65(sig, msg, kp.publicKey, PQ_CONTEXTS.SIGNER_CONSENT)).toBe(true);
    expect(verifyMlDsa65(sig, msg, kp.publicKey, PQ_CONTEXTS.PQ_ENROLL)).toBe(false);
    const badSig = new Uint8Array(sig);
    badSig[10] = (badSig[10] ?? 0) ^ 0xff;
    expect(verifyMlDsa65(badSig, msg, kp.publicKey, PQ_CONTEXTS.SIGNER_CONSENT)).toBe(false);
  });
});
