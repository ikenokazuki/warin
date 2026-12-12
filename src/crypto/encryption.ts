import * as crypto from "node:crypto";
import { readFileSync } from "node:fs";

export interface EncryptedEnvelope {
  v: 1;
  alg: "AES-256-GCM";
  ivB64: string;
  tagB64: string;
  ctB64: string;
}

export interface ScryptParams {
  N: number;
  r: number;
  p: number;
  dkLen: number;
}

export const DEFAULT_SCRYPT_PARAMS: ScryptParams = {
  N: 32768,
  r: 8,
  p: 1,
  dkLen: 32,
};

function validateKey32(key: Uint8Array, label: string): void {
  if (key.length !== 32) {
    throw new Error(`${label} must be 32 bytes, got ${key.length}`);
  }
}

/**
 * Encrypts plaintext with AES-256-GCM using a fresh 12-byte CSPRNG nonce and mandatory AAD.
 */
export function encryptAes256Gcm(
  plaintext: Uint8Array,
  key32: Uint8Array,
  aad: Uint8Array | string
): EncryptedEnvelope {
  validateKey32(key32, "AES-256-GCM key");
  const iv = crypto.randomBytes(12);
  const aadBuf = typeof aad === "string" ? Buffer.from(aad, "utf8") : Buffer.from(aad);
  const cipher = crypto.createCipheriv("aes-256-gcm", key32, iv);
  cipher.setAAD(aadBuf);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    v: 1,
    alg: "AES-256-GCM",
    ivB64: iv.toString("base64"),
    tagB64: tag.toString("base64"),
    ctB64: ct.toString("base64"),
  };
}

/**
 * Decrypts an AES-256-GCM envelope verifying authentication tag and AAD.
 */
export function decryptAes256Gcm(
  envelope: EncryptedEnvelope,
  key32: Uint8Array,
  aad: Uint8Array | string
): Uint8Array {
  validateKey32(key32, "AES-256-GCM key");
  if (envelope.v !== 1 || envelope.alg !== "AES-256-GCM") {
    throw new Error(`Unsupported envelope version/alg: ${envelope.v}/${envelope.alg}`);
  }
  const iv = Buffer.from(envelope.ivB64, "base64");
  const tag = Buffer.from(envelope.tagB64, "base64");
  const ct = Buffer.from(envelope.ctB64, "base64");
  if (iv.length !== 12 || tag.length !== 16) {
    throw new Error("Invalid AES-GCM IV or tag length");
  }
  const aadBuf = typeof aad === "string" ? Buffer.from(aad, "utf8") : Buffer.from(aad);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key32, iv);
  decipher.setAAD(aadBuf);
  decipher.setAuthTag(tag);
  return new Uint8Array(Buffer.concat([decipher.update(ct), decipher.final()]));
}

/** Wraps a 32-byte DEK with DATA_MWK using domain-separated AAD. */
export function wrapDek(
  dek32: Uint8Array,
  dataMwk32: Uint8Array,
  context: { tenantId: string; objectId: string; version: number; keyVersion: number }
): EncryptedEnvelope {
  validateKey32(dek32, "DEK");
  const aad = `purpose=dek-wrap|tenant=${context.tenantId}|obj=${context.objectId}|ver=${context.version}|mwkVer=${context.keyVersion}`;
  return encryptAes256Gcm(dek32, dataMwk32, aad);
}

/** Unwraps a DEK using DATA_MWK and verifies the exact domain-separated AAD. */
export function unwrapDek(
  wrapped: EncryptedEnvelope,
  dataMwk32: Uint8Array,
  context: { tenantId: string; objectId: string; version: number; keyVersion: number }
): Uint8Array {
  const aad = `purpose=dek-wrap|tenant=${context.tenantId}|obj=${context.objectId}|ver=${context.version}|mwkVer=${context.keyVersion}`;
  const dek = decryptAes256Gcm(wrapped, dataMwk32, aad);
  validateKey32(dek, "Unwrapped DEK");
  return dek;
}

/** Wraps a private signing key with SIGNING_KEK using domain-separated AAD. */
export function wrapSigningKey(
  secretBytes: Uint8Array,
  signingKek32: Uint8Array,
  context: { keyId: string; keyPurpose: string; algorithm: string; keyVersion: number }
): EncryptedEnvelope {
  const aad = `purpose=signing-key-wrap|keyId=${context.keyId}|keyPurpose=${context.keyPurpose}|alg=${context.algorithm}|ver=${context.keyVersion}`;
  return encryptAes256Gcm(secretBytes, signingKek32, aad);
}

/** Unwraps a private signing key using SIGNING_KEK. */
export function unwrapSigningKey(
  wrapped: EncryptedEnvelope,
  signingKek32: Uint8Array,
  context: { keyId: string; keyPurpose: string; algorithm: string; keyVersion: number }
): Uint8Array {
  const aad = `purpose=signing-key-wrap|keyId=${context.keyId}|keyPurpose=${context.keyPurpose}|alg=${context.algorithm}|ver=${context.keyVersion}`;
  return decryptAes256Gcm(wrapped, signingKek32, aad);
}

/** Derives a 32-byte key from a passphrase using scrypt with explicit cost parameters. */
export function deriveKeyScrypt(
  passphrase: string,
  salt: Uint8Array,
  params: ScryptParams = DEFAULT_SCRYPT_PARAMS
): Uint8Array {
  if (salt.length < 16) {
    throw new Error("Salt must be at least 16 bytes");
  }
  const derived = crypto.scryptSync(passphrase, salt, params.dkLen, {
    N: params.N,
    r: params.r,
    p: params.p,
    maxmem: 128 * 1024 * 1024,
  });
  return new Uint8Array(derived);
}

/**
 * Loads a 32-byte master key from a secret file (accepts 64-char hex or raw 32 bytes).
 */
export function loadSecretKey32(filePath: string, domainLabel: string): Uint8Array {
  const raw = readFileSync(filePath);
  if (raw.length === 32) {
    return new Uint8Array(raw);
  }
  const text = raw.toString("utf8").trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    return new Uint8Array(Buffer.from(text, "hex"));
  }
  // If user supplied a base64 or passphrase-length secret file (>= 32 bytes), derive with domain separation
  if (text.length >= 32) {
    return new Uint8Array(
      crypto
        .createHash("sha256")
        .update(`${domainLabel}:`)
        .update(text, "utf8")
        .digest()
    );
  }
  throw new Error(`Secret file ${filePath} must contain 32 raw bytes or 64 hex chars`);
}
