import * as crypto from "node:crypto";

/** Computes lowercase hex SHA-256 digest. */
export function sha256Hex(data: Uint8Array | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

/** Computes raw 32-byte SHA-256 digest. */
export function sha256Bytes(data: Uint8Array | string): Uint8Array {
  return new Uint8Array(crypto.createHash("sha256").update(data).digest());
}

/** Computes lowercase hex SHA-384 digest for long-term crypto agility. */
export function sha384Hex(data: Uint8Array | string): string {
  return crypto.createHash("sha384").update(data).digest("hex");
}

/** Generates a CSPRNG base64url token (default 32 bytes = 256 bits). */
export function randomTokenBase64Url(numBytes = 32): string {
  return crypto.randomBytes(numBytes).toString("base64url");
}

/** Generates a CSPRNG hex string. */
export function randomHex(numBytes = 32): string {
  return crypto.randomBytes(numBytes).toString("hex");
}

/** Constant-time equality comparison for equal-length hex digests. False when either is not a string (a crafted package's value). */
export function timingSafeEqualHex(aHex: string, bHex: string): boolean {
  if (typeof aHex !== "string" || typeof bHex !== "string" || aHex.length !== bHex.length || aHex.length % 2 !== 0) return false;
  const a = Buffer.from(aHex, "hex");
  const b = Buffer.from(bHex, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/** Generates an RFC 9562 UUIDv7 string using millisecond timestamp + CSPRNG entropy. */
export function uuidv7(): string {
  const bytes = crypto.randomBytes(16);
  const nowMs = BigInt(Date.now());
  bytes[0] = Number((nowMs >> 40n) & 0xffn);
  bytes[1] = Number((nowMs >> 32n) & 0xffn);
  bytes[2] = Number((nowMs >> 24n) & 0xffn);
  bytes[3] = Number((nowMs >> 16n) & 0xffn);
  bytes[4] = Number((nowMs >> 8n) & 0xffn);
  bytes[5] = Number(nowMs & 0xffn);
  // Version 7 (0111)
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x70;
  // Variant RFC 4122/9562 (10xx)
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;

  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}
