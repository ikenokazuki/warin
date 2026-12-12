import type { Database } from "bun:sqlite";
import * as crypto from "node:crypto";
import {
  decryptAes256Gcm,
  encryptAes256Gcm,
  type EncryptedEnvelope,
} from "../crypto/encryption.ts";
import { randomTokenBase64Url, sha256Hex, timingSafeEqualHex, uuidv7 } from "../crypto/hashing.ts";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function base32Decode(str: string): Uint8Array {
  const cleaned = str.toUpperCase().replace(/=+$/g, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Base32 char: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** RFC 6238 TOTP code computation (SHA-1, 6 digits, 30s period). */
export function computeTotpCode(secretBytes: Uint8Array, timeMs = Date.now(), stepSec = 30): string {
  const counter = Math.floor(timeMs / 1000 / stepSec);
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);

  const hmac = crypto.createHmac("sha1", secretBytes).update(counterBuf).digest();
  const offset = (hmac[hmac.length - 1] ?? 0) & 0x0f;
  const binCode =
    (((hmac[offset] ?? 0) & 0x7f) << 24) |
    (((hmac[offset + 1] ?? 0) & 0xff) << 16) |
    (((hmac[offset + 2] ?? 0) & 0xff) << 8) |
    ((hmac[offset + 3] ?? 0) & 0xff);

  return String(binCode % 1_000_000).padStart(6, "0");
}

export function verifyTotpCode(
  secretBytes: Uint8Array,
  code: string,
  timeMs = Date.now(),
  windowSteps = 1
): boolean {
  if (!/^\d{6}$/.test(code)) return false;
  const codeHex = Buffer.from(code, "utf8").toString("hex");
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidate = computeTotpCode(secretBytes, timeMs + delta * 30_000);
    const candHex = Buffer.from(candidate, "utf8").toString("hex");
    if (timingSafeEqualHex(codeHex, candHex)) {
      return true;
    }
  }
  return false;
}

function buildTotpAad(credId: string, ownerType: "user" | "signer", ownerId: string): string {
  return `purpose=totp-secret|credId=${credId}|owner=${ownerType}:${ownerId}`;
}

export function enrollTotp(
  db: Database,
  dataMwk32: Uint8Array,
  opts: {
    userId?: string;
    signerIdentityId?: string;
    accountLabel: string;
    issuer?: string;
    keyVersion?: number;
  }
): {
  totpCredentialId: string;
  otpauthUri: string;
  base32SecretOnce: string;
  recoveryCodesOnce: string[];
} {
  if (!opts.userId && !opts.signerIdentityId) {
    throw new Error("TOTP owner required");
  }
  const credId = uuidv7();
  const ownerType = opts.userId ? "user" : "signer";
  const ownerId = (opts.userId ?? opts.signerIdentityId)!;
  const secretBytes = new Uint8Array(crypto.randomBytes(20));
  const base32SecretOnce = base32Encode(secretBytes);
  const envelope = encryptAes256Gcm(secretBytes, dataMwk32, buildTotpAad(credId, ownerType, ownerId));
  secretBytes.fill(0);

  const nowIso = new Date().toISOString();
  const keyVersion = opts.keyVersion ?? 1;

  const recoveryCodesOnce: string[] = [];
  const tx = db.transaction(() => {
    db.query(
      `INSERT INTO totp_credentials (
        id, user_id, signer_identity_id, secret_envelope_json, key_version, created_at
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
    ).run(
      credId,
      opts.userId ?? null,
      opts.signerIdentityId ?? null,
      JSON.stringify(envelope),
      keyVersion,
      nowIso
    );

    for (let i = 0; i < 8; i++) {
      const code = randomTokenBase64Url(6).toUpperCase();
      recoveryCodesOnce.push(code);
      db.query(
        `INSERT INTO totp_recovery_codes (id, totp_credential_id, code_hash, created_at)
         VALUES (?1, ?2, ?3, ?4)`
      ).run(uuidv7(), credId, sha256Hex(code), nowIso);
    }
  });
  tx();

  const issuer = encodeURIComponent(opts.issuer ?? "JapaneseContract");
  const label = encodeURIComponent(opts.accountLabel);
  const otpauthUri = `otpauth://totp/${issuer}:${label}?secret=${base32SecretOnce}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;

  return {
    totpCredentialId: credId,
    otpauthUri,
    base32SecretOnce,
    recoveryCodesOnce,
  };
}

export function confirmTotpEnrollment(
  db: Database,
  dataMwk32: Uint8Array,
  totpCredentialId: string,
  code: string,
  nowMs = Date.now()
): boolean {
  const row = db
    .query("SELECT * FROM totp_credentials WHERE id = ?1 AND revoked_at IS NULL")
    .get(totpCredentialId) as {
    id: string;
    user_id: string | null;
    signer_identity_id: string | null;
    secret_envelope_json: string;
    confirmed_at: string | null;
  } | null;
  if (!row) return false;

  const ownerType = row.user_id ? "user" : "signer";
  const ownerId = (row.user_id ?? row.signer_identity_id)!;
  const envelope = JSON.parse(row.secret_envelope_json) as EncryptedEnvelope;
  const secretBytes = decryptAes256Gcm(envelope, dataMwk32, buildTotpAad(row.id, ownerType, ownerId));
  try {
    if (!verifyTotpCode(secretBytes, code, nowMs)) return false;
    db.query("UPDATE totp_credentials SET confirmed_at = ?1 WHERE id = ?2").run(
      new Date(nowMs).toISOString(),
      row.id
    );
    return true;
  } finally {
    secretBytes.fill(0);
  }
}

export function verifyConfirmedTotpOrRecovery(
  db: Database,
  dataMwk32: Uint8Array,
  opts: {
    userId?: string;
    signerIdentityId?: string;
    code: string;
    nowMs?: number;
  }
): { ok: boolean; method: "totp" | "totp_recovery" | null } {
  const nowMs = opts.nowMs ?? Date.now();
  const row = opts.userId
    ? (db
        .query(
          "SELECT * FROM totp_credentials WHERE user_id = ?1 AND confirmed_at IS NOT NULL AND revoked_at IS NULL"
        )
        .get(opts.userId) as {
        id: string;
        user_id: string | null;
        signer_identity_id: string | null;
        secret_envelope_json: string;
      } | null)
    : (db
        .query(
          "SELECT * FROM totp_credentials WHERE signer_identity_id = ?1 AND confirmed_at IS NOT NULL AND revoked_at IS NULL"
        )
        .get(opts.signerIdentityId!) as {
        id: string;
        user_id: string | null;
        signer_identity_id: string | null;
        secret_envelope_json: string;
      } | null);

  if (!row) return { ok: false, method: null };

  const ownerType = row.user_id ? "user" : "signer";
  const ownerId = (row.user_id ?? row.signer_identity_id)!;
  const envelope = JSON.parse(row.secret_envelope_json) as EncryptedEnvelope;
  const secretBytes = decryptAes256Gcm(envelope, dataMwk32, buildTotpAad(row.id, ownerType, ownerId));
  try {
    if (verifyTotpCode(secretBytes, opts.code, nowMs)) {
      return { ok: true, method: "totp" };
    }
  } finally {
    secretBytes.fill(0);
  }

  // Fallback check: single-use recovery code
  const codeHash = sha256Hex(opts.code.trim().toUpperCase());
  const rec = db
    .query(
      "SELECT id FROM totp_recovery_codes WHERE totp_credential_id = ?1 AND code_hash = ?2 AND used_at IS NULL"
    )
    .get(row.id, codeHash) as { id: string } | null;

  if (rec) {
    const upd = db
      .query("UPDATE totp_recovery_codes SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL")
      .run(new Date(nowMs).toISOString(), rec.id);
    if (upd.changes === 1) {
      return { ok: true, method: "totp_recovery" };
    }
  }
  return { ok: false, method: null };
}
