import type { Database } from "bun:sqlite";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { randomTokenBase64Url, sha256Hex, uuidv7 } from "../crypto/hashing.ts";

export interface IssuedInvite {
  inviteId: string;
  rawToken: string;
  expiresAt: string;
}

export function issueSignatureInvite(
  db: Database,
  opts: {
    contractSignerId: string;
    deliveryChannel?: string;
    deliveryTarget?: string;
    ttlMs?: number;
    nowMs?: number;
  }
): IssuedInvite {
  const nowMs = opts.nowMs ?? Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const expiresAt = new Date(
    nowMs + (opts.ttlMs ?? APP_PROTOCOL_CONSTANTS.INVITE_DEFAULT_TTL_MS)
  ).toISOString();

  // Revoke any prior unused invites for this signer before issuing a fresh one
  db.query(
    "UPDATE signature_invites SET revoked_at = ?1 WHERE contract_signer_id = ?2 AND used_at IS NULL AND revoked_at IS NULL"
  ).run(nowIso, opts.contractSignerId);

  const rawToken = randomTokenBase64Url(32); // 256-bit CSPRNG
  const tokenHash = sha256Hex(rawToken);
  const inviteId = uuidv7();

  db.query(
    `INSERT INTO signature_invites (
      id, contract_signer_id, token_hash, delivery_channel, delivery_target, expires_at, created_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`
  ).run(
    inviteId,
    opts.contractSignerId,
    tokenHash,
    opts.deliveryChannel ?? "link",
    opts.deliveryTarget ?? "",
    expiresAt,
    nowIso
  );

  db.query(
    "UPDATE contract_signers SET signer_status = CASE WHEN signer_status = 'PENDING' THEN 'INVITED' ELSE signer_status END, invited_at = COALESCE(invited_at, ?1) WHERE id = ?2"
  ).run(nowIso, opts.contractSignerId);

  return { inviteId, rawToken, expiresAt };
}

export interface VerifiedInviteContext {
  inviteId: string;
  contractSignerId: string;
  contractId: string;
  signerIdentityId: string;
  expiresAt: string;
  usedAt: string | null;
}

export function lookupActiveInvite(
  db: Database,
  rawToken: string,
  nowMs: number = Date.now()
): VerifiedInviteContext {
  if (!rawToken || rawToken.length < 32) {
    throw new Error("INVITE_TOKEN_INVALID");
  }
  const tokenHash = sha256Hex(rawToken);
  const row = db
    .query(
      `SELECT i.id AS invite_id, i.contract_signer_id, i.expires_at, i.used_at, i.revoked_at,
              cs.contract_id, cs.signer_identity_id, cs.signer_status
       FROM signature_invites i
       JOIN contract_signers cs ON cs.id = i.contract_signer_id
       WHERE i.token_hash = ?1`
    )
    .get(tokenHash) as {
    invite_id: string;
    contract_signer_id: string;
    expires_at: string;
    used_at: string | null;
    revoked_at: string | null;
    contract_id: string;
    signer_identity_id: string;
    signer_status: string;
  } | null;

  if (!row) throw new Error("INVITE_NOT_FOUND");
  if (row.revoked_at !== null) throw new Error("INVITE_REVOKED");
  if (row.used_at !== null || row.signer_status === "SIGNED") throw new Error("INVITE_ALREADY_USED");
  if (row.signer_status === "DECLINED" || row.signer_status === "REVOKED") {
    throw new Error("SIGNER_NOT_ACTIVE");
  }
  if (nowMs > Date.parse(row.expires_at)) throw new Error("INVITE_EXPIRED");

  return {
    inviteId: row.invite_id,
    contractSignerId: row.contract_signer_id,
    contractId: row.contract_id,
    signerIdentityId: row.signer_identity_id,
    expiresAt: row.expires_at,
    usedAt: row.used_at,
  };
}

// Like lookupActiveInvite, but for a signer who has already signed: ignores expiry, returns null before signing.
export function lookupSignedInvite(db: Database, rawToken: string): VerifiedInviteContext | null {
  if (!rawToken || rawToken.length < 32) {
    throw new Error("INVITE_TOKEN_INVALID");
  }
  const row = db
    .query(
      `SELECT i.id AS invite_id, i.contract_signer_id, i.expires_at, i.used_at, i.revoked_at,
              cs.contract_id, cs.signer_identity_id, cs.signer_status
       FROM signature_invites i
       JOIN contract_signers cs ON cs.id = i.contract_signer_id
       WHERE i.token_hash = ?1`
    )
    .get(sha256Hex(rawToken)) as {
    invite_id: string;
    contract_signer_id: string;
    expires_at: string;
    used_at: string | null;
    revoked_at: string | null;
    contract_id: string;
    signer_identity_id: string;
    signer_status: string;
  } | null;

  if (!row) throw new Error("INVITE_NOT_FOUND");
  if (row.revoked_at !== null) throw new Error("INVITE_REVOKED");
  if (row.signer_status === "DECLINED" || row.signer_status === "REVOKED") {
    throw new Error("SIGNER_NOT_ACTIVE");
  }
  if (row.used_at === null && row.signer_status !== "SIGNED") return null;

  return {
    inviteId: row.invite_id,
    contractSignerId: row.contract_signer_id,
    contractId: row.contract_id,
    signerIdentityId: row.signer_identity_id,
    expiresAt: row.expires_at,
    usedAt: row.used_at,
  };
}

export function markInviteUsed(db: Database, inviteId: string, nowMs: number = Date.now()): void {
  const res = db
    .query("UPDATE signature_invites SET used_at = ?1 WHERE id = ?2 AND used_at IS NULL AND revoked_at IS NULL")
    .run(new Date(nowMs).toISOString(), inviteId);
  if (res.changes !== 1) {
    throw new Error("INVITE_ALREADY_USED_OR_REVOKED");
  }
}

export function revokeInvite(db: Database, inviteId: string, nowMs: number = Date.now()): void {
  db.query("UPDATE signature_invites SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL").run(
    new Date(nowMs).toISOString(),
    inviteId
  );
}
