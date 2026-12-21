import type { Database } from "bun:sqlite";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransport,
  type RegistrationResponseJSON,
  type WebAuthnCredential,
} from "@simplewebauthn/server";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { sha256Hex, uuidv7 } from "../crypto/hashing.ts";

export type ChallengeFlowType =
  | "register_user"
  | "auth_user"
  | "register_signer"
  | "enroll_pq"
  | "sign_intent"
  | "auth_signer";

interface ChallengeRow {
  id: string;
  challenge: string;
  challenge_hash: string;
  flow_type: ChallengeFlowType;
  user_id: string | null;
  signer_identity_id: string | null;
  intent_id: string | null;
  expected_rp_id: string;
  expected_origin: string;
  expires_at: string;
  consumed_at: string | null;
}

export interface StoredCredRow {
  id: string;
  user_id: string | null;
  signer_identity_id: string | null;
  credential_id: string;
  public_key: Uint8Array;
  counter: number;
  transports_json: string;
  mldsa65_public_key: Uint8Array | null;
}

/** The signer identities of the signer's group: same tenant and normalized email (no email: just itself). */
export function signerGroupIdentityIds(db: Database, signerIdentityId: string): string[] {
  const rows = db
    .query(
      `SELECT si.id FROM signer_identities si
       JOIN signer_identities me ON me.id = ?1
       WHERE si.id = me.id
          OR (me.email_normalized IS NOT NULL AND si.tenant_id = me.tenant_id AND si.email_normalized = me.email_normalized)`
    )
    .all(signerIdentityId) as Array<{ id: string }>;
  return rows.map((r) => r.id);
}

/** Active passkeys of the signer's group (see signerGroupIdentityIds). */
export function listActiveSignerGroupCredentials(db: Database, signerIdentityId: string): StoredCredRow[] {
  const ids = signerGroupIdentityIds(db, signerIdentityId);
  if (ids.length === 0) return [];
  return db
    .query(
      `SELECT id, user_id, signer_identity_id, credential_id, public_key, counter, transports_json, mldsa65_public_key
       FROM webauthn_credentials
       WHERE revoked_at IS NULL AND signer_identity_id IN (${ids.map((_, i) => `?${i + 1}`).join(",")})
       ORDER BY created_at ASC, id ASC`
    )
    .all(...ids) as StoredCredRow[];
}

/** The passkey the stamp is signed with: the group's first active one carrying an ML-DSA-65 key. */
export function pickSigningCredential(db: Database, signerIdentityId: string): StoredCredRow | undefined {
  return listActiveSignerGroupCredentials(db, signerIdentityId).find((c) => c.mldsa65_public_key !== null);
}

function getExistingCredentials(
  db: Database,
  target: { userId?: string; signerIdentityId?: string }
): StoredCredRow[] {
  if (target.userId) {
    return db
      .query(
        "SELECT id, user_id, signer_identity_id, credential_id, public_key, counter, transports_json, mldsa65_public_key FROM webauthn_credentials WHERE user_id = ?1 AND revoked_at IS NULL"
      )
      .all(target.userId) as StoredCredRow[];
  }
  if (target.signerIdentityId) {
    return listActiveSignerGroupCredentials(db, target.signerIdentityId);
  }
  return [];
}

function saveChallenge(
  db: Database,
  opts: {
    challenge: string;
    flowType: ChallengeFlowType;
    userId?: string;
    signerIdentityId?: string;
    intentId?: string;
    rpId: string;
    origin: string;
    nowMs: number;
  }
): { challengeId: string; challengeHash: string; expiresAt: string } {
  const challengeId = uuidv7();
  const challengeHash = sha256Hex(opts.challenge);
  const createdAt = new Date(opts.nowMs).toISOString();
  const expiresAt = new Date(opts.nowMs + APP_PROTOCOL_CONSTANTS.CHALLENGE_TTL_MS).toISOString();

  db.query(
    `INSERT INTO webauthn_challenges (
      id, challenge, challenge_hash, flow_type, user_id, signer_identity_id, intent_id,
      expected_rp_id, expected_origin, expires_at, created_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`
  ).run(
    challengeId,
    opts.challenge,
    challengeHash,
    opts.flowType,
    opts.userId ?? null,
    opts.signerIdentityId ?? null,
    opts.intentId ?? null,
    opts.rpId,
    opts.origin,
    expiresAt,
    createdAt
  );

  return { challengeId, challengeHash, expiresAt };
}

function consumeValidChallenge(
  db: Database,
  opts: {
    challengeId: string;
    flowType: ChallengeFlowType;
    nowMs: number;
  }
): ChallengeRow {
  const row = db
    .query("SELECT * FROM webauthn_challenges WHERE id = ?1")
    .get(opts.challengeId) as ChallengeRow | null;

  if (!row) throw new Error("WEBAUTHN_CHALLENGE_NOT_FOUND");
  if (row.flow_type !== opts.flowType) throw new Error("WEBAUTHN_FLOW_MISMATCH");
  if (row.consumed_at !== null) throw new Error("WEBAUTHN_CHALLENGE_REPLAYED");
  if (opts.nowMs > Date.parse(row.expires_at)) throw new Error("WEBAUTHN_CHALLENGE_EXPIRED");

  // Atomically mark consumed once
  const res = db
    .query("UPDATE webauthn_challenges SET consumed_at = ?1 WHERE id = ?2 AND consumed_at IS NULL")
    .run(new Date(opts.nowMs).toISOString(), row.id);
  if (res.changes !== 1) {
    throw new Error("WEBAUTHN_CHALLENGE_REPLAYED");
  }
  return row;
}

export async function createWebAuthnRegistrationChallenge(
  db: Database,
  opts: {
    flowType: "register_user" | "register_signer";
    rpName: string;
    rpId: string;
    expectedOrigin: string;
    userId?: string;
    signerIdentityId?: string;
    userName: string;
    userDisplayName: string;
    nowMs?: number;
  }
) {
  const nowMs = opts.nowMs ?? Date.now();
  const existing = getExistingCredentials(db, opts);

  const options = await generateRegistrationOptions({
    rpName: opts.rpName,
    rpID: opts.rpId,
    userName: opts.userName,
    userDisplayName: opts.userDisplayName,
    attestationType: "none",
    authenticatorSelection: {
      userVerification: "required",
      residentKey: "preferred",
    },
    excludeCredentials: existing.map((c) => ({
      id: c.credential_id,
      transports: JSON.parse(c.transports_json) as AuthenticatorTransport[],
    })),
  });

  const saved = saveChallenge(db, {
    challenge: options.challenge,
    flowType: opts.flowType,
    ...(opts.userId ? { userId: opts.userId } : {}),
    ...(opts.signerIdentityId ? { signerIdentityId: opts.signerIdentityId } : {}),
    rpId: opts.rpId,
    origin: opts.expectedOrigin,
    nowMs,
  });

  return {
    challengeId: saved.challengeId,
    expiresAt: saved.expiresAt,
    options,
  };
}

export async function verifyAndStoreWebAuthnRegistration(
  db: Database,
  opts: {
    challengeId: string;
    flowType: "register_user" | "register_signer";
    response: RegistrationResponseJSON;
    /** Stores the passkey for this user (the challenge's user, if any, must match); it may be a row beforeStore creates. */
    credentialUserId?: string;
    /** Runs in one transaction with the passkey's insert, before it; if it throws, nothing is stored. */
    beforeStore?: () => void;
    nowMs?: number;
  }
): Promise<{ credentialRecordId: string; credentialId: string; userVerified: boolean }> {
  // The PRF output is the seed of the signer's ML-DSA key: it must never reach the server (as for consent and enroll).
  const ext = opts.response.clientExtensionResults as { prf?: { results?: unknown } } | undefined;
  if (ext?.prf?.results !== undefined) throw new Error("PRF_OUTPUT_MUST_NOT_BE_SENT");
  const nowMs = opts.nowMs ?? Date.now();
  const ch = consumeValidChallenge(db, {
    challengeId: opts.challengeId,
    flowType: opts.flowType,
    nowMs,
  });
  if (opts.credentialUserId && ch.user_id && ch.user_id !== opts.credentialUserId) {
    throw new Error("WEBAUTHN_CREDENTIAL_OWNER_MISMATCH");
  }

  const verification = await verifyRegistrationResponse({
    response: opts.response,
    expectedChallenge: ch.challenge,
    expectedOrigin: ch.expected_origin,
    expectedRPID: ch.expected_rp_id,
    requireUserVerification: true,
  });

  if (!verification.verified || !verification.registrationInfo) {
    throw new Error("WEBAUTHN_REGISTRATION_FAILED");
  }

  // Checked after the await so a registration started before another one finished is refused too.
  if (ch.signer_identity_id && listActiveSignerGroupCredentials(db, ch.signer_identity_id).length > 0) {
    throw new Error("SIGNER_PASSKEY_ALREADY_REGISTERED");
  }

  const info = verification.registrationInfo;
  const credRecordId = uuidv7();
  const nowIso = new Date(nowMs).toISOString();

  db.transaction(() => {
    opts.beforeStore?.();
    db.query(
      `INSERT INTO webauthn_credentials (
        id, user_id, signer_identity_id, credential_id, public_key, counter,
        transports_json, aaguid, backup_eligible, backup_state, created_at
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`
    ).run(
      credRecordId,
      opts.credentialUserId ?? ch.user_id,
      ch.signer_identity_id,
      info.credential.id,
      info.credential.publicKey,
      info.credential.counter,
      JSON.stringify(info.credential.transports ?? []),
      info.aaguid ?? null,
      info.credentialDeviceType === "multiDevice" ? 1 : 0,
      info.credentialBackedUp ? 1 : 0,
      nowIso
    );
  })();

  return {
    credentialRecordId: credRecordId,
    credentialId: info.credential.id,
    userVerified: info.userVerified,
  };
}

export async function createWebAuthnAuthenticationChallenge(
  db: Database,
  opts: {
    flowType: "auth_user" | "enroll_pq" | "sign_intent" | "auth_signer";
    rpId: string;
    expectedOrigin: string;
    userId?: string;
    signerIdentityId?: string;
    intentId?: string;
    /** Fixed challenge bytes (sign_intent binds the challenge to the canonical intent hash). */
    challenge?: Uint8Array<ArrayBuffer>;
    /** auth_signer only: no allowCredentials, the browser offers the device's passkeys (usernameless login). */
    discoverable?: boolean;
    nowMs?: number;
  }
) {
  const nowMs = opts.nowMs ?? Date.now();
  const discoverable = opts.discoverable === true && opts.flowType === "auth_signer";
  const existing = discoverable ? [] : getExistingCredentials(db, opts);
  if (!discoverable && existing.length === 0) {
    throw new Error("NO_WEBAUTHN_CREDENTIALS_REGISTERED");
  }

  const options = await generateAuthenticationOptions({
    rpID: opts.rpId,
    userVerification: "required",
    ...(opts.challenge ? { challenge: opts.challenge } : {}),
    allowCredentials: existing.map((c) => ({
      id: c.credential_id,
      transports: JSON.parse(c.transports_json) as AuthenticatorTransport[],
    })),
  });

  const saved = saveChallenge(db, {
    challenge: options.challenge,
    flowType: opts.flowType,
    ...(opts.userId ? { userId: opts.userId } : {}),
    ...(opts.signerIdentityId ? { signerIdentityId: opts.signerIdentityId } : {}),
    ...(opts.intentId ? { intentId: opts.intentId } : {}),
    rpId: opts.rpId,
    origin: opts.expectedOrigin,
    nowMs,
  });

  return {
    challengeId: saved.challengeId,
    challengeHash: saved.challengeHash,
    expiresAt: saved.expiresAt,
    options,
  };
}

export interface VerifiedAssertionSummary {
  credentialId: string;
  /** The challenge the assertion signed (base64url). */
  challenge: string;
  userVerified: boolean;
  newCounter: number;
  counterAnomalyWarning: boolean;
  challengeHash: string;
  expectedRpId: string;
  expectedOrigin: string;
  intentId: string | null;
  userId: string | null;
  signerIdentityId: string | null;
  rawClientDataJson: Uint8Array;
  rawAuthenticatorData: Uint8Array;
  rawSignature: Uint8Array;
  userHandle: string | null;
}

export async function verifyWebAuthnAssertion(
  db: Database,
  opts: {
    challengeId: string;
    flowType: "auth_user" | "enroll_pq" | "sign_intent" | "auth_signer";
    response: AuthenticationResponseJSON;
    nowMs?: number;
  }
): Promise<VerifiedAssertionSummary> {
  const nowMs = opts.nowMs ?? Date.now();
  const ch = consumeValidChallenge(db, {
    challengeId: opts.challengeId,
    flowType: opts.flowType,
    nowMs,
  });

  const credRow = db
    .query(
      "SELECT id, user_id, signer_identity_id, credential_id, public_key, counter, transports_json, mldsa65_public_key FROM webauthn_credentials WHERE credential_id = ?1 AND revoked_at IS NULL"
    )
    .get(opts.response.id) as StoredCredRow | null;

  if (!credRow) {
    throw new Error("WEBAUTHN_CREDENTIAL_NOT_FOUND");
  }
  if (ch.flow_type === "auth_signer" && !ch.signer_identity_id && !credRow.signer_identity_id) {
    throw new Error("NOT_A_SIGNER_PASSKEY");
  }
  if (ch.user_id && credRow.user_id !== ch.user_id) {
    throw new Error("WEBAUTHN_CREDENTIAL_OWNER_MISMATCH");
  }
  if (
    ch.signer_identity_id &&
    !listActiveSignerGroupCredentials(db, ch.signer_identity_id).some((c) => c.id === credRow.id)
  ) {
    throw new Error("WEBAUTHN_CREDENTIAL_OWNER_MISMATCH");
  }

  const pkBytes =
    credRow.public_key instanceof Uint8Array
      ? new Uint8Array(credRow.public_key)
      : new Uint8Array(credRow.public_key);
  const credential: WebAuthnCredential = {
    id: credRow.credential_id,
    publicKey: pkBytes,
    counter: credRow.counter,
    transports: JSON.parse(credRow.transports_json) as AuthenticatorTransport[],
  };

  const verification = await verifyAuthenticationResponse({
    response: opts.response,
    expectedChallenge: ch.challenge,
    expectedOrigin: ch.expected_origin,
    expectedRPID: ch.expected_rp_id,
    credential,
    requireUserVerification: true,
  });

  if (!verification.verified) {
    throw new Error("WEBAUTHN_ASSERTION_INVALID");
  }

  const prevCounter = credRow.counter;
  const newCounter = verification.authenticationInfo.newCounter;
  // Synced passkeys may report counter=0; record anomaly warning only when non-zero counter fails to advance
  const counterAnomalyWarning = prevCounter > 0 && newCounter <= prevCounter;

  // Revoked during the await (a passkey reissue or reset): refuse, as if it had been revoked before.
  const used = db
    .query("UPDATE webauthn_credentials SET counter = ?1, last_used_at = ?2 WHERE id = ?3 AND revoked_at IS NULL")
    .run(newCounter, new Date(nowMs).toISOString(), credRow.id);
  if (used.changes !== 1) throw new Error("WEBAUTHN_CREDENTIAL_NOT_FOUND");

  return {
    credentialId: credRow.credential_id,
    challenge: ch.challenge,
    userVerified: verification.authenticationInfo.userVerified,
    newCounter,
    counterAnomalyWarning,
    challengeHash: ch.challenge_hash,
    expectedRpId: ch.expected_rp_id,
    expectedOrigin: ch.expected_origin,
    intentId: ch.intent_id,
    userId: ch.user_id,
    signerIdentityId: ch.signer_identity_id,
    rawClientDataJson: new Uint8Array(Buffer.from(opts.response.response.clientDataJSON, "base64url")),
    rawAuthenticatorData: new Uint8Array(Buffer.from(opts.response.response.authenticatorData, "base64url")),
    rawSignature: new Uint8Array(Buffer.from(opts.response.response.signature, "base64url")),
    userHandle: opts.response.response.userHandle ?? null,
  };
}
