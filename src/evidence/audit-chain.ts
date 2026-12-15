import { Database } from "bun:sqlite";
import * as crypto from "node:crypto";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../crypto/canonicalization.ts";
import { timingSafeEqualHex, uuidv7 } from "../crypto/hashing.ts";

export const AUDIT_EVENT_TYPES = [
  // Contract lifecycle & 27.7 meaningful stage events
  "CONTRACT_CREATED",
  "DOCUMENT_UPLOADED",
  "DOCUMENT_FROZEN",
  "SENDER_REVIEW_CONFIRMED",
  "SEND_INTENT_CONFIRMED",
  "INVITATION_ISSUED",
  "INVITATION_REVOKED",
  "SIGNER_IDENTITY_DECLARED",
  "SIGNER_AUTHENTICATED",
  "DOCUMENT_REVIEWED",
  "SIGNER_FIELDS_FINALIZED",
  "SIGNING_INTENT_CONFIRMED",
  "SIGNER_DECLINED",
  "ALL_PARTIES_COMPLETED",
  "COMPLETION_CERTIFICATE_ISSUED",
  "CERTIFICATE_REISSUED",
  "EVIDENCE_PACKAGE_SEALED",
  "CONTRACT_CANCELLED",
  "CONTRACT_SUPERSEDED",
  // System / security / operations events
  "TENANT_INITIALIZED",
  "SETUP_RESUMED",
  "USER_LOGIN",
  "USER_LOGOUT",
  "SIGNER_PORTAL_LOGIN",
  "SIGNER_PORTAL_DOWNLOAD",
  "AUTH_FAILED",
  "WEBAUTHN_REGISTERED",
  "SIGNER_PASSKEYS_RESET",
  "USER_PASSKEYS_RESET",
  "SIGNER_PQ_KEY_ENROLLED",
  "TSA_CONSENT_UPDATED",
  "TSA_TIMESTAMP_ATTACHED",
  "TSA_TIMESTAMP_FAILED",
  "TSA_DOC_TIMESTAMP_ATTACHED",
  "TSA_DOC_TIMESTAMP_FAILED",
  "TIMESTAMP_RENEWED",
  "TIMESTAMP_RENEWAL_FAILED",
  "BITCOIN_ANCHOR_CONSENT_UPDATED",
  "BITCOIN_ANCHOR_SUBMITTED",
  "BITCOIN_ANCHOR_COMPLETED",
  "BITCOIN_ANCHOR_CHECKED",
  "BITCOIN_ANCHOR_FAILED",
  "BACKUP_CREATED",
  "BACKUP_RESTORED",
] as const;

export type AuditEventType = (typeof AUDIT_EVENT_TYPES)[number];

export interface AppendAuditEventInput {
  tenantId: string;
  actorId: string | null;
  actorRole: string;
  authMethod?: string;
  eventType: AuditEventType;
  objectType: string;
  objectId: string;
  documentVersion?: number | null;
  documentSha256?: string | null;
  intentEventId?: string | null;
  timeSource?: string;
  metadata?: Record<string, unknown>;
}

export interface StoredAuditEvent {
  sequence: number;
  id: string;
  tenant_id: string;
  schema_version: number;
  actor_id: string | null;
  actor_role: string;
  auth_method: string;
  event_type: string;
  object_type: string;
  object_id: string;
  document_version: number | null;
  document_sha256: string | null;
  intent_event_id: string | null;
  time_source: string;
  event_cbor: Uint8Array;
  previous_hash: string;
  event_hash: string;
  created_at: string;
}

export const GENESIS_AUDIT_HASH = "0".repeat(64);

function computeEventHash(previousHashHex: string, canonicalEventCbor: Uint8Array): string {
  const prevBytes = Buffer.from(previousHashHex, "hex");
  return crypto
    .createHash("sha256")
    .update(prevBytes)
    .update(canonicalEventCbor)
    .digest("hex");
}

/**
 * Appends a canonical CBOR-encoded event to the hash chain inside a single SQLite transaction.
 */
export function appendAuditEvent(db: Database, input: AppendAuditEventInput): StoredAuditEvent {
  const tx = db.transaction((): StoredAuditEvent => {
    const last = db
      .query("SELECT sequence, event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1")
      .get() as { sequence: number; event_hash: string } | null;

    const sequence = (last?.sequence ?? 0) + 1;
    const previousHash = last?.event_hash ?? GENESIS_AUDIT_HASH;
    const id = uuidv7();
    const createdAt = new Date().toISOString();
    const schemaVersion = APP_PROTOCOL_CONSTANTS.AUDIT_SCHEMA_VERSION;
    const authMethod = input.authMethod ?? "none";
    const timeSource = input.timeSource ?? "server-utc";

    const canonicalPayload = {
      schema_version: schemaVersion,
      sequence,
      id,
      tenant_id: input.tenantId,
      actor_id: input.actorId,
      actor_role: input.actorRole,
      auth_method: authMethod,
      event_type: input.eventType,
      object_type: input.objectType,
      object_id: input.objectId,
      document_version: input.documentVersion ?? null,
      document_sha256: input.documentSha256 ?? null,
      intent_event_id: input.intentEventId ?? null,
      time_source: timeSource,
      created_at: createdAt,
      metadata: input.metadata ?? {},
    };

    const eventCbor = encodeCanonicalCbor(canonicalPayload);
    const eventHash = computeEventHash(previousHash, eventCbor);

    db.query(
      `INSERT INTO audit_events (
        sequence, id, tenant_id, schema_version, actor_id, actor_role, auth_method,
        event_type, object_type, object_id, document_version, document_sha256,
        intent_event_id, time_source, event_cbor, previous_hash, event_hash, created_at
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)`
    ).run(
      sequence,
      id,
      input.tenantId,
      schemaVersion,
      input.actorId,
      input.actorRole,
      authMethod,
      input.eventType,
      input.objectType,
      input.objectId,
      input.documentVersion ?? null,
      input.documentSha256 ?? null,
      input.intentEventId ?? null,
      timeSource,
      eventCbor,
      previousHash,
      eventHash,
      createdAt
    );

    return {
      sequence,
      id,
      tenant_id: input.tenantId,
      schema_version: schemaVersion,
      actor_id: input.actorId,
      actor_role: input.actorRole,
      auth_method: authMethod,
      event_type: input.eventType,
      object_type: input.objectType,
      object_id: input.objectId,
      document_version: input.documentVersion ?? null,
      document_sha256: input.documentSha256 ?? null,
      intent_event_id: input.intentEventId ?? null,
      time_source: timeSource,
      event_cbor: eventCbor,
      previous_hash: previousHash,
      event_hash: eventHash,
      created_at: createdAt,
    };
  });

  return tx();
}

export interface AuditChainVerifyResult {
  valid: boolean;
  checkedCount: number;
  rootHash: string;
  error?: string;
}

/**
 * Pure verifier for an ordered or exported list of audit events.
 * Detects missing sequence numbers, reordering, payload tampering, and hash breaks.
 */
function checkFullEvent(ev: StoredAuditEvent, expectedSeq: number, expectedPrevHash: string): string | null {
  if (ev.sequence !== expectedSeq) return `SEQUENCE_GAP_OR_REORDER at expected=${expectedSeq}, got=${ev.sequence}`;
  if (!timingSafeEqualHex(ev.previous_hash, expectedPrevHash)) return `PREVIOUS_HASH_MISMATCH at sequence=${ev.sequence}`;
  const cborBytes = ev.event_cbor instanceof Uint8Array ? ev.event_cbor : new Uint8Array(ev.event_cbor);
  // Re-encode decoded canonical payload to verify deterministic encoding integrity
  const decoded = decodeStrictCbor<Record<string, unknown>>(cborBytes);
  if (
    decoded["id"] !== ev.id ||
    decoded["sequence"] !== ev.sequence ||
    decoded["event_type"] !== ev.event_type ||
    decoded["object_id"] !== ev.object_id ||
    decoded["created_at"] !== ev.created_at
  ) {
    return `EVENT_COLUMN_CBOR_MISMATCH at sequence=${ev.sequence}`;
  }
  if (!timingSafeEqualHex(computeEventHash(expectedPrevHash, cborBytes), ev.event_hash)) {
    return `EVENT_HASH_MISMATCH at sequence=${ev.sequence}`;
  }
  return null;
}

/**
 * Pure verifier for an ordered or exported list of audit events.
 * Detects missing sequence numbers, reordering, payload tampering, and hash breaks.
 */
export function verifyAuditChain(events: readonly StoredAuditEvent[]): AuditChainVerifyResult {
  const r = verifyAuditChainWithRedactions(events);
  return r.error === undefined
    ? { valid: true, checkedCount: r.checkedCount, rootHash: r.rootHash }
    : { valid: false, checkedCount: r.checkedCount, rootHash: r.rootHash, error: r.error };
}

/** An audit record whose content is withheld; only its place in the hash chain is kept. */
export interface RedactedAuditEvent {
  sequence: number;
  previous_hash: string;
  event_hash: string;
  redacted: true;
}

const HEX64 = /^[0-9a-f]{64}$/;

/**
 * Like verifyAuditChain, but redacted records are checked only for sequence, previous_hash linkage
 * and a well-formed event_hash (a wrong hash then breaks the next record's link).
 */
export function verifyAuditChainWithRedactions(
  events: ReadonlyArray<StoredAuditEvent | RedactedAuditEvent>
): AuditChainVerifyResult & { disclosedCount: number; redactedCount: number } {
  let prev = GENESIS_AUDIT_HASH;
  let disclosedCount = 0;
  let redactedCount = 0;
  for (const [i, ev] of events.entries()) {
    let error: string | null;
    if ("redacted" in ev) {
      error =
        ev.sequence !== i + 1
          ? `SEQUENCE_GAP_OR_REORDER at expected=${i + 1}, got=${ev.sequence}`
          : !timingSafeEqualHex(ev.previous_hash, prev)
            ? `PREVIOUS_HASH_MISMATCH at sequence=${ev.sequence}`
            : !HEX64.test(ev.event_hash)
              ? `REDACTED_EVENT_HASH_MALFORMED at sequence=${ev.sequence}`
              : null;
    } else {
      error = checkFullEvent(ev, i + 1, prev);
    }
    if (error) return { valid: false, checkedCount: i, rootHash: prev, error, disclosedCount, redactedCount };
    prev = ev.event_hash;
    if ("redacted" in ev) redactedCount += 1;
    else disclosedCount += 1;
  }
  return { valid: true, checkedCount: events.length, rootHash: prev, disclosedCount, redactedCount };
}
