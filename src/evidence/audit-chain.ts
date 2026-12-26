import type { Database } from "bun:sqlite";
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
  "EMAIL_CONFIRMATION_CONFIRMED",
  "EMAIL_CONFIRMATION_SKIPPED",
  "EMAIL_CONFIRMATION_SETTINGS_CHANGED",
  "MAIL_SENDING_SETTINGS_CHANGED",
  "MAIL_DKIM_KEY_CREATED",
  "MAIL_SENT",
  "MAIL_SEND_FAILED",
  "USER_INVITED",
  "USER_INVITE_REVOKED",
  "USER_INVITE_ACCEPTED",
  "USER_PASSKEY_REISSUED",
  "USER_ROLE_CHANGED",
  "USER_DISABLED",
  "USER_ENABLED",
  "CONTRACT_ASSIGNEE_CHANGED",
  "CONTRACT_VIEWER_ADDED",
  "CONTRACT_VIEWER_REMOVED",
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

/**
 * The audit records in sequence order, one at a time: one tenant's, or every record when tenantId is null.
 * The statement is its own and is finalized when the reader stops, even early: a cached statement left
 * part-way through (a broken chain stops the check) makes every later read of the same SQL throw.
 */
export function* auditRowsOf(db: Database, tenantId: string | null): Generator<StoredAuditEvent> {
  const st = db.prepare("SELECT * FROM audit_events WHERE ?1 IS NULL OR tenant_id = ?1 ORDER BY sequence ASC");
  try {
    yield* st.iterate(tenantId) as IterableIterator<StoredAuditEvent>;
  } finally {
    st.finalize();
  }
}

export interface AuditChainVerifyResult {
  valid: boolean;
  checkedCount: number;
  rootHash: string;
  error?: string;
}

/** Every column of a record that its CBOR also holds: each must equal the CBOR's (metadata is only in the CBOR). */
const EVENT_COLUMNS = [
  "schema_version",
  "sequence",
  "id",
  "tenant_id",
  "actor_id",
  "actor_role",
  "auth_method",
  "event_type",
  "object_type",
  "object_id",
  "document_version",
  "document_sha256",
  "intent_event_id",
  "time_source",
  "created_at",
] as const satisfies ReadonlyArray<keyof StoredAuditEvent>;

/**
 * Pure verifier for an ordered or exported list of audit events.
 * Detects missing sequence numbers, reordering, payload tampering, and hash breaks.
 */
function checkFullEvent(ev: StoredAuditEvent, expectedSeq: number, expectedPrevHash: string): string | null {
  if (ev.sequence !== expectedSeq) return `SEQUENCE_GAP_OR_REORDER at expected=${expectedSeq}, got=${ev.sequence}`;
  if (!timingSafeEqualHex(ev.previous_hash, expectedPrevHash)) return `PREVIOUS_HASH_MISMATCH at sequence=${ev.sequence}`;
  const cborBytes = ev.event_cbor instanceof Uint8Array ? ev.event_cbor : new Uint8Array(ev.event_cbor);
  // Re-encode decoded canonical payload to verify deterministic encoding integrity
  let decoded: Record<string, unknown> | null;
  try {
    decoded = decodeStrictCbor<Record<string, unknown> | null>(cborBytes);
  } catch {
    return `EVENT_CBOR_UNDECODABLE at sequence=${ev.sequence}`;
  }
  if (typeof decoded !== "object" || decoded === null || EVENT_COLUMNS.some((k) => decoded[k] !== ev[k])) {
    return `EVENT_COLUMN_CBOR_MISMATCH at sequence=${ev.sequence}`;
  }
  if (!timingSafeEqualHex(computeEventHash(expectedPrevHash, cborBytes), ev.event_hash)) {
    return `EVENT_HASH_MISMATCH at sequence=${ev.sequence}`;
  }
  return null;
}

/**
 * Pure verifier for audit events in sequence order, read one at a time (pass a query's iterate(), not all()).
 * Detects missing sequence numbers, reordering, payload tampering, and hash breaks.
 */
export function verifyAuditChain(events: Iterable<StoredAuditEvent>): AuditChainVerifyResult {
  const r = verifyAuditChainWithRedactions(events);
  return r.error === undefined
    ? { valid: true, checkedCount: r.checkedCount, rootHash: r.rootHash }
    : { valid: false, checkedCount: r.checkedCount, rootHash: r.rootHash, error: r.error };
}

/**
 * A run of consecutive records withheld from a package (other contracts', organization-wide):
 * only the hash going in, the hash coming out and the sequence numbers are kept.
 */
export interface RedactedAuditRange {
  redacted_range: true;
  first_sequence: number;
  last_sequence: number;
  /** Hash of record first_sequence - 1 (GENESIS_AUDIT_HASH when first_sequence is 1). */
  previous_hash: string;
  /** Hash of record last_sequence. */
  last_event_hash: string;
}

/**
 * Ranges a package may add beyond one per gap between its full records: a range also ends where the TSA
 * commitment and the completion certificate point into the chain, so those points stay checkable.
 */
export const AUDIT_CHAIN_POINT_SPLITS = 2;

const HEX64 = /^[0-9a-f]{64}$/;

function checkRange(r: RedactedAuditRange, expectedSeq: number, expectedPrevHash: string): string | null {
  if (r.first_sequence !== expectedSeq) return `SEQUENCE_GAP_OR_REORDER at expected=${expectedSeq}, got=${r.first_sequence}`;
  if (!Number.isSafeInteger(r.last_sequence) || r.last_sequence < r.first_sequence) {
    return `REDACTED_RANGE_MALFORMED at sequence=${expectedSeq}`;
  }
  if (typeof r.previous_hash !== "string" || !timingSafeEqualHex(r.previous_hash, expectedPrevHash)) {
    return `PREVIOUS_HASH_MISMATCH at sequence=${expectedSeq}`;
  }
  if (typeof r.last_event_hash !== "string" || !HEX64.test(r.last_event_hash)) {
    return `REDACTED_EVENT_HASH_MALFORMED at sequence=${r.last_sequence}`;
  }
  return null;
}

/**
 * Like verifyAuditChain, over the lines of a package: full records are recomputed; a redacted range is
 * checked for its sequence numbers, its previous_hash linkage and a well-formed last_event_hash (a wrong
 * hash then breaks the next line's link). Only the previous line's hash is kept while reading.
 */
export function verifyAuditChainWithRedactions(
  lines: Iterable<StoredAuditEvent | RedactedAuditRange>
): AuditChainVerifyResult & { disclosedCount: number; redactedCount: number } {
  let prev = GENESIS_AUDIT_HASH;
  let next = 1;
  let disclosedCount = 0;
  let redactedCount = 0;
  let rangeCount = 0;
  const fail = (error: string) => ({ valid: false, checkedCount: next - 1, rootHash: prev, error, disclosedCount, redactedCount });
  for (const line of lines) {
    if ("redacted_range" in line) {
      const error = checkRange(line, next, prev);
      if (error) return fail(error);
      rangeCount += 1;
      redactedCount += line.last_sequence - line.first_sequence + 1;
      prev = line.last_event_hash;
      next = line.last_sequence + 1;
    } else {
      const error = checkFullEvent(line, next, prev);
      if (error) return fail(error);
      disclosedCount += 1;
      prev = line.event_hash;
      next += 1;
    }
  }
  if (rangeCount > disclosedCount + 1 + AUDIT_CHAIN_POINT_SPLITS) {
    return fail(`TOO_MANY_REDACTED_RANGES: ${rangeCount} ranges for ${disclosedCount} full records`);
  }
  return { valid: true, checkedCount: next - 1, rootHash: prev, disclosedCount, redactedCount };
}
