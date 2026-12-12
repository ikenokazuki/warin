import type { Database } from "bun:sqlite";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../crypto/canonicalization.ts";
import { sha256Hex, timingSafeEqualHex, uuidv7 } from "../crypto/hashing.ts";
import {
  PQC_CONTEXTS,
  verifyMlDsa65,
  verifyWithTrustBundle,
  type TrustBundleVerifyStatus,
} from "../crypto/pqc/mldsa.ts";
import type { SignerClient } from "../process/uds-client.ts";
import type { StoredAuditEvent } from "./audit-chain.ts";

export interface StageAttestationPayload {
  attestation_schema_version: number;
  contract_id: string;
  document_version: number;
  document_sha256: string;
  event_id: string;
  sequence: number;
  event_type: string;
  actor_id: string | null;
  actor_role: string;
  signer_id: string | null;
  action: string;
  result: string;
  server_recorded_at: string;
  time_source: string;
  intent_event_id: string | null;
  signature_operation_id: string | null;
  signing_key_id: string;
  signing_key_version: number;
  signature_algorithm: "ML-DSA-65";
  previous_event_hash: string;
  current_event_hash: string;
}

export interface StoredStageAttestation {
  id: string;
  contract_id: string;
  event_id: string;
  document_version: number;
  document_sha256: string;
  attestation_schema_version: number;
  canonical_payload_cbor: Uint8Array;
  payload_sha256: string;
  signature_b64: string;
  signing_key_id: string;
  signing_key_version: number;
  signature_algorithm: string;
  verification_status: string;
  created_at: string;
}

export async function createAndSignStageAttestation(
  db: Database,
  signerClient: SignerClient,
  opts: {
    auditEvent: StoredAuditEvent;
    contractId: string;
    documentVersion: number;
    documentSha256: string;
    signerId: string | null;
    action: string;
    result: string;
    signatureOperationId?: string | null;
    signingKeyId: string;
    signingKeyVersion: number;
  }
): Promise<StoredStageAttestation> {
  const payload: StageAttestationPayload = {
    attestation_schema_version: APP_PROTOCOL_CONSTANTS.STAGE_ATTESTATION_SCHEMA_VERSION,
    contract_id: opts.contractId,
    document_version: opts.documentVersion,
    document_sha256: opts.documentSha256,
    event_id: opts.auditEvent.id,
    sequence: opts.auditEvent.sequence,
    event_type: opts.auditEvent.event_type,
    actor_id: opts.auditEvent.actor_id,
    actor_role: opts.auditEvent.actor_role,
    signer_id: opts.signerId,
    action: opts.action,
    result: opts.result,
    server_recorded_at: opts.auditEvent.created_at,
    time_source: opts.auditEvent.time_source,
    intent_event_id: opts.auditEvent.intent_event_id,
    signature_operation_id: opts.signatureOperationId ?? null,
    signing_key_id: opts.signingKeyId,
    signing_key_version: opts.signingKeyVersion,
    signature_algorithm: "ML-DSA-65",
    previous_event_hash: opts.auditEvent.previous_hash,
    current_event_hash: opts.auditEvent.event_hash,
  };

  const cborBytes = encodeCanonicalCbor(payload);
  const payloadSha256 = sha256Hex(cborBytes);
  const opId = `stage-att-${opts.auditEvent.id}`;
  const expiresAt = new Date(Date.now() + 60_000).toISOString();

  const resp = await signerClient.send({
    op: "sign-stage-attestation",
    protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
    operationId: opId,
    requestNonce: uuidv7() + "-" + opts.auditEvent.sequence,
    contractId: opts.contractId,
    documentVersion: opts.documentVersion,
    documentSha256: payloadSha256,
    signerId: opts.signerId ?? "system",
    action: opts.action,
    intentEventId: opts.auditEvent.intent_event_id ?? opts.auditEvent.id,
    keyId: opts.signingKeyId,
    keyVersion: opts.signingKeyVersion,
    expiresAt,
    payloadLength: cborBytes.length,
    payloadBase64: Buffer.from(cborBytes).toString("base64"),
  });

  if (!resp.ok || resp.op !== "sign-stage-attestation") {
    throw new Error(
      `STAGE_ATTESTATION_SIGN_FAILED: ${resp.ok ? "unexpected op" : resp.message}`
    );
  }

  const id = uuidv7();
  const createdAt = new Date().toISOString();

  db.query(
    `INSERT INTO stage_attestations (
      id, contract_id, event_id, document_version, document_sha256,
      attestation_schema_version, canonical_payload_cbor, payload_sha256,
      signature_b64, signing_key_id, signing_key_version, signature_algorithm,
      verification_status, created_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)`
  ).run(
    id,
    opts.contractId,
    opts.auditEvent.id,
    opts.documentVersion,
    opts.documentSha256,
    payload.attestation_schema_version,
    cborBytes,
    payloadSha256,
    resp.signatureB64,
    resp.keyId,
    resp.keyVersion,
    "ML-DSA-65",
    "valid",
    createdAt
  );

  return {
    id,
    contract_id: opts.contractId,
    event_id: opts.auditEvent.id,
    document_version: opts.documentVersion,
    document_sha256: opts.documentSha256,
    attestation_schema_version: payload.attestation_schema_version,
    canonical_payload_cbor: cborBytes,
    payload_sha256: payloadSha256,
    signature_b64: resp.signatureB64,
    signing_key_id: resp.keyId,
    signing_key_version: resp.keyVersion,
    signature_algorithm: "ML-DSA-65",
    verification_status: "valid",
    created_at: createdAt,
  };
}

export function verifyStageAttestationOffline(opts: {
  cborBytes: Uint8Array;
  signatureB64: string;
  expectedPayloadSha256?: string;
  publicKey: Uint8Array;
  trustedFingerprintsHex?: ReadonlySet<string>;
}): {
  status: TrustBundleVerifyStatus;
  payload?: StageAttestationPayload;
  payloadSha256: string;
  reason: string;
} {
  const actualSha = sha256Hex(opts.cborBytes);
  if (opts.expectedPayloadSha256 && !timingSafeEqualHex(actualSha, opts.expectedPayloadSha256)) {
    return { status: "invalid", payloadSha256: actualSha, reason: "PAYLOAD_SHA256_MISMATCH" };
  }

  let payload: StageAttestationPayload;
  try {
    payload = decodeStrictCbor<StageAttestationPayload>(opts.cborBytes);
  } catch {
    return { status: "invalid", payloadSha256: actualSha, reason: "INVALID_CBOR_PAYLOAD" };
  }

  const sigBytes = new Uint8Array(Buffer.from(opts.signatureB64, "base64"));
  if (opts.trustedFingerprintsHex) {
    const tb = verifyWithTrustBundle({
      signature: sigBytes,
      message: opts.cborBytes,
      publicKey: opts.publicKey,
      context: PQC_CONTEXTS.STAGE_ATTESTATION,
      trustedFingerprintsHex: opts.trustedFingerprintsHex,
    });
    return { status: tb.status, payload, payloadSha256: actualSha, reason: tb.reason };
  }

  const mathOk = verifyMlDsa65(sigBytes, opts.cborBytes, opts.publicKey, PQC_CONTEXTS.STAGE_ATTESTATION);
  return {
    status: mathOk ? "indeterminate" : "invalid",
    payload,
    payloadSha256: actualSha,
    reason: mathOk ? "NO_TRUST_BUNDLE_SUPPLIED" : "SIGNATURE_INVALID",
  };
}
