import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { sha256Hex, timingSafeEqualHex } from "../crypto/hashing.ts";
import { UdsRequestSchema, type UdsRequest } from "../process/uds-protocol.ts";

export interface ValidatedPayload {
  bytes: Uint8Array;
  actualSha256: string;
}

export function parseAndValidateUdsRequest(rawBytes: Uint8Array): UdsRequest {
  if (rawBytes.length > APP_PROTOCOL_CONSTANTS.MAX_UDS_FRAME_BYTES) {
    throw new Error("PAYLOAD_TOO_LARGE");
  }
  const parsedJson = JSON.parse(Buffer.from(rawBytes).toString("utf8")) as unknown;
  const result = UdsRequestSchema.safeParse(parsedJson);
  if (!result.success) {
    throw new Error(`INVALID_UDS_REQUEST: ${result.error.issues[0]?.message ?? "schema error"}`);
  }
  return result.data;
}

export function validateSigningPayloadAndExpiry(opts: {
  payloadBase64: string;
  expectedLength: number;
  expectedSha256: string;
  expiresAtIso: string;
  maxBytes: number;
  nowMs?: number;
}): ValidatedPayload {
  const now = opts.nowMs ?? Date.now();
  const expiresMs = Date.parse(opts.expiresAtIso);
  if (!Number.isFinite(expiresMs) || expiresMs < now) {
    throw new Error("REQUEST_EXPIRED");
  }

  const bytes = new Uint8Array(Buffer.from(opts.payloadBase64, "base64"));
  if (bytes.length !== opts.expectedLength) {
    throw new Error(`PAYLOAD_LENGTH_MISMATCH (declared=${opts.expectedLength}, actual=${bytes.length})`);
  }
  if (bytes.length === 0 || bytes.length > opts.maxBytes) {
    throw new Error("PAYLOAD_SIZE_OUT_OF_BOUNDS");
  }

  const actualSha256 = sha256Hex(bytes);
  if (!timingSafeEqualHex(actualSha256, opts.expectedSha256)) {
    throw new Error("DOCUMENT_SHA256_MISMATCH");
  }
  return { bytes, actualSha256 };
}
