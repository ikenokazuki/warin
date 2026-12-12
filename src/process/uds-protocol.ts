import { z } from "zod";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";

const sha256HexSchema = z.string().regex(/^[0-9a-f]{64}$/);
const isoTimestampSchema = z.string().datetime({ offset: true });

export const BaseSigningFieldsSchema = z.object({
  protocolVersion: z.literal(APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION),
  operationId: z.string().min(8).max(128),
  requestNonce: z.string().min(16).max(128),
  contractId: z.string().min(1).max(128),
  documentVersion: z.number().int().positive(),
  documentSha256: sha256HexSchema,
  signerId: z.string().min(1).max(128),
  action: z.string().min(1).max(64),
  intentEventId: z.string().min(1).max(128),
  keyId: z.string().min(1).max(128),
  keyVersion: z.number().int().positive(),
  expiresAt: isoTimestampSchema,
  payloadLength: z.number().int().positive().max(APP_PROTOCOL_CONSTANTS.MAX_UDS_FRAME_BYTES),
  payloadBase64: z.string().min(1),
});

export const PadesSignMetaSchema = z.object({
  fieldName: z.string().min(1).max(64),
  reason: z.string().min(1).max(256),
  location: z.string().min(1).max(128),
  contactInfo: z.string().max(128),
  signerName: z.string().min(1).max(128),
  signingTimeIso: isoTimestampSchema,
  widgetRect: z.tuple([z.number(), z.number(), z.number(), z.number()]).optional(),
  hasExistingSignatures: z.boolean(),
});

export const UdsRequestSchema = z.discriminatedUnion("op", [
  z.object({
    op: z.literal("health"),
    protocolVersion: z.literal(APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION),
  }),
  z.object({
    op: z.literal("get-public-key-info"),
    protocolVersion: z.literal(APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION),
  }),
  z.object({
    op: z.literal("rotate-keys"),
    protocolVersion: z.literal(APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION),
    requestNonce: z.string().min(16).max(128),
    actorId: z.string().min(1).max(128),
  }),
  BaseSigningFieldsSchema.extend({
    op: z.literal("sign-pades"),
    signatureMeta: PadesSignMetaSchema,
  }),
  BaseSigningFieldsSchema.extend({
    op: z.literal("sign-stage-attestation"),
  }),
  BaseSigningFieldsSchema.extend({
    op: z.literal("sign-evidence-manifest"),
  }),
  z.object({
    op: z.literal("sign-audit-checkpoint"),
    protocolVersion: z.literal(APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION),
    operationId: z.string().min(8).max(128),
    requestNonce: z.string().min(16).max(128),
    rootHash: sha256HexSchema,
    keyId: z.string().min(1).max(128),
    keyVersion: z.number().int().positive(),
    expiresAt: isoTimestampSchema,
    payloadLength: z.number().int().positive().max(1024 * 1024),
    payloadBase64: z.string().min(1),
  }),
]);

export type UdsRequest = z.infer<typeof UdsRequestSchema>;

export interface PublicKeyMetadata {
  keyId: string;
  keyPurpose: "pades-signing" | "pqc-evidence-signing" | "local-ca";
  algorithm: string;
  keyVersion: number;
  publicKeyB64: string;
  publicKeyFingerprint: string;
  certificatePem: string | null;
  createdAt: string;
  retiredAt: string | null;
}

export type UdsResponse =
  | {
      ok: true;
      op: "health";
      journalOperationsCount: number;
      activeKeysCount: number;
    }
  | {
      ok: true;
      op: "get-public-key-info";
      keys: PublicKeyMetadata[];
    }
  | {
      ok: true;
      op: "rotate-keys";
      keys: PublicKeyMetadata[];
    }
  | {
      ok: true;
      op: "sign-pades";
      operationId: string;
      idempotentCached: boolean;
      keyId: string;
      keyVersion: number;
      certificateFingerprint: string;
      byteRange: [number, number, number, number];
      signedPdfSha256: string;
      signedPdfBase64: string;
    }
  | {
      ok: true;
      op: "sign-stage-attestation" | "sign-evidence-manifest" | "sign-audit-checkpoint";
      operationId: string;
      idempotentCached: boolean;
      keyId: string;
      keyVersion: number;
      algorithm: "ML-DSA-65";
      signatureB64: string;
      resultSha256: string;
    }
  | {
      ok: false;
      errorCode: string;
      message: string;
    };
