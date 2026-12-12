import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { sha256Hex } from "../crypto/hashing.ts";
import { PQC_CONTEXTS, signMlDsa65 } from "../crypto/pqc/mldsa.ts";
import {
  applyCmsToActivePlaceholder,
  appendSignaturePlaceholderIncremental,
} from "../pdf/signing/incremental.ts";
import { buildPadesCmsDetached } from "../pdf/signing/pades.ts";
import type { SignerClient } from "../process/uds-client.ts";
import type { UdsRequest, UdsResponse } from "../process/uds-protocol.ts";
import type { KeyProvider } from "./key-provider.ts";
import type { WorkerJournal } from "./journal.ts";
import {
  parseAndValidateUdsRequest,
  validateSigningPayloadAndExpiry,
} from "./request-validation.ts";

/**
 * Pure isolated Signer Worker core. Has NO SQLite access and NO arbitrary file-path access.
 */
export class SignerWorkerCore {
  private readonly keys: KeyProvider;
  private readonly journal: WorkerJournal;
  private readonly seenRotateNonces = new Set<string>();

  constructor(keys: KeyProvider, journal: WorkerJournal) {
    this.keys = keys;
    this.journal = journal;
  }

  public async handleRawRequest(rawBytes: Uint8Array, nowMs?: number): Promise<UdsResponse> {
    try {
      const req = parseAndValidateUdsRequest(rawBytes);
      return await this.handleRequest(req, nowMs);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "WORKER_REQUEST_ERROR";
      const code = msg.split(":")[0]?.split(" ")[0] ?? "WORKER_ERROR";
      return { ok: false, errorCode: code, message: msg };
    }
  }

  public async handleRequest(req: UdsRequest, nowMs?: number): Promise<UdsResponse> {
    try {
      if (req.op === "health") {
        return {
          ok: true,
          op: "health",
          journalOperationsCount: this.journal.operationCount,
          activeKeysCount: this.keys.listPublicKeyMetadata().filter((k) => k.retiredAt === null).length,
        };
      }

      if (req.op === "get-public-key-info") {
        return {
          ok: true,
          op: "get-public-key-info",
          keys: this.keys.listPublicKeyMetadata(),
        };
      }

      if (req.op === "rotate-keys") {
        if (this.seenRotateNonces.has(req.requestNonce)) {
          throw new Error("REQUEST_NONCE_REPLAY");
        }
        this.journal.assertAndTrackNonce(req.requestNonce);
        this.seenRotateNonces.add(req.requestNonce);
        const updated = await this.keys.rotateKeys();
        return {
          ok: true,
          op: "rotate-keys",
          keys: updated,
        };
      }

      if (req.op === "sign-pades") {
        const { bytes: inputPdfBytes } = validateSigningPayloadAndExpiry({
          payloadBase64: req.payloadBase64,
          expectedLength: req.payloadLength,
          expectedSha256: req.documentSha256,
          expiresAtIso: req.expiresAt,
          maxBytes: APP_PROTOCOL_CONSTANTS.MAX_PDF_BYTES,
          ...(nowMs !== undefined ? { nowMs } : {}),
        });

        const material = this.keys.getActivePadesMaterial(req.keyId, req.keyVersion);
        try {
          const begin = this.journal.beginOperation({
            operationId: req.operationId,
            requestNonce: req.requestNonce,
            opType: req.op,
            documentSha256: req.documentSha256,
            keyId: material.keyId,
            keyVersion: material.keyVersion,
          });

          const pdfWithPlaceholder = req.signatureMeta.hasExistingSignatures
            ? appendSignaturePlaceholderIncremental(Buffer.from(inputPdfBytes), {
                fieldName: req.signatureMeta.fieldName,
                reason: req.signatureMeta.reason,
                location: req.signatureMeta.location,
                contactInfo: req.signatureMeta.contactInfo,
                signerName: req.signatureMeta.signerName,
                signingTime: new Date(req.signatureMeta.signingTimeIso),
                ...(req.signatureMeta.widgetRect
                  ? { widgetRect: req.signatureMeta.widgetRect }
                  : {}),
              })
            : Buffer.from(inputPdfBytes);

          if (begin.cachedCompleted?.signatureB64) {
            const cachedCms = new Uint8Array(Buffer.from(begin.cachedCompleted.signatureB64, "base64"));
            const reapplied = await applyCmsToActivePlaceholder(
              pdfWithPlaceholder,
              async () => cachedCms
            );
            return {
              ok: true,
              op: "sign-pades",
              operationId: req.operationId,
              idempotentCached: true,
              keyId: material.keyId,
              keyVersion: material.keyVersion,
              certificateFingerprint: material.signerCertFingerprint,
              byteRange: reapplied.byteRange,
              signedPdfSha256: sha256Hex(reapplied.signedPdf),
              signedPdfBase64: reapplied.signedPdf.toString("base64"),
            };
          }

          const signed = await applyCmsToActivePlaceholder(pdfWithPlaceholder, (dataToSign) =>
            buildPadesCmsDetached(dataToSign, {
              caCertDer: material.caCertDer,
              signerCertDer: material.signerCertDer,
              signerPrivateKeyPkcs8Der: material.signerPrivateKeyPkcs8Der,
              algorithm: material.algorithm,
            })
          );

          const signedPdfSha256 = sha256Hex(signed.signedPdf);
          this.journal.completeOperation({
            operationId: req.operationId,
            requestNonce: req.requestNonce,
            opType: req.op,
            documentSha256: req.documentSha256,
            keyId: material.keyId,
            keyVersion: material.keyVersion,
            resultSha256: signedPdfSha256,
            signatureB64: Buffer.from(signed.cmsDer).toString("base64"),
            byteRange: signed.byteRange,
            certificateFingerprint: material.signerCertFingerprint,
          });

          return {
            ok: true,
            op: "sign-pades",
            operationId: req.operationId,
            idempotentCached: false,
            keyId: material.keyId,
            keyVersion: material.keyVersion,
            certificateFingerprint: material.signerCertFingerprint,
            byteRange: signed.byteRange,
            signedPdfSha256,
            signedPdfBase64: signed.signedPdf.toString("base64"),
          };
        } finally {
          material.signerPrivateKeyPkcs8Der.fill(0);
        }
      }

      // ML-DSA signing operations (stage attestation, evidence manifest, audit checkpoint)
      const targetDigest = req.op === "sign-audit-checkpoint" ? req.rootHash : req.documentSha256;
      const { bytes: payloadBytes } = validateSigningPayloadAndExpiry({
        payloadBase64: req.payloadBase64,
        expectedLength: req.payloadLength,
        expectedSha256: targetDigest,
        expiresAtIso: req.expiresAt,
        maxBytes: 8 * 1024 * 1024,
        ...(nowMs !== undefined ? { nowMs } : {}),
      });

      const mldsa = this.keys.getActiveMlDsaMaterial(req.keyId, req.keyVersion);
      try {
        const begin = this.journal.beginOperation({
          operationId: req.operationId,
          requestNonce: req.requestNonce,
          opType: req.op,
          documentSha256: targetDigest,
          keyId: mldsa.keyId,
          keyVersion: mldsa.keyVersion,
        });

        if (begin.cachedCompleted?.signatureB64 && begin.cachedCompleted.resultSha256) {
          return {
            ok: true,
            op: req.op,
            operationId: req.operationId,
            idempotentCached: true,
            keyId: mldsa.keyId,
            keyVersion: mldsa.keyVersion,
            algorithm: "ML-DSA-65",
            signatureB64: begin.cachedCompleted.signatureB64,
            resultSha256: begin.cachedCompleted.resultSha256,
          };
        }

        const context =
          req.op === "sign-stage-attestation"
            ? PQC_CONTEXTS.STAGE_ATTESTATION
            : req.op === "sign-audit-checkpoint"
              ? PQC_CONTEXTS.AUDIT_CHECKPOINT
              : PQC_CONTEXTS.EVIDENCE_MANIFEST;

        const signature = signMlDsa65(payloadBytes, mldsa.secretKey, context);
        const signatureB64 = Buffer.from(signature).toString("base64");
        const resultSha256 = sha256Hex(signature);

        this.journal.completeOperation({
          operationId: req.operationId,
          requestNonce: req.requestNonce,
          opType: req.op,
          documentSha256: targetDigest,
          keyId: mldsa.keyId,
          keyVersion: mldsa.keyVersion,
          resultSha256,
          signatureB64,
        });

        return {
          ok: true,
          op: req.op,
          operationId: req.operationId,
          idempotentCached: false,
          keyId: mldsa.keyId,
          keyVersion: mldsa.keyVersion,
          algorithm: "ML-DSA-65",
          signatureB64,
          resultSha256,
        };
      } finally {
        mldsa.secretKey.fill(0);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "WORKER_EXECUTION_ERROR";
      const code = msg.split(":")[0]?.split(" ")[0] ?? "WORKER_ERROR";
      return { ok: false, errorCode: code, message: msg };
    }
  }
}

/**
 * In-process SignerClient adapter strictly for isolated unit/integration tests
 * that do not run inside the two-UID Linux container.
 */
export class DirectWorkerSignerClient implements SignerClient {
  private readonly core: SignerWorkerCore;

  constructor(core: SignerWorkerCore) {
    this.core = core;
  }

  public async send(request: UdsRequest): Promise<UdsResponse> {
    const raw = Buffer.from(JSON.stringify(request), "utf8");
    return this.core.handleRawRequest(raw);
  }
}
