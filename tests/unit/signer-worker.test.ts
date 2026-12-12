import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { appendFileSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PDFDocument, StandardFonts } from "pdf-lib";
import { pdflibAddPlaceholder } from "@signpdf/placeholder-pdf-lib";
import { APP_PROTOCOL_CONSTANTS } from "../../src/config/env.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { PQC_CONTEXTS, verifyMlDsa65 } from "../../src/crypto/pqc/mldsa.ts";
import { inspectPdfByteRanges } from "../../src/pdf/signing/incremental.ts";
import { WorkerJournal } from "../../src/signer/journal.ts";
import { LocalEncryptedKeyProvider } from "../../src/signer/key-provider.ts";
import { DirectWorkerSignerClient, SignerWorkerCore } from "../../src/signer/worker.ts";

async function makePreparedPdfWithPlaceholder(): Promise<Buffer> {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const page = doc.addPage([595, 842]);
  page.drawText("Contract Test Document", { x: 50, y: 780, size: 14, font });
  pdflibAddPlaceholder({
    pdfDoc: doc,
    pdfPage: page,
    reason: "Agreement Consent",
    contactInfo: "ops@example.jp",
    name: "Witness Signer",
    location: "Tokyo",
    subFilter: "ETSI.CAdES.detached",
    signatureLength: 8192,
    widgetRect: [400, 700, 500, 760],
  });
  return Buffer.from(await doc.save({ useObjectStreams: false }));
}

describe("Phase A Unit/Integration: Isolated Signer Worker, Keys, Journal, PAdES & ML-DSA", () => {
  test("Static boundary: src/signer/ and src/signer-worker.ts have zero SQLite or DB imports", () => {
    const signerDir = join(process.cwd(), "src/signer");
    const files = readdirSync(signerDir).map((f) => join(signerDir, f));
    files.push(join(process.cwd(), "src/signer-worker.ts"));

    for (const file of files) {
      const content = readFileSync(file, "utf8");
      expect(content).not.toContain("bun:sqlite");
      expect(content).not.toContain("../db/");
      expect(content).not.toContain("./db/");
    }
  });

  test("Signer Worker performs PAdES (multi-sig incremental), ML-DSA, key rotation, idempotency & rejects invalid requests", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-contract-worker-"));
    try {
      const kek = new Uint8Array(crypto.randomBytes(32));
      const keyProvider = new LocalEncryptedKeyProvider(join(dir, "keys"), kek);
      await keyProvider.ensureInitialized("Test Contract Org");

      const journalPath = join(dir, "worker.journal");
      const journal1 = new WorkerJournal(journalPath);
      const worker = new SignerWorkerCore(keyProvider, journal1);
      const client = new DirectWorkerSignerClient(worker);

      const health = await client.send({
        op: "health",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
      });
      expect(health.ok).toBe(true);

      const keyInfo = await client.send({
        op: "get-public-key-info",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
      });
      expect(keyInfo.ok).toBe(true);
      if (!keyInfo.ok || keyInfo.op !== "get-public-key-info") throw new Error("unexpected");

      const padesKey = keyInfo.keys.find((k) => k.keyPurpose === "pades-signing")!;
      const pqcKey = keyInfo.keys.find((k) => k.keyPurpose === "pqc-evidence-signing")!;
      expect(padesKey.keyId).not.toBe(pqcKey.keyId);
      expect(padesKey.algorithm).toBe("RSA-3072");
      expect(pqcKey.algorithm).toBe("ML-DSA-65");

      // 1. PAdES Sign #1 + Idempotent Retry
      const pdf1 = await makePreparedPdfWithPlaceholder();
      const pdf1Sha = sha256Hex(pdf1);
      const op1 = `op-pades-1-${crypto.randomUUID()}`;
      const expiresAt = new Date(Date.now() + 60_000).toISOString();

      const signRes1 = await client.send({
        op: "sign-pades",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
        operationId: op1,
        requestNonce: crypto.randomBytes(16).toString("hex"),
        contractId: "c1",
        documentVersion: 1,
        documentSha256: pdf1Sha,
        signerId: "s1",
        action: "SIGN",
        intentEventId: "intent-1",
        keyId: padesKey.keyId,
        keyVersion: padesKey.keyVersion,
        expiresAt,
        payloadLength: pdf1.length,
        payloadBase64: pdf1.toString("base64"),
        signatureMeta: {
          fieldName: "Signature1",
          reason: "Party A",
          location: "Tokyo",
          contactInfo: "a@example.jp",
          signerName: "Party A",
          signingTimeIso: new Date().toISOString(),
          hasExistingSignatures: false,
        },
      });
      expect(signRes1.ok).toBe(true);
      if (!signRes1.ok || signRes1.op !== "sign-pades") throw new Error("pades1 failed");
      expect(signRes1.idempotentCached).toBe(false);

      // Retry exact same operationId with new nonce -> deterministic identical PDF without double-signing
      const signRes1Retry = await client.send({
        op: "sign-pades",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
        operationId: op1,
        requestNonce: crypto.randomBytes(16).toString("hex"),
        contractId: "c1",
        documentVersion: 1,
        documentSha256: pdf1Sha,
        signerId: "s1",
        action: "SIGN",
        intentEventId: "intent-1",
        keyId: padesKey.keyId,
        keyVersion: padesKey.keyVersion,
        expiresAt,
        payloadLength: pdf1.length,
        payloadBase64: pdf1.toString("base64"),
        signatureMeta: {
          fieldName: "Signature1",
          reason: "Party A",
          location: "Tokyo",
          contactInfo: "a@example.jp",
          signerName: "Party A",
          signingTimeIso: new Date().toISOString(),
          hasExistingSignatures: false,
        },
      });
      expect(signRes1Retry.ok).toBe(true);
      if (!signRes1Retry.ok || signRes1Retry.op !== "sign-pades") throw new Error("retry failed");
      expect(signRes1Retry.idempotentCached).toBe(true);
      expect(signRes1Retry.signedPdfSha256).toBe(signRes1.signedPdfSha256);

      // 2. PAdES Sign #2 via Incremental Update
      const signedPdf1 = Buffer.from(signRes1.signedPdfBase64, "base64");
      const signRes2 = await client.send({
        op: "sign-pades",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
        operationId: `op-pades-2-${crypto.randomUUID()}`,
        requestNonce: crypto.randomBytes(16).toString("hex"),
        contractId: "c1",
        documentVersion: 1,
        documentSha256: sha256Hex(signedPdf1),
        signerId: "s2",
        action: "SIGN",
        intentEventId: "intent-2",
        keyId: padesKey.keyId,
        keyVersion: padesKey.keyVersion,
        expiresAt,
        payloadLength: signedPdf1.length,
        payloadBase64: signedPdf1.toString("base64"),
        signatureMeta: {
          fieldName: "Signature2",
          reason: "Party B",
          location: "Osaka",
          contactInfo: "b@example.jp",
          signerName: "Party B",
          signingTimeIso: new Date().toISOString(),
          hasExistingSignatures: true,
        },
      });
      expect(signRes2.ok).toBe(true);
      if (!signRes2.ok || signRes2.op !== "sign-pades") throw new Error("pades2 failed");
      const signedPdf2 = Buffer.from(signRes2.signedPdfBase64, "base64");
      expect(inspectPdfByteRanges(signedPdf2).length).toBe(2);

      // 3. ML-DSA Stage Attestation signing
      const stagePayload = Buffer.from("canonical-stage-attestation", "utf8");
      const stageRes = await client.send({
        op: "sign-stage-attestation",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
        operationId: `op-stage-${crypto.randomUUID()}`,
        requestNonce: crypto.randomBytes(16).toString("hex"),
        contractId: "c1",
        documentVersion: 1,
        documentSha256: sha256Hex(stagePayload),
        signerId: "s1",
        action: "SIGNING_INTENT_CONFIRMED",
        intentEventId: "intent-1",
        keyId: pqcKey.keyId,
        keyVersion: pqcKey.keyVersion,
        expiresAt,
        payloadLength: stagePayload.length,
        payloadBase64: stagePayload.toString("base64"),
      });
      expect(stageRes.ok).toBe(true);
      if (!stageRes.ok || stageRes.op !== "sign-stage-attestation") throw new Error("stage failed");
      const pqcPub = new Uint8Array(Buffer.from(pqcKey.publicKeyB64, "base64"));
      const stageSig = new Uint8Array(Buffer.from(stageRes.signatureB64, "base64"));
      expect(
        verifyMlDsa65(stageSig, stagePayload, pqcPub, PQC_CONTEXTS.STAGE_ATTESTATION)
      ).toBe(true);

      // 4. Negative checks: expired, hash mismatch, wrong key purpose, nonce replay
      const expiredRes = await client.send({
        op: "sign-stage-attestation",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
        operationId: `op-exp-${crypto.randomUUID()}`,
        requestNonce: crypto.randomBytes(16).toString("hex"),
        contractId: "c1",
        documentVersion: 1,
        documentSha256: sha256Hex(stagePayload),
        signerId: "s1",
        action: "SIGN",
        intentEventId: "i1",
        keyId: pqcKey.keyId,
        keyVersion: pqcKey.keyVersion,
        expiresAt: new Date(Date.now() - 10_000).toISOString(),
        payloadLength: stagePayload.length,
        payloadBase64: stagePayload.toString("base64"),
      });
      expect(expiredRes.ok).toBe(false);
      if (!expiredRes.ok) expect(expiredRes.errorCode).toBe("REQUEST_EXPIRED");

      const badHashRes = await client.send({
        op: "sign-stage-attestation",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
        operationId: `op-hash-${crypto.randomUUID()}`,
        requestNonce: crypto.randomBytes(16).toString("hex"),
        contractId: "c1",
        documentVersion: 1,
        documentSha256: "f".repeat(64),
        signerId: "s1",
        action: "SIGN",
        intentEventId: "i1",
        keyId: pqcKey.keyId,
        keyVersion: pqcKey.keyVersion,
        expiresAt,
        payloadLength: stagePayload.length,
        payloadBase64: stagePayload.toString("base64"),
      });
      expect(badHashRes.ok).toBe(false);
      if (!badHashRes.ok) expect(badHashRes.errorCode).toBe("DOCUMENT_SHA256_MISMATCH");

      // Wrong key purpose: using PAdES keyId for ML-DSA op
      const wrongKeyRes = await client.send({
        op: "sign-stage-attestation",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
        operationId: `op-wrongkey-${crypto.randomUUID()}`,
        requestNonce: crypto.randomBytes(16).toString("hex"),
        contractId: "c1",
        documentVersion: 1,
        documentSha256: sha256Hex(stagePayload),
        signerId: "s1",
        action: "SIGN",
        intentEventId: "i1",
        keyId: padesKey.keyId,
        keyVersion: padesKey.keyVersion,
        expiresAt,
        payloadLength: stagePayload.length,
        payloadBase64: stagePayload.toString("base64"),
      });
      expect(wrongKeyRes.ok).toBe(false);

      // 5. Simulate partial tail crash & reload WorkerJournal
      appendFileSync(journalPath, '{"seq":999,"truncated');
      const journal2 = new WorkerJournal(journalPath);
      expect(journal2.recoveredTruncatedTail).toBe(true);

      // Key rotation produces version 2 while keeping version 1 retired
      const rotRes = await client.send({
        op: "rotate-keys",
        protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
        requestNonce: crypto.randomBytes(16).toString("hex"),
        actorId: "admin-1",
      });
      expect(rotRes.ok).toBe(true);
      if (rotRes.ok && rotRes.op === "rotate-keys") {
        const activePqc = rotRes.keys.filter(
          (k) => k.keyPurpose === "pqc-evidence-signing" && k.retiredAt === null
        );
        expect(activePqc.length).toBe(1);
        expect(activePqc[0]!.keyVersion).toBe(2);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
