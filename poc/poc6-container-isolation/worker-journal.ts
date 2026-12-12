import * as crypto from "node:crypto";
import {
  existsSync,
  readFileSync,
  openSync,
  writeSync,
  fsyncSync,
  closeSync,
  truncateSync,
  mkdirSync,
} from "node:fs";
import { dirname } from "node:path";

export interface JournalRecord {
  seq: number;
  prevHash: string;
  operationId: string;
  requestNonce: string;
  documentSha256: string;
  status: "IN_PROGRESS" | "COMPLETED" | "FAILED";
  signatureHex?: string;
  resultSha256?: string;
  recordedAt: string;
  recordHash: string;
}

export class WorkerJournal {
  private readonly filePath: string;
  private recordsByOp = new Map<string, JournalRecord>();
  private seenNonces = new Set<string>();
  private lastHash = "0".repeat(64);
  private nextSeq = 1;
  public recoveredTruncatedTail = false;

  constructor(filePath: string) {
    this.filePath = filePath;
    mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 });
    this.load();
  }

  private computeHash(rec: Omit<JournalRecord, "recordHash">): string {
    const canonical = JSON.stringify({
      seq: rec.seq,
      prevHash: rec.prevHash,
      operationId: rec.operationId,
      requestNonce: rec.requestNonce,
      documentSha256: rec.documentSha256,
      status: rec.status,
      signatureHex: rec.signatureHex ?? null,
      resultSha256: rec.resultSha256 ?? null,
      recordedAt: rec.recordedAt,
    });
    return crypto.createHash("sha256").update(canonical).digest("hex");
  }

  private load(): void {
    if (!existsSync(this.filePath)) return;
    const raw = readFileSync(this.filePath, "utf8");
    if (!raw) return;

    const lines = raw.split("\n");
    const hasTrailingNewline = raw.endsWith("\n");
    const completeCount = hasTrailingNewline ? lines.length - 1 : lines.length - 1;

    let validBytesOffset = 0;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      if (i === lines.length - 1 && line === "") break;

      const isLastLine = i === lines.length - 1 || (i === lines.length - 2 && lines[lines.length - 1] === "");
      const lineWithNl = line + "\n";

      if (!hasTrailingNewline && i === lines.length - 1) {
        // Incomplete write at tail due to crash -> truncate tail safely
        this.recoveredTruncatedTail = true;
        truncateSync(this.filePath, validBytesOffset);
        break;
      }

      let parsed: JournalRecord;
      try {
        parsed = JSON.parse(line) as JournalRecord;
      } catch {
        if (isLastLine) {
          this.recoveredTruncatedTail = true;
          truncateSync(this.filePath, validBytesOffset);
          break;
        }
        throw new Error(`Journal corrupted at committed line ${i + 1}`);
      }

      const expectedHash = this.computeHash({
        seq: parsed.seq,
        prevHash: parsed.prevHash,
        operationId: parsed.operationId,
        requestNonce: parsed.requestNonce,
        documentSha256: parsed.documentSha256,
        status: parsed.status,
        ...(parsed.signatureHex !== undefined ? { signatureHex: parsed.signatureHex } : {}),
        ...(parsed.resultSha256 !== undefined ? { resultSha256: parsed.resultSha256 } : {}),
        recordedAt: parsed.recordedAt,
      });

      if (parsed.recordHash !== expectedHash || parsed.prevHash !== this.lastHash || parsed.seq !== this.nextSeq) {
        if (isLastLine) {
          this.recoveredTruncatedTail = true;
          truncateSync(this.filePath, validBytesOffset);
          break;
        }
        throw new Error(`Journal hash chain mismatch at line ${i + 1}`);
      }

      this.lastHash = parsed.recordHash;
      this.nextSeq = parsed.seq + 1;
      this.recordsByOp.set(parsed.operationId, parsed);
      this.seenNonces.add(parsed.requestNonce);
      validBytesOffset += Buffer.byteLength(lineWithNl, "utf8");
      void completeCount;
    }
  }

  private appendRecord(entry: Omit<JournalRecord, "seq" | "prevHash" | "recordHash" | "recordedAt">): JournalRecord {
    const base: Omit<JournalRecord, "recordHash"> = {
      seq: this.nextSeq,
      prevHash: this.lastHash,
      operationId: entry.operationId,
      requestNonce: entry.requestNonce,
      documentSha256: entry.documentSha256,
      status: entry.status,
      ...(entry.signatureHex !== undefined ? { signatureHex: entry.signatureHex } : {}),
      ...(entry.resultSha256 !== undefined ? { resultSha256: entry.resultSha256 } : {}),
      recordedAt: new Date().toISOString(),
    };
    const recordHash = this.computeHash(base);
    const full: JournalRecord = { ...base, recordHash };
    const line = JSON.stringify(full) + "\n";

    const fd = openSync(this.filePath, "a", 0o600);
    try {
      writeSync(fd, line);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }

    this.lastHash = recordHash;
    this.nextSeq += 1;
    this.recordsByOp.set(full.operationId, full);
    this.seenNonces.add(full.requestNonce);
    return full;
  }

  /**
   * Checks idempotency / replay protection before signing.
   * Returns existing completed record if idempotent retry; throws on replay/conflict/in-progress.
   */
  public beginOperation(operationId: string, requestNonce: string, documentSha256: string): {
    cachedCompleted?: JournalRecord;
  } {
    const existing = this.recordsByOp.get(operationId);
    if (existing) {
      if (existing.documentSha256 !== documentSha256) {
        throw new Error("OPERATION_ID_CONFLICT");
      }
      if (existing.status === "COMPLETED") {
        return { cachedCompleted: existing };
      }
      if (existing.status === "IN_PROGRESS") {
        // Crash occurred mid-operation before completion: fail closed and require explicit reconciliation
        throw new Error("OPERATION_INTERRUPTED_CRASH_STATE");
      }
      throw new Error(`OPERATION_ALREADY_${existing.status}`);
    }

    if (this.seenNonces.has(requestNonce)) {
      throw new Error("REQUEST_NONCE_REPLAY");
    }

    this.appendRecord({
      operationId,
      requestNonce,
      documentSha256,
      status: "IN_PROGRESS",
    });
    return {};
  }

  public completeOperation(
    operationId: string,
    requestNonce: string,
    documentSha256: string,
    signatureHex: string,
    resultSha256: string
  ): JournalRecord {
    return this.appendRecord({
      operationId,
      requestNonce,
      documentSha256,
      status: "COMPLETED",
      signatureHex,
      resultSha256,
    });
  }
}
