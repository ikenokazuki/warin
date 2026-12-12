import * as crypto from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  truncateSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import { canonicalizeJcs } from "../crypto/canonicalization.ts";

export interface WorkerJournalRecord {
  seq: number;
  prevHash: string;
  operationId: string;
  requestNonce: string;
  opType: string;
  documentSha256: string;
  keyId: string;
  keyVersion: number;
  status: "IN_PROGRESS" | "COMPLETED" | "FAILED";
  resultSha256?: string;
  signatureB64?: string;
  byteRange?: [number, number, number, number];
  certificateFingerprint?: string;
  recordedAt: string;
  recordHash: string;
}

/**
 * Worker-exclusive append-only fsync hash-chain journal (NO SQLite dependency).
 * Guarantees idempotent replay safety and crash-state detection across Worker restarts.
 */
export class WorkerJournal {
  private readonly filePath: string;
  private recordsByOp = new Map<string, WorkerJournalRecord>();
  private seenNonces = new Set<string>();
  private lastHash = "0".repeat(64);
  private nextSeq = 1;
  public recoveredTruncatedTail = false;

  constructor(filePath: string) {
    this.filePath = filePath;
    mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 });
    this.load();
  }

  public get operationCount(): number {
    return this.recordsByOp.size;
  }

  private computeHash(rec: Omit<WorkerJournalRecord, "recordHash">): string {
    const canonical = canonicalizeJcs(rec, { rejectNonIntegerNumbers: false });
    return crypto.createHash("sha256").update(canonical).digest("hex");
  }

  private load(): void {
    if (!existsSync(this.filePath)) return;
    const raw = readFileSync(this.filePath, "utf8");
    if (!raw) return;

    const lines = raw.split("\n");
    const hasTrailingNewline = raw.endsWith("\n");
    let validBytesOffset = 0;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      if (i === lines.length - 1 && line === "") break;

      const isLastLine =
        i === lines.length - 1 || (i === lines.length - 2 && lines[lines.length - 1] === "");

      if (!hasTrailingNewline && i === lines.length - 1) {
        this.recoveredTruncatedTail = true;
        truncateSync(this.filePath, validBytesOffset);
        break;
      }

      let parsed: WorkerJournalRecord;
      try {
        parsed = JSON.parse(line) as WorkerJournalRecord;
      } catch {
        if (isLastLine) {
          this.recoveredTruncatedTail = true;
          truncateSync(this.filePath, validBytesOffset);
          break;
        }
        throw new Error(`Worker journal corrupted at committed line ${i + 1}`);
      }

      const { recordHash, ...rest } = parsed;
      const expectedHash = this.computeHash(rest);
      if (
        recordHash !== expectedHash ||
        parsed.prevHash !== this.lastHash ||
        parsed.seq !== this.nextSeq
      ) {
        if (isLastLine) {
          this.recoveredTruncatedTail = true;
          truncateSync(this.filePath, validBytesOffset);
          break;
        }
        throw new Error(`Worker journal hash chain mismatch at line ${i + 1}`);
      }

      this.lastHash = parsed.recordHash;
      this.nextSeq = parsed.seq + 1;
      this.recordsByOp.set(parsed.operationId, parsed);
      this.seenNonces.add(parsed.requestNonce);
      validBytesOffset += Buffer.byteLength(line + "\n", "utf8");
    }
  }

  private append(
    entry: Omit<WorkerJournalRecord, "seq" | "prevHash" | "recordHash" | "recordedAt">
  ): WorkerJournalRecord {
    const base: Omit<WorkerJournalRecord, "recordHash"> = {
      seq: this.nextSeq,
      prevHash: this.lastHash,
      operationId: entry.operationId,
      requestNonce: entry.requestNonce,
      opType: entry.opType,
      documentSha256: entry.documentSha256,
      keyId: entry.keyId,
      keyVersion: entry.keyVersion,
      status: entry.status,
      ...(entry.resultSha256 !== undefined ? { resultSha256: entry.resultSha256 } : {}),
      ...(entry.signatureB64 !== undefined ? { signatureB64: entry.signatureB64 } : {}),
      ...(entry.byteRange !== undefined ? { byteRange: entry.byteRange } : {}),
      ...(entry.certificateFingerprint !== undefined
        ? { certificateFingerprint: entry.certificateFingerprint }
        : {}),
      recordedAt: new Date().toISOString(),
    };
    const recordHash = this.computeHash(base);
    const full: WorkerJournalRecord = { ...base, recordHash };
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

  public assertAndTrackNonce(requestNonce: string): void {
    if (this.seenNonces.has(requestNonce)) {
      throw new Error("REQUEST_NONCE_REPLAY");
    }
  }

  public beginOperation(opts: {
    operationId: string;
    requestNonce: string;
    opType: string;
    documentSha256: string;
    keyId: string;
    keyVersion: number;
  }): { cachedCompleted?: WorkerJournalRecord } {
    const existing = this.recordsByOp.get(opts.operationId);
    if (existing) {
      if (
        existing.documentSha256 !== opts.documentSha256 ||
        existing.opType !== opts.opType ||
        existing.keyId !== opts.keyId ||
        existing.keyVersion !== opts.keyVersion
      ) {
        throw new Error("OPERATION_ID_CONFLICT");
      }
      if (existing.status === "COMPLETED") {
        return { cachedCompleted: existing };
      }
      if (existing.status === "IN_PROGRESS") {
        throw new Error("OPERATION_INTERRUPTED_CRASH_STATE");
      }
      throw new Error(`OPERATION_ALREADY_${existing.status}`);
    }

    if (this.seenNonces.has(opts.requestNonce)) {
      throw new Error("REQUEST_NONCE_REPLAY");
    }

    this.append({
      operationId: opts.operationId,
      requestNonce: opts.requestNonce,
      opType: opts.opType,
      documentSha256: opts.documentSha256,
      keyId: opts.keyId,
      keyVersion: opts.keyVersion,
      status: "IN_PROGRESS",
    });
    return {};
  }

  public completeOperation(opts: {
    operationId: string;
    requestNonce: string;
    opType: string;
    documentSha256: string;
    keyId: string;
    keyVersion: number;
    resultSha256: string;
    signatureB64: string;
    byteRange?: [number, number, number, number];
    certificateFingerprint?: string;
  }): WorkerJournalRecord {
    return this.append({
      ...opts,
      status: "COMPLETED",
    });
  }

  public failOperation(opts: {
    operationId: string;
    requestNonce: string;
    opType: string;
    documentSha256: string;
    keyId: string;
    keyVersion: number;
  }): WorkerJournalRecord {
    return this.append({
      ...opts,
      status: "FAILED",
    });
  }
}
