import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WorkerJournal } from "./worker-journal.ts";

describe("PoC-6 Unit: Worker-only fsync journal crash consistency & replay prevention", () => {
  test("Idempotent retry, nonce replay rejection, mid-op crash detection, and truncated tail recovery", () => {
    const dir = mkdtempSync(join(tmpdir(), "poc6-journal-"));
    const jPath = join(dir, "worker.journal");
    try {
      const j1 = new WorkerJournal(jPath);
      const start = j1.beginOperation("op-1", "nonce-1", "doc-sha-1");
      expect(start.cachedCompleted).toBeUndefined();
      j1.completeOperation("op-1", "nonce-1", "doc-sha-1", "deadbeef", "res-sha-1");

      // Simulate crash while op-2 was IN_PROGRESS, plus a half-written trailing line
      const j2 = new WorkerJournal(jPath);
      j2.beginOperation("op-2", "nonce-2", "doc-sha-2");
      appendFileSync(jPath, '{"seq":4,"broken_partial_write');

      // Reload after crash
      const j3 = new WorkerJournal(jPath);
      expect(j3.recoveredTruncatedTail).toBe(true);

      // op-1 is idempotent -> returns cachedCompleted without re-signing
      const retry1 = j3.beginOperation("op-1", "nonce-1-retry", "doc-sha-1");
      expect(retry1.cachedCompleted?.signatureHex).toBe("deadbeef");

      // op-1 with different docSha256 -> conflict
      expect(() => j3.beginOperation("op-1", "nonce-x", "other-doc")).toThrow(
        "OPERATION_ID_CONFLICT"
      );

      // nonce-1 reused for new op-3 -> replay rejected
      expect(() => j3.beginOperation("op-3", "nonce-1", "doc-sha-3")).toThrow(
        "REQUEST_NONCE_REPLAY"
      );

      // op-2 was interrupted IN_PROGRESS -> fail closed (no silent double-sign)
      expect(() => j3.beginOperation("op-2", "nonce-2-retry", "doc-sha-2")).toThrow(
        "OPERATION_INTERRUPTED_CRASH_STATE"
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
