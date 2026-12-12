import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EncryptedBlobStore } from "../../src/storage/encrypted-blob-store.ts";

describe("Phase A Unit: EncryptedBlobStore", () => {
  test("Envelope encrypts/decrypts blobs with AAD & SHA-256 verification and blocks path traversal", () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-contract-blobs-"));
    try {
      const mwk = new Uint8Array(crypto.randomBytes(32));
      const store = new EncryptedBlobStore(dir, mwk, 1);

      const plaintext = new TextEncoder().encode("PDF-BYTES-秘密保持契約書");
      const ctx = {
        tenantId: "tenant-abc",
        objectId: "doc-123",
        version: 1,
        contentType: "application/pdf",
      };

      const ref = store.putBlob(plaintext, ctx);
      const rawDisk = readFileSync(join(dir, ref.storageKey), "utf8");
      expect(rawDisk).not.toContain("PDF-BYTES");

      const decrypted = store.getBlob(ref.storageKey, ref.wrappedDekJson, ctx, ref.sha256);
      expect(Buffer.from(decrypted).equals(Buffer.from(plaintext))).toBe(true);

      // Wrong AAD context rejected
      expect(() =>
        store.getBlob(
          ref.storageKey,
          ref.wrappedDekJson,
          { ...ctx, objectId: "doc-other" },
          ref.sha256
        )
      ).toThrow();

      // Wrong expected SHA-256 rejected
      expect(() =>
        store.getBlob(ref.storageKey, ref.wrappedDekJson, ctx, "0".repeat(64))
      ).toThrow(/SHA-256 mismatch/);

      // Path traversal blocked
      expect(() =>
        store.getBlob("../../etc/passwd", ref.wrappedDekJson, ctx)
      ).toThrow();

      // Tampered ciphertext rejected by GCM tag
      const parsed = JSON.parse(rawDisk) as { ctB64: string; v: number; alg: string; ivB64: string; tagB64: string };
      const buf = Buffer.from(parsed.ctB64, "base64");
      buf[0] = (buf[0] ?? 0) ^ 0xff;
      parsed.ctB64 = buf.toString("base64");
      writeFileSync(join(dir, ref.storageKey), JSON.stringify(parsed));
      expect(() => store.getBlob(ref.storageKey, ref.wrappedDekJson, ctx)).toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
