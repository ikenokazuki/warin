import * as crypto from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import {
  decryptAes256Gcm,
  encryptAes256Gcm,
  unwrapDek,
  wrapDek,
  type EncryptedEnvelope,
} from "../crypto/encryption.ts";
import { sha256Hex, timingSafeEqualHex, uuidv7 } from "../crypto/hashing.ts";

export interface StoredBlobRef {
  storageKey: string;
  wrappedDekJson: string;
  sha256: string;
  sizeBytes: number;
  keyVersion: number;
}

export interface BlobContext {
  tenantId: string;
  objectId: string;
  version: number;
  contentType: string;
}

const SAFE_SEGMENT_RE = /^[a-zA-Z0-9_-]{1,128}$/;
// objectId reaches only the AADs, never a path; "#" names a later final-PDF version (<contractId>#final-v<n>).
const OBJECT_ID_RE = /^[a-zA-Z0-9_#-]{1,128}$/;

function buildBlobAad(ctx: BlobContext): string {
  return `purpose=blob-data|tenant=${ctx.tenantId}|obj=${ctx.objectId}|ver=${ctx.version}|ct=${ctx.contentType}`;
}

/**
 * Envelope-encrypted local blob store backed by DATA_MWK and per-object DEKs.
 * Application Process ONLY; Signer Worker does not access /data/blobs.
 */
export class EncryptedBlobStore {
  private readonly baseDir: string;
  private readonly dataMwk32: Uint8Array;
  private readonly mwkVersion: number;

  constructor(baseDir: string, dataMwk32: Uint8Array, mwkVersion = 1) {
    if (dataMwk32.length !== 32) {
      throw new Error("DATA_MWK must be 32 bytes");
    }
    this.baseDir = resolve(baseDir);
    this.dataMwk32 = dataMwk32;
    this.mwkVersion = mwkVersion;
    mkdirSync(this.baseDir, { recursive: true, mode: 0o700 });
  }

  private resolveSafePath(storageKey: string): string {
    const parts = storageKey.split("/");
    if (parts.length !== 2) {
      throw new Error(`Invalid storageKey structure: ${storageKey}`);
    }
    const [tenantSeg, fileSeg] = parts;
    if (!tenantSeg || !fileSeg || !SAFE_SEGMENT_RE.test(tenantSeg)) {
      throw new Error("Unsafe tenant segment in storageKey");
    }
    if (!/^[a-zA-Z0-9_-]+\.enc$/.test(fileSeg)) {
      throw new Error("Unsafe file segment in storageKey");
    }
    const resolved = resolve(join(this.baseDir, tenantSeg, fileSeg));
    if (!resolved.startsWith(this.baseDir + sep)) {
      throw new Error("Path traversal blocked");
    }
    return resolved;
  }

  public putBlob(plaintext: Uint8Array, ctx: BlobContext): StoredBlobRef {
    if (!SAFE_SEGMENT_RE.test(ctx.tenantId) || !OBJECT_ID_RE.test(ctx.objectId)) {
      throw new Error("Invalid tenantId or objectId for blob storage");
    }
    const fileId = uuidv7();
    const storageKey = `${ctx.tenantId}/${fileId}.enc`;
    const targetPath = this.resolveSafePath(storageKey);
    mkdirSync(join(this.baseDir, ctx.tenantId), { recursive: true, mode: 0o700 });

    const dek = new Uint8Array(crypto.randomBytes(32));
    const envelope = encryptAes256Gcm(plaintext, dek, buildBlobAad(ctx));
    const wrappedDek = wrapDek(dek, this.dataMwk32, {
      tenantId: ctx.tenantId,
      objectId: ctx.objectId,
      version: ctx.version,
      keyVersion: this.mwkVersion,
    });
    // Zero sensitive DEK bytes from memory after wrapping
    dek.fill(0);

    writeFileSync(targetPath, JSON.stringify(envelope), { mode: 0o600 });
    return {
      storageKey,
      wrappedDekJson: JSON.stringify(wrappedDek),
      sha256: sha256Hex(plaintext),
      sizeBytes: plaintext.length,
      keyVersion: this.mwkVersion,
    };
  }

  public getBlob(
    storageKey: string,
    wrappedDekJson: string,
    ctx: BlobContext,
    expectedSha256?: string,
    keyVersion = this.mwkVersion
  ): Uint8Array {
    const targetPath = this.resolveSafePath(storageKey);
    const envelope = JSON.parse(readFileSync(targetPath, "utf8")) as EncryptedEnvelope;
    const wrappedDek = JSON.parse(wrappedDekJson) as EncryptedEnvelope;

    const dek = unwrapDek(wrappedDek, this.dataMwk32, {
      tenantId: ctx.tenantId,
      objectId: ctx.objectId,
      version: ctx.version,
      keyVersion,
    });
    try {
      const plaintext = decryptAes256Gcm(envelope, dek, buildBlobAad(ctx));
      if (expectedSha256) {
        const actualSha = sha256Hex(plaintext);
        if (!timingSafeEqualHex(actualSha, expectedSha256)) {
          throw new Error("Blob plaintext SHA-256 mismatch");
        }
      }
      return plaintext;
    } finally {
      dek.fill(0);
    }
  }
}
