import { Database } from "bun:sqlite";
import { unzipSync, zipSync } from "fflate";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { sha256Hex } from "../crypto/hashing.ts";
import { createOnlineDatabaseBackup, openDatabase } from "../db/database.ts";
import { verifyAuditChain, type StoredAuditEvent } from "../evidence/audit-chain.ts";
import { verifyEvidencePackageOffline } from "../evidence/verifier.ts";
import { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";

export interface BackupManifest {
  backupVersion: 1;
  createdAt: string;
  keyWarning: string;
  files: Array<{ path: string; sha256: string; sizeBytes: number }>;
}

function collectFilesRecursive(baseDir: string, currentDir: string, prefix: string): Record<string, Uint8Array> {
  const out: Record<string, Uint8Array> = {};
  if (!existsSync(currentDir)) return out;
  for (const name of readdirSync(currentDir)) {
    const full = join(currentDir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      Object.assign(out, collectFilesRecursive(baseDir, full, prefix));
    } else {
      const rel = `${prefix}/${relative(baseDir, full).replace(/\\/g, "/")}`;
      out[rel] = new Uint8Array(readFileSync(full));
    }
  }
  return out;
}

/**
 * Creates a consistent backup ZIP containing:
 * - Online SQLite snapshot (via VACUUM INTO + integrity_check)
 * - Encrypted blobs (/data/blobs)
 * - Public crypto metadata (never exports DATA_MWK or SIGNING_KEK!)
 */
export function createBackupArchive(opts: {
  db: Database;
  blobsDir: string;
  workTmpDir: string;
  destinationZipPath: string;
}): { zipPath: string; manifest: BackupManifest } {
  mkdirSync(opts.workTmpDir, { recursive: true, mode: 0o700 });
  mkdirSync(dirname(opts.destinationZipPath), { recursive: true, mode: 0o700 });

  const snapshotPath = join(opts.workTmpDir, `snapshot-${Date.now()}.sqlite`);
  createOnlineDatabaseBackup(opts.db, snapshotPath);

  const entries: Record<string, Uint8Array> = {
    "db/app.sqlite": new Uint8Array(readFileSync(snapshotPath)),
    ...collectFilesRecursive(opts.blobsDir, opts.blobsDir, "blobs"),
  };

  const manifest: BackupManifest = {
    backupVersion: 1,
    createdAt: new Date().toISOString(),
    keyWarning:
      "DATA_MWK and SIGNING_KEK are NOT included in this data backup. Store both Podman secrets separately; without DATA_MWK encrypted blobs cannot be decrypted, and without SIGNING_KEK signing keys cannot be recovered.",
    files: Object.entries(entries)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([path, bytes]) => ({
        path,
        sha256: sha256Hex(bytes),
        sizeBytes: bytes.length,
      })),
  };

  entries["backup-manifest.json"] = Buffer.from(JSON.stringify(manifest, null, 2), "utf8");
  const zipBytes = zipSync(entries, { level: 6 });
  writeFileSync(opts.destinationZipPath, zipBytes, { mode: 0o600 });
  return { zipPath: opts.destinationZipPath, manifest };
}

export interface RestoreValidationReport {
  valid: boolean;
  dbIntegrityOk: boolean;
  auditChainValid: boolean;
  verifiedEvidencePackages: number;
  errors: string[];
}

/**
 * Restores a backup ZIP into targetDir, checks all file SHA-256 digests, SQLite integrity,
 * audit hash chain, and re-verifies all stored Evidence Packages using DATA_MWK + Trust Bundle.
 */
export async function validateAndRestoreBackup(opts: {
  backupZipBytes: Uint8Array;
  targetDir: string;
  dataMwk32: Uint8Array;
  trustedPqcFingerprints?: string[];
}): Promise<RestoreValidationReport> {
  const errors: string[] = [];
  const entries = unzipSync(opts.backupZipBytes);

  if (!entries["backup-manifest.json"] || !entries["db/app.sqlite"]) {
    return {
      valid: false,
      dbIntegrityOk: false,
      auditChainValid: false,
      verifiedEvidencePackages: 0,
      errors: ["MISSING_BACKUP_MANIFEST_OR_SQLITE"],
    };
  }

  const manifest = JSON.parse(
    Buffer.from(entries["backup-manifest.json"]).toString("utf8")
  ) as BackupManifest;

  for (const f of manifest.files) {
    const fileBytes = entries[f.path];
    if (!fileBytes) {
      errors.push(`MISSING_FILE_IN_ARCHIVE: ${f.path}`);
      continue;
    }
    if (sha256Hex(fileBytes) !== f.sha256) {
      errors.push(`FILE_HASH_MISMATCH: ${f.path}`);
    }
  }

  const targetResolved = resolve(opts.targetDir);
  mkdirSync(targetResolved, { recursive: true, mode: 0o700 });

  for (const [relPath, bytes] of Object.entries(entries)) {
    if (relPath === "backup-manifest.json") continue;
    const dest = resolve(join(targetResolved, relPath));
    if (!dest.startsWith(targetResolved + sep)) {
      errors.push(`UNSAFE_PATH_IN_BACKUP: ${relPath}`);
      continue;
    }
    mkdirSync(dirname(dest), { recursive: true, mode: 0o700 });
    writeFileSync(dest, bytes, { mode: 0o600 });
  }

  const restoredDbPath = join(targetResolved, "db/app.sqlite");
  const db = openDatabase(restoredDbPath);
  let dbIntegrityOk = false;
  let auditChainValid = false;
  let verifiedEvidencePackages = 0;

  try {
    const check = db.query("PRAGMA integrity_check;").get() as { integrity_check: string } | null;
    dbIntegrityOk = check?.integrity_check === "ok";
    if (!dbIntegrityOk) errors.push("SQLITE_INTEGRITY_CHECK_FAILED");

    const auditEvents = db
      .query("SELECT * FROM audit_events ORDER BY sequence ASC")
      .all() as StoredAuditEvent[];
    const auditRes = verifyAuditChain(auditEvents);
    auditChainValid = auditRes.valid;
    if (!auditChainValid) errors.push(`AUDIT_CHAIN_INVALID: ${auditRes.error}`);

    const blobStore = new EncryptedBlobStore(join(targetResolved, "blobs"), opts.dataMwk32);
    const pkgs = db
      .query(
        `SELECT ep.*, c.tenant_id
         FROM evidence_packages ep
         JOIN contracts c ON c.id = ep.contract_id`
      )
      .all() as Array<{
      id: string;
      tenant_id: string;
      document_version: number;
      package_storage_key: string;
      package_wrapped_dek_json: string;
    }>;

    for (const pkg of pkgs) {
      try {
        const zipBytes = blobStore.getBlob(
          pkg.package_storage_key,
          pkg.package_wrapped_dek_json,
          {
            tenantId: pkg.tenant_id,
            objectId: pkg.id,
            version: pkg.document_version,
            contentType: "application/zip",
          }
        );
        const ver = await verifyEvidencePackageOffline(
          { zipBytes },
          {
            ...(opts.trustedPqcFingerprints
              ? { trustedPqcFingerprints: opts.trustedPqcFingerprints }
              : {}),
          }
        );
        if (ver.overallStatus === "invalid") {
          errors.push(`EVIDENCE_PACKAGE_INVALID: ${pkg.id}`);
        } else {
          verifiedEvidencePackages++;
        }
      } catch (err) {
        errors.push(
          `EVIDENCE_DECRYPT_OR_VERIFY_FAILED (${pkg.id}): ${
            err instanceof Error ? err.message : "err"
          }`
        );
      }
    }
  } finally {
    db.close();
  }

  return {
    valid: errors.length === 0 && dbIntegrityOk && auditChainValid,
    dbIntegrityOk,
    auditChainValid,
    verifiedEvidencePackages,
    errors,
  };
}
