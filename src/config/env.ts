/**
 * Centralized configuration and redaction helpers for Application Process and Signer Worker.
 * Sensitive key paths use read-only secret files rather than plaintext environment variables.
 */

export const APP_PROTOCOL_CONSTANTS = {
  UDS_PROTOCOL_VERSION: 1,
  AUDIT_SCHEMA_VERSION: 1,
  STAGE_ATTESTATION_SCHEMA_VERSION: 1,
  EVIDENCE_MANIFEST_PROTOCOL_VERSION: "jp-contract-evidence-v2",
  COMPLETION_CERT_SCHEMA_VERSION: 1,
  DEFAULT_TSA_PROVIDER_ID: "digicert",
  DEFAULT_TSA_ENDPOINT: "http://timestamp.digicert.com",
  MAX_PDF_BYTES: 25 * 1024 * 1024,
  MAX_UDS_FRAME_BYTES: 32 * 1024 * 1024,
  MAX_JSON_BODY_BYTES: 2 * 1024 * 1024,
  CHALLENGE_TTL_MS: 5 * 60 * 1000,
  INVITE_DEFAULT_TTL_MS: 7 * 24 * 60 * 60 * 1000,
  SESSION_IDLE_TTL_MS: 30 * 60 * 1000,
  SESSION_MAX_TTL_MS: 12 * 60 * 60 * 1000,
  APP_UID: 10001,
  WORKER_UID: 10002,
} as const;

export interface AppRuntimeConfig {
  port: number;
  host: string;
  dataDir: string;
  dbPath: string;
  blobsDir: string;
  evidenceDir: string;
  backupsDir: string;
  udsSocketPath: string;
  dataMwkFile: string;
  rpId: string;
  expectedOrigin: string;
  rpName: string;
  trustedProxyIps: string[];
  staticDir: string;
  secureCookies: boolean;
}

export interface WorkerRuntimeConfig {
  udsSocketPath: string;
  signingKekFile: string;
  signingKeysDir: string;
  journalPath: string;
  expectedPeerUid: number;
  allowAllSocketUsersForTest: boolean;
}

export function loadAppConfig(overrides?: Partial<AppRuntimeConfig>): AppRuntimeConfig {
  const dataDir = overrides?.dataDir ?? process.env["DATA_DIR"] ?? "/data";
  const host = overrides?.host ?? process.env["HOST"] ?? "127.0.0.1";
  const port = overrides?.port ?? Number(process.env["PORT"] ?? "3000");
  const expectedOrigin =
    overrides?.expectedOrigin ?? process.env["EXPECTED_ORIGIN"] ?? `http://localhost:${port}`;
  const rpId = overrides?.rpId ?? process.env["RP_ID"] ?? new URL(expectedOrigin).hostname;
  const trustedProxyRaw = process.env["TRUSTED_PROXY_IPS"] ?? "127.0.0.1,::1";
  const secureCookies =
    overrides?.secureCookies ??
    (process.env["SECURE_COOKIES"] !== undefined
      ? process.env["SECURE_COOKIES"] === "true"
      : expectedOrigin.startsWith("https://"));

  return {
    port,
    host,
    dataDir,
    dbPath: overrides?.dbPath ?? process.env["DB_PATH"] ?? `${dataDir}/db/app.sqlite`,
    blobsDir: overrides?.blobsDir ?? process.env["BLOBS_DIR"] ?? `${dataDir}/blobs`,
    evidenceDir: overrides?.evidenceDir ?? process.env["EVIDENCE_DIR"] ?? `${dataDir}/evidence`,
    backupsDir: overrides?.backupsDir ?? process.env["BACKUPS_DIR"] ?? `${dataDir}/backups`,
    udsSocketPath: overrides?.udsSocketPath ?? process.env["UDS_SOCKET_PATH"] ?? "/run/ipc/signer.sock",
    dataMwkFile: overrides?.dataMwkFile ?? process.env["DATA_MWK_FILE"] ?? "/run/secrets/data-mwk",
    rpId,
    expectedOrigin,
    rpName: overrides?.rpName ?? process.env["RP_NAME"] ?? "Japanese Self-Hosted Contract Infra",
    trustedProxyIps: overrides?.trustedProxyIps ?? trustedProxyRaw.split(",").map((s) => s.trim()).filter(Boolean),
    staticDir: overrides?.staticDir ?? process.env["STATIC_DIR"] ?? "/app/public",
    secureCookies,
  };
}

export function loadWorkerConfig(overrides?: Partial<WorkerRuntimeConfig>): WorkerRuntimeConfig {
  const dataDir = process.env["DATA_DIR"] ?? "/data";
  return {
    udsSocketPath: overrides?.udsSocketPath ?? process.env["UDS_SOCKET_PATH"] ?? "/run/ipc/signer.sock",
    signingKekFile:
      overrides?.signingKekFile ?? process.env["SIGNING_KEK_FILE"] ?? "/run/secrets/signing-kek",
    signingKeysDir:
      overrides?.signingKeysDir ?? process.env["SIGNING_KEYS_DIR"] ?? `${dataDir}/keys/signing`,
    journalPath:
      overrides?.journalPath ??
      process.env["WORKER_JOURNAL_PATH"] ??
      `${dataDir}/worker-journal/operations.journal`,
    expectedPeerUid:
      overrides?.expectedPeerUid ?? Number(process.env["EXPECTED_PEER_UID"] ?? APP_PROTOCOL_CONSTANTS.APP_UID),
    allowAllSocketUsersForTest: overrides?.allowAllSocketUsersForTest ?? false,
  };
}

const SENSITIVE_KEYS = new Set([
  "password",
  "passphrase",
  "secret",
  "totpsecret",
  "token",
  "invitetoken",
  "privatekey",
  "secretkey",
  "datamwk",
  "signingkek",
  "dek",
  "cookie",
  "authorization",
]);

/** Recursively masks secret fields before structured logging. */
export function redactForLog(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => redactForLog(item));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const norm = k.toLowerCase().replace(/[_-]/g, "");
    if (SENSITIVE_KEYS.has(norm) || norm.includes("privatekey") || norm.includes("secret")) {
      out[k] = "[REDACTED]";
    } else {
      out[k] = redactForLog(v);
    }
  }
  return out;
}
