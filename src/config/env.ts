/**
 * Centralized configuration and redaction helpers for the server process.
 * The data master key is read from a read-only secret file rather than a plaintext environment variable.
 */

export const APP_PROTOCOL_CONSTANTS = {
  AUDIT_SCHEMA_VERSION: 1,
  EVIDENCE_MANIFEST_PROTOCOL_VERSION: "jp-contract-evidence-v5",
  COMPLETION_CERT_SCHEMA_VERSION: 3,
  MAX_PDF_BYTES: 25 * 1024 * 1024,
  MAX_EVIDENCE_PACKAGE_BYTES: 32 * 1024 * 1024,
  MAX_JSON_BODY_BYTES: 2 * 1024 * 1024,
  CHALLENGE_TTL_MS: 5 * 60 * 1000,
  INVITE_DEFAULT_TTL_MS: 7 * 24 * 60 * 60 * 1000,
  SESSION_IDLE_TTL_MS: 30 * 60 * 1000,
  SESSION_MAX_TTL_MS: 12 * 60 * 60 * 1000,
  EMAIL_CONFIRM_TOKEN_TTL_MS: 7 * 24 * 60 * 60 * 1000,
  MAX_INBOUND_MAIL_BYTES: 256 * 1024,
  MAIL_MAX_MESSAGE_BYTES: 10_000_000,
  MAIL_TEST_CODE_TTL_MS: 30 * 60 * 1000,
} as const;

export interface AppRuntimeConfig {
  port: number;
  host: string;
  dataDir: string;
  dbPath: string;
  blobsDir: string;
  evidenceDir: string;
  backupsDir: string;
  dataMwkFile: string;
  /** Folder of the TSA secret files (tsa-basic-auth, tsa-client-cert, tsa-client-key); they never enter the DB. */
  tsaSecretsDir: string;
  rpId: string;
  expectedOrigin: string;
  rpName: string;
  trustedProxyIps: string[];
  staticDir: string;
  secureCookies: boolean;
  mail: {
    smtpPort: number | null;
    smtpHost: string;
    tlsCertFile: string;
    tlsKeyFile: string;
    inboundSecretFile: string;
  };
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

  const smtpPortRaw = process.env["MAIL_SMTP_PORT"];
  const smtpPort = smtpPortRaw === undefined || smtpPortRaw === "" ? null : Number(smtpPortRaw);
  if (smtpPort !== null && !(Number.isInteger(smtpPort) && smtpPort >= 1 && smtpPort <= 65535)) {
    throw new Error("MAIL_SMTP_PORT must be an integer from 1 to 65535");
  }

  return {
    port,
    host,
    dataDir,
    dbPath: overrides?.dbPath ?? process.env["DB_PATH"] ?? `${dataDir}/db/app.sqlite`,
    blobsDir: overrides?.blobsDir ?? process.env["BLOBS_DIR"] ?? `${dataDir}/blobs`,
    evidenceDir: overrides?.evidenceDir ?? process.env["EVIDENCE_DIR"] ?? `${dataDir}/evidence`,
    backupsDir: overrides?.backupsDir ?? process.env["BACKUPS_DIR"] ?? `${dataDir}/backups`,
    dataMwkFile: overrides?.dataMwkFile ?? process.env["DATA_MWK_FILE"] ?? "/run/secrets/data-mwk",
    tsaSecretsDir: overrides?.tsaSecretsDir ?? process.env["TSA_SECRETS_DIR"] ?? "/run/secrets",
    rpId,
    expectedOrigin,
    rpName: overrides?.rpName ?? process.env["RP_NAME"] ?? "Japanese Self-Hosted Contract Infra",
    trustedProxyIps: overrides?.trustedProxyIps ?? trustedProxyRaw.split(",").map((s) => s.trim()).filter(Boolean),
    staticDir: overrides?.staticDir ?? process.env["STATIC_DIR"] ?? "/app/public",
    secureCookies,
    mail: overrides?.mail ?? {
      smtpPort,
      smtpHost: process.env["MAIL_SMTP_HOST"] ?? host,
      tlsCertFile: process.env["MAIL_TLS_CERT_FILE"] ?? "/run/secrets/mail-tls-cert",
      tlsKeyFile: process.env["MAIL_TLS_KEY_FILE"] ?? "/run/secrets/mail-tls-key",
      inboundSecretFile: process.env["MAIL_INBOUND_SECRET_FILE"] ?? "/run/secrets/mail-inbound-secret",
    },
  };
}

const SENSITIVE_KEYS = new Set([
  "password",
  "passphrase",
  "secret",
  "token",
  "invitetoken",
  "privatekey",
  "secretkey",
  "datamwk",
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
