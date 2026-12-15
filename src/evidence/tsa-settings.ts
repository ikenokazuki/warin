import type { Database } from "bun:sqlite";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { ApiServices } from "../api/types.ts";
import { loadAccreditedTsaList, type AccreditedTsaList } from "./accredited-tsa.ts";
import type { RevocationFetcher } from "./revocation.ts";
import { HttpTsaProvider } from "./tsa-client.ts";
import { bundledTsaRootPems, type TimestampProvider } from "./tsa.ts";

export type TsaKind = "accredited" | "custom" | "digicert";
export type TsaAuthMethod = "none" | "basic" | "client_cert";

/** The one configured TSA (table tsa_settings). Holds no secret. */
export interface TsaSettings {
  kind: TsaKind;
  accreditedServiceId: string | null;
  displayName: string;
  endpoint: string;
  authMethod: TsaAuthMethod;
  trustedRootPem: string | null;
  enabled: boolean;
  adminConsentedAt: string | null;
}

export function getTsaSettings(db: Database): TsaSettings {
  const row = db.query("SELECT * FROM tsa_settings WHERE id = 1").get() as {
    kind: TsaKind;
    accredited_service_id: string | null;
    display_name: string;
    endpoint: string;
    auth_method: TsaAuthMethod;
    trusted_root_pem: string | null;
    enabled: number;
    admin_consented_at: string | null;
  };
  return {
    kind: row.kind,
    accreditedServiceId: row.accredited_service_id,
    displayName: row.display_name,
    endpoint: row.endpoint,
    authMethod: row.auth_method,
    trustedRootPem: row.trusted_root_pem,
    enabled: row.enabled === 1,
    adminConsentedAt: row.admin_consented_at,
  };
}

/**
 * Every root ever registered for a custom TSA (table tsa_custom_roots, append-only), for checking what is already sealed:
 * a token from an earlier custom TSA still verifies after the kind changes or the root is replaced.
 */
export function registeredCustomTsaRootPems(db: Database): string[] {
  return (db.query("SELECT pem FROM tsa_custom_roots ORDER BY id").all() as Array<{ pem: string }>).map((r) => r.pem);
}

/** TSA credentials, read from files only; never stored, returned or logged. */
export interface TsaSecrets {
  basicAuth?: { user: string; password: string };
  clientCertPem?: string;
  clientKeyPem?: string;
}

function readSecretFile(dir: string, name: string): string | undefined {
  try {
    return readFileSync(join(dir, name), "utf8");
  } catch {
    return undefined;
  }
}

/** Files: tsa-basic-auth (one line `user:password`), tsa-client-cert and tsa-client-key (PEM). */
export function readTsaSecrets(dir: string): TsaSecrets {
  const secrets: TsaSecrets = {};
  const line = readSecretFile(dir, "tsa-basic-auth")?.split(/\r?\n/)[0] ?? "";
  const colon = line.indexOf(":");
  if (colon > 0) secrets.basicAuth = { user: line.slice(0, colon), password: line.slice(colon + 1) };
  const cert = readSecretFile(dir, "tsa-client-cert");
  if (cert) secrets.clientCertPem = cert;
  const key = readSecretFile(dir, "tsa-client-key");
  if (key) secrets.clientKeyPem = key;
  return secrets;
}

/** Whether each secret file was found (and, for Basic, readable as `user:password`). */
export function tsaSecretsPresence(dir: string): { basicAuth: boolean; clientCert: boolean; clientKey: boolean } {
  const s = readTsaSecrets(dir);
  return { basicAuth: s.basicAuth !== undefined, clientCert: s.clientCertPem !== undefined, clientKey: s.clientKeyPem !== undefined };
}

/** Test seams: a stand-in TSA, its roots and the accredited list. */
export interface TsaOverrides {
  provider?: TimestampProvider;
  trustedRootPems?: string[];
  accreditedList?: AccreditedTsaList;
  revocation?: RevocationFetcher;
}

export interface TsaContext {
  dataDir: string;
  secretsDir: string;
  overrides?: TsaOverrides;
}

export interface ActiveTsa {
  settings: TsaSettings;
  provider: TimestampProvider;
  trustedRootPems: string[];
  accreditedList: AccreditedTsaList;
}

/** Roots a token of this TSA must chain to: the bundled ones for DigiCert and accredited services, the configured one for a custom TSA. */
function tsaRootPemsFor(settings: TsaSettings): string[] {
  if (settings.kind !== "custom") return bundledTsaRootPems();
  return settings.trustedRootPem ? [settings.trustedRootPem] : [];
}

/** The TSA to use now, or null unless it is enabled with the administrator's consent. */
export function resolveActiveTsa(db: Database, ctx: TsaContext): ActiveTsa | null {
  const settings = getTsaSettings(db);
  if (!settings.enabled || settings.adminConsentedAt === null) return null;
  const o = ctx.overrides ?? {};
  return {
    settings,
    provider: o.provider ?? new HttpTsaProvider(settings, readTsaSecrets(ctx.secretsDir)),
    trustedRootPems: o.trustedRootPems ?? tsaRootPemsFor(settings),
    accreditedList: o.accreditedList ?? loadAccreditedTsaList(ctx.dataDir),
  };
}

export function tsaContextOf(services: ApiServices): TsaContext {
  return {
    dataDir: services.config.dataDir,
    secretsDir: services.config.tsaSecretsDir,
    ...(services.tsa ? { overrides: services.tsa } : {}),
  };
}
