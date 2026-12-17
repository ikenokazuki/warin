// Mail sending settings: relay, DKIM key, send test and the on/off switches. Secrets are stored encrypted.
import type { Database } from "bun:sqlite";
import { generateKeyPairSync, randomInt } from "node:crypto";
import { decryptAes256Gcm, encryptAes256Gcm, type EncryptedEnvelope } from "../crypto/encryption.ts";
import { sha256Hex, timingSafeEqualHex } from "../crypto/hashing.ts";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import type { MailSecurity, SmtpSendConfig } from "./sender.ts";

export interface MailSendView {
  enabled: boolean;
  attachEnabled: boolean;
  relay: { host: string; port: number; security: MailSecurity; username: string | null; passwordSet: boolean } | null;
  spfInclude: string | null;
  dkim: { selector: string; publicKeyB64: string; createdAt: string; previous: { selector: string; publicKeyB64: string } | null } | null;
  testPassedAt: string | null;
  testPending: boolean;
}

export class MailNotReadyError extends Error {
  constructor(public readonly code: "MAIL_NOT_TESTED" | "MAIL_DKIM_DNS" | "MAIL_CONSENT_REQUIRED" | "MAIL_NOT_CONFIGURED") {
    super(code);
    this.name = "MailNotReadyError";
  }
}

const MAX_TEST_ATTEMPTS = 5;
const aadPassword = "purpose=mail-secret|name=smtp-password";
const aadDkim = (selector: string) => `purpose=mail-secret|name=dkim-private-key|selector=${selector}`;

type Row = Record<string, unknown>;
const row = (db: Database): Row => db.query("SELECT * FROM mail_send_settings WHERE id = 1").get() as Row;
const seal = (text: string, mwk: Uint8Array, aad: string) => JSON.stringify(encryptAes256Gcm(new TextEncoder().encode(text), mwk, aad));
const open = (json: string, mwk: Uint8Array, aad: string) =>
  new TextDecoder().decode(decryptAes256Gcm(JSON.parse(json) as EncryptedEnvelope, mwk, aad));

export function getMailSendView(db: Database): MailSendView {
  const r = row(db);
  return {
    enabled: r["enabled"] === 1,
    attachEnabled: r["attach_enabled"] === 1,
    relay: r["relay_host"] === null ? null : {
      host: r["relay_host"] as string,
      port: r["relay_port"] as number,
      security: r["relay_security"] as MailSecurity,
      username: r["relay_username"] as string | null,
      passwordSet: r["relay_password_enc"] !== null,
    },
    spfInclude: r["spf_include"] as string | null,
    dkim: r["dkim_selector"] === null ? null : {
      selector: r["dkim_selector"] as string,
      publicKeyB64: r["dkim_public_b64"] as string,
      createdAt: r["dkim_created_at"] as string,
      previous: r["dkim_prev_selector"] === null ? null : { selector: r["dkim_prev_selector"] as string, publicKeyB64: r["dkim_prev_public_b64"] as string },
    },
    testPassedAt: r["test_passed_at"] as string | null,
    testPending: r["test_code_sha256"] !== null,
  };
}

const RESET_TEST = "enabled = 0, test_passed_at = NULL, test_code_sha256 = NULL, test_code_expires_at = NULL, test_code_attempts = 0";

export function saveRelay(
  db: Database,
  mwk: Uint8Array,
  input: { host: string; port: number; security: MailSecurity; username: string | null; password?: string | null; spfInclude: string | null },
  now: Date,
): void {
  const enc = input.password === undefined ? (row(db)["relay_password_enc"] as string | null)
    : input.password === null ? null : seal(input.password, mwk, aadPassword);
  db.query(
    `UPDATE mail_send_settings SET relay_host = ?, relay_port = ?, relay_security = ?, relay_username = ?, relay_password_enc = ?, spf_include = ?, ${RESET_TEST}, updated_at = ? WHERE id = 1`
  ).run(input.host, input.port, input.security, input.username, enc, input.spfInclude, now.toISOString());
}

export function createDkimKey(db: Database, mwk: Uint8Array, now: Date): { selector: string; publicKeyB64: string } {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const publicKeyB64 = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const pem = privateKey.export({ type: "pkcs8", format: "pem" }) as string;
  const base = "warin" + now.toISOString().slice(0, 10).replaceAll("-", "");
  const r = row(db);
  const used = [r["dkim_selector"], r["dkim_prev_selector"]];
  let selector = base;
  for (let c = 98; used.includes(selector); c++) selector = base + String.fromCharCode(c);
  db.query(
    `UPDATE mail_send_settings SET dkim_prev_selector = dkim_selector, dkim_prev_public_b64 = dkim_public_b64,
       dkim_selector = ?, dkim_private_enc = ?, dkim_public_b64 = ?, dkim_created_at = ?, ${RESET_TEST}, updated_at = ? WHERE id = 1`
  ).run(selector, seal(pem, mwk, aadDkim(selector)), publicKeyB64, now.toISOString(), now.toISOString());
  return { selector, publicKeyB64 };
}

export function sendConfigOf(db: Database, mwk: Uint8Array, i: { receiveDomain: string; fromName: string }): SmtpSendConfig | null {
  const r = row(db);
  if (r["relay_host"] === null || r["dkim_selector"] === null) return null;
  const selector = r["dkim_selector"] as string;
  const enc = r["relay_password_enc"] as string | null;
  return {
    host: r["relay_host"] as string,
    port: r["relay_port"] as number,
    security: r["relay_security"] as MailSecurity,
    username: r["relay_username"] as string | null,
    password: enc === null ? null : open(enc, mwk, aadPassword),
    fromAddress: `no-reply@${i.receiveDomain}`,
    fromName: i.fromName,
    dkim: { domain: i.receiveDomain, selector, privateKeyPem: open(r["dkim_private_enc"] as string, mwk, aadDkim(selector)) },
  };
}

export function startSendTest(db: Database, now: Date): { code: string; expiresAt: string } {
  const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
  const expiresAt = new Date(now.getTime() + APP_PROTOCOL_CONSTANTS.MAIL_TEST_CODE_TTL_MS).toISOString();
  db.query("UPDATE mail_send_settings SET test_code_sha256 = ?, test_code_expires_at = ?, test_code_attempts = 0, updated_at = ? WHERE id = 1")
    .run(sha256Hex(code), expiresAt, now.toISOString());
  return { code, expiresAt };
}

export function checkSendTestCode(db: Database, code: string, now: Date): boolean {
  const r = row(db);
  const hash = r["test_code_sha256"] as string | null;
  if (hash === null) return false;
  const clear = () => db.query("UPDATE mail_send_settings SET test_code_sha256 = NULL, test_code_expires_at = NULL, test_code_attempts = 0 WHERE id = 1").run();
  if (now.getTime() > Date.parse(r["test_code_expires_at"] as string)) { clear(); return false; }
  if (timingSafeEqualHex(sha256Hex(code), hash)) {
    clear();
    db.query("UPDATE mail_send_settings SET test_passed_at = ?, updated_at = ? WHERE id = 1").run(now.toISOString(), now.toISOString());
    return true;
  }
  const attempts = (r["test_code_attempts"] as number) + 1;
  if (attempts >= MAX_TEST_ATTEMPTS) clear();
  else db.query("UPDATE mail_send_settings SET test_code_attempts = ? WHERE id = 1").run(attempts);
  return false;
}

export function setSendingEnabled(db: Database, i: { enabled: boolean; consent: boolean; dkimDnsOk: boolean }, now: Date): void {
  if (i.enabled) {
    const r = row(db);
    if (r["relay_host"] === null || r["dkim_selector"] === null) throw new MailNotReadyError("MAIL_NOT_CONFIGURED");
    if (r["test_passed_at"] === null) throw new MailNotReadyError("MAIL_NOT_TESTED");
    if (!i.dkimDnsOk) throw new MailNotReadyError("MAIL_DKIM_DNS");
    if (!i.consent) throw new MailNotReadyError("MAIL_CONSENT_REQUIRED");
    db.query("UPDATE mail_send_settings SET enabled = 1, consented_at = ?, updated_at = ? WHERE id = 1").run(now.toISOString(), now.toISOString());
  } else {
    db.query("UPDATE mail_send_settings SET enabled = 0, updated_at = ? WHERE id = 1").run(now.toISOString());
  }
}

export function setAttachmentsEnabled(db: Database, i: { enabled: boolean; consent: boolean }, now: Date): void {
  if (i.enabled && !i.consent) throw new MailNotReadyError("MAIL_CONSENT_REQUIRED");
  db.query("UPDATE mail_send_settings SET attach_enabled = ?, attach_consented_at = CASE WHEN ? = 1 THEN ? ELSE attach_consented_at END, updated_at = ? WHERE id = 1")
    .run(i.enabled ? 1 : 0, i.enabled ? 1 : 0, now.toISOString(), now.toISOString());
}

export function resetSendingForDomainChange(db: Database, now: Date): void {
  db.query("UPDATE mail_send_settings SET enabled = 0, test_passed_at = NULL, updated_at = ? WHERE id = 1").run(now.toISOString());
}

export const sendingEnabled = (db: Database): boolean => row(db)["enabled"] === 1;
export const attachmentsEnabled = (db: Database): boolean => row(db)["attach_enabled"] === 1;
