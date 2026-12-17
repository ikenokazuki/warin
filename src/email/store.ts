import type { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { uuidv7 } from "../crypto/hashing.ts";
import { resetSendingForDomainChange } from "../mail/settings.ts";
import { confirmationNumberOf } from "./confirmation-number.ts";

export class EmailConfirmNotTestedError extends Error {
  constructor() {
    super("Email confirmation cannot be enabled before a test passes");
    this.name = "EmailConfirmNotTestedError";
  }
}

export type EmailConfirmSettings = { enabled: boolean; receiveDomain: string | null; testPassedAt: string | null };

export type ConfirmRequest = {
  id: string;
  tenantId: string;
  token: string;
  receiveDomain: string;
  purpose: "signer" | "admin_test";
  contractSignerId: string | null;
  emailNormalized: string | null;
  signerKeyFingerprint: string | null;
  confirmationNumber: string;
  status: "pending" | "confirmed" | "closed";
  createdAt: string;
  expiresAt: string;
  lastErrorCode: string | null;
  lastErrorAt: string | null;
  result: Record<string, unknown> | null;
};

export type NewEmailConfirmation = {
  id: string;
  tenantId: string;
  emailNormalized: string;
  signerKeyFingerprint: string;
  requestId: string;
  nameClass: "domain" | "workspace";
  dkimDomain: string;
  dkimSelector: string;
  dkimKeyRecord: string;
  rawBlobJson: string;
  minimizedBlobJson: string;
  minimizedSha256: string;
  entrance: "smtp" | "https";
  receivedAt: string;
};
export type EmailConfirmationRow = NewEmailConfirmation;

const HOSTNAME = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const B32 = "abcdefghijklmnopqrstuvwxyz234567";

/** 20 random bytes as unpadded lowercase RFC 4648 base32 (32 characters). */
function newToken(): string {
  let bits = 0;
  let acc = 0;
  let out = "";
  for (const b of randomBytes(20)) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(acc >> (bits - 5)) & 31];
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  return out;
}

export function getEmailConfirmSettings(db: Database): EmailConfirmSettings {
  const r = db
    .query("SELECT enabled, receive_domain, test_passed_at FROM email_confirm_settings WHERE id = 1")
    .get() as { enabled: number; receive_domain: string | null; test_passed_at: string | null };
  return { enabled: r.enabled === 1, receiveDomain: r.receive_domain, testPassedAt: r.test_passed_at };
}

export function setReceiveDomain(db: Database, domain: string | null, now: Date): void {
  const d = domain === null ? null : domain.trim().toLowerCase();
  if (d !== null && !HOSTNAME.test(d)) throw new Error("receive domain is not a valid host name");
  const unchanged = d === getEmailConfirmSettings(db).receiveDomain;
  db.transaction(() => {
    db.query(
      "UPDATE email_confirm_settings SET receive_domain = ?, enabled = 0, test_passed_at = NULL, updated_at = ? WHERE id = 1"
    ).run(d, now.toISOString());
    db.query("UPDATE email_confirm_requests SET status = 'closed' WHERE status = 'pending'").run();
    if (!unchanged) resetSendingForDomainChange(db, now); // re-saving the same domain keeps mail sending and its test
  })();
}

export function setEmailConfirmEnabled(db: Database, enabled: boolean, now: Date): void {
  if (enabled && getEmailConfirmSettings(db).testPassedAt === null) throw new EmailConfirmNotTestedError();
  db.query("UPDATE email_confirm_settings SET enabled = ?, updated_at = ? WHERE id = 1").run(enabled ? 1 : 0, now.toISOString());
}

function toRequest(r: Record<string, unknown>): ConfirmRequest {
  return {
    id: r["id"] as string,
    tenantId: r["tenant_id"] as string,
    token: r["token"] as string,
    receiveDomain: r["receive_domain"] as string,
    purpose: r["purpose"] as ConfirmRequest["purpose"],
    contractSignerId: r["contract_signer_id"] as string | null,
    emailNormalized: r["email_normalized"] as string | null,
    signerKeyFingerprint: r["signer_key_fingerprint"] as string | null,
    confirmationNumber: r["confirmation_number"] as string,
    status: r["status"] as ConfirmRequest["status"],
    createdAt: r["created_at"] as string,
    expiresAt: r["expires_at"] as string,
    lastErrorCode: r["last_error_code"] as string | null,
    lastErrorAt: r["last_error_at"] as string | null,
    result: r["result_json"] === null ? null : (JSON.parse(r["result_json"] as string) as Record<string, unknown>),
  };
}

function insertRequest(
  db: Database,
  v: {
    tenantId: string;
    purpose: "signer" | "admin_test";
    contractSignerId: string | null;
    emailNormalized: string | null;
    signerKeyFingerprint: string | null;
    confirmationNumber: string;
    now: Date;
  }
): ConfirmRequest {
  const domain = getEmailConfirmSettings(db).receiveDomain;
  if (domain === null) throw new Error("receive domain is not set");
  const id = uuidv7();
  db.query(
    `INSERT INTO email_confirm_requests (id, tenant_id, token, receive_domain, purpose, contract_signer_id, email_normalized,
       signer_key_fingerprint, confirmation_number, status, created_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
  ).run(
    id, v.tenantId, newToken(), domain, v.purpose, v.contractSignerId, v.emailNormalized, v.signerKeyFingerprint,
    v.confirmationNumber, v.now.toISOString(),
    new Date(v.now.getTime() + APP_PROTOCOL_CONSTANTS.EMAIL_CONFIRM_TOKEN_TTL_MS).toISOString()
  );
  return toRequest(db.query("SELECT * FROM email_confirm_requests WHERE id = ?").get(id) as Record<string, unknown>);
}

export function createSignerConfirmRequest(
  db: Database,
  a: { tenantId: string; contractSignerId: string; emailNormalized: string; signerKeyFingerprint: string; now: Date }
): ConfirmRequest {
  const live = db
    .query(
      `SELECT * FROM email_confirm_requests WHERE purpose = 'signer' AND contract_signer_id = ? AND signer_key_fingerprint = ?
         AND status = 'pending' AND expires_at > ? ORDER BY created_at DESC LIMIT 1`
    )
    .get(a.contractSignerId, a.signerKeyFingerprint, a.now.toISOString()) as Record<string, unknown> | null;
  if (live) return toRequest(live);
  return insertRequest(db, {
    tenantId: a.tenantId,
    purpose: "signer",
    contractSignerId: a.contractSignerId,
    emailNormalized: a.emailNormalized,
    signerKeyFingerprint: a.signerKeyFingerprint,
    confirmationNumber: confirmationNumberOf(a.signerKeyFingerprint),
    now: a.now,
  });
}

export function createAdminTestRequest(db: Database, a: { tenantId: string; now: Date }): ConfirmRequest {
  return db.transaction(() => {
    db.query("UPDATE email_confirm_requests SET status = 'closed' WHERE purpose = 'admin_test' AND status = 'pending'").run();
    return insertRequest(db, {
      tenantId: a.tenantId,
      purpose: "admin_test",
      contractSignerId: null,
      emailNormalized: null,
      signerKeyFingerprint: null,
      confirmationNumber: confirmationNumberOf(randomBytes(32).toString("hex")),
      now: a.now,
    });
  })();
}

export function findLiveRequestByAddress(db: Database, address: string, now: Date): ConfirmRequest | null {
  const at = address.toLowerCase().lastIndexOf("@");
  if (at < 1) return null;
  const token = address.toLowerCase().slice(0, at);
  const domain = address.toLowerCase().slice(at + 1);
  if (getEmailConfirmSettings(db).receiveDomain !== domain) return null;
  const r = db
    .query("SELECT * FROM email_confirm_requests WHERE token = ? AND receive_domain = ? AND status = 'pending' AND expires_at > ?")
    .get(token, domain, now.toISOString()) as Record<string, unknown> | null;
  return r ? toRequest(r) : null;
}

export function latestRequestFor(db: Database, contractSignerId: string, fingerprint: string): ConfirmRequest | null {
  const r = db
    .query(
      "SELECT * FROM email_confirm_requests WHERE contract_signer_id = ? AND signer_key_fingerprint = ? ORDER BY created_at DESC, id DESC LIMIT 1"
    )
    .get(contractSignerId, fingerprint) as Record<string, unknown> | null;
  return r ? toRequest(r) : null;
}

export function latestAdminTestRequest(db: Database): ConfirmRequest | null {
  const r = db
    .query("SELECT * FROM email_confirm_requests WHERE purpose = 'admin_test' ORDER BY created_at DESC, id DESC LIMIT 1")
    .get() as Record<string, unknown> | null;
  return r ? toRequest(r) : null;
}

export function recordAttemptError(db: Database, requestId: string, code: string, now: Date): void {
  db.query("UPDATE email_confirm_requests SET last_error_code = ?, last_error_at = ? WHERE id = ?").run(code, now.toISOString(), requestId);
}

export function recordConfirmation(db: Database, row: NewEmailConfirmation): void {
  db.transaction(() => {
    const exists = db
      .query("SELECT 1 FROM email_confirmations WHERE tenant_id = ? AND email_normalized = ? AND signer_key_fingerprint = ?")
      .get(row.tenantId, row.emailNormalized, row.signerKeyFingerprint);
    if (!exists) db.query(
      `INSERT INTO email_confirmations (id, tenant_id, email_normalized, signer_key_fingerprint, request_id, name_class,
         dkim_domain, dkim_selector, dkim_key_record, raw_blob_json, minimized_blob_json, minimized_sha256, entrance, received_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      row.id, row.tenantId, row.emailNormalized, row.signerKeyFingerprint, row.requestId, row.nameClass, row.dkimDomain,
      row.dkimSelector, row.dkimKeyRecord, row.rawBlobJson, row.minimizedBlobJson, row.minimizedSha256, row.entrance, row.receivedAt
    );
    db.query("UPDATE email_confirm_requests SET status = 'confirmed' WHERE id = ?").run(row.requestId);
  })();
}

export function recordAdminTestResult(
  db: Database,
  requestId: string,
  result: { from: string; nameClass: string; dkimDomain: string; entrance: string; receivedAt: string },
  now: Date
): void {
  db.transaction(() => {
    const req = db
      .query("SELECT receive_domain FROM email_confirm_requests WHERE id = ? AND purpose = 'admin_test' AND status = 'pending'")
      .get(requestId) as
      | { receive_domain: string }
      | null;
    if (!req) return;
    db.query("UPDATE email_confirm_requests SET status = 'confirmed', result_json = ? WHERE id = ?").run(JSON.stringify(result), requestId);
    if (getEmailConfirmSettings(db).receiveDomain === req.receive_domain) {
      db.query("UPDATE email_confirm_settings SET test_passed_at = ?, updated_at = ? WHERE id = 1").run(now.toISOString(), now.toISOString());
    }
  })();
}

export function findConfirmation(
  db: Database,
  tenantId: string,
  emailNormalized: string,
  fingerprint: string
): EmailConfirmationRow | null {
  const r = db
    .query("SELECT * FROM email_confirmations WHERE tenant_id = ? AND email_normalized = ? AND signer_key_fingerprint = ?")
    .get(tenantId, emailNormalized, fingerprint) as Record<string, string> | null;
  if (!r) return null;
  return {
    id: r["id"]!, tenantId: r["tenant_id"]!, emailNormalized: r["email_normalized"]!, signerKeyFingerprint: r["signer_key_fingerprint"]!,
    requestId: r["request_id"]!, nameClass: r["name_class"] as "domain" | "workspace", dkimDomain: r["dkim_domain"]!,
    dkimSelector: r["dkim_selector"]!, dkimKeyRecord: r["dkim_key_record"]!, rawBlobJson: r["raw_blob_json"]!,
    minimizedBlobJson: r["minimized_blob_json"]!, minimizedSha256: r["minimized_sha256"]!, entrance: r["entrance"] as "smtp" | "https",
    receivedAt: r["received_at"]!,
  };
}

export function recordSkip(db: Database, contractSignerId: string, now: Date): void {
  db.query("INSERT OR IGNORE INTO email_confirm_skips (contract_signer_id, reason, created_at) VALUES (?, 'signer_cannot_send', ?)").run(
    contractSignerId, now.toISOString()
  );
}

export function hasSkip(db: Database, contractSignerId: string): boolean {
  return db.query("SELECT 1 FROM email_confirm_skips WHERE contract_signer_id = ?").get(contractSignerId) !== null;
}
