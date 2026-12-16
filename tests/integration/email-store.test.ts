import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../../src/db/database.ts";
import {
  EmailConfirmNotTestedError, createAdminTestRequest, createSignerConfirmRequest, findLiveRequestByAddress,
  getEmailConfirmSettings, recordAdminTestResult, recordConfirmation, setEmailConfirmEnabled, setReceiveDomain,
  type NewEmailConfirmation,
} from "../../src/email/store.ts";

const now = new Date("2026-12-16T00:00:00.000Z");
const fp = "ab".repeat(32);

function setup() {
  const db = openDatabase(join(mkdtempSync(join(tmpdir(), "email-store-")), "db.sqlite"));
  db.exec("PRAGMA foreign_keys = OFF;"); // signer rows are not needed to test this store
  setReceiveDomain(db, "confirm.example.jp", now);
  return db;
}
const signer = (db: ReturnType<typeof setup>, fingerprint = fp) =>
  createSignerConfirmRequest(db, { tenantId: "t1", contractSignerId: "s1", emailNormalized: "a@example.com", signerKeyFingerprint: fingerprint, now });

describe("email store", () => {
  test("starts disabled with no domain", () => {
    const db = openDatabase(join(mkdtempSync(join(tmpdir(), "email-store-")), "db.sqlite"));
    expect(getEmailConfirmSettings(db)).toEqual({ enabled: false, receiveDomain: null, testPassedAt: null });
  });
  test("refuses to enable before a test passes", () => {
    expect(() => setEmailConfirmEnabled(setup(), true, now)).toThrow(EmailConfirmNotTestedError);
  });
  test("reuses a pending request for the same signer and fingerprint", () => {
    const db = setup();
    const a = signer(db);
    expect(a.token).toMatch(/^[a-z2-7]{32}$/);
    expect(signer(db).token).toBe(a.token);
    expect(signer(db, "cd".repeat(32)).token).not.toBe(a.token);
  });
  test("finds a live request only at the current domain", () => {
    const db = setup();
    const r = signer(db);
    expect(findLiveRequestByAddress(db, `${r.token.toUpperCase()}@CONFIRM.EXAMPLE.JP`, now)?.id).toBe(r.id);
    expect(findLiveRequestByAddress(db, r.token + "@confirm.example.jp", new Date(now.getTime() + 7 * 86400000 + 1))).toBeNull();
    setReceiveDomain(db, "other.example.jp", now);
    expect(findLiveRequestByAddress(db, `${r.token}@confirm.example.jp`, now)).toBeNull();
    expect(findLiveRequestByAddress(db, `${r.token}@other.example.jp`, now)).toBeNull();
  });
  test("keeps one confirmation per address and fingerprint", () => {
    const db = setup();
    const r1 = signer(db);
    db.query("UPDATE email_confirm_requests SET status = 'closed'").run();
    const r2 = signer(db);
    const row = (id: string, requestId: string): NewEmailConfirmation => ({
      id, tenantId: "t1", emailNormalized: "a@example.com", signerKeyFingerprint: fp, requestId, nameClass: "domain",
      dkimDomain: "example.com", dkimSelector: "s", dkimKeyRecord: "k", rawBlobJson: "{}", minimizedBlobJson: "{}",
      minimizedSha256: "0", entrance: "smtp", receivedAt: now.toISOString(),
    });
    recordConfirmation(db, row("c1", r1.id));
    recordConfirmation(db, row("c2", r2.id));
    expect((db.query("SELECT COUNT(*) AS n FROM email_confirmations").get() as { n: number }).n).toBe(1);
    expect((db.query("SELECT COUNT(*) AS n FROM email_confirm_requests WHERE status = 'confirmed'").get() as { n: number }).n).toBe(2);
  });
  test("a test result at an old domain does not pass", () => {
    const db = setup();
    const r = createAdminTestRequest(db, { tenantId: "t1", now });
    setReceiveDomain(db, "other.example.jp", now);
    recordAdminTestResult(db, r.id, { from: "a@example.com", nameClass: "domain", dkimDomain: "example.com", entrance: "smtp", receivedAt: now.toISOString() }, now);
    expect(getEmailConfirmSettings(db).testPassedAt).toBeNull();
  });
  test("a bad confirmation row throws and leaves the request pending", () => {
    const db = setup();
    const r = signer(db);
    const bad = {
      id: "c1", tenantId: "t1", emailNormalized: "a@example.com", signerKeyFingerprint: fp, requestId: r.id,
      nameClass: "nope" as unknown as "domain", dkimDomain: "example.com", dkimSelector: "s", dkimKeyRecord: "k",
      rawBlobJson: "{}", minimizedBlobJson: "{}", minimizedSha256: "0", entrance: "smtp" as const, receivedAt: now.toISOString(),
    };
    expect(() => recordConfirmation(db, bad)).toThrow();
    expect((db.query("SELECT status FROM email_confirm_requests WHERE id = ?").get(r.id) as { status: string }).status).toBe("pending");
    expect((db.query("SELECT COUNT(*) AS n FROM email_confirmations").get() as { n: number }).n).toBe(0);
  });
  const result = { from: "a@example.com", nameClass: "domain", dkimDomain: "example.com", entrance: "smtp", receivedAt: now.toISOString() };
  const stateOf = (db: ReturnType<typeof setup>, id: string) =>
    db.query("SELECT status, result_json FROM email_confirm_requests WHERE id = ?").get(id) as { status: string; result_json: string | null };
  test("a test result for a signer request changes nothing", () => {
    const db = setup();
    const r = signer(db);
    recordAdminTestResult(db, r.id, result, now);
    expect(stateOf(db, r.id)).toEqual({ status: "pending", result_json: null });
    expect(getEmailConfirmSettings(db).testPassedAt).toBeNull();
  });
  test("a test result for a request closed by a domain change leaves it closed", () => {
    const db = setup();
    const r = createAdminTestRequest(db, { tenantId: "t1", now });
    setReceiveDomain(db, "confirm.example.jp", now);
    recordAdminTestResult(db, r.id, result, now);
    expect(stateOf(db, r.id)).toEqual({ status: "closed", result_json: null });
    expect(getEmailConfirmSettings(db).testPassedAt).toBeNull();
  });
  test("a test result at the current domain passes and allows enabling", () => {
    const db = setup();
    const r = createAdminTestRequest(db, { tenantId: "t1", now });
    recordAdminTestResult(db, r.id, result, now);
    expect(getEmailConfirmSettings(db).testPassedAt).toBe(now.toISOString());
    setEmailConfirmEnabled(db, true, now);
    expect(getEmailConfirmSettings(db).enabled).toBe(true);
  });
});
