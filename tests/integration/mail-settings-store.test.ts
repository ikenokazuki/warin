import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../../src/db/database.ts";
import { setReceiveDomain } from "../../src/email/store.ts";
import { finishDelivery, hasDelivery, latestDelivery, markStaleSending, startDelivery } from "../../src/mail/deliveries.ts";
import {
  MailNotReadyError, checkSendTestCode, createDkimKey, getMailSendView, saveRelay, sendConfigOf, setSendingEnabled,
  startSendTest,
} from "../../src/mail/settings.ts";

const now = new Date("2026-12-17T00:00:00.000Z");
const mwk = new Uint8Array(randomBytes(32));
const relay = { host: "smtp.example.com", port: 587, security: "starttls" as const, username: "user", password: "p@ss-SECRET-1", spfInclude: null };

function setup() {
  const db = openDatabase(join(mkdtempSync(join(tmpdir(), "mail-settings-")), "db.sqlite"));
  setReceiveDomain(db, "confirm.example.jp", now);
  return db;
}
function ready(db: ReturnType<typeof setup>) {
  saveRelay(db, mwk, relay, now);
  createDkimKey(db, mwk, now);
  const { code } = startSendTest(db, now);
  expect(checkSendTestCode(db, code, now)).toBe(true);
}
const enable = (db: ReturnType<typeof setup>) => setSendingEnabled(db, { enabled: true, consent: true, dkimDnsOk: true }, now);
const codeOf = (e: unknown) => (e instanceof MailNotReadyError ? e.code : String(e));
function thrown(fn: () => void): string {
  try { fn(); } catch (e) { return codeOf(e); }
  return "none";
}

describe("mail settings store", () => {
  test("keeps secrets out of the view", () => {
    const db = setup();
    saveRelay(db, mwk, relay, now);
    createDkimKey(db, mwk, now);
    const view = JSON.stringify(getMailSendView(db));
    expect(view).not.toContain("p@ss-SECRET-1");
    expect(view).not.toContain("PRIVATE KEY");
    expect(JSON.stringify(db.query("SELECT * FROM mail_send_settings").get())).not.toContain("p@ss-SECRET-1");
    const cfg = sendConfigOf(db, mwk, { receiveDomain: "confirm.example.jp", fromName: "Warin" });
    expect(cfg?.password).toBe("p@ss-SECRET-1");
    expect(cfg?.dkim.privateKeyPem.startsWith("-----BEGIN PRIVATE KEY-----")).toBe(true);
    expect(cfg?.fromAddress).toBe("no-reply@confirm.example.jp");
  });
  test("keeps the password when the form leaves it out", () => {
    const db = setup();
    saveRelay(db, mwk, relay, now);
    createDkimKey(db, mwk, now);
    const { password: _omit, ...noPassword } = relay;
    saveRelay(db, mwk, { ...noPassword, port: 465 }, now);
    expect(getMailSendView(db).relay?.passwordSet).toBe(true);
    expect(sendConfigOf(db, mwk, { receiveDomain: "confirm.example.jp", fromName: "W" })?.password).toBe("p@ss-SECRET-1");
    saveRelay(db, mwk, { ...relay, password: null }, now);
    expect(getMailSendView(db).relay?.passwordSet).toBe(false);
  });
  test("a relay change turns sending off and asks for a new test", () => {
    const db = setup();
    ready(db);
    enable(db);
    expect(getMailSendView(db).enabled).toBe(true);
    saveRelay(db, mwk, { ...relay, host: "other.example.com" }, now);
    expect(getMailSendView(db)).toMatchObject({ enabled: false, testPassedAt: null });
  });
  test("refuses to enable without a passed test, a DKIM record and consent", () => {
    const db = setup();
    saveRelay(db, mwk, relay, now);
    createDkimKey(db, mwk, now);
    expect(thrown(() => enable(db))).toBe("MAIL_NOT_TESTED");
    const { code } = startSendTest(db, now);
    checkSendTestCode(db, code, now);
    expect(thrown(() => setSendingEnabled(db, { enabled: true, consent: true, dkimDnsOk: false }, now))).toBe("MAIL_DKIM_DNS");
    expect(thrown(() => setSendingEnabled(db, { enabled: true, consent: false, dkimDnsOk: true }, now))).toBe("MAIL_CONSENT_REQUIRED");
    enable(db);
    expect(getMailSendView(db).enabled).toBe(true);
  });
  test("a wrong code five times ends the test", () => {
    const db = setup();
    saveRelay(db, mwk, relay, now);
    const { code } = startSendTest(db, now);
    const wrong = code === "000000" ? "111111" : "000000";
    for (let i = 0; i < 5; i++) expect(checkSendTestCode(db, wrong, now)).toBe(false);
    expect(checkSendTestCode(db, code, now)).toBe(false);
    expect(getMailSendView(db).testPending).toBe(false);
    const again = startSendTest(db, now);
    expect(checkSendTestCode(db, again.code, new Date(Date.parse(again.expiresAt) + 1))).toBe(false);
  });
  test("changing the mail domain turns sending off", () => {
    const db = setup();
    ready(db);
    enable(db);
    const { code } = startSendTest(db, now);
    setReceiveDomain(db, "other.example.jp", now);
    expect(getMailSendView(db)).toMatchObject({ enabled: false, testPassedAt: null, testPending: false });
    expect(checkSendTestCode(db, code, now)).toBe(false);
  });
  test("saving the same mail domain again keeps sending on", () => {
    const db = setup();
    ready(db);
    enable(db);
    setReceiveDomain(db, "confirm.example.jp", now);
    expect(getMailSendView(db)).toMatchObject({ enabled: true });
    expect(getMailSendView(db).testPassedAt).not.toBeNull();
  });
  test("a new DKIM key keeps the previous one for the DNS guide", () => {
    const db = setup();
    createDkimKey(db, mwk, now);
    const second = createDkimKey(db, mwk, now);
    expect(second.selector).toBe("warin20261217b");
    expect(getMailSendView(db).dkim?.previous?.selector).toBe("warin20261217");
  });
  test("marks sends left running as unknown at startup", () => {
    const db = setup();
    startDelivery(db, { tenantId: "t1", contractId: null, contractSignerId: "s1", kind: "invite", to: "a@example.com" }, now);
    expect(markStaleSending(db, now)).toBe(1);
    expect(latestDelivery(db, { contractSignerId: "s1", kind: "invite" })?.status).toBe("unknown");
    const id = startDelivery(db, { tenantId: "t1", contractId: "c1", contractSignerId: null, kind: "completion", to: "a@example.com" }, now);
    finishDelivery(db, id, { ok: false, command: null, response: "550", retryable: false }, now);
    expect(hasDelivery(db, "c1", "completion")).toBe(true);
  });
});
