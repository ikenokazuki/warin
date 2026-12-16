import { beforeAll, describe, expect, test } from "bun:test";
import {
  buildConfirmationMail,
  checkConfirmationMail,
  type DkimKeyResolver,
  type MailCheckResult,
  verifyStoredConfirmationMail,
} from "../../src/email/confirmation-mail.ts";
import { confirmationNumberOf } from "../../src/email/confirmation-number.ts";
import { classifyDkimDomain } from "../../src/email/name-class.ts";
import { dkimTxtForTest, signMailForTest } from "../helpers/dkim-sign.ts";

const NUMBER = confirmationNumberOf("a1".repeat(32));
const NOW = new Date("2026-12-16T00:00:00Z");
const bytes = (s: string) => Buffer.from(s, "latin1");
const latin1 = (b: Uint8Array) => Buffer.from(b).toString("latin1");

/** A confirmation mail as the counterparty's mail client would send it (body UTF-8, held as latin1 characters). */
function mail(from: string, opts: { number?: string; extra?: string } = {}): string {
  const body = opts.number === "" ? "hello" : buildConfirmationMail({ serviceHost: "warin.example.com", number: opts.number ?? NUMBER }).body;
  return (
    `From: ${from}\r\nTo: confirm@warin.example.com\r\nSubject: confirm\r\n${opts.extra ?? ""}` +
    `Content-Type: text/plain; charset=utf-8\r\n\r\n${Buffer.from(body, "utf8").toString("latin1")}\r\n`
  );
}

/** Fake DNS: looks names up in the table and records every call. A missing name throws, like a real lookup. */
function resolverOf(table: Record<string, string>): { resolve: DkimKeyResolver; calls: string[] } {
  const calls: string[] = [];
  const resolve: DkimKeyResolver = async (name) => {
    calls.push(name);
    const txt = table[name];
    if (txt === undefined) throw new Error(`ENOTFOUND ${name}`);
    return [txt];
  };
  return { resolve, calls };
}

describe("confirmation mail", () => {
  let key: CryptoKeyPair;
  let txt: string;
  beforeAll(async () => {
    key = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    txt = await dkimTxtForTest(key.publicKey, "ed25519-sha256");
  });
  const sign = (raw: string, d: string, extra: { l?: number } = {}) =>
    signMailForTest(raw, { d, s: "sel", key: key.privateKey, alg: "ed25519-sha256", ...extra });
  const check = (raw: string, expectedFrom: string | null, resolve: DkimKeyResolver) =>
    checkConfirmationMail(bytes(raw), { expectedFrom, number: NUMBER, resolveKey: resolve, now: NOW });

  test("classifies the sender's own domain and its parent", () => {
    expect(classifyDkimDomain("example.co.jp", "example.co.jp")).toBe("domain");
    expect(classifyDkimDomain("mail.example.co.jp", "example.co.jp")).toBe("domain");
  });

  test("classifies a matching Workspace label", () => {
    expect(classifyDkimDomain("example.co.jp", "example-co-jp.20230601.gappssmtp.com")).toBe("workspace");
    expect(classifyDkimDomain("example.co.jp", "other-co-jp.20230601.gappssmtp.com")).toBe("unknown");
  });

  test("does not accept Microsoft 365 tenant names", () => {
    expect(classifyDkimDomain("example.co.jp", "example.onmicrosoft.com")).toBe("microsoft365");
  });

  test("rejects an unrelated domain", () => {
    expect(classifyDkimDomain("gmail.com", "issuer.example.jp")).toBe("unknown");
  });

  test("accepts a mail signed by the sender's domain", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const r = await check(await sign(mail("taro@example.jp"), "example.jp"), "taro@example.jp", resolve);
    expect(r).toMatchObject({ ok: true, from: "taro@example.jp", nameClass: "domain", dkimDomain: "example.jp", dkimSelector: "sel" });
    expect(r.ok && r.keyRecord).toBe(txt);
  });

  test("rejects a mail with two From headers", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.issuer.example.jp": txt });
    const signed = await sign(mail("issuer@issuer.example.jp"), "issuer.example.jp");
    const r = await check(`From: taro@example.jp\r\n${signed}`, "taro@example.jp", resolve);
    expect(r).toMatchObject({ ok: false, code: "FROM_MISMATCH" });
  });

  test("rejects a forged From signed by the issuer's server", async () => {
    const { resolve, calls } = resolverOf({ "sel._domainkey.issuer.example.jp": txt });
    const r = await check(await sign(mail("taro@gmail.com"), "issuer.example.jp"), "taro@gmail.com", resolve);
    expect(r).toEqual({ ok: false, code: "DKIM_UNVERIFIED", from: "taro@gmail.com" });
    expect(calls).toEqual([]);
  });

  test("explains a Microsoft 365 tenant signature", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.onmicrosoft.com": txt });
    const r = await check(await sign(mail("taro@example.co.jp"), "example.onmicrosoft.com"), "taro@example.co.jp", resolve);
    expect(r).toMatchObject({ ok: false, code: "DKIM_MICROSOFT365_TENANT" });
  });

  test("skips signatures with l=", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const raw = mail("taro@example.jp");
    const bodyLength = raw.length - raw.indexOf("\r\n\r\n") - 4;
    const r = await check(await sign(raw, "example.jp", { l: bodyLength }), "taro@example.jp", resolve);
    expect(r).toMatchObject({ ok: false, code: "DKIM_UNVERIFIED" });
  });

  test("reports a missing number before the signature", async () => {
    const { resolve, calls } = resolverOf({});
    const r = await check(mail("taro@example.jp", { number: "" }), "taro@example.jp", resolve);
    expect(r).toEqual({ ok: false, code: "NUMBER_NOT_FOUND", from: "taro@example.jp" });
    expect(calls).toEqual([]);
  });

  test("minimizes to the signed headers", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const signed = await sign(mail("taro@example.jp"), "example.jp");
    const relayed = `Received: from mx.example.jp by mx.example.com\r\nX-Internal: 1\r\n${signed}`;
    const r = await check(relayed, "taro@example.jp", resolve);
    if (!r.ok) throw new Error(`expected ok, got ${r.code}`);
    const text = latin1(r.minimized);
    expect(text.startsWith("DKIM-Signature:")).toBe(true);
    expect(text).not.toContain("Received:");
    expect(text).not.toContain("X-Internal:");
    const stored = await verifyStoredConfirmationMail(r.minimized, r.keyRecord, {
      expectedFrom: "taro@example.jp",
      number: NUMBER,
      dkimDomain: r.dkimDomain,
      dkimSelector: r.dkimSelector,
    });
    expect(stored).toEqual({ ok: true, nameClass: "domain" });
  });

  test("stored check fails when the minimized mail is altered", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const r = (await check(await sign(mail("taro@example.jp"), "example.jp"), "taro@example.jp", resolve)) as Extract<
      MailCheckResult,
      { ok: true }
    >;
    expect(r.ok).toBe(true);
    const opts = { expectedFrom: "taro@example.jp", number: NUMBER, dkimDomain: "example.jp", dkimSelector: "sel" };
    const text = latin1(r.minimized);
    const at = text.indexOf("\r\n\r\n") + 4;
    expect(text[at]).toBe("w");
    const bodyAltered = bytes(`${text.slice(0, at)}W${text.slice(at + 1)}`);
    expect(await verifyStoredConfirmationMail(bodyAltered, r.keyRecord, opts)).toEqual({ ok: false, reason: "DKIM_FAILED" });
    const fromAltered = await verifyStoredConfirmationMail(bytes(text.replace("From: taro@", "From: hanako@")), r.keyRecord, opts);
    expect(fromAltered.ok).toBe(false);
  });

  test("stays fast on hostile mail", async () => {
    // signed by a key other than the one in DNS, so every looked-up signature fails
    const other = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const { resolve, calls } = resolverOf({ "sel._domainkey.example.jp": txt });
    const from = `From:${"\r\n \t".repeat(7_500)} taro@example.jp`;
    const subject = `Subject:${"\r\n \t".repeat(7_000)} -`;
    const body = `${" - \t-".repeat(40_000)}\r\n${NUMBER}\r\n`;
    const raw = `${from}\r\n${subject}\r\nContent-Type: text/plain\r\n\r\n${body}`;
    const signed = await signMailForTest(raw, { d: "example.jp", s: "sel", key: other.privateKey, alg: "ed25519-sha256" });
    const sigLine = signed.slice(0, signed.indexOf("\r\n") + 2);
    const hostile = sigLine.repeat(20) + signed.slice(sigLine.length);
    const started = performance.now();
    const r = await check(hostile, "taro@example.jp", resolve);
    expect(performance.now() - started).toBeLessThan(500);
    expect(r).toMatchObject({ ok: false, code: "DKIM_UNVERIFIED" });
    expect(calls).toHaveLength(3); // 5 signatures considered, at most 3 lookups
    expect(await check("From: taro@example.jp\r\n\r\n\0", null, resolve)).toEqual({ ok: false, code: "MAIL_UNPARSABLE", from: null });
  });
});
