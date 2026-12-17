import { beforeAll, describe, expect, test } from "bun:test";
import {
  buildConfirmationMail,
  CONFIRMATION_SUBJECT,
  checkConfirmationMail,
  type DkimKeyResolver,
  type MailCheckResult,
  minimizeMail,
  verifyStoredConfirmationMail,
} from "../../src/email/confirmation-mail.ts";
import { confirmationNumberOf } from "../../src/email/confirmation-number.ts";
import { parseDkimSignature } from "../../src/email/dkim.ts";
import { createSystemDkimResolver } from "../../src/email/dns.ts";
import { parseMail } from "../../src/email/mime.ts";
import { classifyDkimDomain } from "../../src/email/name-class.ts";
import { dkimTxtForTest, signMailForTest } from "../helpers/dkim-sign.ts";

const NUMBER = confirmationNumberOf("a1".repeat(32));
const NOW = new Date("2026-12-16T00:00:00Z");
const bytes = (s: string) => Buffer.from(s, "latin1");
const latin1 = (b: Uint8Array) => Buffer.from(b).toString("latin1");

const TEMPLATE = buildConfirmationMail({ serviceHost: "warin.example.com", number: NUMBER }).body;
const encodedWord = (s: string) => `=?UTF-8?B?${Buffer.from(s, "utf8").toString("base64")}?=`;

/**
 * A confirmation mail as the counterparty's mail client would send it (body UTF-8, held as latin1 characters).
 * subject is the raw header value (null: no Subject header).
 */
function mail(from: string, opts: { number?: string; subject?: string | null; extra?: string; body?: string } = {}): string {
  const body = opts.body ?? (opts.number === "" ? "hello" : TEMPLATE);
  const subject = opts.subject === undefined ? encodedWord(CONFIRMATION_SUBJECT) : opts.subject;
  return (
    `From: ${from}\r\nTo: confirm@warin.example.com\r\n${subject === null ? "" : `Subject: ${subject}\r\n`}${opts.extra ?? ""}` +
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
  const sign = (raw: string, d: string, extra: { l?: number; h?: string[] } = {}) =>
    signMailForTest(raw, { d, s: "sel", key: key.privateKey, alg: "ed25519-sha256", ...extra });
  const check = (raw: string, expectedFrom: string | null, resolve: DkimKeyResolver) =>
    checkConfirmationMail(bytes(raw), { expectedFrom, number: NUMBER, resolveKey: resolve, now: NOW });

  test("classifies the sender's own domain and its parent", () => {
    expect(classifyDkimDomain("example.co.jp", "example.co.jp")).toBe("domain");
    expect(classifyDkimDomain("mail.example.co.jp", "example.co.jp")).toBe("domain");
  });

  test("classifies a matching Workspace label", () => {
    expect(classifyDkimDomain("example.jp", "example-jp.20230601.gappssmtp.com")).toBe("workspace");
    // only a one-dot domain without "-" maps back from the label to a single domain
    expect(classifyDkimDomain("example.co.jp", "example-co-jp.20230601.gappssmtp.com")).toBe("workspace_unsupported");
    expect(classifyDkimDomain("my-company.example", "my-company-example.20230601.gappssmtp.com")).toBe("workspace_unsupported");
    expect(classifyDkimDomain("example.jp", "other-jp.20230601.gappssmtp.com")).toBe("unknown");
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

  test("accepts a gmail.com From whose dots differ from the invited address", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.gmail.com": txt });
    const r = await check(await sign(mail("taro.yamada@gmail.com"), "gmail.com"), "taroyamada@gmail.com", resolve);
    expect(r).toMatchObject({ ok: true, from: "taro.yamada@gmail.com", nameClass: "domain" });
    const ok = r as Extract<MailCheckResult, { ok: true }>;
    const opts = { expectedFrom: "taroyamada@gmail.com", number: NUMBER, dkimDomain: "gmail.com", dkimSelector: "sel" };
    expect(await verifyStoredConfirmationMail(ok.minimized, ok.keyRecord, opts)).toEqual({ ok: true, nameClass: "domain" });
  });

  test("keeps dots significant outside gmail.com", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const r = await check(await sign(mail("taro.yamada@example.jp"), "example.jp"), "taroyamada@example.jp", resolve);
    expect(r).toEqual({ ok: false, code: "FROM_MISMATCH", from: "taro.yamada@example.jp" });
  });

  test("accepts a company's own DKIM", async () => {
    const { resolve } = resolverOf({
      "sel._domainkey.sales-dept.example.co.jp": txt,
      "sel._domainkey.example.co.jp": txt,
      "sel._domainkey.example-co-jp.20230601.gappssmtp.com": txt,
    });
    const own = await check(await sign(mail("taro@sales-dept.example.co.jp"), "sales-dept.example.co.jp"), "taro@sales-dept.example.co.jp", resolve);
    expect(own).toMatchObject({ ok: true, nameClass: "domain", dkimDomain: "sales-dept.example.co.jp" });
    const parent = await check(await sign(mail("taro@mail.example.co.jp"), "example.co.jp"), "taro@mail.example.co.jp", resolve);
    expect(parent).toMatchObject({ ok: true, nameClass: "domain", dkimDomain: "example.co.jp" });
    const both = await sign(await sign(mail("taro@example.co.jp"), "example.co.jp"), "example-co-jp.20230601.gappssmtp.com");
    expect(await check(both, "taro@example.co.jp", resolve)).toMatchObject({ ok: true, nameClass: "domain", dkimDomain: "example.co.jp" });
  });

  test("explains an unsupported Workspace domain", async () => {
    const { resolve, calls } = resolverOf({ "sel._domainkey.example-co-jp.20230601.gappssmtp.com": txt });
    const signed = await sign(mail("taro@example.co.jp"), "example-co-jp.20230601.gappssmtp.com");
    const r = await check(signed, "taro@example.co.jp", resolve);
    expect(r).toEqual({ ok: false, code: "DKIM_WORKSPACE_UNSUPPORTED_DOMAIN", from: "taro@example.co.jp" });
    expect(calls).toEqual([]);
  });

  test("accepts a Workspace signature for a one-dot domain", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example-jp.20230601.gappssmtp.com": txt });
    const r = await check(await sign(mail("taro@example.jp"), "example-jp.20230601.gappssmtp.com"), "taro@example.jp", resolve);
    expect(r).toMatchObject({ ok: true, nameClass: "workspace", dkimDomain: "example-jp.20230601.gappssmtp.com" });
  });

  test("accepts an RSA key that the runtime's TXT lookup returns split in two", async () => {
    const rsa = (await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const rsaTxt = await dkimTxtForTest(rsa.publicKey, "rsa-sha256");
    expect(rsaTxt.length).toBeGreaterThan(255);
    // what Bun's node:dns resolveTxt returns for one record of two character strings
    const split = { resolveTxt: async () => [[rsaTxt.slice(0, 255)], [rsaTxt.slice(255)]] } as never;
    const d = "example-jp.20260707.gappssmtp.com";
    const signed = await signMailForTest(mail("taro@example.jp"), { d, s: "20260707", key: rsa.privateKey, alg: "rsa-sha256" });
    const r = await check(signed, "taro@example.jp", createSystemDkimResolver(5000, split));
    expect(r).toMatchObject({ ok: true, nameClass: "workspace", dkimDomain: d, dkimSelector: "20260707" });
    expect(r.ok && r.keyRecord).toBe(rsaTxt);
  });

  test("refuses any Subject but the confirmation subject", async () => {
    const { resolve, calls } = resolverOf({ "sel._domainkey.example.jp": txt });
    const cases = [
      mail("taro@example.jp", { subject: encodedWord(`Re: ${CONFIRMATION_SUBJECT}`) }),
      mail("taro@example.jp", { subject: encodedWord(`Fwd: ${CONFIRMATION_SUBJECT}`) }),
      mail("taro@example.jp", { subject: null }),
      mail("taro@example.jp", { extra: `Subject: ${encodedWord(CONFIRMATION_SUBJECT)}\r\n` }),
      // the attack: a genuine, signed reply quoting a mail in which the issuer put the number of their own passkey
      mail("taro@example.jp", { subject: `Re: ${encodedWord(CONFIRMATION_SUBJECT)}`, body: `OK\r\n\r\n> ${TEMPLATE}` }),
    ];
    for (const raw of cases) {
      expect(await check(await sign(raw, "example.jp"), "taro@example.jp", resolve)).toMatchObject({ ok: false, code: "SUBJECT_MISMATCH" });
    }
    expect(calls).toEqual([]);
  });

  test("accepts encoded confirmation subjects", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const utf8 = Buffer.from(CONFIRMATION_SUBJECT, "utf8");
    const b64 = (x: Uint8Array) => Buffer.from(x).toString("base64");
    const subjects = [
      `=?UTF-8?B?${b64(utf8)}?=`,
      `=?UTF-8?B?${b64(utf8.subarray(0, 16))}?=\r\n =?UTF-8?B?${b64(utf8.subarray(16))}?=`, // byte 16 is inside a character
      "=?ISO-2022-JP?B?GyRCJWEhPCVrJSIlSSVsJTkkTjNORycbKEI=?=",
      `=?UTF-8?Q?${[...utf8].map((x) => `=${x.toString(16).toUpperCase()}`).join("")}?=`,
    ];
    for (const subject of subjects) {
      const r = await check(await sign(mail("taro@example.jp", { subject }), "example.jp"), "taro@example.jp", resolve);
      expect(r.ok ? "ok" : r.code).toBe("ok");
    }
  });

  test("skips signatures that do not cover the Subject", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const r = await check(await sign(mail("taro@example.jp"), "example.jp", { h: ["from", "to"] }), "taro@example.jp", resolve);
    expect(r).toMatchObject({ ok: false, code: "DKIM_UNVERIFIED" });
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

  const stored = (minimized: Uint8Array, keyRecord: string) =>
    verifyStoredConfirmationMail(minimized, keyRecord, {
      expectedFrom: "taro@example.jp",
      number: NUMBER,
      dkimDomain: "example.jp",
      dkimSelector: "sel",
    });

  test("stored check rejects a number in a prepended unsigned Subject", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const genuine = await sign(mail("taro@example.jp", { number: "" }), "example.jp", { h: ["from", "to", "subject"] });
    const forged = `Subject: ${NUMBER}\r\n${genuine}`;
    expect(await check(forged, "taro@example.jp", resolve)).toMatchObject({ ok: false, code: "SUBJECT_MISMATCH" });
    expect(await stored(bytes(forged), txt)).toEqual({ ok: false, reason: "DKIM_FAILED" });
  });

  test("keeps the top-level MIME headers of a Gmail-like mail", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const template = buildConfirmationMail({ serviceHost: "warin.example.com", number: NUMBER }).body;
    const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64").match(/.{1,76}/g)!.join("\r\n");
    const head =
      "MIME-Version: 1.0\r\nFrom: Taro <taro@example.jp>\r\nDate: Wed, 16 Dec 2026 09:00:00 +0900\r\n" +
      `Subject: ${encodedWord(CONFIRMATION_SUBJECT)}\r\nTo: confirm@warin.example.com\r\n`;
    const multipart =
      `${head}Content-Type: multipart/alternative; boundary="000000000000b1"\r\n\r\n` +
      `--000000000000b1\r\nContent-Type: text/plain; charset="UTF-8"\r\nContent-Transfer-Encoding: base64\r\n\r\n${b64(template)}\r\n` +
      `--000000000000b1\r\nContent-Type: text/html; charset="UTF-8"\r\nContent-Transfer-Encoding: base64\r\n\r\n` +
      `${b64(`<div dir="ltr">${template}</div>`)}\r\n--000000000000b1--\r\n`;
    const singlePart = `${head}Content-Type: text/plain; charset="UTF-8"\r\nContent-Transfer-Encoding: base64\r\n\r\n${b64(template)}\r\n`;
    for (const raw of [multipart, singlePart]) {
      const signed = await sign(raw, "example.jp", { h: ["to", "subject", "date", "from", "mime-version"] });
      const r = await check(`Received: from mx.example.jp\r\n${signed}`, "taro@example.jp", resolve);
      if (!r.ok) throw new Error(`expected ok, got ${r.code}`);
      expect(latin1(r.minimized)).toContain("\r\nContent-Type: ");
      expect(latin1(r.minimized)).not.toContain("Received:");
      expect(await stored(r.minimized, r.keyRecord)).toEqual({ ok: true, nameClass: "domain" });
      const again = parseMail(r.minimized);
      expect(Buffer.from(minimizeMail(again, parseDkimSignature(again.headers[0]!)!)).equals(r.minimized)).toBe(true);
    }
  });

  test("stored check requires a signed confirmation subject", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const r = await check(await sign(mail("taro@example.jp"), "example.jp"), "taro@example.jp", resolve);
    if (!r.ok) throw new Error(`expected ok, got ${r.code}`);
    const changed = latin1(r.minimized).replace(encodedWord(CONFIRMATION_SUBJECT), encodedWord(`Re: ${CONFIRMATION_SUBJECT}`));
    expect(changed).not.toBe(latin1(r.minimized));
    expect((await stored(bytes(changed), r.keyRecord)).ok).toBe(false);
    const subjectUnsigned = parseMail(bytes(await sign(mail("taro@example.jp"), "example.jp", { h: ["from", "to"] })));
    const minimized = minimizeMail(subjectUnsigned, parseDkimSignature(subjectUnsigned.headers[0]!)!);
    expect(await stored(minimized, txt)).toEqual({ ok: false, reason: "SUBJECT_MISMATCH" });
  });

  test("stored check rejects an extra unsigned header", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const r = await check(await sign(mail("taro@example.jp"), "example.jp"), "taro@example.jp", resolve);
    if (!r.ok) throw new Error(`expected ok, got ${r.code}`);
    const withNote = bytes(latin1(r.minimized).replace("\r\n\r\n", "\r\nX-Note: x\r\n\r\n"));
    expect(await stored(withNote, r.keyRecord)).toEqual({ ok: false, reason: "DKIM_FAILED" });
  });

  test("rejects two top-level Content-Type headers", async () => {
    const { resolve } = resolverOf({ "sel._domainkey.example.jp": txt });
    const signed = await sign(mail("taro@example.jp"), "example.jp", { h: ["from", "to", "subject"] });
    const r = await check(`Content-Type: text/html\r\n${signed}`, "taro@example.jp", resolve);
    expect(r).toMatchObject({ ok: false, code: "MAIL_UNPARSABLE" });
    const good = await check(signed, "taro@example.jp", resolve);
    if (!good.ok) throw new Error(`expected ok, got ${good.code}`);
    const twice = bytes(latin1(good.minimized).replace("\r\n\r\n", "\r\nContent-Type: text/html\r\n\r\n"));
    expect(await stored(twice, good.keyRecord)).toEqual({ ok: false, reason: "UNPARSABLE" });
  });

  test("stays fast on hostile mail", async () => {
    // signed by a key other than the one in DNS, so every looked-up signature fails
    const other = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const { resolve, calls } = resolverOf({ "sel._domainkey.example.jp": txt });
    const from = `From:${"\r\n \t".repeat(7_500)} taro@example.jp`;
    const subject = `Subject:${"\r\n \t".repeat(7_000)} ${encodedWord(CONFIRMATION_SUBJECT)}`;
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
