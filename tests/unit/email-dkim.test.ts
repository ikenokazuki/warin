import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalizeHeader, parseDkimKeyRecord, parseDkimSignature, verifyDkimSignature } from "../../src/email/dkim.ts";
import { parseMail } from "../../src/email/mime.ts";
import { dkimTxtForTest, signMailForTest } from "../helpers/dkim-sign.ts";

const FIXTURES = join(import.meta.dir, "../fixtures/dkim");
const RFC_MAIL = readFileSync(join(FIXTURES, "rfc8463-a3.eml"), "latin1");
const RFC_KEYS = JSON.parse(readFileSync(join(FIXTURES, "rfc8463-keys.json"), "utf8")) as Record<string, string>;
const MAIL = "From: a@example.jp\r\nTo: b@example.com\r\nSubject: hello world\r\n\r\nline one\r\nline two\r\n";

/** Verifies every DKIM-Signature of the mail with keys from the given TXT records, in header order. */
async function verifyAll(raw: string, txts: Record<string, string>): Promise<boolean[]> {
  const mail = parseMail(Buffer.from(raw, "latin1"));
  const results: boolean[] = [];
  for (const h of mail.headers.filter((x) => x.lowerName === "dkim-signature")) {
    const sig = parseDkimSignature(h);
    const txt = sig ? txts[`${sig.s}._domainkey.${sig.d}`] : undefined;
    const key = txt === undefined ? null : parseDkimKeyRecord(txt);
    results.push(sig !== null && key !== null && (await verifyDkimSignature(mail, sig, key)));
  }
  return results;
}

describe("dkim", () => {
  let ed: CryptoKeyPair;
  let edTxt: Record<string, string>;
  beforeAll(async () => {
    ed = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    edTxt = { "sel._domainkey.example.jp": await dkimTxtForTest(ed.publicKey, "ed25519-sha256") };
  });
  const signEd = (raw: string, extra: { c?: string; h?: string[]; l?: number } = {}) =>
    signMailForTest(raw, { d: "example.jp", s: "sel", key: ed.privateKey, alg: "ed25519-sha256", ...extra });

  test("verifies both signatures of the RFC 8463 example", async () => {
    const mail = parseMail(Buffer.from(RFC_MAIL, "latin1"));
    const algs = mail.headers.filter((h) => h.lowerName === "dkim-signature").map((h) => parseDkimSignature(h)?.a);
    expect(algs).toEqual(["ed25519-sha256", "rsa-sha256"]);
    expect(await verifyAll(RFC_MAIL, RFC_KEYS)).toEqual([true, true]);
  });

  test("fails when one body byte changes", async () => {
    expect(await verifyAll(RFC_MAIL.replace("Hi.", "Hi!"), RFC_KEYS)).toEqual([false, false]);
  });

  test("fails when a signed header changes", async () => {
    expect(await verifyAll(RFC_MAIL.replace("dinner ready?", "dinner ready!"), RFC_KEYS)).toEqual([false, false]);
  });

  test("relaxed survives whitespace changes in headers and body", async () => {
    const loosen = (s: string) => s.replace("Subject: hello world", "Subject:  hello \t world  ").replace("line one", "line one \t");
    const relaxed = await signEd(MAIL, { c: "relaxed/relaxed" });
    expect(await verifyAll(relaxed, edTxt)).toEqual([true]);
    expect(await verifyAll(loosen(relaxed), edTxt)).toEqual([true]);
    const simple = await signEd(MAIL, { c: "simple/simple" });
    expect(await verifyAll(simple, edTxt)).toEqual([true]);
    expect(await verifyAll(loosen(simple), edTxt)).toEqual([false]);
  });

  test("treats a listed but missing header as empty", async () => {
    const signed = await signEd(MAIL, { h: ["from", "subject", "subject"] });
    expect(await verifyAll(signed, edTxt)).toEqual([true]);
    expect(await verifyAll(signed.replace("\r\n\r\n", "\r\nSubject: extra\r\n\r\n"), edTxt)).toEqual([false]);
  });

  test("refuses an RSA key under 1024 bits", async () => {
    const check = async (bits: number) => {
      const kp = (await crypto.subtle.generateKey(
        { name: "RSASSA-PKCS1-v1_5", modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      const signed = await signMailForTest(MAIL, { d: "example.jp", s: "rsa", key: kp.privateKey, alg: "rsa-sha256" });
      return verifyAll(signed, { "rsa._domainkey.example.jp": await dkimTxtForTest(kp.publicKey, "rsa-sha256") });
    };
    expect(await check(1024)).toEqual([true]);
    expect(await check(512)).toEqual([false]);
  });

  test("parses l= and refuses rsa-sha1", async () => {
    const signed = await signEd(MAIL, { l: 10 });
    const h = parseMail(Buffer.from(signed, "latin1")).headers[0]!;
    expect(parseDkimSignature(h)?.l).toBe(10);
    expect(parseDkimSignature({ ...h, raw: h.raw.replace("a=ed25519-sha256", "a=rsa-sha1") })).toBeNull();
  });

  test("returns null for a revoked key", () => {
    expect(parseDkimKeyRecord("v=DKIM1; k=rsa; p=")).toBeNull();
  });

  test("returns null for a key in testing mode", () => {
    const p = RFC_KEYS["test._domainkey.football.example.com"]!.split("p=")[1]!;
    expect(parseDkimKeyRecord(`v=DKIM1; k=rsa; t=y; p=${p}`)).toBeNull();
    expect(parseDkimKeyRecord(`v=DKIM1; k=rsa; t=y:s; p=${p}`)).toBeNull();
    expect(parseDkimKeyRecord(`v=DKIM1; k=rsa; t=s; p=${p}`)).not.toBeNull();
  });

  test("parses long whitespace runs in linear time", () => {
    const sig = (value: string) => ({ name: "DKIM-Signature", lowerName: "dkim-signature", raw: `DKIM-Signature: ${value}` });
    const ws = " ".repeat(30_000);
    const cases: Record<string, () => unknown> = {
      // 600 folded lines of 98 spaces: each line is short, unfolding joins them into one run
      foldedSignature: () => parseDkimSignature(sig(`v=1; d=${"\r\n".concat(" ".repeat(98)).repeat(600)}\x80`)),
      signatureHList: () => parseDkimSignature(sig(`v=1; a=rsa-sha256; b=AA==; bh=AA==; d=x; s=y; h=from:a${ws}b`)),
      keyRecord: () => parseDkimKeyRecord(`v=DKIM1; p=${" ".repeat(60_000)}\x80`),
      keyServiceList: () => parseDkimKeyRecord(`v=DKIM1; s=a${ws}b; p=AA==`),
      headerName: () => canonicalizeHeader(`a${ws}b: x`, "relaxed"),
    };
    const slow: string[] = [];
    for (const [name, run] of Object.entries(cases)) {
      const t0 = performance.now();
      run();
      if (performance.now() - t0 > 200) slow.push(name);
    }
    expect(slow).toEqual([]);
  });
});
