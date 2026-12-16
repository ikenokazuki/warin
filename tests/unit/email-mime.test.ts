import { describe, expect, test } from "bun:test";
import {
  containsConfirmationNumber,
  decodedSubject,
  MailParseError,
  parseMail,
  singleFromAddress,
  unfoldedValue,
} from "../../src/email/mime.ts";

const enc = (s: string) => new TextEncoder().encode(s);
const mail = (s: string) => parseMail(enc(s));
const NUM = "ABCD-1234-EFGH";

describe("mail parsing", () => {
  test("splits headers and body and keeps folded headers whole", () => {
    const m = mail("From: a@example.jp\r\nSubject: a\r\n b\r\n\r\nhello");
    expect(m.headers).toHaveLength(2);
    expect(m.headers[1]!.raw).toBe("Subject: a\r\n b");
    expect(m.headers[1]!.lowerName).toBe("subject");
    expect(unfoldedValue(m.headers[1]!)).toBe("a b");
    expect(new TextDecoder().decode(m.body)).toBe("hello");
  });

  test("accepts LF-only line endings", () => {
    const m = mail("From: a@example.jp\nSubject: a\n b\n\nhello\nworld");
    expect(m.headers[1]!.raw).toBe("Subject: a\r\n b");
    expect(new TextDecoder().decode(m.body)).toBe("hello\r\nworld");
  });

  test("rejects a mail without a blank line", () => {
    expect(() => mail("From: a@example.jp\r\nSubject: x\r\n")).toThrow(MailParseError);
    expect(() => mail("From: a@example.jp\r\n\r\nx\0")).toThrow(MailParseError);
  });

  test("returns the single From address in lower case", () => {
    const m = mail('From: "Yamada" <Taro@Example.JP>\r\n\r\nx');
    expect(singleFromAddress(m)).toBe("taro@example.jp");
    expect(singleFromAddress(mail("From:  Taro@Example.JP \r\n\r\nx"))).toBe("taro@example.jp");
  });

  test("rejects two From headers", () => {
    expect(singleFromAddress(mail("From: a@example.jp\r\nFrom: b@example.jp\r\n\r\nx"))).toBeNull();
  });

  test("rejects two mailboxes in one From", () => {
    expect(singleFromAddress(mail("From: a@example.jp, b@example.jp\r\n\r\nx"))).toBeNull();
    expect(singleFromAddress(mail('From: "a, b" <a@example.jp>\r\n\r\nx'))).toBe("a@example.jp");
  });

  test("finds the number across a quoted-printable soft line break", () => {
    const m = mail(
      "From: a@example.jp\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nコード ABCD-12=\r\n34-EFGH です".replace(
        "コード",
        "=E3=82=B3=E3=83=BC=E3=83=89",
      ),
    );
    expect(containsConfirmationNumber(m, NUM, { includeSubject: false })).toBe(true);
  });

  test("finds the number in a base64 HTML-only part", () => {
    const html = "<p>ABCD<span>-</span>12<span>34</span>-EFGH</p>";
    const b64 = Buffer.from(html).toString("base64");
    const m = mail(
      `From: a@example.jp\r\nContent-Type: multipart/alternative; boundary="b1"\r\n\r\n--b1\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${b64}\r\n--b1--\r\n`,
    );
    expect(containsConfirmationNumber(m, NUM, { includeSubject: false })).toBe(true);
  });

  test("finds the number with full-width hyphens", () => {
    const m = mail(
      "From: a@example.jp\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nABCD－1234ーEFGH",
    );
    expect(containsConfirmationNumber(m, NUM, { includeSubject: false })).toBe(true);
  });

  test("ignores the subject unless asked", () => {
    const subj = Buffer.from(`確認 ${NUM}`).toString("base64");
    const m = mail(`From: a@example.jp\r\nSubject: =?UTF-8?B?${subj}?=\r\n\r\nnothing here`);
    expect(containsConfirmationNumber(m, NUM, { includeSubject: false })).toBe(false);
    expect(containsConfirmationNumber(m, NUM, { includeSubject: true })).toBe(true);
  });

  test("does not match a different number", () => {
    const m = mail("From: a@example.jp\r\n\r\nABCD-1234-EFGI");
    expect(containsConfirmationNumber(m, NUM, { includeSubject: true })).toBe(false);
  });

  test("rejects a quoted local part and keeps a quoted display name", () => {
    expect(singleFromAddress(mail('From: "a b"@example.jp\r\n\r\nx'))).toBeNull();
    expect(singleFromAddress(mail('From: <"a b"@example.jp>\r\n\r\nx'))).toBeNull();
    for (const v of ['"a".b@example.jp', '"x"y@example.jp', '<"x"y@example.jp>'])
      expect(singleFromAddress(mail(`From: ${v}\r\n\r\nx`))).toBeNull();
    expect(singleFromAddress(mail('From: "Yamada, Taro" <taro@example.jp>\r\n\r\nx'))).toBe("taro@example.jp");
  });

  // levels: number of nested multipart containers around the text part
  const nested = (levels: number): string => {
    const name = (i: number) => (i === 0 ? "b1" : `b1_${i + 1}`);
    let body = `Content-Type: text/plain; charset=utf-8\r\n\r\n${NUM}\r\n`;
    for (let i = levels - 1; i >= 0; i--) {
      body = `Content-Type: multipart/mixed; boundary="${name(i)}"\r\n\r\n--${name(i)}\r\n${body}\r\n--${name(i)}--\r\n`;
    }
    return `From: a@example.jp\r\n${body}`;
  };

  test("descends nested multipart with prefix-sharing boundaries up to 5 levels", () => {
    expect(containsConfirmationNumber(mail(nested(2)), NUM, { includeSubject: false })).toBe(true);
    expect(containsConfirmationNumber(mail(nested(5)), NUM, { includeSubject: false })).toBe(true);
  });

  test("skips multipart nested 6 levels deep", () => {
    expect(containsConfirmationNumber(mail(nested(6)), NUM, { includeSubject: false })).toBe(false);
  });

  test("refuses nested comments and quoted pairs around the address", () => {
    // under RFC 5322 the address in each is attacker@example.jp
    expect(singleFromAddress(mail("From: (a <victim@example.jp> (b) c) attacker@example.jp\r\n\r\nx"))).toBeNull();
    expect(singleFromAddress(mail("From: (a (b) <victim@example.jp>) attacker@example.jp\r\n\r\nx"))).toBeNull();
    expect(singleFromAddress(mail("From: (a \\) <victim@example.jp>) attacker@example.jp\r\n\r\nx"))).toBeNull();
    expect(singleFromAddress(mail("From: x@example.jp (comment)\r\n\r\nx"))).toBe("x@example.jp");
  });

  const subjectOf = (head: string) => decodedSubject(mail(`From: a@example.jp\r\n${head}\r\nx`));
  const KAKUNIN = "メールアドレスの確認";

  test("decodes the single Subject", () => {
    expect(subjectOf("Subject:  hello \r\n")).toBe("hello");
    expect(subjectOf("")).toBeNull();
    expect(subjectOf("Subject: hello\r\nSubject: hello\r\n")).toBeNull();
  });

  test("joins adjacent encoded-words in the Subject", () => {
    // "確認" in UTF-8 split inside its first character, folded, with the charset in another case
    expect(subjectOf("Subject: x =?UTF-8?B?56K66A==?=\r\n =?utf-8?Q?=AA=8D?= y\r\n")).toBe("x 確認 y");
    expect(subjectOf("Subject: =?UTF-8?Q?a_b?= =?UTF-8?Q?c?=\r\n")).toBe("a bc");
  });

  test("decodes Japanese charsets in the Subject", () => {
    expect(subjectOf("Subject: =?ISO-2022-JP?B?GyRCJWEhPCVrJSIlSSVsJTkkTjNORycbKEI=?=\r\n")).toBe(KAKUNIN);
    expect(subjectOf("Subject: =?Shift_JIS?B?g4GBW4OLg0GDaIOMg1iCzIptlEY=?=\r\n")).toBe(KAKUNIN);
    expect(subjectOf("Subject: =?windows-31j?Q?=83=81=81=5B=83=8B=83=41=83=68=83=8C=83=58=82=CC=8A=6D=94=46?=\r\n")).toBe(KAKUNIN);
    expect(subjectOf("Subject: =?cp932?B?g4GBW4OLg0GDaIOMg1iCzIptlEY=?=\r\n")).toBe(KAKUNIN);
    expect(subjectOf("Subject: =?EUC-JP?B?peGhvKXrpaKlyaXspbmkzrPOx6c=?=\r\n")).toBe(KAKUNIN);
  });

  test("decodes a Subject split into self-contained ISO-2022-JP words", () => {
    // each word returns to ASCII (RFC 2047), so the joined bytes hold ESC ( B ESC $ B
    expect(subjectOf("Subject: =?ISO-2022-JP?B?GyRCJWEhPCVrJSIlSSVsJTkbKEI=?=\r\n =?ISO-2022-JP?B?GyRCJE4zTkcnGyhC?=\r\n")).toBe(
      KAKUNIN,
    );
  });

  test("decodes a raw UTF-8 Subject", () => {
    expect(subjectOf(`Subject: ${KAKUNIN}\r\n`)).toBe(KAKUNIN);
  });

  test("decodes the charset labels utf8 and UTF-8*ja", () => {
    expect(subjectOf("Subject: =?utf8?B?44Oh44O844Or44Ki44OJ44Os44K544Gu56K66KqN?=\r\n")).toBe(KAKUNIN);
    expect(subjectOf("Subject: =?UTF-8*ja?B?44Oh44O844Or44Ki44OJ44Os44K544Gu56K66KqN?=\r\n")).toBe(KAKUNIN);
  });

  test("stays fast on unclosed comments, quoted strings and tags", () => {
    const started = performance.now();
    expect(singleFromAddress(mail(`From: ${"(".repeat(60_000)} a@example.jp\r\n\r\nx`))).toBeNull();
    expect(singleFromAddress(mail(`From: ${'"\\'.repeat(30_000)} a@example.jp\r\n\r\nx`))).toBeNull();
    const html = `From: a@example.jp\r\nContent-Type: text/html\r\n\r\n${"<".repeat(250_000)}${NUM}`;
    expect(containsConfirmationNumber(mail(html), NUM, { includeSubject: false })).toBe(true);
    expect(performance.now() - started).toBeLessThan(500);
  });
});
