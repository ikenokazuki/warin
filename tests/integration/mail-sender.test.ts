import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { SmtpTransport } from "@upyo/smtp";
import { parseDkimKeyRecord, parseDkimSignature, verifyDkimSignature } from "../../src/email/dkim.ts";
import { decodedSubject, parseMail } from "../../src/email/mime.ts";
import {
  createSmtpSender,
  DKIM_HEADER_FIELDS,
  outcomeOf,
  upyoMessageOf,
  upyoTransportOptions,
  type OutgoingMail,
  type SmtpSendConfig,
} from "../../src/mail/sender.ts";
import { startCaptureSmtp } from "../helpers/smtp-capture.ts";

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const cfg: SmtpSendConfig = {
  host: "127.0.0.1",
  port: 25,
  security: "starttls",
  username: null,
  password: null,
  fromAddress: "no-reply@confirm.example.jp",
  fromName: "株式会社サンプル",
  dkim: {
    domain: "confirm.example.jp",
    selector: "warin20261217",
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  },
};
const baseMail: OutgoingMail = {
  to: "taro@example.com",
  replyTo: "issuer@example.co.jp",
  subject: "【締結完了のお知らせ】業務委託契約書（2026年度）",
  text: "■ 契約名: 業務委託契約書\n" + "長い行".repeat(60) + "\n.先頭が点の行\n",
  attachments: [
    { filename: "契約書.pdf", contentType: "application/pdf", bytes: new Uint8Array(300_000).map((_, i) => (i * 31) & 255) },
  ],
};

// The capture relay is plaintext, so override the TLS settings of the real options.
async function sendPlain(c: SmtpSendConfig, mail: OutgoingMail, cap: { port: number }) {
  const t = new SmtpTransport({ ...upyoTransportOptions(c), host: "127.0.0.1", port: cap.port, secure: false, requireTls: false });
  try {
    return await t.send(upyoMessageOf(c, mail));
  } finally {
    await t.closeAllConnections();
  }
}

describe("mail sender", () => {
  test("signs a Japanese mail with an attachment that Warin's DKIM verifier accepts", async () => {
    const cap = startCaptureSmtp();
    try {
      const r = await sendPlain(cfg, baseMail, cap);
      expect(r.successful).toBe(true);
      expect(cap.messages.length).toBe(1);
      const mail = parseMail(cap.messages[0]!);
      const sig = parseDkimSignature(mail.headers.find((h) => h.lowerName === "dkim-signature")!)!;
      const key = parseDkimKeyRecord(`v=DKIM1; k=rsa; p=${publicKey.export({ type: "spki", format: "der" }).toString("base64")}`)!;
      expect(await verifyDkimSignature(mail, sig, key)).toBe(true);
      expect(sig.d).toBe("confirm.example.jp");
      expect(sig.s).toBe("warin20261217");
      expect(sig.h.join(":")).toBe(DKIM_HEADER_FIELDS.join(":"));
      expect(decodedSubject(mail)).toBe(baseMail.subject);
      expect(mail.headers.find((h) => h.lowerName === "auto-submitted")!.raw).toContain("auto-generated");
    } finally {
      cap.stop();
    }
  });

  test("sends line breaks as CRLF and keeps them when decoded", async () => {
    const cap = startCaptureSmtp();
    try {
      await sendPlain(cfg, { ...baseMail, attachments: [], text: "一行目\n二行目\n三行目" }, cap);
      const raw = new TextDecoder().decode(cap.messages[0]!);
      expect(raw).not.toContain("=0A");
      expect(raw).not.toContain("=0D");
      const body = raw.slice(raw.indexOf("\r\n\r\n") + 4);
      const decoded = body.replace(/=\r\n/g, "").replace(/=([0-9A-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
      expect(new TextDecoder().decode(Uint8Array.from(decoded, (c) => c.charCodeAt(0)))).toContain("一行目\r\n二行目\r\n三行目");
    } finally {
      cap.stop();
    }
  });

  test("announces itself with the mail domain in EHLO", () => {
    expect(upyoTransportOptions(cfg).localName).toBe("confirm.example.jp");
  });

  test("does not sign the same header twice", async () => {
    const cap = startCaptureSmtp();
    try {
      await sendPlain(cfg, baseMail, cap);
      const mail = parseMail(cap.messages[0]!);
      const sig = parseDkimSignature(mail.headers.find((h) => h.lowerName === "dkim-signature")!)!;
      expect(new Set(sig.h).size).toBe(sig.h.length);
    } finally {
      cap.stop();
    }
  });

  test("refuses to send when the relay does not offer STARTTLS", async () => {
    const cap = startCaptureSmtp();
    try {
      const out = await createSmtpSender({ ...cfg, host: "127.0.0.1", port: cap.port, security: "starttls" })(baseMail);
      expect(out.ok).toBe(false);
      expect(cap.messages.length).toBe(0);
    } finally {
      cap.stop();
    }
  });

  test("turns a relay rejection into command and response", async () => {
    const cap = startCaptureSmtp({ rcptReply: "550 5.1.1 no such user" });
    try {
      const out = outcomeOf(await sendPlain(cfg, baseMail, cap));
      expect(out).toMatchObject({ ok: false, command: "RCPT TO", retryable: false });
      expect(out.ok === false && out.response).toContain("5.1.1");
    } finally {
      cap.stop();
    }
  });

  test("strips line breaks from the sender name", async () => {
    const cap = startCaptureSmtp();
    try {
      await sendPlain({ ...cfg, fromName: "株式会社\r\nBcc: x@example.com" }, baseMail, cap);
      const mail = parseMail(cap.messages[0]!);
      expect(mail.headers.some((h) => h.lowerName === "bcc")).toBe(false);
      const from = mail.headers.filter((h) => h.lowerName === "from");
      expect(from.length).toBe(1);
      expect(from[0]!.raw.replace(/\r\n[ \t]+/g, " ")).not.toContain("\n");
    } finally {
      cap.stop();
    }
  });

  test("keeps a subject with line breaks in one header", async () => {
    const cap = startCaptureSmtp();
    try {
      await sendPlain(cfg, { ...baseMail, subject: "契約\r\nBcc: x@example.com" }, cap);
      const mail = parseMail(cap.messages[0]!);
      expect(mail.headers.some((h) => h.lowerName === "bcc")).toBe(false);
    } finally {
      cap.stop();
    }
  });
});
