// Outgoing mail: one DKIM-signed SMTP message per call, through upyo. No queue, no DB.
import { createMessage, type Message, type Receipt } from "@upyo/core";
import { SmtpTransport, type SmtpConfig } from "@upyo/smtp";

export type MailSecurity = "starttls" | "tls";
export interface SmtpSendConfig {
  host: string;
  port: number;
  security: MailSecurity;
  username: string | null;
  password: string | null;
  fromAddress: string;
  fromName: string;
  dkim: { domain: string; selector: string; privateKeyPem: string };
}
export interface MailAttachment {
  filename: string;
  contentType: string;
  bytes: Uint8Array;
}
export interface OutgoingMail {
  to: string;
  replyTo: string | null;
  subject: string;
  text: string;
  attachments: MailAttachment[];
}
export type SendOutcome =
  | { ok: true; messageId: string }
  | { ok: false; command: string | null; response: string; retryable: boolean };
export type MailSender = (mail: OutgoingMail) => Promise<SendOutcome>;
export type MailSenderFactory = (cfg: SmtpSendConfig) => MailSender;

// Each name once: upyo keeps headers in a Map, so a repeated name would sign one header twice.
export const DKIM_HEADER_FIELDS = [
  "from", "to", "subject", "date", "message-id", "reply-to", "mime-version", "content-type", "auto-submitted",
] as const;

export function sanitizeDisplayName(s: string): string {
  return s.replace(/[\u0000-\u001f\u007f]/g, "").trim().slice(0, 64);
}

export function upyoTransportOptions(cfg: SmtpSendConfig): SmtpConfig {
  return {
    host: cfg.host,
    port: cfg.port,
    secure: cfg.security === "tls",
    requireTls: cfg.security === "starttls",
    pool: false,
    localName: cfg.fromAddress.split("@").pop() ?? "localhost",
    ...(cfg.username ? { auth: { user: cfg.username, pass: cfg.password ?? "" } } : {}),
    dkim: {
      signatures: [
        {
          signingDomain: cfg.dkim.domain,
          selector: cfg.dkim.selector,
          privateKey: cfg.dkim.privateKeyPem,
          headerFields: [...DKIM_HEADER_FIELDS],
        },
      ],
    },
  };
}

export function upyoMessageOf(cfg: SmtpSendConfig, mail: OutgoingMail): Message {
  return createMessage({
    from: { name: sanitizeDisplayName(cfg.fromName), address: cfg.fromAddress as `${string}@${string}` },
    to: mail.to,
    ...(mail.replyTo ? { replyTo: mail.replyTo } : {}),
    subject: mail.subject,
    content: { text: mail.text.replace(/\r?\n/g, "\r\n") },
    attachments: mail.attachments.map((a) => new File([a.bytes as BlobPart], a.filename, { type: a.contentType })),
    headers: { "Auto-Submitted": "auto-generated" },
  });
}

export function outcomeOf(receipt: Receipt): SendOutcome {
  if (receipt.successful) return { ok: true, messageId: receipt.messageId };
  const e = receipt.errors?.[0];
  const d = (e?.providerDetails ?? {}) as { command?: unknown; response?: unknown };
  return {
    ok: false,
    command: typeof d.command === "string" ? d.command : null,
    response: typeof d.response === "string" ? d.response : (receipt.errorMessages[0] ?? "unknown error"),
    retryable: e?.retryable ?? false,
  };
}

export const createSmtpSender: MailSenderFactory = (cfg) => async (mail) => {
  const transport = new SmtpTransport(upyoTransportOptions(cfg));
  try {
    return outcomeOf(await transport.send(upyoMessageOf(cfg, mail)));
  } catch (e) {
    return { ok: false, command: null, response: e instanceof Error ? e.message : String(e), retryable: true };
  } finally {
    await transport.closeAllConnections().catch(() => {});
  }
};
