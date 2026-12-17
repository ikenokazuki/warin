import { describe, expect, test } from "bun:test";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { latestCompletionCertificatePdf, latestFinalPdf, sealedEvidenceZip } from "../../src/contracts/downloads.ts";
import type { OutgoingMail, SendOutcome } from "../../src/mail/sender.ts";
import { markStaleSending } from "../../src/mail/deliveries.ts";
import { setAttachmentsEnabled } from "../../src/mail/settings.ts";
import { callApi, createFrozenContract, createTestEnv, enableMailForTest, sessionFor, signAllParties } from "../helpers/app-fixture.ts";

const PARTIES = [
  { displayName: "相手 一郎", organizationName: "相手株式会社", email: "one@example.com" },
  { displayName: "相手 二郎", organizationName: "相手株式会社", email: "two@example.com" },
];
const OK: SendOutcome = { ok: true, messageId: "<m@example.jp>" };
const FAIL: SendOutcome = { ok: false, command: "RCPT TO", response: "550 no", retryable: false };

async function setup(opts: { attachments?: boolean; maxBytes?: number; parties?: typeof PARTIES; failFor?: Set<string> } = {}) {
  const sent: OutgoingMail[] = [];
  const failFor = opts.failFor ?? new Set<string>();
  const env = await createTestEnv("mail-completion", {
    mailSender: async (m) => {
      sent.push(m);
      return failFor.has(m.to) ? FAIL : OK;
    },
    ...(opts.maxBytes ? { mailMaxMessageBytes: opts.maxBytes } : {}),
  });
  enableMailForTest(env, { attachments: opts.attachments ?? false });
  const fc = await createFrozenContract(env, { parties: opts.parties ?? PARTIES });
  const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
  const done = async () => {
    await signAllParties(env, fc);
    await env.mailNotifier.idle();
  };
  const kind = (subject: string) => sent.filter((m) => m.subject.startsWith(subject));
  return { env, fc, session, sent, failFor, done, completion: () => kind("【締結完了のお知らせ】"), evidence: () => kind("【証拠パッケージ】") };
}
const sha = (b: Uint8Array) => sha256Hex(b);

describe("completion mail", () => {
  test("sends hashes and the dashboard link without attachments by default", async () => {
    const { env, fc, done, sent, completion, evidence } = await setup();
    try {
      await done();
      expect(sent.map((m) => m.to).sort()).toEqual(["one@example.com", "owner@example.jp", "two@example.com"]);
      expect(completion()).toHaveLength(3);
      expect(evidence()).toHaveLength(0);
      const zip = sealedEvidenceZip(env.deps, fc.contractId)!;
      for (const m of sent) {
        expect(m.attachments).toHaveLength(0);
        expect(m.text).toContain(zip.sha256);
        expect(m.text).toContain("http://127.0.0.1/signer");
        expect(m.replyTo).toBe("owner@example.jp");
      }
    } finally {
      env.close();
    }
  });

  test("attaches the PDF and certificate and sends the ZIP separately when allowed", async () => {
    const { env, fc, done, completion, evidence } = await setup({ attachments: true });
    try {
      await done();
      expect(completion()).toHaveLength(3);
      expect(evidence()).toHaveLength(3);
      const pdf = latestFinalPdf(env.deps, fc.contractId)!;
      const cert = latestCompletionCertificatePdf(env.deps, fc.contractId)!;
      const zip = sealedEvidenceZip(env.deps, fc.contractId)!;
      for (const m of completion()) {
        expect(m.attachments.map((a) => a.filename)).toEqual(["合意締結証明書.pdf", pdf.filename]);
        expect(m.attachments.map((a) => sha(a.bytes))).toEqual([cert.sha256, pdf.sha256]);
      }
      for (const m of evidence()) {
        expect(m.attachments.map((a) => a.filename)).toEqual([zip.filename]);
        expect(sha(m.attachments[0]!.bytes)).toBe(zip.sha256);
      }
    } finally {
      env.close();
    }
  });

  test("leaves out what does not fit", async () => {
    const { env, done, completion, evidence } = await setup({ attachments: true, maxBytes: 60_000 });
    try {
      await done();
      for (const m of completion()) {
        // The certificate PDF carries its fonts (about 3 MB), so only the small final PDF fits.
        expect(m.attachments.map((a) => a.filename)).toEqual(["contract.pdf"]);
        expect(m.text).toContain("大きいため添付していないもの（合意締結証明書）");
      }
      for (const m of evidence()) {
        expect(m.attachments).toHaveLength(0);
        expect(m.text).toContain("http://127.0.0.1/signer");
      }
    } finally {
      env.close();
    }
  });

  test("mails the creator too when not a signer", async () => {
    const a = await setup();
    try {
      await a.done();
      expect(a.completion().map((m) => m.to)).toContain("owner@example.jp");
    } finally {
      a.env.close();
    }
    const b = await setup({ parties: [PARTIES[0]!, { ...PARTIES[1]!, email: "owner@example.jp" }] });
    try {
      await b.done();
      expect(b.completion().map((m) => m.to).sort()).toEqual(["one@example.com", "owner@example.jp"]);
    } finally {
      b.env.close();
    }
  });

  test("does not send twice when finalize is retried", async () => {
    const { env, fc, session, done, completion } = await setup();
    try {
      await done();
      for (let i = 0; i < 2; i++) {
        expect((await callApi(env.app, `/contracts/${fc.contractId}/finalize`, { method: "POST", session })).status).toBe(200);
      }
      await env.mailNotifier.idle();
      expect(completion()).toHaveLength(3);
    } finally {
      env.close();
    }
  });

  test("contractCompleted called again sends nothing, after success and after total failure", async () => {
    for (const failAll of [false, true]) {
      const { env, fc, done, sent, failFor } = await setup({ failFor: new Set(failAll ? ["one@example.com", "two@example.com", "owner@example.jp"] : []) });
      try {
        let reached = 0;
        const orig = env.mailNotifier.contractCompleted.bind(env.mailNotifier);
        env.mailNotifier.contractCompleted = (id) => { reached++; orig(id); };
        await done();
        const n = sent.length;
        expect(n).toBe(3);
        expect(reached).toBe(1);
        // The finalize retry path does reach contractCompleted; the delivery rows stop a second send.
        const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
        await callApi(env.app, `/contracts/${fc.contractId}/finalize`, { method: "POST", session });
        expect(reached).toBe(2);
        env.mailNotifier.contractCompleted(fc.contractId);
        env.mailNotifier.contractCompleted(fc.contractId);
        await env.mailNotifier.idle();
        expect(sent.length).toBe(n);
        expect(failFor.size > 0).toBe(failAll);
      } finally {
        env.close();
      }
    }
  });

  test("resends only to recipients whose mail failed", async () => {
    const { env, fc, session, done, completion, failFor } = await setup({ failFor: new Set(["two@example.com"]) });
    try {
      await done();
      const detail = async () => ((await (await callApi(env.app, `/contracts/${fc.contractId}`, { session })).json()) as { mailSending: { completionResendable: boolean } }).mailSending.completionResendable;
      expect(await detail()).toBe(true);
      // Inside the 60 s window
      expect((await callApi(env.app, `/contracts/${fc.contractId}/mail/completion`, { method: "POST", session })).status).toBe(429);
      env.db.query("UPDATE mail_deliveries SET created_at = '2020-01-01T00:00:00.000Z'").run();
      failFor.clear();
      const res = await callApi(env.app, `/contracts/${fc.contractId}/mail/completion`, { method: "POST", session });
      expect(res.status).toBe(200);
      expect(((await res.json()) as { results: Array<{ to: string; kind: string; ok: boolean }> }).results).toEqual([{ to: "two@example.com", kind: "completion", ok: true }]);
      expect(completion()).toHaveLength(4);
      expect(await detail()).toBe(false);
      env.db.query("UPDATE mail_deliveries SET created_at = '2020-01-01T00:00:00.000Z'").run();
      const again = await callApi(env.app, `/contracts/${fc.contractId}/mail/completion`, { method: "POST", session });
      expect(((await again.json()) as { results: unknown[] }).results).toEqual([]);
    } finally {
      env.close();
    }
  });

  test("completionResendable is false after a clean send and true after a failure, until resent", async () => {
    const { env, fc, session, done, failFor } = await setup({ failFor: new Set(["one@example.com"]) });
    try {
      await done();
      const flag = async () => ((await (await callApi(env.app, `/contracts/${fc.contractId}`, { session })).json()) as { mailSending: { completionResendable: boolean } }).mailSending.completionResendable;
      expect(await flag()).toBe(true);
      failFor.clear();
      env.db.query("UPDATE mail_deliveries SET created_at = '2020-01-01T00:00:00.000Z'").run();
      await callApi(env.app, `/contracts/${fc.contractId}/mail/completion`, { method: "POST", session });
      expect(await flag()).toBe(false);
    } finally {
      env.close();
    }
  });

  test("the one-per-minute resend limit counts the evidence mails too", async () => {
    const { env, fc, session, done } = await setup({ attachments: true });
    try {
      await done();
      env.db.query("UPDATE mail_deliveries SET created_at = '2020-01-01T00:00:00.000Z' WHERE kind = 'completion'").run();
      expect((await callApi(env.app, `/contracts/${fc.contractId}/mail/completion`, { method: "POST", session })).status).toBe(429);
    } finally {
      env.close();
    }
  });

  test("turning attachments on later does not make an old contract resendable", async () => {
    const { env, fc, session, done, sent } = await setup();
    try {
      await done();
      const before = sent.length;
      setAttachmentsEnabled(env.db, { enabled: true, consent: true }, new Date());
      env.db.query("UPDATE mail_deliveries SET created_at = '2020-01-01T00:00:00.000Z'").run();
      const detail = (await (await callApi(env.app, `/contracts/${fc.contractId}`, { session })).json()) as { mailSending: { completionResendable: boolean } };
      expect(detail.mailSending.completionResendable).toBe(false);
      const res = await callApi(env.app, `/contracts/${fc.contractId}/mail/completion`, { method: "POST", session });
      expect(((await res.json()) as { results: unknown[] }).results).toEqual([]);
      expect(sent.length).toBe(before);
    } finally {
      env.close();
    }
  });

  test("the last consent does not wait for a relay that never answers, and the rows end unknown after a restart", async () => {
    const env = await createTestEnv("mail-completion-hang", { mailSender: () => new Promise<SendOutcome>(() => {}) });
    try {
      enableMailForTest(env);
      const fc = await createFrozenContract(env, { parties: PARTIES });
      const r = await Promise.race([signAllParties(env, fc), Bun.sleep(5000).then(() => "timeout" as const)]);
      expect(r).not.toBe("timeout");
      const rows = () => env.db.query("SELECT status FROM mail_deliveries WHERE kind = 'completion'").all() as Array<{ status: string }>;
      expect(rows().length).toBe(3);
      expect(rows().every((x) => x.status === "sending")).toBe(true);
      markStaleSending(env.db, new Date());
      expect(rows().every((x) => x.status === "unknown")).toBe(true);
    } finally {
      env.close();
    }
  });

  test("the last consent succeeds when the relay throws, and the rows end failed", async () => {
    const env = await createTestEnv("mail-completion-throw", {
      mailSender: async () => {
        throw new Error("relay down");
      },
    });
    try {
      enableMailForTest(env);
      const fc = await createFrozenContract(env, { parties: PARTIES });
      await signAllParties(env, fc);
      await env.mailNotifier.idle();
      const rows = env.db.query("SELECT status FROM mail_deliveries WHERE kind = 'completion'").all() as Array<{ status: string }>;
      expect(rows.length).toBe(3);
      expect(rows.every((x) => x.status === "failed")).toBe(true);
    } finally {
      env.close();
    }
  });

  test("no completion mail rows while sending is off", async () => {
    const { env, fc, done, sent } = await setup();
    try {
      env.db.query("UPDATE mail_send_settings SET enabled = 0 WHERE id = 1").run();
      await done();
      expect(sent).toHaveLength(0);
      expect((env.db.query("SELECT COUNT(*) AS n FROM mail_deliveries WHERE contract_id = ?1").get(fc.contractId) as { n: number }).n).toBe(0);
    } finally {
      env.close();
    }
  });

  test("copy text asks to attach the ZIP", async () => {
    const { env, fc, session, done } = await setup();
    try {
      await done();
      const { message } = (await (await callApi(env.app, `/contracts/${fc.contractId}/completion-notice`, { session })).json()) as { message: string };
      expect(message).toContain("証拠パッケージ（ZIP）を添付します");
      expect(message).not.toContain("発行者が保管し");
    } finally {
      env.close();
    }
  });
});
