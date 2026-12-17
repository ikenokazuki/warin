import { describe, expect, test } from "bun:test";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import { MailResendLimitError } from "../../src/mail/notifier.ts";
import type { OutgoingMail, SendOutcome } from "../../src/mail/sender.ts";
import { addFrozenContract, callApi, createFrozenContract, createTestEnv, enableMailForTest, sessionFor } from "../helpers/app-fixture.ts";

const PARTIES = [
  { displayName: "相手 一郎", organizationName: "相手株式会社", email: "one@example.com" },
  { displayName: "相手 二郎", organizationName: "相手株式会社", email: "two@example.com" },
  { displayName: "相手 三郎", organizationName: "相手株式会社", email: "three@example.com" },
];
const OK: SendOutcome = { ok: true, messageId: "<m@example.jp>" };

async function setup(opts: { outcome?: SendOutcome; enabled?: boolean; uninvited?: number[]; parties?: typeof PARTIES } = {}) {
  const sent: OutgoingMail[] = [];
  const env = await createTestEnv("mail-invites", {
    mailSender: async (m) => {
      sent.push(m);
      return opts.outcome ?? OK;
    },
  });
  if (opts.enabled !== false) enableMailForTest(env);
  const fc = await createFrozenContract(env, { parties: opts.parties ?? PARTIES.slice(0, 1) });
  const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
  let fcx = fc;
  if (opts.uninvited) {
    fcx = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: opts.parties ?? PARTIES, uninvited: opts.uninvited });
  }
  const invite = (channel: string, signerIdx = 0) =>
    callApi(env.app, `/contracts/${fcx.contractId}/invites`, { session, body: { contractSignerId: fcx.signers[signerIdx]!.contractSignerId, deliveryChannel: channel } });
  const detail = async () => (await (await callApi(env.app, `/contracts/${fcx.contractId}`, { session })).json()) as {
    mailSending: { enabled: boolean };
    signers: Array<{ invite: { channel: string | null; expiresAt: string | null; lastMail: { status: string; response: string | null } | null } }>;
  };
  return { env, fc: fcx, session, sent, invite, detail };
}
const tokenOf = (m: OutgoingMail) => m.text.match(/\/sign\/([A-Za-z0-9_-]{43})/)![1]!;

describe("mail invites", () => {
  test("sends the invite by mail without showing the link", async () => {
    const { env, sent, invite, detail, session } = await setup();
    try {
      const res = await invite("email");
      expect(res.status).toBe(201);
      const text = await res.text();
      expect(text).not.toContain("/sign/");
      expect(text).not.toMatch(/[A-Za-z0-9_-]{43}/);
      expect(sent).toHaveLength(1);
      expect(sent[0]!.to).toBe("one@example.com");
      expect(sent[0]!.subject).toBe("【署名のお願い】業務委託契約");
      expect((await callApi(env.app, `/sign/${tokenOf(sent[0]!)}`, {})).status).toBe(200);
      const d = await detail();
      expect(d.signers[0]!.invite.channel).toBe("email");
      expect(d.signers[0]!.invite.lastMail?.status).toBe("sent");
      expect(session).toBeDefined();
    } finally {
      env.close();
    }
  });

  test("refuses mail invites while sending is off", async () => {
    const { env, invite } = await setup({ enabled: false });
    try {
      const res = await invite("email");
      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe("MAIL_SENDING_DISABLED");
    } finally {
      env.close();
    }
  });

  test("a mail invite needs the signer's address", async () => {
    const { env, invite } = await setup();
    try {
      env.db.query("UPDATE signer_identities SET email_normalized = NULL").run();
      const res = await invite("email");
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("SIGNER_EMAIL_REQUIRED");
    } finally {
      env.close();
    }
  });

  test("showing the link after mailing it stops the mailed link", async () => {
    const { env, sent, invite, detail } = await setup();
    try {
      await invite("email");
      expect((await invite("link")).status).toBe(201);
      const res = await callApi(env.app, `/sign/${tokenOf(sent[0]!)}`, {});
      expect(((await res.json()) as { error: string }).error).toBe("INVITE_REVOKED");
      expect((await detail()).signers[0]!.invite.channel).toBe("link");
    } finally {
      env.close();
    }
  });

  test("shows the expiry of the current invite and no mail result after the link was shown", async () => {
    const { env, invite, detail } = await setup();
    try {
      await invite("email");
      const past = "2020-01-01T00:00:00.000Z";
      env.db.query("UPDATE signature_invites SET expires_at = ?1").run(past);
      const d = (await detail()).signers[0]!.invite;
      expect(d.expiresAt).toBe(past);
      expect(d.lastMail?.status).toBe("sent");
      await invite("link");
      const after = (await detail()).signers[0]!.invite;
      expect(after.channel).toBe("link");
      expect(after.lastMail).toBeNull();
      expect(after.expiresAt).not.toBe(past);
    } finally {
      env.close();
    }
  });

  test("limits resending to ten a day per signer", async () => {
    const { env, fc, invite } = await setup();
    try {
      for (let i = 0; i < 10; i++) {
        await env.mailNotifier.sendInvite({
          contractId: fc.contractId,
          contractSignerId: fc.signers[0]!.contractSignerId,
          actor: { tenantId: fc.tenantId, userId: fc.ownerUserId, role: "owner" },
          limit: true,
          now: new Date(Date.now() - (11 - i) * 61_000),
        });
      }
      const res = await invite("email");
      expect(res.status).toBe(429);
      expect(((await res.json()) as { error: string }).error).toBe("MAIL_RESEND_LIMIT");
    } finally {
      env.close();
    }
  });

  test("limits resending to once a minute", async () => {
    const { env, invite } = await setup();
    try {
      expect((await invite("email")).status).toBe(201);
      const res = await invite("email");
      expect(res.status).toBe(429);
      expect(((await res.json()) as { error: string }).error).toBe("MAIL_RESEND_LIMIT");
    } finally {
      env.close();
    }
  });

  test("allows a resend after an unknown result", async () => {
    const { env, fc, invite } = await setup();
    try {
      await invite("email");
      env.db.query("UPDATE mail_deliveries SET status = 'unknown'").run();
      const again = (ms: number) =>
        env.mailNotifier.sendInvite({
          contractId: fc.contractId,
          contractSignerId: fc.signers[0]!.contractSignerId,
          actor: { tenantId: fc.tenantId, userId: fc.ownerUserId, role: "owner" },
          limit: true,
          now: new Date(Date.now() + ms),
        });
      await expect(again(30_000)).rejects.toBeInstanceOf(MailResendLimitError);
      expect((await again(61_000)).outcome.ok).toBe(true);
    } finally {
      env.close();
    }
  });

  test("refuses closed contracts, signed signers, unknown contracts and disabled sending", async () => {
    const { env, fc, invite, session } = await setup();
    try {
      const err = async (res: Response) => ((await res.json()) as { error: string }).error;
      env.db.query("UPDATE contract_signers SET signer_status = 'SIGNED'").run();
      expect(await err(await invite("email"))).toBe("SIGNER_ALREADY_SIGNED");
      env.db.query("UPDATE contract_signers SET signer_status = 'DECLINED'").run();
      expect(await err(await invite("email"))).toBe("SIGNER_NOT_PENDING");
      env.db.query("UPDATE contracts SET status = 'SUPERSEDED'").run();
      expect(await err(await invite("email"))).toBe("CONTRACT_NOT_OPEN");
      env.db.query("UPDATE contracts SET status = 'CANCELLED'").run();
      const res = await invite("email");
      expect(res.status).toBe(409);
      expect(await err(res)).toBe("CONTRACT_NOT_OPEN");
      const bulk = (id: string) => callApi(env.app, `/contracts/${id}/invites/email-uninvited`, { session, method: "POST" });
      expect((await bulk("no-such-contract")).status).toBe(404);
      expect(await err(await bulk(fc.contractId))).toBe("CONTRACT_NOT_OPEN");
      env.db.query("UPDATE mail_send_settings SET enabled = 0").run();
      const off = await bulk(fc.contractId);
      expect(off.status).toBe(409);
      expect(await err(off)).toBe("MAIL_SENDING_DISABLED");
    } finally {
      env.close();
    }
  });

  test("records a failed send and shows it", async () => {
    const { env, invite, detail } = await setup({ outcome: { ok: false, command: "RCPT TO", response: "550 5.1.1 no such user", retryable: false } });
    try {
      const res = await invite("email");
      expect(res.status).toBe(201);
      expect(((await res.json()) as { delivery: { ok: boolean } }).delivery.ok).toBe(false);
      const last = (await detail()).signers[0]!.invite.lastMail!;
      expect(last.status).toBe("failed");
      expect(last.response).toContain("5.1.1");
      expect(env.db.query("SELECT 1 FROM audit_events WHERE event_type = 'MAIL_SEND_FAILED'").get()).not.toBeNull();
    } finally {
      env.close();
    }
  });

  test("sends to every uninvited signer", async () => {
    const { env, fc, sent, session } = await setup({ uninvited: [1, 2], parties: PARTIES });
    try {
      const res = await callApi(env.app, `/contracts/${fc.contractId}/invites/email-uninvited`, { session, method: "POST" });
      expect(res.status).toBe(201);
      const { results } = (await res.json()) as { results: Array<{ contractSignerId: string; ok: boolean }> };
      expect(results.map((x) => x.contractSignerId)).toEqual([fc.signers[1]!.contractSignerId, fc.signers[2]!.contractSignerId]);
      expect(sent.map((m) => m.to)).toEqual(["two@example.com", "three@example.com"]);
    } finally {
      env.close();
    }
  });

  test("keeps sign URLs and mail text out of the audit", async () => {
    const { env, sent, invite } = await setup();
    try {
      await invite("email");
      const rows = env.db.query("SELECT event_cbor FROM audit_events").all() as Array<{ event_cbor: Uint8Array }>;
      const all = JSON.stringify(rows.map((r) => decodeStrictCbor(r.event_cbor)));
      expect(all).not.toContain("/sign/");
      expect(all).not.toContain(tokenOf(sent[0]!));
    } finally {
      env.close();
    }
  });
});
