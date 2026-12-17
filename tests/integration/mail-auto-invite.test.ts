import { describe, expect, test } from "bun:test";
import { issueSignatureInvite } from "../../src/auth/invitations.ts";
import type { OutgoingMail, SendOutcome } from "../../src/mail/sender.ts";
import { createSigningIntentChallenge, confirmSigningIntent } from "../../src/contracts/workflow.ts";
import { addFrozenContract, callApi, confirmIntentWithPasskey, pqConsentSignatureB64, TEST_ORIGIN, TEST_RP_ID, createFrozenContract, createTestEnv, enableMailForTest, registerSignerPasskey } from "../helpers/app-fixture.ts";

const PARTIES = [
  { displayName: "相手 一郎", organizationName: "相手株式会社", email: "one@example.com" },
  { displayName: "相手 二郎", organizationName: "相手株式会社", email: "two@example.com" },
  { displayName: "相手 三郎", organizationName: "相手株式会社", email: "three@example.com" },
];
const OK: SendOutcome = { ok: true, messageId: "<m@example.jp>" };
const tokenOf = (m: OutgoingMail) => m.text.match(/\/sign\/([A-Za-z0-9_-]{43})/)![1]!;

async function setup(opts: { enabled?: boolean; sender?: (m: OutgoingMail) => Promise<SendOutcome> } = {}) {
  const sent: OutgoingMail[] = [];
  const env = await createTestEnv("mail-auto-invite", {
    mailSender: opts.sender ?? (async (m) => (sent.push(m), OK)),
  });
  if (opts.enabled !== false) enableMailForTest(env);
  const base = await createFrozenContract(env, { parties: PARTIES.slice(0, 1) });
  const fc = await addFrozenContract(env, { tenantId: base.tenantId, ownerUserId: base.ownerUserId, parties: PARTIES, uninvited: [1, 2] });
  const consent = async (token: string) => confirmIntentWithPasskey(env, token, await registerSignerPasskey(env, token));
  return { env, fc, sent, consent };
}

describe("mail after consent", () => {
  test("the first consent mails every uninvited signer once", async () => {
    const { env, fc, sent, consent } = await setup();
    try {
      await consent(fc.signers[0]!.inviteToken);
      await env.mailNotifier.idle();
      expect(sent.map((m) => m.to)).toEqual(["two@example.com", "three@example.com"]);
      await consent(tokenOf(sent[0]!));
      await env.mailNotifier.idle();
      expect(sent).toHaveLength(2);
    } finally {
      env.close();
    }
  });

  test("does nothing while sending is off", async () => {
    const { env, fc, sent, consent } = await setup({ enabled: false });
    try {
      await consent(fc.signers[0]!.inviteToken);
      await env.mailNotifier.idle();
      expect(sent).toHaveLength(0);
    } finally {
      env.close();
    }
  });

  test("does not mail a signer whose link the issuer took", async () => {
    const { env, fc, sent, consent } = await setup();
    try {
      issueSignatureInvite(env.db, { contractSignerId: fc.signers[1]!.contractSignerId });
      await consent(fc.signers[0]!.inviteToken);
      await env.mailNotifier.idle();
      expect(sent.map((m) => m.to)).toEqual(["three@example.com"]);
    } finally {
      env.close();
    }
  });

  test("a failing relay does not fail the consent", async () => {
    const { env, fc, consent } = await setup({
      sender: async () => {
        throw new Error("relay down");
      },
    });
    try {
      const r = await consent(fc.signers[0]!.inviteToken);
      expect(r.confirmed.intentId).toBeTruthy();
      await env.mailNotifier.idle();
      const rows = env.db.query("SELECT status FROM mail_deliveries").all() as Array<{ status: string }>;
      expect(rows.length).toBe(2);
      expect(rows.every((x) => x.status === "failed")).toBe(true);
    } finally {
      env.close();
    }
  });

  test("a relay that never answers does not hold the consent", async () => {
    const { env, fc, consent } = await setup({ sender: () => new Promise<SendOutcome>(() => {}) });
    try {
      const r = await Promise.race([consent(fc.signers[0]!.inviteToken), Bun.sleep(5000).then(() => "timeout" as const)]);
      expect(r).not.toBe("timeout");
    } finally {
      env.close();
    }
  });

  test("skips a signer without an address", async () => {
    const { env, fc, sent, consent } = await setup();
    try {
      // The intent needs every address, so the address goes missing between the challenge and the consent.
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      env.db.query("UPDATE signer_identities SET email_normalized = NULL WHERE id = (SELECT signer_identity_id FROM contract_signers WHERE id = ?1)").run(fc.signers[2]!.contractSignerId);
      await confirmSigningIntent(env.deps, {
        inviteToken: token,
        intentId: intent.intentId,
        webauthnChallengeId: intent.webauthn!.challengeId,
        webauthnResponse: await auth.authenticate(intent.webauthn!.options.challenge, TEST_ORIGIN, TEST_RP_ID),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth, intent.canonicalIntentHash),
      });
      await env.mailNotifier.idle();
      expect(sent.map((m) => m.to)).toEqual(["two@example.com"]);
    } finally {
      env.close();
    }
  });

  test("overlapping runs mail each uninvited signer once and every link works", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const sent: OutgoingMail[] = [];
    const { env, fc, consent } = await setup({
      sender: async (m) => {
        sent.push(m);
        if (sent.length === 1) await gate;
        return OK;
      },
    });
    try {
      await consent(fc.signers[0]!.inviteToken); // auto run: signer 2's mail is held open
      expect(sent).toHaveLength(1);
      // Bulk run overlaps: signer 2 already has an invite row, so it takes signer 3.
      await env.mailNotifier.inviteUninvited(fc.contractId, { tenantId: fc.tenantId, userId: fc.ownerUserId, role: "owner" });
      release();
      await env.mailNotifier.idle();
      expect(sent.map((m) => m.to).sort()).toEqual(["three@example.com", "two@example.com"]);
      for (const m of sent) expect((await callApi(env.app, `/sign/${tokenOf(m)}`, {})).status).toBe(200);
    } finally {
      env.close();
    }
  });
});
