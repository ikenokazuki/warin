import { describe, expect, test } from "bun:test";
import { completeSignerSignature, createSigningIntentChallenge } from "../../src/contracts/workflow.ts";
import {
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  registerSignerPasskey,
} from "../helpers/app-fixture.ts";

const first = { displayName: "鈴木 一郎", organizationName: "株式会社テスト", email: "suzuki@example.jp" };
const second = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

describe("A signer who consented with a passkey can always finish", () => {
  test("a signer who confirmed before the prior signer can resume and complete later", async () => {
    const env = await createTestEnv("signer-resume");
    try {
      const fc = await createFrozenContract(env, { parties: [first, second] });
      const [s1, s2] = fc.signers as [(typeof fc.signers)[0], (typeof fc.signers)[0]];

      const auth2 = await registerSignerPasskey(env, s2.inviteToken);
      const intent2 = await confirmIntentWithPasskey(env, s2.inviteToken, auth2);
      const early = await callApi(env.app, `/sign/${s2.inviteToken}/complete`, { body: { intentId: intent2.intentId } });
      expect(early.status).toBe(409);

      // The signer reopens the link: the page learns the confirmed intent instead of starting over.
      const view = (await (await callApi(env.app, `/sign/${s2.inviteToken}`)).json()) as {
        signerStatus: string;
        pendingIntentId: string | null;
      };
      expect(view.signerStatus).toBe("INTENT_CONFIRMED");
      expect(view.pendingIntentId).toBe(intent2.intentId);

      // A new intent would ask for the passkey again and then fail; refuse it up front.
      const again = await callApi(env.app, `/sign/${s2.inviteToken}/intent`, { body: {} });
      expect(again.status).toBe(409);
      expect(((await again.json()) as { error: string }).error).toBe("SIGNER_INTENT_ALREADY_CONFIRMED");

      const auth1 = await registerSignerPasskey(env, s1.inviteToken);
      const intent1 = await confirmIntentWithPasskey(env, s1.inviteToken, auth1);
      await completeSignerSignature(env.deps, { inviteToken: s1.inviteToken, intentId: intent1.intentId });

      const done = await callApi(env.app, `/sign/${s2.inviteToken}/complete`, { body: { intentId: view.pendingIntentId } });
      expect(done.status).toBe(200);
      const row = env.db
        .query("SELECT signer_status FROM contract_signers WHERE id = ?1")
        .get(s2.contractSignerId) as { signer_status: string };
      expect(row.signer_status).toBe("SIGNED");
    } finally {
      env.close();
    }
  });

  test("a signer without a confirmed intent has no pending intent", async () => {
    const env = await createTestEnv("signer-resume-none");
    try {
      const fc = await createFrozenContract(env, { parties: [second] });
      const token = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, token);
      await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const view = (await (await callApi(env.app, `/sign/${token}`)).json()) as { pendingIntentId: string | null };
      expect(view.pendingIntentId).toBeNull();
    } finally {
      env.close();
    }
  });

  test("declared identity cannot change after passkey consent", async () => {
    const env = await createTestEnv("signer-identity-lock");
    try {
      const fc = await createFrozenContract(env, { parties: [second] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      await confirmIntentWithPasskey(env, token, auth);
      const res = await callApi(env.app, `/sign/${token}/identity`, {
        body: { declaredName: "別人 太郎", declaredOrganization: "", declaredTitle: "" },
      });
      expect(res.status).toBe(409);
      expect(((await res.json()) as { error: string }).error).toBe("SIGNER_INTENT_ALREADY_CONFIRMED");
      const row = env.db
        .query("SELECT declared_name FROM contract_signers WHERE id = ?1")
        .get(fc.signers[0]!.contractSignerId) as { declared_name: string | null };
      expect(row.declared_name).not.toBe("別人 太郎");
    } finally {
      env.close();
    }
  });
});
