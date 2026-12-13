import { describe, expect, test } from "bun:test";
import { callApi, confirmIntentWithPasskey, createFrozenContract, createTestEnv, registerSignerPasskey } from "../helpers/app-fixture.ts";

const first = { displayName: "鈴木 一郎", organizationName: "株式会社テスト", email: "suzuki@example.jp" };
const second = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

describe("A passkey consent is the signature", () => {
  test("the consent signs at once and closes the link, even before the other signer", async () => {
    const env = await createTestEnv("signer-after-consent");
    try {
      const fc = await createFrozenContract(env, { parties: [first, second] });
      const s2 = fc.signers[1]!;
      const auth2 = await registerSignerPasskey(env, s2.inviteToken);
      await confirmIntentWithPasskey(env, s2.inviteToken, auth2);

      const row = env.db
        .query("SELECT signer_status, signed_at FROM contract_signers WHERE id = ?1")
        .get(s2.contractSignerId) as { signer_status: string; signed_at: string | null };
      expect(row.signer_status).toBe("SIGNED");
      expect(row.signed_at).not.toBeNull();

      const view = await callApi(env.app, `/sign/${s2.inviteToken}`);
      expect(view.status).toBe(409);
      expect(((await view.json()) as { error: string }).error).toBe("INVITE_ALREADY_USED");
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
      expect(((await res.json()) as { error: string }).error).toBe("INVITE_ALREADY_USED");
      const row = env.db
        .query("SELECT declared_name FROM contract_signers WHERE id = ?1")
        .get(fc.signers[0]!.contractSignerId) as { declared_name: string | null };
      expect(row.declared_name).not.toBe("別人 太郎");
    } finally {
      env.close();
    }
  });
});
