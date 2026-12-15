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

      const doc = await callApi(env.app, `/sign/${s2.inviteToken}/document`);
      expect(doc.status).toBe(409);
      expect(((await doc.json()) as { error: string }).error).toBe("INVITE_ALREADY_USED");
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

describe("revisiting a signed invite", () => {
  async function errorOf(res: Response): Promise<string> {
    return ((await res.json()) as { error: string }).error;
  }

  test("shows the contract status and nothing else about the contract", async () => {
    const env = await createTestEnv("signer-revisit-status");
    try {
      const fc = await createFrozenContract(env, { parties: [first, second] });
      const s1 = fc.signers[0]!;
      const s2 = fc.signers[1]!;
      await confirmIntentWithPasskey(env, s1.inviteToken, await registerSignerPasskey(env, s1.inviteToken));

      const res = await callApi(env.app, `/sign/${s1.inviteToken}`);
      expect(res.status).toBe(200);
      const text = await res.text();
      const body = JSON.parse(text) as { mode: string; status: Record<string, unknown> };
      expect(body.mode).toBe("status");
      expect(Object.keys(body.status).sort()).toEqual(
        ["completedAt", "contractStatus", "signedAt", "signedCount", "signerCount", "title"]
      );
      expect(body.status["signedCount"]).toBe(1);
      expect(body.status["signerCount"]).toBe(2);
      expect(body.status["completedAt"]).toBeNull();
      expect(text).not.toContain(second.displayName);
      const doc = env.db
        .query("SELECT original_filename, frozen_pdf_sha256 FROM contract_documents WHERE contract_id = ?1")
        .get(fc.contractId) as { original_filename: string; frozen_pdf_sha256: string };
      expect(text).not.toContain(doc.original_filename);
      expect(text).not.toContain(doc.frozen_pdf_sha256);

      await confirmIntentWithPasskey(env, s2.inviteToken, await registerSignerPasskey(env, s2.inviteToken));
      const done = (await (await callApi(env.app, `/sign/${s1.inviteToken}`)).json()) as {
        status: { contractStatus: string; completedAt: string | null; signedCount: number };
      };
      expect(done.status.contractStatus).toBe("SIGNED");
      expect(done.status.completedAt).not.toBeNull();
      expect(done.status.signedCount).toBe(2);

      env.db
        .query("UPDATE signature_invites SET expires_at = '2000-01-01T00:00:00.000Z' WHERE contract_signer_id = ?1")
        .run(s1.contractSignerId);
      expect((await callApi(env.app, `/sign/${s1.inviteToken}`)).status).toBe(200);

      const other = await callApi(env.app, `/sign/${s1.inviteToken}/document`);
      expect(other.status).toBe(409);
      expect(await errorOf(other)).toBe("INVITE_ALREADY_USED");
    } finally {
      env.close();
    }
  });

  test("before signing, expired and revoked invites keep today's errors", async () => {
    const env = await createTestEnv("signer-revisit-unsigned");
    try {
      const fc = await createFrozenContract(env, { parties: [first, second] });
      const s1 = fc.signers[0]!;
      const s2 = fc.signers[1]!;
      const ok = await callApi(env.app, `/sign/${s1.inviteToken}`);
      expect(((await ok.json()) as { mode: string }).mode).toBe("sign");

      env.db
        .query("UPDATE signature_invites SET expires_at = '2000-01-01T00:00:00.000Z' WHERE contract_signer_id = ?1")
        .run(s1.contractSignerId);
      expect(await errorOf(await callApi(env.app, `/sign/${s1.inviteToken}`))).toBe("INVITE_EXPIRED");

      env.db
        .query("UPDATE signature_invites SET revoked_at = '2026-01-01T00:00:00.000Z' WHERE contract_signer_id = ?1")
        .run(s2.contractSignerId);
      expect(await errorOf(await callApi(env.app, `/sign/${s2.inviteToken}`))).toBe("INVITE_REVOKED");
    } finally {
      env.close();
    }
  });
});
