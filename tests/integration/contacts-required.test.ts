import { describe, expect, test } from "bun:test";
import {
  callApi,
  createTestEnv,
  initHttpSession,
  makeSimplePdf,
  type HttpSession,
  type TestEnv,
} from "../helpers/app-fixture.ts";

const baseSigner = {
  sequence: 1,
  roleLabel: "乙",
  displayName: "佐藤 花子",
  organizationName: "相手方株式会社",
  identityAssuranceMethod: "known_contact_verified",
  identityAssuranceNote: "確認済み",
};

async function createContract(env: TestEnv, session: HttpSession): Promise<string> {
  const res = await callApi(env.app, "/contracts", {
    session,
    body: { title: "業務委託契約", counterpartyName: "相手方株式会社", transactionDate: "2026-12-13" },
  });
  expect(res.status).toBe(201);
  return ((await res.json()) as { contractId: string }).contractId;
}

describe("Contacts: email required for parties, chat optional", () => {
  test("signer without email is rejected with 400", async () => {
    const env = await createTestEnv("contacts-noemail");
    try {
      const session = await initHttpSession(env.app);
      const contractId = await createContract(env, session);
      const res = await callApi(env.app, `/contracts/${contractId}/signers`, {
        session,
        body: baseSigner,
      });
      expect(res.status).toBe(400);
    } finally {
      env.close();
    }
  });

  test("chat service without chat id is rejected", async () => {
    const env = await createTestEnv("contacts-chat");
    try {
      const session = await initHttpSession(env.app);
      const contractId = await createContract(env, session);
      const onlyService = await callApi(env.app, `/contracts/${contractId}/signers`, {
        session,
        body: { ...baseSigner, emailNormalized: "sato@example.jp", chatService: "Slack" },
      });
      expect(onlyService.status).toBe(400);
      const longId = await callApi(env.app, `/contracts/${contractId}/signers`, {
        session,
        body: {
          ...baseSigner,
          emailNormalized: "sato@example.jp",
          chatService: "Slack",
          chatId: "x".repeat(121),
        },
      });
      expect(longId.status).toBe(400);
    } finally {
      env.close();
    }
  });

  test("email is normalized", async () => {
    const env = await createTestEnv("contacts-normalize");
    try {
      const session = await initHttpSession(env.app);
      const contractId = await createContract(env, session);
      const res = await callApi(env.app, `/contracts/${contractId}/signers`, {
        session,
        body: {
          ...baseSigner,
          emailNormalized: " Sato@Example.JP ",
          chatService: "Slack",
          chatId: "U012345",
        },
      });
      expect(res.status).toBe(201);
      const { signerIdentityId } = (await res.json()) as { signerIdentityId: string };
      const row = env.db
        .query("SELECT email_normalized, chat_service, chat_id FROM signer_identities WHERE id = ?1")
        .get(signerIdentityId) as { email_normalized: string; chat_service: string; chat_id: string };
      expect(row.email_normalized).toBe("sato@example.jp");
      expect(row.chat_service).toBe("Slack");
      expect(row.chat_id).toBe("U012345");
    } finally {
      env.close();
    }
  });

  test("invite requires creator email", async () => {
    const env = await createTestEnv("contacts-creator");
    try {
      const session = await initHttpSession(env.app);
      env.db.query("UPDATE users SET email_normalized = NULL WHERE id = ?1").run(session.ownerUserId);
      const contractId = await createContract(env, session);
      const signerRes = await callApi(env.app, `/contracts/${contractId}/signers`, {
        session,
        body: { ...baseSigner, emailNormalized: "sato@example.jp" },
      });
      expect(signerRes.status).toBe(201);
      const { contractSignerId } = (await signerRes.json()) as { contractSignerId: string };
      const upload = await callApi(env.app, `/contracts/${contractId}/documents`, {
        session,
        body: {
          filename: "contract.pdf",
          pdfBase64: Buffer.from(await makeSimplePdf()).toString("base64"),
        },
      });
      expect(upload.status).toBe(201);
      const prep = await callApi(env.app, `/contracts/${contractId}/prepare`, { session, body: {} });
      expect(prep.status).toBe(200);

      const res = await callApi(env.app, `/contracts/${contractId}/invites`, {
        session,
        body: { contractSignerId },
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("CREATOR_EMAIL_REQUIRED");
    } finally {
      env.close();
    }
  });
});
