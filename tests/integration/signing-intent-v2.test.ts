import { describe, expect, test } from "bun:test";
import {
  confirmSigningIntent,
  createSigningIntentChallenge,
  updateSignerOwnStampFields,
} from "../../src/contracts/workflow.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import {
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  registerSignerPasskey,
  TEST_ORIGIN,
  TEST_RP_ID,
} from "../helpers/app-fixture.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "Sato@Example.jp" };
const suzuki = { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" };

describe("Signing intent v2", () => {
  test("challenge is sha256 of canonical intent", async () => {
    const env = await createTestEnv("intent-v2-challenge");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const row = env.db
        .query("SELECT canonical_intent_json, stamps_config_canonical_json FROM signature_intents WHERE id = ?1")
        .get(intent.intentId) as { canonical_intent_json: string; stamps_config_canonical_json: string | null };

      const challengeHex = Buffer.from(intent.webauthn!.options.challenge, "base64url").toString("hex");
      expect(challengeHex).toBe(sha256Hex(row.canonical_intent_json));
      const payload = intent.intentPayload as unknown as Record<string, any>;
      expect(payload["protocol"]).toBe("contract-sign-intent-v2");
      expect(payload["signer"]["email"]).toBe("sato@example.jp");
      expect(payload["issuer"]["email"]).toBe("owner@example.jp");
      expect(payload["rpId"]).toBe(TEST_RP_ID);
      expect(row.stamps_config_canonical_json).not.toBeNull();
      expect(sha256Hex(row.stamps_config_canonical_json!)).toBe(payload["stampsConfigSha256"]);
    } finally {
      env.close();
    }
  });

  test("a new intent supersedes the signer's unconfirmed one and drops its stamp snapshot", async () => {
    const env = await createTestEnv("intent-v2-supersede");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const first = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const second = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const snapshot = (id: string) =>
        (env.db.query("SELECT stamps_config_canonical_json AS s FROM signature_intents WHERE id = ?1").get(id) as { s: string | null }).s;
      expect(snapshot(first.intentId)).toBeNull();
      expect(snapshot(second.intentId)).not.toBeNull();

      await expect(
        confirmSigningIntent(env.deps, {
          inviteToken: token,
          intentId: first.intentId,
          webauthnChallengeId: first.webauthn!.challengeId,
          webauthnResponse: await auth.authenticate(first.webauthn!.options.challenge, TEST_ORIGIN, TEST_RP_ID),
        })
      ).rejects.toThrow("INTENT_SUPERSEDED");
      await confirmSigningIntent(env.deps, {
        inviteToken: token,
        intentId: second.intentId,
        webauthnChallengeId: second.webauthn!.challengeId,
        webauthnResponse: await auth.authenticate(second.webauthn!.options.challenge, TEST_ORIGIN, TEST_RP_ID),
      });
    } finally {
      env.close();
    }
  });

  test("raw assertion is stored", async () => {
    const env = await createTestEnv("intent-v2-raw");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const intent = await confirmIntentWithPasskey(env, token, auth);
      const row = env.db
        .query(
          `SELECT webauthn_credential_id, webauthn_client_data_json, webauthn_authenticator_data, webauthn_signature
           FROM signature_intents WHERE id = ?1`
        )
        .get(intent.intentId) as {
        webauthn_credential_id: string | null;
        webauthn_client_data_json: Uint8Array | null;
        webauthn_authenticator_data: Uint8Array | null;
        webauthn_signature: Uint8Array | null;
      };
      expect(row.webauthn_credential_id).not.toBeNull();
      expect(row.webauthn_client_data_json).not.toBeNull();
      expect(row.webauthn_authenticator_data).not.toBeNull();
      expect(row.webauthn_signature).not.toBeNull();
      const clientData = JSON.parse(Buffer.from(row.webauthn_client_data_json!).toString("utf8")) as {
        challenge: string;
      };
      expect(clientData.challenge).toBe(intent.webauthn!.options.challenge);
    } finally {
      env.close();
    }
  });

  test("confirm without webauthn is rejected", async () => {
    const env = await createTestEnv("intent-v2-nowebauthn");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const res = await callApi(env.app, `/sign/${token}/intent/confirm`, {
        body: { intentId: intent.intentId, totpCode: "123456" },
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("VALIDATION_ERROR");
    } finally {
      env.close();
    }
  });

  test("chat contact is included in intent", async () => {
    const env = await createTestEnv("intent-v2-chat");
    try {
      const fc = await createFrozenContract(env, {
        parties: [{ ...sato, chat: { service: "Slack", id: "U012345" } }, suzuki],
      });
      const token = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const payload = intent.intentPayload as unknown as Record<string, any>;
      expect(payload["signer"]["chat"]).toEqual({ service: "Slack", id: "U012345" });
      expect(payload["otherSigners"]).toHaveLength(1);
      expect(payload["otherSigners"][0]["email"]).toBe("suzuki@example.jp");
      expect(payload["otherSigners"][0]["chat"]).toBeNull();
      expect(payload["issuer"]["chat"]).toBeNull();
    } finally {
      env.close();
    }
  });

  test("another signer's stamp update invalidates a pending intent", async () => {
    const env = await createTestEnv("intent-v2-stamp-race");
    try {
      const fc = await createFrozenContract(env, { parties: [sato, suzuki] });
      const token1 = fc.signers[0]!.inviteToken;
      const token2 = fc.signers[1]!.inviteToken;
      const auth1 = await registerSignerPasskey(env, token1);
      const stale = await createSigningIntentChallenge(env.deps, { inviteToken: token1 });

      updateSignerOwnStampFields(env.deps, {
        inviteToken: token2,
        fields: [{ fieldId: fc.signers[1]!.stampFieldId, label: "変更後" }],
      });

      await expect(
        confirmSigningIntent(env.deps, {
          inviteToken: token1,
          intentId: stale.intentId,
          webauthnChallengeId: stale.webauthn!.challengeId,
          webauthnResponse: await auth1.authenticate(stale.webauthn!.options.challenge, TEST_ORIGIN, TEST_RP_ID),
        })
      ).rejects.toThrow("DOCUMENT_CHANGED_AFTER_INTENT_ISSUED");

      await confirmIntentWithPasskey(env, token1, auth1);
      const status = env.db
        .query("SELECT signer_status FROM contract_signers WHERE id = ?1")
        .get(fc.signers[0]!.contractSignerId) as { signer_status: string };
      expect(status.signer_status).toBe("INTENT_CONFIRMED");
    } finally {
      env.close();
    }
  });
});
