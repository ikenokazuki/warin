import { describe, expect, test } from "bun:test";
import { unzipSync, zipSync } from "fflate";
import {
  confirmSigningIntent,
  createSigningIntentChallenge,
  updateSignerOwnStampFields,
} from "../../src/contracts/workflow.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { signerKeyFingerprint } from "../../src/crypto/pqc/mldsa.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import { derivePqConsentKey, signPqConsent } from "../../web/src/lib/pq-consent-key.ts";
import {
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  pqConsentSignatureB64,
  registerSignerPasskey,
  registerSignerPasskeyOnly,
  sessionFor,
  signAllParties,
  TEST_ORIGIN,
  TEST_RP_ID,
  type TestEnv,
} from "../helpers/app-fixture.ts";

function enrolledKeys(env: TestEnv): { cose: Uint8Array; pk: Uint8Array } {
  const row = env.db
    .query("SELECT public_key, mldsa65_public_key FROM webauthn_credentials WHERE revoked_at IS NULL")
    .get() as { public_key: Uint8Array; mldsa65_public_key: Uint8Array };
  return { cose: new Uint8Array(row.public_key), pk: new Uint8Array(row.mldsa65_public_key) };
}

function signerStatus(env: TestEnv, contractSignerId: string): string {
  return (env.db.query("SELECT signer_status FROM contract_signers WHERE id = ?1").get(contractSignerId) as { signer_status: string })
    .signer_status;
}

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "Sato@Example.jp" };
const suzuki = { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" };

describe("Signing intent v4", () => {
  test("challenge is sha256 of canonical intent", async () => {
    const env = await createTestEnv("intent-v4-challenge");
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
      expect(payload["protocol"]).toBe("contract-sign-intent-v4");
      expect(payload["signer"]["email"]).toBe("sato@example.jp");
      expect(payload["issuer"]["email"]).toBe("owner@example.jp");
      expect(payload["rpId"]).toBe(TEST_RP_ID);
      expect(payload["emailConfirmation"]).toEqual({ status: "not_applicable" });
      expect(row.stamps_config_canonical_json).not.toBeNull();
      expect(sha256Hex(row.stamps_config_canonical_json!)).toBe(payload["stampsConfigSha256"]);
    } finally {
      env.close();
    }
  });

  test("a new intent supersedes the signer's unconfirmed one and drops its stamp snapshot", async () => {
    const env = await createTestEnv("intent-v4-supersede");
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
          mldsa65SignatureB64: await pqConsentSignatureB64(auth, first.canonicalIntentHash),
        })
      ).rejects.toThrow("INTENT_SUPERSEDED");
      await confirmSigningIntent(env.deps, {
        inviteToken: token,
        intentId: second.intentId,
        webauthnChallengeId: second.webauthn!.challengeId,
        webauthnResponse: await auth.authenticate(second.webauthn!.options.challenge, TEST_ORIGIN, TEST_RP_ID),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth, second.canonicalIntentHash),
      });
    } finally {
      env.close();
    }
  });

  test("raw assertion is stored", async () => {
    const env = await createTestEnv("intent-v4-raw");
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
      const stored = env.db.query("SELECT mldsa65_signature FROM signature_intents WHERE id = ?1").get(intent.intentId) as {
        mldsa65_signature: Uint8Array | null;
      };
      expect(stored.mldsa65_signature?.length).toBe(3309);
    } finally {
      env.close();
    }
  });

  test("confirm without webauthn is rejected", async () => {
    const env = await createTestEnv("intent-v4-nowebauthn");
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
    const env = await createTestEnv("intent-v4-chat");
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
    const env = await createTestEnv("intent-v4-stamp-race");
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
          mldsa65SignatureB64: await pqConsentSignatureB64(auth1, stale.canonicalIntentHash),
        })
      ).rejects.toThrow("DOCUMENT_CHANGED_AFTER_INTENT_ISSUED");

      await confirmIntentWithPasskey(env, token1, auth1);
      const status = env.db
        .query("SELECT signer_status FROM contract_signers WHERE id = ?1")
        .get(fc.signers[0]!.contractSignerId) as { signer_status: string };
      expect(status.signer_status).toBe("SIGNED");
    } finally {
      env.close();
    }
  });

  test("intent v4 carries the signer key fingerprint", async () => {
    const env = await createTestEnv("intent-v4-fp");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const { cose, pk } = enrolledKeys(env);
      expect(intent.intentPayload.protocol).toBe("contract-sign-intent-v4");
      expect(intent.intentPayload.signer.keyFingerprint).toBe(signerKeyFingerprint(cose, pk));
      expect(intent.pqPublicKeySha256).toBe(sha256Hex(pk));
    } finally {
      env.close();
    }
  });

  test("consent to an intent made before the contract was cancelled is refused", async () => {
    const env = await createTestEnv("intent-v4-cancelled");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const cancel = await callApi(env.app, `/contracts/${fc.contractId}/cancel`, {
        session: sessionFor(env, fc.tenantId, fc.ownerUserId),
        body: {},
      });
      expect(cancel.status).toBe(200);
      await expect(
        confirmSigningIntent(env.deps, {
          inviteToken: token,
          intentId: intent.intentId,
          webauthnChallengeId: intent.webauthn!.challengeId,
          webauthnResponse: await auth.authenticate(intent.webauthn!.options.challenge, TEST_ORIGIN, TEST_RP_ID),
          mldsa65SignatureB64: await pqConsentSignatureB64(auth, intent.canonicalIntentHash),
        })
      ).rejects.toThrow("INVALID_CONTRACT_TRANSITION");
      expect(signerStatus(env, fc.signers[0]!.contractSignerId)).not.toBe("SIGNED");
      await expect(createSigningIntentChallenge(env.deps, { inviteToken: token })).rejects.toThrow(
        "INVALID_CONTRACT_TRANSITION"
      );
    } finally {
      env.close();
    }
  });

  test("intent before enrollment is refused", async () => {
    const env = await createTestEnv("intent-v4-noenroll");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      await registerSignerPasskeyOnly(env, token);
      await expect(createSigningIntentChallenge(env.deps, { inviteToken: token })).rejects.toThrow("SIGNER_PQ_KEY_NOT_ENROLLED");
    } finally {
      env.close();
    }
  });

  test("intent before enrollment answers 400 over HTTP, not 500", async () => {
    const env = await createTestEnv("intent-v4-noenroll-http");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      await registerSignerPasskeyOnly(env, token);
      const res = await callApi(env.app, `/sign/${token}/intent`, { body: {} });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("SIGNER_PQ_KEY_NOT_ENROLLED");
    } finally {
      env.close();
    }
  });

  test("confirm without ML-DSA signature is rejected", async () => {
    const env = await createTestEnv("intent-v4-nomldsa");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const res = await callApi(env.app, `/sign/${token}/intent/confirm`, {
        body: {
          intentId: intent.intentId,
          webauthnChallengeId: intent.webauthn.challengeId,
          webauthnResponse: await auth.authenticate(intent.webauthn.options.challenge, TEST_ORIGIN, TEST_RP_ID),
        },
      });
      expect(res.status).toBe(400);
      expect(signerStatus(env, fc.signers[0]!.contractSignerId)).not.toBe("SIGNED");
    } finally {
      env.close();
    }
  });

  test("confirm with another key is rejected", async () => {
    const env = await createTestEnv("intent-v4-otherkey");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const before = signerStatus(env, fc.signers[0]!.contractSignerId);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const other = await derivePqConsentKey(new Uint8Array(32).fill(9));
      const sig = signPqConsent(other.secretKey, intent.canonicalIntentHash);
      await expect(
        confirmSigningIntent(env.deps, {
          inviteToken: token,
          intentId: intent.intentId,
          webauthnChallengeId: intent.webauthn.challengeId,
          webauthnResponse: await auth.authenticate(intent.webauthn.options.challenge, TEST_ORIGIN, TEST_RP_ID),
          mldsa65SignatureB64: Buffer.from(sig).toString("base64"),
        })
      ).rejects.toThrow("PQ_SIGNATURE_INVALID");
      expect(signerStatus(env, fc.signers[0]!.contractSignerId)).toBe(before);
    } finally {
      env.close();
    }
  });

  test("prf output in request is rejected", async () => {
    const env = await createTestEnv("intent-v4-prf");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const assertion = await auth.authenticate(intent.webauthn.options.challenge, TEST_ORIGIN, TEST_RP_ID);
      const res = await callApi(env.app, `/sign/${token}/intent/confirm`, {
        body: {
          intentId: intent.intentId,
          webauthnChallengeId: intent.webauthn.challengeId,
          webauthnResponse: { ...assertion, clientExtensionResults: { prf: { results: { first: "AAAA" } } } },
          mldsa65SignatureB64: await pqConsentSignatureB64(auth, intent.canonicalIntentHash),
        },
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("PRF_OUTPUT_MUST_NOT_BE_SENT");
      expect(signerStatus(env, fc.signers[0]!.contractSignerId)).not.toBe("SIGNED");
    } finally {
      env.close();
    }
  });

  test("evidence carries both signatures and the verifier checks ML-DSA", async () => {
    const env = await createTestEnv("intent-v4-evidence");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const pkgId = await signAllParties(env, fc);
      const { zipBytes, files } = loadEvidenceZip(env, pkgId);
      const trust = {};
      const dir = `signer-consents/000001-${fc.signers[0]!.contractSignerId}/`;
      expect(files[dir + "mldsa65-public-key.bin"]?.length).toBe(1952);
      expect(files[dir + "mldsa65-signature.bin"]?.length).toBe(3309);
      expect((await verifyEvidencePackageOffline({ zipBytes }, trust)).checks.signerConsents[0]!.status).toBe("valid");

      const rezip = (mutate: (f: Record<string, Uint8Array>) => void) => {
        const f = unzipSync(zipBytes);
        mutate(f);
        return zipSync(f);
      };
      const flipped = rezip((f) => {
        const sig = new Uint8Array(f[dir + "mldsa65-signature.bin"]!);
        sig[100] = sig[100]! ^ 0x01;
        f[dir + "mldsa65-signature.bin"] = sig;
      });
      const flippedReport = await verifyEvidencePackageOffline({ zipBytes: flipped }, trust);
      expect(flippedReport.checks.signerConsents[0]!.status).toBe("invalid");
      expect(flippedReport.checks.signerConsents[0]!.detail).toContain("PQ_SIGNATURE_INVALID");

      const otherKey = await derivePqConsentKey(new Uint8Array(32).fill(8));
      const swapped = rezip((f) => {
        f[dir + "mldsa65-public-key.bin"] = otherKey.publicKey;
      });
      const swappedReport = await verifyEvidencePackageOffline({ zipBytes: swapped }, trust);
      expect(swappedReport.checks.signerConsents[0]!.status).toBe("invalid");
    } finally {
      env.close();
    }
  });

  test("completion notice shows the 64-hex signer key fingerprint", async () => {
    const env = await createTestEnv("intent-v4-notice");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      await signAllParties(env, fc);
      const { cose, pk } = enrolledKeys(env);
      const res = await callApi(env.app, `/contracts/${fc.contractId}/completion-notice`, {
        session: sessionFor(env, fc.tenantId, fc.ownerUserId),
      });
      const { message } = (await res.json()) as { message: string };
      expect(message).toContain(signerKeyFingerprint(cose, pk));
      expect(message).toContain("鍵の指紋（SHA-256、パスキーと耐量子の鍵）");
    } finally {
      env.close();
    }
  });
});
