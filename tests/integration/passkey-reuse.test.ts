import { describe, expect, test } from "bun:test";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import {
  completeSignerSignature,
  confirmSigningIntent,
  createInviteSignerWebAuthnRegOptions,
  createSigningIntentChallenge,
  declareSignerIdentityAndReview,
  verifyInviteSignerWebAuthnReg,
} from "../../src/contracts/workflow.ts";
import {
  addFrozenContract,
  addTenant,
  addUser,
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  registerSignerPasskey,
  sessionFor,
  TEST_ORIGIN,
  TEST_RP_ID,
  type TestEnv,
  pqConsentSignatureB64,
} from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

const satoA = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const satoB = { ...satoA, email: " Sato@Example.JP " };

async function hasPasskey(env: TestEnv, token: string): Promise<boolean> {
  const res = await callApi(env.app, `/sign/${token}`);
  expect(res.status).toBe(200);
  return ((await res.json()) as { passkeyState: string }).passkeyState === "ready";
}

function declare(env: TestEnv, inviteToken: string): void {
  declareSignerIdentityAndReview(env.deps, {
    inviteToken,
    declaredName: "佐藤 花子",
    declaredOrganization: "相手方株式会社",
    declaredTitle: "担当",
  });
}

describe("Passkey reuse per counterparty email within a tenant", () => {
  test("second contract with same email signs with existing passkey", async () => {
    const env = await createTestEnv("passkey-reuse");
    try {
      const a = await createFrozenContract(env, { parties: [satoA] });
      const tokenA = a.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, tokenA);
      const intentA = await confirmIntentWithPasskey(env, tokenA, auth);
      await completeSignerSignature(env.deps, { inviteToken: tokenA, intentId: intentA.intentId });

      const b = await addFrozenContract(env, { tenantId: a.tenantId, ownerUserId: a.ownerUserId, parties: [satoB] });
      const tokenB = b.signers[0]!.inviteToken;
      expect(await hasPasskey(env, tokenB)).toBe(true);
      declare(env, tokenB);
      const intentB = await confirmIntentWithPasskey(env, tokenB, auth);
      const res = await completeSignerSignature(env.deps, { inviteToken: tokenB, intentId: intentB.intentId });
      expect(res.contractCompleted).toBe(true);
    } finally {
      env.close();
    }
  });

  test("passkey is not shared across tenants or emails", async () => {
    const env = await createTestEnv("passkey-isolation");
    try {
      const a = await createFrozenContract(env, { parties: [satoA] });
      const satoAuth = await registerSignerPasskey(env, a.signers[0]!.inviteToken);

      const otherEmail = await addFrozenContract(env, {
        tenantId: a.tenantId,
        ownerUserId: a.ownerUserId,
        parties: [{ ...satoA, email: "someone-else@example.jp" }],
      });
      const other = addTenant(env, "別組織株式会社", "owner@other.example.jp");
      const otherTenant = await addFrozenContract(env, { ...other, parties: [satoA] });

      for (const fc of [otherEmail, otherTenant]) {
        const token = fc.signers[0]!.inviteToken;
        expect(await hasPasskey(env, token)).toBe(false);
        // Give the signer its own passkey so an intent challenge exists, then answer it with Sato's.
        await registerSignerPasskey(env, token);
        const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
        await expect(
          confirmSigningIntent(env.deps, {
            inviteToken: token,
            intentId: intent.intentId,
            webauthnChallengeId: intent.webauthn.challengeId,
            webauthnResponse: await satoAuth.authenticate(intent.webauthn.options.challenge, TEST_ORIGIN, TEST_RP_ID),
            mldsa65SignatureB64: await pqConsentSignatureB64(satoAuth, intent.canonicalIntentHash),
          })
        ).rejects.toThrow(/WEBAUTHN_CREDENTIAL_OWNER_MISMATCH|WEBAUTHN_CREDENTIAL_NOT_FOUND/);
      }
    } finally {
      env.close();
    }
  });

  test("registration is refused when a passkey exists", async () => {
    const env = await createTestEnv("passkey-refuse");
    try {
      const a = await createFrozenContract(env, { parties: [satoA] });
      const b = await addFrozenContract(env, { tenantId: a.tenantId, ownerUserId: a.ownerUserId, parties: [satoB] });
      const tokenB = b.signers[0]!.inviteToken;
      // Options taken before A registers must not be usable afterwards either.
      const earlyOptions = await createInviteSignerWebAuthnRegOptions(env.deps, tokenB);

      await registerSignerPasskey(env, a.signers[0]!.inviteToken);

      const res = await callApi(env.app, `/sign/${tokenB}/webauthn/register/options`, { body: {} });
      expect(((await res.json()) as { error: string }).error).toBe("SIGNER_PASSKEY_ALREADY_REGISTERED");

      const intruder = new TestVirtualAuthenticator();
      await intruder.init();
      await expect(
        verifyInviteSignerWebAuthnReg(env.deps, {
          inviteToken: tokenB,
          challengeId: earlyOptions.challengeId,
          response: await intruder.register(earlyOptions.options.challenge, TEST_ORIGIN, TEST_RP_ID),
        })
      ).rejects.toThrow("SIGNER_PASSKEY_ALREADY_REGISTERED");
    } finally {
      env.close();
    }
  });

  test("reset revokes the group and is audited", async () => {
    const env = await createTestEnv("passkey-reset");
    try {
      const a = await createFrozenContract(env, { parties: [satoA] });
      await registerSignerPasskey(env, a.signers[0]!.inviteToken);
      const registered = env.db
        .query("SELECT credential_id FROM webauthn_credentials WHERE signer_identity_id = ?1")
        .all(a.signers[0]!.signerIdentityId) as Array<{ credential_id: string }>;
      expect(registered).toHaveLength(1);

      const b = await addFrozenContract(env, { tenantId: a.tenantId, ownerUserId: a.ownerUserId, parties: [satoB] });
      const resetPath = `/contracts/${b.contractId}/signers/${b.signers[0]!.contractSignerId}/passkeys/reset`;

      const operatorId = addUser(env, a.tenantId, "operator", "operator@example.jp");
      const denied = await callApi(env.app, resetPath, { session: sessionFor(env, a.tenantId, operatorId), body: {} });
      expect(denied.status).toBe(403);

      const owner = sessionFor(env, a.tenantId, a.ownerUserId);
      const res = await callApi(env.app, resetPath, { session: owner, body: {} });
      expect(res.status).toBe(200);
      const { revokedCredentialIds } = (await res.json()) as { revokedCredentialIds: string[] };
      expect(revokedCredentialIds).toEqual([registered[0]!.credential_id]);

      const row = env.db
        .query("SELECT revoked_at FROM webauthn_credentials WHERE credential_id = ?1")
        .get(registered[0]!.credential_id) as { revoked_at: string | null };
      expect(row.revoked_at).not.toBeNull();
      const audit = env.db
        .query("SELECT event_cbor FROM audit_events WHERE event_type = 'SIGNER_PASSKEYS_RESET'")
        .all() as Array<{ event_cbor: Uint8Array }>;
      expect(audit).toHaveLength(1);
      expect(decodeStrictCbor<{ metadata: unknown }>(new Uint8Array(audit[0]!.event_cbor)).metadata).toMatchObject({
        email: "sato@example.jp",
        revokedCredentialIds: [registered[0]!.credential_id],
      });

      expect(await hasPasskey(env, b.signers[0]!.inviteToken)).toBe(false);
      await registerSignerPasskey(env, b.signers[0]!.inviteToken);
    } finally {
      env.close();
    }
  });

  test("a passkey registered after a reset is marked so in the evidence", async () => {
    const env = await createTestEnv("passkey-after-reset");
    try {
      const a = await createFrozenContract(env, { parties: [satoA] });
      await registerSignerPasskey(env, a.signers[0]!.inviteToken);
      const b = await addFrozenContract(env, { tenantId: a.tenantId, ownerUserId: a.ownerUserId, parties: [satoB] });
      const reset = await callApi(env.app, `/contracts/${b.contractId}/signers/${b.signers[0]!.contractSignerId}/passkeys/reset`, {
        session: sessionFor(env, a.tenantId, a.ownerUserId),
        body: {},
      });
      expect(reset.status).toBe(200);

      const auth = await registerSignerPasskey(env, b.signers[0]!.inviteToken);
      const intent = await confirmIntentWithPasskey(env, b.signers[0]!.inviteToken, auth);
      const done = await completeSignerSignature(env.deps, { inviteToken: b.signers[0]!.inviteToken, intentId: intent.intentId });
      const { files } = loadEvidenceZip(env, done.evidencePackageId!);
      const consent = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!).signers[0]!.consent;
      expect(consent.registered_after_reset).toBe(true);
      const dir = `signer-consents/000001-${b.signers[0]!.contractSignerId}/`;
      expect(JSON.parse(Buffer.from(files[dir + "webauthn-credential.json"]!).toString("utf8")).registeredAfterReset).toBe(true);
    } finally {
      env.close();
    }
  });

  test("reset requires recent re-authentication", async () => {
    const env = await createTestEnv("passkey-reset-reauth");
    try {
      const a = await createFrozenContract(env, { parties: [satoA] });
      await registerSignerPasskey(env, a.signers[0]!.inviteToken);
      const owner = sessionFor(env, a.tenantId, a.ownerUserId);
      env.db
        .query("UPDATE sessions SET last_reauth_at = ?1")
        .run(new Date(Date.now() - 60 * 60 * 1000).toISOString());
      const res = await callApi(env.app, `/contracts/${a.contractId}/signers/${a.signers[0]!.contractSignerId}/passkeys/reset`, {
        session: owner,
        body: {},
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("REAUTH_REQUIRED");
      expect(await hasPasskey(env, a.signers[0]!.inviteToken)).toBe(true);
    } finally {
      env.close();
    }
  });

  test("reset invalidates a pending intent", async () => {
    const env = await createTestEnv("passkey-reset-pending");
    try {
      const a = await createFrozenContract(env, { parties: [satoA] });
      const token = a.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });

      const owner = sessionFor(env, a.tenantId, a.ownerUserId);
      const reset = await callApi(env.app, `/contracts/${a.contractId}/signers/${a.signers[0]!.contractSignerId}/passkeys/reset`, {
        session: owner,
        body: {},
      });
      expect(reset.status).toBe(200);

      await expect(
        confirmSigningIntent(env.deps, {
          inviteToken: token,
          intentId: intent.intentId,
          webauthnChallengeId: intent.webauthn.challengeId,
          webauthnResponse: await auth.authenticate(intent.webauthn.options.challenge, TEST_ORIGIN, TEST_RP_ID),
          mldsa65SignatureB64: await pqConsentSignatureB64(auth, intent.canonicalIntentHash),
        })
      ).rejects.toThrow(/WEBAUTHN_CREDENTIAL_NOT_FOUND|WEBAUTHN_CREDENTIAL_OWNER_MISMATCH/);
    } finally {
      env.close();
    }
  });
});
