import { describe, expect, test } from "bun:test";
import {
  createInviteSignerWebAuthnRegOptions,
  createPqEnrollChallenge,
  declareSignerIdentityAndReview,
  verifyPqEnroll,
} from "../../src/contracts/workflow.ts";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import { signerKeyFingerprint } from "../../src/crypto/pqc/mldsa.ts";
import { derivePqConsentKey, PQ_PRF_SALT, signPqEnroll } from "../../web/src/lib/pq-consent-key.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import {
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  enrollSignerPqKey,
  loadEvidenceZip,
  sealedPackageId,
  registerSignerPasskey,
  registerSignerPasskeyOnly,
  TEST_ORIGIN,
  TEST_RP_ID,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");

async function oneSignerContract(env: TestEnv) {
  const fc = await createFrozenContract(env, {
    parties: [{ displayName: "乙 太郎", organizationName: "乙株式会社", email: "otsu@example.jp" }],
  });
  return fc.signers[0]!;
}

/** Builds a valid enrollment request for the authenticator, letting a test tamper with one part. */
async function enrollRequest(env: TestEnv, inviteToken: string, auth: TestVirtualAuthenticator) {
  const ch = await createPqEnrollChallenge(env.deps, inviteToken);
  const { publicKey, secretKey } = await derivePqConsentKey(auth.prf(PQ_PRF_SALT));
  return {
    inviteToken,
    challengeId: ch.challengeId,
    challenge: ch.options.challenge,
    webauthnResponse: await auth.authenticate(ch.options.challenge, TEST_ORIGIN, TEST_RP_ID),
    publicKey,
    secretKey,
  };
}

function credentialRows(env: TestEnv) {
  return env.db
    .query("SELECT id, credential_id, public_key, mldsa65_public_key, revoked_at FROM webauthn_credentials ORDER BY created_at, id")
    .all() as Array<{ id: string; credential_id: string; public_key: Uint8Array; mldsa65_public_key: Uint8Array | null; revoked_at: string | null }>;
}

async function passkeyState(env: TestEnv, inviteToken: string): Promise<string> {
  const res = await callApi(env.app, `/sign/${inviteToken}`);
  expect(res.status).toBe(200);
  return ((await res.json()) as { passkeyState: string }).passkeyState;
}

describe("enrolling the signer's ML-DSA-65 key", () => {
  test("registration then enrollment stores the ML-DSA public key", async () => {
    const env = await createTestEnv("pq-enroll-ok");
    try {
      const signer = await oneSignerContract(env);
      expect(await passkeyState(env, signer.inviteToken)).toBe("none");
      const auth = await registerSignerPasskey(env, signer.inviteToken);
      const [row] = credentialRows(env);
      expect(row!.mldsa65_public_key).not.toBeNull();
      expect(row!.mldsa65_public_key!.length).toBe(1952);

      const event = env.db
        .query("SELECT event_cbor FROM audit_events WHERE event_type = 'SIGNER_PQ_KEY_ENROLLED'")
        .get() as { event_cbor: Uint8Array } | null;
      expect(event).not.toBeNull();
      const meta = decodeStrictCbor<{ metadata: { credentialId: string; signerKeyFingerprint: string } }>(
        new Uint8Array(event!.event_cbor)
      ).metadata;
      expect(meta.credentialId).toBe(row!.credential_id);
      expect(meta.signerKeyFingerprint).toBe(
        signerKeyFingerprint(new Uint8Array(row!.public_key), new Uint8Array(row!.mldsa65_public_key!))
      );
      expect(auth.credentialId.length).toBe(32);
      expect(await passkeyState(env, signer.inviteToken)).toBe("ready");
    } finally {
      env.close();
    }
  });

  test("enrollment signature over another challenge is rejected", async () => {
    const env = await createTestEnv("pq-enroll-badsig");
    try {
      const signer = await oneSignerContract(env);
      const auth = await registerSignerPasskeyOnly(env, signer.inviteToken);
      const req = await enrollRequest(env, signer.inviteToken, auth);
      const sig = signPqEnroll(req.secretKey, Buffer.from("another challenge").toString("base64url"));
      await expect(
        verifyPqEnroll(env.deps, { ...req, mldsa65PublicKeyB64: b64(req.publicKey), mldsa65SignatureB64: b64(sig) })
      ).rejects.toThrow("PQ_ENROLL_SIGNATURE_INVALID");
      expect(credentialRows(env)[0]!.mldsa65_public_key).toBeNull();
    } finally {
      env.close();
    }
  });

  test("public key of wrong length is rejected", async () => {
    const env = await createTestEnv("pq-enroll-badpk");
    try {
      const signer = await oneSignerContract(env);
      const auth = await registerSignerPasskeyOnly(env, signer.inviteToken);
      const req = await enrollRequest(env, signer.inviteToken, auth);
      const sig = signPqEnroll(req.secretKey, req.challenge);
      await expect(
        verifyPqEnroll(env.deps, {
          ...req,
          mldsa65PublicKeyB64: b64(req.publicKey.subarray(0, 1951)),
          mldsa65SignatureB64: b64(sig),
        })
      ).rejects.toThrow("PQ_PUBLIC_KEY_INVALID");
    } finally {
      env.close();
    }
  });

  test("second enrollment is rejected", async () => {
    const env = await createTestEnv("pq-enroll-twice");
    try {
      const signer = await oneSignerContract(env);
      await registerSignerPasskey(env, signer.inviteToken);
      await expect(createPqEnrollChallenge(env.deps, signer.inviteToken)).rejects.toThrow("PQ_KEY_ALREADY_ENROLLED");
    } finally {
      env.close();
    }
  });

  test("a concurrent second enrollment cannot overwrite the stored key", async () => {
    const env = await createTestEnv("pq-enroll-race");
    try {
      const signer = await oneSignerContract(env);
      const auth = await registerSignerPasskeyOnly(env, signer.inviteToken);
      const first = await enrollRequest(env, signer.inviteToken, auth);
      const second = await enrollRequest(env, signer.inviteToken, auth);
      const sig1 = signPqEnroll(first.secretKey, first.challenge);
      await verifyPqEnroll(env.deps, { ...first, mldsa65PublicKeyB64: b64(first.publicKey), mldsa65SignatureB64: b64(sig1) });
      const sig2 = signPqEnroll(second.secretKey, second.challenge);
      await expect(
        verifyPqEnroll(env.deps, { ...second, mldsa65PublicKeyB64: b64(second.publicKey), mldsa65SignatureB64: b64(sig2) })
      ).rejects.toThrow("PQ_KEY_ALREADY_ENROLLED");
    } finally {
      env.close();
    }
  });

  test("prf output in request is rejected", async () => {
    const env = await createTestEnv("pq-enroll-prf");
    try {
      const signer = await oneSignerContract(env);
      const auth = await registerSignerPasskeyOnly(env, signer.inviteToken);
      const req = await enrollRequest(env, signer.inviteToken, auth);
      const sig = signPqEnroll(req.secretKey, req.challenge);
      const before = credentialRows(env);
      const res = await callApi(env.app, `/sign/${signer.inviteToken}/pq/enroll/verify`, {
        body: {
          challengeId: req.challengeId,
          response: { ...req.webauthnResponse, clientExtensionResults: { prf: { results: { first: "AAAA" } } } },
          mldsa65PublicKey: b64(req.publicKey),
          mldsa65Signature: b64(sig),
        },
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("PRF_OUTPUT_MUST_NOT_BE_SENT");
      expect(credentialRows(env)).toEqual(before);
    } finally {
      env.close();
    }
  });

  test("prf output in the registration response is rejected and nothing is stored", async () => {
    const env = await createTestEnv("pq-register-prf");
    try {
      const signer = await oneSignerContract(env);
      declareSignerIdentityAndReview(env.deps, {
        inviteToken: signer.inviteToken,
        declaredName: "乙 太郎",
        declaredOrganization: "乙株式会社",
        declaredTitle: "担当",
      });
      const auth = new TestVirtualAuthenticator();
      await auth.init();
      const reg = await createInviteSignerWebAuthnRegOptions(env.deps, signer.inviteToken);
      const response = await auth.register(reg.options.challenge, TEST_ORIGIN, TEST_RP_ID);
      const res = await callApi(env.app, `/sign/${signer.inviteToken}/webauthn/register/verify`, {
        body: {
          challengeId: reg.challengeId,
          response: { ...response, clientExtensionResults: { prf: { enabled: true, results: { first: "AAAA" } } } },
        },
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("PRF_OUTPUT_MUST_NOT_BE_SENT");
      expect(credentialRows(env)).toEqual([]);
    } finally {
      env.close();
    }
  });

  test("enrollment over HTTP stores the key", async () => {
    const env = await createTestEnv("pq-enroll-http");
    try {
      const signer = await oneSignerContract(env);
      const auth = await registerSignerPasskeyOnly(env, signer.inviteToken);
      const optRes = await callApi(env.app, `/sign/${signer.inviteToken}/pq/enroll/options`, { body: {} });
      expect(optRes.status).toBe(200);
      const opt = (await optRes.json()) as { challengeId: string; options: { challenge: string } };
      const { publicKey, secretKey } = await derivePqConsentKey(auth.prf(PQ_PRF_SALT));
      const res = await callApi(env.app, `/sign/${signer.inviteToken}/pq/enroll/verify`, {
        body: {
          challengeId: opt.challengeId,
          response: await auth.authenticate(opt.options.challenge, TEST_ORIGIN, TEST_RP_ID),
          mldsa65PublicKey: b64(publicKey),
          mldsa65Signature: b64(signPqEnroll(secretKey, opt.options.challenge)),
        },
      });
      expect(res.status).toBe(200);
      expect(((await res.json()) as { signerKeyFingerprint: string }).signerKeyFingerprint).toMatch(/^[0-9a-f]{64}$/);
      expect(await passkeyState(env, signer.inviteToken)).toBe("ready");
    } finally {
      env.close();
    }
  });

  test("new registration revokes an un-enrolled passkey, not an enrolled one", async () => {
    const env = await createTestEnv("pq-enroll-revoke");
    try {
      const signer = await oneSignerContract(env);
      await registerSignerPasskeyOnly(env, signer.inviteToken);
      expect(await passkeyState(env, signer.inviteToken)).toBe("needs_pq_enroll");

      const auth2 = await registerSignerPasskeyOnly(env, signer.inviteToken);
      const rows = credentialRows(env);
      expect(rows.length).toBe(2);
      expect(rows[0]!.revoked_at).not.toBeNull();
      expect(rows[1]!.revoked_at).toBeNull();

      await enrollSignerPqKey(env.deps, signer.inviteToken, auth2);
      expect(await passkeyState(env, signer.inviteToken)).toBe("ready");
      await expect(registerSignerPasskeyOnly(env, signer.inviteToken)).rejects.toThrow("SIGNER_PASSKEY_ALREADY_REGISTERED");
    } finally {
      env.close();
    }
  });

  test("replacing a passkey that never had a PQ key is not reported as a reset in the evidence", async () => {
    const env = await createTestEnv("pq-enroll-replace-flag");
    try {
      const fc = await createFrozenContract(env, {
        parties: [{ displayName: "乙 太郎", organizationName: "乙株式会社", email: "otsu@example.jp" }],
      });
      const token = fc.signers[0]!.inviteToken;
      await registerSignerPasskeyOnly(env, token);
      const auth2 = await registerSignerPasskeyOnly(env, token);
      await enrollSignerPqKey(env.deps, token, auth2);
      await confirmIntentWithPasskey(env, token, auth2);
      const { files } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      const manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      expect(manifest.signers[0]!.consent!.registered_after_reset).toBe(false);
    } finally {
      env.close();
    }
  });
});
