import { describe, expect, test } from "bun:test";
import { unzipSync, zipSync } from "fflate";
import {
  confirmSigningIntent,
  createSigningIntentChallenge,
  finalizeContractIfAllSigned,
  type WorkflowDeps,
} from "../../src/contracts/workflow.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex, sha384Hex } from "../../src/crypto/hashing.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import {
  callApi,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  pqConsentSignatureB64,
  registerSignerPasskey,
  sessionFor,
  signAllParties,
  TEST_ORIGIN,
  TEST_RP_ID,
  type FrozenContract,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import type { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const suzuki = { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" };

async function consent(deps: WorkflowDeps, token: string, auth: TestVirtualAuthenticator) {
  const intent = await createSigningIntentChallenge(deps, { inviteToken: token });
  return confirmSigningIntent(deps, {
    inviteToken: token,
    intentId: intent.intentId,
    webauthnChallengeId: intent.webauthn.challengeId,
    webauthnResponse: await auth.authenticate(intent.webauthn.options.challenge, TEST_ORIGIN, TEST_RP_ID),
    mldsa65SignatureB64: await pqConsentSignatureB64(auth, intent.canonicalIntentHash),
  });
}

/** deps whose blob store refuses writes: finalization fails after the consent is stored. */
function depsFailingWrites(env: TestEnv): WorkflowDeps {
  const store = env.deps.blobStore;
  const blobStore = new Proxy(store, {
    get(target, prop) {
      if (prop === "putBlob") return () => { throw new Error("DISK_FULL"); };
      const v = Reflect.get(target, prop) as unknown;
      return typeof v === "function" ? (v as (...a: unknown[]) => unknown).bind(target) : v;
    },
  });
  return { ...env.deps, blobStore };
}

/** Every party consents, but the last consent's finalization fails: all SIGNED, contract not yet SIGNED. */
async function allSignedNotFinalized(env: TestEnv): Promise<FrozenContract> {
  const fc = await createFrozenContract(env, { parties: [sato, suzuki] });
  const auths = [];
  for (const s of fc.signers) auths.push(await registerSignerPasskey(env, s.inviteToken));
  await consent(env.deps, fc.signers[0]!.inviteToken, auths[0]!);
  const logged: string[] = [];
  const originalError = console.error;
  console.error = (...args: unknown[]) => {
    logged.push(args.map((a) => (a instanceof Error ? a.message : String(a))).join(" "));
  };
  let last: Awaited<ReturnType<typeof consent>>;
  try {
    last = await consent(depsFailingWrites(env), fc.signers[1]!.inviteToken, auths[1]!);
  } finally {
    console.error = originalError;
  }
  expect(last.contractCompleted).toBe(false);
  // The signer gets a code only; the real reason goes to the server log with the contract id.
  expect(last.finalizeError).toBe("FINALIZE_FAILED");
  expect(logged.some((l) => l.includes("DISK_FULL") && l.includes(fc.contractId))).toBe(true);
  return fc;
}

function contractStatus(env: TestEnv, id: string): string {
  return (env.db.query("SELECT status FROM contracts WHERE id = ?1").get(id) as { status: string }).status;
}

function packageCount(env: TestEnv, id: string): number {
  return (env.db.query("SELECT COUNT(*) AS n FROM evidence_packages WHERE contract_id = ?1").get(id) as { n: number }).n;
}

describe("finalizing after every consent", () => {
  test("the consent answer gives the signer their own key fingerprint", async () => {
    const env = await createTestEnv("finalize-fingerprint");
    try {
      const fc = await createFrozenContract(env, { parties: [sato, suzuki] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
      const res = await confirmSigningIntent(env.deps, {
        inviteToken: token,
        intentId: intent.intentId,
        webauthnChallengeId: intent.webauthn.challengeId,
        webauthnResponse: await auth.authenticate(intent.webauthn.options.challenge, TEST_ORIGIN, TEST_RP_ID),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth, intent.canonicalIntentHash),
      });
      expect(res.signerKeyFingerprint).toMatch(/^[0-9a-f]{64}$/);
      expect(res.signerKeyFingerprint).toBe(intent.intentPayload.signer.keyFingerprint);
    } finally {
      env.close();
    }
  });

  test("signers can consent in any order and the last consent completes", async () => {
    const env = await createTestEnv("finalize-order");
    try {
      const fc = await createFrozenContract(env, { parties: [sato, suzuki] });
      const auth1 = await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      const auth2 = await registerSignerPasskey(env, fc.signers[1]!.inviteToken);
      const second = await consent(env.deps, fc.signers[1]!.inviteToken, auth2);
      expect(second.contractCompleted).toBe(false);
      expect(contractStatus(env, fc.contractId)).not.toBe("SIGNED");
      const first = await consent(env.deps, fc.signers[0]!.inviteToken, auth1);
      expect(first.contractCompleted).toBe(true);
      expect(first.finalPdfSha256).toMatch(/^[0-9a-f]{64}$/);
      expect(contractStatus(env, fc.contractId)).toBe("SIGNED");
      expect(packageCount(env, fc.contractId)).toBe(1);
    } finally {
      env.close();
    }
  });

  test("a failed finalization keeps the consent", async () => {
    const env = await createTestEnv("finalize-failed");
    try {
      const fc = await allSignedNotFinalized(env);
      const statuses = env.db
        .query("SELECT signer_status FROM contract_signers WHERE contract_id = ?1")
        .all(fc.contractId) as Array<{ signer_status: string }>;
      expect(statuses.map((s) => s.signer_status)).toEqual(["SIGNED", "SIGNED"]);
      expect(contractStatus(env, fc.contractId)).not.toBe("SIGNED");
      expect(packageCount(env, fc.contractId)).toBe(0);
    } finally {
      env.close();
    }
  });

  test("concurrent finalize yields one package", async () => {
    const env = await createTestEnv("finalize-race");
    try {
      const fc = await allSignedNotFinalized(env);
      const [a, b] = await Promise.all([
        finalizeContractIfAllSigned(env.deps, fc.contractId),
        finalizeContractIfAllSigned(env.deps, fc.contractId),
      ]);
      expect(a.completed).toBe(true);
      expect(b.completed).toBe(true);
      expect(a.finalPdfSha256).toBe(b.finalPdfSha256!);
      expect(packageCount(env, fc.contractId)).toBe(1);
      const events = env.db
        .query("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'ALL_PARTIES_COMPLETED' AND object_id = ?1")
        .get(fc.contractId) as { n: number };
      expect(events.n).toBe(1);
    } finally {
      env.close();
    }
  });

  test("verifier re-renders the final pdf", async () => {
    const env = await createTestEnv("finalize-verify");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const pkgId = await signAllParties(env, fc);
      const { zipBytes } = loadEvidenceZip(env, pkgId);
      expect((await verifyEvidencePackageOffline({ zipBytes }, {})).checks.finalPdfRendering.status).toBe("valid");

      const files = unzipSync(zipBytes);
      const pdf = new Uint8Array([...files["document.pdf"]!, 0x0a]);
      const manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      files["document.pdf"] = pdf;
      files["evidence.cbor"] = new Uint8Array(
        encodeCanonicalCbor({
          ...manifest,
          final_pdf: { ...manifest.final_pdf, size_bytes: pdf.length, sha256: sha256Hex(pdf), sha384: sha384Hex(pdf) },
        })
      );
      const report = await verifyEvidencePackageOffline({ zipBytes: zipSync(files) }, {});
      expect(report.checks.documentHash.status).toBe("valid");
      expect(report.checks.finalPdfRendering.status).toBe("invalid");
      expect(report.overallStatus).toBe("invalid");
    } finally {
      env.close();
    }
  });

  test("issuer can retry finalize", async () => {
    const env = await createTestEnv("finalize-retry");
    try {
      const fc = await allSignedNotFinalized(env);
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      const res = await callApi(env.app, `/contracts/${fc.contractId}/finalize`, { session, body: {} });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { completed: boolean; finalPdfSha256: string };
      expect(body.completed).toBe(true);
      expect(contractStatus(env, fc.contractId)).toBe("SIGNED");
      const again = await callApi(env.app, `/contracts/${fc.contractId}/finalize`, { session, body: {} });
      expect(again.status).toBe(200);
      expect(((await again.json()) as { finalPdfSha256: string }).finalPdfSha256).toBe(body.finalPdfSha256);
      expect(packageCount(env, fc.contractId)).toBe(1);
    } finally {
      env.close();
    }
  });
});
