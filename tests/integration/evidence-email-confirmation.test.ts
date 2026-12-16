import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";
import { unzipSync, zipSync } from "fflate";
import { APP_PROTOCOL_CONSTANTS } from "../../src/config/env.ts";
import { confirmSigningIntent, createSigningIntentChallenge, declareSignerIdentityAndReview } from "../../src/contracts/workflow.ts";
import { canonicalizeJcs, decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { CONFIRMATION_SUBJECT } from "../../src/email/confirmation-mail.ts";
import { receiveInboundMail } from "../../src/email/inbound.ts";
import { createAdminTestRequest, recordAdminTestResult, setEmailConfirmEnabled, setReceiveDomain } from "../../src/email/store.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import { dkimTxtForTest, signMailForTest } from "../helpers/dkim-sign.ts";
import {
  addFrozenContract,
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  pqConsentSignatureB64,
  registerSignerPasskey,
  sealedPackageId,
  sessionFor,
  TEST_ORIGIN,
  TEST_RP_ID,
  type FrozenContract,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import type { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

const A = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const B = { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" };
const FIXTURE = join(import.meta.dir, "../fixtures/evidence/v4");
// A relay adds this above the DKIM signature; only the raw mail has it.
const RELAY = "Received: from mx.example.jp by confirm.example.jp; Wed, 16 Dec 2026 12:00:00 +0900";
const encodedWord = (s: string) => `=?UTF-8?B?${Buffer.from(s, "utf8").toString("base64")}?=`;
const consentDir = (fc: FrozenContract, i: number) => `signer-consents/${String(i + 1).padStart(6, "0")}-${fc.signers[i]!.contractSignerId}/`;
const manifestOf = (files: Record<string, Uint8Array>) => decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
const intentOf = (files: Record<string, Uint8Array>, dir: string) =>
  JSON.parse(Buffer.from(files[dir + "intent.json"]!).toString("utf8")) as { protocol: string; emailConfirmation?: Record<string, unknown> };

describe("evidence with email confirmation", () => {
  let key: CryptoKeyPair;
  let txt: string;

  async function setup(name: string, enable: boolean, parties = [A]) {
    key = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    txt = await dkimTxtForTest(key.publicKey, "ed25519-sha256");
    const env = await createTestEnv(name, {
      mail: {
        resolveTxt: async (n) => {
          if (n !== "sel._domainkey.example.jp") throw new Error("ENOTFOUND");
          return [txt];
        },
        resolveMx: async () => [],
      },
    });
    const fc = await createFrozenContract(env, { parties });
    if (enable) {
      setReceiveDomain(env.db, "confirm.example.jp", new Date());
      const t = createAdminTestRequest(env.db, { tenantId: fc.tenantId, now: new Date() });
      recordAdminTestResult(env.db, t.id, { from: "x@example.jp", nameClass: "domain", dkimDomain: "example.jp", entrance: "https", receivedAt: new Date().toISOString() }, new Date());
      setEmailConfirmEnabled(env.db, true, new Date());
    }
    return { env, fc };
  }

  /** Sends the prefilled mail from A, DKIM-signed by example.jp, with a relay's Received header on top. */
  async function sendConfirmation(env: TestEnv, token: string) {
    const s = (await (await callApi(env.app, `/sign/${token}/email-confirmation/start`, { method: "POST" })).json()) as { to: string; body: string };
    const raw =
      `From: ${A.email}\r\nTo: ${s.to}\r\nSubject: ${encodedWord(CONFIRMATION_SUBJECT)}\r\n` +
      `Content-Type: text/plain; charset=utf-8\r\n\r\n${Buffer.from(s.body, "utf8").toString("latin1")}\r\n`;
    const signed = await signMailForTest(raw, { d: "example.jp", s: "sel", key: key.privateKey, alg: "ed25519-sha256" });
    const res = await receiveInboundMail(
      { db: env.db, blobStore: env.deps.blobStore, resolveTxt: async () => [txt] },
      { envelopeTo: s.to, raw: Buffer.from(`${RELAY}\r\n${signed}`, "latin1"), entrance: "https" }
    );
    expect(res).toMatchObject({ result: "confirmed" });
  }

  function expectConfirmedFiles(files: Record<string, Uint8Array>, dir: string) {
    const mail = files[dir + "email-confirmation.eml"];
    const keyRecord = files[dir + "email-dkim-key.txt"];
    expect(mail).toBeDefined();
    expect(Buffer.from(keyRecord!).toString("utf8")).toBe(txt);
    const intent = intentOf(files, dir).emailConfirmation!;
    const entry = manifestOf(files).signers.find((s) => dir.endsWith(`-${s.signer_id}/`))!.email_confirmation!;
    expect(intent).toMatchObject({ status: "confirmed", nameClass: "domain", dkimDomain: "example.jp", dkimSelector: "sel", mailSha256: sha256Hex(mail!) });
    expect(entry).toEqual({
      status: "confirmed",
      name_class: "domain",
      dkim_domain: "example.jp",
      dkim_selector: "sel",
      mail_sha256: sha256Hex(mail!),
      dkim_key_record_sha256: sha256Hex(keyRecord!),
      received_at: intent["receivedAt"] as string,
      email: A.email,
    });
    for (const [name, bytes] of Object.entries(files)) expect({ name, relay: Buffer.from(bytes).includes("Received:") }).toEqual({ name, relay: false });
  }

  test("seals the minimized mail and key for a confirmed signer", async () => {
    const { env, fc } = await setup("eec-confirmed", true);
    try {
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      await sendConfirmation(env, token);
      await confirmIntentWithPasskey(env, token, auth);
      const { zipBytes, files } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      expectConfirmedFiles(files, consentDir(fc, 0));
      const report = await verifyEvidencePackageOffline({ zipBytes }, { packageSha256: sha256Hex(zipBytes) }, {}, {}, { capInflatedSize: true });
      expect(report.overallStatus).toBe("valid");
    } finally {
      env.close();
    }
  });

  test("seals the mail again in a second contract", async () => {
    const { env, fc } = await setup("eec-second", true);
    try {
      const auth = await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      await sendConfirmation(env, fc.signers[0]!.inviteToken);
      await confirmIntentWithPasskey(env, fc.signers[0]!.inviteToken, auth);
      const fc2 = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: fc.ownerUserId, parties: [A] });
      const token2 = fc2.signers[0]!.inviteToken;
      declareSignerIdentityAndReview(env.deps, { inviteToken: token2, declaredName: A.displayName, declaredOrganization: A.organizationName, declaredTitle: "担当" });
      await confirmIntentWithPasskey(env, token2, auth);
      const first = loadEvidenceZip(env, sealedPackageId(env, fc.contractId)).files;
      const second = loadEvidenceZip(env, sealedPackageId(env, fc2.contractId)).files;
      expectConfirmedFiles(second, consentDir(fc2, 0));
      expect(second[consentDir(fc2, 0) + "email-confirmation.eml"]).toEqual(first[consentDir(fc, 0) + "email-confirmation.eml"]!);
    } finally {
      env.close();
    }
  });

  test("records a skip and not applicable", async () => {
    const { env, fc } = await setup("eec-skip-na", true, [A, B]);
    try {
      const t1 = fc.signers[0]!.inviteToken;
      const auth1 = await registerSignerPasskey(env, t1);
      expect((await callApi(env.app, `/sign/${t1}/email-confirmation/skip`, { body: { confirm: true } })).status).toBe(200);
      await confirmIntentWithPasskey(env, t1, auth1);
      setEmailConfirmEnabled(env.db, false, new Date());
      const t2 = fc.signers[1]!.inviteToken;
      await confirmIntentWithPasskey(env, t2, await registerSignerPasskey(env, t2));
      const { files } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      const m = manifestOf(files);
      expect(m.signers.map((s) => s.email_confirmation)).toEqual([{ status: "skipped", reason: "signer_cannot_send" }, { status: "not_applicable" }]);
      expect(intentOf(files, consentDir(fc, 0)).emailConfirmation).toEqual({ status: "skipped", reason: "signer_cannot_send" });
      expect(intentOf(files, consentDir(fc, 1)).emailConfirmation).toEqual({ status: "not_applicable" });
      expect(Object.keys(files).filter((n) => n.includes("email-"))).toEqual([]);
    } finally {
      env.close();
    }
  });

  test("writes the email confirmation into the certificate", async () => {
    const { env, fc } = await setup("eec-cert", true);
    try {
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      await sendConfirmation(env, token);
      await confirmIntentWithPasskey(env, token, auth);
      const { files } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      const cert = JSON.parse(Buffer.from(files["completion-certificate.json"]!).toString("utf8")) as {
        schemaVersion: number;
        parties: Array<{ emailConfirmation: Record<string, unknown> }>;
      };
      expect(cert.schemaVersion).toBe(3);
      expect(cert.parties[0]!.emailConfirmation).toEqual({
        status: "confirmed",
        nameClass: "domain",
        dkimDomain: "example.jp",
        label: "確認済み（ドメインの署名: example.jp）",
      });
      const pdf = await getDocument({ data: new Uint8Array(files["completion-certificate.pdf"]!), useSystemFonts: true }).promise;
      let text = "";
      for (let i = 1; i <= pdf.numPages; i++) text += (await (await pdf.getPage(i)).getTextContent()).items.map((it) => ("str" in it ? it.str : "")).join("");
      expect(text).toContain("メールアドレスの確認: 確認済み（ドメインの署名: example.jp）");
    } finally {
      env.close();
    }
  });

  test("shows the state in the contract detail", async () => {
    const { env, fc } = await setup("eec-detail", true, [A, B]);
    try {
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      await sendConfirmation(env, token);
      await confirmIntentWithPasskey(env, token, auth);
      const res = await callApi(env.app, `/contracts/${fc.contractId}`, { session: sessionFor(env, fc.tenantId, fc.ownerUserId) });
      const { signers } = (await res.json()) as { signers: Array<{ emailConfirmation: Record<string, unknown> }> };
      expect(signers[0]!.emailConfirmation).toEqual({
        status: "confirmed",
        nameClass: "domain",
        dkimDomain: "example.jp",
        label: "確認済み（ドメインの署名: example.jp）",
      });
      expect(signers[1]!.emailConfirmation).toEqual({ status: "pending", label: "未確認" });
    } finally {
      env.close();
    }
  });

  test("the manifest says v5 and the intent says v4", async () => {
    const { env, fc } = await setup("eec-versions", false);
    try {
      const token = fc.signers[0]!.inviteToken;
      await confirmIntentWithPasskey(env, token, await registerSignerPasskey(env, token));
      const { files } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      expect(manifestOf(files).protocol_version).toBe("jp-contract-evidence-v5");
      expect(APP_PROTOCOL_CONSTANTS.EVIDENCE_MANIFEST_PROTOCOL_VERSION).toBe("jp-contract-evidence-v5");
      expect(intentOf(files, consentDir(fc, 0)).protocol).toBe("contract-sign-intent-v4");
    } finally {
      env.close();
    }
  });

  test("still verifies a v4 package from v0.6.1", async () => {
    const zipBytes = new Uint8Array(readFileSync(join(FIXTURE, "package.zip")));
    expect(manifestOf(unzipSync(zipBytes)).protocol_version).toBe("jp-contract-evidence-v4");
    const trust = { trustedTsaRootPems: [readFileSync(join(FIXTURE, "tsa-root.pem"), "utf8")], packageSha256: sha256Hex(zipBytes) };
    for (const options of [{}, { capInflatedSize: true }]) {
      const report = await verifyEvidencePackageOffline({ zipBytes }, trust, {}, {}, options);
      expect(report.checks.signerConsents.map((c) => c.status)).toEqual(["valid", "valid"]);
      expect(report.checks.tsaTimestamp.status).toBe("valid");
      expect(report.overallStatus).toBe("valid");
    }
  });

  test("still reports v3 as an older format", async () => {
    const files = unzipSync(new Uint8Array(readFileSync(join(FIXTURE, "package.zip"))));
    const older = zipSync({ ...files, "evidence.cbor": encodeCanonicalCbor({ ...manifestOf(files), protocol_version: "jp-contract-evidence-v3" }) });
    const report = await verifyEvidencePackageOffline({ zipBytes: older }, {});
    expect(report.overallStatus).toBe("indeterminate");
    expect(report.checks.packageStructure.detail).toStartWith("OLDER_EVIDENCE_FORMAT: jp-contract-evidence-v3");
    expect(report.checks.packageStructure.detail).toContain("Warin v0.5.0");
  });

  test("bounds the confirmation mail by the inbound mail limit on the server", async () => {
    const { env, fc } = await setup("eec-bound", true);
    try {
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      await sendConfirmation(env, token);
      await confirmIntentWithPasskey(env, token, auth);
      const files = loadEvidenceZip(env, sealedPackageId(env, fc.contractId)).files;
      const name = consentDir(fc, 0) + "email-confirmation.eml";
      const sized = (n: number) => zipSync({ ...files, [name]: new Uint8Array(n).fill(0x41) });
      const structure = async (zip: Uint8Array) =>
        (await verifyEvidencePackageOffline({ zipBytes: zip }, {}, {}, {}, { capInflatedSize: true })).checks.packageStructure;
      expect((await structure(sized(9 * 1024))).status).toBe("valid");
      const over = await structure(sized(APP_PROTOCOL_CONSTANTS.MAX_INBOUND_MAIL_BYTES + 1));
      expect(over.status).toBe("indeterminate");
      expect(over.detail).toStartWith(`ARCHIVE_TOO_LARGE: ${name} is too large`);
    } finally {
      env.close();
    }
  });

  /** A consent given before the upgrade: the stored intent is v3, with no emailConfirmation. */
  async function confirmV3Intent(env: TestEnv, token: string, auth: TestVirtualAuthenticator) {
    const intent = await createSigningIntentChallenge(env.deps, { inviteToken: token });
    const { emailConfirmation: _, ...rest } = intent.intentPayload as unknown as Record<string, unknown>;
    const json = canonicalizeJcs({ ...rest, protocol: "contract-sign-intent-v3" });
    const hash = sha256Hex(json);
    const challenge = Buffer.from(hash, "hex").toString("base64url");
    env.db.query("UPDATE webauthn_challenges SET challenge = ?1, challenge_hash = ?2 WHERE id = ?3").run(challenge, sha256Hex(challenge), intent.webauthn.challengeId);
    env.db
      .query("UPDATE signature_intents SET canonical_intent_json = ?1, canonical_intent_hash = ?2, webauthn_challenge_hash = ?3 WHERE id = ?4")
      .run(json, hash, sha256Hex(challenge), intent.intentId);
    await confirmSigningIntent(env.deps, {
      inviteToken: token,
      intentId: intent.intentId,
      webauthnChallengeId: intent.webauthn.challengeId,
      webauthnResponse: await auth.authenticate(challenge, TEST_ORIGIN, TEST_RP_ID),
      mldsa65SignatureB64: await pqConsentSignatureB64(auth, hash),
    });
  }

  test("seals and verifies a signer who consented before the upgrade", async () => {
    const { env, fc } = await setup("eec-upgrade", false, [A, B]);
    try {
      await confirmV3Intent(env, fc.signers[0]!.inviteToken, await registerSignerPasskey(env, fc.signers[0]!.inviteToken));
      await confirmIntentWithPasskey(env, fc.signers[1]!.inviteToken, await registerSignerPasskey(env, fc.signers[1]!.inviteToken));
      const { zipBytes, files } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      expect(intentOf(files, consentDir(fc, 0)).protocol).toBe("contract-sign-intent-v3");
      expect(manifestOf(files).signers.map((s) => s.email_confirmation)).toEqual([undefined, { status: "not_applicable" }]);
      const report = await verifyEvidencePackageOffline({ zipBytes }, { packageSha256: sha256Hex(zipBytes) });
      expect(report.checks.signerConsents.map((c) => c.status)).toEqual(["valid", "valid"]);
      expect(report.overallStatus).toBe("valid");
    } finally {
      env.close();
    }
  });
});
