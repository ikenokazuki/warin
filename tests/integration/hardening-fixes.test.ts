import { describe, expect, test } from "bun:test";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as UPNGNamespace from "@pdf-lib/upng";
const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ??
  UPNGNamespace) as typeof UPNGNamespace;
import { PDFDocument, StandardFonts } from "pdf-lib";
import { createApp } from "../../src/api/app.ts";
import { loadAppConfig } from "../../src/config/env.ts";
import {
  addContractSigner,
  completeSignerSignature,
  confirmSigningIntent,
  createDraftContract,
  createInviteSignerWebAuthnRegOptions,
  createSigningIntentChallenge,
  declareSignerIdentityAndReview,
  initializeTenantAndOwner,
  prepareAndFreezeContract,
  saveStampFields,
  uploadContractPdf,
  verifyInviteSignerWebAuthnReg,
  type WorkflowDeps,
} from "../../src/contracts/workflow.ts";
import { issueSignatureInvite } from "../../src/auth/invitations.ts";
import { openDatabase } from "../../src/db/database.ts";
import { issueCompletionCertificate } from "../../src/evidence/completion-certificate.ts";
import {
  buildSaltedCoreCommitment,
  requestAndRecordTimestamp,
  type TimestampProvider,
} from "../../src/evidence/tsa.ts";
import { derToPem } from "../../src/pdf/signing/pades.ts";
import { validatePdfSignaturesOffline } from "../../src/pdf/signing/validation.ts";
import type { SignerClient } from "../../src/process/uds-client.ts";
import type { UdsRequest, UdsResponse } from "../../src/process/uds-protocol.ts";
import { WorkerJournal } from "../../src/signer/journal.ts";
import { LocalEncryptedKeyProvider } from "../../src/signer/key-provider.ts";
import { DirectWorkerSignerClient, SignerWorkerCore } from "../../src/signer/worker.ts";
import { EncryptedBlobStore } from "../../src/storage/encrypted-blob-store.ts";
import { enrollSignerPqKey, pqConsentSignatureB64 } from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

const webcrypto = globalThis.crypto;
pkijs.setEngine(
  "bun-webcrypto",
  webcrypto as unknown as pkijs.ICryptoEngine,
  new pkijs.CryptoEngine({
    name: "bun-webcrypto",
    crypto: webcrypto,
    subtle: webcrypto.subtle,
  })
);

async function createTestTsa(): Promise<{ rootPem: string; provider: TimestampProvider }> {
  const alg = {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  };
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = new Date(now.getTime() + 365 * 24 * 3600_000);

  const caKeys = (await webcrypto.subtle.generateKey(alg, true, ["sign", "verify"])) as CryptoKeyPair;
  const caCert = new pkijs.Certificate();
  caCert.version = 2;
  caCert.serialNumber = new asn1js.Integer({ valueHex: crypto.randomBytes(8).buffer });
  caCert.issuer.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: "Test TSA Root CA" }) })
  );
  caCert.subject = caCert.issuer;
  caCert.notBefore.value = notBefore;
  caCert.notAfter.value = notAfter;
  caCert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.19",
      critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: true }).toSchema().toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.15",
      critical: true,
      extnValue: new asn1js.BitString({ valueHex: new Uint8Array([0b00000110]) }).toBER(false),
    }),
  ];
  await caCert.subjectPublicKeyInfo.importKey(caKeys.publicKey);
  await caCert.sign(caKeys.privateKey, "SHA-256");
  const rootPem = derToPem(new Uint8Array(caCert.toSchema().toBER(false)), "CERTIFICATE");

  const tsaKeys = (await webcrypto.subtle.generateKey(alg, true, ["sign", "verify"])) as CryptoKeyPair;
  const tsaCert = new pkijs.Certificate();
  tsaCert.version = 2;
  tsaCert.serialNumber = new asn1js.Integer({ valueHex: crypto.randomBytes(8).buffer });
  tsaCert.issuer = caCert.subject;
  tsaCert.subject.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: "Test TSA Signer" }) })
  );
  tsaCert.notBefore.value = notBefore;
  tsaCert.notAfter.value = notAfter;
  tsaCert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.19",
      critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: false }).toSchema().toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.15",
      critical: true,
      extnValue: new asn1js.BitString({ valueHex: new Uint8Array([0b10000000]) }).toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.37",
      critical: true,
      extnValue: new pkijs.ExtKeyUsage({ keyPurposes: ["1.3.6.1.5.5.7.3.8"] }).toSchema().toBER(false),
    }),
  ];
  await tsaCert.subjectPublicKeyInfo.importKey(tsaKeys.publicKey);
  await tsaCert.sign(caKeys.privateKey, "SHA-256");

  const provider: TimestampProvider = {
    providerId: "digicert",
    async submit(tsqDer: Uint8Array): Promise<Uint8Array> {
      const reqAsn1 = asn1js.fromBER(tsqDer.slice().buffer);
      const tsReq = new pkijs.TimeStampReq({ schema: reqAsn1.result });

      const tstInfo = new pkijs.TSTInfo({
        version: 1,
        policy: "1.2.3.4.1",
        messageImprint: tsReq.messageImprint,
        serialNumber: new asn1js.Integer({ valueHex: crypto.randomBytes(8).buffer }),
        genTime: new Date(),
        ...(tsReq.nonce ? { nonce: tsReq.nonce } : {}),
      });
      const tstRaw = new Uint8Array(tstInfo.toSchema().toBER(false));
      const tstDigest = new Uint8Array(crypto.createHash("sha256").update(tstRaw).digest());

      const signedAttrs = new pkijs.SignedAndUnsignedAttributes({
        type: 0,
        attributes: [
          new pkijs.Attribute({
            type: "1.2.840.113549.1.9.3",
            values: [new asn1js.ObjectIdentifier({ value: "1.2.840.113549.1.9.16.1.4" })],
          }),
          new pkijs.Attribute({
            type: "1.2.840.113549.1.9.4",
            values: [new asn1js.OctetString({ valueHex: tstDigest.buffer })],
          }),
        ],
      });

      const signedData = new pkijs.SignedData({
        version: 3,
        encapContentInfo: new pkijs.EncapsulatedContentInfo({
          eContentType: "1.2.840.113549.1.9.16.1.4",
          eContent: new asn1js.OctetString({ valueHex: tstRaw.buffer }),
        }),
        certificates: [tsaCert, caCert],
        signerInfos: [
          new pkijs.SignerInfo({
            version: 1,
            sid: new pkijs.IssuerAndSerialNumber({
              issuer: tsaCert.issuer,
              serialNumber: tsaCert.serialNumber,
            }),
            signedAttrs,
          }),
        ],
      });

      await signedData.sign(tsaKeys.privateKey, 0, "SHA-256");

      const tsResp = new pkijs.TimeStampResp({
        status: new pkijs.PKIStatusInfo({ status: 0 }),
        timeStampToken: new pkijs.ContentInfo({
          contentType: pkijs.ContentInfo.SIGNED_DATA,
          content: signedData.toSchema(true),
        }),
      });
      return new Uint8Array(tsResp.toSchema().toBER(false));
    },
  };

  return { rootPem, provider };
}

async function makeSimplePdf(): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const page = doc.addPage([595, 842]);
  page.drawText("Hardening Integration Test", { x: 40, y: 780, size: 14, font });
  return new Uint8Array(await doc.save());
}

describe("Integration: TSA Verify/Retry, Stages Contract Scoping, Sequence Enforcement & Concurrent Signing", () => {
  test("TSA verify/retry endpoints verify stored commitmentPreimage & detect tampered tokens", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-tsa-api-"));
    try {
      const dataMwk = new Uint8Array(crypto.randomBytes(32));
      const signingKek = new Uint8Array(crypto.randomBytes(32));
      const db = openDatabase(join(dir, "db.sqlite"));
      const blobStore = new EncryptedBlobStore(join(dir, "blobs"), dataMwk, 1);
      const keyProvider = new LocalEncryptedKeyProvider(join(dir, "keys"), signingKek);
      await keyProvider.ensureInitialized("TSA Test Org");
      const worker = new SignerWorkerCore(keyProvider, new WorkerJournal(join(dir, "ops.journal")));
      const signerClient = new DirectWorkerSignerClient(worker);

      const { rootPem, provider } = await createTestTsa();
      let failNext = true;
      const flakyProvider: TimestampProvider = {
        providerId: "digicert",
        async submit(tsqDer, endpoint) {
          if (failNext) {
            failNext = false;
            throw new Error("TSA_HTTP_503");
          }
          return provider.submit(tsqDer, endpoint);
        },
      };

      const cfg = loadAppConfig({
        dataDir: dir,
        dbPath: join(dir, "db.sqlite"),
        blobsDir: join(dir, "blobs"),
        backupsDir: join(dir, "backups"),
        staticDir: join(process.cwd(), "dist/public"),
        rpId: "127.0.0.1",
        expectedOrigin: "http://127.0.0.1",
        secureCookies: false,
      });

      const app = createApp({
        config: cfg,
        db,
        blobStore,
        signerClient,
        dataMwk32: dataMwk,
        tsaProvider: flakyProvider,
        tsaTrustedRootPem: rootPem,
      });

      const initRes = await app.fetch(
        new Request("http://127.0.0.1/api/v1/setup/initialize", {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1" },
          body: JSON.stringify({ tenantName: "TSA Corp", ownerDisplayName: "Owner", ownerEmailNormalized: "owner@tsa.example.jp" }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(initRes.status).toBe(201);
      const cookie = (initRes.headers.get("set-cookie") ?? "").split(";")[0]!;
      const { csrfToken } = (await initRes.json()) as { csrfToken: string };
      const headers = {
        "Content-Type": "application/json",
        Cookie: cookie,
        "X-CSRF-Token": csrfToken,
        Origin: "http://127.0.0.1",
      };

      const createRes = await app.fetch(
        new Request("http://127.0.0.1/api/v1/contracts", {
          method: "POST",
          headers,
          body: JSON.stringify({
            title: "TSA Contract",
            counterpartyName: "Partner",
            transactionDate: "2026-12-12",
          }),
        }),
        { peerIp: "127.0.0.1" }
      );
      const { contractId } = (await createRes.json()) as { contractId: string };

      db.query(
        "UPDATE timestamp_provider_settings SET enabled = 1, admin_consented_at = ?1, consent_version = 'v1' WHERE provider_id = 'digicert'"
      ).run(new Date().toISOString());

      const commitment = buildSaltedCoreCommitment({
        contractId,
        documentVersion: 1,
        finalPdfSha256: "a".repeat(64),
        padesSignaturesSha256: ["b".repeat(64)],
        stageAttestationHashes: ["c".repeat(64)],
        auditChainRoot: "d".repeat(64),
      });

      const failedReceipt = await requestAndRecordTimestamp(db, {
        contractId,
        commitment,
        provider: flakyProvider,
        trustedRootPem: rootPem,
      });
      expect(failedReceipt!.status).toBe("failed");

      // Retry via HTTP API -> attaches valid RFC 3161 response
      const retryRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/timestamps/${failedReceipt!.id}/retry`, {
          method: "POST",
          headers,
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(retryRes.status).toBe(200);
      expect(await retryRes.json()).toEqual({ ok: true, status: "attached" });

      // Verify via GET /api/v1/timestamps/:receiptId/verify -> valid!
      const verifyRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/timestamps/${failedReceipt!.id}/verify`, {
          headers: { Cookie: cookie },
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(verifyRes.status).toBe(200);
      const verifyBody = (await verifyRes.json()) as { status: string; reason: string };
      expect(verifyBody.status).toBe("valid");
      expect(verifyBody.reason).toBe("VERIFIED_OFFLINE");

      // Corrupt token_blob -> verify returns invalid
      const storedRow = db
        .query("SELECT token_blob FROM timestamp_receipts WHERE id = ?1")
        .get(failedReceipt!.id) as { token_blob: Uint8Array };
      const tampered = new Uint8Array(storedRow.token_blob);
      tampered[tampered.length - 10] = (tampered[tampered.length - 10] ?? 0) ^ 0xff;
      db.query("UPDATE timestamp_receipts SET token_blob = ?1 WHERE id = ?2").run(
        tampered,
        failedReceipt!.id
      );

      const tamperedRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/timestamps/${failedReceipt!.id}/verify`, {
          headers: { Cookie: cookie },
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(tamperedRes.status).toBe(200);
      const tamperedBody = (await tamperedRes.json()) as { status: string };
      expect(tamperedBody.status).toBe("invalid");

      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Stages API isolates events per contract, and signing enforces sequence + concurrency lock + rollback", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-seq-lock-"));
    try {
      const dataMwk = new Uint8Array(crypto.randomBytes(32));
      const signingKek = new Uint8Array(crypto.randomBytes(32));
      const db = openDatabase(join(dir, "db.sqlite"));
      const blobStore = new EncryptedBlobStore(join(dir, "blobs"), dataMwk, 1);
      const keyProvider = new LocalEncryptedKeyProvider(join(dir, "keys"), signingKek);
      await keyProvider.ensureInitialized("Sequence Lock Org");
      const worker = new SignerWorkerCore(keyProvider, new WorkerJournal(join(dir, "ops.journal")));
      const baseClient = new DirectWorkerSignerClient(worker);

      let delayMs = 0;
      let forceFailNextPades = false;
      const controllableClient: SignerClient = {
        async send(req: UdsRequest): Promise<UdsResponse> {
          if (req.op === "sign-pades" && delayMs > 0) {
            await Bun.sleep(delayMs);
          }
          if (req.op === "sign-pades" && forceFailNextPades) {
            forceFailNextPades = false;
            throw new Error("SIMULATED_WORKER_CRASH");
          }
          return baseClient.send(req);
        },
      };

      const cfg = loadAppConfig({
        dataDir: dir,
        dbPath: join(dir, "db.sqlite"),
        blobsDir: join(dir, "blobs"),
        backupsDir: join(dir, "backups"),
        staticDir: join(process.cwd(), "dist/public"),
        rpId: "127.0.0.1",
        expectedOrigin: "http://127.0.0.1",
        secureCookies: false,
      });

      const app = createApp({
        config: cfg,
        db,
        blobStore,
        signerClient: controllableClient,
        dataMwk32: dataMwk,
      });

      const initRes = await app.fetch(
        new Request("http://127.0.0.1/api/v1/setup/initialize", {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1" },
          body: JSON.stringify({ tenantName: "Seq Corp", ownerDisplayName: "Owner", ownerEmailNormalized: "owner@seq.example.jp" }),
        }),
        { peerIp: "127.0.0.1" }
      );
      const cookie = (initRes.headers.get("set-cookie") ?? "").split(";")[0]!;
      const { csrfToken, tenantId, ownerUserId } = (await initRes.json()) as {
        csrfToken: string;
        tenantId: string;
        ownerUserId: string;
      };

      const deps: WorkflowDeps = {
        db,
        blobStore,
        signerClient: controllableClient,
        dataMwk32: dataMwk,
        rpId: "127.0.0.1",
        expectedOrigin: "http://127.0.0.1",
        rpName: "Seq Corp",
      };

      // Setup Contract A (2 signers) and Contract B (1 signer)
      const pdfBytes = await makeSimplePdf();
      const { contractId: contractA } = createDraftContract(deps, {
        tenantId,
        createdByUserId: ownerUserId,
        actorRole: "owner",
        title: "Contract A",
        contractNumber: "A-001",
        contractType: "msa",
        counterpartyName: "Company A",
        transactionDate: "2026-12-12",
      });
      uploadContractPdf(deps, {
        tenantId,
        contractId: contractA,
        actorUserId: ownerUserId,
        actorRole: "owner",
        filename: "a.pdf",
        pdfBytes,
      });
      const s1 = addContractSigner(deps, {
        tenantId,
        contractId: contractA,
        sequence: 1,
        roleLabel: "甲",
        displayName: "Signer One",
        organizationName: "Seq Corp",
        emailNormalized: "signer1@seq.example.jp",
        identityAssuranceMethod: "known_contact_verified",
        identityAssuranceNote: "Verified",
        checkedByUserId: ownerUserId,
      });
      const s2 = addContractSigner(deps, {
        tenantId,
        contractId: contractA,
        sequence: 2,
        roleLabel: "乙",
        displayName: "Signer Two",
        organizationName: "Company A",
        emailNormalized: "signer2@a.example.jp",
        identityAssuranceMethod: "known_contact_verified",
        identityAssuranceNote: "Verified",
        checkedByUserId: ownerUserId,
      });
      saveStampFields(deps, { tenantId, contractId: contractA, fields: [] });
      await prepareAndFreezeContract(deps, {
        tenantId,
        contractId: contractA,
        actorUserId: ownerUserId,
        actorRole: "owner",
      });

      const inv1 = issueSignatureInvite(db, { contractSignerId: s1.contractSignerId });
      const inv2 = issueSignatureInvite(db, { contractSignerId: s2.contractSignerId });

      // Contract B in same tenant
      const { contractId: contractB } = createDraftContract(deps, {
        tenantId,
        createdByUserId: ownerUserId,
        actorRole: "owner",
        title: "Contract B",
        contractNumber: "B-001",
        contractType: "nda",
        counterpartyName: "Company B",
        transactionDate: "2026-12-12",
      });
      const docB = uploadContractPdf(deps, {
        tenantId,
        contractId: contractB,
        actorUserId: ownerUserId,
        actorRole: "owner",
        filename: "b.pdf",
        pdfBytes,
      });
      const sb = addContractSigner(deps, {
        tenantId,
        contractId: contractB,
        sequence: 1,
        roleLabel: "Signer B",
        displayName: "Signer B",
        organizationName: "Company B",
        emailNormalized: "signer-b@b.example.jp",
        identityAssuranceMethod: "known_contact_verified",
        identityAssuranceNote: "Verified",
        checkedByUserId: ownerUserId,
      });
      saveStampFields(deps, { tenantId, contractId: contractB, fields: [] });
      await prepareAndFreezeContract(deps, {
        tenantId,
        contractId: contractB,
        actorUserId: ownerUserId,
        actorRole: "owner",
      });
      const invB = issueSignatureInvite(db, { contractSignerId: sb.contractSignerId });

      // Complete Contract B fully
      declareSignerIdentityAndReview(deps, {
        inviteToken: invB.rawToken,
        declaredName: "Signer B",
        declaredOrganization: "Company B",
        declaredTitle: "Lead",
      });
      const authB = new TestVirtualAuthenticator();
      await authB.init();
      const regB = await createInviteSignerWebAuthnRegOptions(deps, invB.rawToken);
      await verifyInviteSignerWebAuthnReg(deps, {
        inviteToken: invB.rawToken,
        challengeId: regB.challengeId,
        response: await authB.register(regB.options.challenge, deps.expectedOrigin, deps.rpId),
      });
      await enrollSignerPqKey(deps, invB.rawToken, authB);
      const intentB = await createSigningIntentChallenge(deps, { inviteToken: invB.rawToken });
      await confirmSigningIntent(deps, {
        inviteToken: invB.rawToken,
        intentId: intentB.intentId,
        webauthnChallengeId: intentB.webauthn!.challengeId,
        webauthnResponse: await authB.authenticate(
          intentB.webauthn!.options.challenge,
          deps.expectedOrigin,
          deps.rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(authB, intentB.canonicalIntentHash),
      });
      await completeSignerSignature(deps, { inviteToken: invB.rawToken, intentId: intentB.intentId });

      // Prepare both signers on Contract A up to INTENT_CONFIRMED
      declareSignerIdentityAndReview(deps, {
        inviteToken: inv2.rawToken,
        declaredName: "Signer Two",
        declaredOrganization: "Company A",
        declaredTitle: "VP",
      });
      const auth2 = new TestVirtualAuthenticator();
      await auth2.init();
      const reg2 = await createInviteSignerWebAuthnRegOptions(deps, inv2.rawToken);
      await verifyInviteSignerWebAuthnReg(deps, {
        inviteToken: inv2.rawToken,
        challengeId: reg2.challengeId,
        response: await auth2.register(reg2.options.challenge, deps.expectedOrigin, deps.rpId),
      });
      await enrollSignerPqKey(deps, inv2.rawToken, auth2);
      const intent2 = await createSigningIntentChallenge(deps, { inviteToken: inv2.rawToken });
      await confirmSigningIntent(deps, {
        inviteToken: inv2.rawToken,
        intentId: intent2.intentId,
        webauthnChallengeId: intent2.webauthn!.challengeId,
        webauthnResponse: await auth2.authenticate(
          intent2.webauthn!.options.challenge,
          deps.expectedOrigin,
          deps.rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth2, intent2.canonicalIntentHash),
      });

      // Sequence enforcement: Signer 2 attempting completion before Signer 1 must return 409 conflict
      const earlyS2Res = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${inv2.rawToken}/complete`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1" },
          body: JSON.stringify({ intentId: intent2.intentId }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(earlyS2Res.status).toBe(409);
      const earlyS2Err = (await earlyS2Res.json()) as { error: string };
      expect(earlyS2Err.error).toBe("PRIOR_SIGNER_NOT_COMPLETED_CONFLICT");

      // Stages API isolation check: Contract A must never include Contract B object IDs
      const stagesARes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/contracts/${contractA}/stages`, {
          headers: { Cookie: cookie },
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(stagesARes.status).toBe(200);
      const stagesA = (await stagesARes.json()) as {
        events: Array<{ object_id: string }>;
        attestations: Array<{ id: string }>;
      };
      const returnedObjectIds = new Set(stagesA.events.map((e) => e.object_id));
      expect(returnedObjectIds.has(contractA)).toBe(true);
      expect(returnedObjectIds.has(contractB)).toBe(false);
      expect(returnedObjectIds.has(docB.documentId)).toBe(false);
      expect(returnedObjectIds.has(sb.contractSignerId)).toBe(false);
      expect(returnedObjectIds.has(intentB.intentId)).toBe(false);

      // Prepare Signer 1
      declareSignerIdentityAndReview(deps, {
        inviteToken: inv1.rawToken,
        declaredName: "Signer One",
        declaredOrganization: "Seq Corp",
        declaredTitle: "CEO",
      });
      const auth1 = new TestVirtualAuthenticator();
      await auth1.init();
      const reg1 = await createInviteSignerWebAuthnRegOptions(deps, inv1.rawToken);
      await verifyInviteSignerWebAuthnReg(deps, {
        inviteToken: inv1.rawToken,
        challengeId: reg1.challengeId,
        response: await auth1.register(reg1.options.challenge, deps.expectedOrigin, deps.rpId),
      });
      await enrollSignerPqKey(deps, inv1.rawToken, auth1);
      const intent1 = await createSigningIntentChallenge(deps, { inviteToken: inv1.rawToken });
      await confirmSigningIntent(deps, {
        inviteToken: inv1.rawToken,
        intentId: intent1.intentId,
        webauthnChallengeId: intent1.webauthn!.challengeId,
        webauthnResponse: await auth1.authenticate(
          intent1.webauthn!.options.challenge,
          deps.expectedOrigin,
          deps.rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth1, intent1.canonicalIntentHash),
      });

      // Worker failure rollback: crash recovers SERVER_SIGNING back to READY_FOR_SIGNATURE
      forceFailNextPades = true;
      await expect(
        completeSignerSignature(deps, { inviteToken: inv1.rawToken, intentId: intent1.intentId })
      ).rejects.toThrow("SIMULATED_WORKER_CRASH");
      const afterFail = db
        .query("SELECT status FROM contracts WHERE id = ?1")
        .get(contractA) as { status: string };
      expect(afterFail.status).toBe("READY_FOR_SIGNATURE");

      // Concurrent serialization: 2 simultaneous invocations -> 1 succeeds, 1 rejected with CONFLICT
      delayMs = 120;
      const [c1, c2] = await Promise.allSettled([
        completeSignerSignature(deps, { inviteToken: inv1.rawToken, intentId: intent1.intentId }),
        completeSignerSignature(deps, { inviteToken: inv1.rawToken, intentId: intent1.intentId }),
      ]);
      delayMs = 0;

      const fulfilledCount = [c1, c2].filter((r) => r.status === "fulfilled").length;
      const rejectedReasons = [c1, c2]
        .filter((r): r is PromiseRejectedResult => r.status === "rejected")
        .map((r) => (r.reason instanceof Error ? r.reason.message : String(r.reason)));
      expect(fulfilledCount).toBe(1);
      expect(rejectedReasons.length).toBe(1);
      expect(rejectedReasons[0]).toContain("CONFLICT");

      const sigCount = (
        db.query("SELECT COUNT(*) AS cnt FROM pdf_signatures WHERE contract_id = ?1").get(contractA) as {
          cnt: number;
        }
      ).cnt;
      expect(sigCount).toBe(1);

      // Now Signer 2 completes in proper sequence
      const s2Complete = await completeSignerSignature(deps, {
        inviteToken: inv2.rawToken,
        intentId: intent2.intentId,
      });
      expect(s2Complete.contractCompleted).toBe(true);

      // Verify Contract A stages contains Contract A's completion/evidence & zero Contract B events
      const stagesAFinal = (await (
        await app.fetch(
          new Request(`http://127.0.0.1/api/v1/contracts/${contractA}/stages`, {
            headers: { Cookie: cookie, "X-CSRF-Token": csrfToken },
          }),
          { peerIp: "127.0.0.1" }
        )
      ).json()) as { events: Array<{ event_type: string; object_id: string }> };
      const finalObjIds = new Set(stagesAFinal.events.map((e) => e.object_id));
      expect(stagesAFinal.events.some((e) => e.event_type === "EVIDENCE_PACKAGE_SEALED")).toBe(true);
      expect(finalObjIds.has(contractB)).toBe(false);
      expect(finalObjIds.has(sb.contractSignerId)).toBe(false);
      expect(finalObjIds.has(intentB.intentId)).toBe(false);

      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("PDF download endpoints return HTTP 200 with RFC 5987 Content-Disposition for Japanese filenames", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-filename-"));
    try {
      const dataMwk = new Uint8Array(crypto.randomBytes(32));
      const signingKek = new Uint8Array(crypto.randomBytes(32));
      const db = openDatabase(join(dir, "db.sqlite"));
      const blobStore = new EncryptedBlobStore(join(dir, "blobs"), dataMwk, 1);
      const keyProvider = new LocalEncryptedKeyProvider(join(dir, "keys"), signingKek);
      await keyProvider.ensureInitialized("JP Filename Org");
      const worker = new SignerWorkerCore(keyProvider, new WorkerJournal(join(dir, "ops.journal")));
      const signerClient = new DirectWorkerSignerClient(worker);

      const cfg = loadAppConfig({
        dataDir: dir,
        dbPath: join(dir, "db.sqlite"),
        blobsDir: join(dir, "blobs"),
        backupsDir: join(dir, "backups"),
        staticDir: join(process.cwd(), "dist/public"),
        rpId: "127.0.0.1",
        expectedOrigin: "http://127.0.0.1",
        secureCookies: false,
      });

      const app = createApp({
        config: cfg,
        db,
        blobStore,
        signerClient,
        dataMwk32: dataMwk,
      });

      const initRes = await app.fetch(
        new Request("http://127.0.0.1/api/v1/setup/initialize", {
          method: "POST",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1" },
          body: JSON.stringify({ tenantName: "株式会社テスト", ownerDisplayName: "管理者", ownerEmailNormalized: "owner@test.example.jp" }),
        }),
        { peerIp: "127.0.0.1" }
      );
      const cookie = (initRes.headers.get("set-cookie") ?? "").split(";")[0]!;
      const { csrfToken } = (await initRes.json()) as { csrfToken: string };
      const headers = {
        "Content-Type": "application/json",
        Cookie: cookie,
        "X-CSRF-Token": csrfToken,
        Origin: "http://127.0.0.1",
      };

      const createRes = await app.fetch(
        new Request("http://127.0.0.1/api/v1/contracts", {
          method: "POST",
          headers,
          body: JSON.stringify({
            title: "秘密保持契約",
            counterpartyName: "TWIN PLANET様",
            transactionDate: "2026-12-12",
          }),
        }),
        { peerIp: "127.0.0.1" }
      );
      const { contractId } = (await createRes.json()) as { contractId: string };

      const pdfBytes = await makeSimplePdf();
      const uploadRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/contracts/${contractId}/documents`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            filename: "株式会社テスト様_秘密保持契約書_1209.pdf",
            pdfBase64: Buffer.from(pdfBytes).toString("base64"),
          }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(uploadRes.status).toBe(201);

      const docGetRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/contracts/${contractId}/documents/1`, {
          headers: { Cookie: cookie },
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(docGetRes.status).toBe(200);
      expect(docGetRes.headers.get("content-type")).toBe("application/pdf");
      expect(docGetRes.headers.get("content-disposition")).toContain("filename*=UTF-8''");
      const gotBytes = new Uint8Array(await docGetRes.arrayBuffer());
      expect(Buffer.from(gotBytes.subarray(0, 5)).toString("ascii")).toBe("%PDF-");

      const signerRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/contracts/${contractId}/signers`, {
          method: "POST",
          headers,
          body: JSON.stringify({
            sequence: 1,
            roleLabel: "乙",
            displayName: "署名者",
            organizationName: "相手方",
            emailNormalized: "signer@aite.example.jp",
            identityAssuranceMethod: "known_contact_verified",
            identityAssuranceNote: "確認済み",
          }),
        }),
        { peerIp: "127.0.0.1" }
      );
      const { contractSignerId } = (await signerRes.json()) as { contractSignerId: string };

      await app.fetch(
        new Request(`http://127.0.0.1/api/v1/contracts/${contractId}/prepare`, {
          method: "POST",
          headers,
        }),
        { peerIp: "127.0.0.1" }
      );
      const inviteRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/contracts/${contractId}/invites`, {
          method: "POST",
          headers,
          body: JSON.stringify({ contractSignerId }),
        }),
        { peerIp: "127.0.0.1" }
      );
      const { token } = (await inviteRes.json()) as { token: string };

      const pubDocRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${token}/document`),
        { peerIp: "127.0.0.1" }
      );
      expect(pubDocRes.status).toBe(200);
      expect(pubDocRes.headers.get("content-type")).toBe("application/pdf");
      expect(pubDocRes.headers.get("content-disposition")).toContain("filename*=UTF-8''");
      expect(pubDocRes.headers.get("content-security-policy")).toContain("object-src 'self'");
      expect(docGetRes.headers.get("content-security-policy")).toContain("object-src 'self'");
      const pubBytes = new Uint8Array(await pubDocRes.arrayBuffer());
      expect(Buffer.from(pubBytes.subarray(0, 5)).toString("ascii")).toBe("%PDF-");

      // JSON API keeps strict object-src 'none'
      const listRes = await app.fetch(
        new Request("http://127.0.0.1/api/v1/contracts", { headers: { Cookie: cookie } }),
        { peerIp: "127.0.0.1" }
      );
      expect(listRes.headers.get("content-security-policy")).toContain("object-src 'none'");

      // /auth/me includes tenantName and emailNormalized
      const meRes = await app.fetch(
        new Request("http://127.0.0.1/api/v1/auth/me", { headers: { Cookie: cookie } }),
        { peerIp: "127.0.0.1" }
      );
      expect(meRes.status).toBe(200);
      const meBody = (await meRes.json()) as {
        authenticated: boolean;
        user: { tenantName: string; displayName: string };
      };
      expect(meBody.authenticated).toBe(true);
      expect(meBody.user.tenantName).toBe("株式会社テスト");

      // Logged-in session cookie on /api/v1/sign/* works WITHOUT X-CSRF-Token (self-signing flow),
      // while mismatched Origin is still blocked and non-sign routes still require X-CSRF-Token.
      const signNoCsrf = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${token}/identity`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: cookie,
            Origin: "http://127.0.0.1",
          },
          body: JSON.stringify({ declaredName: "自社署名者" }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(signNoCsrf.status).toBe(200);

      const signBadOrigin = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${token}/identity`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: cookie,
            Origin: "https://evil.example.com",
          },
          body: JSON.stringify({ declaredName: "attacker" }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(signBadOrigin.status).toBe(403);

      const contractNoCsrf = await app.fetch(
        new Request("http://127.0.0.1/api/v1/contracts", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Cookie: cookie,
            Origin: "http://127.0.0.1",
          },
          body: JSON.stringify({
            title: "ShouldFail",
            counterpartyName: "X",
            transactionDate: "2026-12-12",
          }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(contractNoCsrf.status).toBe(403);

      // DELETE signer blocked after prepare (409), allowed in DRAFT
      const delPrepared = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/contracts/${contractId}/signers/${contractSignerId}`, {
          method: "DELETE",
          headers,
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(delPrepared.status).toBe(409);

      const draft2 = (await (
        await app.fetch(
          new Request("http://127.0.0.1/api/v1/contracts", {
            method: "POST",
            headers,
            body: JSON.stringify({
              title: "DraftDeleteSigner",
              counterpartyName: "Y",
              transactionDate: "2026-12-12",
            }),
          }),
          { peerIp: "127.0.0.1" }
        )
      ).json()) as { contractId: string };
      const draftSigner = (await (
        await app.fetch(
          new Request(`http://127.0.0.1/api/v1/contracts/${draft2.contractId}/signers`, {
            method: "POST",
            headers,
            body: JSON.stringify({
              sequence: 1,
              roleLabel: "甲",
              displayName: "仮署名者",
              organizationName: "自社",
              emailNormalized: "kari@jisha.example.jp",
              identityAssuranceMethod: "known_contact_verified",
            }),
          }),
          { peerIp: "127.0.0.1" }
        )
      ).json()) as { contractSignerId: string };
      const delDraftRes = await app.fetch(
        new Request(
          `http://127.0.0.1/api/v1/contracts/${draft2.contractId}/signers/${draftSigner.contractSignerId}`,
          { method: "DELETE", headers }
        ),
        { peerIp: "127.0.0.1" }
      );
      expect(delDraftRes.status).toBe(200);

      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("Counterparty self-stamping API, ownership isolation, and incremental dual PAdES visual stamping", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jc-stamp-inc-"));
    try {
      const db = openDatabase(join(dir, "app.sqlite"));
      const dataMwk = new Uint8Array(crypto.randomBytes(32));
      const signingKek = new Uint8Array(crypto.randomBytes(32));
      const cfg = loadAppConfig({
        dataDir: dir,
        dbPath: join(dir, "app.sqlite"),
        blobsDir: join(dir, "blobs"),
        backupsDir: join(dir, "backups"),
        staticDir: join(process.cwd(), "dist/public"),
        rpId: "127.0.0.1",
        expectedOrigin: "http://127.0.0.1",
        secureCookies: false,
      });
      const blobStore = new EncryptedBlobStore(join(dir, "blobs"), dataMwk, 1);
      const journal = new WorkerJournal(join(dir, "ops.journal"));
      const keyProvider = new LocalEncryptedKeyProvider(join(dir, "keys"), signingKek);
      await keyProvider.ensureInitialized("株式会社印影テスト");
      const worker = new SignerWorkerCore(keyProvider, journal);
      const signerClient = new DirectWorkerSignerClient(worker);
      const deps: WorkflowDeps = {
        db,
        blobStore,
        signerClient,
        dataMwk32: dataMwk,
        rpId: cfg.rpId,
        expectedOrigin: cfg.expectedOrigin,
        rpName: cfg.rpName,
      };
      const app = createApp({
        config: cfg,
        db,
        blobStore,
        signerClient,
        dataMwk32: dataMwk,
      });

      const init = await initializeTenantAndOwner(deps, {
        tenantName: "株式会社印影テスト",
        ownerDisplayName: "オーナー",
        ownerEmailNormalized: "owner@inei.example.jp",
      });
      expect(init.tenantId).toBeTruthy();

      const { contractId } = createDraftContract(deps, {
        tenantId: init.tenantId,
        createdByUserId: init.ownerUserId,
        actorRole: "owner",
        title: "相互押印テスト契約",
        counterpartyName: "株式会社相手方",
        transactionDate: "2026-12-12",
      });

      const srcDoc = await PDFDocument.create();
      srcDoc.addPage([595.28, 841.89]);
      uploadContractPdf(deps, {
        tenantId: init.tenantId,
        contractId,
        actorUserId: init.ownerUserId,
        actorRole: "owner",
        filename: "contract.pdf",
        pdfBytes: new Uint8Array(await srcDoc.save()),
      });

      const s1 = addContractSigner(deps, {
        tenantId: init.tenantId,
        contractId,
        sequence: 1,
        roleLabel: "甲",
        displayName: "自社 太郎",
        organizationName: "株式会社印影テスト",
        emailNormalized: "jisha@inei.example.jp",
        identityAssuranceMethod: "known_contact_verified",
        identityAssuranceNote: "確認済み",
        checkedByUserId: init.ownerUserId,
      });
      const s2 = addContractSigner(deps, {
        tenantId: init.tenantId,
        contractId,
        sequence: 2,
        roleLabel: "乙",
        displayName: "相手 花子",
        organizationName: "株式会社相手方",
        emailNormalized: "aite@aite.example.jp",
        identityAssuranceMethod: "known_contact_verified",
        identityAssuranceNote: "確認済み",
        checkedByUserId: init.ownerUserId,
      });

      saveStampFields(deps, {
        tenantId: init.tenantId,
        contractId,
        fields: [
          {
            fieldId: "s1-stamp",
            pageIndex: 0,
            fieldType: "personal_round",
            signerId: s1.contractSignerId,
            xNorm: 0.2,
            yNorm: 0.7,
            widthNorm: 0.11,
            heightNorm: 0.08,
            rotationDeg: 0,
            appearanceConfig: { colorHex: "#c82828" },
          },
          {
            fieldId: "s2-stamp",
            pageIndex: 0,
            fieldType: "personal_round",
            signerId: s2.contractSignerId,
            xNorm: 0.65,
            yNorm: 0.7,
            widthNorm: 0.11,
            heightNorm: 0.08,
            rotationDeg: 0,
            appearanceConfig: { colorHex: "#1d4e89" },
          },
        ],
      });

      await prepareAndFreezeContract(deps, {
        tenantId: init.tenantId,
        contractId,
        actorUserId: init.ownerUserId,
        actorRole: "owner",
      });

      // Verify frozen PDF has NO stamps burned upfront
      const frozenDoc = db
        .query(
          "SELECT frozen_storage_key, frozen_wrapped_dek_json, frozen_pdf_sha256, encryption_key_version FROM contract_documents WHERE contract_id = ?1"
        )
        .get(contractId) as {
        frozen_storage_key: string;
        frozen_wrapped_dek_json: string;
        frozen_pdf_sha256: string;
        encryption_key_version: number;
      };
      const frozenBytes = blobStore.getBlob(
        frozenDoc.frozen_storage_key,
        frozenDoc.frozen_wrapped_dek_json,
        {
          tenantId: init.tenantId,
          objectId: contractId,
          version: 1,
          contentType: "application/pdf-frozen",
        },
        frozenDoc.frozen_pdf_sha256,
        frozenDoc.encryption_key_version
      );
      expect(Buffer.from(frozenBytes).toString("latin1")).not.toContain("/Subtype /Stamp");

      const inv1 = issueSignatureInvite(db, { contractSignerId: s1.contractSignerId });
      const inv2 = issueSignatureInvite(db, { contractSignerId: s2.contractSignerId });

      // Generate valid transparent 64x64 RGBA PNG via @pdf-lib/upng
      const makePngB64 = (r: number, g: number, b: number) => {
        const rgba = new Uint8Array(64 * 64 * 4);
        for (let i = 0; i < 64 * 64; i++) {
          rgba[i * 4] = r;
          rgba[i * 4 + 1] = g;
          rgba[i * 4 + 2] = b;
          rgba[i * 4 + 3] = i % 2 === 0 ? 220 : 0;
        }
        return Buffer.from(UPNG.encode([rgba.buffer], 64, 64, 0)).toString("base64");
      };
      const png1B64 = makePngB64(200, 40, 40);
      const png2B64 = makePngB64(29, 78, 137);

      // Signer 2 cannot edit Signer 1's stamp field -> 403
      const forbiddenRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${inv2.rawToken}/stamps`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1" },
          body: JSON.stringify({
            fields: [{ fieldId: "s1-stamp", label: "乗っ取り", renderedPngBase64: png2B64 }],
          }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(forbiddenRes.status).toBe(403);

      // Signer 1 customizes own stamp and signs
      const s1StampRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${inv1.rawToken}/stamps`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1" },
          body: JSON.stringify({
            fields: [{ fieldId: "s1-stamp", label: "甲改定印", renderedPngBase64: png1B64 }],
          }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(s1StampRes.status).toBe(200);

      declareSignerIdentityAndReview(deps, {
        inviteToken: inv1.rawToken,
        declaredName: "自社 太郎",
        declaredOrganization: "株式会社印影テスト",
        declaredTitle: "代表",
      });
      const auth1 = new TestVirtualAuthenticator();
      await auth1.init();
      const reg1 = await createInviteSignerWebAuthnRegOptions(deps, inv1.rawToken);
      await verifyInviteSignerWebAuthnReg(deps, {
        inviteToken: inv1.rawToken,
        challengeId: reg1.challengeId,
        response: await auth1.register(reg1.options.challenge, deps.expectedOrigin, deps.rpId),
      });
      await enrollSignerPqKey(deps, inv1.rawToken, auth1);
      const intent1 = await createSigningIntentChallenge(deps, { inviteToken: inv1.rawToken });
      await confirmSigningIntent(deps, {
        inviteToken: inv1.rawToken,
        intentId: intent1.intentId,
        webauthnChallengeId: intent1.webauthn!.challengeId,
        webauthnResponse: await auth1.authenticate(
          intent1.webauthn!.options.challenge,
          deps.expectedOrigin,
          deps.rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth1, intent1.canonicalIntentHash),
      });
      const res1 = await completeSignerSignature(deps, {
        inviteToken: inv1.rawToken,
        intentId: intent1.intentId,
      });
      expect(res1.contractCompleted).toBe(false);

      // GET /sign/:token2/document now serves Signer 1's signed PDF revision
      const s2DocRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${inv2.rawToken}/document`),
        { peerIp: "127.0.0.1" }
      );
      expect(s2DocRes.status).toBe(200);
      const s2DocBytes = new Uint8Array(await s2DocRes.arrayBuffer());
      expect(crypto.createHash("sha256").update(s2DocBytes).digest("hex")).toBe(res1.signedPdfSha256);

      // Signer 2 customizes own stamp and signs (incremental visual stamp + Signature2)
      const s2StampRes = await app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${inv2.rawToken}/stamps`, {
          method: "PUT",
          headers: { "Content-Type": "application/json", Origin: "http://127.0.0.1" },
          body: JSON.stringify({
            fields: [{ fieldId: "s2-stamp", label: "乙独自印", renderedPngBase64: png2B64 }],
          }),
        }),
        { peerIp: "127.0.0.1" }
      );
      expect(s2StampRes.status).toBe(200);

      declareSignerIdentityAndReview(deps, {
        inviteToken: inv2.rawToken,
        declaredName: "相手 花子",
        declaredOrganization: "株式会社相手方",
        declaredTitle: "取締役",
      });
      const auth2 = new TestVirtualAuthenticator();
      await auth2.init();
      const reg2 = await createInviteSignerWebAuthnRegOptions(deps, inv2.rawToken);
      await verifyInviteSignerWebAuthnReg(deps, {
        inviteToken: inv2.rawToken,
        challengeId: reg2.challengeId,
        response: await auth2.register(reg2.options.challenge, deps.expectedOrigin, deps.rpId),
      });
      await enrollSignerPqKey(deps, inv2.rawToken, auth2);
      const intent2 = await createSigningIntentChallenge(deps, { inviteToken: inv2.rawToken });
      await confirmSigningIntent(deps, {
        inviteToken: inv2.rawToken,
        intentId: intent2.intentId,
        webauthnChallengeId: intent2.webauthn!.challengeId,
        webauthnResponse: await auth2.authenticate(
          intent2.webauthn!.options.challenge,
          deps.expectedOrigin,
          deps.rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth2, intent2.canonicalIntentHash),
      });
      const res2 = await completeSignerSignature(deps, {
        inviteToken: inv2.rawToken,
        intentId: intent2.intentId,
      });
      expect(res2.contractCompleted).toBe(true);

      // Verify final PDF contains incremental Stamp annotation + SMask and BOTH signatures validate!
      const finalSigRow = db
        .query(
          "SELECT signed_pdf_storage_key, signed_pdf_wrapped_dek_json, signed_pdf_sha256 FROM pdf_signatures WHERE contract_id = ?1 ORDER BY pdf_revision DESC LIMIT 1"
        )
        .get(contractId) as {
        signed_pdf_storage_key: string;
        signed_pdf_wrapped_dek_json: string;
        signed_pdf_sha256: string;
      };
      const finalPdfBytes = Buffer.from(
        blobStore.getBlob(
          finalSigRow.signed_pdf_storage_key,
          finalSigRow.signed_pdf_wrapped_dek_json,
          { tenantId: init.tenantId, objectId: contractId, version: 1, contentType: "application/pdf" },
          finalSigRow.signed_pdf_sha256
        )
      );

      const finalLatin1 = finalPdfBytes.toString("latin1");
      expect(finalLatin1).toContain("/Subtype /Stamp");
      expect(finalLatin1).toContain("/SMask");

      const padesMat = keyProvider.getActivePadesMaterial();
      const trustedRootCertPem = derToPem(padesMat.caCertDer, "CERTIFICATE");
      const valRes = await validatePdfSignaturesOffline(finalPdfBytes, [trustedRootCertPem]);
      expect(valRes.overallCryptographicValid).toBe(true);
      expect(valRes.signatureCount).toBe(2);
      expect(
        valRes.signatures.every(
          (s) => s.cryptographicValid && s.certificateTrustStatus === "trusted"
        )
      ).toBe(true);

      // Verify failed TSA receipt surfaces failure status and code on Completion Certificate
      const commitment = buildSaltedCoreCommitment({
        contractId,
        documentVersion: 1,
        finalPdfSha256: finalSigRow.signed_pdf_sha256,
        padesSignaturesSha256: [finalSigRow.signed_pdf_sha256],
        stageAttestationHashes: [],
        auditChainRoot: "0".repeat(64),
      });
      const nowIso = new Date().toISOString();
      db.query(
        `INSERT INTO timestamp_receipts (
          id, contract_id, provider_id, provider_endpoint, commitment_version,
          commitment_salt, commitment_preimage_blob, message_imprint_algorithm, message_imprint, nonce,
          request_blob, status, validation_result, failure_code, attempt_count, created_at, updated_at
        ) VALUES (?1, ?2, 'freetsa', 'https://freetsa.org/tsr', 1, ?3, ?4, 'SHA-256', ?5, 'aa', ?6, 'failed', 'indeterminate', 'TSA_HTTP_500', 1, ?7, ?7)`
      ).run(
        crypto.randomUUID(),
        contractId,
        commitment.salt,
        commitment.preimageBytes,
        Buffer.from(commitment.messageImprint).toString("hex"),
        new Uint8Array([0x30, 0x00]),
        nowIso
      );

      const firstCert = db
        .query("SELECT id FROM agreement_completion_certificates WHERE contract_id = ?1 ORDER BY certificate_version DESC LIMIT 1")
        .get(contractId) as { id: string };
      const reissued = await issueCompletionCertificate(db, blobStore, {
        contractId,
        issuedByUserId: init.ownerUserId,
        issuedByRole: "owner",
        supersedesCertificateId: firstCert.id,
        issueReason: "TSA失敗表示テスト",
      });
      expect(reissued.canonicalPayload.tsa.attached).toBe(false);
      expect(reissued.canonicalPayload.tsa.status).toBe("failed");
      expect(reissued.canonicalPayload.tsa.failureCode).toBe("TSA_HTTP_500");
      expect(reissued.canonicalPayload.tsa.note).toContain("TSA取得失敗");

      const certPath = join(dir, "failed-tsa-cert.pdf");
      writeFileSync(certPath, reissued.certificatePdfBytes);
      const pdfTxt = spawnSync("pdftotext", [certPath, "-"], { encoding: "utf8" });
      if (pdfTxt.status === 0) {
        expect(pdfTxt.stdout).toContain("TSA_HTTP_500");
      }

      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
