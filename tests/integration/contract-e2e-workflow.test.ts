import { describe, expect, test } from "bun:test";
import { unzipSync, zipSync } from "fflate";
import * as crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PDFDocument, StandardFonts } from "pdf-lib";
import {
  createWebAuthnRegistrationChallenge,
  verifyAndStoreWebAuthnRegistration,
} from "../../src/auth/webauthn.ts";
import { issueSignatureInvite } from "../../src/auth/invitations.ts";
import {
  createBackupArchive,
  validateAndRestoreBackup,
} from "../../src/backup/backup-service.ts";
import {
  addContractSigner,
  completeSignerSignature,
  confirmSigningIntent,
  createDraftContract,
  createInviteSignerWebAuthnRegOptions,
  createSigningIntentChallenge,
  declareSignerIdentityAndReview,
  exportContractsBulkZip,
  exportContractsCsv,
  initializeTenantAndOwner,
  prepareAndFreezeContract,
  saveStampFields,
  searchContracts,
  uploadContractPdf,
  verifyInviteSignerWebAuthnReg,
  type WorkflowDeps,
} from "../../src/contracts/workflow.ts";
import { openDatabase } from "../../src/db/database.ts";
import { issueCompletionCertificate } from "../../src/evidence/completion-certificate.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import { WorkerJournal } from "../../src/signer/journal.ts";
import { LocalEncryptedKeyProvider } from "../../src/signer/key-provider.ts";
import { DirectWorkerSignerClient, SignerWorkerCore } from "../../src/signer/worker.ts";
import { EncryptedBlobStore } from "../../src/storage/encrypted-blob-store.ts";
import { enrollSignerPqKey, pqConsentSignatureB64 } from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

async function createSamplePdfBytes(): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const page = doc.addPage([595.28, 841.89]);
  page.drawText("Master Services Agreement (E2E Test)", { x: 50, y: 780, size: 16, font });
  page.drawText("Transaction Amount: JPY 1,200,000", { x: 50, y: 750, size: 12, font });
  return new Uint8Array(await doc.save());
}

describe("Phase B1 E2E Integration: Full Contract Lifecycle, Multi-Sig, Evidence Package, CLI, Tamper Detection & Backup/Restore", () => {
  test("Complete multi-signer contract flow -> CLI verify -> 6 tamper detections -> ELB search -> Backup/Restore", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-contract-e2e-"));
    try {
      const dataMwk = new Uint8Array(crypto.randomBytes(32));
      const signingKek = new Uint8Array(crypto.randomBytes(32));

      const db = openDatabase(join(dir, "db/app.sqlite"));
      const blobStore = new EncryptedBlobStore(join(dir, "blobs"), dataMwk, 1);

      const keyProvider = new LocalEncryptedKeyProvider(join(dir, "worker-keys"), signingKek);
      await keyProvider.ensureInitialized("Example Contract Org");
      const journal = new WorkerJournal(join(dir, "worker-journal/ops.journal"));
      const workerCore = new SignerWorkerCore(keyProvider, journal);
      const signerClient = new DirectWorkerSignerClient(workerCore);

      const rpId = "contract.example.jp";
      const expectedOrigin = "https://contract.example.jp";
      const deps: WorkflowDeps = {
        db,
        blobStore,
        signerClient,
        dataMwk32: dataMwk,
        rpId,
        expectedOrigin,
        rpName: "Example Contract Infra",
      };

      // 1. Initialize tenant & owner + register Owner passkey
      const { tenantId, ownerUserId } = await initializeTenantAndOwner(deps, {
        tenantName: "Example Corp",
        ownerDisplayName: "Admin Owner",
        ownerEmailNormalized: "owner@example.jp",
      });

      const ownerAuth = new TestVirtualAuthenticator();
      await ownerAuth.init();
      const ownerRegChallenge = await createWebAuthnRegistrationChallenge(db, {
        flowType: "register_user",
        rpName: deps.rpName,
        rpId,
        expectedOrigin,
        userId: ownerUserId,
        userName: "owner@example.jp",
        userDisplayName: "Admin Owner",
      });
      const ownerRegResp = await ownerAuth.register(
        ownerRegChallenge.options.challenge,
        expectedOrigin,
        rpId
      );
      expect(
        (
          await verifyAndStoreWebAuthnRegistration(db, {
            challengeId: ownerRegChallenge.challengeId,
            flowType: "register_user",
            response: ownerRegResp,
          })
        ).userVerified
      ).toBe(true);

      // 2. Create draft contract, upload PDF, place stamps, register 2 signers, freeze
      const { contractId } = createDraftContract(deps, {
        tenantId,
        createdByUserId: ownerUserId,
        actorRole: "owner",
        title: "業務委託基本契約書",
        contractNumber: "MSA-2026-001",
        contractType: "msa",
        counterpartyName: "株式会社テスト商事",
        transactionDate: "2026-12-12",
        amountMinor: 1200000,
        currency: "JPY",
      });

      const pdfBytes = await createSamplePdfBytes();
      const uploadRes = uploadContractPdf(deps, {
        tenantId,
        contractId,
        actorUserId: ownerUserId,
        actorRole: "owner",
        filename: "msa-2026-001.pdf",
        pdfBytes,
      });
      expect(uploadRes.version).toBe(1);

      const s1 = addContractSigner(deps, {
        tenantId,
        contractId,
        sequence: 1,
        roleLabel: "甲（委託者）",
        displayName: "佐藤一郎",
        organizationName: "Example Corp",
        title: "代表取締役",
        emailNormalized: "sato@example.jp",
        identityAssuranceMethod: "internal_directory_verified",
        identityAssuranceNote: "社内台帳・代表権限確認済み",
        checkedByUserId: ownerUserId,
      });

      const s2 = addContractSigner(deps, {
        tenantId,
        contractId,
        sequence: 2,
        roleLabel: "乙（受託者）",
        displayName: "鈴木花子",
        organizationName: "株式会社テスト商事",
        title: "取締役",
        emailNormalized: "suzuki@test-corp.example.jp",
        identityAssuranceMethod: "known_contact_plus_phone",
        identityAssuranceNote: "既存取引連絡先と電話確認済み",
        checkedByUserId: ownerUserId,
      });

      saveStampFields(deps, {
        tenantId,
        contractId,
        fields: [
          {
            fieldId: "stamp-1",
            pageIndex: 0,
            fieldType: "company_round",
            signerId: s1.contractSignerId,
            xNorm: 0.72,
            yNorm: 0.72,
            widthNorm: 0.12,
            heightNorm: 0.085,
            rotationDeg: 0,
            appearanceConfig: { label: "Example", colorHex: "#c82828" },
          },
          {
            fieldId: "stamp-2",
            pageIndex: 0,
            fieldType: "date_stamp",
            signerId: s2.contractSignerId,
            xNorm: 0.55,
            yNorm: 0.72,
            widthNorm: 0.12,
            heightNorm: 0.085,
            rotationDeg: 0,
            appearanceConfig: { label: "TestCorp", dateText: "2026-12-12" },
          },
        ],
      });

      const frozen = await prepareAndFreezeContract(deps, {
        tenantId,
        contractId,
        actorUserId: ownerUserId,
        actorRole: "owner",
      });
      expect(frozen.frozenPdfSha256.length).toBe(64);

      const inv1 = issueSignatureInvite(db, { contractSignerId: s1.contractSignerId });
      const inv2 = issueSignatureInvite(db, { contractSignerId: s2.contractSignerId });

      // 3. Party 1 (Sato) signs with WebAuthn + intent challenge
      declareSignerIdentityAndReview(deps, {
        inviteToken: inv1.rawToken,
        declaredName: "佐藤 一郎",
        declaredOrganization: "Example Corp",
        declaredTitle: "代表取締役",
      });
      const auth1 = new TestVirtualAuthenticator();
      await auth1.init();
      const reg1Opts = await createInviteSignerWebAuthnRegOptions(deps, inv1.rawToken);
      await verifyInviteSignerWebAuthnReg(deps, {
        inviteToken: inv1.rawToken,
        challengeId: reg1Opts.challengeId,
        response: await auth1.register(reg1Opts.options.challenge, expectedOrigin, rpId),
      });
      await enrollSignerPqKey(deps, inv1.rawToken, auth1);
      const intent1 = await createSigningIntentChallenge(deps, { inviteToken: inv1.rawToken });
      await confirmSigningIntent(deps, {
        inviteToken: inv1.rawToken,
        intentId: intent1.intentId,
        webauthnChallengeId: intent1.webauthn!.challengeId,
        webauthnResponse: await auth1.authenticate(
          intent1.webauthn!.options.challenge,
          expectedOrigin,
          rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth1, intent1.canonicalIntentHash),
      });
      const res1 = await completeSignerSignature(deps, {
        inviteToken: inv1.rawToken,
        intentId: intent1.intentId,
      });
      expect(res1.contractCompleted).toBe(false);

      // 4. Party 2 (Suzuki) signs with WebAuthn -> completes contract & seals Evidence Package!
      declareSignerIdentityAndReview(deps, {
        inviteToken: inv2.rawToken,
        declaredName: "鈴木 花子",
        declaredOrganization: "株式会社テスト商事",
        declaredTitle: "取締役",
      });
      const auth2 = new TestVirtualAuthenticator();
      await auth2.init();
      const reg2Opts = await createInviteSignerWebAuthnRegOptions(deps, inv2.rawToken);
      await verifyInviteSignerWebAuthnReg(deps, {
        inviteToken: inv2.rawToken,
        challengeId: reg2Opts.challengeId,
        response: await auth2.register(reg2Opts.options.challenge, expectedOrigin, rpId),
      });
      await enrollSignerPqKey(deps, inv2.rawToken, auth2);
      const intent2 = await createSigningIntentChallenge(deps, { inviteToken: inv2.rawToken });
      await confirmSigningIntent(deps, {
        inviteToken: inv2.rawToken,
        intentId: intent2.intentId,
        webauthnChallengeId: intent2.webauthn!.challengeId,
        webauthnResponse: await auth2.authenticate(
          intent2.webauthn!.options.challenge,
          expectedOrigin,
          rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth2, intent2.canonicalIntentHash),
      });
      const res2 = await completeSignerSignature(deps, {
        inviteToken: inv2.rawToken,
        intentId: intent2.intentId,
      });
      expect(res2.contractCompleted).toBe(true);
      expect(res2.evidencePackageId).toBeDefined();

      // Signed contract cannot be edited or have PDF uploaded
      expect(() =>
        uploadContractPdf(deps, {
          tenantId,
          contractId,
          actorUserId: ownerUserId,
          actorRole: "owner",
          filename: "evil.pdf",
          pdfBytes,
        })
      ).toThrow(/CONTRACT_IMMUTABLE_IN_STATUS/);

      // 5. Retrieve Evidence Package & verify with Trust Bundle AND without Trust Bundle
      const pkgRow = db
        .query("SELECT * FROM evidence_packages WHERE id = ?1")
        .get(res2.evidencePackageId!) as {
        package_storage_key: string;
        package_wrapped_dek_json: string;
        pqc_key_id: string;
        pqc_key_version: number;
      };
      const pkgZip = blobStore.getBlob(
        pkgRow.package_storage_key,
        pkgRow.package_wrapped_dek_json,
        {
          tenantId,
          objectId: res2.evidencePackageId!,
          version: 1,
          contentType: "application/zip",
        }
      );

      const pqcKeyRow = db
        .query("SELECT public_key_fingerprint FROM crypto_keys WHERE id = ?1 AND key_version = ?2")
        .get(pkgRow.pqc_key_id, pkgRow.pqc_key_version) as { public_key_fingerprint: string };

      const verifiedValid = await verifyEvidencePackageOffline(
        { zipBytes: pkgZip },
        { trustedPqcFingerprints: [pqcKeyRow.public_key_fingerprint] }
      );
      expect(verifiedValid.overallStatus).toBe("valid");
      expect(verifiedValid.checks.padesSignatures.signatureCount).toBe(2);
      expect(verifiedValid.checks.padesSignatures.status).toBe("valid");
      expect(verifiedValid.checks.stageAttestations.verifiedCount).toBeGreaterThanOrEqual(7);
      expect(verifiedValid.checks.auditChain.status).toBe("valid");

      // Without Trust Bundle -> indeterminate (never claims valid!)
      const verifiedNoTrust = await verifyEvidencePackageOffline({ zipBytes: pkgZip }, {});
      expect(verifiedNoTrust.overallStatus).toBe("indeterminate");
      expect(verifiedNoTrust.checks.pqcManifest.status).toBe("indeterminate");

      // Run standalone CLI verifier binary
      const pkgZipPath = join(dir, "exported-evidence.zip");
      const trustJsonPath = join(dir, "trust-bundle.json");
      writeFileSync(pkgZipPath, pkgZip);
      writeFileSync(
        trustJsonPath,
        JSON.stringify({ trustedPqcFingerprints: [pqcKeyRow.public_key_fingerprint] })
      );
      const cliRun = spawnSync(
        "bun",
        ["run", "cli/verify.ts", "--package", pkgZipPath, "--trust-bundle", trustJsonPath, "--json"],
        { cwd: process.cwd(), encoding: "utf8" }
      );
      expect(cliRun.status).toBe(0);
      const cliReport = JSON.parse(cliRun.stdout) as { overallStatus: string };
      expect(cliReport.overallStatus).toBe("valid");

      // Independent Poppler pdfsig validation on extracted document.pdf
      const extracted = unzipSync(pkgZip);
      const extractedPdfPath = join(dir, "extracted-doc.pdf");
      writeFileSync(extractedPdfPath, extracted["document.pdf"]!);
      const directPdfsig = spawnSync("pdfsig", ["-nocert", extractedPdfPath], {
        encoding: "utf8",
      });
      const pdfsigCheck =
        directPdfsig.status === 0
          ? directPdfsig
          : spawnSync("nix-shell", ["-p", "poppler-utils", "--run", `pdfsig -nocert '${extractedPdfPath}'`], {
              encoding: "utf8",
            });
      expect(pdfsigCheck.status).toBe(0);
      expect((pdfsigCheck.stdout.match(/Signature is Valid\./g) ?? []).length).toBe(2);

      // 6. Negative Tamper Tests on Evidence Package
      // 6a. 1-byte flip in document.pdf -> invalid
      const tamperPdfBuf = new Uint8Array(extracted["document.pdf"]!);
      tamperPdfBuf[120] = (tamperPdfBuf[120] ?? 0) ^ 0xff;
      const tamperPdfEntries = { ...extracted, "document.pdf": tamperPdfBuf };
      const tamperPdfRes = await verifyEvidencePackageOffline(
        { zipBytes: zipSync(tamperPdfEntries) },
        { trustedPqcFingerprints: [pqcKeyRow.public_key_fingerprint] }
      );
      expect(tamperPdfRes.overallStatus).toBe("invalid");
      expect(tamperPdfRes.checks.documentHash.status).toBe("invalid");
      expect(tamperPdfRes.checks.padesSignatures.status).toBe("invalid");

      // 6b. 1-byte flip in completion-certificate.pdf -> invalid
      const tamperCertBuf = new Uint8Array(extracted["completion-certificate.pdf"]!);
      tamperCertBuf[50] = (tamperCertBuf[50] ?? 0) ^ 0xff;
      const tamperCertEntries = {
        ...extracted,
        "completion-certificate.pdf": tamperCertBuf,
      };
      const tamperCertRes = await verifyEvidencePackageOffline(
        { zipBytes: zipSync(tamperCertEntries) },
        { trustedPqcFingerprints: [pqcKeyRow.public_key_fingerprint] }
      );
      expect(tamperCertRes.overallStatus).toBe("invalid");
      expect(tamperCertRes.checks.completionCertificate.status).toBe("invalid");

      // 6c. 1-byte flip in a Stage Attestation -> invalid
      const stageKey = Object.keys(extracted).find((k) => k.startsWith("stage-attestations/") && k.endsWith(".cbor"))!;
      const tamperStageBuf = new Uint8Array(extracted[stageKey]!);
      tamperStageBuf[5] = (tamperStageBuf[5] ?? 0) ^ 0xff;
      const tamperStageEntries = { ...extracted, [stageKey]: tamperStageBuf };
      const tamperStageRes = await verifyEvidencePackageOffline(
        { zipBytes: zipSync(tamperStageEntries) },
        { trustedPqcFingerprints: [pqcKeyRow.public_key_fingerprint] }
      );
      expect(tamperStageRes.overallStatus).toBe("invalid");
      expect(tamperStageRes.checks.stageAttestations.status).toBe("invalid");

      // 6d. Delete an audit event line -> invalid
      const auditLines = Buffer.from(extracted["audit-events.jsonl"]!).toString("utf8").trim().split("\n");
      auditLines.splice(2, 1);
      const tamperAuditEntries = {
        ...extracted,
        "audit-events.jsonl": Buffer.from(auditLines.join("\n") + "\n", "utf8"),
      };
      const tamperAuditRes = await verifyEvidencePackageOffline(
        { zipBytes: zipSync(tamperAuditEntries) },
        { trustedPqcFingerprints: [pqcKeyRow.public_key_fingerprint] }
      );
      expect(tamperAuditRes.overallStatus).toBe("invalid");
      expect(tamperAuditRes.checks.auditChain.status).toBe("invalid");

      // 7. Reissue completion certificate -> preserves v1, creates v2 linked via supersedes_certificate_id
      const certV1Row = db
        .query("SELECT id FROM agreement_completion_certificates WHERE contract_id = ?1 AND certificate_version = 1")
        .get(contractId) as { id: string };
      const certV2 = await issueCompletionCertificate(db, blobStore, {
        contractId,
        issuedByUserId: ownerUserId,
        issuedByRole: "owner",
        supersedesCertificateId: certV1Row.id,
        issueReason: "監査提出用再発行",
      });
      expect(certV2.certificateVersion).toBe(2);
      expect(certV2.canonicalPayload.supersedesCertificateId).toBe(certV1Row.id);

      // 8. Electronic Bookkeeping Act search, CSV, and bulk ZIP export
      const searchRes = searchContracts(db, {
        tenantId,
        dateFrom: "2026-12-01",
        dateTo: "2026-12-31",
        amountMin: 1000000,
        amountMax: 2000000,
        counterpartyName: "テスト商事",
      });
      expect(searchRes.total).toBe(1);
      const csv = exportContractsCsv(searchRes.items);
      expect(csv).toContain("MSA-2026-001");
      const bulkZip = exportContractsBulkZip(db, blobStore, { tenantId });
      const bulkEntries = unzipSync(bulkZip);
      expect(bulkEntries["contracts.csv"]).toBeDefined();
      expect(bulkEntries["manifest.json"]).toBeDefined();

      // 9. Backup creation & full restoration into a clean directory
      const backupOut = join(dir, "backup-full.zip");
      createBackupArchive({
        db,
        blobsDir: join(dir, "blobs"),
        workTmpDir: join(dir, "backup-tmp"),
        destinationZipPath: backupOut,
      });

      const restoreDir = join(dir, "restored");
      const restoreReport = await validateAndRestoreBackup({
        backupZipBytes: new Uint8Array(readFileSync(backupOut)),
        targetDir: restoreDir,
        dataMwk32: dataMwk,
        trustedPqcFingerprints: [pqcKeyRow.public_key_fingerprint],
      });
      expect(restoreReport.valid).toBe(true);
      expect(restoreReport.dbIntegrityOk).toBe(true);
      expect(restoreReport.auditChainValid).toBe(true);
      expect(restoreReport.verifiedEvidencePackages).toBe(1);

      // Restoring with wrong DATA_MWK must fail decryption
      const wrongMwkReport = await validateAndRestoreBackup({
        backupZipBytes: new Uint8Array(readFileSync(backupOut)),
        targetDir: join(dir, "restored-bad-key"),
        dataMwk32: new Uint8Array(crypto.randomBytes(32)),
      });
      expect(wrongMwkReport.valid).toBe(false);

      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
