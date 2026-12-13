import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PDFDict, PDFDocument, PDFName } from "pdf-lib";
import {
  addContractSigner,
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
import { WorkerJournal } from "../../src/signer/journal.ts";
import { LocalEncryptedKeyProvider } from "../../src/signer/key-provider.ts";
import { DirectWorkerSignerClient, SignerWorkerCore } from "../../src/signer/worker.ts";
import { EncryptedBlobStore } from "../../src/storage/encrypted-blob-store.ts";
import { enrollSignerPqKey, pqConsentSignatureB64 } from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

describe("Unit: Bundled Japanese TTF Font in Completion Certificates", () => {
  test("Completion Certificate PDF embeds BIZUDGothic without ??? fallback", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-cert-font-"));
    try {
      const dataMwk = new Uint8Array(crypto.randomBytes(32));
      const signingKek = new Uint8Array(crypto.randomBytes(32));
      const db = openDatabase(join(dir, "db.sqlite"));
      const blobStore = new EncryptedBlobStore(join(dir, "blobs"), dataMwk, 1);
      const keyProvider = new LocalEncryptedKeyProvider(join(dir, "keys"), signingKek);
      await keyProvider.ensureInitialized("株式会社日本語テスト");
      const worker = new SignerWorkerCore(keyProvider, new WorkerJournal(join(dir, "ops.journal")));
      const deps: WorkflowDeps = {
        db,
        blobStore,
        signerClient: new DirectWorkerSignerClient(worker),
        dataMwk32: dataMwk,
        rpId: "example.jp",
        expectedOrigin: "https://example.jp",
        rpName: "Test",
      };

      const { tenantId, ownerUserId } = await initializeTenantAndOwner(deps, {
        tenantName: "株式会社日本語テスト",
        ownerDisplayName: "山田太郎",
        ownerEmailNormalized: "yamada@example.jp",
      });
      const { contractId } = createDraftContract(deps, {
        tenantId,
        createdByUserId: ownerUserId,
        actorRole: "owner",
        title: "秘密保持契約書",
        contractNumber: "JP-001",
        contractType: "nda",
        counterpartyName: "株式会社相手方",
        transactionDate: "2026-12-12",
      });
      const srcDoc = await PDFDocument.create();
      srcDoc.addPage([595, 842]);
      uploadContractPdf(deps, {
        tenantId,
        contractId,
        actorUserId: ownerUserId,
        actorRole: "owner",
        filename: "nda.pdf",
        pdfBytes: new Uint8Array(await srcDoc.save()),
      });
      const signer = addContractSigner(deps, {
        tenantId,
        contractId,
        sequence: 1,
        roleLabel: "甲",
        displayName: "田中次郎",
        organizationName: "株式会社相手方",
        emailNormalized: "tanaka@aite.example.jp",
        identityAssuranceMethod: "known_contact_verified",
        identityAssuranceNote: "確認済み",
        checkedByUserId: ownerUserId,
      });
      saveStampFields(deps, { tenantId, contractId, fields: [] });
      await prepareAndFreezeContract(deps, {
        tenantId,
        contractId,
        actorUserId: ownerUserId,
        actorRole: "owner",
      });
      const inv = issueSignatureInvite(db, { contractSignerId: signer.contractSignerId });
      declareSignerIdentityAndReview(deps, {
        inviteToken: inv.rawToken,
        declaredName: "田中次郎",
        declaredOrganization: "株式会社相手方",
        declaredTitle: "部長",
      });
      const auth = new TestVirtualAuthenticator();
      await auth.init();
      const reg = await createInviteSignerWebAuthnRegOptions(deps, inv.rawToken);
      await verifyInviteSignerWebAuthnReg(deps, {
        inviteToken: inv.rawToken,
        challengeId: reg.challengeId,
        response: await auth.register(reg.options.challenge, deps.expectedOrigin, deps.rpId),
      });
      await enrollSignerPqKey(deps, inv.rawToken, auth);
      const intent = await createSigningIntentChallenge(deps, { inviteToken: inv.rawToken });
      await confirmSigningIntent(deps, {
        inviteToken: inv.rawToken,
        intentId: intent.intentId,
        webauthnChallengeId: intent.webauthn!.challengeId,
        webauthnResponse: await auth.authenticate(
          intent.webauthn!.options.challenge,
          deps.expectedOrigin,
          deps.rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(auth, intent.canonicalIntentHash),
      });

      const certRow = db
        .query("SELECT * FROM agreement_completion_certificates WHERE contract_id = ?1")
        .get(contractId) as {
        id: string;
        certificate_version: number;
        certificate_pdf_blob_ref: string;
        certificate_pdf_wrapped_dek: string;
      };
      const certPdf = blobStore.getBlob(
        certRow.certificate_pdf_blob_ref,
        certRow.certificate_pdf_wrapped_dek,
        {
          tenantId,
          objectId: certRow.id,
          version: certRow.certificate_version,
          contentType: "application/pdf",
        }
      );
      const loadedCert = await PDFDocument.load(certPdf);
      let foundBizUd = false;
      for (const [, obj] of loadedCert.context.enumerateIndirectObjects()) {
        if (obj instanceof PDFDict) {
          const baseFont = obj.get(PDFName.of("BaseFont"))?.toString() ?? "";
          const fontName = obj.get(PDFName.of("FontName"))?.toString() ?? "";
          if (baseFont.includes("BIZUDGothic") || fontName.includes("BIZUDGothic")) {
            foundBizUd = true;
            break;
          }
        }
      }
      expect(foundBizUd).toBe(true);
      expect(existsSync("assets/fonts/BIZUDGothic-Regular.ttf")).toBe(true);
      // Verify full (non-subsetted) BIZUDGothic embedding avoids @pdf-lib/fontkit subsetting corruption
      expect(certPdf.length).toBeGreaterThan(1_000_000);

      const certPath = join(dir, "completion-cert.pdf");
      writeFileSync(certPath, certPdf);
      const pdftotext = spawnSync("pdftotext", [certPath, "-"], { encoding: "utf-8" });
      if (pdftotext.status === 0) {
        expect(pdftotext.stdout).toContain("田中次郎");
        expect(pdftotext.stdout).toContain("株式会社相手方");
      }
      const pdftoppm = spawnSync(
        "pdftoppm",
        ["-png", "-r", "72", "-f", "1", "-l", "1", certPath, join(dir, "cert-page")],
        { encoding: "utf-8" }
      );
      if (pdftoppm.status === 0) {
        expect(existsSync(join(dir, "cert-page-1.png"))).toBe(true);
      }
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
