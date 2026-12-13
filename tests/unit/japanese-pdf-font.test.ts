import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PDFDict, PDFDocument, PDFName, StandardFonts } from "pdf-lib";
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
import { loadJapanesePdfFont } from "../../src/pdf/font.ts";
import { renderPreparedContractPdf } from "../../src/pdf/render.ts";
import { validatePdfSignaturesOffline } from "../../src/pdf/signing/validation.ts";
import { derToPem } from "../../src/pdf/signing/pades.ts";
import { WorkerJournal } from "../../src/signer/journal.ts";
import { LocalEncryptedKeyProvider } from "../../src/signer/key-provider.ts";
import { DirectWorkerSignerClient, SignerWorkerCore } from "../../src/signer/worker.ts";
import { EncryptedBlobStore } from "../../src/storage/encrypted-blob-store.ts";
import { enrollSignerPqKey, pqConsentSignatureB64 } from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

describe("Unit: Bundled Japanese TTF Font in Stamps & Completion Certificates", () => {
  test("Bundled BIZUDGothic-Regular.ttf embeds cleanly for stamps and survives PAdES signing", async () => {
    const srcDoc = await PDFDocument.create();
    const fontMeta = await loadJapanesePdfFont(srcDoc);
    expect(fontMeta.supportsUnicode).toBe(true);
    expect(fontMeta.fontPath).toContain("BIZUDGothic-Regular.ttf");

    const baseFont = await srcDoc.embedFont(StandardFonts.Helvetica);
    const page = srcDoc.addPage([595.28, 841.89]);
    page.drawText("Font Embed Test PDF", { x: 40, y: 780, size: 14, font: baseFont });
    const sourcePdfBytes = new Uint8Array(await srcDoc.save());

    const preparedPdf = await renderPreparedContractPdf({
      sourcePdfBytes,
      stampFields: [
        {
          fieldId: "jp-stamp-1",
          pageIndex: 0,
          fieldType: "company_round",
          signerId: "s1",
          xNorm: 0.7,
          yNorm: 0.7,
          widthNorm: 0.14,
          heightNorm: 0.1,
          rotationDeg: 0,
          appearanceConfig: { label: "株式会社日本", colorHex: "#c82828" },
        },
        {
          fieldId: "jp-stamp-2",
          pageIndex: 0,
          fieldType: "text",
          signerId: "s1",
          xNorm: 0.15,
          yNorm: 0.65,
          widthNorm: 0.35,
          heightNorm: 0.05,
          rotationDeg: 0,
          appearanceConfig: { textValue: "佐藤一郎" },
        },
      ],
      firstSignatureMeta: {
        reason: "Japanese font test",
        location: "Japan",
        contactInfo: "test@example.jp",
        signerName: "Self-Hosted Witness Signer",
        signingTime: new Date(),
      },
    });

    const pdfLatin1 = preparedPdf.toString("latin1");
    expect(pdfLatin1).toContain("BIZUDGothic");

    // Verify PAdES signing & offline validation work seamlessly with embedded subset font
    const dir = mkdtempSync(join(tmpdir(), "jp-font-test-"));
    try {
      const signingKek = new Uint8Array(crypto.randomBytes(32));
      const keyProvider = new LocalEncryptedKeyProvider(join(dir, "keys"), signingKek);
      await keyProvider.ensureInitialized("Font Test Authority");
      const core = new SignerWorkerCore(keyProvider, new WorkerJournal(join(dir, "ops.journal")));
      const client = new DirectWorkerSignerClient(core);
      const padesMat = keyProvider.getActivePadesMaterial();

      const res = await client.send({
        op: "sign-pades",
        protocolVersion: 1,
        operationId: "op-font-1",
        requestNonce: "nonce-font-test-0001",
        contractId: "c-font",
        documentVersion: 1,
        documentSha256: crypto.createHash("sha256").update(preparedPdf).digest("hex"),
        signerId: "s1",
        action: "APPROVE_AND_SIGN",
        intentEventId: "int-font-1",
        keyId: padesMat.keyId,
        keyVersion: padesMat.keyVersion,
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        payloadLength: preparedPdf.length,
        payloadBase64: preparedPdf.toString("base64"),
        signatureMeta: {
          fieldName: "Signature1",
          reason: "Test",
          location: "Japan",
          contactInfo: "test@example.jp",
          signerName: "Witness",
          signingTimeIso: new Date().toISOString(),
          hasExistingSignatures: false,
        },
      });
      expect(res.ok).toBe(true);
      if (res.ok && res.op === "sign-pades") {
        const signedBytes = new Uint8Array(Buffer.from(res.signedPdfBase64, "base64"));
        const caPem = derToPem(padesMat.caCertDer, "CERTIFICATE");
        const val = await validatePdfSignaturesOffline(signedBytes, [caPem]);
        expect(val.overallCryptographicValid).toBe(true);
        expect(val.signatures[0]?.certificateTrustStatus).toBe("trusted");

        // Optional pdftotext check if installed in PATH
        const whichRes = spawnSync("which", ["pdftotext"], { encoding: "utf8" });
        if (whichRes.status === 0) {
          const outPdf = join(dir, "signed.pdf");
          writeFileSync(outPdf, signedBytes);
          const txt = spawnSync("pdftotext", [outPdf, "-"], { encoding: "utf8" });
          expect(txt.status).toBe(0);
          expect(txt.stdout).toContain("佐藤一郎");
          expect(txt.stdout).not.toContain("????");
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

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
      await completeSignerSignature(deps, { inviteToken: inv.rawToken, intentId: intent.intentId });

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
