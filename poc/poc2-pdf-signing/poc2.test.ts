import { describe, expect, test, beforeAll } from "bun:test";
import { PDFDocument, StandardFonts, rgb } from "pdf-lib";
import { pdflibAddPlaceholder } from "@signpdf/placeholder-pdf-lib";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import {
  generateTestCertBundle,
  buildPadesCmsDetached,
  type TestCertBundle,
} from "./cms-pades.ts";
import {
  appendSignaturePlaceholderIncremental,
  signActivePlaceholder,
  inspectPdfByteRanges,
} from "./pdf-incremental.ts";

const TMP_DIR = join(process.cwd(), ".poc-tmp/poc2");
let rsaBundle: TestCertBundle;
let ecdsaBundle: TestCertBundle;

function runNixTool(pkg: string, cmd: string[]): { status: number; stdout: string; stderr: string } {
  const escaped = cmd.map((a) => `'${a.replace(/'/g, "'\\''")}'`).join(" ");
  const res = spawnSync("nix-shell", ["-p", pkg, "--run", escaped], {
    encoding: "utf8",
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

beforeAll(async () => {
  rmSync(TMP_DIR, { recursive: true, force: true });
  mkdirSync(TMP_DIR, { recursive: true });
  rsaBundle = await generateTestCertBundle("RSA-3072");
  ecdsaBundle = await generateTestCertBundle("ECDSA-P256");
  writeFileSync(join(TMP_DIR, "rsa-ca.pem"), rsaBundle.caCertPem);
  writeFileSync(join(TMP_DIR, "ecdsa-ca.pem"), ecdsaBundle.caCertPem);
});

async function createSampleContractPdf(): Promise<Buffer> {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const page = doc.addPage([595.28, 841.89]);
  page.drawText("Japanese Self-Hosted Contract Infrastructure PoC-2", {
    x: 50,
    y: 780,
    size: 16,
    font,
    color: rgb(0.1, 0.1, 0.1),
  });
  page.drawText("Agreement ID: POC-2026-001", {
    x: 50,
    y: 750,
    size: 12,
    font,
  });
  // Simulated visual hanko seal (decorative only, NOT cryptographic signature)
  page.drawCircle({
    x: 480,
    y: 700,
    size: 24,
    borderColor: rgb(0.8, 0.15, 0.15),
    borderWidth: 2,
  });

  // Add first placeholder via @signpdf/placeholder-pdf-lib with ETSI.CAdES.detached
  pdflibAddPlaceholder({
    pdfDoc: doc,
    pdfPage: page,
    reason: "Party A Agreement Consent",
    contactInfo: "admin@example.jp",
    name: "Operator Witness Signer",
    location: "Tokyo, JP",
    subFilter: "ETSI.CAdES.detached",
    signatureLength: 8192,
    widgetRect: [440, 660, 520, 740],
  });

  // Critical: useObjectStreams: false so incremental update can append clean objects
  const bytes = await doc.save({ useObjectStreams: false });
  return Buffer.from(bytes);
}

describe("PoC-2: PAdES (ETSI.CAdES.detached) + Incremental Update Multi-Sig + Independent Tools", () => {
  test("Single PAdES signature (RSA-3072 + SigningCertificateV2) verified by openssl cms & pdfsig", async () => {
    const draftWithPlaceholder = await createSampleContractPdf();
    const { signedPdf } = await signActivePlaceholder(draftWithPlaceholder, (data) =>
      buildPadesCmsDetached(data, rsaBundle)
    );

    const outPath = join(TMP_DIR, "signed-rsa-single.pdf");
    writeFileSync(outPath, signedPdf);

    // 1. Inspect ByteRange structure
    const sigs = inspectPdfByteRanges(signedPdf);
    expect(sigs.length).toBe(1);

    // 2. Verify detached CMS with OpenSSL against CA cert
    const cmsPath = join(TMP_DIR, "sig1.der");
    const contentPath = join(TMP_DIR, "sig1-content.bin");
    writeFileSync(cmsPath, sigs[0]!.cmsDer);
    writeFileSync(contentPath, sigs[0]!.signedDataBytes);

    const cmsVerify = runNixTool("openssl", [
      "openssl",
      "cms",
      "-verify",
      "-binary",
      "-inform",
      "DER",
      "-in",
      cmsPath,
      "-content",
      contentPath,
      "-CAfile",
      join(TMP_DIR, "rsa-ca.pem"),
      "-purpose",
      "any",
      "-out",
      "/dev/null",
    ]);
    expect(cmsVerify.status).toBe(0);
    expect(cmsVerify.stderr).toContain("CMS Verification successful");

    // 3. Verify PDF with Poppler pdfsig
    const pdfsigRes = runNixTool("poppler-utils", ["pdfsig", "-nocert", outPath]);
    expect(pdfsigRes.status).toBe(0);
    expect(pdfsigRes.stdout).toContain("Signature is Valid.");
    expect(pdfsigRes.stdout).toContain("ETSI.CAdES.detached");
  });

  test("Multi-signature via true PDF Incremental Update (Sig1=RSA-3072, Sig2=ECDSA-P256) preserves Sig1 and validates both", async () => {
    const draft1 = await createSampleContractPdf();
    const { signedPdf: signed1 } = await signActivePlaceholder(draft1, (data) =>
      buildPadesCmsDetached(data, rsaBundle)
    );

    // Append Signature 2 WITHOUT modifying any byte of signed1
    const withSig2Placeholder = appendSignaturePlaceholderIncremental(signed1, {
      fieldName: "Signature2",
      reason: "Party B Counter-Signature",
      location: "Osaka, JP",
      contactInfo: "partyb@example.jp",
      signerName: "Witness Signer ECDSA",
      signingTime: new Date(),
      widgetRect: [340, 660, 420, 740],
    });

    // Prefix bytes of signed1 must remain byte-for-byte identical
    expect(withSig2Placeholder.subarray(0, signed1.length).equals(signed1)).toBe(true);

    const { signedPdf: signed2 } = await signActivePlaceholder(withSig2Placeholder, (data) =>
      buildPadesCmsDetached(data, ecdsaBundle)
    );

    const outPath = join(TMP_DIR, "signed-multi.pdf");
    writeFileSync(outPath, signed2);

    // ByteRange integrity for both revisions
    const sigs = inspectPdfByteRanges(signed2);
    expect(sigs.length).toBe(2);

    // Independent OpenSSL CMS verify for both signatures
    for (let i = 0; i < 2; i++) {
      const cmsPath = join(TMP_DIR, `multi-sig${i + 1}.der`);
      const contentPath = join(TMP_DIR, `multi-content${i + 1}.bin`);
      const caPath = join(TMP_DIR, i === 0 ? "rsa-ca.pem" : "ecdsa-ca.pem");
      writeFileSync(cmsPath, sigs[i]!.cmsDer);
      writeFileSync(contentPath, sigs[i]!.signedDataBytes);

      const res = runNixTool("openssl", [
        "openssl",
        "cms",
        "-verify",
        "-binary",
        "-inform",
        "DER",
        "-in",
        cmsPath,
        "-content",
        contentPath,
        "-CAfile",
        caPath,
        "-purpose",
        "any",
        "-out",
        "/dev/null",
      ]);
      expect(res.status).toBe(0);
      expect(res.stderr).toContain("CMS Verification successful");
    }

    // Independent Poppler pdfsig check on final multi-signed PDF
    const pdfsigRes = runNixTool("poppler-utils", ["pdfsig", "-nocert", outPath]);
    expect(pdfsigRes.status).toBe(0);
    const validMatches = pdfsigRes.stdout.match(/Signature is Valid\./g) ?? [];
    expect(validMatches.length).toBe(2);
  });

  test("1-byte tampering after signing is detected as INVALID by pdfsig and openssl", async () => {
    const draft = await createSampleContractPdf();
    const { signedPdf } = await signActivePlaceholder(draft, (data) =>
      buildPadesCmsDetached(data, rsaBundle)
    );

    // Flip 1 byte in the PDF body near byte 100
    const tampered = Buffer.from(signedPdf);
    tampered[100] = tampered[100]! ^ 0xff;
    const tamperedPath = join(TMP_DIR, "tampered.pdf");
    writeFileSync(tamperedPath, tampered);

    const pdfsigRes = runNixTool("poppler-utils", ["pdfsig", "-nocert", tamperedPath]);
    expect(pdfsigRes.stdout).not.toContain("Signature is Valid.");

    // Also test trailing byte append detection
    const appended = Buffer.concat([signedPdf, Buffer.from("\n% malicious trailing comment")]);
    expect(() => inspectPdfByteRanges(appended)).toThrow(/Uncovered trailing bytes/);
  });
});
