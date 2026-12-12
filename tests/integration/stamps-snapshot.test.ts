import { describe, expect, test } from "bun:test";
import { inflateSync } from "node:zlib";
import * as UPNGNamespace from "@pdf-lib/upng";
import { PDFDocument, PDFName, PDFRawStream } from "pdf-lib";
import { completeSignerSignature, updateSignerOwnStampFields } from "../../src/contracts/workflow.ts";
import {
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  registerSignerPasskey,
} from "../helpers/app-fixture.ts";

const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ??
  UPNGNamespace) as typeof UPNGNamespace;

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

function solidPngB64(r: number, g: number, b: number): string {
  const rgba = new Uint8Array(16 * 16 * 4);
  for (let i = 0; i < 16 * 16; i++) rgba.set([r, g, b, 255], i * 4);
  return Buffer.from(UPNG.encode([rgba.buffer], 16, 16, 0)).toString("base64");
}

/** First pixel (r,g,b) of every DeviceRGB image XObject in the PDF. */
async function rgbImageFirstPixels(pdfBytes: Uint8Array): Promise<string[]> {
  const doc = await PDFDocument.load(pdfBytes);
  const out: string[] = [];
  for (const [, obj] of doc.context.enumerateIndirectObjects()) {
    if (!(obj instanceof PDFRawStream)) continue;
    if (obj.dict.get(PDFName.of("Subtype")) !== PDFName.of("Image")) continue;
    if (obj.dict.get(PDFName.of("ColorSpace")) !== PDFName.of("DeviceRGB")) continue;
    const px = inflateSync(Buffer.from(obj.contents));
    out.push(`${px[0]},${px[1]},${px[2]}`);
  }
  return out;
}

describe("Stamp appearance is frozen at intent confirmation", () => {
  test("stamp update is rejected after intent confirmation", async () => {
    const env = await createTestEnv("stamps-locked");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      const auth = await registerSignerPasskey(env, token);
      await confirmIntentWithPasskey(env, token, auth);
      expect(() =>
        updateSignerOwnStampFields(env.deps, {
          inviteToken: token,
          fields: [{ fieldId: fc.signers[0]!.stampFieldId, label: "後から" }],
        })
      ).toThrow("SIGNER_INTENT_ALREADY_CONFIRMED");
    } finally {
      env.close();
    }
  });

  test("signature renders stamps from the intent snapshot", async () => {
    const env = await createTestEnv("stamps-snapshot");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const token = fc.signers[0]!.inviteToken;
      updateSignerOwnStampFields(env.deps, {
        inviteToken: token,
        fields: [{ fieldId: fc.signers[0]!.stampFieldId, renderedPngBase64: solidPngB64(200, 0, 0) }],
      });
      const auth = await registerSignerPasskey(env, token);
      const intent = await confirmIntentWithPasskey(env, token, auth);

      // Tamper the live row after consent: the signature must still use the consented image.
      const row = env.db
        .query("SELECT appearance_config_json FROM stamp_fields WHERE field_id = ?1")
        .get(fc.signers[0]!.stampFieldId) as { appearance_config_json: string };
      const cfg = JSON.parse(row.appearance_config_json) as Record<string, unknown>;
      cfg["renderedPngBase64"] = solidPngB64(0, 0, 200);
      env.db
        .query("UPDATE stamp_fields SET appearance_config_json = ?1 WHERE field_id = ?2")
        .run(JSON.stringify(cfg), fc.signers[0]!.stampFieldId);

      const res = await completeSignerSignature(env.deps, { inviteToken: token, intentId: intent.intentId });
      const sig = env.db
        .query(
          "SELECT signed_pdf_storage_key, signed_pdf_wrapped_dek_json, signed_pdf_sha256 FROM pdf_signatures WHERE contract_id = ?1 ORDER BY pdf_revision DESC LIMIT 1"
        )
        .get(fc.contractId) as {
        signed_pdf_storage_key: string;
        signed_pdf_wrapped_dek_json: string;
        signed_pdf_sha256: string;
      };
      expect(sig.signed_pdf_sha256).toBe(res.signedPdfSha256);
      const pdf = env.deps.blobStore.getBlob(
        sig.signed_pdf_storage_key,
        sig.signed_pdf_wrapped_dek_json,
        { tenantId: fc.tenantId, objectId: fc.contractId, version: 1, contentType: "application/pdf" },
        sig.signed_pdf_sha256
      );
      const pixels = await rgbImageFirstPixels(pdf);
      expect(pixels).toContain("200,0,0");
      expect(pixels).not.toContain("0,0,200");
    } finally {
      env.close();
    }
  });
});
