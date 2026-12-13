import { describe, expect, test } from "bun:test";
import { inflateSync } from "node:zlib";
import * as UPNGNamespace from "@pdf-lib/upng";
import { PDFDocument, PDFName, PDFRawStream } from "pdf-lib";
import {
  addContractSigner,
  createDraftContract,
  updateSignerOwnStampFields,
  uploadContractPdf,
} from "../../src/contracts/workflow.ts";
import {
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  initHttpSession,
  makeSimplePdf,
  registerSignerPasskey,
} from "../helpers/app-fixture.ts";

const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ??
  UPNGNamespace) as typeof UPNGNamespace;

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const suzuki = { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" };

function solidPngB64(r: number, g: number, b: number): string {
  const rgba = new Uint8Array(16 * 16 * 4);
  for (let i = 0; i < 16 * 16; i++) rgba.set([r, g, b, 255], i * 4);
  return Buffer.from(UPNG.encode([rgba.buffer], 16, 16, 0)).toString("base64");
}

/** A transparent PNG wider than the renderer's cap (a few hundred bytes, so the byte limit does not catch it). */
function oversizedPngB64(): string {
  return Buffer.from(UPNG.encode([new Uint8Array(1025 * 8 * 4).buffer], 1025, 8, 0)).toString("base64");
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
      ).toThrow("INVITE_ALREADY_USED");
    } finally {
      env.close();
    }
  });

  test("the final pdf renders stamps from the intent snapshot", async () => {
    const env = await createTestEnv("stamps-snapshot");
    try {
      // Two signers so the live row can be tampered between the first consent and the final rendering.
      const fc = await createFrozenContract(env, { parties: [sato, suzuki] });
      const token = fc.signers[0]!.inviteToken;
      updateSignerOwnStampFields(env.deps, {
        inviteToken: token,
        fields: [{ fieldId: fc.signers[0]!.stampFieldId, renderedPngBase64: solidPngB64(200, 0, 0) }],
      });
      const auth = await registerSignerPasskey(env, token);
      await confirmIntentWithPasskey(env, token, auth);

      // Tamper the live row after consent: the signature must still use the consented image.
      const row = env.db
        .query("SELECT appearance_config_json FROM stamp_fields WHERE field_id = ?1")
        .get(fc.signers[0]!.stampFieldId) as { appearance_config_json: string };
      const cfg = JSON.parse(row.appearance_config_json) as Record<string, unknown>;
      cfg["renderedPngBase64"] = solidPngB64(0, 0, 200);
      env.db
        .query("UPDATE stamp_fields SET appearance_config_json = ?1 WHERE field_id = ?2")
        .run(JSON.stringify(cfg), fc.signers[0]!.stampFieldId);

      const last = fc.signers[1]!.inviteToken;
      await confirmIntentWithPasskey(env, last, await registerSignerPasskey(env, last));
      const doc = env.db
        .query(
          "SELECT final_storage_key, final_wrapped_dek_json, final_pdf_sha256 FROM contract_documents WHERE contract_id = ?1 AND version = 1"
        )
        .get(fc.contractId) as { final_storage_key: string; final_wrapped_dek_json: string; final_pdf_sha256: string };
      const pdf = env.deps.blobStore.getBlob(
        doc.final_storage_key,
        doc.final_wrapped_dek_json,
        { tenantId: fc.tenantId, objectId: fc.contractId, version: 1, contentType: "application/pdf" },
        doc.final_pdf_sha256
      );
      const pixels = await rgbImageFirstPixels(pdf);
      expect(pixels).toContain("200,0,0");
      expect(pixels).not.toContain("0,0,200");
    } finally {
      env.close();
    }
  });

  test("a signer cannot save a stamp image larger than the cap", async () => {
    const env = await createTestEnv("stamps-oversized-signer");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const res = await callApi(env.app, `/sign/${fc.signers[0]!.inviteToken}/stamps`, {
        method: "PUT",
        body: { fields: [{ fieldId: fc.signers[0]!.stampFieldId, renderedPngBase64: oversizedPngB64() }] },
      });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("INVALID_STAMP_PNG");
    } finally {
      env.close();
    }
  });

  test("an issuer cannot save a stamp field whose image is larger than the cap", async () => {
    const env = await createTestEnv("stamps-oversized-issuer");
    try {
      const session = await initHttpSession(env.app);
      const actor = { tenantId: session.tenantId, actorUserId: session.ownerUserId, actorRole: "owner" as const };
      const { contractId } = createDraftContract(env.deps, {
        tenantId: session.tenantId,
        createdByUserId: session.ownerUserId,
        actorRole: "owner",
        title: "業務委託契約",
        counterpartyName: "相手方株式会社",
        transactionDate: "2026-12-13",
      });
      uploadContractPdf(env.deps, { ...actor, contractId, filename: "contract.pdf", pdfBytes: await makeSimplePdf() });
      const signer = addContractSigner(env.deps, {
        tenantId: session.tenantId,
        contractId,
        sequence: 1,
        roleLabel: "甲",
        displayName: sato.displayName,
        organizationName: sato.organizationName,
        emailNormalized: sato.email,
        identityAssuranceMethod: "known_contact_verified",
        identityAssuranceNote: "確認済み",
        checkedByUserId: session.ownerUserId,
      });
      const res = await callApi(env.app, `/contracts/${contractId}/stamps`, {
        session,
        body: {
          fields: [
            {
              fieldId: "f1",
              pageIndex: 0,
              fieldType: "company_round",
              signerId: signer.contractSignerId,
              xNorm: 0.1,
              yNorm: 0.7,
              widthNorm: 0.12,
              heightNorm: 0.085,
              appearanceConfig: { label: "印", renderedPngBase64: oversizedPngB64() },
            },
          ],
        },
      });
      expect(res.status).toBe(400);
    } finally {
      env.close();
    }
  });
});
