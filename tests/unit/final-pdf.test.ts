import { describe, expect, test } from "bun:test";
import * as UPNGNamespace from "@pdf-lib/upng";
import { degrees, PDFDocument } from "pdf-lib";
import { renderFinalPdf } from "../../src/pdf/final-pdf.ts";
import { freezeContractPdf, type StampFieldRecord } from "../../src/pdf/render.ts";

const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ??
  UPNGNamespace) as typeof UPNGNamespace;

function solidPngB64(r: number, g: number, b: number): string {
  const rgba = new Uint8Array(16 * 16 * 4);
  for (let i = 0; i < 16 * 16; i++) rgba.set([r, g, b, 255], i * 4);
  return Buffer.from(UPNG.encode([rgba.buffer], 16, 16, 0)).toString("base64");
}

async function frozenPdf(rotation = 0): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.addPage([595, 842]).setRotation(degrees(rotation));
  doc.addPage([595, 842]);
  return freezeContractPdf(await doc.save());
}

function field(signerId: string, fieldId: string, pngB64?: string, pageIndex = 0): StampFieldRecord {
  return {
    fieldId,
    pageIndex,
    fieldType: "company_round",
    signerId,
    xNorm: 0.1,
    yNorm: 0.7,
    widthNorm: 0.12,
    heightNorm: 0.085,
    rotationDeg: 0,
    appearanceConfig: { label: "印", ...(pngB64 ? { renderedPngBase64: pngB64 } : {}) },
  };
}

const startsWith = (a: Uint8Array, prefix: Uint8Array) =>
  a.length >= prefix.length && Buffer.from(a.subarray(0, prefix.length)).equals(Buffer.from(prefix));

describe("final PDF", () => {
  test("final pdf starts with the frozen pdf and is deterministic", async () => {
    const frozen = await frozenPdf();
    const signers = [
      { signerId: "s2", sequence: 2, stampFields: [field("s2", "b", solidPngB64(0, 0, 200), 1)] },
      { signerId: "s1", sequence: 1, stampFields: [field("s1", "z", solidPngB64(200, 0, 0)), field("s1", "a", solidPngB64(0, 200, 0))] },
    ];
    const first = await renderFinalPdf(frozen, signers);
    const second = await renderFinalPdf(frozen, [...signers].reverse());
    expect(Buffer.from(first).equals(Buffer.from(second))).toBe(true);
    expect(startsWith(first, frozen)).toBe(true);
    expect(first.length).toBeGreaterThan(frozen.length);

    const nothingToDraw = await renderFinalPdf(frozen, [{ signerId: "s1", sequence: 1, stampFields: [field("s1", "a")] }]);
    expect(Buffer.from(nothingToDraw).equals(Buffer.from(frozen))).toBe(true);
    expect(Buffer.from(await renderFinalPdf(frozen, [])).equals(Buffer.from(frozen))).toBe(true);
  });

  test("final pdf is deterministic on rotated pages", async () => {
    const frozen = await frozenPdf(90);
    const signers = [{ signerId: "s1", sequence: 1, stampFields: [field("s1", "a", solidPngB64(200, 0, 0))] }];
    const first = await renderFinalPdf(frozen, signers);
    const second = await renderFinalPdf(frozen, signers);
    expect(Buffer.from(first).equals(Buffer.from(second))).toBe(true);
    expect(startsWith(first, frozen)).toBe(true);
    expect(first.length).toBeGreaterThan(frozen.length);
  });

  test("a stamp on a page that does not exist is refused", async () => {
    const frozen = await frozenPdf();
    await expect(
      renderFinalPdf(frozen, [{ signerId: "s1", sequence: 1, stampFields: [field("s1", "a", solidPngB64(1, 2, 3), 5)] }])
    ).rejects.toThrow("INVALID_PAGE_INDEX");
  });
});
