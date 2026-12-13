import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import * as UPNGNamespace from "@pdf-lib/upng";
import { zlibSync } from "fflate";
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

/** A transparent PNG of the given size (compresses to a few hundred bytes however large it is). */
function sizedPngB64(width: number, height: number): string {
  return Buffer.from(UPNG.encode([new Uint8Array(width * height * 4).buffer], width, height, 0)).toString("base64");
}

/** A 64x64 opaque PNG whose pixels vary, so different deflate implementations give different bytes. */
function patternPng(): { b64: string; rgb: Buffer } {
  const rgba = new Uint8Array(64 * 64 * 4);
  const rgb = Buffer.alloc(64 * 64 * 3);
  for (let p = 0; p < 64 * 64; p++) {
    const px = [(p * 37) % 256, (p * 11 + 7) % 256, (p * p) % 251];
    rgba.set([...px, 255], p * 4);
    rgb.set(px, p * 3);
  }
  return { b64: Buffer.from(UPNG.encode([rgba.buffer], 64, 64, 0)).toString("base64"), rgb };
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

  test("a stamp image wider than the cap is refused before it is decoded", async () => {
    const frozen = await frozenPdf();
    await expect(
      renderFinalPdf(frozen, [{ signerId: "s1", sequence: 1, stampFields: [field("s1", "a", sizedPngB64(1025, 8))] }])
    ).rejects.toThrow("STAMP_PNG_TOO_LARGE");
  });

  test("too many stamp pixels in one PDF are refused", async () => {
    const frozen = await frozenPdf();
    const big = sizedPngB64(1024, 1024);
    const fields = Array.from({ length: 17 }, (_, i) => field("s1", `f${String(i).padStart(2, "0")}`, big));
    await expect(renderFinalPdf(frozen, [{ signerId: "s1", sequence: 1, stampFields: fields }])).rejects.toThrow(
      "STAMP_PNG_TOO_LARGE"
    );
  });

  test("stamp image streams are compressed with fflate, not the runtime's zlib", async () => {
    const frozen = await frozenPdf();
    const png = patternPng();
    const final = await renderFinalPdf(frozen, [{ signerId: "s1", sequence: 1, stampFields: [field("s1", "a", png.b64)] }]);
    const expected = Buffer.from(zlibSync(new Uint8Array(png.rgb)));
    expect(Buffer.from(final).indexOf(expected)).toBeGreaterThan(frozen.length);
  });

  test("final pdf bytes are pinned, so a renderer or compressor change cannot silently invalidate old packages", async () => {
    const doc = await PDFDocument.create({ updateMetadata: false });
    doc.addPage([595, 842]);
    const frozen = await doc.save({ useObjectStreams: false });
    const rgba = new Uint8Array(64 * 64 * 4);
    for (let p = 0; p < 64 * 64; p++) {
      rgba.set([(p * 37) % 256, (p * 11 + 7) % 256, (p * p) % 251, p % 3 === 0 ? 128 : 255], p * 4);
    }
    const png = Buffer.from(UPNG.encode([rgba.buffer], 64, 64, 0)).toString("base64");
    const sha = (b: Uint8Array | string) => crypto.createHash("sha256").update(b).digest("hex");
    expect(sha(frozen)).toBe("11144cb816d7df405d6e4ef90b8094df893f421b4931233654b70a75b1c3d855");
    expect(sha(png)).toBe("11019480b2bb118269ae4525eb457ac6956bb464679f6a991c0794fb6b440fc8");
    const final = await renderFinalPdf(frozen, [{ signerId: "s1", sequence: 1, stampFields: [field("s1", "a", png)] }]);
    expect(sha(final)).toBe("ae206c601211d07070f37106cc9c325edb5aa320c01ffc86b9afedaaa697dc60");
  });

  test("a stamp on a page that does not exist is refused", async () => {
    const frozen = await frozenPdf();
    await expect(
      renderFinalPdf(frozen, [{ signerId: "s1", sequence: 1, stampFields: [field("s1", "a", solidPngB64(1, 2, 3), 5)] }])
    ).rejects.toThrow("INVALID_PAGE_INDEX");
  });
});
