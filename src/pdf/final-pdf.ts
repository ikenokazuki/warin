import { PDFDocument } from "pdf-lib";
import { normalizedToPdfRect } from "./coordinates.ts";
import { appendVisualStampsIncremental, type IncrementalVisualStamp } from "./incremental.ts";
import type { StampFieldRecord } from "./render.ts";

/**
 * The final PDF: the frozen PDF plus one incremental update that draws every signer's consented stamp images.
 * Deterministic for the same input, so a verifier can render it again and compare hashes.
 * Signers are taken in sequence order and fields in fieldId order; fields without an image are skipped.
 */
export async function renderFinalPdf(
  frozenPdf: Uint8Array,
  signers: Array<{ signerId: string; sequence: number; stampFields: StampFieldRecord[] }>
): Promise<Uint8Array> {
  const fields = [...signers]
    .sort((a, b) => a.sequence - b.sequence)
    .flatMap((s) => [...s.stampFields].sort((a, b) => (a.fieldId < b.fieldId ? -1 : a.fieldId > b.fieldId ? 1 : 0)))
    .filter((f) => f.appearanceConfig.renderedPngBase64 ?? f.appearanceConfig.pngBase64);
  if (fields.length === 0) return frozenPdf;

  const pages = (await PDFDocument.load(frozenPdf)).getPages();
  const stamps: IncrementalVisualStamp[] = fields.map((field) => {
    const page = pages[field.pageIndex];
    if (!page) throw new Error(`INVALID_PAGE_INDEX: ${field.pageIndex}`);
    const rotation = page.getRotation().angle;
    if (rotation !== 0 && rotation !== 90 && rotation !== 180 && rotation !== 270) {
      throw new Error(`UNSUPPORTED_PAGE_ROTATION: ${rotation}`);
    }
    const rect = normalizedToPdfRect(
      {
        xNorm: field.xNorm,
        yNorm: field.yNorm,
        widthNorm: field.widthNorm,
        heightNorm: field.heightNorm,
        rotationDeg: field.rotationDeg,
      },
      { mediaBox: page.getMediaBox(), cropBox: page.getCropBox(), rotation }
    );
    const pngB64 = (field.appearanceConfig.renderedPngBase64 ?? field.appearanceConfig.pngBase64)!;
    return {
      pageIndex: field.pageIndex,
      rect: [rect.x, rect.y, rect.x + rect.width, rect.y + rect.height],
      pngBytes: Buffer.from(pngB64, "base64"),
    };
  });
  return new Uint8Array(appendVisualStampsIncremental(Buffer.from(frozenPdf), stamps));
}
