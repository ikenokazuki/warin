import { PDFDocument } from "pdf-lib";
import type { StampFieldType } from "./stamps.ts";

export interface StampFieldRecord {
  fieldId: string;
  pageIndex: number;
  fieldType: StampFieldType;
  signerId: string;
  xNorm: number;
  yNorm: number;
  widthNorm: number;
  heightNorm: number;
  rotationDeg: number;
  appearanceConfig: {
    label?: string;
    subLabel?: string;
    dateText?: string;
    colorHex?: string;
    textValue?: string;
    checked?: boolean;
    pngBase64?: string;
    renderedPngBase64?: string;
  };
}

/**
 * The frozen PDF the parties consent to: the uploaded PDF re-saved without object streams,
 * so that the final PDF can append its stamp images as a plain incremental update.
 */
export async function freezeContractPdf(sourcePdfBytes: Uint8Array): Promise<Uint8Array> {
  const doc = await PDFDocument.load(sourcePdfBytes);
  if (doc.getPageCount() === 0) throw new Error("PDF_HAS_NO_PAGES");
  return doc.save({ useObjectStreams: false });
}
