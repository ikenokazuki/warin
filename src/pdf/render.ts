import { PDFDocument, PDFName, degrees, rgb, type PDFFont } from "pdf-lib";
import { pdflibAddPlaceholder } from "@signpdf/placeholder-pdf-lib";
import { normalizedToPdfRect } from "./coordinates.ts";
import { loadJapanesePdfFont } from "./font.ts";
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

function parseHexColorRgb(hex?: string) {
  const m = /^#?([0-9a-fA-F]{6})$/.exec(hex ?? "");
  if (!m || !m[1]) return rgb(0.784, 0.157, 0.157); // 朱色 #c82828
  const n = parseInt(m[1], 16);
  return rgb(((n >> 16) & 0xff) / 255, ((n >> 8) & 0xff) / 255, (n & 0xff) / 255);
}

function safeWinAnsi(text: string): string {
  // Fallback strip only if JP_FONT_PATH and bundled fonts are missing
  return text.replace(/[^\x20-\x7E]/g, "?");
}

function drawTextSafe(
  page: ReturnType<PDFDocument["getPage"]>,
  text: string,
  opts: { x: number; y: number; size: number; font: PDFFont; supportsUnicode: boolean; color: ReturnType<typeof rgb> }
): void {
  const rendered = opts.supportsUnicode ? text : safeWinAnsi(text);
  if (!rendered) return;
  page.drawText(rendered, {
    x: opts.x,
    y: opts.y,
    size: opts.size,
    font: opts.font,
    color: opts.color,
  });
}

/**
 * Burns finalized stamp fields into a contract PDF, attaches the first PAdES placeholder,
 * and saves with useObjectStreams: false so subsequent incremental updates remain clean.
 */
export async function renderPreparedContractPdf(opts: {
  sourcePdfBytes: Uint8Array;
  stampFields: StampFieldRecord[];
  firstSignatureMeta: {
    reason: string;
    location: string;
    contactInfo: string;
    signerName: string;
    signingTime: Date;
  };
}): Promise<Buffer> {
  const doc = await PDFDocument.load(opts.sourcePdfBytes);
  let cachedFont: Awaited<ReturnType<typeof loadJapanesePdfFont>> | null = null;
  const getFont = async () => {
    if (!cachedFont) {
      cachedFont = await loadJapanesePdfFont(doc);
    }
    return cachedFont;
  };
  const pages = doc.getPages();
  if (pages.length === 0) {
    throw new Error("PDF_HAS_NO_PAGES");
  }

  for (const field of opts.stampFields) {
    const page = pages[field.pageIndex];
    if (!page) {
      throw new Error(`INVALID_PAGE_INDEX: ${field.pageIndex}`);
    }

    const mediaBox = page.getMediaBox();
    const cropBox = page.getCropBox();
    const rotAngle = page.getRotation().angle;
    if (rotAngle !== 0 && rotAngle !== 90 && rotAngle !== 180 && rotAngle !== 270) {
      throw new Error(`UNSUPPORTED_PAGE_ROTATION: ${rotAngle}`);
    }

    const rect = normalizedToPdfRect(
      {
        xNorm: field.xNorm,
        yNorm: field.yNorm,
        widthNorm: field.widthNorm,
        heightNorm: field.heightNorm,
        rotationDeg: field.rotationDeg,
      },
      { mediaBox, cropBox, rotation: rotAngle }
    );

    const color = parseHexColorRgb(field.appearanceConfig.colorHex);
    const cx = rect.x + rect.width / 2;
    const cy = rect.y + rect.height / 2;

    const customPngB64 =
      field.appearanceConfig.renderedPngBase64 ?? field.appearanceConfig.pngBase64;
    if ((field.fieldType === "custom_image" || Boolean(field.appearanceConfig.renderedPngBase64)) && customPngB64) {
      const pngBytes = Buffer.from(customPngB64, "base64");
      const img = await doc.embedPng(pngBytes);
      page.drawImage(img, {
        x: rect.x,
        y: rect.y,
        width: rect.width,
        height: rect.height,
        rotate: degrees(field.rotationDeg || 0),
      });
      continue;
    }

    if (
      field.fieldType === "personal_round" ||
      field.fieldType === "company_round" ||
      field.fieldType === "date_stamp"
    ) {
      const { font, supportsUnicode } = await getFont();
      const radius = Math.min(rect.width, rect.height) / 2;
      page.drawCircle({
        x: cx,
        y: cy,
        size: radius,
        borderColor: color,
        borderWidth: 2,
      });
      if (field.fieldType === "company_round") {
        page.drawCircle({
          x: cx,
          y: cy,
          size: radius * 0.6,
          borderColor: color,
          borderWidth: 1,
        });
      }
      if (field.fieldType === "date_stamp") {
        page.drawLine({
          start: { x: cx - radius * 0.85, y: cy + radius * 0.25 },
          end: { x: cx + radius * 0.85, y: cy + radius * 0.25 },
          color,
          thickness: 1,
        });
        page.drawLine({
          start: { x: cx - radius * 0.85, y: cy - radius * 0.25 },
          end: { x: cx + radius * 0.85, y: cy - radius * 0.25 },
          color,
          thickness: 1,
        });
      }
      const label = field.appearanceConfig.label ?? "SEAL";
      drawTextSafe(page, label.slice(0, 10), {
        x: Math.max(rect.x + 4, cx - radius * 0.55),
        y: cy - 4,
        size: Math.max(7, Math.min(12, radius * 0.32)),
        font,
        supportsUnicode,
        color,
      });
    } else if (field.fieldType === "company_square" || field.fieldType === "title_stamp") {
      const { font, supportsUnicode } = await getFont();
      page.drawRectangle({
        x: rect.x,
        y: rect.y,
        width: rect.width,
        height: rect.height,
        borderColor: color,
        borderWidth: 2,
        rotate: degrees(field.rotationDeg || 0),
      });
      drawTextSafe(page, (field.appearanceConfig.label ?? "STAMP").slice(0, 14), {
        x: rect.x + 5,
        y: cy - 4,
        size: Math.max(7, Math.min(12, rect.height * 0.24)),
        font,
        supportsUnicode,
        color,
      });
    } else if (field.fieldType === "checkbox") {
      page.drawRectangle({
        x: rect.x,
        y: rect.y,
        width: rect.width,
        height: rect.height,
        borderColor: rgb(0.2, 0.2, 0.2),
        borderWidth: 1.5,
      });
      if (field.appearanceConfig.checked) {
        const { font, supportsUnicode } = await getFont();
        drawTextSafe(page, "X", {
          x: rect.x + rect.width * 0.25,
          y: rect.y + rect.height * 0.22,
          size: Math.max(8, rect.height * 0.65),
          font,
          supportsUnicode,
          color: rgb(0.1, 0.1, 0.1),
        });
      }
    } else {
      const { font, supportsUnicode } = await getFont();
      // text, date, handwritten_signature label
      const val =
        field.appearanceConfig.textValue ??
        field.appearanceConfig.dateText ??
        field.appearanceConfig.label ??
        "Signed";
      drawTextSafe(page, val.slice(0, 40), {
        x: rect.x + 2,
        y: rect.y + rect.height * 0.3,
        size: Math.max(8, Math.min(14, rect.height * 0.55)),
        font,
        supportsUnicode,
        color: rgb(0.1, 0.1, 0.1),
      });
    }
  }

  // Ensure standard PDFName keys exist cleanly and add Signature1 placeholder
  const firstPage = pages[0]!;
  void PDFName;
  pdflibAddPlaceholder({
    pdfDoc: doc,
    pdfPage: firstPage,
    reason: opts.firstSignatureMeta.reason,
    contactInfo: opts.firstSignatureMeta.contactInfo,
    name: opts.firstSignatureMeta.signerName,
    location: opts.firstSignatureMeta.location,
    signingTime: opts.firstSignatureMeta.signingTime,
    subFilter: "ETSI.CAdES.detached",
    signatureLength: 8192,
    widgetRect: [0, 0, 0, 0],
  });

  const savedBytes = await doc.save({ useObjectStreams: false });
  return Buffer.from(savedBytes);
}
