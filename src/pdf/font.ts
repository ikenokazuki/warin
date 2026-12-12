import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { PDFDocument, StandardFonts, type PDFFont } from "pdf-lib";
import fontkit from "@pdf-lib/fontkit";

const fontBytesCache = new Map<string, Uint8Array>();

function getCandidateFontPaths(): string[] {
  return [
    process.env["JP_FONT_PATH"] ?? "",
    join(process.cwd(), "assets/fonts/BIZUDGothic-Regular.ttf"),
    join(import.meta.dir, "../../assets/fonts/BIZUDGothic-Regular.ttf"),
    join(process.cwd(), "assets/fonts/NotoSansJP-Regular.ttf"),
    join(process.cwd(), "assets/fonts/ipaexg.ttf"),
  ].filter(Boolean);
}

function loadCachedFontBytes(path: string): Uint8Array {
  const cached = fontBytesCache.get(path);
  if (cached) return cached;
  const bytes = new Uint8Array(readFileSync(path));
  fontBytesCache.set(path, bytes);
  return bytes;
}

/**
 * Embeds a bundled Japanese TrueType font into a pdf-lib PDFDocument (with module-level byte caching).
 * Falls back to StandardFonts.Helvetica only when no Unicode TTF font is present.
 */
export async function loadJapanesePdfFont(
  doc: PDFDocument
): Promise<{ font: PDFFont; supportsUnicode: boolean; fontPath: string | null }> {
  for (const candidate of getCandidateFontPaths()) {
    if (existsSync(candidate)) {
      doc.registerFontkit(fontkit);
      const bytes = loadCachedFontBytes(candidate);
      const font = await doc.embedFont(bytes, { subset: false });
      return { font, supportsUnicode: true, fontPath: candidate };
    }
  }
  const font = await doc.embedFont(StandardFonts.Helvetica);
  return { font, supportsUnicode: false, fontPath: null };
}
