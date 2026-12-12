export type StampFieldType =
  | "personal_round"
  | "company_round"
  | "company_square"
  | "date_stamp"
  | "title_stamp"
  | "handwritten_signature"
  | "custom_image"
  | "text"
  | "date"
  | "checkbox";

export const DEFAULT_STAMP_COLOR = "#c82828";

export const STAMP_LEGAL_DISCLAIMER =
  "この印影はPDF上の視覚的表示であり、法務局届出印・実印としての真正性や単独での電子署名効力を表すものではありません。";

function escapeXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function splitVerticalChars(label: string, maxChars = 4): string[] {
  return [...label].slice(0, maxChars);
}

export interface GenerateStampSvgOptions {
  type: Extract<
    StampFieldType,
    "personal_round" | "company_round" | "company_square" | "date_stamp" | "title_stamp" | "handwritten_signature"
  >;
  label: string;
  subLabel?: string;
  dateText?: string;
  color?: string;
  handwrittenPathD?: string;
}

/**
 * Generates clean, self-contained Japanese business stamp SVGs (no external URLs/fonts).
 */
export function generateStampSvg(opts: GenerateStampSvgOptions): string {
  const color = /^#[0-9a-fA-F]{6}$/.test(opts.color ?? "") ? opts.color! : DEFAULT_STAMP_COLOR;
  const safeLabel = escapeXml(opts.label.trim() || "印");
  const safeSub = escapeXml((opts.subLabel ?? "").trim());
  const safeDate = escapeXml((opts.dateText ?? new Date().toISOString().slice(0, 10)).trim());

  if (opts.type === "personal_round") {
    const chars = splitVerticalChars(opts.label.trim() || "印", 4);
    const step = 76 / Math.max(chars.length, 1);
    const tspans = chars
      .map(
        (ch, idx) =>
          `<text x="60" y="${26 + step * idx + step * 0.55}" text-anchor="middle" font-size="${
            chars.length <= 2 ? 32 : 20
          }" font-weight="bold" fill="${color}">${escapeXml(ch)}</text>`
      )
      .join("");
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" width="120" height="120"><circle cx="60" cy="60" r="54" fill="none" stroke="${color}" stroke-width="4"/>${tspans}</svg>`;
  }

  if (opts.type === "company_round") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" width="120" height="120"><circle cx="60" cy="60" r="55" fill="none" stroke="${color}" stroke-width="4"/><circle cx="60" cy="60" r="32" fill="none" stroke="${color}" stroke-width="2"/><text x="60" y="21" text-anchor="middle" font-size="11" font-weight="bold" fill="${color}">${safeLabel.slice(0, 8)}</text><text x="60" y="64" text-anchor="middle" font-size="12" font-weight="bold" fill="${color}">${safeSub || "代表取締役印"}</text></svg>`;
  }

  if (opts.type === "company_square") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" width="120" height="120"><rect x="6" y="6" width="108" height="108" rx="4" fill="none" stroke="${color}" stroke-width="4"/><rect x="12" y="12" width="96" height="96" rx="2" fill="none" stroke="${color}" stroke-width="1.5"/><text x="60" y="54" text-anchor="middle" font-size="15" font-weight="bold" fill="${color}">${safeLabel.slice(0, 6)}</text><text x="60" y="80" text-anchor="middle" font-size="13" font-weight="bold" fill="${color}">${safeSub || "社印"}</text></svg>`;
  }

  if (opts.type === "date_stamp") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" width="120" height="120"><circle cx="60" cy="60" r="54" fill="none" stroke="${color}" stroke-width="3.5"/><line x1="10" y1="43" x2="110" y2="43" stroke="${color}" stroke-width="2"/><line x1="10" y1="77" x2="110" y2="77" stroke="${color}" stroke-width="2"/><text x="60" y="32" text-anchor="middle" font-size="13" font-weight="bold" fill="${color}">${safeSub || "確認"}</text><text x="60" y="65" text-anchor="middle" font-size="14" font-weight="bold" fill="${color}">${safeDate}</text><text x="60" y="98" text-anchor="middle" font-size="13" font-weight="bold" fill="${color}">${safeLabel.slice(0, 6)}</text></svg>`;
  }

  if (opts.type === "title_stamp") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 140 80" width="140" height="80"><rect x="5" y="5" width="130" height="70" rx="6" fill="none" stroke="${color}" stroke-width="3.5"/><text x="70" y="33" text-anchor="middle" font-size="13" font-weight="bold" fill="${color}">${safeSub || "役職"}</text><line x1="15" y1="42" x2="125" y2="42" stroke="${color}" stroke-width="1.5"/><text x="70" y="63" text-anchor="middle" font-size="16" font-weight="bold" fill="${color}">${safeLabel.slice(0, 8)}</text></svg>`;
  }

  // handwritten_signature
  const pathD = opts.handwrittenPathD?.trim() || "M 15 65 Q 45 20 80 55 T 165 45";
  // Validate path commands contain only SVG path characters
  if (!/^[0-9a-zA-Z.,\s-]+$/.test(pathD)) {
    throw new Error("INVALID_HANDWRITTEN_SVG_PATH");
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 180 90" width="180" height="90"><path d="${pathD}" fill="none" stroke="#111827" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
}

const ALLOWED_TAGS = new Set([
  "svg",
  "g",
  "path",
  "circle",
  "rect",
  "ellipse",
  "line",
  "polyline",
  "polygon",
  "text",
  "tspan",
]);

const ALLOWED_ATTRS = new Set([
  "xmlns",
  "viewbox",
  "width",
  "height",
  "x",
  "y",
  "x1",
  "y1",
  "x2",
  "y2",
  "cx",
  "cy",
  "r",
  "rx",
  "ry",
  "d",
  "points",
  "fill",
  "stroke",
  "stroke-width",
  "stroke-linecap",
  "stroke-linejoin",
  "stroke-dasharray",
  "opacity",
  "fill-opacity",
  "stroke-opacity",
  "text-anchor",
  "font-size",
  "font-weight",
  "transform",
]);

/**
 * Strict allowlist SVG sanitizer for uploaded custom stamp SVGs.
 * Strips/rejects scripts, event handlers, foreignObject, external references, and unsafe styles.
 */
export function sanitizeSvg(rawSvg: string): string {
  const trimmed = rawSvg.trim();
  if (!trimmed || trimmed.length > 512 * 1024) {
    throw new Error("SVG_SIZE_INVALID");
  }
  if (/<!DOCTYPE|<!ENTITY|<\?xml/i.test(trimmed)) {
    throw new Error("SVG_PROLOG_OR_ENTITY_FORBIDDEN");
  }

  const forbiddenTagMatch = trimmed.match(
    /<\s*(script|foreignObject|iframe|object|embed|audio|video|image|use|link|style|animate|set)\b/i
  );
  if (forbiddenTagMatch) {
    throw new Error(`SVG_FORBIDDEN_TAG: ${forbiddenTagMatch[1]}`);
  }

  // Strip XML comments
  const noComments = trimmed.replace(/<!--[\s\S]*?-->/g, "");

  // Inspect every opening/self-closing/closing tag
  const sanitized = noComments.replace(
    /<\s*(\/?)\s*([a-zA-Z][a-zA-Z0-9:-]*)([^>]*)>/g,
    (_full, slash: string, tagNameRaw: string, attrChunk: string) => {
      const tagName = tagNameRaw.toLowerCase();
      if (!ALLOWED_TAGS.has(tagName)) {
        throw new Error(`SVG_DISALLOWED_ELEMENT: ${tagName}`);
      }
      if (slash === "/") {
        return `</${tagName}>`;
      }

      const selfClosing = attrChunk.trim().endsWith("/");
      const cleanAttrChunk = selfClosing ? attrChunk.trim().slice(0, -1) : attrChunk;

      const safeAttrs: string[] = [];
      const attrRe = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
      let am: RegExpExecArray | null;
      while ((am = attrRe.exec(cleanAttrChunk)) !== null) {
        const attrNameRaw = am[1]!;
        const attrLower = attrNameRaw.toLowerCase();
        const attrVal = am[2] ?? am[3] ?? "";

        if (attrLower.startsWith("on")) {
          throw new Error(`SVG_EVENT_HANDLER_FORBIDDEN: ${attrLower}`);
        }
        if (/javascript:|vbscript:|data:|https?:|\/\//i.test(attrVal)) {
          // Allow standard xmlns URI ONLY on xmlns attribute
          if (!(attrLower === "xmlns" && attrVal === "http://www.w3.org/2000/svg")) {
            throw new Error(`SVG_EXTERNAL_OR_SCRIPT_URI_FORBIDDEN: ${attrLower}`);
          }
        }
        if (!ALLOWED_ATTRS.has(attrLower)) {
          continue;
        }
        const canonicalAttrName = attrLower === "viewbox" ? "viewBox" : attrLower;
        safeAttrs.push(`${canonicalAttrName}="${escapeXml(attrVal)}"`);
      }

      return `<${tagName}${safeAttrs.length ? " " + safeAttrs.join(" ") : ""}${
        selfClosing ? "/" : ""
      }>`;
    }
  );

  if (!sanitized.startsWith("<svg")) {
    throw new Error("SVG_ROOT_REQUIRED");
  }
  return sanitized;
}
