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

export interface UiStampField {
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
  };
}

export const SIGNER_COLORS = ["#c82828", "#1d4e89", "#067647", "#7a2e0e"];

/** What the editor lets the issuer place. Other kinds stay valid for fields placed before (labels, drawing, API). */
export const PALETTE_ITEMS: ReadonlyArray<{ type: StampFieldType; label: string; w: number; h: number }> = [
  { type: "personal_round", label: "丸印", w: 0.11, h: 0.08 },
  { type: "handwritten_signature", label: "手書きサイン", w: 0.18, h: 0.07 },
  { type: "text", label: "テキスト", w: 0.2, h: 0.045 },
  { type: "date", label: "日付入力", w: 0.15, h: 0.045 },
  { type: "checkbox", label: "チェックボックス", w: 0.04, h: 0.03 },
];

export const STAMP_TYPE_LABELS: Record<StampFieldType, string> = {
  personal_round: "丸印",
  company_round: "会社代表者印風",
  company_square: "角印",
  date_stamp: "日付印",
  title_stamp: "役職印",
  handwritten_signature: "手書き風サイン",
  custom_image: "画像印",
  text: "テキスト",
  date: "日付入力",
  checkbox: "チェックボックス",
};

export function isStampLikeFieldType(type: StampFieldType): boolean {
  return (
    type === "personal_round" ||
    type === "company_round" ||
    type === "company_square" ||
    type === "date_stamp" ||
    type === "title_stamp" ||
    type === "handwritten_signature"
  );
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function renderClientStampPreviewSvg(field: UiStampField, color = "#c82828"): string {
  const safeColor = escapeXml(color);
  const labelRaw = field.appearanceConfig.label ?? "印";
  const label = escapeXml(labelRaw);
  const sub = escapeXml(field.appearanceConfig.subLabel ?? "");
  const dt = escapeXml(field.appearanceConfig.dateText ?? "2026-12-12");
  const svgFont = `font-family="system-ui, -apple-system, 'Hiragino Kaku Gothic ProN', 'Yu Gothic UI', sans-serif"`;

  if (field.fieldType === "personal_round") {
    const shown = escapeXml(labelRaw.slice(0, 6));
    const fontSize = labelRaw.length <= 2 ? 24 : labelRaw.length <= 4 ? 19 : 14;
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="100%" height="100%"><circle cx="50" cy="50" r="45" fill="none" stroke="${safeColor}" stroke-width="3.5"/><text x="50" y="${50 + Math.round(fontSize * 0.34)}" text-anchor="middle" font-size="${fontSize}" font-weight="bold" fill="${safeColor}" ${svgFont}>${shown}</text></svg>`;
  }
  if (field.fieldType === "company_round") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="100%" height="100%"><circle cx="50" cy="50" r="46" fill="none" stroke="${safeColor}" stroke-width="3.5"/><circle cx="50" cy="50" r="28" fill="none" stroke="${safeColor}" stroke-width="1.5"/><text x="50" y="19" text-anchor="middle" font-size="9" font-weight="bold" fill="${safeColor}" ${svgFont}>${escapeXml(labelRaw.slice(0, 8))}</text><text x="50" y="54" text-anchor="middle" font-size="10" font-weight="bold" fill="${safeColor}" ${svgFont}>${sub || "代表者印風"}</text></svg>`;
  }
  if (field.fieldType === "company_square") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="100%" height="100%"><rect x="5" y="5" width="90" height="90" rx="3" fill="none" stroke="${safeColor}" stroke-width="3.5"/><rect x="10" y="10" width="80" height="80" fill="none" stroke="${safeColor}" stroke-width="1.2"/><text x="50" y="55" text-anchor="middle" font-size="13" font-weight="bold" fill="${safeColor}" ${svgFont}>${escapeXml(labelRaw.slice(0, 6))}</text></svg>`;
  }
  if (field.fieldType === "date_stamp") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" width="100%" height="100%"><circle cx="50" cy="50" r="45" fill="none" stroke="${safeColor}" stroke-width="3"/><line x1="8" y1="36" x2="92" y2="36" stroke="${safeColor}" stroke-width="1.5"/><line x1="8" y1="64" x2="92" y2="64" stroke="${safeColor}" stroke-width="1.5"/><text x="50" y="28" text-anchor="middle" font-size="10" fill="${safeColor}" ${svgFont}>${sub || "確認"}</text><text x="50" y="54" text-anchor="middle" font-size="11" font-weight="bold" fill="${safeColor}" ${svgFont}>${dt}</text><text x="50" y="82" text-anchor="middle" font-size="10" fill="${safeColor}" ${svgFont}>${escapeXml(labelRaw.slice(0, 6))}</text></svg>`;
  }
  if (field.fieldType === "title_stamp") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 70" width="100%" height="100%"><rect x="4" y="4" width="112" height="62" rx="4" fill="none" stroke="${safeColor}" stroke-width="3"/><text x="60" y="28" text-anchor="middle" font-size="11" fill="${safeColor}" ${svgFont}>${sub || "役職"}</text><line x1="12" y1="35" x2="108" y2="35" stroke="${safeColor}" stroke-width="1.2"/><text x="60" y="54" text-anchor="middle" font-size="13" font-weight="bold" fill="${safeColor}" ${svgFont}>${escapeXml(labelRaw.slice(0, 8))}</text></svg>`;
  }
  if (field.fieldType === "handwritten_signature") {
    const sigText = field.appearanceConfig.label?.trim()
      ? `<text x="80" y="70" text-anchor="middle" font-size="14" font-style="italic" font-weight="600" fill="#182230" ${svgFont}>${escapeXml(field.appearanceConfig.label.slice(0, 16))}</text>`
      : "";
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 80" width="100%" height="100%"><path d="M12 50 Q40 12 74 44 T148 32" fill="none" stroke="#182230" stroke-width="3" stroke-linecap="round"/>${sigText}</svg>`;
  }
  if (field.fieldType === "checkbox") {
    const checkMark = field.appearanceConfig.checked
      ? `<path d="M9 20 L17 28 L31 12" fill="none" stroke="#067647" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/>`
      : "";
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40" width="100%" height="100%"><rect x="4" y="4" width="32" height="32" rx="3" fill="#ffffff" stroke="#182230" stroke-width="2.5"/>${checkMark}</svg>`;
  }
  if (field.fieldType === "date") {
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 40" width="100%" height="100%"><rect x="2" y="2" width="156" height="36" rx="3" fill="rgba(255,255,255,0.9)" stroke="#1d4e89" stroke-width="1.5"/><text x="10" y="25" font-size="13" fill="#182230" ${svgFont}>${escapeXml((field.appearanceConfig.dateText ?? labelRaw).slice(0, 20))}</text></svg>`;
  }
  const textBody = escapeXml((field.appearanceConfig.textValue ?? labelRaw).slice(0, 24));
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 40" width="100%" height="100%"><rect x="2" y="2" width="156" height="36" rx="3" fill="rgba(255,255,255,0.9)" stroke="#1d4e89" stroke-width="1.5"/><text x="10" y="25" font-size="13" fill="#182230" ${svgFont}>${textBody}</text></svg>`;
}

/** Rasterizes the client stamp SVG into a transparent PNG (base64 without data: prefix) for burning into the signed PDF. */
export async function renderStampSvgToPngBase64(
  field: UiStampField,
  color = "#c82828"
): Promise<string> {
  const aspectRatio = (field.widthNorm * 595.28) / Math.max(0.001, field.heightNorm * 841.89);
  const maxDim = 320;
  const width = aspectRatio >= 1 ? maxDim : Math.max(80, Math.round(maxDim * aspectRatio));
  const height = aspectRatio >= 1 ? Math.max(80, Math.round(maxDim / aspectRatio)) : maxDim;

  const rawSvg = renderClientStampPreviewSvg(field, color);
  const sizedSvg = rawSvg.replace(
    /width="100%"\s+height="100%"/,
    `width="${width}" height="${height}" preserveAspectRatio="xMidYMid meet"`
  );

  const svgBlob = new Blob([sizedSvg], { type: "image/svg+xml;charset=utf-8" });
  const blobUrl = URL.createObjectURL(svgBlob);
  try {
    const img = new Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("SVG_IMAGE_LOAD_FAILED"));
      img.src = blobUrl;
    });
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("CANVAS_CONTEXT_UNAVAILABLE");
    ctx.clearRect(0, 0, width, height);
    ctx.drawImage(img, 0, 0, width, height);
    const dataUrl = canvas.toDataURL("image/png");
    return dataUrl.replace(/^data:image\/png;base64,/, "");
  } finally {
    URL.revokeObjectURL(blobUrl);
  }
}
