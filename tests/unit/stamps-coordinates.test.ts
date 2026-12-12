import { describe, expect, test } from "bun:test";
import {
  normalizedToPdfRect,
  normalizedToViewportCss,
  viewportCssToNormalized,
  type PdfPageGeometry,
} from "../../src/pdf/coordinates.ts";
import { generateStampSvg, sanitizeSvg } from "../../src/pdf/stamps.ts";

describe("Phase B1 Unit: Stamps, SVG Sanitizer, and PDF Coordinate Transformations", () => {
  test("Generates all required Japanese stamp SVGs cleanly", () => {
    const types = [
      "personal_round",
      "company_round",
      "company_square",
      "date_stamp",
      "title_stamp",
      "handwritten_signature",
    ] as const;

    for (const type of types) {
      const svg = generateStampSvg({
        type,
        label: "山田太郎",
        subLabel: "代表取締役",
        dateText: "2026-12-12",
      });
      expect(svg.startsWith("<svg")).toBe(true);
      expect(sanitizeSvg(svg)).toContain("<svg");
    }
  });

  test("SVG sanitizer rejects scripts, event handlers, foreignObject, and external URLs", () => {
    expect(() =>
      sanitizeSvg('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')
    ).toThrow(/SVG_FORBIDDEN_TAG/);

    expect(() =>
      sanitizeSvg('<svg xmlns="http://www.w3.org/2000/svg"><foreignObject/></svg>')
    ).toThrow(/SVG_FORBIDDEN_TAG/);

    expect(() =>
      sanitizeSvg('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><circle cx="10" cy="10" r="5"/></svg>')
    ).toThrow(/SVG_EVENT_HANDLER_FORBIDDEN/);

    expect(() =>
      sanitizeSvg('<svg xmlns="http://www.w3.org/2000/svg"><path d="M0 0" fill="javascript:alert(1)"/></svg>')
    ).toThrow(/SVG_EXTERNAL_OR_SCRIPT_URI_FORBIDDEN/);

    expect(() =>
      sanitizeSvg('<svg xmlns="http://www.w3.org/2000/svg"><use href="https://evil.example/a.svg#x"/></svg>')
    ).toThrow(/SVG_FORBIDDEN_TAG/);
  });

  test("Coordinate conversion handles Rotation 0/90/180/270, CropBox offsets, and zoom round-trips", () => {
    const geom0: PdfPageGeometry = {
      mediaBox: { x: 0, y: 0, width: 600, height: 800 },
      cropBox: { x: 20, y: 40, width: 500, height: 700 },
      rotation: 0,
    };

    const vp = { leftPx: 100, topPx: 140, widthPx: 50, heightPx: 70 };
    const norm = viewportCssToNormalized(vp, geom0, 2.0, 2.0);
    expect(norm.xNorm).toBeCloseTo(0.1, 6);
    expect(norm.yNorm).toBeCloseTo(0.1, 6);
    expect(norm.widthNorm).toBeCloseTo(0.05, 6);
    expect(norm.heightNorm).toBeCloseTo(0.05, 6);

    const roundTripVp = normalizedToViewportCss(norm, geom0, 2.0);
    expect(roundTripVp.leftPx).toBeCloseTo(100, 6);
    expect(roundTripVp.topPx).toBeCloseTo(140, 6);

    // Rotation 0: top-left (0.1, 0.1) in CropBox (20,40,500x700) -> x = 20 + 50 = 70, y = 40 + (700 - 105) = 635
    const rect0 = normalizedToPdfRect(norm, geom0);
    expect(rect0.x).toBeCloseTo(70, 5);
    expect(rect0.y).toBeCloseTo(635, 5);
    expect(rect0.width).toBeCloseTo(25, 5);
    expect(rect0.height).toBeCloseTo(35, 5);

    // Rotation 90, 180, 270 stay within CropBox bounds and preserve area
    for (const rot of [90, 180, 270] as const) {
      const g: PdfPageGeometry = { ...geom0, rotation: rot };
      const r = normalizedToPdfRect(norm, g);
      expect(r.x).toBeGreaterThanOrEqual(20 - 1e-6);
      expect(r.y).toBeGreaterThanOrEqual(40 - 1e-6);
      expect(r.x + r.width).toBeLessThanOrEqual(520 + 1e-6);
      expect(r.y + r.height).toBeLessThanOrEqual(740 + 1e-6);
      expect(r.width * r.height).toBeCloseTo(25 * 35, 3);
    }

    // Rejects invalid bounds & unsupported rotation
    expect(() =>
      normalizedToPdfRect(
        { xNorm: 0.95, yNorm: 0.1, widthNorm: 0.2, heightNorm: 0.1 },
        geom0
      )
    ).toThrow(/OUT_OF_BOUNDS/);
    expect(() =>
      normalizedToPdfRect(norm, { ...geom0, rotation: 45 as unknown as 0 })
    ).toThrow(/UNSUPPORTED_PDF_ROTATION/);
  });
});
