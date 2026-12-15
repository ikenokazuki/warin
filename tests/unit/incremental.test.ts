import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import * as UPNGNamespace from "@pdf-lib/upng";
import { PDFDocument, PDFName, StandardFonts } from "pdf-lib";
import { appendDocTimestamp, rebuildTimestampSteps } from "../../src/pdf/doc-timestamp.ts";
import { appendVisualStampsIncremental, getPageObjectNumbers, parsePdfXrefChain, type IncrementalVisualStamp } from "../../src/pdf/incremental.ts";
import { rawPdf, timed } from "../helpers/raw-pdf.ts";

const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ?? UPNGNamespace) as typeof UPNGNamespace;
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const pad10 = (n: number) => String(n).padStart(10, "0");
const catalog = "<< /Type /Catalog /Pages 2 0 R >>";
const pagesOf = (pdf: Uint8Array) => {
  const buf = Buffer.from(pdf);
  return getPageObjectNumbers(buf.toString("latin1"), parsePdfXrefChain(buf).objects, 1);
};

/** k xref sections after `head` whose trailer dicts are nested in each other, each /Prev pointing at the next. */
function nestedTrailers(head: number, k: number): string {
  const unit = (prev: number) => `xref\n0 0\ntrailer\n<< /Size 1 /Root 1 0 R /Prev ${pad10(prev)} /X `;
  const len = unit(0).length;
  let s = "";
  for (let i = 0; i < k - 1; i++) s += unit(head + (i + 1) * len);
  return `${s}xref\n0 0\ntrailer\n<< /Size 1 /Root 1 0 R >>${" >>".repeat(k - 1)}\nstartxref\n${head}\n%%EOF\n`;
}

function stampPng(): Uint8Array {
  const rgba = new Uint8Array(32 * 32 * 4);
  for (let p = 0; p < 32 * 32; p++) rgba.set([(p * 37) % 256, (p * 11 + 7) % 256, (p * p) % 251, p % 3 ? 255 : 128], p * 4);
  return new Uint8Array(UPNG.encode([rgba.buffer], 32, 32, 0));
}
const png = Buffer.from(stampPng());
const stamp = (pageIndex: number, x: number): IncrementalVisualStamp => ({ pageIndex, rect: [x, 100, x + 60, 160], pngBytes: png });

describe("xref chain and page tree on hostile input", () => {
  test("trailer dictionaries nested in each other (about 1 MB) are refused in linear time", async () => {
    const pdf = new Uint8Array(Buffer.from(`%PDF-1.7\n${nestedTrailers(9, 16_000)}`, "latin1"));
    expect(pdf.length).toBeGreaterThan(1_000_000);
    const { ms, error } = await timed(() => parsePdfXrefChain(Buffer.from(pdf)));
    expect(String(error)).toContain("Xref sections overlap");
    expect(ms).toBeLessThan(2000);
  });

  test("a timestamp step followed by nested trailer dictionaries is judged in linear time", async () => {
    const d = await PDFDocument.create();
    d.addPage();
    const base = await d.save({ useObjectStreams: false });
    const stamped = Buffer.from(await appendDocTimestamp(base, async () => Uint8Array.of(0x30, 0x00)));
    const pdf = new Uint8Array(Buffer.concat([stamped, Buffer.from(nestedTrailers(stamped.length, 16_000), "latin1")]));
    let rebuilt: Uint8Array | null = null;
    const { ms } = await timed(async () => {
      rebuilt = await rebuildTimestampSteps(base, pdf);
    });
    expect(rebuilt === null || !Buffer.from(rebuilt).equals(pdf)).toBe(true);
    expect(ms).toBeLessThan(2000);
  });

  test("many page objects sharing one offset with a far '<<' are refused in linear time", async () => {
    // 100,000 kids, all mapped to one object whose dictionary starts 4 MB after its header.
    const n = 100_000;
    let s = "%PDF-1.7\n";
    const objects = new Map<number, number>();
    objects.set(1, s.length);
    s += `1 0 obj\n${catalog}\nendobj\n`;
    objects.set(2, s.length);
    s += `2 0 obj\n<< /Type /Pages /Kids [ ${Array.from({ length: n }, (_, i) => `${i + 3} 0 R`).join(" ")} ] >>\nendobj\n`;
    const shared = s.length;
    s += `3 0 obj\n${"a".repeat(4_000_000)}<< /Type /Page >>\nendobj\n`;
    for (let i = 0; i < n; i++) objects.set(i + 3, shared);
    const { ms, error } = await timed(() => getPageObjectNumbers(s, objects, 1));
    expect(String(error)).toContain("Page tree dictionaries overlap");
    expect(ms).toBeLessThan(2000);
  });

  test("stamping many pages whose /Annots point at one far-away object is refused in linear time", async () => {
    // 1,000 pages (the stamp limit), every /Annots naming one object whose "[" is 20 MB after its header.
    const pages = 1_000;
    const bodies = [catalog, `<< /Type /Pages /Kids [ ${Array.from({ length: pages }, (_, i) => `${i + 4} 0 R`).join(" ")} ] >>`];
    bodies.push(`${"a".repeat(20_000_000)}[ ]`);
    for (let i = 0; i < pages; i++) bodies.push("<< /Type /Page /Parent 2 0 R /Annots 3 0 R >>");
    const pdf = Buffer.from(rawPdf(bodies));
    const { ms, error } = await timed(() => appendVisualStampsIncremental(pdf, Array.from({ length: pages }, (_, i) => stamp(i, 10))));
    expect(String(error)).toContain("Page and /Annots objects overlap");
    expect(ms).toBeLessThan(2000);
  });

  test("shared kids at every level are capped, not walked exponentially", async () => {
    // Node i lists node i + 1 twice, 16 levels deep: 2^16 paths to the one page.
    const bodies = [catalog];
    for (let i = 0; i < 16; i++) bodies.push(`<< /Type /Pages /Kids [ ${i + 3} 0 R ${i + 3} 0 R ] >>`);
    bodies.push("<< /Type /Page >>");
    const { ms, error } = await timed(() => pagesOf(rawPdf(bodies)));
    expect(String(error)).toContain("Page tree too large");
    expect(ms).toBeLessThan(2000);
  });
});

describe("stamping stays as it was", () => {
  test("a page listed twice in /Kids is still walked in page order and stamped as before", () => {
    const pdf = rawPdf([catalog, "<< /Type /Pages /Kids [ 3 0 R 3 0 R ] /Count 2 >>", "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>"]);
    expect(pagesOf(pdf)).toEqual([3, 3]);
    // The bytes the earlier code wrote for this input.
    expect(sha(appendVisualStampsIncremental(Buffer.from(pdf), [stamp(0, 20), stamp(1, 120)]))).toBe(
      "71e6437e8ce46dee389d5ec62015c4c930e9367f1604e0aa84561dec2b22ae06"
    );
  });

  test("a multi-page pdf-lib PDF with direct and indirect /Annots is stamped byte for byte as before", async () => {
    const doc = await PDFDocument.create({ updateMetadata: false });
    const font = await doc.embedFont(StandardFonts.Helvetica);
    for (let i = 0; i < 3; i++) doc.addPage([595, 842]).drawText(`Page ${i + 1}`, { x: 50, y: 780, size: 18, font });
    const note = (x: number) => doc.context.register(doc.context.obj({ Type: "Annot", Subtype: "Text", Rect: [x, 10, x + 10, 20] }));
    doc.getPage(0).node.set(PDFName.of("Annots"), doc.context.obj([note(10)]));
    doc.getPage(2).node.set(PDFName.of("Annots"), doc.context.register(doc.context.obj([note(30), note(50)])));
    const pdf = await doc.save({ useObjectStreams: false });
    expect(sha(pdf)).toBe("1b71853c7c38094ad36af47ce50f88e69d864450af68369014189cbe2f6fc1a4");
    // The bytes the earlier code wrote for this input.
    expect(sha(appendVisualStampsIncremental(Buffer.from(pdf), [stamp(0, 50), stamp(2, 80), stamp(1, 200), stamp(0, 300)]))).toBe(
      "8600dbfd546cf93dc2b6b514ef938504f47a76358f87fe8239da033112d7ff8b"
    );
  });
});
