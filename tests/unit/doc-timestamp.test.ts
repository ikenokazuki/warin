import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { PDFDocument, PDFName, PDFNumber, PDFDict } from "pdf-lib";
import {
  DOC_TIMESTAMP_RESERVED_BYTES,
  appendDocTimestamp,
  appendDss,
  listDocTimestamps,
  rebuildTimestampedPdf,
  rebuildTimestampSteps,
} from "../../src/pdf/doc-timestamp.ts";
import {
  buildIncrementalPdfAppend,
  getPageObjectNumbers,
  parsePdfXrefChain,
  parseRefNum,
  readIndirectObjectDict,
} from "../../src/pdf/incremental.ts";
import { buildRfc3161TimeStampReq, timeStampTokenFromResponse, verifyTimeStampToken } from "../../src/evidence/tsa.ts";
import { createTestTsa } from "../helpers/test-tsa.ts";
import { rawPdf, timed } from "../helpers/raw-pdf.ts";

async function makePdf(withField = false): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  doc.addPage([200, 200]);
  if (withField) doc.getForm().createTextField("name").addToPage(doc.getPage(0), { x: 10, y: 10 });
  return doc.save({ useObjectStreams: false });
}

async function tsaStamp() {
  const tsa = await createTestTsa();
  const stamp = async (imprint: Uint8Array) =>
    timeStampTokenFromResponse(await tsa.provider.submit(buildRfc3161TimeStampReq(imprint).tsqDer));
  return { tsa, stamp };
}

const sha = (...parts: Uint8Array[]) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};

describe("document timestamp", () => {
  test("appends a document timestamp without touching the earlier bytes", async () => {
    const pdf = await makePdf();
    const { stamp } = await tsaStamp();
    const out = await appendDocTimestamp(pdf, stamp);
    expect(Buffer.from(out.subarray(0, pdf.length)).equals(Buffer.from(pdf))).toBe(true);
    expect(() => parsePdfXrefChain(Buffer.from(out))).not.toThrow();
    expect((await PDFDocument.load(out)).getPageCount()).toBe(1);
  });

  test("the byte range covers everything but the contents", async () => {
    const { tsa, stamp } = await tsaStamp();
    const out = await appendDocTimestamp(await makePdf(), stamp);
    const [e] = listDocTimestamps(out);
    const [a, b, c, d] = e!.byteRange;
    expect(a).toBe(0);
    expect(c + d).toBe(out.length);
    const gap = Buffer.from(out.subarray(b, c)).toString("latin1");
    expect(gap.startsWith("<") && gap.endsWith(">")).toBe(true);
    expect(gap.length).toBe(DOC_TIMESTAMP_RESERVED_BYTES * 2 + 2);
    const r = await verifyTimeStampToken({
      tokenDer: e!.tokenDer,
      expectedMessageImprint: sha(out.subarray(a, a + b), out.subarray(c, c + d)),
      expectedNonceHex: null,
      trustedRootPems: [tsa.rootPem],
    });
    expect(r.status).toBe("valid");
  });

  test("adds DSS and a second timestamp", async () => {
    const { tsa, stamp } = await tsaStamp();
    const one = await appendDocTimestamp(await makePdf(), stamp);
    const dss = appendDss(one, { certs: [tsa.signerCertDer, tsa.rootDer], ocsps: [], crls: [] });
    const two = await appendDocTimestamp(dss, stamp);
    const list = listDocTimestamps(two);
    expect(list.length).toBe(2);
    const [a, b, c, d] = list[0]!.byteRange;
    const r = await verifyTimeStampToken({
      tokenDer: list[0]!.tokenDer,
      expectedMessageImprint: sha(two.subarray(a, a + b), two.subarray(c, c + d)),
      expectedNonceHex: null,
      trustedRootPems: [tsa.rootPem],
    });
    expect(r.status).toBe("valid");
    const text = Buffer.from(two).toString("latin1");
    expect(text).toMatch(/\/DSS \d+ 0 R/);
    expect(text.match(/\/Certs \[([^\]]*)\]/)![1]!.match(/\d+ 0 R/g)!.length).toBe(2);
    // a later DSS merges with the earlier one
    const merged = Buffer.from(appendDss(two, { certs: [tsa.rootDer], ocsps: [], crls: [] })).toString("latin1");
    const last = merged.slice(merged.lastIndexOf("/Certs"));
    expect(last.match(/\/Certs \[([^\]]*)\]/)![1]!.match(/\d+ 0 R/g)!.length).toBe(3);
    expect((await PDFDocument.load(two)).getPageCount()).toBe(1);
    const lastForm = text.slice(text.lastIndexOf("/AcroForm"));
    expect(lastForm.slice(0, lastForm.indexOf(">>")).match(/\/SigFlags/g)!.length).toBe(1);
  });

  test("replaces an existing SigFlags instead of repeating it", async () => {
    const { stamp } = await tsaStamp();
    const doc = await PDFDocument.create();
    doc.addPage([200, 200]);
    doc.getForm().createTextField("name").addToPage(doc.getPage(0), { x: 10, y: 10 });
    doc.catalog.lookup(PDFName.of("AcroForm"), PDFDict).set(PDFName.of("SigFlags"), PDFNumber.of(1));
    const out = await appendDocTimestamp(await doc.save({ useObjectStreams: false }), stamp);
    const text = Buffer.from(out).toString("latin1");
    const tail = text.slice(text.lastIndexOf("/Fields"));
    expect(tail.slice(0, tail.indexOf(">>")).match(/\/SigFlags 3/g)!.length).toBe(1);
    expect(tail.slice(0, tail.indexOf(">>"))).not.toContain("/SigFlags 1");
  });

  test("keeps the trailer's Info on timestamp and DSS updates", async () => {
    const { stamp } = await tsaStamp();
    const pdf = await makePdf();
    const info = (u: Uint8Array) => {
      const t = Buffer.from(u).toString("latin1");
      return t.slice(t.lastIndexOf("trailer")).match(/\/Info\s+\d+\s+\d+\s+R/)?.[0];
    };
    expect(info(pdf)).toBeDefined();
    const one = await appendDocTimestamp(pdf, stamp);
    expect(info(one)).toBe(info(pdf));
    expect(info(appendDss(one, { certs: [], ocsps: [], crls: [] }))).toBe(info(pdf));
  });

  test("keeps the fields of an existing AcroForm", async () => {
    const { stamp } = await tsaStamp();
    const out = await appendDocTimestamp(await makePdf(true), stamp);
    const fields = (await PDFDocument.load(out)).getForm().getFields();
    expect(fields.length).toBe(2);
    expect(fields.map((f) => f.getName())).toContain("name");
  });

  test("rebuilds render + document timestamp + DSS byte for byte, and nothing more", async () => {
    const { tsa, stamp } = await tsaStamp();
    const rendered = await makePdf(true);
    expect(Buffer.from(await rebuildTimestampedPdf(rendered, rendered)).equals(Buffer.from(rendered))).toBe(true);

    const sealed = appendDss(await appendDocTimestamp(rendered, stamp), { certs: [tsa.signerCertDer, tsa.rootDer], ocsps: [new Uint8Array([1, 2, 3])], crls: [] });
    expect(Buffer.from(await rebuildTimestampedPdf(rendered, sealed)).equals(Buffer.from(sealed))).toBe(true);

    // One more incremental update after the DSS (here: page 1 rewritten with another MediaBox) no longer matches.
    const buf = Buffer.from(sealed);
    const state = parsePdfXrefChain(buf);
    const text = buf.toString("latin1");
    const pageNum = getPageObjectNumbers(text, state.objects, parseRefNum(state.rootRef))[0]!;
    const page = readIndirectObjectDict(text, state.objects.get(pageNum)!).dict.replace(/\/MediaBox\s*\[[^\]]*\]/, "/MediaBox [0 0 400 400]");
    const tampered = new Uint8Array(
      buildIncrementalPdfAppend(buf, state, state.size, [{ objNum: pageNum, rawBody: Buffer.from(page, "latin1") }], state.trailerExtra)
    );
    expect(Buffer.from(await rebuildTimestampedPdf(rendered, tampered)).equals(Buffer.from(tampered))).toBe(false);

    // A token placed in a PDF that is not this rendering does not rebuild it either.
    expect(Buffer.from(await rebuildTimestampedPdf(await makePdf(false), sealed)).equals(Buffer.from(sealed))).toBe(false);

    await expect(rebuildTimestampedPdf(rendered, await appendDocTimestamp(sealed, stamp))).rejects.toThrow("MORE_THAN_ONE_DOC_TIMESTAMP");
  });

  test("refuses a token larger than the reservation", async () => {
    const big = async () => new Uint8Array(DOC_TIMESTAMP_RESERVED_BYTES + 1);
    await expect(appendDocTimestamp(await makePdf(), big)).rejects.toThrow("DOC_TIMESTAMP_TOO_LARGE");
  });
});

const catalog = "<< /Type /Catalog /Pages 2 0 R >>";
const opened = (pdf: Uint8Array) => {
  const buf = Buffer.from(pdf);
  return { state: parsePdfXrefChain(buf), text: buf.toString("latin1") };
};

describe("hostile PDF structure stays cheap to read", () => {
  test("page dictionaries nested inside each other are refused in linear time", async () => {
    // Kids lists 20,000 pages; each page's dictionary holds the next, so every one runs to the end of the file.
    const k = 20_000;
    let s = "%PDF-1.7\n";
    const offsets: number[] = [s.length];
    s += `1 0 obj\n${catalog}\nendobj\n`;
    offsets.push(s.length);
    s += `2 0 obj\n<< /Type /Pages /Kids [ ${Array.from({ length: k }, (_, i) => `${i + 3} 0 R`).join(" ")} ] >>\nendobj\n`;
    for (let i = 0; i < k; i++) {
      offsets.push(s.length);
      s += `${i + 3} 0 obj << /Type /Page /X `;
    }
    s += `${" >>".repeat(k)}\n`;
    const xrefAt = s.length;
    s += `xref\n0 ${k + 3}\n0000000000 65535 f \n${offsets.map((o) => `${String(o).padStart(10, "0")} 00000 n \n`).join("")}`;
    s += `trailer\n<< /Size ${k + 3} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
    const { state, text } = opened(new Uint8Array(Buffer.from(s, "latin1")));
    const { ms, error } = await timed(() => getPageObjectNumbers(text, state.objects, 1));
    expect(String(error)).toContain("Page tree dictionaries overlap");
    expect(ms).toBeLessThan(2000);
  });

  test("many unclosed /Kids arrays are read in linear time", async () => {
    const { state, text } = opened(rawPdf([catalog, `<< /Type /Pages ${"/Kids[".repeat(60_000)} >>`]));
    const { ms, error } = await timed(() => getPageObjectNumbers(text, state.objects, 1));
    expect(String(error)).toContain("/Kids not found");
    expect(ms).toBeLessThan(2000);
  });

  test("many unclosed /Annots arrays on the page do not slow down the document timestamp", async () => {
    const pdf = rawPdf([catalog, "<< /Type /Pages /Kids [ 3 0 R ] /Count 1 >>", `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] ${"/Annots[".repeat(50_000)} >>`]);
    let out: Uint8Array = new Uint8Array();
    const { ms, error } = await timed(async () => {
      out = await appendDocTimestamp(pdf, async () => Uint8Array.of(0x30, 0x00));
    });
    expect(error).toBeNull();
    expect(listDocTimestamps(out)).toHaveLength(1);
    expect(ms).toBeLessThan(2000);
  });

  test("many unclosed /ID arrays in the trailer are read in linear time", async () => {
    const pdf = rawPdf([catalog, "<< /Type /Pages /Kids [ ] /Count 0 >>"], ` ${"/ID[".repeat(60_000)}`);
    let trailerExtra = "unread";
    const { ms } = await timed(() => {
      trailerExtra = parsePdfXrefChain(Buffer.from(pdf)).trailerExtra;
    });
    expect(trailerExtra).toBe("");
    expect(ms).toBeLessThan(2000);
  });

  test("a long run of digits in the DSS arrays is read in linear time", async () => {
    const pdf = rawPdf([`<< /Type /Catalog /Pages 2 0 R /DSS << /Certs [ ${"1".repeat(150_000)} ] >> >>`, "<< /Type /Pages /Kids [ ] /Count 0 >>"]);
    const { ms, error } = await timed(() => appendDss(pdf, { certs: [], ocsps: [], crls: [] }));
    expect(error).toBeNull();
    expect(ms).toBeLessThan(2000);
  });

  test("an unclosed indirect DSS array is refused in linear time", async () => {
    const pdf = rawPdf([
      "<< /Type /Catalog /Pages 2 0 R /DSS 3 0 R >>",
      "<< /Type /Pages /Kids [ ] /Count 0 >>",
      "<< /Type /DSS /Certs 4 0 R >>",
      "[".repeat(100_000),
    ]);
    const { ms, error } = await timed(() => appendDss(pdf, { certs: [], ocsps: [], crls: [] }));
    expect(error).not.toBeNull();
    expect(ms).toBeLessThan(2000);
  });

  test("document timestamps are found from the bytes as a scan of the whole PDF as text finds them", () => {
    // The scan it replaces, which copied the whole PDF into one string.
    const wholeText = (pdf: Buffer) =>
      [...pdf.toString("latin1").matchAll(/\/Type\s{0,32}\/DocTimeStamp[^>]{0,128}?\/ByteRange\s{0,32}\[\s{0,32}(\d{1,10})\s{1,32}(\d{1,10})\s{1,32}(\d{1,10})\s{1,32}(\d{1,10})\s{0,32}\]/g)].map((m) => m.slice(1, 5).map(Number));
    const heads = [
      "/Type/DocTimeStamp",
      `/Type${" ".repeat(32)}/DocTimeStamp`,
      `/Type${" ".repeat(33)}/DocTimeStamp`, // one space too many
      "/Type\xa0\x0b\t/DocTimeStamp", // spaces as \s reads them
      "/Type /DocTimeStamp /Type /DocTimeStamp", // a second entry inside the first match
      `/Type /DocTimeStamp${"x".repeat(129)}`, // too far from /ByteRange
      "/XType /DocTimeStamp",
      "//Type /DocTimeStamp",
    ];
    let text = "%PDF-1.7\n";
    const ranges = heads.map(() => {
      const b = text.length;
      text += "<300302010000>\n";
      return [b, b + 14];
    });
    text += heads.map((head, k) => `${head}/ByteRange[0 ${ranges[k]![0]} ${ranges[k]![1]} 0]\n`).join("");
    const pdf = Buffer.from(text, "latin1");
    const found: number[][] = listDocTimestamps(pdf).map((e) => e.byteRange);
    expect(found).toEqual(wholeText(pdf));
    expect(found.map(([, b]) => ranges.findIndex(([rb]) => rb === b))).toEqual([0, 1, 3, 4, 7]);
  });

  test("a DSS that lists one stream more times than the PDF could hold is refused", async () => {
    const base = await makePdf();
    const stamped = Buffer.from(await appendDocTimestamp(base, async () => Uint8Array.of(0x30, 0x00)));
    const state = parsePdfXrefChain(stamped);
    const text = stamped.toString("latin1");
    const rootNum = parseRefNum(state.rootRef);
    const root = readIndirectObjectDict(text, state.objects.get(rootNum)!).dict;
    const big = Buffer.alloc(1024 * 1024, 0x41);
    const [streamNum, dssNum] = [state.size, state.size + 1];
    const crafted = buildIncrementalPdfAppend(
      stamped,
      state,
      state.size + 2,
      [
        { objNum: streamNum, rawBody: Buffer.concat([Buffer.from(`<< /Length ${big.length} >>\nstream\n`), big, Buffer.from("\nendstream")]) },
        { objNum: dssNum, rawBody: Buffer.from(`<< /Type /DSS /Certs [ ${`${streamNum} 0 R `.repeat(50)}] >>`) },
        { objNum: rootNum, rawBody: Buffer.from(root.replace(/>>\s*$/, ` /DSS ${dssNum} 0 R >>`), "latin1") },
      ],
      state.trailerExtra
    );
    const { error } = await timed(() => rebuildTimestampSteps(base, new Uint8Array(crafted)));
    expect(String(error)).toContain("DSS_STREAMS_EXCEED_PDF");
  });
});
