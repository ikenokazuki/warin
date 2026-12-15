import * as UPNGNamespace from "@pdf-lib/upng";
// fflate (pure JS, pinned in bun.lock) instead of node:zlib: the verifier compares the final PDF byte for byte,
// so the compressed image streams must not depend on the runtime's zlib build.
import { zlibSync } from "fflate";

const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ??
  UPNGNamespace) as typeof UPNGNamespace;

export interface XrefState {
  startXrefOffset: number;
  size: number;
  rootRef: string;
  /** /Info and /ID of the latest trailer, for updates that must repeat them. */
  trailerExtra: string;
  objects: Map<number, number>;
}

export function findMatchingDictEnd(str: string, startIdx: number): number {
  let depth = 0;
  for (let i = startIdx; i < str.length - 1; i++) {
    if (str[i] === "<" && str[i + 1] === "<") {
      depth++;
      i++;
    } else if (str[i] === ">" && str[i + 1] === ">") {
      depth--;
      i++;
      if (depth === 0) return i - 1;
    }
  }
  throw new Error("Unclosed PDF dictionary << >>");
}

/** The object at `offset` and its dictionary; `end` is just past the dictionary's ">>" (the read scanned offset..end). */
export function readIndirectObjectDict(text: string, offset: number): { objNum: number; dict: string; end: number } {
  const slice = text.slice(offset);
  const hm = slice.match(/^(\d+)\s+\d+\s+obj\b/);
  if (!hm || !hm[1]) throw new Error(`Invalid object at offset ${offset}`);
  const dictStart = slice.indexOf("<<");
  if (dictStart === -1) throw new Error("Unclosed PDF dictionary << >>");
  const dictEnd = findMatchingDictEnd(slice, dictStart);
  return {
    objNum: Number(hm[1]),
    dict: slice.slice(dictStart, dictEnd + 2),
    end: offset + dictEnd + 2,
  };
}

/**
 * Parses classic xref tables across /Prev chain (for PDFs saved with useObjectStreams: false).
 */
export function parsePdfXrefChain(pdf: Buffer): XrefState {
  const text = pdf.toString("latin1");
  const lastStartXrefIdx = text.lastIndexOf("startxref");
  if (lastStartXrefIdx === -1) throw new Error("startxref not found");

  const afterStartXref = text.slice(lastStartXrefIdx + "startxref".length).trim();
  const mOffset = afterStartXref.match(/^(\d+)/);
  if (!mOffset || !mOffset[1]) throw new Error("Invalid startxref offset");

  const latestStartXref = Number(mOffset[1]);
  const objects = new Map<number, number>();
  let latestSize = 0;
  let latestRootRef = "";
  let trailerExtra = "";
  let cursor: number | null = latestStartXref;
  const visited = new Set<number>();
  // Each section (xref table to the end of its trailer dict) is a separate part of the file, so together they fit in it.
  // More means they overlap or nest, which would make every section rescan the rest of the file.
  let sectionBytes = 0;

  while (cursor !== null) {
    if (visited.has(cursor)) throw new Error("Cycle in xref /Prev chain");
    visited.add(cursor);

    const section = text.slice(cursor);
    if (!section.startsWith("xref")) {
      throw new Error(`Expected 'xref' at offset ${cursor}`);
    }
    const trailerIdx = section.indexOf("trailer");
    if (trailerIdx === -1) throw new Error("trailer not found after xref");

    const xrefBody = section.slice(4, trailerIdx);
    const lines = xrefBody.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    let i = 0;
    while (i < lines.length) {
      const header = lines[i]!;
      const hm = header.match(/^(\d+)\s+(\d+)$/);
      if (!hm) throw new Error(`Invalid xref subsection header: ${header}`);
      const startObj = Number(hm[1]);
      const count = Number(hm[2]);
      i++;
      for (let k = 0; k < count; k++) {
        const entry = lines[i++];
        if (!entry) throw new Error("Unexpected end of xref entries");
        const em = entry.match(/^(\d{10})\s+(\d{5})\s+([nf])$/);
        if (!em) throw new Error(`Invalid xref entry: ${entry}`);
        const objNum = startObj + k;
        if (em[3] === "n" && !objects.has(objNum)) {
          objects.set(objNum, Number(em[1]));
        }
      }
    }

    const trailerSection = section.slice(trailerIdx);
    const dictStart = trailerSection.indexOf("<<");
    if (dictStart === -1) throw new Error("trailer dictionary not found");
    const dictEnd = findMatchingDictEnd(trailerSection, dictStart);
    sectionBytes += trailerIdx + dictEnd + 2;
    if (sectionBytes > pdf.length) throw new Error("Xref sections overlap");
    const trailerDict = trailerSection.slice(dictStart, dictEnd + 2);

    if (latestSize === 0) {
      const sm = trailerDict.match(/\/Size\s+(\d+)/);
      if (!sm || !sm[1]) throw new Error("trailer /Size missing");
      latestSize = Number(sm[1]);
    }
    if (cursor === latestStartXref) {
      const info = trailerDict.match(/\/Info\s+\d+\s+\d+\s+R/)?.[0];
      const id = arrayEntryAt(trailerDict, "ID")?.text;
      trailerExtra = [info, id].filter(Boolean).join(" ");
    }
    if (!latestRootRef) {
      const rm = trailerDict.match(/\/Root\s+(\d+\s+\d+\s+R)/);
      if (!rm || !rm[1]) throw new Error("trailer /Root missing");
      latestRootRef = rm[1];
    }

    const prevMatch = trailerDict.match(/\/Prev\s+(\d+)/);
    cursor = prevMatch && prevMatch[1] ? Number(prevMatch[1]) : null;
  }

  return {
    startXrefOffset: latestStartXref,
    size: latestSize,
    rootRef: latestRootRef,
    trailerExtra,
    objects,
  };
}

export function getPageObjectNumbers(
  text: string,
  objects: Map<number, number>,
  rootObjNum: number
): number[] {
  const catalog = readIndirectObjectDict(text, objects.get(rootObjNum)!);
  const pagesMatch = catalog.dict.match(/\/Pages\s+(\d+)\s+\d+\s+R/);
  if (!pagesMatch || !pagesMatch[1]) throw new Error("/Pages ref not found in Catalog");
  const result: number[] = [];
  // Each node is read once; a node listed twice is walked again from the cache (pdf-lib accepts that, so it is kept).
  // The nodes are separate objects, so the spans read (header to the dict's end) together fit in the file; more means
  // they overlap. Visits are capped, so shared kids at every level cannot make the walk exponential.
  const kidsOf = new Map<number, number[] | null>(); // null: a page
  const maxVisits = 2 * objects.size;
  let spanBytes = 0;
  let visits = 0;

  const visit = (nodeNum: number, depth: number) => {
    if (depth > 16) throw new Error("Page tree too deep");
    if (++visits > maxVisits) throw new Error("Page tree too large");
    let kids = kidsOf.get(nodeNum);
    if (kids === undefined) {
      const offset = objects.get(nodeNum);
      if (offset === undefined) throw new Error(`Missing PDF object ${nodeNum}`);
      const node = readIndirectObjectDict(text, offset);
      spanBytes += node.end - offset;
      if (spanBytes > text.length) throw new Error("Page tree dictionaries overlap");
      if (/\/Type\s*\/Page\b/.test(node.dict) && !/\/Type\s*\/Pages\b/.test(node.dict)) {
        kids = null;
      } else {
        const entry = arrayEntryAt(node.dict, "Kids");
        if (!entry?.inner) throw new Error("/Kids not found in Pages node");
        kids = [...entry.inner.matchAll(/\b(\d{1,10})\s{1,32}\d{1,5}\s{1,32}R/g)].map((m) => Number(m[1]));
      }
      kidsOf.set(nodeNum, kids);
    }
    if (kids === null) {
      result.push(nodeNum);
      return;
    }
    for (const kid of kids) visit(kid, depth + 1);
  };

  visit(Number(pagesMatch[1]), 0);
  return result;
}

/**
 * The first `/Key [ ... ]` in a dict: its whole text, its inner text and where "[" and "]" are. Found with search and
 * indexOf, so it stays linear on untrusted input (a regex `[^\]]*` rescans to the end for every unclosed "[").
 */
function arrayEntryAt(dict: string, key: string): { text: string; inner: string; open: number; close: number } | null {
  const at = dict.search(new RegExp(`\\/${key}\\s*\\[`));
  const open = at === -1 ? -1 : dict.indexOf("[", at);
  const close = open === -1 ? -1 : dict.indexOf("]", open);
  if (close === -1) return null;
  return { text: dict.slice(at, close + 1), inner: dict.slice(open + 1, close), open, close };
}

function upsertArrayEntryInDict(dict: string, key: string, refToAdd: string): string {
  const entry = arrayEntryAt(dict, key);
  if (entry) {
    const inner = entry.inner.trim();
    const updated = inner ? `${inner} ${refToAdd}` : refToAdd;
    return `${dict.slice(0, entry.open + 1)} ${updated} ${dict.slice(entry.close)}`;
  }
  return dict.slice(0, -2) + ` /${key} [ ${refToAdd} ] >>`;
}

export function parseRefNum(refStr: string): number {
  const m = refStr.match(/^(\d+)\s+\d+\s+R$/);
  if (!m || !m[1]) throw new Error(`Invalid ref: ${refStr}`);
  return Number(m[1]);
}

export function buildIncrementalPdfAppend(
  existingPdf: Buffer,
  state: XrefState,
  nextSize: number,
  objectsToWrite: Array<{ objNum: number; rawBody: Buffer }>,
  extraTrailer = ""
): Buffer {
  const sortedObjects = [...objectsToWrite].sort((a, b) => a.objNum - b.objNum);
  const chunks: Buffer[] = [existingPdf];
  if (existingPdf[existingPdf.length - 1] !== 0x0a) {
    chunks.push(Buffer.from("\n"));
  }

  let currentOffset = chunks.reduce((acc, b) => acc + b.length, 0);
  const newOffsets = new Map<number, number>();

  for (const item of sortedObjects) {
    newOffsets.set(item.objNum, currentOffset);
    const objBuf = Buffer.concat([
      Buffer.from(`${item.objNum} 0 obj\n`, "latin1"),
      item.rawBody,
      Buffer.from("\nendobj\n", "latin1"),
    ]);
    chunks.push(objBuf);
    currentOffset += objBuf.length;
  }

  const xrefOffset = currentOffset;
  const sortedNums = [...newOffsets.keys()].sort((a, b) => a - b);
  const xrefLines: string[] = ["xref"];

  let idx = 0;
  while (idx < sortedNums.length) {
    const start = sortedNums[idx]!;
    let end = start;
    while (idx + 1 < sortedNums.length && sortedNums[idx + 1] === end + 1) {
      idx++;
      end = sortedNums[idx]!;
    }
    const count = end - start + 1;
    xrefLines.push(`${start} ${count}`);
    for (let n = start; n <= end; n++) {
      xrefLines.push(`${String(newOffsets.get(n)!).padStart(10, "0")} 00000 n `);
    }
    idx++;
  }

  const trailer =
    `${xrefLines.join("\n")}\n` +
    `trailer\n` +
    `<< /Size ${nextSize} /Root ${state.rootRef}${extraTrailer ? ` ${extraTrailer}` : ""} /Prev ${state.startXrefOffset} >>\n` +
    `startxref\n` +
    `${xrefOffset}\n` +
    `%%EOF\n`;

  chunks.push(Buffer.from(trailer, "latin1"));
  return Buffer.concat(chunks);
}

/**
 * Queues a rewrite of the page (or its indirect /Annots array) that adds the given annotation refs. A caller that
 * calls it once per page passes one `scanned` counter: the spans read (page and /Annots objects, each a separate object)
 * must together fit in the file, so pages pointing at one far-away array cannot each rescan it.
 */
export function addAnnotRefsToPage(
  text: string,
  state: XrefState,
  pageObjNum: number,
  refs: string[],
  objectsToWrite: Array<{ objNum: number; rawBody: Buffer }>,
  scanned: { bytes: number } = { bytes: 0 }
): void {
  const spend = (n: number) => {
    scanned.bytes += n;
    if (scanned.bytes > text.length) throw new Error("Page and /Annots objects overlap");
  };
  const pageOffset = state.objects.get(pageObjNum)!;
  const pageObj = readIndirectObjectDict(text, pageOffset);
  spend(pageObj.end - pageOffset);
  const indirectAnnotsMatch = pageObj.dict.match(/\/Annots\s+(\d+)\s+\d+\s+R/);
  if (indirectAnnotsMatch && indirectAnnotsMatch[1]) {
    const annotsObjNum = Number(indirectAnnotsMatch[1]);
    const annotsSlice = text.slice(state.objects.get(annotsObjNum)!);
    const arrStart = annotsSlice.indexOf("[");
    const arrEnd = annotsSlice.indexOf("]", arrStart);
    spend(arrStart === -1 || arrEnd === -1 ? annotsSlice.length : arrEnd + 1);
    const inner = annotsSlice.slice(arrStart + 1, arrEnd).trim();
    objectsToWrite.push({
      objNum: annotsObjNum,
      rawBody: Buffer.from(`[ ${inner ? `${inner} ` : ""}${refs.join(" ")} ]`, "latin1"),
    });
  } else {
    const updatedPageDict = upsertArrayEntryInDict(pageObj.dict, "Annots", refs.join(" "));
    objectsToWrite.push({ objNum: pageObjNum, rawBody: Buffer.from(updatedPageDict, "latin1") });
  }
}

export interface IncrementalVisualStamp {
  pageIndex: number;
  rect: [number, number, number, number];
  pngBytes: Buffer;
}

/** Stamp images the UI makes are at most 320 px on a side; these caps keep a crafted PNG from exhausting memory. */
export const MAX_STAMP_PNG_SIDE = 1024;
export const MAX_STAMP_PIXELS_PER_PDF = 16 * 1024 * 1024;
export const MAX_STAMPS_PER_PDF = 1000;
const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/** Width and height from the PNG's IHDR, read without decoding. Throws INVALID_STAMP_PNG or STAMP_PNG_TOO_LARGE. */
export function stampPngSize(png: Uint8Array): { width: number; height: number } {
  const buf = Buffer.from(png.buffer, png.byteOffset, png.byteLength);
  if (buf.length < 24 || !buf.subarray(0, 8).equals(PNG_SIGNATURE) || buf.toString("latin1", 12, 16) !== "IHDR") {
    throw new Error("INVALID_STAMP_PNG");
  }
  const width = buf.readUInt32BE(16);
  const height = buf.readUInt32BE(20);
  if (width === 0 || height === 0) throw new Error("INVALID_STAMP_PNG");
  if (width > MAX_STAMP_PNG_SIDE || height > MAX_STAMP_PNG_SIDE) throw new Error("STAMP_PNG_TOO_LARGE");
  return { width, height };
}

/**
 * Appends visual stamp annotations (with FlateDecode RGB + optional SMask alpha) as a PDF Incremental Update,
 * leaving every prior byte untouched (the frozen PDF stays a byte prefix of the result).
 */
export function appendVisualStampsIncremental(
  existingPdf: Buffer,
  stamps: IncrementalVisualStamp[]
): Buffer {
  if (stamps.length === 0) return existingPdf;
  if (stamps.length > MAX_STAMPS_PER_PDF) throw new Error("STAMP_PNG_TOO_LARGE: too many stamps");
  let totalPixels = 0;
  for (const stamp of stamps) {
    const { width, height } = stampPngSize(stamp.pngBytes);
    totalPixels += width * height;
  }
  if (totalPixels > MAX_STAMP_PIXELS_PER_PDF) throw new Error("STAMP_PNG_TOO_LARGE: too many pixels");

  const state = parsePdfXrefChain(existingPdf);
  const text = existingPdf.toString("latin1");
  const rootObjNum = parseRefNum(state.rootRef);
  const pageObjNums = getPageObjectNumbers(text, state.objects, rootObjNum);

  let nextObjNum = state.size;
  const objectsToWrite: Array<{ objNum: number; rawBody: Buffer }> = [];
  const pageAnnotRefs = new Map<number, string[]>();

  for (const stamp of stamps) {
    const pageObjNum = pageObjNums[stamp.pageIndex];
    if (pageObjNum === undefined) {
      throw new Error(`INVALID_PAGE_INDEX: ${stamp.pageIndex}`);
    }

    const ab = Uint8Array.from(stamp.pngBytes).buffer;
    const decoded = UPNG.decode(ab);
    const rgbaFrames = UPNG.toRGBA8(decoded);
    const rgba = new Uint8Array(rgbaFrames[0]!);
    const width = decoded.width;
    const height = decoded.height;
    const pixelCount = width * height;
    const rgb = Buffer.alloc(pixelCount * 3);
    const alpha = Buffer.alloc(pixelCount);
    let hasTransparency = false;

    for (let p = 0; p < pixelCount; p++) {
      const srcIdx = p * 4;
      const dstRgbIdx = p * 3;
      rgb[dstRgbIdx] = rgba[srcIdx]!;
      rgb[dstRgbIdx + 1] = rgba[srcIdx + 1]!;
      rgb[dstRgbIdx + 2] = rgba[srcIdx + 2]!;
      const a = rgba[srcIdx + 3]!;
      alpha[p] = a;
      if (a < 255) hasTransparency = true;
    }

    const rgbZ = Buffer.from(zlibSync(rgb));
    const alphaZ = hasTransparency ? Buffer.from(zlibSync(alpha)) : null;

    let smaskRefClause = "";
    if (alphaZ) {
      const smaskObjNum = nextObjNum++;
      smaskRefClause = ` /SMask ${smaskObjNum} 0 R`;
      objectsToWrite.push({
        objNum: smaskObjNum,
        rawBody: Buffer.concat([
          Buffer.from(
            `<< /Type /XObject /Subtype /Image /Width ${width} /Height ${height} ` +
              `/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length ${alphaZ.length} >>\nstream\n`,
            "latin1"
          ),
          alphaZ,
          Buffer.from("\nendstream", "latin1"),
        ]),
      });
    }

    const imageObjNum = nextObjNum++;
    objectsToWrite.push({
      objNum: imageObjNum,
      rawBody: Buffer.concat([
        Buffer.from(
          `<< /Type /XObject /Subtype /Image /Width ${width} /Height ${height} ` +
            `/ColorSpace /DeviceRGB /BitsPerComponent 8${smaskRefClause} /Filter /FlateDecode /Length ${rgbZ.length} >>\nstream\n`,
          "latin1"
        ),
        rgbZ,
        Buffer.from("\nendstream", "latin1"),
      ]),
    });

    const [llx, lly, urx, ury] = stamp.rect;
    const wPts = Math.max(1, urx - llx);
    const hPts = Math.max(1, ury - lly);
    const contentBuf = Buffer.from(
      `q\n${wPts.toFixed(3)} 0 0 ${hPts.toFixed(3)} 0 0 cm\n/Im0 Do\nQ\n`,
      "latin1"
    );

    const apObjNum = nextObjNum++;
    objectsToWrite.push({
      objNum: apObjNum,
      rawBody: Buffer.concat([
        Buffer.from(
          `<< /Type /XObject /Subtype /Form /BBox [0 0 ${wPts.toFixed(3)} ${hPts.toFixed(3)}] ` +
            `/Resources << /XObject << /Im0 ${imageObjNum} 0 R >> >> /Length ${contentBuf.length} >>\nstream\n`,
          "latin1"
        ),
        contentBuf,
        Buffer.from("\nendstream", "latin1"),
      ]),
    });

    const annotObjNum = nextObjNum++;
    objectsToWrite.push({
      objNum: annotObjNum,
      rawBody: Buffer.from(
        `<< /Type /Annot /Subtype /Stamp /Rect [${llx.toFixed(2)} ${lly.toFixed(2)} ${urx.toFixed(2)} ${ury.toFixed(2)}] ` +
          `/F 4 /P ${pageObjNum} 0 R /AP << /N ${apObjNum} 0 R >> >>`,
        "latin1"
      ),
    });

    const refs = pageAnnotRefs.get(pageObjNum) ?? [];
    refs.push(`${annotObjNum} 0 R`);
    pageAnnotRefs.set(pageObjNum, refs);
  }

  const scanned = { bytes: 0 };
  for (const [pageObjNum, refs] of pageAnnotRefs.entries()) {
    addAnnotRefsToPage(text, state, pageObjNum, refs, objectsToWrite, scanned);
  }

  return buildIncrementalPdfAppend(existingPdf, state, nextObjNum, objectsToWrite);
}
