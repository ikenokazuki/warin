import * as crypto from "node:crypto";
import { deflateSync } from "node:zlib";
import * as UPNGNamespace from "@pdf-lib/upng";

const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ??
  UPNGNamespace) as typeof UPNGNamespace;

const BYTE_RANGE_PLACEHOLDER = "/ByteRange [0 ********** ********** **********]";

export interface PdfAppendSignatureOptions {
  fieldName: string;
  reason: string;
  location: string;
  contactInfo: string;
  signerName: string;
  signingTime: Date;
  widgetRect?: [number, number, number, number];
  signatureBytesMax?: number;
}

function formatPdfDate(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return (
    `D:${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}` +
    `${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`
  );
}

function encodePdfStringLiteral(s: string): string {
  if ([...s].some((ch) => ch.charCodeAt(0) > 127)) {
    const buf = Buffer.alloc(2 + s.length * 2);
    buf[0] = 0xfe;
    buf[1] = 0xff;
    for (let i = 0; i < s.length; i++) {
      buf.writeUInt16BE(s.charCodeAt(i), 2 + i * 2);
    }
    return `<${buf.toString("hex").toUpperCase()}>`;
  }
  const escaped = s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
  return `(${escaped})`;
}

interface XrefState {
  startXrefOffset: number;
  size: number;
  rootRef: string;
  objects: Map<number, number>;
}

function findMatchingDictEnd(str: string, startIdx: number): number {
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

function readIndirectObjectDict(text: string, offset: number): { objNum: number; dict: string } {
  const slice = text.slice(offset);
  const hm = slice.match(/^(\d+)\s+\d+\s+obj\b/);
  if (!hm || !hm[1]) throw new Error(`Invalid object at offset ${offset}`);
  const dictStart = slice.indexOf("<<");
  const dictEnd = findMatchingDictEnd(slice, dictStart);
  return {
    objNum: Number(hm[1]),
    dict: slice.slice(dictStart, dictEnd + 2),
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
  let cursor: number | null = latestStartXref;
  const visited = new Set<number>();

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
    const dictEnd = findMatchingDictEnd(trailerSection, dictStart);
    const trailerDict = trailerSection.slice(dictStart, dictEnd + 2);

    if (latestSize === 0) {
      const sm = trailerDict.match(/\/Size\s+(\d+)/);
      if (!sm || !sm[1]) throw new Error("trailer /Size missing");
      latestSize = Number(sm[1]);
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
    objects,
  };
}

function getPageObjectNumbers(
  text: string,
  objects: Map<number, number>,
  rootObjNum: number
): number[] {
  const catalog = readIndirectObjectDict(text, objects.get(rootObjNum)!);
  const pagesMatch = catalog.dict.match(/\/Pages\s+(\d+)\s+\d+\s+R/);
  if (!pagesMatch || !pagesMatch[1]) throw new Error("/Pages ref not found in Catalog");
  const result: number[] = [];

  const visit = (nodeNum: number, depth: number) => {
    if (depth > 16) throw new Error("Page tree too deep");
    const offset = objects.get(nodeNum);
    if (offset === undefined) throw new Error(`Missing PDF object ${nodeNum}`);
    const node = readIndirectObjectDict(text, offset);
    if (/\/Type\s*\/Page\b/.test(node.dict) && !/\/Type\s*\/Pages\b/.test(node.dict)) {
      result.push(nodeNum);
      return;
    }
    const kidsMatch = node.dict.match(/\/Kids\s*\[([^\]]*)\]/);
    if (!kidsMatch || !kidsMatch[1]) throw new Error("/Kids not found in Pages node");
    for (const m of kidsMatch[1].matchAll(/(\d+)\s+\d+\s+R/g)) {
      visit(Number(m[1]), depth + 1);
    }
  };

  visit(Number(pagesMatch[1]), 0);
  return result;
}

function getFirstPageObjectNumber(
  text: string,
  objects: Map<number, number>,
  rootObjNum: number
): number {
  const pages = getPageObjectNumbers(text, objects, rootObjNum);
  if (!pages[0]) throw new Error("No pages found in PDF");
  return pages[0];
}

function upsertArrayEntryInDict(dict: string, key: string, refToAdd: string): string {
  const keyRegex = new RegExp(`(\\/${key}\\s*\\[)([^\\]]*)(\\])`);
  const match = dict.match(keyRegex);
  if (match) {
    const inner = match[2]!.trim();
    const updated = inner ? `${inner} ${refToAdd}` : refToAdd;
    return dict.replace(keyRegex, `$1 ${updated} $3`);
  }
  return dict.slice(0, -2) + ` /${key} [ ${refToAdd} ] >>`;
}

function parseRefNum(refStr: string): number {
  const m = refStr.match(/^(\d+)\s+\d+\s+R$/);
  if (!m || !m[1]) throw new Error(`Invalid ref: ${refStr}`);
  return Number(m[1]);
}

function buildIncrementalPdfAppend(
  existingPdf: Buffer,
  state: XrefState,
  nextSize: number,
  objectsToWrite: Array<{ objNum: number; rawBody: Buffer }>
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
    `<< /Size ${nextSize} /Root ${state.rootRef} /Prev ${state.startXrefOffset} >>\n` +
    `startxref\n` +
    `${xrefOffset}\n` +
    `%%EOF\n`;

  chunks.push(Buffer.from(trailer, "latin1"));
  return Buffer.concat(chunks);
}

export interface IncrementalVisualStamp {
  pageIndex: number;
  rect: [number, number, number, number];
  pngBytes: Buffer;
}

/**
 * Appends visual stamp annotations (with FlateDecode RGB + optional SMask alpha) as a PDF Incremental Update,
 * preserving all prior bytes and existing cryptographic signatures untouched.
 */
export function appendVisualStampsIncremental(
  existingPdf: Buffer,
  stamps: IncrementalVisualStamp[]
): Buffer {
  if (stamps.length === 0) return existingPdf;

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

    const rgbZ = deflateSync(rgb);
    const alphaZ = hasTransparency ? deflateSync(alpha) : null;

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

  for (const [pageObjNum, refs] of pageAnnotRefs.entries()) {
    const pageObj = readIndirectObjectDict(text, state.objects.get(pageObjNum)!);
    const indirectAnnotsMatch = pageObj.dict.match(/\/Annots\s+(\d+)\s+\d+\s+R/);
    if (indirectAnnotsMatch && indirectAnnotsMatch[1]) {
      const annotsObjNum = Number(indirectAnnotsMatch[1]);
      const annotsSlice = text.slice(state.objects.get(annotsObjNum)!);
      const arrStart = annotsSlice.indexOf("[");
      const arrEnd = annotsSlice.indexOf("]", arrStart);
      const inner = annotsSlice.slice(arrStart + 1, arrEnd).trim();
      objectsToWrite.push({
        objNum: annotsObjNum,
        rawBody: Buffer.from(
          `[ ${inner ? `${inner} ` : ""}${refs.join(" ")} ]`,
          "latin1"
        ),
      });
    } else {
      const updatedPageDict = upsertArrayEntryInDict(pageObj.dict, "Annots", refs.join(" "));
      objectsToWrite.push({
        objNum: pageObjNum,
        rawBody: Buffer.from(updatedPageDict, "latin1"),
      });
    }
  }

  return buildIncrementalPdfAppend(existingPdf, state, nextObjNum, objectsToWrite);
}

/**
 * Appends a signature dictionary + widget placeholder as a clean PDF Incremental Update,
 * leaving every byte of the preceding PDF untouched.
 */
export function appendSignaturePlaceholderIncremental(
  existingPdf: Buffer,
  opts: PdfAppendSignatureOptions
): Buffer {
  const state = parsePdfXrefChain(existingPdf);
  const text = existingPdf.toString("latin1");
  const rootObjNum = parseRefNum(state.rootRef);
  const catalog = readIndirectObjectDict(text, state.objects.get(rootObjNum)!);
  const pageObjNum = getFirstPageObjectNumber(text, state.objects, rootObjNum);
  const pageObj = readIndirectObjectDict(text, state.objects.get(pageObjNum)!);

  const sigObjNum = state.size;
  const widgetObjNum = state.size + 1;
  const apObjNum = state.size + 2;
  let nextSize = state.size + 3;

  const acroFormRefMatch = catalog.dict.match(/\/AcroForm\s+(\d+)\s+\d+\s+R/);
  const sigHexLen = (opts.signatureBytesMax ?? 8192) * 2;
  const rect = opts.widgetRect ?? [0, 0, 0, 0];

  const sigDictBody =
    `<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached ` +
    `${BYTE_RANGE_PLACEHOLDER} ` +
    `/Contents <${"0".repeat(sigHexLen)}> ` +
    `/Reason ${encodePdfStringLiteral(opts.reason)} ` +
    `/Location ${encodePdfStringLiteral(opts.location)} ` +
    `/ContactInfo ${encodePdfStringLiteral(opts.contactInfo)} ` +
    `/Name ${encodePdfStringLiteral(opts.signerName)} ` +
    `/M (${formatPdfDate(opts.signingTime)}) >>`;

  const widgetDictBody =
    `<< /Type /Annot /Subtype /Widget /FT /Sig ` +
    `/Rect [${rect.join(" ")}] ` +
    `/V ${sigObjNum} 0 R ` +
    `/T ${encodePdfStringLiteral(opts.fieldName)} ` +
    `/F 4 /P ${pageObjNum} 0 R ` +
    `/AP << /N ${apObjNum} 0 R >> >>`;

  const apObjBody =
    `<< /Type /XObject /Subtype /Form /BBox [${rect.join(" ")}] /Resources << >> /Length 0 >>\nstream\n\nendstream`;

  const extraObjects: Array<{ objNum: number; body: string }> = [];
  const indirectAnnotsMatch = pageObj.dict.match(/\/Annots\s+(\d+)\s+\d+\s+R/);
  if (indirectAnnotsMatch && indirectAnnotsMatch[1]) {
    const annotsObjNum = Number(indirectAnnotsMatch[1]);
    const annotsSlice = text.slice(state.objects.get(annotsObjNum)!);
    const arrStart = annotsSlice.indexOf("[");
    const arrEnd = annotsSlice.indexOf("]", arrStart);
    const inner = annotsSlice.slice(arrStart + 1, arrEnd).trim();
    extraObjects.push({
      objNum: annotsObjNum,
      body: `[ ${inner} ${widgetObjNum} 0 R ]`,
    });
  } else {
    const updatedPageDict = upsertArrayEntryInDict(pageObj.dict, "Annots", `${widgetObjNum} 0 R`);
    extraObjects.push({ objNum: pageObjNum, body: updatedPageDict });
  }

  if (acroFormRefMatch && acroFormRefMatch[1]) {
    const acroNum = Number(acroFormRefMatch[1]);
    const acroObj = readIndirectObjectDict(text, state.objects.get(acroNum)!);
    let updatedAcro = upsertArrayEntryInDict(acroObj.dict, "Fields", `${widgetObjNum} 0 R`);
    if (/\/SigFlags\s+\d+/.test(updatedAcro)) {
      updatedAcro = updatedAcro.replace(/\/SigFlags\s+\d+/, "/SigFlags 3");
    } else {
      updatedAcro = updatedAcro.slice(0, -2) + " /SigFlags 3 >>";
    }
    extraObjects.push({ objNum: acroNum, body: updatedAcro });
  } else {
    const newAcroNum = nextSize++;
    const updatedCatalog = catalog.dict.slice(0, -2) + ` /AcroForm ${newAcroNum} 0 R >>`;
    extraObjects.push({ objNum: rootObjNum, body: updatedCatalog });
    extraObjects.push({
      objNum: newAcroNum,
      body: `<< /Fields [ ${widgetObjNum} 0 R ] /SigFlags 3 >>`,
    });
  }

  const objectsToWrite = [
    { objNum: sigObjNum, rawBody: Buffer.from(sigDictBody, "latin1") },
    { objNum: widgetObjNum, rawBody: Buffer.from(widgetDictBody, "latin1") },
    { objNum: apObjNum, rawBody: Buffer.from(apObjBody, "latin1") },
    ...extraObjects.map((o) => ({ objNum: o.objNum, rawBody: Buffer.from(o.body, "latin1") })),
  ];

  return buildIncrementalPdfAppend(existingPdf, state, nextSize, objectsToWrite);
}

/**
 * Patches the active ByteRange placeholder and writes CMS DER hex into /Contents.
 * Supports injecting a cached CMS DER directly (for deterministic idempotent retry).
 */
export async function applyCmsToActivePlaceholder(
  pdfWithPlaceholder: Buffer,
  buildOrProvideCmsDer: (dataToSign: Uint8Array) => Promise<Uint8Array>
): Promise<{
  signedPdf: Buffer;
  byteRange: [number, number, number, number];
  cmsDer: Uint8Array;
}> {
  const text = pdfWithPlaceholder.toString("latin1");
  const placeholderRegex = /\/ByteRange\s*\[\s*0\s+\/?\*+\s+\/?\*+\s+\/?\*+\s*\]/g;
  const matches = [...text.matchAll(placeholderRegex)];
  if (matches.length === 0) throw new Error("Active ByteRange placeholder not found");
  if (matches.length > 1) throw new Error("Multiple unpatched ByteRange placeholders found");

  const match = matches[0]!;
  const placeholderPos = match.index!;
  const placeholderStr = match[0]!;
  const placeholderEnd = placeholderPos + placeholderStr.length;
  const contentsTagPos = pdfWithPlaceholder.indexOf(Buffer.from("/Contents", "latin1"), placeholderEnd);
  if (contentsTagPos === -1) throw new Error("/Contents not found after ByteRange");

  const hexStart = pdfWithPlaceholder.indexOf(0x3c, contentsTagPos);
  const hexEnd = pdfWithPlaceholder.indexOf(0x3e, hexStart);
  if (hexStart === -1 || hexEnd === -1) throw new Error("/Contents hex brackets not found");

  const contentsEnd = hexEnd + 1;
  const hexCapacity = hexEnd - hexStart - 1;

  const byteRange: [number, number, number, number] = [
    0,
    hexStart,
    contentsEnd,
    pdfWithPlaceholder.length - contentsEnd,
  ];

  const actualByteRangeStr = `/ByteRange [${byteRange.join(" ")}]`;
  if (actualByteRangeStr.length > placeholderStr.length) {
    throw new Error("ByteRange string exceeds placeholder width");
  }
  const paddedByteRange =
    actualByteRangeStr + " ".repeat(placeholderStr.length - actualByteRangeStr.length);

  const workPdf = Buffer.from(pdfWithPlaceholder);
  Buffer.from(paddedByteRange, "latin1").copy(workPdf, placeholderPos);

  const dataToSign = Buffer.concat([
    workPdf.subarray(byteRange[0], byteRange[0] + byteRange[1]),
    workPdf.subarray(byteRange[2], byteRange[2] + byteRange[3]),
  ]);

  const cmsDer = await buildOrProvideCmsDer(new Uint8Array(dataToSign));
  const cmsHex = Buffer.from(cmsDer).toString("hex");
  if (cmsHex.length > hexCapacity) {
    throw new Error(`CMS DER hex (${cmsHex.length}) exceeds /Contents capacity (${hexCapacity})`);
  }

  const paddedHex = cmsHex + "0".repeat(hexCapacity - cmsHex.length);
  Buffer.from(paddedHex, "latin1").copy(workPdf, hexStart + 1);

  return { signedPdf: workPdf, byteRange, cmsDer };
}

export interface InspectedPdfSignature {
  byteRange: [number, number, number, number];
  cmsDer: Buffer;
  signedDataBytes: Buffer;
  signedDataSha256: string;
}

export function inspectPdfByteRanges(pdf: Buffer): InspectedPdfSignature[] {
  const text = pdf.toString("latin1");
  const results: InspectedPdfSignature[] = [];
  const regex = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    const br: [number, number, number, number] = [
      Number(m[1]),
      Number(m[2]),
      Number(m[3]),
      Number(m[4]),
    ];
    if (br[0] !== 0 || br[2] <= br[1] || br[2] + br[3] > pdf.length) {
      throw new Error(`Invalid ByteRange bounds: ${JSON.stringify(br)}`);
    }
    if (pdf[br[1]] !== 0x3c || pdf[br[2] - 1] !== 0x3e) {
      throw new Error("ByteRange gap does not align with <...> /Contents boundaries");
    }
    const hexSlice = text.slice(br[1] + 1, br[2] - 1);
    const cmsDer = Buffer.from(hexSlice, "hex");
    const signedDataBytes = Buffer.concat([
      pdf.subarray(br[0], br[0] + br[1]),
      pdf.subarray(br[2], br[2] + br[3]),
    ]);
    const signedDataSha256 = crypto.createHash("sha256").update(signedDataBytes).digest("hex");
    results.push({ byteRange: br, cmsDer, signedDataBytes, signedDataSha256 });
  }
  if (results.length > 0) {
    const last = results[results.length - 1]!;
    const coveredEnd = last.byteRange[2] + last.byteRange[3];
    if (coveredEnd !== pdf.length) {
      throw new Error(`Uncovered trailing bytes: coveredEnd=${coveredEnd}, len=${pdf.length}`);
    }
  }
  return results;
}
