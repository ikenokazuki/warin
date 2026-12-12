import * as crypto from "node:crypto";

const BYTE_RANGE_PLACEHOLDER = "/ByteRange [0 ********** ********** **********]";
const DEFAULT_SIG_HEX_LEN = 16384; // 8192 bytes CMS DER capacity

export interface ParsedByteRange {
  byteRange: [number, number, number, number];
  contentsOffset: number;
  contentsEnd: number;
}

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

function encodePdfLiteralAscii(s: string): string {
  // Use UTF-16BE hex string if non-ASCII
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

/**
 * Parses classic xref tables (following /Prev chain) from a PDF created with useObjectStreams: false.
 */
export function parsePdfXrefChain(pdf: Buffer): XrefState {
  const text = pdf.toString("latin1");
  const lastStartXrefIdx = text.lastIndexOf("startxref");
  if (lastStartXrefIdx === -1) {
    throw new Error("startxref not found");
  }
  const afterStartXref = text.slice(lastStartXrefIdx + "startxref".length).trim();
  const mOffset = afterStartXref.match(/^(\d+)/);
  if (!mOffset || !mOffset[1]) {
    throw new Error("Invalid startxref offset");
  }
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
      throw new Error(`Expected 'xref' at offset ${cursor} (found: ${section.slice(0, 20)})`);
    }
    const trailerIdx = section.indexOf("trailer");
    if (trailerIdx === -1) {
      throw new Error("trailer not found after xref");
    }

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
        // Newest xref wins -> only set if not already present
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

function getFirstPageObjectNumber(text: string, objects: Map<number, number>, rootObjNum: number): number {
  const catalog = readIndirectObjectDict(text, objects.get(rootObjNum)!);
  const pagesMatch = catalog.dict.match(/\/Pages\s+(\d+)\s+\d+\s+R/);
  if (!pagesMatch || !pagesMatch[1]) throw new Error("/Pages ref not found in Catalog");
  let currentNum = Number(pagesMatch[1]);

  for (let hop = 0; hop < 10; hop++) {
    const node = readIndirectObjectDict(text, objects.get(currentNum)!);
    if (/\/Type\s*\/Page\b/.test(node.dict) && !/\/Type\s*\/Pages\b/.test(node.dict)) {
      return currentNum;
    }
    const kidsMatch = node.dict.match(/\/Kids\s*\[\s*(\d+)\s+\d+\s+R/);
    if (!kidsMatch || !kidsMatch[1]) throw new Error("/Kids not found in Pages node");
    currentNum = Number(kidsMatch[1]);
  }
  throw new Error("Page tree too deep");
}

function upsertArrayEntryInDict(dict: string, key: string, refToAdd: string): string {
  const keyRegex = new RegExp(`(\\/${key}\\s*\\[)([^\\]]*)(\\])`);
  const match = dict.match(keyRegex);
  if (match) {
    const inner = match[2]!.trim();
    const updated = inner ? `${inner} ${refToAdd}` : refToAdd;
    return dict.replace(keyRegex, `$1 ${updated} $3`);
  }
  // Insert before closing >>
  return dict.slice(0, -2) + ` /${key} [ ${refToAdd} ] >>`;
}

function parseRefNum(refStr: string): number {
  const m = refStr.match(/^(\d+)\s+\d+\s+R$/);
  if (!m || !m[1]) throw new Error(`Invalid ref: ${refStr}`);
  return Number(m[1]);
}

/**
 * Appends a new signature placeholder as a clean PDF Incremental Update,
 * without altering a single byte of the preceding PDF.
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

  // Check if AcroForm exists
  const acroFormRefMatch = catalog.dict.match(/\/AcroForm\s+(\d+)\s+\d+\s+R/);
  const sigHexLen = (opts.signatureBytesMax ?? 8192) * 2;
  const rect = opts.widgetRect ?? [0, 0, 0, 0];

  const sigDictBody =
    `<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached ` +
    `${BYTE_RANGE_PLACEHOLDER} ` +
    `/Contents <${"0".repeat(sigHexLen)}> ` +
    `/Reason ${encodePdfLiteralAscii(opts.reason)} ` +
    `/Location ${encodePdfLiteralAscii(opts.location)} ` +
    `/ContactInfo ${encodePdfLiteralAscii(opts.contactInfo)} ` +
    `/Name ${encodePdfLiteralAscii(opts.signerName)} ` +
    `/M (${formatPdfDate(opts.signingTime)}) >>`;

  const widgetDictBody =
    `<< /Type /Annot /Subtype /Widget /FT /Sig ` +
    `/Rect [${rect.join(" ")}] ` +
    `/V ${sigObjNum} 0 R ` +
    `/T ${encodePdfLiteralAscii(opts.fieldName)} ` +
    `/F 4 /P ${pageObjNum} 0 R ` +
    `/AP << /N ${apObjNum} 0 R >> >>`;

  const apObjBody =
    `<< /Type /XObject /Subtype /Form /BBox [${rect.join(" ")}] /Resources << >> /Length 0 >>\nstream\n\nendstream`;

  // Update Page /Annots (handle indirect Annots array if present)
  let updatedPageDict = pageObj.dict;
  let extraObjects: Array<{ objNum: number; body: string }> = [];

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
    updatedPageDict = upsertArrayEntryInDict(pageObj.dict, "Annots", `${widgetObjNum} 0 R`);
    extraObjects.push({ objNum: pageObjNum, body: updatedPageDict });
  }

  // Update AcroForm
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

  const objectsToWrite: Array<{ objNum: number; body: string }> = [
    { objNum: sigObjNum, body: sigDictBody },
    { objNum: widgetObjNum, body: widgetDictBody },
    { objNum: apObjNum, body: apObjBody },
    ...extraObjects,
  ].sort((a, b) => a.objNum - b.objNum);

  const chunks: Buffer[] = [existingPdf];
  // Ensure existingPdf ends with newline before appending
  if (existingPdf[existingPdf.length - 1] !== 0x0a) {
    chunks.push(Buffer.from("\n"));
  }

  let currentOffset = chunks.reduce((acc, b) => acc + b.length, 0);
  const newOffsets = new Map<number, number>();

  for (const item of objectsToWrite) {
    newOffsets.set(item.objNum, currentOffset);
    const objBuf = Buffer.from(`${item.objNum} 0 obj\n${item.body}\nendobj\n`, "latin1");
    chunks.push(objBuf);
    currentOffset += objBuf.length;
  }

  // Build xref subsections grouped by consecutive object numbers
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
      const off = newOffsets.get(n)!;
      xrefLines.push(`${String(off).padStart(10, "0")} 00000 n `);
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

/**
 * Signs the *active* ByteRange placeholder in a PDF buffer using a custom CMS builder.
 */
export async function signActivePlaceholder(
  pdfWithPlaceholder: Buffer,
  buildCmsDer: (dataToSign: Uint8Array) => Promise<Uint8Array>
): Promise<{ signedPdf: Buffer; byteRange: [number, number, number, number] }> {
  const text = pdfWithPlaceholder.toString("latin1");
  const placeholderRegex = /\/ByteRange\s*\[\s*0\s+\/?\*+\s+\/?\*+\s+\/?\*+\s*\]/g;
  const matches = [...text.matchAll(placeholderRegex)];
  if (matches.length === 0) {
    throw new Error("Active ByteRange placeholder not found");
  }
  if (matches.length > 1) {
    throw new Error("Multiple unpatched ByteRange placeholders found");
  }
  const match = matches[0]!;
  const placeholderPos = match.index!;
  const placeholderStr = match[0]!;
  const placeholderEnd = placeholderPos + placeholderStr.length;
  const contentsTagPos = pdfWithPlaceholder.indexOf(Buffer.from("/Contents", "latin1"), placeholderEnd);
  if (contentsTagPos === -1) throw new Error("/Contents not found after ByteRange");

  const hexStart = pdfWithPlaceholder.indexOf(0x3c /* '<' */, contentsTagPos);
  const hexEnd = pdfWithPlaceholder.indexOf(0x3e /* '>' */, hexStart);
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

  // Extract exact bytes covered by ByteRange
  const dataToSign = Buffer.concat([
    workPdf.subarray(byteRange[0], byteRange[0] + byteRange[1]),
    workPdf.subarray(byteRange[2], byteRange[2] + byteRange[3]),
  ]);

  const cmsDer = await buildCmsDer(new Uint8Array(dataToSign));
  const cmsHex = Buffer.from(cmsDer).toString("hex");
  if (cmsHex.length > hexCapacity) {
    throw new Error(`CMS DER hex (${cmsHex.length}) exceeds /Contents capacity (${hexCapacity})`);
  }

  const paddedHex = cmsHex + "0".repeat(hexCapacity - cmsHex.length);
  Buffer.from(paddedHex, "latin1").copy(workPdf, hexStart + 1);

  return { signedPdf: workPdf, byteRange };
}

/**
 * Extracts all /ByteRange and /Contents entries from a PDF and verifies:
 * 1) No uncovered bytes after the final ByteRange (except optional trailing newline/empty check; strictly 0 uncovered bytes for last sig!)
 * 2) ByteRange[0] === 0 and ByteRange[1] + contentsBracketLen === ByteRange[2]
 */
export function inspectPdfByteRanges(pdf: Buffer): Array<{
  byteRange: [number, number, number, number];
  cmsDer: Buffer;
  signedDataBytes: Buffer;
  sha256: string;
}> {
  const text = pdf.toString("latin1");
  const results: Array<{
    byteRange: [number, number, number, number];
    cmsDer: Buffer;
    signedDataBytes: Buffer;
    sha256: string;
  }> = [];

  const regex = /\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g;
  let m: RegExpExecArray | null;
  while ((m = regex.exec(text)) !== null) {
    const br: [number, number, number, number] = [
      Number(m[1]),
      Number(m[2]),
      Number(m[3]),
      Number(m[4]),
    ];
    if (br[0] !== 0) {
      throw new Error(`ByteRange[0] must be 0, got ${br[0]}`);
    }
    if (br[2] <= br[1] || br[2] + br[3] > pdf.length) {
      throw new Error(`Invalid ByteRange bounds: ${JSON.stringify(br)} vs len ${pdf.length}`);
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
    const sha256 = crypto.createHash("sha256").update(signedDataBytes).digest("hex");
    results.push({ byteRange: br, cmsDer, signedDataBytes, sha256 });
  }

  if (results.length > 0) {
    const last = results[results.length - 1]!;
    const coveredEnd = last.byteRange[2] + last.byteRange[3];
    if (coveredEnd !== pdf.length) {
      throw new Error(
        `Uncovered trailing bytes detected: coveredEnd=${coveredEnd}, pdf.length=${pdf.length}`
      );
    }
  }
  return results;
}

export { DEFAULT_SIG_HEX_LEN };
