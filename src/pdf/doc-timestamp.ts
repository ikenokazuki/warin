import { createHash } from "node:crypto";
import {
  buildIncrementalPdfAppend,
  addAnnotRefsToPage,
  findMatchingDictEnd,
  getPageObjectNumbers,
  parsePdfXrefChain,
  parseRefNum,
  readIndirectObjectDict,
} from "./incremental.ts";
import type { ValidationData } from "../evidence/revocation.ts";

/** Bytes reserved for the TimeStampToken in /Contents (32,768 hex characters). */
export const DOC_TIMESTAMP_RESERVED_BYTES = 16384;

type ObjectToWrite = { objNum: number; rawBody: Buffer };
const latin1 = (s: string) => Buffer.from(s, "latin1");
const pad10 = (n: number) => String(n).padStart(10, "0");

/** Value text of /Key in a dict string: a ref, a direct dict or a direct array; null if absent. */
function readValue(dict: string, key: string): string | null {
  const m = dict.match(new RegExp(`\\/${key}(?![A-Za-z0-9])\\s*`));
  if (!m) return null;
  const start = m.index! + m[0].length;
  const rest = dict.slice(start);
  if (rest.startsWith("<<")) return rest.slice(0, findMatchingDictEnd(rest, 0) + 2);
  if (rest.startsWith("[")) return rest.slice(0, rest.indexOf("]") + 1);
  return rest.match(/^\d+\s+\d+\s+R/)?.[0] ?? rest.match(/^[^\s\/<>\[\]()]+/)?.[0] ?? null;
}

/** Replaces /Key's value (a ref, direct dict or array) or appends the key. */
function setValue(dict: string, key: string, value: string): string {
  const old = readValue(dict, key);
  if (old === null) return `${dict.slice(0, -2)} /${key} ${value} >>`;
  const m = dict.match(new RegExp(`\\/${key}(?![A-Za-z0-9])\\s*`))!;
  const start = m.index! + m[0].length;
  return dict.slice(0, start) + value + dict.slice(start + old.length);
}

// Bounded quantifiers throughout: these read untrusted PDFs, and an unbounded run would make the scan quadratic.
function refsIn(s: string): string[] {
  return s.match(/\b\d{1,10}\s{1,32}\d{1,5}\s{1,32}R/g)?.map((r) => r.replace(/\s+/g, " ")) ?? [];
}

/** The text between the first "[" at or after `at` and the next "]", found with indexOf (linear on any input). */
function arrayBodyAt(text: string, at: number): string {
  const open = text.indexOf("[", at);
  const close = open === -1 ? -1 : text.indexOf("]", open);
  if (close === -1) throw new Error(`ARRAY_UNREADABLE at ${at}`);
  return text.slice(open + 1, close);
}

/** The catalog (with its object number) and the loaded xref state of the latest revision. */
function open(pdf: Uint8Array) {
  const buf = Buffer.from(pdf.buffer, pdf.byteOffset, pdf.byteLength);
  const state = parsePdfXrefChain(buf);
  const text = buf.toString("latin1");
  const rootNum = parseRefNum(state.rootRef);
  const catalog = readIndirectObjectDict(text, state.objects.get(rootNum)!).dict;
  const obj = (n: number) => readIndirectObjectDict(text, state.objects.get(n)!).dict;
  return { buf, state, text, rootNum, catalog, obj };
}

export async function appendDocTimestamp(
  pdf: Uint8Array,
  stamp: (messageImprint: Uint8Array) => Promise<Uint8Array>
): Promise<Uint8Array> {
  const { buf, state, text, rootNum, catalog, obj } = open(pdf);
  const pageObjNums = getPageObjectNumbers(text, state.objects, rootNum);
  const pageNum = pageObjNums[0];
  if (pageNum === undefined) throw new Error("INVALID_PAGE_INDEX: 0");

  let next = state.size;
  const sigNum = next++;
  const fieldNum = next++;
  const toWrite: ObjectToWrite[] = [];

  // Fixed-width ByteRange and zero-filled /Contents are patched after the layout is known.
  toWrite.push({
    objNum: sigNum,
    rawBody: latin1(
      `<< /Type /DocTimeStamp /Filter /Adobe.PPKLite /SubFilter /ETSI.RFC3161 ` +
        `/ByteRange [0 ${pad10(0)} ${pad10(0)} ${pad10(0)}] /Contents <${"0".repeat(DOC_TIMESTAMP_RESERVED_BYTES * 2)}> >>`
    ),
  });
  toWrite.push({
    objNum: fieldNum,
    rawBody: latin1(
      `<< /Type /Annot /Subtype /Widget /FT /Sig /T (DocTimeStamp${sigNum}) /Rect [0 0 0 0] /F 132 ` +
        `/P ${pageNum} 0 R /V ${sigNum} 0 R >>`
    ),
  });
  addAnnotRefsToPage(text, state, pageNum, [`${fieldNum} 0 R`], toWrite);

  // AcroForm: keep the existing fields, add ours, set SigFlags 3.
  const fieldRef = `${fieldNum} 0 R`;
  const acro = readValue(catalog, "AcroForm");
  const addField = (form: string): string => {
    const fields = readValue(form, "Fields");
    let f = form;
    if (fields && /^\d+\s+\d+\s+R$/.test(fields)) {
      const n = parseRefNum(fields);
      const inner = arrayBodyAt(text, state.objects.get(n)!).trim();
      toWrite.push({ objNum: n, rawBody: latin1(`[ ${inner} ${fieldRef} ]`) });
    } else {
      const inner = fields ? fields.slice(1, -1).trim() : "";
      f = setValue(f, "Fields", `[ ${inner ? `${inner} ` : ""}${fieldRef} ]`);
    }
    return setValue(f, "SigFlags", "3");
  };
  let newCatalog = catalog;
  if (acro && /^\d+\s+\d+\s+R$/.test(acro)) {
    const n = parseRefNum(acro);
    toWrite.push({ objNum: n, rawBody: latin1(addField(obj(n))) });
  } else {
    newCatalog = setValue(catalog, "AcroForm", addField(acro ?? "<< >>"));
  }
  toWrite.push({ objNum: rootNum, rawBody: latin1(newCatalog) });

  const out = buildIncrementalPdfAppend(buf, state, next, toWrite, state.trailerExtra);

  // Locate the placeholder in the appended part and patch ByteRange.
  const outText = out.toString("latin1");
  const sigAt = outText.indexOf("/Type /DocTimeStamp", buf.length);
  const brAt = outText.indexOf("/ByteRange [", sigAt);
  const hexStart = outText.indexOf("/Contents <", brAt) + "/Contents ".length; // at "<"
  const hexEnd = hexStart + 1 + DOC_TIMESTAMP_RESERVED_BYTES * 2; // at ">"
  const range = [0, hexStart, hexEnd + 1, out.length - hexEnd - 1] as const;
  const br = `/ByteRange [0 ${pad10(range[1])} ${pad10(range[2])} ${pad10(range[3])}]`;
  out.write(br, brAt, "latin1"); // same width as the placeholder

  const imprint = createHash("sha256").update(out.subarray(0, range[1])).update(out.subarray(range[2])).digest();
  const token = await stamp(new Uint8Array(imprint));
  if (token.length > DOC_TIMESTAMP_RESERVED_BYTES) throw new Error("DOC_TIMESTAMP_TOO_LARGE");
  out.write(Buffer.from(token).toString("hex"), hexStart + 1, "latin1");
  return new Uint8Array(out);
}

type DssKey = "Certs" | "OCSPs" | "CRLs";

/** The stream refs under /Certs, /OCSPs or /CRLs of the latest /DSS (direct or indirect arrays). */
function dssRefs(opened: ReturnType<typeof open>): (key: DssKey) => string[] {
  const { text, state, catalog, obj } = opened;
  const value = readValue(catalog, "DSS");
  const dss = value ? (/^\d+\s+\d+\s+R$/.test(value) ? obj(parseRefNum(value)) : value) : "";
  return (key) => {
    const v = readValue(dss, key);
    if (!v) return [];
    if (/^\d+\s+\d+\s+R$/.test(v)) return refsIn(arrayBodyAt(text, state.objects.get(parseRefNum(v))!));
    return refsIn(v);
  };
}

export function appendDss(pdf: Uint8Array, vd: Pick<ValidationData, "certs" | "ocsps" | "crls">): Uint8Array {
  const opened = open(pdf);
  const { buf, state, rootNum, catalog } = opened;
  let next = state.size;
  const toWrite: ObjectToWrite[] = [];

  // Existing /DSS: carry its stream refs over so earlier validation data stays referenced.
  const prevRefs = dssRefs(opened);

  const streams = (items: Uint8Array[]): string[] =>
    items.map((der) => {
      const n = next++;
      toWrite.push({
        objNum: n,
        rawBody: Buffer.concat([latin1(`<< /Length ${der.length} >>\nstream\n`), der, latin1("\nendstream")]),
      });
      return `${n} 0 R`;
    });
  const certs = [...prevRefs("Certs"), ...streams(vd.certs)];
  const ocsps = [...prevRefs("OCSPs"), ...streams(vd.ocsps)];
  const crls = [...prevRefs("CRLs"), ...streams(vd.crls)];

  const dssNum = next++;
  const arr = (k: string, r: string[]) => (r.length ? ` /${k} [ ${r.join(" ")} ]` : "");
  toWrite.push({
    objNum: dssNum,
    rawBody: latin1(`<< /Type /DSS${arr("Certs", certs)}${arr("OCSPs", ocsps)}${arr("CRLs", crls)} >>`),
  });
  toWrite.push({ objNum: rootNum, rawBody: latin1(setValue(catalog, "DSS", `${dssNum} 0 R`)) });
  return new Uint8Array(buildIncrementalPdfAppend(buf, state, next, toWrite, state.trailerExtra));
}

/**
 * The streams the latest /DSS of `pdf` lists beyond those of `stamped`'s, read exactly as appendDss writes them. Only
 * these are read (earlier ones may come from another writer), and never more bytes in all than `pdf` holds.
 */
function readAddedDss(pdf: Uint8Array, stamped: Uint8Array): Pick<ValidationData, "certs" | "ocsps" | "crls"> {
  const opened = open(pdf);
  const { buf, text, state } = opened;
  const after = dssRefs(opened);
  const before = dssRefs(open(stamped));
  const header = /(\d{1,10}) 0 obj\n<< \/Length (\d{1,10}) >>\nstream\n/y;
  let total = 0;
  const streamOf = (ref: string): Uint8Array => {
    const at = state.objects.get(parseRefNum(ref));
    if (at === undefined) throw new Error(`DSS_STREAM_MISSING: ${ref}`);
    header.lastIndex = at;
    const m = header.exec(text);
    if (!m || Number(m[1]) !== parseRefNum(ref)) throw new Error(`DSS_STREAM_UNREADABLE: ${ref}`);
    const start = at + m[0].length;
    const length = Number(m[2]);
    total += length;
    if (start + length > buf.length) throw new Error(`DSS_STREAM_UNREADABLE: ${ref}`);
    if (total > buf.length) throw new Error("DSS_STREAMS_EXCEED_PDF");
    return new Uint8Array(buf.subarray(start, start + length));
  };
  const added = (key: DssKey) => after(key).slice(before(key).length).map(streamOf);
  return { certs: added("Certs"), ocsps: added("OCSPs"), crls: added("CRLs") };
}

/**
 * What `pdf` must be, byte for byte, if it is `rendered` as sealed: unchanged when it has no document timestamp, else
 * `rendered` + the one document timestamp it carries + the DSS it carries, written as stampPdf writes them.
 * More than one document timestamp throws: the sealed version 0 carries at most one.
 */
export async function rebuildTimestampedPdf(rendered: Uint8Array, pdf: Uint8Array): Promise<Uint8Array> {
  if (listDocTimestamps(pdf).length > 1) throw new Error("MORE_THAN_ONE_DOC_TIMESTAMP");
  return rebuildTimestampSteps(rendered, pdf);
}

/** Most appended timestamp steps a later PDF is rebuilt for: renewals come about yearly at most, so this covers decades. */
export const MAX_TIMESTAMP_STEPS = 100;

/**
 * What `pdf` must be, byte for byte, if it is `base` plus timestamp steps only: `base` + one (document timestamp + DSS)
 * step per document timestamp `pdf` carries beyond `base`'s, each written as stampPdf writes it, with that step's
 * token and the DSS streams that step added. Throws if `pdf` is unreadable as such. Stops at the first rebuilt part that
 * `pdf` does not start with (the result then differs from `pdf`), so a crafted PDF cannot make it grow without bound.
 */
export async function rebuildTimestampSteps(base: Uint8Array, pdf: Uint8Array): Promise<Uint8Array> {
  const added = listDocTimestamps(pdf).slice(listDocTimestamps(base).length);
  const pdfStartsWith = (b: Uint8Array) => b.length <= pdf.length && Buffer.from(b.buffer, b.byteOffset, b.length).equals(pdf.subarray(0, b.length));
  let cur = base;
  for (const [i, ts] of added.entries()) {
    const stamped = await appendDocTimestamp(cur, async () => ts.tokenDer);
    if (!pdfStartsWith(stamped)) return stamped;
    // This step's DSS is the one the next document timestamp's revision still points to (or the last one).
    const next = added[i + 1];
    cur = appendDss(stamped, readAddedDss(next ? pdf.subarray(0, next.byteRange[2] + next.byteRange[3]) : pdf, stamped));
    if (!pdfStartsWith(cur)) return cur;
  }
  return cur;
}

export interface DocTimestampEntry {
  byteRange: [number, number, number, number];
  tokenDer: Uint8Array;
}

const DOC_TIMESTAMP_ENTRY =
  /\/Type\s{0,32}\/DocTimeStamp[^>]{0,128}?\/ByteRange\s{0,32}\[\s{0,32}(\d{1,10})\s{1,32}(\d{1,10})\s{1,32}(\d{1,10})\s{1,32}(\d{1,10})\s{0,32}\]/y;
/** The most characters a DOC_TIMESTAMP_ENTRY match spans. */
const ENTRY_MAX_CHARS = 5 + 32 + 13 + 128 + 10 + 32 + 1 + 32 + 4 * 10 + 3 * 32 + 32 + 1;
const DOC_TIMESTAMP_WORD = Buffer.from("/DocTimeStamp", "latin1");
const TYPE_WORD = Buffer.from("/Type", "latin1");
/** The bytes \s matches in latin1 text. */
const isRegexSpace = (b: number | undefined) => b !== undefined && ((b >= 0x09 && b <= 0x0d) || b === 0x20 || b === 0xa0);

/**
 * The matches of DOC_TIMESTAMP_ENTRY that a global scan of the whole PDF as latin1 text gives, in order and not
 * overlapping, without copying the PDF into one string (it can be as large as the inflation cap): each "/DocTimeStamp"
 * has one possible start, the "/Type" just before its run of spaces, and only the text from there is read.
 */
function* docTimestampMatches(buf: Buffer): Generator<RegExpExecArray> {
  let from = 0; // a match starts at or after the end of the previous one
  for (let at = buf.indexOf(DOC_TIMESTAMP_WORD); at !== -1; at = buf.indexOf(DOC_TIMESTAMP_WORD, at + 1)) {
    let typeEnd = at;
    while (at - typeEnd <= 32 && isRegexSpace(buf[typeEnd - 1])) typeEnd--;
    const start = typeEnd - TYPE_WORD.length;
    if (at - typeEnd > 32 || start < from || !buf.subarray(start, typeEnd).equals(TYPE_WORD)) continue;
    DOC_TIMESTAMP_ENTRY.lastIndex = 0;
    const m = DOC_TIMESTAMP_ENTRY.exec(buf.toString("latin1", start, Math.min(buf.length, start + ENTRY_MAX_CHARS)));
    if (!m) continue;
    from = start + m[0].length;
    yield m;
  }
}

/**
 * Document timestamps in the order they were written. Linear on any input: the pattern's gaps are bounded (appendDocTimestamp
 * writes about 50 characters between /DocTimeStamp and /ByteRange), a /Contents larger than the reservation is skipped, and
 * each /Contents must lie after the previous one's, so no byte is decoded twice.
 */
export function listDocTimestamps(pdf: Uint8Array): DocTimestampEntry[] {
  const buf = Buffer.from(pdf.buffer, pdf.byteOffset, pdf.byteLength);
  const out: DocTimestampEntry[] = [];
  let lastEnd = 0;
  for (const m of docTimestampMatches(buf)) {
    const br = [m[1], m[2], m[3], m[4]].map(Number) as [number, number, number, number];
    const [a, b, c, d] = br;
    if (a !== 0 || b < 1 || c <= b + 1 || c + d > buf.length || buf[b] !== 0x3c || buf[c - 1] !== 0x3e) continue;
    if (c - b - 2 > 2 * DOC_TIMESTAMP_RESERVED_BYTES || b < lastEnd) continue;
    lastEnd = c;
    const der = Buffer.from(buf.toString("latin1", b + 1, c - 1), "hex");
    // The token is padded with zeros: cut at the end of the first DER element.
    let len = der[1] ?? 0;
    let hdr = 2;
    if (len & 0x80) {
      const n = len & 0x7f;
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + (der[2 + i] ?? 0);
      hdr = 2 + n;
    }
    out.push({ byteRange: br, tokenDer: new Uint8Array(der.subarray(0, hdr + len)) });
  }
  return out;
}
