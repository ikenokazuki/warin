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

function refsIn(s: string): string[] {
  return s.match(/\d+\s+\d+\s+R/g)?.map((r) => r.replace(/\s+/g, " ")) ?? [];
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
      const inner = text.slice(state.objects.get(n)!).match(/\[([^\]]*)\]/)![1]!.trim();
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

export function appendDss(pdf: Uint8Array, vd: Pick<ValidationData, "certs" | "ocsps" | "crls">): Uint8Array {
  const { buf, state, text, rootNum, catalog, obj } = open(pdf);
  let next = state.size;
  const toWrite: ObjectToWrite[] = [];

  // Existing /DSS: carry its stream refs over so earlier validation data stays referenced.
  const prevValue = readValue(catalog, "DSS");
  const prev = prevValue ? (/^\d+\s+\d+\s+R$/.test(prevValue) ? obj(parseRefNum(prevValue)) : prevValue) : "";
  const prevRefs = (key: "Certs" | "OCSPs" | "CRLs"): string[] => {
    const v = readValue(prev, key);
    if (!v) return [];
    if (/^\d+\s+\d+\s+R$/.test(v)) return refsIn(text.slice(state.objects.get(parseRefNum(v))!).match(/\[([^\]]*)\]/)![1]!);
    return refsIn(v);
  };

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

export interface DocTimestampEntry {
  byteRange: [number, number, number, number];
  tokenDer: Uint8Array;
}

/** Document timestamps in the order they were written. */
export function listDocTimestamps(pdf: Uint8Array): DocTimestampEntry[] {
  const buf = Buffer.from(pdf.buffer, pdf.byteOffset, pdf.byteLength);
  const text = buf.toString("latin1");
  const re = /\/Type\s*\/DocTimeStamp[^>]*?\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/g;
  const out: DocTimestampEntry[] = [];
  for (const m of text.matchAll(re)) {
    const br = [m[1], m[2], m[3], m[4]].map(Number) as [number, number, number, number];
    const [a, b, c, d] = br;
    if (a !== 0 || b < 1 || c <= b + 1 || c + d > buf.length || buf[b] !== 0x3c || buf[c - 1] !== 0x3e) continue;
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
