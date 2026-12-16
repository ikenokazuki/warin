// Dependency-free, DB-free mail reader shared by the server and the offline verifier.
// Bytes are held as latin1 characters so DKIM canonicalization sees the original octets.

export interface RawHeader {
  name: string;
  lowerName: string;
  raw: string;
}
export interface ParsedMail {
  headers: RawHeader[];
  body: Uint8Array;
}
export class MailParseError extends Error {}

const MAX_HEADER_BYTES = 64 * 1024;
const MAX_HEADERS = 500;
const MAX_MULTIPART_DEPTH = 5;

const latin1 = (b: Uint8Array): string => Buffer.from(b).toString("latin1");
const bytesOf = (s: string): Uint8Array => Buffer.from(s, "latin1");
// Same behaviour as normalizeEmail in src/contracts/workflow.ts (not imported: that module pulls in DB code).
const normalizeEmail = (s: string): string => s.trim().toLowerCase();

function toCrlf(raw: Uint8Array): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    const c = raw[i]!;
    if (c === 0) throw new MailParseError("NUL in mail");
    if (c === 0x0a && raw[i - 1] !== 0x0d) out.push(0x0d);
    out.push(c);
  }
  return Uint8Array.from(out);
}

function splitMessage(bytes: Uint8Array): { head: string; body: Uint8Array } {
  const text = latin1(bytes);
  const at = text.startsWith("\r\n") ? 0 : text.indexOf("\r\n\r\n");
  if (at < 0) throw new MailParseError("no blank line");
  const head = at === 0 ? "" : text.slice(0, at);
  if (head.length > MAX_HEADER_BYTES) throw new MailParseError("headers too large");
  return { head, body: bytes.subarray(at === 0 ? 2 : at + 4) };
}

function parseHeaders(head: string): RawHeader[] {
  const headers: RawHeader[] = [];
  if (head === "") return headers;
  for (const line of head.split("\r\n")) {
    if (/^[ \t]/.test(line) && headers.length > 0) {
      headers[headers.length - 1]!.raw += `\r\n${line}`;
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) throw new MailParseError("bad header line");
    const name = line.slice(0, colon);
    headers.push({ name, lowerName: name.toLowerCase(), raw: line });
    if (headers.length > MAX_HEADERS) throw new MailParseError("too many headers");
  }
  return headers;
}

export function parseMail(raw: Uint8Array): ParsedMail {
  const { head, body } = splitMessage(toCrlf(raw));
  return { headers: parseHeaders(head), body };
}

export function unfoldedValue(h: RawHeader): string {
  return h.raw.slice(h.raw.indexOf(":") + 1).replace(/\r\n(?=[ \t])/g, "").trim();
}

export function singleFromAddress(mail: ParsedMail): string | null {
  const froms = mail.headers.filter((h) => h.lowerName === "from");
  if (froms.length !== 1) return null;
  // shortcut: comments/quoted strings are blanked, not parsed; a quoted string blanked to "" must not appear in the addr-spec, so quoted local parts give null.
  const v = unfoldedValue(froms[0]!)
    // an unclosed run is consumed and kept as is: restarting at each escaped quote in it was quadratic
    .replace(/"(?:[^"\\]|\\.)*("?)/g, (m, close: string) => (close ? '""' : m))
    .replace(/\([^()]*\)/g, ""); // innermost comments only; [^)]* was quadratic on a run of "("
  // a paren or backslash left over means a nested comment or a quoted pair, which the blanking above misreads
  if (/[()\\,;:]/.test(v)) return null;
  const angles = v.match(/<([^<>]*)>/g) ?? [];
  if (angles.length > 1 || (angles.length === 0 && /[<>]/.test(v))) return null;
  const addr = (angles.length === 1 ? angles[0]!.slice(1, -1) : v).trim();
  if (!/^[^\s@<>"]+@[^\s@<>"]+$/.test(addr)) return null;
  return normalizeEmail(addr);
}

function param(value: string, key: string): string | null {
  const m = new RegExp(`(?:^|;)\\s*${key}\\s*=\\s*(?:"([^"]*)"|([^;\\s]*))`, "i").exec(value);
  return m ? (m[1] ?? m[2] ?? "") : null;
}

function decodeTransfer(body: string, cte: string): Uint8Array {
  switch (cte.trim().toLowerCase()) {
    case "base64":
      return Buffer.from(body.replace(/[^A-Za-z0-9+/]/g, ""), "base64");
    case "quoted-printable":
      return bytesOf(
        body
          .replace(/=[ \t]*\r\n/g, "")
          .replace(/=([0-9A-Fa-f]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16))),
      );
    default:
      return bytesOf(body);
  }
}

// MIME charset → TextDecoder label. Any other charset goes to TextDecoder as is; an unknown one, or bytes its
// decoder refuses, are read as latin1.
const DECODER_LABELS = new Map([
  ["utf-8", "utf-8"],
  ["us-ascii", "utf-8"], // TextDecoder would take us-ascii as windows-1252; ASCII reads the same either way
  ["iso-2022-jp", "iso-2022-jp"],
  ["shift_jis", "shift_jis"],
  ["sjis", "shift_jis"],
  ["x-sjis", "shift_jis"],
  ["cp932", "shift_jis"],
  ["windows-31j", "shift_jis"],
  ["ms_kanji", "shift_jis"],
  ["euc-jp", "euc-jp"],
  ["iso-8859-1", "iso-8859-1"],
]);

function tryDecode(b: Uint8Array, charset: string | null): string | null {
  const cs = (charset ?? "utf-8").toLowerCase().replace(/\*.*$/, ""); // RFC 2231 language suffix: UTF-8*ja
  try {
    return new TextDecoder(DECODER_LABELS.get(cs) ?? cs, { fatal: true }).decode(b);
  } catch {
    return null; // an unknown label, or bytes not valid in the named charset
  }
}

const decodeCharset = (b: Uint8Array, charset: string | null): string => tryDecode(b, charset) ?? latin1(b);

function collectText(headers: RawHeader[], body: Uint8Array, depth: number, out: string[]): void {
  const get = (n: string) => {
    const h = headers.find((x) => x.lowerName === n);
    return h ? unfoldedValue(h) : "";
  };
  const ct = get("content-type") || "text/plain";
  const type = ct.split(";")[0]!.trim().toLowerCase();
  if (type.startsWith("multipart/")) {
    const boundary = param(ct, "boundary");
    if (!boundary || depth > MAX_MULTIPART_DEPTH) return;
    const esc = boundary.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    // delimiter must start a line and be followed by "--", optional blanks + CRLF, or the end
    const parts = latin1(body).split(new RegExp(`(?:^|\\r\\n)--${esc}(?=--|[ \\t]*\\r\\n|[ \\t]*$)`));
    for (const part of parts.slice(1)) {
      if (part.startsWith("--")) break;
      try {
        const { head, body: pb } = splitMessage(bytesOf(part.replace(/^[ \t]*\r\n/, "")));
        collectText(parseHeaders(head), pb, depth + 1, out);
      } catch {
        // a malformed part is skipped
      }
    }
    return;
  }
  if (type !== "text/plain" && type !== "text/html") return;
  let text = decodeCharset(decodeTransfer(latin1(body), get("content-transfer-encoding")), param(ct, "charset"));
  if (type === "text/html") text = text.replace(/<[^<>]*>/g, ""); // [^>]* was quadratic on a run of "<"
  out.push(text);
}

const ENCODED_WORD = /=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g;

const wordBytes = (enc: string, data: string): Uint8Array =>
  enc.toLowerCase() === "b"
    ? Buffer.from(data, "base64")
    : bytesOf(data.replace(/_/g, " ").replace(/=([0-9A-Fa-f]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16))));

type Run = { charset: string; parts: Uint8Array[] };
// Self-contained words (each ISO-2022-JP word ends in ASCII) can fail when joined; then each is decoded alone.
const decodeRun = (r: Run): string =>
  tryDecode(Buffer.concat(r.parts), r.charset) ?? r.parts.map((p) => decodeCharset(p, r.charset)).join("");
// Text outside encoded-words: raw UTF-8 if it is valid UTF-8, else the latin1 characters it already is.
const plainText = (s: string): string => (/[\x80-\xff]/.test(s) ? (tryDecode(bytesOf(s), "utf-8") ?? s) : s);

/**
 * RFC 2047: whitespace between adjacent encoded-words is dropped, and adjacent words in one charset are decoded
 * together, since a multibyte character may be split between them.
 */
function decodeEncodedWords(s: string): string {
  let out = "";
  let end = 0;
  let run: Run | null = null;
  for (const m of s.matchAll(ENCODED_WORD)) {
    const gap = s.slice(end, m.index);
    const charset = m[1]!.toLowerCase();
    const bytes = wordBytes(m[2]!, m[3]!);
    const adjacent = run !== null && /^[ \t]*$/.test(gap);
    if (run && adjacent && run.charset === charset) {
      run.parts.push(bytes);
    } else {
      if (run) out += decodeRun(run);
      if (!adjacent) out += plainText(gap);
      run = { charset, parts: [bytes] };
    }
    end = m.index! + m[0].length;
  }
  if (run) out += decodeRun(run);
  return out + plainText(s.slice(end));
}

/** The only top-level Subject with RFC 2047 words decoded and outer whitespace trimmed; null unless exactly one. */
export function decodedSubject(mail: ParsedMail): string | null {
  const subjects = mail.headers.filter((h) => h.lowerName === "subject");
  return subjects.length === 1 ? decodeEncodedWords(unfoldedValue(subjects[0]!)).trim() : null;
}

const squash = (s: string): string =>
  s.replace(/[\s\-‐-―ー－​-‍﻿]/g, "").toLowerCase();

export function containsConfirmationNumber(
  mail: ParsedMail,
  number: string,
  opts: { includeSubject: boolean },
): boolean {
  const needle = squash(number);
  if (needle === "") return false;
  const texts: string[] = [];
  collectText(mail.headers, mail.body, 1, texts);
  if (opts.includeSubject) {
    for (const h of mail.headers) if (h.lowerName === "subject") texts.push(decodeEncodedWords(unfoldedValue(h)));
  }
  return texts.some((t) => squash(t).includes(needle));
}
