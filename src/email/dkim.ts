// DKIM verification (RFC 6376, Ed25519 per RFC 8463). DB-free and dependency-free (WebCrypto only):
// shared by the server and the offline verifier. Header bytes are latin1 characters, as in mime.ts.
import type { ParsedMail, RawHeader } from "./mime.ts";

type Canon = "simple" | "relaxed";

export interface DkimSignature {
  a: "rsa-sha256" | "ed25519-sha256";
  b: Uint8Array;
  bh: Uint8Array;
  c: { header: Canon; body: Canon };
  d: string;
  s: string;
  h: string[];
  l: number | null;
  t: number | null;
  x: number | null;
  header: RawHeader;
}

export interface DkimKey {
  k: "rsa" | "ed25519";
  publicKey: Uint8Array;
}

const bytesOf = (s: string): Uint8Array => Buffer.from(s, "latin1");
const unfold = (s: string): string => s.replace(/\r\n(?=[ \t])/g, "");

// A loop, not a regex: /[ \t]+$/ is quadratic on a long WSP run that is not at the end (attacker text).
function trimWsp(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && (s[a] === " " || s[a] === "\t")) a++;
  while (b > a && (s[b - 1] === " " || s[b - 1] === "\t")) b--;
  return s.slice(a, b);
}

// Character classes do not overlap, so these stay linear.
const TAG_NAME = /^[A-Za-z][A-Za-z0-9_]*$/;
const TAG_VALUE = /^[\x21-\x3a\x3c-\x7e]+(?:[ \t]+[\x21-\x3a\x3c-\x7e]+)*$/;

/** RFC 6376 3.2 tag-list. null on bad syntax or a duplicate tag. */
function parseTags(list: string): Map<string, string> | null {
  const tags = new Map<string, string>();
  const parts = unfold(list).split(";");
  for (const [i, part] of parts.entries()) {
    const eq = part.indexOf("=");
    if (eq < 0 && i === parts.length - 1 && trimWsp(part) === "") break; // trailing ";"
    const name = trimWsp(part.slice(0, eq));
    const value = trimWsp(part.slice(eq + 1));
    if (eq < 0 || !TAG_NAME.test(name) || (value !== "" && !TAG_VALUE.test(value)) || tags.has(name)) return null;
    tags.set(name, value);
  }
  return tags;
}

function base64(v: string | undefined): Uint8Array | null {
  const s = v?.replace(/[ \t]/g, "");
  if (!s || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null;
  return Buffer.from(s, "base64");
}

const decimal = (v: string | undefined): number | null | undefined =>
  v === undefined ? null : /^\d{1,76}$/.test(v) ? Number(v) : undefined;

const list = (v: string): string[] => v.split(":").map(trimWsp);

export function parseDkimSignature(h: RawHeader): DkimSignature | null {
  const tags = parseTags(h.raw.slice(h.raw.indexOf(":") + 1));
  if (!tags || tags.get("v") !== "1") return null;
  const a = tags.get("a");
  if (a !== "rsa-sha256" && a !== "ed25519-sha256") return null;
  const b = base64(tags.get("b"));
  const bh = base64(tags.get("bh"));
  const d = tags.get("d")?.toLowerCase();
  const s = tags.get("s");
  const names = tags.has("h") ? list(tags.get("h")!.toLowerCase()) : null;
  if (!b || !bh || !d || !s || !names || names.includes("") || !names.includes("from")) return null;
  const [header, body = "simple", ...rest] = (tags.get("c") ?? "simple").split("/");
  const canon = (x: string | undefined): x is Canon => x === "simple" || x === "relaxed";
  if (!canon(header) || !canon(body) || rest.length > 0) return null;
  const l = decimal(tags.get("l"));
  const t = decimal(tags.get("t"));
  const x = decimal(tags.get("x"));
  if (l === undefined || t === undefined || x === undefined) return null;
  return { a, b, bh, c: { header, body }, d, s, h: names, l, t, x, header: h };
}

export function parseDkimKeyRecord(txt: string): DkimKey | null {
  const tags = parseTags(txt);
  if (!tags) return null;
  if (tags.has("v") && tags.get("v") !== "DKIM1") return null;
  const k = tags.get("k") ?? "rsa";
  if (k !== "rsa" && k !== "ed25519") return null;
  if (tags.has("h") && !list(tags.get("h")!).includes("sha256")) return null;
  if (tags.has("s") && !list(tags.get("s")!).some((x) => x === "*" || x === "email")) return null;
  if (tags.has("t") && list(tags.get("t")!).includes("y")) return null; // RFC 6376 3.6.1: testing mode counts as unsigned
  const publicKey = base64(tags.get("p")); // empty p= means revoked
  return publicKey ? { k, publicKey } : null;
}

/** One header field without its trailing CRLF (RFC 6376 3.4.1 / 3.4.2). */
export function canonicalizeHeader(raw: string, mode: Canon): string {
  if (mode === "simple") return raw;
  const colon = raw.indexOf(":");
  const name = trimWsp(raw.slice(0, colon)).toLowerCase();
  const value = unfold(raw.slice(colon + 1)).replace(/[ \t]+/g, " ").replace(/^ | $/g, "");
  return `${name}:${value}`;
}

/** RFC 6376 3.4.3 / 3.4.4. */
export function canonicalizeBody(body: Uint8Array, mode: Canon): Uint8Array {
  let s = Buffer.from(body).toString("latin1");
  if (mode === "relaxed") s = s.split("\r\n").map((line) => line.replace(/[ \t]+/g, " ").replace(/ $/, "")).join("\r\n");
  let end = s.length; // loop, not a regex: /(\r\n)*$/ backtracks quadratically on long CRLF runs
  while (end >= 2 && s[end - 2] === "\r" && s[end - 1] === "\n") end -= 2;
  s = s.slice(0, end);
  return bytesOf(mode === "relaxed" && s === "" ? "" : `${s}\r\n`);
}

/** The headers the signature covers, in h= order. */
export function signedHeaders(mail: ParsedMail, sig: DkimSignature): RawHeader[] {
  // RFC 6376 5.4.2: each listed name takes the next instance from the bottom; a missing one adds nothing.
  const byName = new Map<string, RawHeader[]>(); // once, not per h= entry: h= can list thousands
  for (const x of mail.headers) byName.set(x.lowerName, [...(byName.get(x.lowerName) ?? []), x]);
  const used = new Map<string, number>();
  const picked: RawHeader[] = [];
  for (const name of sig.h) {
    const all = byName.get(name) ?? [];
    const n = used.get(name) ?? 0;
    used.set(name, n + 1);
    const h = all[all.length - 1 - n];
    if (h) picked.push(h);
  }
  return picked;
}

function signedHeaderData(mail: ParsedMail, sig: DkimSignature): Uint8Array {
  let data = "";
  for (const h of signedHeaders(mail, sig)) data += `${canonicalizeHeader(h.raw, sig.c.header)}\r\n`;
  // RFC 6376 3.7: the signature's own header goes last, with the b= value and its surrounding whitespace removed.
  const raw = sig.header.raw;
  const colon = raw.indexOf(":") + 1;
  const emptied = raw.slice(colon).replace(/(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*/, "$1$2");
  return bytesOf(data + canonicalizeHeader(raw.slice(0, colon) + emptied, sig.c.header));
}

// copy into a plain ArrayBuffer view, which is what WebCrypto's BufferSource type accepts
const own = (b: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(b);
const sha256 = async (b: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest("SHA-256", own(b)));

/** The whole body is hashed: callers drop signatures that carry l=. */
export async function verifyDkimSignature(mail: ParsedMail, sig: DkimSignature, key: DkimKey): Promise<boolean> {
  try {
    if (key.k !== (sig.a === "rsa-sha256" ? "rsa" : "ed25519")) return false;
    if (!Buffer.from(await sha256(canonicalizeBody(mail.body, sig.c.body))).equals(sig.bh)) return false;
    const data = signedHeaderData(mail, sig);
    if (key.k === "ed25519") {
      const pub = await crypto.subtle.importKey("raw", own(key.publicKey), "Ed25519", false, ["verify"]);
      return await crypto.subtle.verify("Ed25519", pub, own(sig.b), own(await sha256(data)));
    }
    const pub = await crypto.subtle.importKey("spki", own(key.publicKey), { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, [
      "verify",
    ]);
    if ((pub.algorithm as RsaHashedKeyAlgorithm).modulusLength < 1024) return false;
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", pub, own(sig.b), own(data));
  } catch {
    return false; // malformed key or signature bytes
  }
}
