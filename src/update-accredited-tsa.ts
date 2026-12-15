import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as asn1js from "asn1js";
import { unzipSync } from "fflate";
import * as pkijs from "pkijs";
import {
  BUNDLED_ACCREDITED_TSA_PATH,
  mergeAccreditedList,
  type AccreditedTsaList,
  type FetchedAccreditedList,
} from "./evidence/accredited-tsa.ts";
import { bundledTsaRootPems, dnString } from "./evidence/tsa.ts";

export const MIC_TIMESTAMP_PAGE_URL =
  "https://www.soumu.go.jp/main_sosiki/joho_tsusin/top/ninshou-law/timestamp.html";

const stripTags = (s: string) =>
  s
    .replace(/<[^>]*>/g, "")
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();

// Rows: service name | provider | … | links to .zip files of certificates. The name is the first line of its cell
// (a former name and a link to past notices follow a <br>). A row with a .zip link but fewer than two cells
// continues the service above (rowspan: the files issued under its former name).
export function parseMicTimestampPage(
  html: string,
  baseUrl: string = MIC_TIMESTAMP_PAGE_URL
): Array<{ name: string; provider: string; zipUrls: string[] }> {
  const out: Array<{ name: string; provider: string; zipUrls: string[] }> = [];
  for (const row of html.match(/<tr[\s>][\s\S]*?<\/tr>/gi) ?? []) {
    const zipUrls = [...row.matchAll(/href\s*=\s*["']([^"']+\.zip)["']/gi)].map((m) => new URL(m[1]!, baseUrl).href);
    if (zipUrls.length === 0) continue;
    const cells = [...row.matchAll(/<td[^>]*>([\s\S]*?)<\/td>/gi)].map((m) => m[1]!);
    if (cells.length < 2) {
      out.at(-1)?.zipUrls.push(...zipUrls);
      continue;
    }
    const name = stripTags(cells[0]!.split(/<br\s*\/?>/i)[0]!);
    const provider = stripTags(cells[1]!);
    if (name && provider) out.push({ name, provider, zipUrls });
  }
  return out;
}

function certInfo(der: Uint8Array) {
  const asn1 = asn1js.fromBER(der.slice().buffer);
  if (asn1.offset === -1) return null;
  try {
    const cert = new pkijs.Certificate({ schema: asn1.result });
    return {
      der,
      sha256: createHash("sha256").update(der).digest("hex"),
      subject: dnString(cert.subject),
      issuer: dnString(cert.issuer),
      notAfter: cert.notAfter.value.toISOString().slice(0, 10),
    };
  } catch {
    return null;
  }
}

export function extractCertificatesFromZip(
  zip: Uint8Array
): Array<{ der: Uint8Array; sha256: string; subject: string; issuer: string; notAfter: string }> {
  const found = new Map<string, NonNullable<ReturnType<typeof certInfo>>>();
  for (const data of Object.values(unzipSync(zip))) {
    const text = new TextDecoder("latin1").decode(data);
    const pems = [...text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)];
    const ders = pems.length
      ? pems.map((m) => new Uint8Array(Buffer.from(m[1]!.replace(/\s+/g, ""), "base64")))
      : [data];
    for (const der of ders) {
      const info = certInfo(der);
      if (info) found.set(info.sha256, info);
    }
  }
  return [...found.values()];
}

const pemToDers = (text: string) =>
  [...text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)].map(
    (m) => new Uint8Array(Buffer.from(m[1]!.replace(/\s+/g, ""), "base64"))
  );

// Issuer names of certificates that do not chain (signatures checked) to any root; the zips' own certificates act as intermediates.
export async function unverifiableIssuers(certs: Uint8Array[], rootPems: string[]): Promise<string[]> {
  const parse = (der: Uint8Array) => new pkijs.Certificate({ schema: asn1js.fromBER(der.slice().buffer).result });
  const roots = rootPems.flatMap(pemToDers).map(parse);
  const all = certs.map(parse);
  const bad = new Set<string>();
  for (const cert of all) {
    const engine = new pkijs.CertificateChainValidationEngine({
      trustedCerts: roots,
      certs: [...all.filter((c) => c !== cert), cert],
      checkDate: new Date(cert.notBefore.value.getTime() + 1000), // judge the chain as of issuance, not today
    });
    const r = await engine.verify().catch(() => ({ result: false }));
    if (!r.result) bad.add(dnString(cert.issuer));
  }
  return [...bad];
}

function decodeHtml(bytes: Uint8Array, contentType: string | null): string {
  const head = new TextDecoder("latin1").decode(bytes.slice(0, 4096));
  const charset =
    /charset=([\w-]+)/i.exec(contentType ?? "")?.[1] ?? /<meta[^>]+charset=["']?([\w-]+)/i.exec(head)?.[1] ?? "utf-8";
  try {
    return new TextDecoder(charset).decode(bytes);
  } catch {
    return new TextDecoder("utf-8").decode(bytes);
  }
}

async function fetchBytes(url: string): Promise<{ bytes: Uint8Array; contentType: string | null }> {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return { bytes: new Uint8Array(await res.arrayBuffer()), contentType: res.headers.get("content-type") };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const outIdx = args.indexOf("--out");
  const out = args.includes("--bundled")
    ? BUNDLED_ACCREDITED_TSA_PATH
    : outIdx >= 0
      ? args[outIdx + 1]!
      : join(process.env["DATA_DIR"] ?? "/data", "accredited-tsa.json");

  const page = await fetchBytes(MIC_TIMESTAMP_PAGE_URL);
  const rows = parseMicTimestampPage(decodeHtml(page.bytes, page.contentType));
  if (rows.length === 0) throw new Error("no services found on the ministry page; the page layout may have changed");

  const rootPems = bundledTsaRootPems();

  const today = new Date().toISOString().slice(0, 10);
  const allDers: Uint8Array[] = [];
  const fetched: FetchedAccreditedList = { listDate: today, sourceUrl: MIC_TIMESTAMP_PAGE_URL, services: [] };
  for (const row of rows) {
    const byHash = new Map<string, ReturnType<typeof extractCertificatesFromZip>[number]>();
    for (const url of row.zipUrls) for (const c of extractCertificatesFromZip((await fetchBytes(url)).bytes)) byHash.set(c.sha256, c);
    const certs = [...byHash.values()];
    allDers.push(...certs.map((c) => c.der));
    fetched.services.push({
      // A renamed service gets a new ID; mergeAccreditedList then closes the old one, so a certificate can appear under both.
      id: createHash("sha256").update(`${row.provider}\n${row.name}`).digest("hex").slice(0, 12),
      name: row.name,
      provider: row.provider,
      certificates: certs.map(({ sha256, subject, notAfter }) => ({ sha256, subject, notAfter })),
    });
  }

  let previous: AccreditedTsaList = { listDate: today, sourceUrl: MIC_TIMESTAMP_PAGE_URL, services: [] };
  try {
    previous = JSON.parse(readFileSync(out, "utf8")) as AccreditedTsaList;
  } catch {
    previous = JSON.parse(readFileSync(BUNDLED_ACCREDITED_TSA_PATH, "utf8")) as AccreditedTsaList;
  }
  writeFileSync(out, JSON.stringify(mergeAccreditedList(previous, fetched), null, 2) + "\n");
  console.log(`wrote ${out} (${fetched.services.length} services)`);
  for (const name of await unverifiableIssuers(allDers, rootPems)) console.log(`issuer not verifiable with the bundled roots: ${name}`);
}

if (import.meta.main) await main();
