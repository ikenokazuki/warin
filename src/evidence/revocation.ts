import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

const OCSP_ACCESS_METHOD = "1.3.6.1.5.5.7.48.1";
const URI_GENERAL_NAME = 6;

function certOf(der: Uint8Array): pkijs.Certificate {
  return new pkijs.Certificate({ schema: asn1js.fromBER(der.slice().buffer).result });
}

/** OCSP responders (AIA) and CRL distribution points named by the certificates. caIssuers is not read. */
export function revocationUrlsOf(certsDer: Uint8Array[]): { ocsp: string[]; crl: string[] } {
  const ocsp = new Set<string>();
  const crl = new Set<string>();
  for (const der of certsDer) {
    try {
      for (const ext of certOf(der).extensions ?? []) {
        if (ext.extnID === "1.3.6.1.5.5.7.1.1") {
          for (const d of (ext.parsedValue as pkijs.InfoAccess).accessDescriptions) {
            if (d.accessMethod === OCSP_ACCESS_METHOD && d.accessLocation.type === URI_GENERAL_NAME) ocsp.add(String(d.accessLocation.value));
          }
        } else if (ext.extnID === "2.5.29.31") {
          for (const dp of (ext.parsedValue as pkijs.CRLDistributionPoints).distributionPoints) {
            const names = Array.isArray(dp.distributionPoint) ? dp.distributionPoint : [];
            for (const n of names) if (n.type === URI_GENERAL_NAME) crl.add(String(n.value));
          }
        }
      }
    } catch {
      // an unreadable certificate names no URLs
    }
  }
  return { ocsp: [...ocsp], crl: [...crl] };
}

function ipv4Octets(ip: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

function blockedV4([a = 0, b = 0, c = 0]: number[]): boolean {
  return (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19))
  );
}

/** Eight 16-bit groups of an IPv6 address, or null if it is not one. */
function ipv6Groups(ip: string): number[] | null {
  let s = ip.split("%")[0]!.toLowerCase();
  const tail = /(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (tail) {
    const o = ipv4Octets(tail[1]!);
    if (!o) return null;
    s = s.slice(0, -tail[1]!.length) + ((o[0]! << 8) | o[1]!).toString(16) + ":" + ((o[2]! << 8) | o[3]!).toString(16);
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const rest = halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8)) return null;
  const groups = [...head, ...Array<string>(fill).fill("0"), ...rest].map((g) => parseInt(g, 16));
  return groups.length === 8 && groups.every((g) => g >= 0 && g <= 0xffff) ? groups : null;
}

/** True for any address that must not be contacted (private, loopback, link-local, multicast, reserved). Unparseable input counts as blocked. */
export function isBlockedAddress(ip: string): boolean {
  const v4 = ipv4Octets(ip);
  if (v4) return blockedV4(v4);
  const g = ipv6Groups(ip);
  if (!g) return true;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    return blockedV4([g[6]! >> 8, g[6]! & 255, g[7]! >> 8, g[7]! & 255]);
  }
  if (g.slice(0, 7).every((x) => x === 0) && g[7]! <= 1) return true; // :: and ::1
  const first = g[0]!;
  return (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00;
}

export interface RevocationFetcher {
  fetch(url: string, body?: { contentType: string; bytes: Uint8Array }): Promise<Uint8Array>;
}

const DEFAULT_MAX_BYTES = 1_048_576;
const DEFAULT_TIMEOUT_MS = 10_000;

/**
 * Fetches a revocation URL only after checking where it points. The name is resolved once and the connection goes to
 * that IP (Host set to the name), so a second lookup cannot swap in another address. https is refused: Bun's fetch
 * sends no SNI when given an IP URL (tls.serverName is ignored), so a name cannot be kept for the handshake.
 */
export function createGuardedFetcher(
  opts: { resolve?: (host: string) => Promise<string[]>; fetchImpl?: typeof fetch; maxBytes?: number; timeoutMs?: number } = {}
): RevocationFetcher {
  const resolve = opts.resolve ?? (async (host: string) => (await lookup(host, { all: true })).map((a) => a.address));
  const fetchImpl = opts.fetchImpl ?? fetch;
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  return {
    async fetch(url, body) {
      const u = new URL(url);
      if (u.protocol === "https:") throw new Error("REVOCATION_HTTPS_UNSUPPORTED");
      if (u.protocol !== "http:") throw new Error("REVOCATION_SCHEME_REFUSED");
      const bare = u.hostname.replace(/^\[|\]$/g, "");
      const addrs = isIP(bare) ? [bare] : await resolve(u.hostname);
      if (addrs.length === 0 || addrs.some(isBlockedAddress)) throw new Error("REVOCATION_ADDRESS_BLOCKED");
      const target = new URL(u);
      target.hostname = addrs[0]!.includes(":") ? `[${addrs[0]}]` : addrs[0]!;
      const res = await fetchImpl(target.toString(), {
        method: body ? "POST" : "GET",
        headers: { Host: u.host, ...(body ? { "Content-Type": body.contentType } : {}) },
        ...(body ? { body: body.bytes.slice() } : {}),
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.status >= 300 && res.status < 400) throw new Error("REVOCATION_REDIRECT_REFUSED");
      if (!res.ok) throw new Error(`REVOCATION_HTTP_${res.status}`);
      const chunks: Uint8Array[] = [];
      let total = 0;
      const reader = res.body?.getReader();
      while (reader) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error("REVOCATION_RESPONSE_TOO_LARGE");
        }
        chunks.push(value);
      }
      return new Uint8Array(Buffer.concat(chunks));
    },
  };
}

export interface ValidationData {
  certs: Uint8Array[];
  ocsps: Uint8Array[];
  crls: Uint8Array[];
  revocationStatus: "included" | "missing";
  hosts: string[];
}

async function goodOcsp(fetcher: RevocationFetcher, urls: string[], cert: pkijs.Certificate, issuer: pkijs.Certificate): Promise<Uint8Array | null> {
  const req = new pkijs.OCSPRequest();
  await req.createForCertificate(cert, { hashAlgorithm: "SHA-256", issuerCertificate: issuer });
  const bytes = new Uint8Array(req.toSchema(true).toBER(false));
  for (const url of urls) {
    try {
      const der = await fetcher.fetch(url, { contentType: "application/ocsp-request", bytes });
      const resp = new pkijs.OCSPResponse({ schema: asn1js.fromBER(der.slice().buffer).result });
      if (resp.responseStatus.valueBlock.valueDec !== 0 || !resp.responseBytes) continue;
      const basic = pkijs.BasicOCSPResponse.fromBER(resp.responseBytes.response.valueBlock.valueHexView.slice());
      const st = await basic.getCertificateStatus(cert, issuer);
      if (st.isForCertificate && st.status === 0) return der;
    } catch {
      // try the next responder
    }
  }
  return null;
}

async function readableCrl(fetcher: RevocationFetcher, urls: string[]): Promise<Uint8Array | null> {
  for (const url of urls) {
    try {
      const der = await fetcher.fetch(url);
      new pkijs.CertificateRevocationList({ schema: asn1js.fromBER(der.slice().buffer).result });
      return der;
    } catch {
      // try the next distribution point
    }
  }
  return null;
}

/** Collects an OCSP response (else a CRL) for every certificate of the chain (signer first, trusted root last) except the root. Never throws. */
export async function collectValidationData(chainDer: Uint8Array[], fetcher: RevocationFetcher): Promise<ValidationData> {
  const out: ValidationData = { certs: [...chainDer], ocsps: [], crls: [], revocationStatus: "included", hosts: [] };
  const hosts = new Set<string>();
  try {
    for (let i = 0; i < chainDer.length - 1; i++) {
      const urls = revocationUrlsOf([chainDer[i]!]);
      for (const u of [...urls.ocsp, ...urls.crl]) {
        try {
          hosts.add(new URL(u).host);
        } catch {
          // not a URL
        }
      }
      let got = false;
      try {
        const ocsp = await goodOcsp(fetcher, urls.ocsp, certOf(chainDer[i]!), certOf(chainDer[i + 1]!));
        if (ocsp) {
          out.ocsps.push(ocsp);
          got = true;
        }
      } catch {
        // fall through to the CRL
      }
      if (!got) {
        const crl = await readableCrl(fetcher, urls.crl);
        if (crl) {
          out.crls.push(crl);
          got = true;
        }
      }
      if (!got) out.revocationStatus = "missing";
    }
  } catch {
    out.revocationStatus = "missing";
  }
  out.hosts = [...hosts];
  return out;
}
