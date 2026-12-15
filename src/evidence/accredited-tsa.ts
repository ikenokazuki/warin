import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";

export interface AccreditedCert {
  sha256: string;
  subject: string;
  notAfter: string;
  firstListed: string;
  lastListed: string | null;
}
export interface AccreditedTsaService {
  id: string;
  name: string;
  provider: string;
  certificates: AccreditedCert[];
}
export interface AccreditedTsaList {
  listDate: string;
  sourceUrl: string;
  services: AccreditedTsaService[];
}
export interface AccreditationResult {
  serviceId: string;
  serviceName: string;
  listDate: string;
}

export const BUNDLED_ACCREDITED_TSA_PATH = join(import.meta.dir, "trust-anchors/accredited-tsa.json");

const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function isList(v: unknown): v is AccreditedTsaList {
  const l = v as AccreditedTsaList;
  return (
    !!l &&
    typeof l.listDate === "string" &&
    DATE_RE.test(l.listDate) &&
    typeof l.sourceUrl === "string" &&
    Array.isArray(l.services) &&
    l.services.every(
      (s) =>
        s &&
        typeof s.id === "string" &&
        typeof s.name === "string" &&
        typeof s.provider === "string" &&
        Array.isArray(s.certificates) &&
        s.certificates.every(
          (c) =>
            c &&
            typeof c.sha256 === "string" &&
            typeof c.subject === "string" &&
            typeof c.notAfter === "string" &&
            DATE_RE.test(c.firstListed) &&
            (c.lastListed === null || DATE_RE.test(c.lastListed))
        )
    )
  );
}

let bundled: AccreditedTsaList | undefined;
const dataCache = new Map<string, { mtimeMs: string; list: AccreditedTsaList | null }>();

export function loadBundledAccreditedTsaList(): AccreditedTsaList {
  return (bundled ??= JSON.parse(readFileSync(BUNDLED_ACCREDITED_TSA_PATH, "utf8")) as AccreditedTsaList);
}

export function loadAccreditedTsaList(dataDir: string): AccreditedTsaList {
  const bundled = loadBundledAccreditedTsaList();
  const file = join(dataDir, "accredited-tsa.json");
  let mtimeMs: string;
  try {
    const st = statSync(file);
    mtimeMs = `${st.mtimeMs}:${st.size}`; // size too: same-tick rewrites keep mtime
  } catch {
    return bundled;
  }
  let hit = dataCache.get(file);
  if (!hit || hit.mtimeMs !== mtimeMs) {
    let list: AccreditedTsaList | null = null;
    try {
      const parsed: unknown = JSON.parse(readFileSync(file, "utf8"));
      if (isList(parsed)) list = parsed;
      else console.warn(`[accredited-tsa] ${file} has an invalid shape; using the bundled list`);
    } catch {
      console.warn(`[accredited-tsa] ${file} is unreadable; using the bundled list`);
    }
    hit = { mtimeMs, list };
    dataCache.set(file, hit);
  }
  return hit.list && hit.list.listDate > bundled.listDate ? hit.list : bundled;
}

export function classifyAccreditation(
  list: AccreditedTsaList,
  signerCertDer: Uint8Array,
  genTime: Date
): AccreditationResult | null {
  const sha = createHash("sha256").update(signerCertDer).digest("hex");
  const t = genTime.getTime();
  for (const s of list.services) {
    for (const c of s.certificates) {
      if (c.sha256.toLowerCase() !== sha) continue;
      const from = Date.parse(`${c.firstListed}T00:00:00.000Z`);
      const to = c.lastListed === null ? Infinity : Date.parse(`${c.lastListed}T23:59:59.999Z`);
      if (from <= t && t <= to) return { serviceId: s.id, serviceName: s.name, listDate: list.listDate };
    }
  }
  return null;
}

export function accreditationLabel(result: AccreditationResult | null): string {
  return result
    ? `総務大臣の認定を受けた時刻認証業務（${result.serviceName}）によるタイムスタンプ`
    : "認定でない TSA";
}

export interface FetchedAccreditedList {
  listDate: string;
  sourceUrl: string;
  services: Array<{
    id: string;
    name: string;
    provider: string;
    certificates: Array<{ sha256: string; subject: string; notAfter: string }>;
  }>;
}

// Never deletes: certificates or services missing from the new fetch are kept and closed at the previous list date.
export function mergeAccreditedList(previous: AccreditedTsaList, fetched: FetchedAccreditedList): AccreditedTsaList {
  const prevCerts = new Map<string, AccreditedCert>();
  for (const s of previous.services) for (const c of s.certificates) prevCerts.set(c.sha256, c);
  const seen = new Set(fetched.services.flatMap((s) => s.certificates.map((c) => c.sha256)));
  const services: AccreditedTsaService[] = fetched.services.map((s) => {
    const certificates: AccreditedCert[] = s.certificates.map((c) => {
      // A certificate listed again after it was closed keeps its first date and reopens, so the gap counts as listed.
      return { ...c, firstListed: prevCerts.get(c.sha256)?.firstListed ?? fetched.listDate, lastListed: null };
    });
    const old = previous.services.find((p) => p.id === s.id);
    for (const c of old?.certificates ?? []) if (!seen.has(c.sha256)) certificates.push(close(c, previous.listDate));
    return { id: s.id, name: s.name, provider: s.provider, certificates };
  });
  for (const p of previous.services) {
    if (services.some((s) => s.id === p.id)) continue;
    services.push({ ...p, certificates: p.certificates.map((c) => close(c, previous.listDate)) });
  }
  return { listDate: fetched.listDate, sourceUrl: fetched.sourceUrl, services };
}

function close(c: AccreditedCert, date: string): AccreditedCert {
  return { ...c, lastListed: c.lastListed ?? date };
}
