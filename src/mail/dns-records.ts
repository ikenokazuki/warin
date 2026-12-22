// The DNS records an admin publishes for sending, and a check that looks them up. No DB, no network:
// the resolvers are injected.
import type { DkimKeyResolver } from "../email/confirmation-mail.ts";
import { parseDkimKeyRecord } from "../email/dkim.ts";
import type { MxResolver } from "../email/dns.ts";

export type DnsPurpose = "mx" | "dkim" | "dmarc" | "spf";
export interface DnsRecordSpec { purpose: DnsPurpose; name: string; type: "MX" | "TXT"; value: string; zoneValue: string }
export type DnsCheck = {
  purpose: DnsPurpose;
  state: "ok" | "warn" | "ng";
  reason: "FOUND" | "MISSING" | "KEY_MISMATCH" | "DMARC_WEAK" | "SPF_MULTIPLE" | "MX_OTHER" | "LOOKUP_FAILED";
};

export const DMARC_VALUE = "v=DMARC1; p=reject; adkim=s";

const txt = (purpose: DnsPurpose, name: string, value: string): DnsRecordSpec => ({
  purpose, name, type: "TXT", value,
  zoneValue: (value.match(/.{1,255}/gs) ?? [""]).map((s) => `"${s}"`).join(" "),
});

export function mailDnsRecords(i: {
  domain: string;
  mxHost: string | null;
  dkim: { selector: string; publicKeyB64: string } | null;
  spfInclude: string | null;
}): DnsRecordSpec[] {
  const out: DnsRecordSpec[] = [];
  if (i.mxHost !== null) {
    const value = `10 ${i.mxHost}.`;
    out.push({ purpose: "mx", name: i.domain, type: "MX", value, zoneValue: value });
  }
  if (i.dkim) {
    out.push(txt("dkim", `${i.dkim.selector}._domainkey.${i.domain}`, `v=DKIM1; k=rsa; p=${i.dkim.publicKeyB64}`));
    out.push(txt("dmarc", `_dmarc.${i.domain}`, DMARC_VALUE));
  }
  if (i.spfInclude !== null) out.push(txt("spf", i.domain, `v=spf1 include:${i.spfInclude} ~all`));
  return out;
}

const bare = (h: string): string => h.toLowerCase().replace(/\.$/, "");
const tagOf = (v: string, tag: string): string | undefined =>
  v.split(";").map((s) => s.trim().split("=")).find(([k]) => k?.trim().toLowerCase() === tag)?.[1]?.trim().toLowerCase();

export async function checkMailDns(
  records: DnsRecordSpec[],
  r: { resolveTxt: DkimKeyResolver; resolveMx: MxResolver },
): Promise<DnsCheck[]> {
  return Promise.all(records.map(async (rec): Promise<DnsCheck> => {
    const done = (state: DnsCheck["state"], reason: DnsCheck["reason"]): DnsCheck => ({ purpose: rec.purpose, state, reason });
    try {
      if (rec.type === "MX") {
        const want = bare(rec.value.split(" ")[1] ?? "");
        const found = (await r.resolveMx(rec.name)).map((h) => bare(h.replace(/^\d+\s+/, "")));
        if (found.length === 0) return done("ng", "MISSING");
        // Another host may be right: a mail server that forwards this domain's mail to Warin.
        return found.includes(want) ? done("ok", "FOUND") : done("warn", "MX_OTHER");
      }
      const got = await r.resolveTxt(rec.name);
      if (rec.purpose === "dkim") {
        if (got.length === 0) return done("ng", "MISSING");
        const want = parseDkimKeyRecord(rec.value)?.publicKey;
        const ok = got.some((g) => {
          const k = parseDkimKeyRecord(g)?.publicKey;
          return !!k && !!want && Buffer.from(k).equals(want);
        });
        return ok ? done("ok", "FOUND") : done("ng", "KEY_MISMATCH");
      }
      if (rec.purpose === "dmarc") {
        const d = got.find((g) => /^\s*v=DMARC1/i.test(g));
        if (!d) return done("ng", "MISSING");
        const p = tagOf(d, "p");
        return p === "quarantine" || p === "reject" ? done("ok", "FOUND") : done("warn", "DMARC_WEAK");
      }
      // The resolver also returns joined runs of consecutive records: drop a candidate that extends a shorter one.
      const all = got.filter((g) => /^v=spf1( |$)/i.test(g));
      const spf = all.filter((g) => !all.some((s) => s !== g && g.startsWith(s)));
      if (spf.length === 0) return done("ng", "MISSING");
      return spf.length > 1 ? done("ng", "SPF_MULTIPLE") : done("ok", "FOUND");
    } catch (e) {
      const code = (e as { code?: unknown } | null)?.code;
      return code === "ENOTFOUND" || code === "ENODATA" ? done("ng", "MISSING") : done("ng", "LOOKUP_FAILED");
    }
  }));
}
