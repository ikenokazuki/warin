import { describe, expect, test } from "bun:test";
import { generateKeyPairSync } from "node:crypto";
import { checkMailDns, mailDnsRecords, DMARC_VALUE } from "../../src/mail/dns-records.ts";

const publicKeyB64 = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
const base = { domain: "example.jp", mxHost: null, dkim: { selector: "warin1", publicKeyB64 }, spfInclude: "amazonses.com" };
const mx = async () => [] as string[];
const purposes = (i: Parameters<typeof mailDnsRecords>[0]) => mailDnsRecords(i).map((r) => r.purpose);

describe("mail DNS records", () => {
  test("lists MX only when the SMTP entrance is used", () => {
    expect(purposes(base)).toEqual(["dkim", "dmarc", "spf"]);
    expect(purposes({ ...base, mxHost: "mail.example.jp" })).toEqual(["mx", "dkim", "dmarc", "spf"]);
  });

  test("splits a long DKIM value into 255-character strings for zone files", () => {
    const d = mailDnsRecords(base).find((r) => r.purpose === "dkim")!;
    const parts = [...d.zoneValue.matchAll(/"([^"]*)"/g)].map((m) => m[1]!);
    expect(parts.length).toBeGreaterThan(1);
    expect(parts.every((p) => p.length <= 255)).toBe(true);
    expect(parts.join("")).toBe(d.value);
  });

  test("builds SPF only when the relay's include is given", () => {
    expect(mailDnsRecords(base).find((r) => r.purpose === "spf")!.value).toBe("v=spf1 include:amazonses.com ~all");
    expect(purposes({ ...base, spfInclude: null })).not.toContain("spf");
  });

  test("accepts a DKIM key published as split strings", async () => {
    const recs = mailDnsRecords(base).filter((r) => r.purpose === "dkim");
    const half = Math.floor(recs[0]!.value.length / 2);
    const first = recs[0]!.value.slice(0, half);
    const resolveTxt = async () => [first, recs[0]!.value];
    expect(await checkMailDns(recs, { resolveTxt, resolveMx: mx })).toEqual([{ purpose: "dkim", state: "ok", reason: "FOUND" }]);
  });

  test("flags a key that does not match", async () => {
    const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
    const recs = mailDnsRecords(base).filter((r) => r.purpose === "dkim");
    const resolveTxt = async () => [`v=DKIM1; k=rsa; p=${other}`];
    expect(await checkMailDns(recs, { resolveTxt, resolveMx: mx })).toEqual([{ purpose: "dkim", state: "ng", reason: "KEY_MISMATCH" }]);
  });

  test("warns about a DMARC policy of none", async () => {
    const recs = mailDnsRecords(base).filter((r) => r.purpose === "dmarc");
    const run = (v: string[]) => checkMailDns(recs, { resolveTxt: async () => v, resolveMx: mx });
    expect(await run(["v=DMARC1; p=none"])).toEqual([{ purpose: "dmarc", state: "warn", reason: "DMARC_WEAK" }]);
    expect(await run([DMARC_VALUE])).toEqual([{ purpose: "dmarc", state: "ok", reason: "FOUND" }]);
    expect(await run([])).toEqual([{ purpose: "dmarc", state: "ng", reason: "MISSING" }]);
  });

  test("rejects two SPF records", async () => {
    const recs = mailDnsRecords(base).filter((r) => r.purpose === "spf");
    const resolveTxt = async () => ["v=spf1 include:a.example.com ~all", "v=spf1 include:amazonses.com ~all"];
    expect(await checkMailDns(recs, { resolveTxt, resolveMx: mx })).toEqual([{ purpose: "spf", state: "ng", reason: "SPF_MULTIPLE" }]);
  });

  test("reports lookup failures without throwing", async () => {
    const boom = async (): Promise<string[]> => { throw new Error("timeout"); };
    const recs = mailDnsRecords({ ...base, mxHost: "mail.example.jp" });
    const out = await checkMailDns(recs, { resolveTxt: boom, resolveMx: boom });
    expect(out.map((c) => c.reason)).toEqual(["LOOKUP_FAILED", "LOOKUP_FAILED", "LOOKUP_FAILED", "LOOKUP_FAILED"]);
  });
});
