import { Resolver } from "node:dns/promises";
import type { DkimKeyResolver } from "./confirmation-mail.ts";

/** The MX exchange host names of a domain, lowercased. */
export type MxResolver = (domain: string) => Promise<string[]>;

// A trailing dot makes the name fully qualified, so a resolver search list can never turn it into a local name.
const fqdn = (name: string): string => (name.endsWith(".") ? name : `${name}.`);

// Records whose consecutive runs are also joined; more is no real key record.
const MAX_JOINED_RECORDS = 8;

/**
 * The records, then the joins of every run of consecutive records. Bun's node:dns resolveTxt (through 1.4.5) returns
 * each character string of one TXT record as its own record (oven-sh/bun#44692), so a 2048-bit DKIM key arrives as
 * two halves. Where the halves were cut is unknown to the caller, so every run is offered; a wrong candidate only
 * fails the signature or key comparison.
 */
function withJoinedRuns(records: string[]): string[] {
  const head = records.slice(0, MAX_JOINED_RECORDS);
  const joined: string[] = [];
  for (let i = 0; i < head.length; i++) {
    for (let j = i + 2; j <= head.length; j++) joined.push(head.slice(i, j).join(""));
  }
  return [...records, ...joined];
}

export function createSystemDkimResolver(
  timeoutMs = 5000,
  resolver: Pick<Resolver, "resolveTxt"> = new Resolver({ timeout: timeoutMs, tries: 1 }),
): DkimKeyResolver {
  // One TXT record is one string: its chunks are joined (RFC 6376 3.6.2.2).
  return async (name) => withJoinedRuns((await resolver.resolveTxt(fqdn(name))).map((chunks) => chunks.join("")));
}

export function createSystemMxResolver(
  timeoutMs = 3000,
  resolver: Pick<Resolver, "resolveMx"> = new Resolver({ timeout: timeoutMs, tries: 1 }),
): MxResolver {
  return async (domain) => (await resolver.resolveMx(fqdn(domain))).map((r) => r.exchange.toLowerCase());
}
