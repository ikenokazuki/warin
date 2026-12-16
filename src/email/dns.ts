import { Resolver } from "node:dns/promises";
import type { DkimKeyResolver } from "./confirmation-mail.ts";

/** The MX exchange host names of a domain, lowercased. */
export type MxResolver = (domain: string) => Promise<string[]>;

// A trailing dot makes the name fully qualified, so a resolver search list can never turn it into a local name.
const fqdn = (name: string): string => (name.endsWith(".") ? name : `${name}.`);

export function createSystemDkimResolver(
  timeoutMs = 5000,
  resolver: Pick<Resolver, "resolveTxt"> = new Resolver({ timeout: timeoutMs, tries: 1 }),
): DkimKeyResolver {
  // One TXT record is one string: its chunks are joined (RFC 6376 3.6.2.2).
  return async (name) => (await resolver.resolveTxt(fqdn(name))).map((chunks) => chunks.join(""));
}

export function createSystemMxResolver(
  timeoutMs = 3000,
  resolver: Pick<Resolver, "resolveMx"> = new Resolver({ timeout: timeoutMs, tries: 1 }),
): MxResolver {
  return async (domain) => (await resolver.resolveMx(fqdn(domain))).map((r) => r.exchange.toLowerCase());
}
