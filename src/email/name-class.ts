// Which DKIM names (d=) count as the sender's own, so the issuer cannot sign a forged From on their own server.
// DB-free: shared by the server and the offline verifier.
import type { DkimSignature } from "./dkim.ts";

export type DkimNameClass = "domain" | "workspace" | "workspace_unsupported" | "microsoft365" | "unknown";

// Consumer providers that sign with another domain they own. Empty on purpose: only pairs confirmed by
// checking real mail (design chapter 8) are added, in a later version.
export const PROVIDER_DOMAIN_EQUIVALENTS: readonly { fromDomain: string; d: string }[] = [];

const WORKSPACE = /^([a-z0-9-]+)\.(\d{8})\.gappssmtp\.com$/;

/** Both arguments lower case (singleFromAddress and parseDkimSignature give them so). */
export function classifyDkimDomain(fromDomain: string, d: string): DkimNameClass {
  if (
    d === fromDomain ||
    (d.includes(".") && fromDomain.endsWith(`.${d}`)) ||
    PROVIDER_DOMAIN_EQUIVALENTS.some((p) => p.fromDomain === fromDomain && p.d === d)
  ) {
    return "domain";
  }
  // Google names the key after the Workspace's primary domain with dots as hyphens. That label maps back to one
  // domain only for a one-dot domain without "-": a look-alike with "-" for one of the dots shares the label.
  if (WORKSPACE.exec(d)?.[1] === fromDomain.replaceAll(".", "-")) {
    return fromDomain.split(".").length === 2 && !fromDomain.includes("-") ? "workspace" : "workspace_unsupported";
  }
  // Tenant names are free-form, so they cannot be tied to the From domain (design 4.4).
  if (d.endsWith(".onmicrosoft.com")) return "microsoft365";
  return "unknown";
}

const SELECTOR = /^[a-z0-9][a-z0-9._-]{0,62}$/i;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

/** The TXT name of the signature's key, or null when s= or d= would not make a sane DNS name. */
export function dkimKeyName(sig: Pick<DkimSignature, "s" | "d">): string | null {
  const labels = sig.d.split(".");
  if (!SELECTOR.test(sig.s) || labels.length < 2 || !labels.every((l) => LABEL.test(l))) return null;
  const name = `${sig.s}._domainkey.${sig.d}`;
  return name.length <= 253 ? name : null;
}
