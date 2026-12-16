import type { Database } from "bun:sqlite";
import { pickSigningCredential } from "../auth/webauthn.ts";
import { signerKeyFingerprint } from "../crypto/pqc/mldsa.ts";
import type { MxResolver } from "../email/dns.ts";
import { emailConfirmationLabel, type EmailConfirmationView } from "../email/labels.ts";
import type { IntentEmailConfirmation } from "./workflow.ts";
import { findConfirmation, getEmailConfirmSettings, hasSkip } from "../email/store.ts";

export type SignerEmailState =
  | { state: "not_applicable" }
  | { state: "after_passkey" }
  | { state: "needed"; previouslySkipped: boolean }
  | { state: "confirmed"; nameClass: "domain" | "workspace"; dkimDomain: string; confirmedAt: string }
  | { state: "skipped" };

export type MailProvider = "gmail" | "outlook_personal" | "outlook_work" | "other";

type SignerKey = { tenantId: string; contractSignerId: string; emailNormalized: string; fingerprint: string | null };

/** Confirmed (even when the feature is off) > skipped > off > no passkey yet > needed. Reads the DB only. */
export function signerEmailStateOf(
  db: Database,
  a: { tenantId: string; contractSignerId: string; emailNormalized: string; fingerprint: string | null }
): SignerEmailState {
  if (a.fingerprint) {
    const c = findConfirmation(db, a.tenantId, a.emailNormalized, a.fingerprint);
    if (c) return { state: "confirmed", nameClass: c.nameClass, dkimDomain: c.dkimDomain, confirmedAt: c.receivedAt };
  }
  if (hasSkip(db, a.contractSignerId)) return { state: "skipped" };
  if (!getEmailConfirmSettings(db).enabled) return { state: "not_applicable" };
  if (!a.fingerprint) return { state: "after_passkey" };
  return { state: "needed", previouslySkipped: previouslySkipped(db, a) };
}

// True when the newest skip on this address (other contracts) is newer than its newest confirmation, or there is none.
function previouslySkipped(db: Database, a: SignerKey): boolean {
  const skip = db
    .query(
      `SELECT MAX(k.created_at) AS at FROM email_confirm_skips k
       JOIN contract_signers cs ON cs.id = k.contract_signer_id
       JOIN signer_identities si ON si.id = cs.signer_identity_id
       WHERE si.tenant_id = ? AND si.email_normalized = ? AND k.contract_signer_id != ?`
    )
    .get(a.tenantId, a.emailNormalized, a.contractSignerId) as { at: string | null };
  if (!skip.at) return false;
  const conf = db
    .query("SELECT MAX(received_at) AS at FROM email_confirmations WHERE tenant_id = ? AND email_normalized = ?")
    .get(a.tenantId, a.emailNormalized) as { at: string | null };
  return !conf.at || skip.at > conf.at;
}

/** The address and key the stamp will be made with: the same credential pickSigningCredential gives the intent. */
export function signerKeyOf(db: Database, contractSignerId: string, signerIdentityId: string): SignerKey {
  const row = db
    .query(
      `SELECT si.tenant_id, si.email_normalized FROM signer_identities si WHERE si.id = ?`
    )
    .get(signerIdentityId) as { tenant_id: string; email_normalized: string | null };
  const cred = pickSigningCredential(db, signerIdentityId);
  return {
    tenantId: row.tenant_id,
    contractSignerId,
    emailNormalized: row.email_normalized ?? "",
    fingerprint: cred?.mldsa65_public_key
      ? signerKeyFingerprint(new Uint8Array(cred.public_key), new Uint8Array(cred.mldsa65_public_key))
      : null,
  };
}

export function signerEmailStateForInvite(db: Database, contractSignerId: string, signerIdentityId: string): SignerEmailState {
  return signerEmailStateOf(db, signerKeyOf(db, contractSignerId, signerIdentityId));
}

const GMAIL = new Set(["gmail.com", "googlemail.com"]);
const OUTLOOK_PERSONAL = new Set(["outlook.com", "outlook.jp", "hotmail.com", "hotmail.co.jp", "live.com", "live.jp", "msn.com"]);

export async function providerOf(email: string, resolveMx: MxResolver): Promise<MailProvider> {
  const domain = email.slice(email.lastIndexOf("@") + 1).toLowerCase();
  if (GMAIL.has(domain)) return "gmail";
  if (OUTLOOK_PERSONAL.has(domain)) return "outlook_personal";
  try {
    const hosts = (await resolveMx(domain)).map((h) => h.toLowerCase().replace(/\.$/, ""));
    if (hosts.some((h) => h.endsWith(".google.com") || h.endsWith(".googlemail.com"))) return "gmail";
    if (hosts.some((h) => h.endsWith(".mail.protection.outlook.com"))) return "outlook_work";
  } catch {
    // A failed lookup is "other": the signer gets the mailto link.
  }
  return "other";
}

export function composeLinksOf(o: { provider: MailProvider; invitedEmail: string; to: string; subject: string; body: string }): {
  composeUrl: string | null;
  mailtoUrl: string;
} {
  const e = encodeURIComponent;
  const mailtoUrl = `mailto:${o.to}?subject=${e(o.subject)}&body=${e(o.body)}`;
  switch (o.provider) {
    case "gmail":
      return { composeUrl: `https://mail.google.com/mail/?authuser=${e(o.invitedEmail)}&view=cm&fs=1&to=${e(o.to)}&su=${e(o.subject)}&body=${e(o.body)}`, mailtoUrl };
    case "outlook_personal":
      return { composeUrl: `https://outlook.live.com/mail/0/deeplink/compose?to=${e(o.to)}&subject=${e(o.subject)}&body=${e(o.body)}`, mailtoUrl };
    case "outlook_work":
      return { composeUrl: `https://outlook.office.com/mail/deeplink/compose?to=${e(o.to)}&subject=${e(o.subject)}&body=${e(o.body)}`, mailtoUrl };
    default:
      return { composeUrl: null, mailtoUrl };
  }
}

export type EmailConfirmationShown = {
  status: "confirmed" | "skipped" | "not_applicable" | "pending";
  nameClass?: "domain" | "workspace";
  dkimDomain?: string;
  label: string;
};

export function shownEmailConfirmation(c: EmailConfirmationView): EmailConfirmationShown {
  return {
    status: c.status,
    ...(c.status === "confirmed" ? { nameClass: c.nameClass, dkimDomain: c.dkimDomain } : {}),
    label: emailConfirmationLabel(c),
  };
}

/** What a sealed intent says; an intent from before v0.7.0 (v3) has no field, so the feature did not apply. */
export function sealedEmailConfirmation(canonicalIntentJson: string | null | undefined): IntentEmailConfirmation {
  const c = canonicalIntentJson ? (JSON.parse(canonicalIntentJson) as { emailConfirmation?: IntentEmailConfirmation }).emailConfirmation : undefined;
  return c ?? { status: "not_applicable" };
}

/** The state of a signer who has not signed yet: needed and after_passkey are both "pending". */
export function pendingEmailConfirmation(s: SignerEmailState): EmailConfirmationView {
  if (s.state === "confirmed") {
    return { status: "confirmed", nameClass: s.nameClass, dkimDomain: s.dkimDomain, dkimSelector: "", mailSha256: "", receivedAt: s.confirmedAt };
  }
  return s.state === "skipped" ? { status: "skipped", reason: "signer_cannot_send" } : s.state === "not_applicable" ? { status: "not_applicable" } : { status: "pending" };
}
