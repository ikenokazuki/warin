// The confirmation mail in a package (design 5.4): checked offline here, then optionally against the DKIM key in DNS now.
import { isDeepStrictEqual } from "node:util";
import { sha256Hex } from "../crypto/hashing.ts";
import { type DkimKeyResolver, verifyStoredConfirmationMail } from "../email/confirmation-mail.ts";
import { confirmationNumberOf } from "../email/confirmation-number.ts";
import { parseDkimKeyRecord } from "../email/dkim.ts";
import { type DkimNameClass, dkimKeyName } from "../email/name-class.ts";
import type { EvidenceManifest } from "./package.ts";
import { EMAIL_CONFIRMATION_FILE_NAMES, SIGNER_CONSENT_FILE_NAMES } from "./signer-consent.ts";
import type { EvidenceVerificationReport, TrustBundleVerifyStatus } from "./verifier.ts";

export interface EmailConfirmationCheck {
  signerId: string;
  sequence: number;
  state: "confirmed" | "skipped" | "not_applicable";
  status: TrustBundleVerifyStatus;
  detail: string;
  nameClass?: DkimNameClass;
  dkimDomain?: string;
  keyLookup?: { name: string; storedPublicKey: string };
}

export type DkimKeyAnswer = { name: string; records: string[] } | { name: string; error: string; code?: string };

const STORED_KEY = "鍵は保存されたものです。第三者の鍵の記録や、同じ鍵で署名された別のメールで確かめられます。";
const UNKNOWN_PAIR = "この版の検証器が知らない、署名の名義とアドレスの組です。";
const SKIPPED = "メールの確認なし（相手方が送れないを選択）";
const NOT_APPLICABLE = "対象外（メールの確認は使われていません）";
const DNS_MATCH = "今の DNS の鍵と一致しました。";
const DNS_NO_MATCH = "今の DNS に同じ鍵がありません。";
const dnsFailed = (code: string | undefined) => `DNS を引けませんでした（${code ?? "エラー"}）。`;
// The name has no TXT record (NXDOMAIN or no data); any other error (timeout, SERVFAIL, no network) says nothing about the key.
const NOT_FOUND_CODES = new Set(["ENOTFOUND", "ENODATA"]);
export const MAX_DKIM_KEY_LOOKUPS = 16;

/** The key of a TXT record as base64: its p= without whitespace, for any record a DKIM check could use; else null. */
function publicKeyOf(record: string): string | null {
  const key = parseDkimKeyRecord(record);
  return key ? Buffer.from(key.publicKey).toString("base64") : null;
}

interface IntentFields {
  protocol?: unknown;
  signer?: { email?: string };
  emailConfirmation?: {
    status?: unknown;
    nameClass?: string;
    dkimDomain?: string;
    dkimSelector?: string;
    mailSha256?: string;
    receivedAt?: string;
  };
}

/**
 * One signer's confirmation mail, offline. The signed intent is the source of truth: the manifest's entry must be the
 * intent's, field by field. Never throws: a malformed package is invalid.
 */
export async function checkEmailConfirmation(
  signer: EvidenceManifest["signers"][number],
  files: Record<string, Uint8Array>,
  isV5: boolean
): Promise<EmailConfirmationCheck> {
  let state: EmailConfirmationCheck["state"] = "not_applicable";
  const result = (status: TrustBundleVerifyStatus, detail: string, more: Partial<EmailConfirmationCheck> = {}): EmailConfirmationCheck => ({
    signerId: signer.signer_id,
    sequence: signer.sequence,
    state,
    status,
    detail,
    ...more,
  });
  if (!isV5) return result("indeterminate", NOT_APPLICABLE); // jp-contract-evidence-v4 has no confirmation mails
  try {
    const dir = `signer-consents/${String(signer.sequence).padStart(6, "0")}-${signer.signer_id}/`;
    const intent = JSON.parse(Buffer.from(files[dir + SIGNER_CONSENT_FILE_NAMES.intentJson]!).toString("utf8")) as IntentFields;
    const entry: unknown = signer.email_confirmation;
    // Consented before the upgrade, with a v3 intent.
    if (intent.protocol === "contract-sign-intent-v3" && entry === undefined) return result("indeterminate", NOT_APPLICABLE);
    const ic = intent.protocol === "contract-sign-intent-v4" ? intent.emailConfirmation : undefined;
    if (ic?.status !== "confirmed" && ic?.status !== "skipped" && ic?.status !== "not_applicable") {
      return result("invalid", "EMAIL_CONFIRMATION_NOT_IN_INTENT: the signed intent does not say whether the mail was confirmed");
    }
    state = ic.status;
    const mail = files[dir + EMAIL_CONFIRMATION_FILE_NAMES.mail];
    const keyRecord = files[dir + EMAIL_CONFIRMATION_FILE_NAMES.keyRecord];
    if (state === "confirmed" && (!mail || !keyRecord)) {
      const missing = [!mail && EMAIL_CONFIRMATION_FILE_NAMES.mail, !keyRecord && EMAIL_CONFIRMATION_FILE_NAMES.keyRecord].filter(Boolean);
      return result("invalid", `EMAIL_CONFIRMATION_FILES_MISSING: ${missing.join(", ")}`);
    }
    // skipped and not_applicable have the same fields in the intent and the manifest.
    const expected =
      ic.status === "confirmed"
        ? {
            status: ic.status,
            name_class: ic.nameClass,
            dkim_domain: ic.dkimDomain,
            dkim_selector: ic.dkimSelector,
            mail_sha256: ic.mailSha256,
            dkim_key_record_sha256: sha256Hex(keyRecord!),
            received_at: ic.receivedAt,
            email: intent.signer?.email,
          }
        : ic;
    if (!isDeepStrictEqual(entry, expected)) {
      return result("invalid", "EMAIL_CONFIRMATION_MANIFEST_MISMATCH: the manifest's email_confirmation is not the signed intent's");
    }
    if (state === "skipped") return result("indeterminate", SKIPPED);
    if (state === "not_applicable") return result("indeterminate", NOT_APPLICABLE);

    if (sha256Hex(mail!) !== ic.mailSha256) return result("invalid", "EMAIL_CONFIRMATION_MAIL_HASH_MISMATCH");
    const keyText = Buffer.from(keyRecord!).toString("utf8");
    const checked = await verifyStoredConfirmationMail(mail!, keyText, {
      expectedFrom: intent.signer!.email!,
      number: confirmationNumberOf(signer.consent.signer_key_fingerprint),
      dkimDomain: ic.dkimDomain!,
      dkimSelector: ic.dkimSelector!,
    });
    if (!checked.ok) return result("invalid", `EMAIL_CONFIRMATION_MAIL_INVALID: ${checked.reason}`);
    const found = { nameClass: checked.nameClass, dkimDomain: ic.dkimDomain! };
    if (checked.nameClass !== "domain" && checked.nameClass !== "workspace") return result("indeterminate", UNKNOWN_PAIR, found);
    const name = dkimKeyName({ s: ic.dkimSelector!, d: ic.dkimDomain! });
    return result("indeterminate", STORED_KEY, { ...found, ...(name ? { keyLookup: { name, storedPublicKey: publicKeyOf(keyText)! } } : {}) });
  } catch (err) {
    return result("invalid", `EMAIL_CONFIRMATION_MALFORMED: ${err instanceof Error ? err.message : String(err)}`);
  }
}

const withEmailConfirmations = (report: EvidenceVerificationReport, f: (c: EmailConfirmationCheck) => EmailConfirmationCheck) => ({
  ...report,
  checks: { ...report.checks, emailConfirmations: report.checks.emailConfirmations.map(f) },
});

/** The DKIM key names to look up, each once, at most 16. */
export function dkimKeyLookupsOf(report: EvidenceVerificationReport): string[] {
  return [...new Set(report.checks.emailConfirmations.flatMap((c) => (c.keyLookup ? [c.keyLookup.name] : [])))].slice(0, MAX_DKIM_KEY_LOOKUPS);
}

/**
 * A key found in DNS now makes its check valid; any other answer leaves it indeterminate, saying whether DNS answered
 * without the key or could not be looked up. A name not looked up stays as it is.
 */
export function applyDkimKeyAnswers(report: EvidenceVerificationReport, answers: DkimKeyAnswer[]): EvidenceVerificationReport {
  return withEmailConfirmations(report, (c) => {
    const answer = c.keyLookup && answers.find((a) => a.name === c.keyLookup!.name);
    if (!answer) return c;
    if ("error" in answer) return { ...c, detail: c.detail + (NOT_FOUND_CODES.has(answer.code ?? "") ? DNS_NO_MATCH : dnsFailed(answer.code)) };
    const matched = answer.records.some((r) => publicKeyOf(r) === c.keyLookup!.storedPublicKey);
    return matched ? { ...c, status: "valid", detail: DNS_MATCH } : { ...c, detail: c.detail + DNS_NO_MATCH };
  });
}

export function markDkimKeysNotChecked(report: EvidenceVerificationReport, detail: string): EvidenceVerificationReport {
  return withEmailConfirmations(report, (c) => (c.keyLookup ? { ...c, detail: c.detail + detail } : c));
}

/** Looks the names up in parallel (the resolver bounds each lookup's time). */
export function lookUpDkimKeys(names: string[], resolveTxt: DkimKeyResolver): Promise<DkimKeyAnswer[]> {
  return Promise.all(
    names.map(async (name): Promise<DkimKeyAnswer> => {
      try {
        return { name, records: await resolveTxt(name) };
      } catch (err) {
        const code = (err as { code?: unknown } | null)?.code;
        return { name, error: err instanceof Error ? err.message : String(err), ...(typeof code === "string" ? { code } : {}) };
      }
    })
  );
}

export async function matchDkimKeysWithDns(report: EvidenceVerificationReport, resolveTxt: DkimKeyResolver): Promise<EvidenceVerificationReport> {
  return applyDkimKeyAnswers(report, await lookUpDkimKeys(dkimKeyLookupsOf(report), resolveTxt));
}
