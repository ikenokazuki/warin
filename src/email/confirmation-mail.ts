// Decides whether a received mail confirms "invited address x passkey" (design 5.4), and re-checks the
// stored minimized mail later. DB-free: shared by the server and the offline verifier.
import { sameMailbox } from "./address.ts";
import {
  type DkimKey,
  type DkimSignature,
  parseDkimKeyRecord,
  parseDkimSignature,
  signedHeaders,
  verifyDkimSignature,
} from "./dkim.ts";
import {
  containsConfirmationNumber,
  decodedSubject,
  MailParseError,
  type ParsedMail,
  parseMail,
  singleFromAddress,
} from "./mime.ts";
import { classifyDkimDomain, type DkimNameClass, dkimKeyName } from "./name-class.ts";

/** TXT records of the name, each record's strings joined. Throws when not found or timed out. */
export type DkimKeyResolver = (name: string) => Promise<string[]>;

/** The only Subject a confirmation mail may carry: a reply ("Re:") or forward ("Fwd:") would carry the issuer's text. */
export const CONFIRMATION_SUBJECT = "メールアドレスの確認";

export function buildConfirmationMail(opts: { serviceHost: string; number: string }): { subject: string; body: string } {
  return {
    subject: CONFIRMATION_SUBJECT,
    body: `${opts.serviceHost} で、このアドレスのパスキーを登録しました。確認番号: ${opts.number}`,
  };
}

export type ConfirmationErrorCode =
  | "MAIL_UNPARSABLE"
  | "FROM_MISMATCH"
  | "SUBJECT_MISMATCH"
  | "NUMBER_NOT_FOUND"
  | "DKIM_UNVERIFIED"
  | "DKIM_MICROSOFT365_TENANT"
  | "DKIM_WORKSPACE_UNSUPPORTED_DOMAIN";

export type MailCheckResult =
  | {
      ok: true;
      from: string;
      nameClass: "domain" | "workspace";
      dkimDomain: string;
      dkimSelector: string;
      keyRecord: string;
      minimized: Uint8Array;
    }
  | { ok: false; code: ConfirmationErrorCode; from: string | null };

const MAX_SIGNATURES = 5;
const MAX_KEY_LOOKUPS = 3;

const domainOf = (address: string): string => address.slice(address.lastIndexOf("@") + 1);

// Needed to read the body, so the minimized mail keeps them even when unsigned. No other unsigned header is kept.
const MIME_HEADERS = new Set(["mime-version", "content-type", "content-transfer-encoding"]);

/** parseMail, refusing a second top-level MIME header of a kind (which one is read would be ambiguous). */
function parseConfirmationMail(raw: Uint8Array): ParsedMail {
  const mail = parseMail(raw);
  for (const name of MIME_HEADERS) {
    if (mail.headers.filter((h) => h.lowerName === name).length > 1) throw new MailParseError(`more than one ${name}`);
  }
  return mail;
}

// Usable keys tried per looked-up name (the resolver may also offer joins of split records, see dns.ts).
const MAX_KEYS_PER_NAME = 4;

/** The TXT records that are usable keys for the signature's algorithm, in order. A failed lookup is "no key". */
async function lookupKeys(
  sig: DkimSignature,
  name: string,
  resolveKey: DkimKeyResolver,
): Promise<{ key: DkimKey; record: string }[]> {
  let records: string[];
  try {
    records = await resolveKey(name);
  } catch {
    return [];
  }
  const k = sig.a === "rsa-sha256" ? "rsa" : "ed25519";
  return records
    .flatMap((record) => {
      const key = parseDkimKeyRecord(record);
      return key?.k === k ? [{ key, record }] : [];
    })
    .slice(0, MAX_KEYS_PER_NAME);
}

export async function checkConfirmationMail(
  raw: Uint8Array,
  opts: { expectedFrom: string | null; number: string; resolveKey: DkimKeyResolver; now: Date },
): Promise<MailCheckResult> {
  let from: string | null = null;
  try {
    const mail = parseConfirmationMail(raw);
    from = singleFromAddress(mail);
    if (from === null || (opts.expectedFrom !== null && !sameMailbox(from, opts.expectedFrom))) {
      return { ok: false, code: "FROM_MISMATCH", from };
    }
    if (decodedSubject(mail) !== CONFIRMATION_SUBJECT) return { ok: false, code: "SUBJECT_MISMATCH", from };
    if (!containsConfirmationNumber(mail, opts.number, { includeSubject: false })) {
      return { ok: false, code: "NUMBER_NOT_FOUND", from };
    }
    const fromDomain = domainOf(from);
    const candidates: { sig: DkimSignature; name: string; nameClass: "domain" | "workspace" }[] = [];
    const seen = new Set<DkimNameClass>();
    for (const h of mail.headers.filter((x) => x.lowerName === "dkim-signature").slice(0, MAX_SIGNATURES)) {
      const sig = parseDkimSignature(h);
      if (!sig || sig.l !== null || !sig.h.includes("subject")) continue;
      if (sig.x !== null && sig.x * 1000 < opts.now.getTime()) continue;
      const name = dkimKeyName(sig);
      if (name === null) continue;
      const nameClass = classifyDkimDomain(fromDomain, sig.d);
      seen.add(nameClass);
      if (nameClass === "domain" || nameClass === "workspace") candidates.push({ sig, name, nameClass });
    }
    const ordered = [...candidates.filter((c) => c.nameClass === "domain"), ...candidates.filter((c) => c.nameClass === "workspace")];
    for (const { sig, name, nameClass } of ordered.slice(0, MAX_KEY_LOOKUPS)) {
      let found: { key: DkimKey; record: string } | null = null;
      for (const candidate of await lookupKeys(sig, name, opts.resolveKey)) {
        if (await verifyDkimSignature(mail, sig, candidate.key)) {
          found = candidate;
          break;
        }
      }
      if (!found) continue;
      const minimized = minimizeMail(mail, sig);
      // the verifier's own check, so the server never keeps a mail the verifier would refuse
      const again = await verifyStoredConfirmationMail(minimized, found.record, {
        expectedFrom: from,
        number: opts.number,
        dkimDomain: sig.d,
        dkimSelector: sig.s,
      });
      if (!again.ok) return { ok: false, code: again.reason === "NUMBER_MISMATCH" ? "NUMBER_NOT_FOUND" : "DKIM_UNVERIFIED", from };
      return { ok: true, from, nameClass, dkimDomain: sig.d, dkimSelector: sig.s, keyRecord: found.record, minimized };
    }
    const code = seen.has("microsoft365")
      ? "DKIM_MICROSOFT365_TENANT"
      : seen.has("workspace_unsupported")
        ? "DKIM_WORKSPACE_UNSUPPORTED_DOMAIN"
        : "DKIM_UNVERIFIED";
    return { ok: false, code, from };
  } catch {
    return { ok: false, code: "MAIL_UNPARSABLE", from }; // never throw on hostile input
  }
}

/**
 * The signature's own header first, then the headers it covers and then the unsigned top-level MIME headers
 * (each group in original order), a blank line and the body.
 */
export function minimizeMail(mail: ParsedMail, sig: DkimSignature): Uint8Array {
  const signed = new Set(signedHeaders(mail, sig));
  signed.delete(sig.header);
  const mime = mail.headers.filter((h) => MIME_HEADERS.has(h.lowerName) && !signed.has(h));
  const lines = [sig.header, ...mail.headers.filter((h) => signed.has(h)), ...mime].map((h) => `${h.raw}\r\n`).join("");
  return Buffer.concat([Buffer.from(`${lines}\r\n`, "latin1"), mail.body]);
}

export type StoredMailCheck =
  | { ok: true; nameClass: DkimNameClass }
  | {
      ok: false;
      reason: "UNPARSABLE" | "SIGNATURE_NOT_FOUND" | "DKIM_FAILED" | "FROM_MISMATCH" | "SUBJECT_MISMATCH" | "NUMBER_MISMATCH";
    };

/** For the verifier: re-checks a stored minimized mail with the stored key record. The verifier judges the class. */
export async function verifyStoredConfirmationMail(
  minimized: Uint8Array,
  keyRecord: string,
  opts: { expectedFrom: string; number: string; dkimDomain: string; dkimSelector: string },
): Promise<StoredMailCheck> {
  try {
    const mail = parseConfirmationMail(minimized);
    const d = opts.dkimDomain.toLowerCase();
    const s = opts.dkimSelector.toLowerCase();
    const sig = mail.headers
      .filter((h) => h.lowerName === "dkim-signature")
      .map((h) => parseDkimSignature(h))
      .find((x) => x !== null && x.d === d && x.s.toLowerCase() === s && x.l === null);
    if (!sig) return { ok: false, reason: "SIGNATURE_NOT_FOUND" };
    // Only what minimizeMail keeps: an added unsigned header (a Subject with a number, say) would otherwise be read.
    if (!Buffer.from(minimizeMail(mail, sig)).equals(minimized)) return { ok: false, reason: "DKIM_FAILED" };
    const key = parseDkimKeyRecord(keyRecord);
    if (!key || !(await verifyDkimSignature(mail, sig, key))) return { ok: false, reason: "DKIM_FAILED" };
    const from = singleFromAddress(mail);
    if (from === null || !sameMailbox(from, opts.expectedFrom)) return { ok: false, reason: "FROM_MISMATCH" };
    if (!sig.h.includes("subject") || decodedSubject(mail) !== CONFIRMATION_SUBJECT) {
      return { ok: false, reason: "SUBJECT_MISMATCH" };
    }
    if (!containsConfirmationNumber(mail, opts.number, { includeSubject: false })) {
      return { ok: false, reason: "NUMBER_MISMATCH" };
    }
    return { ok: true, nameClass: classifyDkimDomain(domainOf(from), sig.d) };
  } catch {
    return { ok: false, reason: "UNPARSABLE" }; // never throw: bad bytes and unexpected errors alike
  }
}
