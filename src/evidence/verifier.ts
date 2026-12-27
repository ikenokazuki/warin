import { unzipSync } from "fflate";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { decodeStrictCbor } from "../crypto/canonicalization.ts";
import { sha256Hex, sha384Hex, timingSafeEqualHex } from "../crypto/hashing.ts";
import { listDocTimestamps, MAX_TIMESTAMP_STEPS, rebuildTimestampedPdf, rebuildTimestampSteps } from "../pdf/doc-timestamp.ts";
import { renderFinalPdf } from "../pdf/final-pdf.ts";
import type { StampFieldRecord } from "../pdf/render.ts";
import { verifyAuditChainWithRedactions, type RedactedAuditRange, type StoredAuditEvent } from "./audit-chain.ts";
import {
  checkBitcoinAnchor,
  notProvidedAnchorCheck,
  type BitcoinAnchorCheck,
  type ExplorerHeaderAnswer,
} from "./bitcoin/anchor-check.ts";
import { classifyAccreditation, type AccreditationResult, type AccreditedTsaList } from "./accredited-tsa.ts";
import { checkEmailConfirmation, type EmailConfirmationCheck } from "./email-check.ts";
import { verifyEvidenceRecord, type ErsChainEntry } from "./ers.ts";
import type { EvidenceManifest } from "./package.ts";
import { EMAIL_CONFIRMATION_FILE_NAMES, SIGNER_CONSENT_FILE_NAMES, verifySignerConsentOffline, type SignerConsentFiles } from "./signer-consent.ts";
import {
  buildSaltedCoreCommitment,
  bundledTsaRootPems,
  certificateFromPem,
  verifyTimestampResponseOffline,
  type CoreCommitmentInput,
  type TimestampTokenVerifyResult,
} from "./tsa.ts";

/** Fingerprints in a trust bundle are full SHA-256 hex; a prefix would only ever match nothing. */
export const SHA256_HEX = /^[0-9a-fA-F]{64}$/;

/**
 * The most a package Warin makes can hold once inflated: the final PDF, allowed twice the upload limit (freezing writes
 * object streams out as plain objects; the final one adds stamps and a document timestamp; the frozen PDF is its prefix),
 * plus one package limit for the rest: the completion certificate (about 3 MiB with its font), the consents and the
 * audit log.
 */
export const MAX_EVIDENCE_UNCOMPRESSED_BYTES =
  2 * APP_PROTOCOL_CONSTANTS.MAX_PDF_BYTES + APP_PROTOCOL_CONSTANTS.MAX_EVIDENCE_PACKAGE_BYTES;
/** 9 files plus up to 11 per signer: over 900 signers. */
export const MAX_EVIDENCE_ENTRIES = 10_000;
/**
 * Verify page: the most bytes of any other entry the verifier parses (JSON, CBOR, DER). Parsed, a crafted entry of small
 * values costs about 30 (JSON) to 115 (CBOR) times its bytes. Genuine, 20 signers with long titles: 68 KiB at most
 * (completion-certificate.json, about 3.4 KiB per signer, so about 150 signers fit; evidence.cbor 47 KiB).
 */
export const MAX_PARSED_ENTRY_BYTES = 512 * 1024;
/** Verify page: the most bytes of one line of audit-events.jsonl (genuine, 20 signers with long titles: 2.9 KiB). */
export const MAX_AUDIT_LINE_BYTES = 64 * 1024;
/**
 * Verify page: the most lines of audit-events.jsonl, as each line read leaves garbage the GC lets pile up (genuine: the
 * contract's own records and at most one range more each, plus two; 130 lines for 20 signers).
 */
export const MAX_AUDIT_LINES = 10_000;
/**
 * Verify page: each signer's stamps-config.json is the whole contract's stamp fields with every image set so far (a PNG
 * of up to 256 KiB each), so the files grow with the square of the signers. They are bounded by their JSON values, all
 * files together: at most this many `,` `:` `[` `{` bytes (genuine, 20 signers with three stamps each: 34,920; about 110
 * signers with three stamps each fit), and by MAX_STAMPS_CONFIG_BYTES.
 */
export const MAX_STAMPS_CONFIG_MARKS = 1024 * 1024;
/**
 * Verify page: the most bytes of all stamps-config.json together. Parsed, their text costs up to twice its bytes, and as
 * much again in the strings parsed from it. Genuine, 20 signers with three stamps each: 31.7 MiB; their base64 PNGs
 * deflate to about 0.76, so a package within the upload limit holds about 35 MiB of them at most.
 */
export const MAX_STAMPS_CONFIG_BYTES = 40 * 1024 * 1024;
/**
 * Verify page: the most bytes of each other per-signer file but intent.json and email-confirmation.eml, which has
 * MAX_INBOUND_MAIL_BYTES (genuine: 37 B to 3,309 B, ML-DSA-65's signature).
 */
export const MAX_CONSENT_FILE_BYTES = 8 * 1024;
/**
 * Verify page: the most bytes of all parsed entries together but the PDFs and stamps-config.json (genuine, 20 signers with
 * the longest names: 0.69 MiB; each intent.json names every signer, so with the longest names about 44 to 50 signers fit).
 */
export const MAX_PARSED_TOTAL_BYTES = 4 * 1024 * 1024;
/**
 * Verify page: the most bytes of an evidence record (.ers) to parse (genuine: 2.1 KiB per timestamp with the test TSA, up
 * to about 7 KiB with a TSA's certificate chain, so over 70 renewals fit).
 */
export const MAX_EVIDENCE_RECORD_PARSE_BYTES = 512 * 1024;

export const CLI_POINTER = "verify it with the command-line verifier (cli/verify.ts), which has no such cap";

/** The formats this verifier checks: the current one, and v4, which is v5 without confirmation mails. */
const CHECKED_EVIDENCE_FORMATS: ReadonlySet<unknown> = new Set([APP_PROTOCOL_CONSTANTS.EVIDENCE_MANIFEST_PROTOCOL_VERSION, "jp-contract-evidence-v4"]);

/** Evidence formats earlier releases sealed, and the last release whose verifier checks each. */
const EARLIER_EVIDENCE_FORMATS: Readonly<Record<string, string>> = {
  "jp-contract-evidence-v1": "v0.1.0",
  "jp-contract-evidence-v2": "v0.2.1",
  "jp-contract-evidence-v3": "v0.5.0",
};

export type TrustBundleVerifyStatus = "valid" | "invalid" | "indeterminate";

/** Anchors held outside the operator's server. Without one, a package is never reported valid. */
export interface VerifierTrustBundle {
  /** Signer key fingerprints (passkey + ML-DSA-65 key), obtained outside the operator's server. */
  trustedSignerKeyFingerprints?: string[];
  /** Added to the bundled TSA roots (a custom TSA's own root). */
  trustedTsaRootPem?: string;
  /** Also added to the bundled TSA roots: the app passes every custom root ever registered. */
  trustedTsaRootPems?: string[];
  /** The accredited list to judge against now; without one the "now" judgement is not made. */
  accreditedList?: AccreditedTsaList;
  /** SHA-256 of the ZIP as written in the completion notice the signers received. */
  packageSha256?: string;
}

export interface SignerConsentCheck {
  signerId: string;
  sequence: number;
  status: TrustBundleVerifyStatus;
  detail: string;
  signerKeyFingerprint: string;
}

export interface VerificationItemResult {
  status: TrustBundleVerifyStatus;
  detail: string;
}

export interface EvidenceVerificationReport {
  overallStatus: TrustBundleVerifyStatus;
  verifiedAt: string;
  verifierVersion: string;
  /** SHA-256 of the verified ZIP; null when a directory was verified. */
  packageSha256: string | null;
  checks: {
    packageStructure: VerificationItemResult;
    /**
     * docTimestamp: the manifest's record of the final PDF's document timestamp. Given only for a valid result anchored by
     * the ZIP SHA-256 from outside, with a well-formed claim: the embedded token is not verified here.
     */
    documentHash: VerificationItemResult & { docTimestamp?: NonNullable<EvidenceManifest["final_pdf"]["doc_timestamp"]> };
    finalPdfRendering: VerificationItemResult;
    completionCertificate: VerificationItemResult;
    auditChain: VerificationItemResult & { eventCount: number; rootHash: string; disclosedCount: number; redactedCount: number };
    tsaTimestamp: VerificationItemResult & {
      genTime?: string;
      /**
       * Judged when the package was sealed (from the manifest). With accreditationMismatch, given only for a valid result
       * anchored by the ZIP SHA-256 from outside, as docTimestamp: nothing else covers the manifest's claim.
       */
      accreditedAtSeal?: AccreditationResult | null;
      /** Judged by the list the verifier holds now (only when one was given). */
      accreditedNow?: AccreditationResult | null;
      accreditationMismatch?: boolean;
    };
    signerConsents: SignerConsentCheck[];
    /** The confirmation mail per signer. Only an invalid result affects the overall status. */
    emailConfirmations: EmailConfirmationCheck[];
    externalAnchor: VerificationItemResult;
    /** Optional Bitcoin record (OpenTimestamps). Only an invalid result affects the overall status. */
    bitcoinAnchor: BitcoinAnchorCheck;
    /** Optional RFC 4998 evidence record kept beside the ZIP. Only an invalid result affects the overall status. */
    evidenceRecord: VerificationItemResult & { chain: ErsChainEntry[] };
    /** Optional later final PDF: document.pdf plus timestamp steps only. Only an invalid result affects the overall status. */
    pdfPrefix: VerificationItemResult;
  };
  unverifiedItems: string[];
}

/** The .ots proof stored beside the ZIP, and block headers someone fetched for its heights (none: nothing is fetched here). */
export interface BitcoinVerifyInput {
  otsProof?: Uint8Array;
  headerAnswers?: ExplorerHeaderAnswer[];
  notes?: string[];
}

function readPackageEntriesFromDir(dirPath: string): Record<string, Uint8Array> {
  const entries: Record<string, Uint8Array> = {};
  const walk = (cur: string) => {
    for (const name of readdirSync(cur)) {
      const full = join(cur, name);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else {
        const rel = relative(dirPath, full).replace(/\\/g, "/");
        entries[rel] = new Uint8Array(readFileSync(full));
      }
    }
  };
  walk(dirPath);
  return entries;
}

/**
 * fflate allocates each entry at the size its central directory declares (a stored one at its stored size), so the
 * declared sizes are added up in a first pass that inflates nothing.
 */
function unzipWithinCaps(zip: Uint8Array): Record<string, Uint8Array> {
  let total = 0;
  let count = 0;
  unzipSync(zip, {
    filter: (f) => {
      total += Math.max(f.size, f.originalSize);
      if (++count > MAX_EVIDENCE_ENTRIES || total > MAX_EVIDENCE_UNCOMPRESSED_BYTES) {
        throw new Error(`ARCHIVE_TOO_LARGE: over ${MAX_EVIDENCE_ENTRIES} entries or ${MAX_EVIDENCE_UNCOMPRESSED_BYTES} bytes uncompressed; ${CLI_POINTER}`);
      }
      return false;
    },
  });
  return unzipSync(zip);
}

const jsonMarks = (bytes: Uint8Array) => bytes.reduce((n, b) => (b === 0x2c || b === 0x3a || b === 0x5b || b === 0x7b ? n + 1 : n), 0);

/** What is over its parse bound (MAX_PARSED_ENTRY_BYTES and the like), as the rest of a sentence; null when nothing is. */
function entryOverParseBound(files: Record<string, Uint8Array>): string | null {
  let total = 0;
  let stampBytes = 0;
  let stampMarks = 0;
  for (const [name, bytes] of Object.entries(files)) {
    // A genuine PDF is as large as the upload limit allows, so only the inflation cap bounds the PDFs.
    if (name === "document.pdf" || name === "completion-certificate.pdf") continue;
    if (name.endsWith("/stamps-config.json")) {
      if ((stampBytes += bytes.length) > MAX_STAMPS_CONFIG_BYTES) return "the stamps-config.json files are together too large to parse here";
      if ((stampMarks += jsonMarks(bytes)) > MAX_STAMPS_CONFIG_MARKS) return "the stamps-config.json files hold too many values to parse here";
      continue;
    }
    // The log is read a line at a time, under its own bounds; it still counts toward the total.
    const bound =
      name === "audit-events.jsonl"
        ? Infinity
        : name.endsWith(`/${EMAIL_CONFIRMATION_FILE_NAMES.mail}`)
          ? APP_PROTOCOL_CONSTANTS.MAX_INBOUND_MAIL_BYTES
          : name.startsWith("signer-consents/") && !name.endsWith("/intent.json")
            ? MAX_CONSENT_FILE_BYTES
            : MAX_PARSED_ENTRY_BYTES;
    if (bytes.length > bound) return `${name} is too large to parse here`;
    if ((total += bytes.length) > MAX_PARSED_TOTAL_BYTES) return "the files to parse are together too large to parse here";
  }
  return null;
}

/** The lines of a JSONL file, cut at "\n" one at a time without making a text of the whole file; nothing after the last "\n" is a line when empty. */
function* jsonlLines(bytes: Uint8Array): Generator<Uint8Array> {
  for (let start = 0; start < bytes.length; ) {
    const end = bytes.indexOf(0x0a, start);
    yield bytes.subarray(start, end < 0 ? bytes.length : end);
    start = end < 0 ? bytes.length : end + 1;
  }
}

/** The evidence record (.ers) and a later final PDF kept beside the ZIP. */
export interface LongTermVerifyInput {
  evidenceRecord?: Uint8Array;
  pdf?: Uint8Array;
}

/** What engines throw when an allocation fails (Firefox: also a bare string). Never judged by a report's text, which quotes the package. */
export function isOutOfMemory(err: unknown): boolean {
  if (err === "out of memory") return true;
  return err instanceof Error && ["RangeError", "InternalError"].includes(err.name) && /allocation failed|allocation size overflow|out of memory/i.test(err.message);
}

/** Limits for a verifier that runs on someone else's input. */
export interface VerifyOptions {
  /**
   * Leave a ZIP that would inflate past MAX_EVIDENCE_*, or holds an entry, a log line or a total over its parse bound,
   * unchecked; likewise an evidence record over MAX_EVIDENCE_RECORD_PARSE_BYTES. On for the verify page; the CLI has no cap.
   * Running out of memory while copying a whole file is then thrown (isOutOfMemory) instead of making the package invalid.
   */
  capInflatedSize?: boolean;
}

const NOT_PROVIDED = "not provided";
const UTF8 = new TextDecoder();

/**
 * The bundled TSA roots and the person's own. Each of theirs is parsed here, before any check: one that is not a PEM
 * certificate is their input, not the package's, so it throws (naming the entry) instead of becoming the package's verdict.
 */
export function trustedTsaRootPemsOf(trustBundle: VerifierTrustBundle): string[] {
  const given: Array<[string, string]> = [
    ...(trustBundle.trustedTsaRootPems ?? []).map((pem, i): [string, string] => [`trustedTsaRootPems[${i}]`, pem]),
    ...(trustBundle.trustedTsaRootPem ? [["trustedTsaRootPem", trustBundle.trustedTsaRootPem] as [string, string]] : []),
  ];
  for (const [name, pem] of given) {
    try {
      certificateFromPem(pem);
    } catch (err) {
      throw new Error(`TRUSTED_TSA_ROOT_UNREADABLE: ${name} is not a PEM certificate (${err instanceof Error ? err.message : String(err)})`);
    }
  }
  return [...bundledTsaRootPems(), ...given.map(([, pem]) => pem)];
}

/**
 * Fully independent, DB-free and network-free verifier for exported Evidence Packages.
 */
export async function verifyEvidencePackageOffline(
  input: { zipBytes: Uint8Array } | { dirPath: string },
  trustBundle: VerifierTrustBundle = {},
  bitcoin: BitcoinVerifyInput = {},
  longTerm: LongTermVerifyInput = {},
  options: VerifyOptions = {}
): Promise<EvidenceVerificationReport> {
  const verifiedAt = new Date().toISOString();
  const unverifiedItems: string[] = [];
  const trustedTsaRootPems = trustedTsaRootPemsOf(trustBundle);

  let files: Record<string, Uint8Array>;
  try {
    files =
      "zipBytes" in input
        ? options.capInflatedSize
          ? unzipWithinCaps(input.zipBytes)
          : unzipSync(input.zipBytes)
        : readPackageEntriesFromDir(input.dirPath);
  } catch (err) {
    if (options.capInflatedSize && isOutOfMemory(err)) throw err;
    const msg = err instanceof Error ? err.message : "ARCHIVE_READ_FAILED";
    // Over the cap is unchecked, not proven bad.
    if (msg.startsWith("ARCHIVE_TOO_LARGE")) return buildFatalReport(verifiedAt, msg, "indeterminate");
    return buildFatalReport(verifiedAt, `ARCHIVE_UNREADABLE: ${msg}`);
  }
  // Parsing builds many times the bytes it reads: an entry over its bound is unchecked, as over the inflation cap.
  const overBound = options.capInflatedSize ? entryOverParseBound(files) : null;
  if (overBound) return buildFatalReport(verifiedAt, `ARCHIVE_TOO_LARGE: ${overBound}; ${CLI_POINTER}`, "indeterminate");

  const requiredFiles = [
    "document.pdf",
    "completion-certificate.pdf",
    "completion-certificate.json",
    "evidence.cbor",
    "audit-events.jsonl",
  ];
  const missing = requiredFiles.filter((f) => !files[f]);
  if (missing.length > 0) {
    return buildFatalReport(verifiedAt, `MISSING_REQUIRED_FILES: ${missing.join(", ")}`);
  }

  let manifest: EvidenceManifest;
  try {
    manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
    if (!CHECKED_EVIDENCE_FORMATS.has(manifest.protocol_version)) {
      const version: unknown = manifest.protocol_version;
      const release =
        typeof version === "string" && Object.hasOwn(EARLIER_EVIDENCE_FORMATS, version) ? EARLIER_EVIDENCE_FORMATS[version] : undefined;
      // A format an earlier release sealed is unchecked here, not bad: that release's verifier checks it.
      return release
        ? buildFatalReport(
            verifiedAt,
            `OLDER_EVIDENCE_FORMAT: ${manifest.protocol_version} was sealed by an earlier release; verify it with the CLI of Warin ${release} (cli/verify.ts)`,
            "indeterminate"
          )
        : buildFatalReport(verifiedAt, `UNSUPPORTED_PROTOCOL_VERSION: ${manifest.protocol_version}`);
    }
  } catch (err) {
    return buildFatalReport(
      verifiedAt,
      `INVALID_MANIFEST_CBOR: ${err instanceof Error ? err.message : "decode error"}`
    );
  }
  // The maps the checks read without a guard. Any other error while checking is the verifier's own, not a verdict.
  const badMaps = [
    ...(["final_pdf", "frozen_pdf", "completion_certificate", "audit_chain", "tsa"] as const).filter((k) => !isPlainObject(manifest[k])),
    ...(Array.isArray(manifest.signers) && manifest.signers.every(isPlainObject) ? [] : ["signers"]),
  ];
  if (badMaps.length > 0) {
    return buildFatalReport(verifiedAt, `PACKAGE_MALFORMED: the manifest has no ${badMaps.join(", ")} in the shape Warin writes`);
  }

  const packageStructure: VerificationItemResult = {
    status: "valid",
    detail: `Protocol ${manifest.protocol_version} (${manifest.canonicalization})`,
  };

  // 1. Document hash check
  const pdfBytes = files["document.pdf"]!;
  const pdfSha256 = sha256Hex(pdfBytes);
  const pdfSha384 = sha384Hex(pdfBytes);
  // The frozen PDF is not stored: every later step is an incremental update, so it is the start of document.pdf.
  // The size comes from the manifest: CBOR gives one of 2^53 or more as a BigInt, which subarray would throw on.
  const frozenSize: unknown = manifest.frozen_pdf.size_bytes;
  const frozenSizeOk = Number.isSafeInteger(frozenSize) && (frozenSize as number) > 0 && (frozenSize as number) <= pdfBytes.length;
  const frozenPdfBytes = frozenSizeOk ? pdfBytes.subarray(0, frozenSize as number) : new Uint8Array(0);
  const frozenPdfSha256 = sha256Hex(frozenPdfBytes);
  const frozenOk = frozenSizeOk && timingSafeEqualHex(frozenPdfSha256, manifest.frozen_pdf.sha256);
  const docHashOk =
    timingSafeEqualHex(pdfSha256, manifest.final_pdf.sha256) &&
    timingSafeEqualHex(pdfSha384, manifest.final_pdf.sha384) &&
    pdfBytes.length === manifest.final_pdf.size_bytes &&
    frozenOk;

  const documentHash: VerificationItemResult = docHashOk
    ? { status: "valid", detail: `Final and frozen PDF hashes match (${pdfBytes.length} bytes final)` }
    : { status: "invalid", detail: "Final or frozen PDF hash/size mismatch against Evidence Manifest" };

  // 2. The final PDF must be exactly the frozen PDF plus the stamps each signer consented to
  // Rendered only from the genuine frozen PDF: from any other start it would rebuild a forged document.pdf itself.
  const finalPdfRendering: VerificationItemResult = frozenOk
    ? await checkFinalPdfRendering(files, manifest, frozenPdfBytes, pdfSha256, options)
    : { status: "invalid", detail: "FROZEN_PDF_MISMATCH: the start of document.pdf is not the frozen PDF in the manifest" };

  // 5. Completion Certificate JSON & PDF verification
  const certJsonSha = sha256Hex(files["completion-certificate.json"]!);
  const certPdfSha = sha256Hex(files["completion-certificate.pdf"]!);
  const certOk =
    timingSafeEqualHex(certJsonSha, manifest.completion_certificate.json_sha256) &&
    timingSafeEqualHex(certPdfSha, manifest.completion_certificate.pdf_sha256);

  const completionCertificate: VerificationItemResult = certOk
    ? { status: "valid", detail: "Completion certificate JSON & PDF hashes match manifest" }
    : { status: "invalid", detail: "Completion certificate hash mismatch" };

  // The points the package names in the chain, read first so that only they are looked for while the log streams.
  // The certificate names the chain as it was when issued: record eventCount, whose hash must end a line.
  let certificatePoint: { rootHash?: unknown; eventCount?: unknown } | null | undefined;
  try {
    certificatePoint = (JSON.parse(Buffer.from(files["completion-certificate.json"]!).toString("utf8")) as { auditChain?: typeof certificatePoint } | null)
      ?.auditChain;
  } catch {
    certificatePoint = undefined; // not JSON: no point to find
  }
  // The TSA commitment's chain root must end a line too (checked with the token below).
  const meta = files["tsa/response.tsr"] && files["tsa/meta.json"] ? tsaMetaOf(files["tsa/meta.json"]) : undefined;

  // 6. Audit Chain verification, one line at a time: only the previous hash and the two points are kept.
  const halt: { reason?: string; status?: "invalid" | "indeterminate" } = {};
  let certificatePointSequence: unknown;
  let tsaRootIsLineEnd = false;
  const [maxLines, maxLineBytes] = options.capInflatedSize ? [MAX_AUDIT_LINES, MAX_AUDIT_LINE_BYTES] : [Infinity, Infinity];
  function* auditLines(): Generator<StoredAuditEvent | RedactedAuditRange> {
    let n = 0;
    for (const bytes of jsonlLines(files["audit-events.jsonl"]!)) {
      n += 1;
      if (n > maxLines || bytes.length > maxLineBytes) {
        const over = n > maxLines ? `has over ${MAX_AUDIT_LINES} lines` : `has a line over ${MAX_AUDIT_LINE_BYTES} bytes (line ${n})`;
        Object.assign(halt, { status: "indeterminate", reason: `ARCHIVE_TOO_LARGE: audit-events.jsonl ${over}; ${CLI_POINTER}` });
        return;
      }
      const line = parseAuditLine(UTF8.decode(bytes));
      if (!line) {
        Object.assign(halt, { status: "invalid", reason: `PACKAGE_MALFORMED: line ${n} of audit-events.jsonl is not a record or a range` });
        return;
      }
      const [hash, sequence] = "redacted_range" in line ? [line.last_event_hash, line.last_sequence] : [line.event_hash, line.sequence];
      if (hash === certificatePoint?.rootHash) certificatePointSequence = sequence;
      if (hash === meta?.coreInput.auditChainRoot) tsaRootIsLineEnd = true;
      yield line;
    }
  }
  const auditRes = verifyAuditChainWithRedactions(auditLines());
  if (halt.reason) return buildFatalReport(verifiedAt, halt.reason, halt.status);
  const certificatePointOk = typeof certificatePoint?.eventCount === "number" && certificatePointSequence === certificatePoint.eventCount;
  const auditMatchesManifest =
    auditRes.valid &&
    certificatePointOk &&
    auditRes.checkedCount === manifest.audit_chain.event_count &&
    auditRes.disclosedCount === manifest.audit_chain.disclosed_event_count &&
    timingSafeEqualHex(auditRes.rootHash, manifest.audit_chain.root_hash);

  const auditChain: EvidenceVerificationReport["checks"]["auditChain"] = {
    status: auditMatchesManifest ? "valid" : "invalid",
    detail: auditMatchesManifest
      ? `Verified ${auditRes.checkedCount} chained events (${auditRes.disclosedCount} disclosed, ${auditRes.redactedCount} redacted)`
      : (auditRes.error ??
        (certificatePointOk
          ? "Audit root hash or count mismatch against manifest"
          : "CERTIFICATE_CHAIN_POINT_NOT_A_LINE_END: no line ends at the completion certificate's audit chain root")),
    eventCount: auditRes.checkedCount,
    rootHash: auditRes.rootHash,
    disclosedCount: auditRes.disclosedCount,
    redactedCount: auditRes.redactedCount,
  };

  // 7. RFC 3161 TSA verification (optional / non-blocking)
  let tsaTimestamp: EvidenceVerificationReport["checks"]["tsaTimestamp"];
  /** Certificate expiry of the ZIP's own token, only when this verifier verified it. */
  let innerTokenNotAfter: string | undefined;
  if (meta === null) {
    tsaTimestamp = { status: "invalid", detail: "TSA_META_MALFORMED: tsa/meta.json is not in the shape Warin writes" };
  } else if (meta) {
    const commitment = buildSaltedCoreCommitment(
      meta.coreInput,
      new Uint8Array(Buffer.from(meta.commitmentSaltB64, "base64"))
    );
    // The token covers coreInput, not this package, and the manifest records the token: each value must be this
    // package's, or another contract's tsa/ files would pass for its own.
    const core = meta.coreInput;
    const t = manifest.tsa;
    const notOfThisPackage = [
      core.contractId !== manifest.contract_id && "contractId",
      core.documentVersion !== manifest.document_version && "documentVersion",
      core.finalPdfSha256 !== pdfSha256 && "finalPdfSha256",
      core.frozenPdfSha256 !== manifest.frozen_pdf.sha256 && "frozenPdfSha256",
      JSON.stringify(core.signerIntentSha256) !== JSON.stringify(manifest.signers.map((s) => s.consent?.intent_sha256)) &&
        "signerIntentSha256",
      !tsaRootIsLineEnd && "auditChainRoot",
      t.token_sha256 !== sha256Hex(files["tsa/response.tsr"]!) && "tsa.token_sha256",
      t.message_imprint !== meta.messageImprint && "tsa.message_imprint",
      t.commitment_salt_b64 !== meta.commitmentSaltB64 && "tsa.commitment_salt_b64",
      t.commitment_version !== commitment.commitmentVersion && "tsa.commitment_version",
    ].filter((k) => k !== false);
    const token: TimestampTokenVerifyResult =
      notOfThisPackage.length > 0
        ? { status: "invalid", reason: `TSA_NOT_OF_THIS_PACKAGE: ${notOfThisPackage.join(", ")}` }
        : await verifyTimestampResponseOffline({
            tsrDer: files["tsa/response.tsr"]!,
            commitmentPreimage: commitment.preimageBytes,
            expectedMessageImprint: new Uint8Array(Buffer.from(meta.messageImprint, "hex")),
            expectedNonceHex: meta.nonce,
            trustedRootPems: trustedTsaRootPems,
          });
    // The times the manifest records must be the token's (null: the seal recorded none, as when it could not verify it).
    const timesDiffer =
      (token.status === "valid" || token.noPathToTrustedRoot === true) &&
      ((t.gen_time !== null && t.gen_time !== token.genTimeIso) || (t.cert_not_after !== null && t.cert_not_after !== token.signerNotAfterIso));
    const tsaVerify: TimestampTokenVerifyResult = timesDiffer
      ? { status: "invalid", reason: "TSA_NOT_OF_THIS_PACKAGE: tsa.gen_time or tsa.cert_not_after" }
      : token;
    if (token.status !== "valid" && notOfThisPackage.length === 0 && manifest.tsa.status === "verification_failed") {
      // Kept at seal though it did not verify then (the TSA may have moved to a CA the roots do not cover): unchecked, not bad.
      // Only the token's own check is softened: another contract's files and times other than the token's stay invalid.
      tsaTimestamp = { status: "indeterminate", detail: `TSA_NOT_VERIFIED_AT_SEAL: the token could not be verified at sealing either (${tsaVerify.reason})` };
      unverifiedItems.push("第三者RFC 3161タイムスタンプ未検証（封印時にも検証できなかったトークン）");
    } else if (tsaVerify.noPathToTrustedRoot && manifest.tsa.kind === "custom") {
      // The operator's own TSA, whose certificate the person did not pass: unchecked, not bad. Everything before the chain passed.
      tsaTimestamp = {
        status: "indeterminate",
        detail: `TSA_CUSTOM_ROOT_NOT_GIVEN: the token is from the operator's own TSA and reaches none of the given roots; pass the operator's certificate in --trust-bundle (trustedTsaRootPem or trustedTsaRootPems) to check it (${tsaVerify.reason})`,
      };
      unverifiedItems.push("第三者RFC 3161タイムスタンプ未検証（独自の TSA の証明書が渡されていない）");
    } else if (tsaVerify.status !== "valid") {
      // An unverified token never carries an accreditation claim.
      tsaTimestamp = { status: tsaVerify.status, detail: tsaVerify.reason };
    } else {
      innerTokenNotAfter = tsaVerify.signerNotAfterIso;
      const claim = manifest.tsa.accredited as ClaimFields | null | undefined;
      // A claim that is present but malformed is reported as a mismatch and never shown.
      const malformed = isMalformedClaim(claim);
      const wellFormed = !!claim && !malformed;
      const accreditedAtSeal: AccreditationResult | null = wellFormed
        ? { serviceId: claim.service_id as string, serviceName: claim.service_name as string, listDate: claim.list_date as string }
        : null;
      const judgeNow = trustBundle.accreditedList !== undefined && !!tsaVerify.signerCertificateDer && !!tsaVerify.genTimeIso;
      const accreditedNow = judgeNow
        ? classifyAccreditation(trustBundle.accreditedList!, tsaVerify.signerCertificateDer!, new Date(tsaVerify.genTimeIso!))
        : null;
      const differs =
        judgeNow &&
        (accreditedNow === null || accreditedAtSeal === null
          ? accreditedNow !== accreditedAtSeal
          : accreditedNow.serviceId !== accreditedAtSeal.serviceId || accreditedNow.serviceName !== accreditedAtSeal.serviceName);
      tsaTimestamp = {
        status: tsaVerify.status,
        detail: tsaVerify.reason,
        ...(tsaVerify.genTimeIso ? { genTime: tsaVerify.genTimeIso } : {}),
        accreditedAtSeal,
        ...(judgeNow ? { accreditedNow } : {}),
        accreditationMismatch: malformed || differs,
      };
    }
  } else {
    tsaTimestamp = {
      status: "indeterminate",
      detail: `No attached RFC 3161 timestamp (${manifest.tsa.status})`,
    };
    unverifiedItems.push("第三者RFC 3161タイムスタンプ未添付");
  }

  // 8. Passkey and ML-DSA-65 consent per signer: invalid fails the package
  const signerConsents: SignerConsentCheck[] = [];
  const isV5 = manifest.protocol_version === APP_PROTOCOL_CONSTANTS.EVIDENCE_MANIFEST_PROTOCOL_VERSION;
  for (const signer of manifest.signers) {
    const dir = `signer-consents/${String(signer.sequence).padStart(6, "0")}-${signer.signer_id}/`;
    const picked = Object.fromEntries(
      Object.entries(SIGNER_CONSENT_FILE_NAMES).map(([key, name]) => [key, files[dir + name]])
    ) as Partial<SignerConsentFiles>;
    const missingConsent = Object.entries(picked).filter(([, v]) => !v).map(([k]) => k);
    if (!signer.consent || missingConsent.length > 0) {
      signerConsents.push({
        signerId: signer.signer_id,
        sequence: signer.sequence,
        status: "invalid",
        detail: `SIGNER_CONSENT_EVIDENCE_MISSING: ${signer.consent ? missingConsent.join(", ") : "manifest consent"}`,
        signerKeyFingerprint: "",
      });
      continue;
    }
    const res = await verifySignerConsentOffline({
      files: picked as SignerConsentFiles,
      manifest: signer.consent,
      signerId: signer.signer_id,
      sequence: signer.sequence,
      frozenPdfSha256,
      contractId: manifest.contract_id,
      documentVersion: manifest.document_version,
      signerSequences: manifest.signers.map((s) => s.sequence),
      // A v5 signer without email_confirmation consented before the upgrade, with a v3 intent.
      expectedIntentProtocol: isV5 && signer.email_confirmation !== undefined ? "contract-sign-intent-v4" : "contract-sign-intent-v3",
    });
    signerConsents.push({
      signerId: signer.signer_id,
      sequence: signer.sequence,
      status: res.status,
      detail: res.reason,
      signerKeyFingerprint: res.signerKeyFingerprint,
    });
  }

  // 8b. The confirmation mail per signer, against the signed intent
  const emailConfirmations = await Promise.all(manifest.signers.map((s) => checkEmailConfirmation(s, files, isV5)));

  // 9. External anchor: the ZIP hash from the completion notice, or every signer's key fingerprint
  const packageSha256 = "zipBytes" in input ? sha256Hex(input.zipBytes) : null;
  const externalAnchor = checkExternalAnchor(trustBundle, packageSha256, signerConsents);
  if (externalAnchor.status !== "valid") unverifiedItems.push(externalAnchor.detail);

  // 10. Optional Bitcoin record: the proof must commit to this very ZIP
  const anchorCheck = bitcoin.otsProof
    ? checkBitcoinAnchor(bitcoin.otsProof, packageSha256, bitcoin.headerAnswers ?? [])
    : notProvidedAnchorCheck();
  const bitcoinAnchor: BitcoinAnchorCheck = { ...anchorCheck, notes: [...anchorCheck.notes, ...(bitcoin.notes ?? [])] };

  // 11. Optional evidence record: its first archive timestamp must cover this very ZIP
  // Parsed, a crafted record of small elements costs about 80 times its bytes: over the bound it is unchecked, not bad.
  const evidenceRecord =
    options.capInflatedSize && (longTerm.evidenceRecord?.length ?? 0) > MAX_EVIDENCE_RECORD_PARSE_BYTES
      ? { status: "indeterminate" as const, detail: `ARCHIVE_TOO_LARGE: the evidence record is too large to parse here; ${CLI_POINTER}`, chain: [] }
      : await checkEvidenceRecord(longTerm.evidenceRecord, packageSha256, {
          trustedRootPems: trustedTsaRootPems,
          ...(trustBundle.accreditedList ? { accreditedList: trustBundle.accreditedList } : {}),
          ...(innerTokenNotAfter ? { innerTokenNotAfter } : {}),
        });

  // 12. Optional later final PDF: the ZIP's document.pdf plus timestamp steps only
  const pdfPrefix = longTerm.pdf ? await checkPdfPrefix(pdfBytes, longTerm.pdf, options) : { status: "indeterminate" as const, detail: NOT_PROVIDED };

  // Overall status rollup
  const statuses: TrustBundleVerifyStatus[] = [
    packageStructure.status,
    documentHash.status,
    finalPdfRendering.status,
    completionCertificate.status,
    auditChain.status,
    externalAnchor.status,
    ...(tsaTimestamp.status === "invalid" ? (["invalid"] as const) : []),
    ...(bitcoinAnchor.status === "invalid" ? (["invalid"] as const) : []),
    ...(evidenceRecord.status === "invalid" ? (["invalid"] as const) : []),
    ...(pdfPrefix.status === "invalid" ? (["invalid"] as const) : []),
    ...(emailConfirmations.some((c) => c.status === "invalid") ? (["invalid"] as const) : []),
    ...signerConsents.map((c) => c.status),
  ];

  let overallStatus: TrustBundleVerifyStatus = "valid";
  if (statuses.includes("invalid")) {
    overallStatus = "invalid";
  } else if (statuses.includes("indeterminate")) {
    overallStatus = "indeterminate";
  }

  // Nothing checked here covers the manifest's records (doc_timestamp, and the TSA's accreditation at seal time) but the
  // ZIP SHA-256 given from outside (one that differs makes the result invalid); signer key fingerprints do not cover
  // them, and the embedded document timestamp is not verified yet.
  const anchored = overallStatus === "valid" && !!trustBundle.packageSha256 && packageSha256 !== null;
  const docTs = manifest.final_pdf.doc_timestamp;
  const showDocTs = anchored && !!docTs && !isMalformedClaim(docTs.accredited);
  if (!anchored) {
    // The verifier's own judgement (accreditedNow) stays.
    delete tsaTimestamp.accreditedAtSeal;
    delete tsaTimestamp.accreditationMismatch;
  }

  return {
    overallStatus,
    verifiedAt,
    verifierVersion: "0.10.0",
    packageSha256,
    checks: {
      packageStructure,
      documentHash: showDocTs ? { ...documentHash, docTimestamp: docTs } : documentHash,
      finalPdfRendering,
      completionCertificate,
      auditChain,
      tsaTimestamp,
      signerConsents,
      emailConfirmations,
      externalAnchor,
      bitcoinAnchor,
      evidenceRecord,
      pdfPrefix,
    },
    unverifiedItems,
  };
}

const isPlainObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** One line of audit-events.jsonl; null when it is not a JSON object with the fields the chain check reads as strings. */
function parseAuditLine(line: string): StoredAuditEvent | RedactedAuditRange | null {
  let obj: unknown;
  try {
    obj = JSON.parse(line);
  } catch {
    return null;
  }
  if (!isPlainObject(obj)) return null;
  if ("redacted_range" in obj) return obj as unknown as RedactedAuditRange;
  if (![obj["event_cbor_b64"], obj["previous_hash"], obj["event_hash"]].every((v) => typeof v === "string")) return null;
  return { ...(obj as unknown as StoredAuditEvent), event_cbor: new Uint8Array(Buffer.from(obj["event_cbor_b64"] as string, "base64")) };
}

interface TsaMeta {
  commitmentSaltB64: string;
  messageImprint: string;
  nonce: string | null;
  coreInput: CoreCommitmentInput;
}

/** tsa/meta.json; null when it is not a JSON object with the fields the TSA check reads, of the types Warin writes. */
function tsaMetaOf(bytes: Uint8Array): TsaMeta | null {
  let meta: unknown;
  try {
    meta = JSON.parse(Buffer.from(bytes).toString("utf8"));
  } catch {
    return null;
  }
  if (!isPlainObject(meta) || !isPlainObject(meta["coreInput"])) return null;
  const c = meta["coreInput"];
  const strings = [meta["commitmentSaltB64"], meta["messageImprint"], c["contractId"], c["finalPdfSha256"], c["frozenPdfSha256"], c["auditChainRoot"]];
  const intents = c["signerIntentSha256"];
  const ok =
    strings.every((v) => typeof v === "string") &&
    (meta["nonce"] === null || typeof meta["nonce"] === "string") &&
    Number.isSafeInteger(c["documentVersion"]) &&
    Array.isArray(intents) &&
    intents.every((v) => typeof v === "string");
  return ok ? (meta as unknown as TsaMeta) : null;
}

type ClaimFields = Partial<Record<"service_id" | "service_name" | "list_date", unknown>>;

/** A claim that is present without all three fields as non-empty strings. */
function isMalformedClaim(claim: ClaimFields | null | undefined): boolean {
  return !!claim && ![claim.service_id, claim.service_name, claim.list_date].every((v) => typeof v === "string" && v !== "");
}

async function checkEvidenceRecord(
  record: Uint8Array | undefined,
  packageSha256: string | null,
  opts: Parameters<typeof verifyEvidenceRecord>[2]
): Promise<EvidenceVerificationReport["checks"]["evidenceRecord"]> {
  if (!record) return { status: "indeterminate", detail: NOT_PROVIDED, chain: [] };
  if (packageSha256 === null) {
    return { status: "indeterminate", detail: "A directory has no ZIP SHA-256 for the evidence record; verify the ZIP itself", chain: [] };
  }
  const res = await verifyEvidenceRecord(record, new Uint8Array(Buffer.from(packageSha256, "hex")), opts);
  // Each entry's accreditation was judged on a verified token; one with an empty field is hidden, as for the ZIP's token.
  const chain = res.chain.map((e) =>
    e.accredited && isMalformedClaim({ service_id: e.accredited.serviceId, service_name: e.accredited.serviceName, list_date: e.accredited.listDate })
      ? { ...e, accredited: null }
      : e
  );
  return { ...res, chain };
}

async function checkPdfPrefix(documentPdf: Uint8Array, pdf: Uint8Array, options: VerifyOptions): Promise<VerificationItemResult> {
  if (pdf.length < documentPdf.length || !Buffer.from(documentPdf).equals(pdf.subarray(0, documentPdf.length))) {
    return { status: "invalid", detail: "PDF_PREFIX_MISMATCH" };
  }
  // Bounds the work on the public endpoint; an over-cap PDF is unchecked, not proven bad.
  if (listDocTimestamps(pdf).length - listDocTimestamps(documentPdf).length > MAX_TIMESTAMP_STEPS) {
    return { status: "indeterminate", detail: "PDF_TOO_MANY_TIMESTAMPS" };
  }
  try {
    // Never a bare prefix match: an appended revision could change page content. Every step is rebuilt byte for byte.
    if (Buffer.from(await rebuildTimestampSteps(documentPdf, pdf)).equals(pdf)) {
      return { status: "valid", detail: "The PDF is document.pdf with only document timestamps and their validation data appended" };
    }
  } catch (err) {
    if (options.capInflatedSize && isOutOfMemory(err)) throw err;
    // An appended part that does not read as timestamp steps is reported below.
  }
  return { status: "invalid", detail: "PDF_APPENDED_CONTENT_NOT_TIMESTAMPS" };
}

async function checkFinalPdfRendering(
  files: Record<string, Uint8Array>,
  manifest: EvidenceManifest,
  frozenPdfBytes: Uint8Array,
  pdfSha256: string,
  options: VerifyOptions
): Promise<VerificationItemResult> {
  try {
    const signers = manifest.signers.map((signer) => {
      const dir = `signer-consents/${String(signer.sequence).padStart(6, "0")}-${signer.signer_id}/`;
      const stampsJson = files[dir + SIGNER_CONSENT_FILE_NAMES.stampsConfigJson];
      if (!stampsJson) throw new Error(`STAMPS_CONFIG_MISSING: ${signer.signer_id}`);
      const fields = (JSON.parse(Buffer.from(stampsJson).toString("utf8")) as StampFieldRecord[]).filter(
        (f) => f.signerId === signer.signer_id
      );
      return { signerId: signer.signer_id, sequence: signer.sequence, stampFields: fields };
    });
    const rendered = await renderFinalPdf(frozenPdfBytes, signers);
    // Never "rendering plus any appended bytes": the one document timestamp and its DSS are rebuilt and compared byte for byte.
    const expected = await rebuildTimestampedPdf(rendered, files["document.pdf"]!);
    if (!timingSafeEqualHex(sha256Hex(expected), pdfSha256)) return { status: "invalid", detail: "FINAL_PDF_RENDERING_MISMATCH" };
    return expected === rendered
      ? { status: "valid", detail: "document.pdf equals the frozen PDF with the consented stamps drawn" }
      : { status: "valid", detail: "document.pdf equals the frozen PDF with the consented stamps drawn and its document timestamp" };
  } catch (err) {
    if (options.capInflatedSize && isOutOfMemory(err)) throw err;
    return {
      status: "invalid",
      detail: `FINAL_PDF_RENDERING_FAILED: ${err instanceof Error ? err.message : "render error"}`,
    };
  }
}

function checkExternalAnchor(
  trustBundle: VerifierTrustBundle,
  packageSha256: string | null,
  signerConsents: SignerConsentCheck[]
): VerificationItemResult {
  const expected = trustBundle.packageSha256?.toLowerCase();
  if (expected && packageSha256 && !timingSafeEqualHex(expected, packageSha256)) {
    return { status: "invalid", detail: "PACKAGE_SHA256_MISMATCH: the ZIP differs from the SHA-256 given" };
  }
  if (expected && packageSha256) {
    return { status: "valid", detail: "The ZIP matches the SHA-256 given (e.g. from the completion notice)" };
  }
  const trusted = new Set((trustBundle.trustedSignerKeyFingerprints ?? []).map((f) => f.toLowerCase()));
  if (signerConsents.length > 0 && signerConsents.every((c) => trusted.has(c.signerKeyFingerprint))) {
    return { status: "valid", detail: "Every signer key fingerprint matches one given from outside the server" };
  }
  if (expected && !packageSha256) {
    return {
      status: "indeterminate",
      detail: "A directory has no ZIP SHA-256 to compare; verify the ZIP itself, or give every signer key fingerprint",
    };
  }
  return {
    status: "indeterminate",
    detail:
      "No external anchor: give the ZIP SHA-256 from the completion notice, or every signer key fingerprint, to get valid",
  };
}

export function buildFatalReport(
  verifiedAt: string,
  reason: string,
  status: "invalid" | "indeterminate" = "invalid"
): EvidenceVerificationReport {
  const fail: VerificationItemResult = { status, detail: reason };
  return {
    overallStatus: status,
    verifiedAt,
    verifierVersion: "0.10.0",
    packageSha256: null,
    checks: {
      packageStructure: fail,
      documentHash: { status: "indeterminate", detail: "Skipped due to structure error" },
      finalPdfRendering: { status: "indeterminate", detail: "Skipped due to structure error" },
      completionCertificate: { status: "indeterminate", detail: "Skipped due to structure error" },
      auditChain: {
        status: "indeterminate",
        detail: "Skipped due to structure error",
        eventCount: 0,
        rootHash: "",
        disclosedCount: 0,
        redactedCount: 0,
      },
      tsaTimestamp: { status: "indeterminate", detail: "Skipped due to structure error" },
      signerConsents: [],
      emailConfirmations: [],
      externalAnchor: { status: "indeterminate", detail: "Skipped due to structure error" },
      bitcoinAnchor: notProvidedAnchorCheck(),
      evidenceRecord: { status: "indeterminate", detail: "Skipped due to structure error", chain: [] },
      pdfPrefix: { status: "indeterminate", detail: "Skipped due to structure error" },
    },
    unverifiedItems: [reason],
  };
}
