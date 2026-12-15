import type { Database } from "bun:sqlite";
import { latestFinalPdf, sealedEvidenceZip } from "../contracts/downloads.ts";
import { sha256Hex } from "../crypto/hashing.ts";
import { isCompletedStatus } from "../contracts/signer-portal.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";
import type { AccreditationResult } from "./accredited-tsa.ts";
import { appendAuditEvent } from "./audit-chain.ts";
import { buildEvidenceRecord, renewEvidenceRecord } from "./ers.ts";
import { savePdfTimestamp, stampPdf, verifiedStamper } from "./long-term.ts";
import { createGuardedFetcher, type RevocationFetcher } from "./revocation.ts";
import { tsaSealFacts } from "./tsa.ts";
import { resolveActiveTsa, type ActiveTsa, type TsaContext } from "./tsa-settings.ts";

export const RENEWAL_AFTER = { years: 9, months: 11 };
export const CERT_MARGIN_MONTHS = 1;
export const MAX_RENEWAL_FAILURES = 6;
export const RETRY_AFTER_MS = 24 * 60 * 60 * 1000;
export const WARN_WITHIN_DAYS = 120;
export const CONTRACTS_PER_RUN = 20;

const DAY_MS = 24 * 60 * 60 * 1000;

/** Adds months in UTC; a day the target month lacks becomes that month's last day. */
export function addMonthsClamped(date: Date, months: number): Date {
  const total = date.getUTCFullYear() * 12 + date.getUTCMonth() + months;
  const year = Math.floor(total / 12);
  const month = total - year * 12;
  const lastDay = new Date(Date.UTC(year, month + 1, 0)).getUTCDate();
  const out = new Date(date);
  out.setUTCFullYear(year, month, Math.min(date.getUTCDate(), lastDay));
  return out;
}

/** When the latest timestamp must be renewed: 9 years 11 months after it, or a month before its certificate expires if earlier. */
export function renewalDueAt(latest: { genTime: Date; certNotAfter: Date }): Date {
  const byAge = addMonthsClamped(latest.genTime, RENEWAL_AFTER.years * 12 + RENEWAL_AFTER.months);
  const byCert = addMonthsClamped(latest.certNotAfter, -CERT_MARGIN_MONTHS);
  return byAge < byCert ? byAge : byCert;
}

type Target = "pdf" | "zip";
interface Latest {
  genTime: Date;
  certNotAfter: Date;
}

interface ContractState {
  contractId: string;
  tenantId: string;
  title: string;
  documentVersion: number;
  /** The latest timestamp of each target (null: none yet). zip is absent when there is no sealed ZIP. */
  latest: Partial<Record<Target, Latest | null>>;
  /** The earliest due date of the targets; -Infinity when one has no timestamp at all. */
  dueAt: number;
  failureCount: number;
  lastAttemptAt: string | null;
  lastFailureCode: string | null;
  stoppedAt: string | null;
}

const latestOf = (genTime: string | null, certNotAfter: string | null): Latest | null =>
  genTime && certNotAfter ? { genTime: new Date(genTime), certNotAfter: new Date(certNotAfter) } : null;
const dueOf = (latest: Latest | null | undefined) => (latest ? renewalDueAt(latest).getTime() : -Infinity);

/**
 * Every completed contract's targets. The PDF's latest timestamp is that of its latest version; the ZIP's is the
 * evidence record's last one, else the ZIP's own token.
 */
function loadStates(db: Database): ContractState[] {
  const rows = db
    .query(
      `SELECT c.id, c.tenant_id, c.title, c.status, c.current_version,
              pt.gen_time AS pdf_gen, pt.tsa_cert_not_after AS pdf_exp,
              er.latest_gen_time AS ers_gen, er.latest_cert_not_after AS ers_exp,
              tr.gen_time AS inner_gen, tr.tsa_cert_not_after AS inner_exp,
              EXISTS (SELECT 1 FROM evidence_packages ep WHERE ep.contract_id = c.id AND ep.document_version = c.current_version) AS has_zip,
              rn.failure_count, rn.last_attempt_at, rn.last_failure_code, rn.stopped_at
       FROM contracts c
       JOIN contract_documents cd ON cd.contract_id = c.id AND cd.version = c.current_version AND cd.final_pdf_sha256 IS NOT NULL
       LEFT JOIN pdf_timestamps pt ON pt.id = (
         SELECT id FROM pdf_timestamps WHERE contract_id = c.id AND document_version = c.current_version ORDER BY version_no DESC LIMIT 1)
       LEFT JOIN evidence_records er ON er.contract_id = c.id AND er.document_version = c.current_version
       LEFT JOIN timestamp_receipts tr ON tr.id = (
         SELECT id FROM timestamp_receipts WHERE contract_id = c.id AND status = 'attached'
           AND gen_time IS NOT NULL AND tsa_cert_not_after IS NOT NULL ORDER BY created_at DESC LIMIT 1)
       LEFT JOIN timestamp_renewals rn ON rn.contract_id = c.id AND rn.document_version = c.current_version`
    )
    .all() as Array<{
    id: string;
    tenant_id: string;
    title: string;
    status: string;
    current_version: number;
    pdf_gen: string | null;
    pdf_exp: string | null;
    ers_gen: string | null;
    ers_exp: string | null;
    inner_gen: string | null;
    inner_exp: string | null;
    has_zip: number;
    failure_count: number | null;
    last_attempt_at: string | null;
    last_failure_code: string | null;
    stopped_at: string | null;
  }>;
  return rows
    .filter((r) => isCompletedStatus(r.status))
    .map((r) => {
      const latest: ContractState["latest"] = { pdf: latestOf(r.pdf_gen, r.pdf_exp) };
      if (r.has_zip) latest.zip = latestOf(r.ers_gen, r.ers_exp) ?? latestOf(r.inner_gen, r.inner_exp);
      return {
        contractId: r.id,
        tenantId: r.tenant_id,
        title: r.title,
        documentVersion: r.current_version,
        latest,
        dueAt: Math.min(...Object.values(latest).map(dueOf)),
        failureCount: r.failure_count ?? 0,
        lastAttemptAt: r.last_attempt_at,
        lastFailureCode: r.last_failure_code,
        stoppedAt: r.stopped_at,
      };
    });
}

export interface TimestampRenewalDeps {
  db: Database;
  blobStore: EncryptedBlobStore;
  tsa: TsaContext;
  now?: () => Date;
}

interface Stamped {
  genTime: string;
  certNotAfter: string;
  accredited: AccreditationResult | null;
  documentSha256: string | null;
  /** Writes the target's rows; runs inside the transaction that also records the attempt and the audit event. */
  commit(): void;
}

/** PDF: the latest version + DSS + a new document timestamp, saved as the next version (its blob is written before its rows). */
async function stampPdfTarget(deps: TimestampRenewalDeps, active: ActiveTsa, revocation: RevocationFetcher, s: ContractState): Promise<Stamped> {
  const latest = latestFinalPdf(deps, s.contractId, s.documentVersion);
  if (!latest) throw new Error("FINAL_PDF_NOT_FOUND");
  const { pdf, record } = await stampPdf(active, latest.bytes, revocation);
  const versionNo = latest.versionNo + 1;
  return {
    genTime: record.genTime,
    certNotAfter: record.certNotAfter,
    accredited: record.accredited,
    documentSha256: sha256Hex(pdf),
    commit: () => {
      const blob = deps.blobStore.putBlob(pdf, {
        tenantId: s.tenantId,
        objectId: `${s.contractId}#final-v${versionNo}`,
        version: s.documentVersion,
        contentType: "application/pdf",
      });
      deps.db
        .query(
          `INSERT INTO final_pdf_versions (contract_id, document_version, version_no, sha256, size_bytes, storage_key, wrapped_dek_json, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`
        )
        .run(s.contractId, s.documentVersion, versionNo, blob.sha256, blob.sizeBytes, blob.storageKey, blob.wrappedDekJson, new Date().toISOString());
      savePdfTimestamp(deps.db, { contractId: s.contractId, documentVersion: s.documentVersion, versionNo, record });
    },
  };
}

/** ZIP: a first evidence record over H(ZIP), or the next archive timestamp of the existing one. The ZIP itself never changes. */
async function stampZipTarget(deps: TimestampRenewalDeps, active: ActiveTsa, s: ContractState): Promise<Stamped> {
  const existing = deps.db
    .query("SELECT record_der, renewal_count FROM evidence_records WHERE contract_id = ?1 AND document_version = ?2")
    .get(s.contractId, s.documentVersion) as { record_der: Uint8Array; renewal_count: number } | null;
  // Only a first record needs H(ZIP); a renewal hashes the previous timestamp.
  const zipSha256 = existing ? null : sealedEvidenceZip(deps, s.contractId)?.sha256;
  if (zipSha256 === undefined) throw new Error("EVIDENCE_PACKAGE_NOT_FOUND");
  const { stamp, last } = verifiedStamper(active);
  const der = existing
    ? await renewEvidenceRecord(new Uint8Array(existing.record_der), stamp)
    : await buildEvidenceRecord(new Uint8Array(Buffer.from(zipSha256!, "hex")), stamp);
  const facts = tsaSealFacts(active, last.verified);
  const genTime = last.verified.genTimeIso!;
  return {
    genTime,
    certNotAfter: facts.certNotAfter!,
    accredited: facts.accredited,
    documentSha256: null,
    commit: () => {
      const nowIso = new Date().toISOString();
      if (!existing) {
        deps.db
          .query(
            `INSERT INTO evidence_records (contract_id, document_version, zip_sha256, record_der, latest_gen_time, latest_cert_not_after, renewal_count, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7)`
          )
          .run(s.contractId, s.documentVersion, zipSha256!, der, genTime, facts.certNotAfter!, nowIso);
        return;
      }
      const changed = deps.db
        .query(
          `UPDATE evidence_records SET record_der = ?1, latest_gen_time = ?2, latest_cert_not_after = ?3, renewal_count = renewal_count + 1, updated_at = ?4
           WHERE contract_id = ?5 AND document_version = ?6 AND renewal_count = ?7`
        )
        .run(der, genTime, facts.certNotAfter!, nowIso, s.contractId, s.documentVersion, existing.renewal_count).changes;
      if (changed !== 1) throw new Error("EVIDENCE_RECORD_CHANGED");
    },
  };
}

/** failureCode: the first failure of this run so far; any failure in a run counts once. */
function recordAttempt(db: Database, s: ContractState, nowIso: string, failureCode: string | null): void {
  const count = failureCode ? s.failureCount + 1 : 0;
  db.query(
    `INSERT INTO timestamp_renewals (contract_id, document_version, failure_count, last_attempt_at, last_failure_code, stopped_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
     ON CONFLICT (contract_id, document_version) DO UPDATE SET
       failure_count = excluded.failure_count, last_attempt_at = excluded.last_attempt_at,
       last_failure_code = excluded.last_failure_code, stopped_at = excluded.stopped_at`
  ).run(s.contractId, s.documentVersion, count, nowIso, failureCode, count >= MAX_RENEWAL_FAILURES ? nowIso : null);
}

/** Stamps each target of one contract (TSA calls outside any transaction); true if none failed. */
async function renewContract(
  deps: TimestampRenewalDeps,
  active: ActiveTsa,
  revocation: RevocationFetcher,
  s: ContractState,
  now: Date
): Promise<boolean> {
  const all = Object.keys(s.latest) as Target[];
  const missing = all.filter((t) => !s.latest[t]);
  const lastAttempt = s.lastAttemptAt ? Date.parse(s.lastAttemptAt) : -Infinity;
  // Backfill only what is missing. A retry redoes what is still due or what the failed attempt did not refresh,
  // never a target it renewed for good, so a half-failed run does not stamp that target again and again.
  const targets =
    missing.length > 0
      ? missing
      : s.failureCount === 0
        ? all
        : all.filter((t) => dueOf(s.latest[t]) <= now.getTime() || s.latest[t]!.genTime.getTime() < lastAttempt);
  const nowIso = now.toISOString();
  if (targets.length === 0) recordAttempt(deps.db, s, nowIso, null);
  const audit = (eventType: "TIMESTAMP_RENEWED" | "TIMESTAMP_RENEWAL_FAILED", documentSha256: string | null, metadata: Record<string, unknown>) =>
    appendAuditEvent(deps.db, {
      tenantId: s.tenantId,
      actorId: null,
      actorRole: "system",
      eventType,
      objectType: "contract",
      objectId: s.contractId,
      documentVersion: s.documentVersion,
      documentSha256,
      metadata,
    });
  let runFailure: string | null = null;
  for (const target of targets) {
    try {
      // Extending a timestamp whose certificate has run out gives a chain that does not verify: check before
      // asking the TSA, and again against the TSA's own time, which can come later in the run.
      const prev = s.latest[target];
      if (prev && prev.certNotAfter.getTime() <= now.getTime()) throw new Error("PREVIOUS_TIMESTAMP_EXPIRED");
      const stamped = target === "pdf" ? await stampPdfTarget(deps, active, revocation, s) : await stampZipTarget(deps, active, s);
      if (prev && Date.parse(stamped.genTime) >= prev.certNotAfter.getTime()) throw new Error("PREVIOUS_TIMESTAMP_EXPIRED");
      // A token whose certificate is about to run out still extends the chain, but is due again at once:
      // keep it and count a failure, so the 24-hour gate, the stop and the warning apply.
      const tooSoon =
        renewalDueAt({ genTime: new Date(stamped.genTime), certNotAfter: new Date(stamped.certNotAfter) }).getTime() <= now.getTime()
          ? "NEW_TIMESTAMP_EXPIRES_TOO_SOON"
          : null;
      deps.db
        .transaction(() => {
          stamped.commit();
          recordAttempt(deps.db, s, nowIso, runFailure ?? tooSoon);
          audit("TIMESTAMP_RENEWED", stamped.documentSha256, {
            target,
            genTime: stamped.genTime,
            tsa: active.settings.displayName,
            accredited: stamped.accredited,
          });
          if (tooSoon) audit("TIMESTAMP_RENEWAL_FAILED", null, { target, tsa: active.settings.displayName, failureCode: tooSoon });
        })
        .immediate();
      runFailure ??= tooSoon;
    } catch (err) {
      const failureCode = (err instanceof Error && err.message) || "TIMESTAMP_RENEWAL_FAILED";
      runFailure ??= failureCode;
      deps.db
        .transaction(() => {
          recordAttempt(deps.db, s, nowIso, runFailure);
          audit("TIMESTAMP_RENEWAL_FAILED", null, { target, tsa: active.settings.displayName, failureCode });
        })
        .immediate();
    }
  }
  return runFailure === null;
}

/**
 * One pass: backfills targets with no timestamp, renews both targets once the earlier due date has come and retries a
 * failing contract after 24 hours; at most CONTRACTS_PER_RUN contracts, earliest due first. Without an active TSA it
 * only counts the contracts it would take.
 */
export async function runTimestampRenewalOnce(deps: TimestampRenewalDeps): Promise<{ renewed: number; failed: number; skippedNoTsa: number }> {
  const now = deps.now?.() ?? new Date();
  // A failing contract (not stopped) is retried once 24 hours have passed, even if no target is due on its own.
  const retryReady = (s: ContractState) =>
    s.failureCount > 0 &&
    s.failureCount < MAX_RENEWAL_FAILURES &&
    !(s.lastAttemptAt && now.getTime() - Date.parse(s.lastAttemptAt) < RETRY_AFTER_MS);
  const due = loadStates(deps.db).filter((s) => s.dueAt <= now.getTime() || retryReady(s));
  if (due.length === 0) return { renewed: 0, failed: 0, skippedNoTsa: 0 };
  const active = resolveActiveTsa(deps.db, deps.tsa);
  if (!active) return { renewed: 0, failed: 0, skippedNoTsa: due.length };
  const revocation = deps.tsa.overrides?.revocation ?? createGuardedFetcher();
  const batch = due
    .filter((s) => s.failureCount === 0 || retryReady(s))
    .sort((a, b) => a.dueAt - b.dueAt)
    .slice(0, CONTRACTS_PER_RUN);
  const result = { renewed: 0, failed: 0, skippedNoTsa: 0 };
  for (const s of batch) {
    if (await renewContract(deps, active, revocation, s, now)) result.renewed++;
    else result.failed++;
  }
  return result;
}

/**
 * Runs a pass firstDelayMs after start, then every intervalMs, so a server restarted often still renews.
 * A pass still running makes the next tick skip.
 */
export function startTimestampRenewalJob(deps: TimestampRenewalDeps, intervalMs = 6 * 60 * 60 * 1000, firstDelayMs = 60 * 1000): { stop(): void } {
  let running = false;
  const tick = () => {
    if (running) return;
    running = true;
    runTimestampRenewalOnce(deps)
      .catch((err) => {
        console.error("[timestamp-renewal] job error:", err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        running = false;
      });
  };
  const first = setTimeout(tick, firstDelayMs);
  const timer = setInterval(tick, intervalMs);
  return {
    stop() {
      clearTimeout(first);
      clearInterval(timer);
    },
  };
}

/** Contracts whose renewal keeps failing, and (with no active TSA) those due within WARN_WITHIN_DAYS or missing a timestamp. */
export function listRenewalWarnings(
  db: Database,
  now: Date,
  tsaActive: boolean
): {
  failing: Array<{ contractId: string; title: string; failureCount: number; lastFailureCode: string | null; stopped: boolean }>;
  dueWithoutTsa: Array<{ contractId: string; title: string; dueAt: string }>;
} {
  const states = loadStates(db);
  const horizon = now.getTime() + WARN_WITHIN_DAYS * DAY_MS;
  return {
    failing: states
      .filter((s) => s.failureCount > 0)
      .map((s) => ({
        contractId: s.contractId,
        title: s.title,
        failureCount: s.failureCount,
        lastFailureCode: s.lastFailureCode,
        stopped: s.stoppedAt !== null,
      })),
    dueWithoutTsa: tsaActive
      ? []
      : states
          .filter((s) => s.dueAt <= horizon)
          .sort((a, b) => a.dueAt - b.dueAt)
          // A missing timestamp is due now.
          .map((s) => ({ contractId: s.contractId, title: s.title, dueAt: new Date(Number.isFinite(s.dueAt) ? s.dueAt : now.getTime()).toISOString() })),
  };
}
