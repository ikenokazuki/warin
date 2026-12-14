import type { Database } from "bun:sqlite";
import { appendAuditEvent, type AuditEventType } from "../audit-chain.ts";
import { bitcoinHeightsForLookup, checkBitcoinAnchor } from "./anchor-check.ts";
import { isBitcoinAnchorEnabled, type BitcoinAnchorRow } from "./anchor-store.ts";
import {
  defaultHeaderCache,
  fetchHeaderAnswers,
  fetchUpgrade,
  submitDigest,
  type BitcoinNetworkConfig,
  type HeaderCache,
} from "./network.ts";
import {
  OtsFormatError,
  bitcoinHeights,
  findBitcoinTransaction,
  mergeTimestamp,
  parseOtsFile,
  serializeOtsFile,
  type OtsTimestamp,
} from "./ots.ts";

export interface BitcoinAnchorJobDeps {
  db: Database;
  network: BitcoinNetworkConfig;
  now?: () => Date;
  headerCache?: HeaderCache;
}

const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const ROWS_PER_TICK = 20;
const SUBMIT_RETRY_MS = [1 * MIN, 5 * MIN, 15 * MIN, 60 * MIN];
const FIRST_POLL_MS = 30 * MIN;
const FIRST_CHECK_RETRY_MS = 15 * MIN;
const MAX_BACKOFF_MS = 6 * HOUR;
const CHECK_WINDOW_MS = 7 * 24 * HOUR;
const CHECK_HEIGHTS = 3;

const trimSlash = (url: string) => url.replace(/\/+$/, "");
const later = (now: Date, ms: number) => new Date(now.getTime() + ms).toISOString();
/** 1st retry after `first`, then doubling, never more than 6 hours. */
const backoff = (first: number, attempt: number) => Math.min(first * 2 ** Math.max(0, attempt - 1), MAX_BACKOFF_MS);

function audit(db: Database, row: BitcoinAnchorRow, eventType: AuditEventType, metadata: Record<string, unknown>): void {
  appendAuditEvent(db, {
    tenantId: row.tenant_id,
    actorId: null,
    actorRole: "system",
    eventType,
    objectType: "bitcoin_anchor",
    objectId: row.id,
    metadata,
  });
}

/** One synchronous UPDATE of the listed columns, only if the row is still in the state we read. */
function update(db: Database, row: BitcoinAnchorRow, now: Date, fields: Partial<BitcoinAnchorRow>): boolean {
  const cols = Object.keys(fields);
  const sets = cols.map((c, i) => `${c} = ?${i + 4}`).join(", ");
  const res = db
    .query(`UPDATE bitcoin_anchors SET ${sets}, updated_at = ?3 WHERE id = ?1 AND status = ?2`)
    .run(row.id, row.status, now.toISOString(), ...cols.map((c) => fields[c as keyof BitcoinAnchorRow] as never));
  return res.changes === 1;
}

function fail(db: Database, row: BitcoinAnchorRow, now: Date, code: string): void {
  if (update(db, row, now, { status: "failed", failure_code: code, next_attempt_at: null })) {
    audit(db, row, "BITCOIN_ANCHOR_FAILED", { code });
  }
}

async function submit(deps: BitcoinAnchorJobDeps, row: BitcoinAnchorRow, now: Date): Promise<void> {
  if (now.toISOString() >= row.submit_deadline_at) return fail(deps.db, row, now, "SUBMIT_DEADLINE");
  const digest = new Uint8Array(Buffer.from(row.zip_sha256, "hex"));
  const res = await submitDigest(digest, deps.network);
  if (!res.timestamp) {
    const attempt = row.attempt_count + 1;
    const wait = SUBMIT_RETRY_MS[Math.min(attempt, SUBMIT_RETRY_MS.length) - 1]!;
    update(deps.db, row, now, { attempt_count: attempt, next_attempt_at: later(now, wait) });
    return;
  }
  const proof = serializeOtsFile({ digest, timestamp: res.timestamp });
  if (update(deps.db, row, now, { status: "pending", proof_ots: proof, attempt_count: 0, next_attempt_at: later(now, FIRST_POLL_MS) })) {
    audit(deps.db, row, "BITCOIN_ANCHOR_SUBMITTED", { calendars: res.responded });
  }
}

/** Nodes of the proof that wait on a calendar this server is configured to ask. */
function configuredPendingNodes(ts: OtsTimestamp, calendars: readonly string[]): Array<{ node: OtsTimestamp; uri: string }> {
  const allowed = new Set(calendars.map(trimSlash));
  const out: Array<{ node: OtsTimestamp; uri: string }> = [];
  const visit = (node: OtsTimestamp) => {
    for (const a of node.attestations) {
      if (a.kind === "pending" && allowed.has(trimSlash(a.uri))) out.push({ node, uri: a.uri });
    }
    for (const { next } of node.ops) visit(next);
  };
  visit(ts);
  return out;
}

const hasBitcoin = (node: OtsTimestamp): boolean =>
  node.attestations.some((a) => a.kind === "bitcoin") || node.ops.some(({ next }) => hasBitcoin(next));

/** Configured calendars in the proof whose branch has not reached a Bitcoin block yet. */
function waitingCalendars(proof: Uint8Array, calendars: readonly string[]): Array<{ node: OtsTimestamp; uri: string }> {
  return configuredPendingNodes(parseOtsFile(proof).timestamp, calendars).filter(({ node }) => !hasBitcoin(node));
}

/**
 * Asks every configured calendar still waiting in the proof for its upgrade and merges each answer into a fresh copy.
 * An answer is kept only if the whole proof still reads within the format limits. Throws if the stored proof is unreadable.
 */
async function mergeUpgrades(deps: BitcoinAnchorJobDeps, proof: Uint8Array): Promise<Uint8Array> {
  let current = proof;
  for (const { node, uri } of waitingCalendars(current, deps.network.calendars)) {
    let tree: OtsTimestamp | null;
    try {
      tree = await fetchUpgrade(uri, node.msg, deps.network);
    } catch {
      continue; // One calendar failing (or answering garbage) leaves the proof as it was; ask again next time.
    }
    if (!tree) continue;
    const file = parseOtsFile(current);
    const target = configuredPendingNodes(file.timestamp, deps.network.calendars).find(
      (p) => p.uri === uri && Buffer.from(p.node.msg).equals(Buffer.from(node.msg))
    );
    if (!target) continue;
    try {
      mergeTimestamp(target.node, tree);
      const merged = serializeOtsFile(file);
      parseOtsFile(merged);
      current = merged;
    } catch {
      // The merged proof would break the format limits: drop this answer.
    }
  }
  return current;
}

async function upgrade(deps: BitcoinAnchorJobDeps, row: BitcoinAnchorRow, now: Date): Promise<void> {
  if (now.toISOString() >= row.poll_deadline_at) return fail(deps.db, row, now, "NO_BITCOIN_ATTESTATION");
  let proof: Uint8Array;
  try {
    proof = await mergeUpgrades(deps, new Uint8Array(row.proof_ots ?? new Uint8Array()));
  } catch (err) {
    return fail(deps.db, row, now, err instanceof OtsFormatError ? err.code : "OTS_INVALID");
  }
  const file = parseOtsFile(proof);
  const heights = bitcoinHeights(file);
  if (heights.length === 0) {
    const attempt = row.attempt_count + 1;
    update(deps.db, row, now, { attempt_count: attempt, next_attempt_at: later(now, backoff(FIRST_POLL_MS * 2, attempt)) });
    return;
  }
  const height = Math.min(...heights);
  const tx = findBitcoinTransaction(file.timestamp, height);
  const ok = update(deps.db, row, now, {
    status: "anchored",
    proof_ots: proof,
    lowest_height: height,
    txid: tx?.txid ?? null,
    op_return_hex: tx?.opReturnHex ?? null,
    attempt_count: 0,
    check_deadline_at: later(now, CHECK_WINDOW_MS),
    next_attempt_at: now.toISOString(),
  });
  if (ok) audit(deps.db, row, "BITCOIN_ANCHOR_COMPLETED", { height });
}

async function check(deps: BitcoinAnchorJobDeps, row: BitcoinAnchorRow, now: Date): Promise<void> {
  const finish = (fields: Partial<BitcoinAnchorRow>, explorers: string[]) => {
    if (update(deps.db, row, now, { ...fields, checked_at: now.toISOString(), next_attempt_at: null })) {
      audit(deps.db, row, "BITCOIN_ANCHOR_CHECKED", { result: fields.status, explorers });
    }
  };
  if (row.check_deadline_at && now.toISOString() >= row.check_deadline_at) {
    // What the last check saw still stands; having seen nothing, the record cannot be checked.
    const last = row.check_result_json ? (JSON.parse(row.check_result_json) as { detail?: string }).detail : undefined;
    if (last === "ALL_MISMATCH" || last === "CONFLICT") {
      return finish({ status: last === "ALL_MISMATCH" ? "mismatch" : "conflict" }, JSON.parse(row.checked_with_json ?? "[]"));
    }
    return finish({ status: "unverifiable" }, []);
  }
  const stored = new Uint8Array(row.proof_ots ?? new Uint8Array());
  const canWait = now.toISOString() < row.poll_deadline_at;
  let proof: Uint8Array = stored;
  if (canWait) {
    try {
      proof = await mergeUpgrades(deps, stored);
    } catch {
      // Unreadable proof: the check below reports why.
    }
  }
  const answers = await fetchHeaderAnswers(
    bitcoinHeightsForLookup(proof, row.zip_sha256, CHECK_HEIGHTS),
    deps.network.explorers,
    deps.network,
    deps.headerCache ?? defaultHeaderCache
  );
  const result = checkBitcoinAnchor(proof, row.zip_sha256, answers);
  const recorded = {
    ...(proof === stored ? {} : { proof_ots: proof, lowest_height: result.lowestHeight }),
    check_result_json: JSON.stringify(result),
    checked_with_json: JSON.stringify(result.checkedWith),
  };
  if (result.status === "valid" && result.matched) {
    return finish(
      {
        status: "verified",
        matched_height: result.matched.height,
        block_hash: result.matched.blockHash,
        block_time: result.matched.blockTime,
        txid: result.transaction?.txid ?? null,
        op_return_hex: result.transaction?.opReturnHex ?? null,
        ...recorded,
      },
      result.checkedWith
    );
  }
  if (result.detail === "ALL_MISMATCH" || result.detail === "CONFLICT") {
    // A calendar still waiting may yet point at a block that matches: settle only when none is left to ask.
    if (!canWait || waitingCalendars(proof, deps.network.calendars).length === 0) {
      return finish({ status: result.detail === "ALL_MISMATCH" ? "mismatch" : "conflict", ...recorded }, result.checkedWith);
    }
  } else if (result.status === "invalid") {
    return fail(deps.db, row, now, result.detail);
  }
  const attempt = row.attempt_count + 1;
  update(deps.db, row, now, { ...recorded, attempt_count: attempt, next_attempt_at: later(now, backoff(FIRST_CHECK_RETRY_MS, attempt)) });
}

let running = false;

/** One pass over the due rows. Does nothing (and sends nothing) while the feature is off or another pass is running. */
export async function runBitcoinAnchorJobOnce(deps: BitcoinAnchorJobDeps): Promise<{ processed: number }> {
  if (running) return { processed: 0 };
  running = true;
  try {
    if (!isBitcoinAnchorEnabled(deps.db)) return { processed: 0 };
    const now = deps.now?.() ?? new Date();
    const rows = deps.db
      .query(
        `SELECT * FROM bitcoin_anchors
         WHERE status IN ('queued', 'pending', 'anchored') AND next_attempt_at <= ?1
         ORDER BY next_attempt_at LIMIT ?2`
      )
      .all(now.toISOString(), ROWS_PER_TICK) as BitcoinAnchorRow[];
    let processed = 0;
    for (const row of rows) {
      // Turned off mid-pass (consent withdrawn): send nothing more.
      if (!isBitcoinAnchorEnabled(deps.db)) break;
      if (row.status === "queued") await submit(deps, row, now);
      else if (row.status === "pending") await upgrade(deps, row, now);
      else await check(deps, row, now);
      processed++;
    }
    return { processed };
  } finally {
    running = false;
  }
}

export function startBitcoinAnchorJob(deps: BitcoinAnchorJobDeps, intervalMs = 60_000): { stop(): void } {
  const timer = setInterval(() => {
    runBitcoinAnchorJobOnce(deps).catch((err) => {
      console.error("[bitcoin-anchor] job error:", err instanceof Error ? err.message : String(err));
    });
  }, intervalMs);
  return {
    stop() {
      clearInterval(timer);
    },
  };
}
