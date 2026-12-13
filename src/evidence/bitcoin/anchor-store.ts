import type { Database } from "bun:sqlite";
import { uuidv7 } from "../../crypto/hashing.ts";
import { isTimestampProviderConsentedAndEnabled } from "../tsa.ts";
import { explorerLinks, type ExplorerLinks } from "./explorers.ts";

export const OTS_PROVIDER_ID = "opentimestamps";
export const BITCOIN_CONSENT_VERSION = "bitcoin-v1";

/** What the administrator agrees to, one point per line (shown on the admin page and returned by the settings API). */
export const BITCOIN_CONSENT_TEXT: readonly string[] = [
  "送るのは証拠パッケージ（ZIP）の SHA-256 だけ。契約書の PDF・氏名・メールアドレスなど契約の情報は送らない。",
  "送り先は第三者が運営する公開の OpenTimestamps の calendar 3 か所（海外）。",
  "記録の照合のため、第三者が運営する Bitcoin の explorer 2 か所（海外）にブロックの番号とハッシュを問い合わせる。契約の情報は送らない。",
  "Bitcoin への記録は誰でも見られる形で公開され、あとから消せない（記録されるのはハッシュから計算した値だけ）。",
  "Bitcoin のブロックに入るまで数時間かかる。それまでの証明は「待ち」のまま。",
  "無効にすると以後の外への通信をすべて止める。待ちの証明はそのままダウンロードでき、OpenTimestamps の公式の道具（ots）で後から完成させられる。",
  "日本の総務大臣認定タイムスタンプではない。",
];

export type BitcoinAnchorStatus =
  | "queued"
  | "pending"
  | "anchored"
  | "verified"
  | "conflict"
  | "mismatch"
  | "unverifiable"
  | "failed";

export interface BitcoinAnchorRow {
  id: string;
  tenant_id: string;
  contract_id: string;
  evidence_package_id: string;
  zip_sha256: string;
  status: BitcoinAnchorStatus;
  proof_ots: Uint8Array | null;
  lowest_height: number | null;
  matched_height: number | null;
  block_hash: string | null;
  block_time: string | null;
  txid: string | null;
  op_return_hex: string | null;
  checked_with_json: string | null;
  check_result_json: string | null;
  failure_code: string | null;
  attempt_count: number;
  next_attempt_at: string | null;
  submit_deadline_at: string;
  poll_deadline_at: string;
  check_deadline_at: string | null;
  checked_at: string | null;
  created_at: string;
  updated_at: string;
}

const SUBMIT_WINDOW_MS = 24 * 60 * 60 * 1000;
const POLL_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

export function isBitcoinAnchorEnabled(db: Database): boolean {
  return isTimestampProviderConsentedAndEnabled(db, OTS_PROVIDER_ID).enabled;
}

/**
 * Queues the sealed ZIP's hash for anchoring when the feature is on at completion time.
 * Returns false and does nothing while it is off (completions are never anchored retroactively).
 */
export function enqueueBitcoinAnchor(
  db: Database,
  opts: { tenantId: string; contractId: string; evidencePackageId: string; zipSha256: string; now?: Date }
): boolean {
  if (!isBitcoinAnchorEnabled(db)) return false;
  const now = opts.now ?? new Date();
  const nowIso = now.toISOString();
  db.query(
    `INSERT OR IGNORE INTO bitcoin_anchors (
      id, tenant_id, contract_id, evidence_package_id, zip_sha256, status, attempt_count,
      next_attempt_at, submit_deadline_at, poll_deadline_at, created_at, updated_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, 'queued', 0, ?6, ?7, ?8, ?6, ?6)`
  ).run(
    uuidv7(),
    opts.tenantId,
    opts.contractId,
    opts.evidencePackageId,
    opts.zipSha256,
    nowIso,
    new Date(now.getTime() + SUBMIT_WINDOW_MS).toISOString(),
    new Date(now.getTime() + POLL_WINDOW_MS).toISOString()
  );
  return true;
}

/** What the contract page shows about the record of the current version's evidence package. */
export interface BitcoinAnchorSummary {
  status: BitcoinAnchorStatus;
  zipSha256: string;
  hasProof: boolean;
  lowestHeight: number | null;
  matchedHeight: number | null;
  blockHash: string | null;
  blockTime: string | null;
  txid: string | null;
  opReturnHex: string | null;
  checkedWith: string[];
  checkedAt: string | null;
  links: ExplorerLinks;
  failureCode: string | null;
  createdAt: string;
  updatedAt: string;
}

/** The anchor row (proof included) of the contract's evidence package for this document version. */
export function getBitcoinAnchorRow(db: Database, contractId: string, documentVersion: number): BitcoinAnchorRow | null {
  return db
    .query(
      `SELECT ba.* FROM bitcoin_anchors ba
       JOIN evidence_packages ep ON ep.id = ba.evidence_package_id
       WHERE ba.contract_id = ?1 AND ep.document_version = ?2`
    )
    .get(contractId, documentVersion) as BitcoinAnchorRow | null;
}

export function getBitcoinAnchorSummary(db: Database, contractId: string, documentVersion: number): BitcoinAnchorSummary | null {
  const row = getBitcoinAnchorRow(db, contractId, documentVersion);
  if (!row) return null;
  return {
    status: row.status,
    zipSha256: row.zip_sha256,
    hasProof: row.proof_ots !== null,
    lowestHeight: row.lowest_height,
    matchedHeight: row.matched_height,
    blockHash: row.block_hash,
    blockTime: row.block_time,
    txid: row.txid,
    opReturnHex: row.op_return_hex,
    checkedWith: row.checked_with_json ? (JSON.parse(row.checked_with_json) as string[]) : [],
    checkedAt: row.checked_at,
    links: explorerLinks({ height: row.matched_height ?? row.lowest_height, blockHash: row.block_hash, txid: row.txid }),
    failureCode: row.failure_code,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}
