import type { BitcoinAnchorSummaryView } from "../components/BitcoinAnchorCard.tsx";

/** The Japanese label of each Bitcoin record status, shared by the admin card and the signer dashboard. */
export const BITCOIN_STATUS_LABEL: Record<BitcoinAnchorSummaryView["status"], string> = {
  queued: "記録の依頼を準備しています",
  pending: "Bitcoin への記録を待っています（数時間かかります）",
  anchored: "記録されました（照合を待っています）",
  verified: "照合しました",
  conflict: "照合の結果が食い違いました",
  mismatch: "照合で一致しませんでした",
  unverifiable: "照合できませんでした",
  failed: "記録できませんでした",
};

/**
 * The block line of the detail page when the record is not shown as checked. 「（未照合）」 only while the check is still
 * to come: a record that was checked and did not match, disagreed or could not be checked is not "unchecked".
 */
export function recordedBlockNote(status: BitcoinAnchorSummaryView["status"], lowestHeight: number | null): string | null {
  if (lowestHeight === null || status === "queued" || status === "pending") return null;
  return status === "anchored" ? `記録されたブロック: 第 ${lowestHeight} 番（未照合）` : `記録されたブロック: 第 ${lowestHeight} 番`;
}

/** The label of a status string from the server; an unknown value is shown as is rather than dropped. */
export function bitcoinStatusLabel(status: string): string {
  return (BITCOIN_STATUS_LABEL as Record<string, string>)[status] ?? status;
}
