import type { BitcoinAnchorSummaryView } from "../components/BitcoinAnchorCard.tsx";

/**
 * The block line of the detail page when the record is not shown as checked. 「（未照合）」 only while the check is still
 * to come: a record that was checked and did not match, disagreed or could not be checked is not "unchecked".
 */
export function recordedBlockNote(status: BitcoinAnchorSummaryView["status"], lowestHeight: number | null): string | null {
  if (lowestHeight === null || status === "queued" || status === "pending") return null;
  return status === "anchored" ? `記録されたブロック: 第 ${lowestHeight} 番（未照合）` : `記録されたブロック: 第 ${lowestHeight} 番`;
}
