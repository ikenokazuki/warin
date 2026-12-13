import { japanTimeMinutes } from "../lib/dates.ts";

export const BITCOIN_GUIDE_URL = "https://github.com/ikenokazuki/warin/blob/main/docs/BITCOIN_TIMESTAMP.md";

export interface ExplorerLinkSet {
  block: Array<{ name: string; url: string }>;
  tx: Array<{ name: string; url: string }>;
}

export interface BitcoinAnchorSummaryView {
  status: "queued" | "pending" | "anchored" | "verified" | "conflict" | "mismatch" | "unverifiable" | "failed";
  hasProof: boolean;
  lowestHeight: number | null;
  matchedHeight: number | null;
  blockTime: string | null;
  txid: string | null;
  opReturnHex: string | null;
  checkedWith: string[];
  checkedAt: string | null;
  links: ExplorerLinkSet;
  failureCode: string | null;
}

const STATUS_LABEL: Record<BitcoinAnchorSummaryView["status"], string> = {
  queued: "記録の依頼を準備しています",
  pending: "Bitcoin への記録を待っています（数時間かかります）",
  anchored: "記録されました（照合を待っています）",
  verified: "照合しました",
  conflict: "照合の結果が食い違いました",
  mismatch: "照合で一致しませんでした",
  unverifiable: "照合できませんでした",
  failed: "記録できませんでした",
};

const STATUS_BADGE: Record<BitcoinAnchorSummaryView["status"], string> = {
  queued: "badge-indeterminate",
  pending: "badge-indeterminate",
  anchored: "badge-indeterminate",
  verified: "badge-valid",
  conflict: "badge-invalid",
  mismatch: "badge-invalid",
  unverifiable: "badge-indeterminate",
  failed: "badge-invalid",
};

/** Links to third-party block explorers, opened in a new tab. */
export function ExplorerLinkList({ links }: { links: ExplorerLinkSet }) {
  if (links.block.length === 0 && links.tx.length === 0) return null;
  return (
    <ul>
      {links.block.map((l) => (
        <li key={l.url}>
          <a href={l.url} target="_blank" rel="noopener noreferrer">
            {l.name} でブロックを見る
          </a>
        </li>
      ))}
      {links.tx.map((l) => (
        <li key={l.url}>
          <a href={l.url} target="_blank" rel="noopener noreferrer">
            {l.name} で取引を見る
          </a>
        </li>
      ))}
    </ul>
  );
}

/** The short explanation shown wherever a Bitcoin record appears. */
export function BitcoinAnchorNotes() {
  return (
    <>
      <ul>
        <li>この記録は、証拠パッケージ（ZIP）がそのブロックの時刻より前に存在したことを示します。</li>
        <li>誰が署名したか、契約が有効かどうかは示しません。</li>
        <li>
          リンク先は第三者のサイトです。OpenTimestamps の公式の道具（ots）や、ご自身の Bitcoin のノードでも確かめられます。
        </li>
        <li>日本の総務大臣認定タイムスタンプではありません。</li>
      </ul>
      <p>
        <a href={BITCOIN_GUIDE_URL} target="_blank" rel="noopener noreferrer">
          詳しい説明（ブロックチェーンと OpenTimestamps）
        </a>
      </p>
    </>
  );
}

export function BitcoinAnchorCard({ contractId, anchor }: { contractId: string; anchor: BitcoinAnchorSummaryView }) {
  return (
    <div className="card">
      <h3>Bitcoin への記録</h3>
      <p>
        状態: <span className={`badge ${STATUS_BADGE[anchor.status]}`}>{STATUS_LABEL[anchor.status]}</span>
        {anchor.status === "failed" && anchor.failureCode ? `（${anchor.failureCode}）` : ""}
      </p>
      {anchor.status === "verified" && anchor.matchedHeight !== null && anchor.blockTime ? (
        <p>
          Bitcoin のブロック 第 {anchor.matchedHeight} 番（{japanTimeMinutes(anchor.blockTime)}）に記録されていることを、このサーバーが{" "}
          {anchor.checkedWith.join(" と ")} に問い合わせて照合しました
          {anchor.checkedAt ? `（${japanTimeMinutes(anchor.checkedAt)}）` : ""}。
        </p>
      ) : (
        anchor.lowestHeight !== null && <p>記録されたブロック: 第 {anchor.lowestHeight} 番（未照合）</p>
      )}
      {(anchor.status === "conflict" || anchor.status === "mismatch") && (
        <p>下のリンク先や OpenTimestamps の公式の道具（ots）で、ご自身で確かめてください。</p>
      )}
      <ExplorerLinkList links={anchor.links} />
      {anchor.txid && anchor.opReturnHex && (
        <p>
          この取引に書かれた値: <span className="mono">{anchor.opReturnHex}</span>
          （取引のページの OP_RETURN の欄に同じ値があります）
        </p>
      )}
      {anchor.hasProof && (
        <p>
          <a className="btn" href={`/api/v1/contracts/${contractId}/evidence.ots`}>
            証明ファイル（.ots）をダウンロード
          </a>
        </p>
      )}
      <BitcoinAnchorNotes />
    </div>
  );
}
