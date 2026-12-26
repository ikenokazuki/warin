import { japanTimeMinutes } from "../lib/dates.ts";
import { BITCOIN_STATUS_LABEL, recordedBlockNote } from "../lib/bitcoin-text.ts";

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
        <li>この記録だけでは、誰が署名したかは分かりません。それは、証拠パッケージの中の署名で確かめます。契約が有効かどうかも、この記録では決まりません。</li>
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
        状態: <span className={`badge ${STATUS_BADGE[anchor.status]}`}>{BITCOIN_STATUS_LABEL[anchor.status]}</span>
        {anchor.status === "failed" && anchor.failureCode ? `（${anchor.failureCode}）` : ""}
      </p>
      {anchor.status === "verified" && anchor.matchedHeight !== null && anchor.blockTime ? (
        <p>
          Bitcoin のブロック 第 {anchor.matchedHeight} 番（{japanTimeMinutes(anchor.blockTime)}）に記録されていることを、このサーバーが{" "}
          {anchor.checkedWith.join(" と ")} に問い合わせて照合しました
          {anchor.checkedAt ? `（${japanTimeMinutes(anchor.checkedAt)}）` : ""}。
        </p>
      ) : (
        recordedBlockNote(anchor.status, anchor.lowestHeight) && <p>{recordedBlockNote(anchor.status, anchor.lowestHeight)}</p>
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

/** The bitcoinAnchor part of a verification report. */
export interface BitcoinCheckView {
  status: "valid" | "invalid" | "indeterminate";
  detail: string;
  lowestHeight: number | null;
  matched?: { height: number; blockHash: string; blockTime: string };
  transaction?: { txid: string; opReturnHex: string };
  checkedWith: string[];
  links: ExplorerLinkSet;
  notes: string[];
}

function checkSentence(check: BitcoinCheckView): string {
  if (check.matched) {
    return `Bitcoin のブロック 第 ${check.matched.height} 番（${japanTimeMinutes(check.matched.blockTime)}）に記録されていることを、このサーバーが ${check.checkedWith.join(" と ")} に問い合わせて照合しました。`;
  }
  if (check.detail === "ZIP_SHA256_MISMATCH") return "この .ots は別の ZIP の証明です（入れた ZIP と一致しません）。";
  if (check.detail.startsWith("OTS_")) return `.ots を読めませんでした（${check.detail}）。`;
  if (check.detail === "PENDING_ONLY") {
    return "まだ Bitcoin のブロックに入っていない「待ち」の証明です。OpenTimestamps の公式の道具（ots）の upgrade で完成させられます。";
  }
  if (check.detail === "ALL_MISMATCH") return "照合で一致しませんでした。";
  if (check.detail === "CONFLICT") return "照合の結果が食い違いました。リンク先や公式の道具（ots）で確かめてください。";
  if (check.detail === "PARTIALLY_CHECKED") return "一部のブロックだけ照合でき、一致はしませんでした。";
  return check.lowestHeight !== null ? `記録されたブロック: 第 ${check.lowestHeight} 番（未照合）` : "照合していません。";
}

/** The Bitcoin part shown above the raw report on the verify page. */
export function BitcoinCheckResult({ check }: { check: BitcoinCheckView }) {
  const badge = check.status === "valid" ? "badge-valid" : check.status === "invalid" ? "badge-invalid" : "badge-indeterminate";
  const height = check.matched?.height ?? check.lowestHeight;
  // A proof for another ZIP (or an unreadable one) says nothing about this ZIP: no values or steps to check.
  const aboutThisZip = check.detail !== "ZIP_SHA256_MISMATCH" && !check.detail.startsWith("OTS_");
  return (
    <div className="card">
      <h3>
        Bitcoin への記録 <span className={`badge ${badge}`}>{check.status}</span>
      </h3>
      <p>{checkSentence(check)}</p>
      {check.notes.includes("BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER") && (
        <p>このサーバーでは Bitcoin の照合を有効にしていません。下の方法でご自身で確かめられます。</p>
      )}
      {check.notes.includes("BITCOIN_LOOKUP_BUSY") && (
        <p>ほかの検証が Bitcoin のブロックを照会中だったため、今回は照会していません。少し待ってからもう一度お試しいただくか、下の方法でご自身で確かめられます。</p>
      )}
      {check.notes.includes("BITCOIN_LOOKUP_FAILED") && (
        <p>Bitcoin のブロックの照会に失敗したため、今回は照合していません。少し待ってからもう一度お試しいただくか、下の方法でご自身で確かめられます。</p>
      )}
      {aboutThisZip && <ExplorerLinkList links={check.links} />}
      {aboutThisZip && check.transaction && (
        <p>
          この取引に書かれた値: <span className="mono">{check.transaction.opReturnHex}</span>
          （取引のページの OP_RETURN の欄に同じ値があります）
        </p>
      )}
      {aboutThisZip && (
        <>
          <h4>自分で確かめるには</h4>
          <ul>
            <li>上のリンクを開き、ブロックの番号と時刻、取引の値を見比べる（第三者のサイトです）。</li>
            <li>
              OpenTimestamps の公式の道具で確かめる: <span className="mono">ots verify -f evidence.zip evidence.zip.ots</span>
              （ご自身の Bitcoin のノードが要ります）
            </li>
            {height !== null && (
              <li>
                ご自身の Bitcoin のノードで見る: <span className="mono">bitcoin-cli getblockhash {height}</span> の後に{" "}
                <span className="mono">bitcoin-cli getblockheader &lt;ハッシュ&gt;</span>
              </li>
            )}
          </ul>
        </>
      )}
      <BitcoinAnchorNotes />
    </div>
  );
}
