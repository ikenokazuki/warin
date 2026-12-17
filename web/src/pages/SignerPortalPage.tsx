import React, { useEffect, useState } from "react";
import { startAuthentication } from "@simplewebauthn/browser";
import { PdfDocumentPreview } from "../features/pdf-editor/PdfStampEditor.tsx";
import { SignerApiError, signerApiFetch } from "../lib/signer-api.ts";
import { bitcoinStatusLabel } from "../lib/bitcoin-text.ts";
import { signerStatusLines } from "../lib/signer-status.ts";
import { formatJapanTime } from "../../../src/contracts/messages.ts";

interface PortalContract {
  contractId: string;
  title: string;
  ownStatus: string;
  ownSignedAt: string | null;
  signedCount: number;
  signerCount: number;
  contractStatus: string;
  completedAt: string | null;
  downloads: null | {
    zipSha256: string;
    ots: boolean;
    ers: boolean;
    tsa: { genTime: string | null; label: string | null };
    bitcoinStatus: string | null;
  };
}

function ContractCard({ c }: { c: PortalContract }) {
  const lines = signerStatusLines({ ...c, signedAt: c.ownSignedAt ?? "" });
  const base = `/api/v1/signer-portal/contracts/${encodeURIComponent(c.contractId)}`;
  const d = c.downloads;
  const [showPdf, setShowPdf] = useState(false);
  return (
    <li className="card" style={{ listStyle: "none" }}>
      <h3 style={{ marginTop: 0 }}>{c.title}</h3>
      <p>{c.ownSignedAt ? lines.own : "あなたの署名: 未"}</p>
      <p>{lines.contract}</p>
      <p>
        <button type="button" className="btn" aria-expanded={showPdf} onClick={() => setShowPdf((v) => !v)}>
          {showPdf ? "PDF を閉じる" : "PDF を見る"}
        </button>
      </p>
      {showPdf && (
        <>
          {/* the sealed evidence exists only once the final PDF does */}
          <h4>{d ? "最終 PDF（押印・タイムスタンプ入り）" : "締結前の文書（押印はまだ入っていません）"}</h4>
          <PdfDocumentPreview pdfUrl={d ? `${base}/final.pdf` : `${base}/document.pdf`} />
        </>
      )}
      {d && (
        <>
          <p style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
            <a href={`${base}/final.pdf`}>最終 PDF を取得</a>
            <a href={`${base}/evidence.zip`}>証拠パッケージ（ZIP）を取得</a>
            {d.ots && <a href={`${base}/evidence.zip.ots`}>OpenTimestamps の証明（.ots）を取得</a>}
            {d.ers && <a href={`${base}/evidence.zip.ers`}>長期保存用の証拠記録（.ers）を取得</a>}
          </p>
          <p>ZIP の SHA-256:</p>
          <p className="mono" style={{ wordBreak: "break-all" }}>{d.zipSha256}</p>
          {d.tsa.genTime && (
            <p>
              タイムスタンプ（TSA）: {formatJapanTime(d.tsa.genTime)}
              {d.tsa.label ? `（${d.tsa.label}）` : ""}
            </p>
          )}
          {d.bitcoinStatus && <p>Bitcoin の記録の状態: {bitcoinStatusLabel(d.bitcoinStatus)}</p>}
        </>
      )}
    </li>
  );
}

/** /signer: the signer's own contracts; entered with a passkey (the session cookie, or the login button). */
export function SignerPortalPage() {
  const [state, setState] = useState<"loading" | "login" | "ready">("loading");
  const [name, setName] = useState("");
  const [contracts, setContracts] = useState<PortalContract[]>([]);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  const load = async () => {
    try {
      const me = await signerApiFetch<{ signerName: string }>("/session");
      const list = await signerApiFetch<{ contracts: PortalContract[] }>("/contracts");
      setName(me.signerName);
      setContracts(list.contracts);
      setState("ready");
    } catch (e) {
      if (e instanceof SignerApiError && e.status === 401) setState("login");
      else {
        setErr("読み込めませんでした。時間をおいて開き直してください。");
        setState("login");
      }
    }
  };
  useEffect(() => {
    void load();
  }, []);

  const login = async () => {
    setBusy(true);
    setErr("");
    try {
      const opts = await signerApiFetch<{
        challengeId: string;
        options: Parameters<typeof startAuthentication>[0]["optionsJSON"];
      }>("/login/options", { method: "POST" });
      const response = await startAuthentication({ optionsJSON: opts.options });
      await signerApiFetch("/login/verify", {
        method: "POST",
        body: JSON.stringify({ challengeId: opts.challengeId, response }),
      });
      await load();
    } catch (e) {
      setErr(
        e instanceof SignerApiError && e.code === "NOT_A_SIGNER_PASSKEY"
          ? "このパスキーは管理者用です。署名者のパスキーを選んでください。"
          : "パスキーでのログインに失敗しました。もう一度お試しください。"
      );
    } finally {
      setBusy(false);
    }
  };

  const logout = async () => {
    try {
      await signerApiFetch("/logout", { method: "POST" });
    } finally {
      setContracts([]);
      setState("login");
    }
  };

  return (
    <div className="container" style={{ maxWidth: 720 }}>
      <h1>署名した契約</h1>
      {state === "loading" && <p>読み込み中です。</p>}
      {state === "login" && (
        <div className="card">
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void login()}>
            パスキーでログイン
          </button>
          <p style={{ fontSize: 13, color: "var(--text-muted)" }}>
            このボタンで入れないときは、招待 URL から入ることもできます。
          </p>
          {err && <div className="notice notice-error" role="alert">{err}</div>}
        </div>
      )}
      {state === "ready" && (
        <>
          <p>
            {name} さん
            <button type="button" className="btn" style={{ marginLeft: 12 }} onClick={() => void logout()}>
              ログアウト
            </button>
          </p>
          {contracts.length === 0 ? (
            <p>署名した契約はまだありません。</p>
          ) : (
            <ul style={{ padding: 0, display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: 12 }} aria-label="契約の一覧">
              {contracts.map((c) => (
                <ContractCard key={c.contractId} c={c} />
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
