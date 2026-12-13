import React, { useState } from "react";
import { Link, useLoaderData, useRevalidator } from "react-router";
import { apiFetch } from "../lib/api.ts";

/** Screen 10: Electronic Bookkeeping Act Search & Export */
export function SearchPage() {
  const initial = useLoaderData() as { items: Array<Record<string, unknown>>; total: number };
  const [items, setItems] = useState(initial.items);
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [amountMin, setAmountMin] = useState("");
  const [amountMax, setAmountMax] = useState("");
  const [counterpartyName, setCounterpartyName] = useState("");
  const [contractNumber, setContractNumber] = useState("");
  const [combinator, setCombinator] = useState<"AND" | "OR">("AND");

  const buildQuery = () => {
    const sp = new URLSearchParams();
    sp.set("combinator", combinator);
    if (dateFrom) sp.set("dateFrom", dateFrom);
    if (dateTo) sp.set("dateTo", dateTo);
    if (amountMin) sp.set("amountMin", amountMin);
    if (amountMax) sp.set("amountMax", amountMax);
    if (counterpartyName) sp.set("counterpartyName", counterpartyName);
    if (contractNumber) sp.set("contractNumber", contractNumber);
    return sp.toString();
  };

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await apiFetch<{ items: Array<Record<string, unknown>> }>(`/contracts?${buildQuery()}`);
    setItems(res.items);
  };

  const qs = buildQuery();

  return (
    <div>
      <div className="card">
        <h2>電子取引データ検索（電子帳簿保存法考慮）</h2>
        <form onSubmit={(e) => void handleSearch(e)}>
          <div className="grid-4">
            <div><label>取引日（自）</label><input type="date" value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} /></div>
            <div><label>取引日（至）</label><input type="date" value={dateTo} onChange={(e) => setDateTo(e.target.value)} /></div>
            <div><label>金額（下限）</label><input type="number" value={amountMin} onChange={(e) => setAmountMin(e.target.value)} /></div>
            <div><label>金額（上限）</label><input type="number" value={amountMax} onChange={(e) => setAmountMax(e.target.value)} /></div>
          </div>
          <div className="grid-4">
            <div><label>取引先名</label><input value={counterpartyName} onChange={(e) => setCounterpartyName(e.target.value)} /></div>
            <div><label>契約番号</label><input value={contractNumber} onChange={(e) => setContractNumber(e.target.value)} /></div>
            <div>
              <label>条件結合</label>
              <select value={combinator} onChange={(e) => setCombinator(e.target.value as "AND" | "OR")}>
                <option value="AND">AND（すべて一致）</option>
                <option value="OR">OR（いずれか一致）</option>
              </select>
            </div>
            <div style={{ display: "flex", alignItems: "flex-end", paddingBottom: 12 }}>
              <button type="submit" className="btn btn-primary">検索する</button>
            </div>
          </div>
        </form>
        <div style={{ display: "flex", gap: 10 }}>
          <a className="btn" href={`/api/v1/contracts/export/csv?${qs}`}>検索結果CSV出力</a>
          <a className="btn" href={`/api/v1/contracts/export/zip?${qs}`}>原本・証跡ZIP一括出力</a>
        </div>
      </div>

      <div className="card">
        <table>
          <thead>
            <tr><th>契約名</th><th>契約番号</th><th>取引先</th><th>取引日</th><th>金額</th><th>状態</th><th>詳細</th></tr>
          </thead>
          <tbody>
            {items.map((c) => (
              <tr key={String(c["id"])}>
                <td>{String(c["title"])}</td>
                <td>{String(c["contract_number"] ?? "-")}</td>
                <td>{String(c["counterparty_name"])}</td>
                <td>{String(c["transaction_date"])}</td>
                <td>{c["amount_minor"] !== null ? Number(c["amount_minor"]).toLocaleString() : "-"}</td>
                <td><span className="badge">{String(c["status"])}</span></td>
                <td><Link to={`/contracts/${c["id"]}`}>詳細</Link></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** Screen 11: Audit Log & Checkpoint */
export function AuditLogPage() {
  const initial = useLoaderData() as {
    chainStatus: { valid: boolean; checkedCount: number; rootHash: string };
    events: Array<Record<string, unknown>>;
    checkpoints: Array<Record<string, unknown>>;
  };
  const [cpMsg, setCpMsg] = useState("");

  const handleCheckpoint = async () => {
    const res = await apiFetch<{ id: string; toSequence: number }>("/audit/checkpoint", { method: "POST" });
    setCpMsg(`ML-DSA-65署名済みチェックポイント作成: seq=${res.toSequence} (${res.id})`);
  };

  return (
    <div>
      <div className="card">
        <h2>監査ログ・ハッシュチェーン</h2>
        <p>
          チェーン整合性:{" "}
          <span className={`badge ${initial.chainStatus.valid ? "badge-valid" : "badge-invalid"}`}>
            {initial.chainStatus.valid ? `VALID (${initial.chainStatus.checkedCount}件)` : "INVALID"}
          </span>
        </p>
        <p className="mono">Root Hash: {initial.chainStatus.rootHash}</p>
        <button type="button" className="btn btn-primary" onClick={() => void handleCheckpoint()}>
          現在の監査ルートにML-DSAチェックポイント署名
        </button>
        {cpMsg && <p className="notice" style={{ marginTop: 10 }}>{cpMsg}</p>}
      </div>

      <div className="card">
        <table>
          <thead>
            <tr><th>Seq</th><th>イベント</th><th>対象</th><th>時刻 (Server UTC)</th><th>Hash</th></tr>
          </thead>
          <tbody>
            {initial.events.map((ev) => (
              <tr key={String(ev["sequence"])}>
                <td>{String(ev["sequence"])}</td>
                <td>{String(ev["eventType"])}</td>
                <td>{String(ev["objectType"])}:{String(ev["objectId"])}</td>
                <td className="mono">{String(ev["createdAt"])}</td>
                <td className="mono">{String(ev["eventHash"]).slice(0, 16)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/** Screen 12: Keys, DigiCert TSA Consent & Backup Management */
export function AdminKeysPage() {
  const data = useLoaderData() as {
    settings: { keys: Array<Record<string, unknown>> };
    tsa: { provider: { enabled: number; endpoint: string; admin_consented_at: string | null }; disclaimer: string };
  };
  const revalidator = useRevalidator();
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [restoreReport, setRestoreReport] = useState<string>("");

  const handleRotate = async () => {
    setErr("");
    try {
      await apiFetch("/keys/rotate", { method: "POST" });
      setMsg("鍵ローテーションを実行しました。");
      await revalidator.revalidate();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "ローテーション失敗（再認証が必要な場合があります）");
    }
  };

  const handleToggleTsa = async (enable: boolean) => {
    setErr("");
    try {
      await apiFetch("/settings/timestamp", {
        method: "PUT",
        body: JSON.stringify({ enabled: enable, consented: enable, consentVersion: "v1" }),
      });
      setMsg(`DigiCert TSA 設定を更新しました (enabled=${enable})`);
      await revalidator.revalidate();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "設定更新エラー");
    }
  };

  const handleValidateBackup = async (file: File) => {
    setErr("");
    const buf = new Uint8Array(await file.arrayBuffer());
    let bin = "";
    for (const b of buf) bin += String.fromCharCode(b);
    const b64 = btoa(bin);
    const rep = await apiFetch<Record<string, unknown>>("/backup/restore/validate", {
      method: "POST",
      body: JSON.stringify({ backupZipBase64: b64 }),
    });
    setRestoreReport(JSON.stringify(rep, null, 2));
  };

  return (
    <div>
      {err && <div className="notice notice-error">{err}</div>}
      {msg && <div className="notice">{msg}</div>}

      <div className="card">
        <h2>鍵管理（Signer Worker分離管理）</h2>
        <p style={{ fontSize: 13, color: "var(--text-muted)" }}>
          ここには公開鍵・証明書メタデータのみが表示されます。秘密鍵とSIGNING_KEKはSigner Workerプロセスのみが復号できます。
        </p>
        <button type="button" className="btn btn-primary" onClick={() => void handleRotate()}>
          署名鍵をローテーションする（要直近再認証）
        </button>
        <table style={{ marginTop: 12 }}>
          <thead>
            <tr><th>Key ID</th><th>用途</th><th>アルゴリズム</th><th>Ver</th><th>Fingerprint</th><th>状態</th></tr>
          </thead>
          <tbody>
            {data.settings.keys.map((k, i) => (
              <tr key={i}>
                <td className="mono">{String(k["id"])}</td>
                <td>{String(k["key_purpose"])}</td>
                <td>{String(k["algorithm"])}</td>
                <td>v{String(k["key_version"])}</td>
                <td className="mono">{String(k["public_key_fingerprint"]).slice(0, 20)}...</td>
                <td>{k["retired_at"] ? "Retired" : "Active"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h3>DigiCert TSA 設定（同意ベース）</h3>
        <p>{data.tsa.disclaimer}</p>
        <p>現在の状態: <strong>{data.tsa.provider?.enabled === 1 ? "有効" : "無効"}</strong> ({data.tsa.provider?.endpoint})</p>
        <div style={{ display: "flex", gap: 10 }}>
          <button type="button" className="btn btn-primary" onClick={() => void handleToggleTsa(true)}>
            同意して DigiCert TSA を有効化
          </button>
          <button type="button" className="btn" onClick={() => void handleToggleTsa(false)}>
            無効化する
          </button>
        </div>
      </div>

      <div className="card">
        <h3>バックアップと復元テスト</h3>
        <div className="notice notice-warn">
          データバックアップにはマスター鍵（DATA_MWK / SIGNING_KEK）を含みません。必ず別経路で鍵を保管し、定期的に復元訓練を行ってください。
        </div>
        <button
          type="button"
          className="btn btn-primary"
          onClick={async () => {
            const csrf = (await apiFetch<{ csrfToken?: string }>("/auth/me")).csrfToken ?? "";
            const res = await fetch("/api/v1/backup/create", {
              method: "POST",
              headers: { "X-CSRF-Token": csrf },
              credentials: "include",
            });
            const blob = await res.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = "japanese-contract-backup.zip";
            a.click();
          }}
        >
          整合性バックアップ (ZIP) を作成・ダウンロード
        </button>
        <div style={{ marginTop: 14 }}>
          <label>バックアップZIPを検証復元テスト</label>
          <input type="file" accept=".zip" onChange={(e) => { if (e.target.files?.[0]) void handleValidateBackup(e.target.files[0]); }} />
          {restoreReport && <pre className="mono">{restoreReport}</pre>}
        </div>
      </div>
    </div>
  );
}

function splitFingerprints(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Screen 13: Local Evidence Package Verifier */
export function VerifyPage() {
  const [pkgFile, setPkgFile] = useState<File | null>(null);
  const [trustFingerprints, setTrustFingerprints] = useState("");
  const [signerFingerprints, setSignerFingerprints] = useState("");
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const [err, setErr] = useState("");

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pkgFile) return;
    setErr("");
    try {
      const buf = new Uint8Array(await pkgFile.arrayBuffer());
      let bin = "";
      for (const b of buf) bin += String.fromCharCode(b);
      const fps = splitFingerprints(trustFingerprints);
      const signerFps = splitFingerprints(signerFingerprints);
      const malformed = [...fps, ...signerFps].filter((fp) => !/^[0-9a-fA-F]{64}$/.test(fp));
      if (malformed.length > 0) {
        setErr(`フィンガープリントは SHA-256 の 64 文字で入力してください: ${malformed.join(", ")}`);
        return;
      }
      const res = await apiFetch<Record<string, unknown>>("/verify/package", {
        method: "POST",
        body: JSON.stringify({
          packageZipBase64: btoa(bin),
          ...(fps.length > 0 ? { trustedPqcFingerprints: fps } : {}),
          ...(signerFps.length > 0 ? { trustedSignerCredentialFingerprints: signerFps } : {}),
        }),
      });
      setReport(res);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "検証エラー");
    }
  };

  return (
    <div className="card">
      <h2>Evidence Package ローカル検証</h2>
      <p>エクスポート済みの Evidence Package (ZIP) をアップロードして検証します。Trust Bundle を指定しない場合、PQC公開鍵信頼性は indeterminate と判定されます。署名者のパスキーの指紋を入れない場合、パスキーによる同意は indeterminate と判定されます（指紋は完了通知や、署名者本人から運営者を通さずに受け取ったものを使ってください）。</p>
      {err && <div className="notice notice-error">{err}</div>}
      <form onSubmit={(e) => void handleVerify(e)}>
        <label>Evidence Package ZIP *</label>
        <input type="file" accept=".zip" onChange={(e) => setPkgFile(e.target.files?.[0] ?? null)} required />
        <label>信頼済み ML-DSA 公開鍵フィンガープリント（SHA-256 hex、任意・カンマ区切り）</label>
        <input value={trustFingerprints} onChange={(e) => setTrustFingerprints(e.target.value)} />
        <label>署名者のパスキーの公開鍵フィンガープリント（SHA-256 hex 64 文字、任意・カンマ区切り）</label>
        <input value={signerFingerprints} onChange={(e) => setSignerFingerprints(e.target.value)} />
        <button type="submit" className="btn btn-primary">検証を実行</button>
      </form>
      {report && <pre className="mono" style={{ marginTop: 16 }}>{JSON.stringify(report, null, 2)}</pre>}
    </div>
  );
}

/** Screen 14: Completion Certificate Viewer & Reissue History */
export function CompletionCertificatePage() {
  const data = useLoaderData() as {
    contractId: string;
    cert: Record<string, unknown>;
    history: { history: Array<Record<string, unknown>> };
  };
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState("");

  const handleReissue = async () => {
    const res = await apiFetch<{ id: string; certificateVersion: number }>(
      `/contracts/${data.contractId}/completion-certificate/issue`,
      {
        method: "POST",
        body: JSON.stringify({ reissue: true, reason: reason || "再発行" }),
      }
    );
    setMsg(`新バージョン v${res.certificateVersion} (${res.id}) を発行しました。`);
  };

  const tsa = (data.cert["tsa"] ?? {}) as Record<string, unknown>;

  return (
    <div>
      <div className="card">
        <h2>合意締結証明書（システム生成記録）</h2>
        <div className="notice notice-warn">{String(data.cert["legalNotice"])}</div>
        <div style={{ display: "flex", gap: 10, marginBottom: 12 }}>
          <a className="btn btn-primary" href={`/api/v1/contracts/${data.contractId}/completion-certificate?format=pdf`}>
            PDF版をダウンロード
          </a>
          <a className="btn" href={`/api/v1/contracts/${data.contractId}/completion-certificate?format=json`}>
            機械可読JSONをダウンロード
          </a>
        </div>
        <p>証明書ID: <span className="mono">{String(data.cert["certificateId"])}</span> (v{String(data.cert["certificateVersion"])})</p>
        <p>サーバー発行時刻 (UTC): <span className="mono">{String(data.cert["issuedAtServerUtc"])}</span></p>
        <p>
          TSA時刻証明状態:{" "}
          <strong
            style={{
              color:
                tsa["attached"]
                  ? "var(--success)"
                  : tsa["status"] === "failed" || tsa["status"] === "verification_failed"
                    ? "var(--danger)"
                    : "inherit",
            }}
          >
            {tsa["attached"]
              ? `付与済み (${String(tsa["providerId"] ?? "tsa")} / genTime: ${String(tsa["genTime"])})`
              : tsa["status"] === "failed" || tsa["status"] === "verification_failed"
                ? `取得失敗 (${String(tsa["providerId"] ?? "TSA")}: ${String(tsa["status"])}${tsa["failureCode"] ? ` / ${String(tsa["failureCode"])}` : ""})`
                : `第三者TSA時刻証明なし (${String(tsa["status"] ?? "not_requested")})`}
          </strong>
        </p>

        <h4>当事者同意記録</h4>
        <pre className="mono">{JSON.stringify(data.cert["parties"], null, 2)}</pre>
      </div>

      <div className="card">
        <h3>再発行と履歴（旧版は上書きされません）</h3>
        <div style={{ display: "flex", gap: 8, marginBottom: 12 }}>
          <input placeholder="再発行理由" value={reason} onChange={(e) => setReason(e.target.value)} style={{ marginBottom: 0 }} />
          <button type="button" className="btn" onClick={() => void handleReissue()}>新バージョンを再発行</button>
        </div>
        {msg && <div className="notice">{msg}</div>}
        <table>
          <thead><tr><th>Version</th><th>ID</th><th>PDF SHA-256</th><th>発行日時</th><th>旧版参照 / 理由</th></tr></thead>
          <tbody>
            {data.history.history.map((h) => (
              <tr key={String(h["id"])}>
                <td>v{String(h["certificateVersion"])}</td>
                <td className="mono">{String(h["id"])}</td>
                <td className="mono">{String(h["certificatePdfSha256"]).slice(0, 20)}...</td>
                <td className="mono">{String(h["issuedAt"])}</td>
                <td>{String(h["supersedesCertificateId"] ?? "-")} ({String(h["issueReason"] ?? "-")})</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
