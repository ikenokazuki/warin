import React, { useEffect, useState } from "react";
import { Link, useLoaderData, useRevalidator } from "react-router";
import { startRegistration } from "@simplewebauthn/browser";
import { apiFetch } from "../lib/api.ts";
import { withoutPrfResults } from "../lib/pq-consent-key.ts";
import { AuditEventName } from "../components/AuditEventName.tsx";
import { BitcoinCheckResult, type BitcoinCheckView } from "../components/BitcoinAnchorCard.tsx";
import { reauthAware } from "../lib/reauth-text.ts";
import { MailSendingCard } from "../components/MailSendingCard.tsx";
import { UsersCard } from "../components/UsersCard.tsx";
import { verifyPackage } from "../lib/verify-package.ts";
import type { PageVerifySettings } from "../verify/run.ts";
import { formatJapanTime } from "../../../src/contracts/messages.ts";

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

interface AuditEventsPage {
  chainStatus: { valid: boolean; checkedCount: number; rootHash: string };
  events: Array<Record<string, unknown>>;
  hasMore: boolean;
}

/** Screen 11: Audit Log (newest first, one page at a time) */
export function AuditLogPage() {
  const initial = useLoaderData() as AuditEventsPage;
  const [events, setEvents] = useState(initial.events);
  const [hasMore, setHasMore] = useState(initial.hasMore);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function loadMore() {
    setBusy(true);
    setError("");
    try {
      const page = await apiFetch<AuditEventsPage>(`/audit/events?beforeSequence=${String(events.at(-1)?.["sequence"])}`);
      setEvents([...events, ...page.events]);
      setHasMore(page.hasMore);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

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
      </div>

      <div className="card">
        <table>
          <thead>
            <tr><th>Seq</th><th>イベント</th><th>対象</th><th>時刻 (Server UTC)</th><th>Hash</th></tr>
          </thead>
          <tbody>
            {events.map((ev) => (
              <tr key={String(ev["sequence"])}>
                <td>{String(ev["sequence"])}</td>
                <td><AuditEventName type={String(ev["eventType"])} /></td>
                <td>{String(ev["objectType"])}:{String(ev["objectId"])}</td>
                <td className="mono">{String(ev["createdAt"])}</td>
                <td className="mono">{String(ev["eventHash"]).slice(0, 16)}...</td>
              </tr>
            ))}
          </tbody>
        </table>
        {hasMore && (
          <button type="button" className="btn" disabled={busy} onClick={() => void loadMore()} style={{ marginTop: 12 }}>
            さらに読み込む
          </button>
        )}
        <div role="status">{error && <p>{error}</p>}</div>
      </div>
    </div>
  );
}

type TsaKind = "accredited" | "custom" | "digicert";
type TsaAuthMethod = "none" | "basic" | "client_cert";

interface TsaSettingsView {
  settings: {
    kind: TsaKind;
    accreditedServiceId: string | null;
    displayName: string;
    endpoint: string;
    authMethod: TsaAuthMethod;
    trustedRootPem: string | null;
    enabled: boolean;
    adminConsentedAt: string | null;
  };
  secrets: { basicAuth: boolean; clientCert: boolean; clientKey: boolean };
  accreditedServices: Array<{ id: string; name: string; provider: string }>;
  accreditedListDate: string;
  notice: string;
}

interface TsaTestResult {
  status: "valid" | "invalid" | "indeterminate" | "failed";
  reason?: string;
  genTime: string | null;
  signerSubject: string | null;
  signerNotAfter: string | null;
  label: string | null;
  listMaybeStale: boolean;
}

const DIGICERT_ENDPOINT = "http://timestamp.digicert.com";
const TSA_KINDS: Array<[TsaKind, string]> = [
  ["accredited", "認定 TSA（総務大臣の認定を受けた時刻認証業務）"],
  ["custom", "独自の TSA"],
  ["digicert", "DigiCert（認定でない TSA）"],
];
const TSA_AUTH_METHODS: Array<[TsaAuthMethod, string]> = [
  ["none", "なし"],
  ["basic", "Basic 認証"],
  ["client_cert", "クライアント証明書"],
];
const inlineLabel = { display: "flex", gap: 8, alignItems: "center" } as const;
const inlineInput = { width: "auto", margin: 0 } as const;

function secretLine(name: string, found: boolean) {
  return (
    <li key={name}>
      <span className="mono">{name}</span>: {found ? "見つかりました" : "見つかりません"}
    </li>
  );
}

interface EmailConfirmView {
  enabled: boolean;
  receiveDomain: string | null;
  testPassedAt: string | null;
  entrances: { smtp: { configured: boolean; port: number | null; starttls: boolean }; https: { configured: boolean; path: string } };
  mxHost: string;
  test: {
    state: "none" | "pending" | "passed" | "failed";
    to?: string; subject?: string; body?: string; number?: string; expiresAt?: string; from?: string; nameClass?: string; dkimDomain?: string; errorCode?: string;
  };
}

const EMAIL_ERROR_LABELS: Record<string, string> = {
  MAIL_UNPARSABLE: "メールを読み取れませんでした",
  FROM_MISMATCH: "送信元のアドレスが違います",
  SUBJECT_MISMATCH: "件名が違います",
  NUMBER_NOT_FOUND: "本文に確認番号が見つかりません",
  DKIM_UNVERIFIED: "署名を確かめられませんでした",
  DKIM_MICROSOFT365_TENANT: "Microsoft 365 の署名はドメインの署名として使えません",
  DKIM_WORKSPACE_UNSUPPORTED_DOMAIN: "Google Workspace の署名は、このドメインでは使えません",
};

/** The address the counterparty's confirmation mail goes to: set it, see the DNS value, test it, then enable. */
function EmailConfirmSettingsCard({ initial, onDomainSaved }: { initial: EmailConfirmView; onDomainSaved: () => void }) {
  const [v, setV] = useState(initial);
  const [domain, setDomain] = useState(initial.receiveDomain ?? "");
  const [mail, setMail] = useState<{ to: string; subject: string; body: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const waiting = v.test.state === "pending" || v.test.state === "failed";

  const reload = async () => setV(await apiFetch<EmailConfirmView>("/settings/email-confirmation"));

  // Stops when the card goes away or the test is no longer waiting.
  useEffect(() => {
    if (!waiting) return;
    const timer = setInterval(() => void reload().catch(() => undefined), 3000);
    return () => clearInterval(timer);
  }, [waiting]);

  const run = async (fn: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setStatus("");
    try {
      await fn();
      await reload();
    } catch (e) {
      setStatus(reauthAware(e, fallback));
    } finally {
      setBusy(false);
    }
  };

  const save = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      await apiFetch("/settings/email-confirmation", { method: "PUT", body: JSON.stringify({ receiveDomain: domain.trim() === "" ? null : domain.trim() }) });
      setMail(null);
      onDomainSaved();
      setStatus("受け取り用のドメインを保存しました。有効だった場合は無効に戻り、テストをやり直します。");
    }, "保存できませんでした");
  };
  const makeTest = () =>
    void run(async () => {
      setMail(await apiFetch("/settings/email-confirmation/test", { method: "POST" }));
    }, "テスト用のアドレスを出せませんでした");
  const setEnabled = (enabled: boolean) =>
    void run(async () => {
      await apiFetch("/settings/email-confirmation/enabled", { method: "PUT", body: JSON.stringify({ enabled }) });
    }, "切り替えられませんでした");
  const copy = (text: string) => void navigator.clipboard?.writeText(text);

  const t = v.test;
  const result =
    t.state === "passed"
      ? `届きました（${t.dkimDomain ?? ""} の署名）`
      : t.state === "failed"
        ? `届きましたが確認できません: ${EMAIL_ERROR_LABELS[t.errorCode ?? ""] ?? t.errorCode ?? ""}`
        : t.state === "pending"
          ? "メールを待っています（3 秒ごとに確かめます）"
          : "";
  // After a reload the waiting test's mail comes from the server.
  const shown = mail ?? (t.to && t.subject && t.body ? { to: t.to, subject: t.subject, body: t.body } : null);

  return (
    <div className="card">
      <h3 id="email-confirm-heading">メールアドレスの確認</h3>
      <p>
        現在の状態: <strong>{v.enabled ? "有効" : "無効"}</strong>
      </p>
      <form aria-labelledby="email-confirm-heading" onSubmit={save}>
        <label htmlFor="email-confirm-domain">メール用のドメイン（受け取りと送信に使う。例: confirm.example.jp）</label>
        <input id="email-confirm-domain" name="email-confirm-domain" value={domain} maxLength={253} onChange={(e) => setDomain(e.target.value)} />
        <button type="submit" className="btn" disabled={busy}>保存</button>
      </form>

      {v.receiveDomain && (
        <>
          <h4>入れる DNS の値</h4>
          {v.entrances.smtp.configured && (
            <p>SMTP で受けるとき: 入れる DNS の値は、下の「メールの送信」の表を見てください。</p>
          )}
          {v.entrances.https.configured && <p>Cloudflare Email Routing を使うときは、Cloudflare が MX を入れます。</p>}
          <h4>入口の状態</h4>
          <ul>
            <li>
              SMTP: {v.entrances.smtp.configured ? `使えます（ポート ${v.entrances.smtp.port}、STARTTLS ${v.entrances.smtp.starttls ? "あり" : "なし"}）` : "使っていません"}
            </li>
            <li>HTTPS（<span className="mono">{v.entrances.https.path}</span>）: {v.entrances.https.configured ? "使えます" : "使っていません"}</li>
          </ul>

          <button type="button" className="btn" disabled={busy} onClick={makeTest}>テスト用のアドレスを出す</button>
          {shown && (
            <table>
              <tbody>
                {([["宛先", shown.to], ["件名", shown.subject], ["本文", shown.body]] as const).map(([k, text]) => (
                  <tr key={k}>
                    <th>{k}</th>
                    <td className="mono">{text}</td>
                    <td><button type="button" className="btn" onClick={() => copy(text)}>コピー</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div role="status">
            {result && <p>{result}{t.state === "passed" && t.from ? `（送信元: ${t.from}）` : ""}</p>}
          </div>
          {v.enabled ? (
            <button type="button" className="btn" disabled={busy} onClick={() => setEnabled(false)}>無効にする</button>
          ) : (
            <button type="button" className="btn btn-primary" disabled={busy || v.testPassedAt === null} onClick={() => setEnabled(true)}>有効にする</button>
          )}
        </>
      )}
      <div role="status">{status && <p>{status}</p>}</div>
    </div>
  );
}

/** One RFC 3161 TSA: an accredited service, a custom TSA or DigiCert. Secrets stay in files on the server. */
function TsaSettingsCard({ data, onSaved }: { data: TsaSettingsView; onSaved: () => Promise<void> }) {
  const s = data.settings;
  const [kind, setKind] = useState<TsaKind>(s.kind);
  const [serviceId, setServiceId] = useState(s.accreditedServiceId ?? "");
  const [displayName, setDisplayName] = useState(s.kind === "custom" ? s.displayName : "");
  const [endpoint, setEndpoint] = useState(s.endpoint);
  const [authMethod, setAuthMethod] = useState<TsaAuthMethod>(s.authMethod);
  const [rootPem, setRootPem] = useState(s.trustedRootPem ?? "");
  const [enabled, setEnabled] = useState(s.enabled);
  const [consented, setConsented] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState("");
  const [test, setTest] = useState<TsaTestResult | null>(null);

  const chooseKind = (k: TsaKind) => {
    setKind(k);
    if (k === "digicert") setEndpoint(DIGICERT_ENDPOINT);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setStatus("");
    try {
      await apiFetch("/settings/timestamp", {
        method: "PUT",
        body: JSON.stringify({
          kind,
          ...(kind === "accredited" ? { accreditedServiceId: serviceId } : {}),
          ...(kind === "custom" ? { displayName, trustedRootPem: rootPem } : {}),
          endpoint,
          authMethod,
          enabled,
          consented,
        }),
      });
      setStatus("TSA の設定を保存しました。");
      setTest(null);
      await onSaved();
    } catch (e2) {
      setStatus(reauthAware(e2, "TSA の設定を保存できませんでした"));
    } finally {
      setBusy(false);
    }
  };

  const handleTest = async () => {
    setBusy(true);
    setStatus("");
    setTest(null);
    try {
      setTest(await apiFetch<TsaTestResult>("/settings/timestamp/test", { method: "POST" }));
    } catch (e2) {
      setStatus(e2 instanceof Error ? e2.message : "接続を試せませんでした");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card">
      <h3 id="tsa-heading">タイムスタンプ（TSA）</h3>
      <p>{data.notice}</p>
      <p>
        現在の状態: <strong>{s.enabled && s.adminConsentedAt ? "有効" : "無効"}</strong>（{s.displayName}）
      </p>
      <form aria-labelledby="tsa-heading" onSubmit={(e) => void handleSave(e)}>
        <fieldset style={{ border: 0, padding: 0, margin: "0 0 12px" }}>
          <legend style={{ fontWeight: 600, fontSize: 13, marginBottom: 4 }}>種類</legend>
          {TSA_KINDS.map(([value, text]) => (
            <label key={value} style={inlineLabel}>
              <input type="radio" name="tsa-kind" style={inlineInput} checked={kind === value} onChange={() => chooseKind(value)} />
              {text}
            </label>
          ))}
        </fieldset>

        {kind === "accredited" && (
          <>
            <label htmlFor="tsa-service">サービス（認定の一覧の日付: {data.accreditedListDate}）</label>
            <select id="tsa-service" name="tsa-service" value={serviceId} onChange={(e) => setServiceId(e.target.value)} required>
              <option value="">選んでください</option>
              {data.accreditedServices.map((sv) => (
                <option key={sv.id} value={sv.id}>
                  {sv.name}（{sv.provider}）
                </option>
              ))}
            </select>
          </>
        )}

        {kind === "custom" && (
          <>
            <label htmlFor="tsa-name">表示名（100 文字まで）</label>
            <input id="tsa-name" name="tsa-name" value={displayName} maxLength={100} onChange={(e) => setDisplayName(e.target.value)} />
          </>
        )}

        <label htmlFor="tsa-endpoint">接続先 URL（http または https。認証を使うときは https）</label>
        <input
          id="tsa-endpoint"
          name="tsa-endpoint"
          type="url"
          value={endpoint}
          maxLength={2048}
          required
          pattern={authMethod === "none" ? undefined : "https://.*"}
          title={authMethod === "none" ? undefined : "認証を使うときは https の URL にしてください"}
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          onChange={(e) => setEndpoint(e.target.value)}
        />

        <fieldset style={{ border: 0, padding: 0, margin: "0 0 12px" }}>
          <legend style={{ fontWeight: 600, fontSize: 13, marginBottom: 4 }}>認証方式</legend>
          {TSA_AUTH_METHODS.map(([value, text]) => (
            <label key={value} style={inlineLabel}>
              <input type="radio" name="tsa-auth" style={inlineInput} checked={authMethod === value} onChange={() => setAuthMethod(value)} />
              {text}
            </label>
          ))}
        </fieldset>

        {authMethod !== "none" && (
          <div className="notice">
            秘密のファイル（サーバーのシークレットのフォルダに置きます。画面からは入れられず、ここにも表示しません）
            <ul>
              {authMethod === "basic"
                ? secretLine("tsa-basic-auth", data.secrets.basicAuth)
                : [secretLine("tsa-client-cert", data.secrets.clientCert), secretLine("tsa-client-key", data.secrets.clientKey)]}
            </ul>
          </div>
        )}

        {kind === "custom" && (
          <>
            <label htmlFor="tsa-root">ルート証明書（PEM）</label>
            <textarea
              id="tsa-root"
              name="tsa-root"
              rows={6}
              className="mono"
              value={rootPem}
              required
              spellCheck={false}
              onChange={(e) => setRootPem(e.target.value)}
            />
          </>
        )}

        <label style={inlineLabel}>
          <input type="checkbox" name="tsa-consent" style={inlineInput} checked={consented} required={enabled} onChange={(e) => setConsented(e.target.checked)} />
          外へ送る先は、設定した TSA と、その証明書が示す失効の情報のサーバーです。送るのはハッシュだけで、PDF の本文や個人情報は送りません。これに同意します。
        </label>
        <label style={inlineLabel}>
          <input type="checkbox" name="tsa-enabled" style={inlineInput} checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          有効にする
        </label>

        <div style={{ display: "flex", gap: 10, marginTop: 12 }}>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            設定を保存する
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => void handleTest()}>
            接続を試す
          </button>
        </div>
      </form>

      <div role="status" style={{ marginTop: 12 }}>
        {status && <p>{status}</p>}
        {test &&
          (test.status === "valid" ? (
            <div className="notice">
              <p>接続できました。{test.label}</p>
              {test.genTime && <p>時刻: {formatJapanTime(test.genTime)}</p>}
              {test.signerSubject && <p>TSA の証明書: {test.signerSubject}</p>}
              {test.signerNotAfter && <p>証明書の期限: {formatJapanTime(test.signerNotAfter)}</p>}
              {test.listMaybeStale && <p>一覧が古い可能性があります（一覧の日付: {data.accreditedListDate}）</p>}
            </div>
          ) : (
            <div className="notice notice-error">
              {test.status === "failed" ? "TSA からタイムスタンプを取れませんでした" : "取ったタイムスタンプを確かめられませんでした"}
              （{test.reason}）
            </div>
          ))}
      </div>
    </div>
  );
}

/** Screen 12: TSA and Bitcoin anchoring consent, backup management */
export function AdminSettingsPage() {
  const data = useLoaderData() as {
    tsa: TsaSettingsView;
    email: EmailConfirmView | null;
    bitcoin: {
      enabled: boolean;
      calendars: string[];
      explorers: Array<{ name: string; apiBase: string }>;
      consentText: string[];
    };
  };
  const revalidator = useRevalidator();
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");
  const [restoreReport, setRestoreReport] = useState<string>("");
  const [passkeyResult, setPasskeyResult] = useState("");
  const [mailKey, setMailKey] = useState(0);

  const handleToggleBitcoin = async (enable: boolean) => {
    setErr("");
    try {
      await apiFetch("/settings/bitcoin-anchor", {
        method: "PUT",
        body: JSON.stringify({ enabled: enable, consented: enable }),
      });
      setMsg(`Bitcoin への記録を${enable ? "有効" : "無効"}にしました`);
      await revalidator.revalidate();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "設定更新エラー");
    }
  };

  const handleAddPasskey = async () => {
    setPasskeyResult("");
    try {
      const opts = await apiFetch<{
        challengeId: string;
        options: Parameters<typeof startRegistration>[0]["optionsJSON"];
      }>("/auth/webauthn/register/options", { method: "POST" });
      const att = await startRegistration({ optionsJSON: opts.options });
      await apiFetch("/auth/webauthn/register/verify", {
        method: "POST",
        body: JSON.stringify({ challengeId: opts.challengeId, response: withoutPrfResults(att) }),
      });
      setPasskeyResult("パスキーを追加しました。次からはこのパスキーでもログインできます。");
    } catch (e2) {
      const m = e2 instanceof Error ? e2.message : "";
      setPasskeyResult(
        m.includes("REAUTH_REQUIRED")
          ? "安全のため、ログインし直してから追加してください（ログインから 5 分以内に限り追加できます）。"
          : m || "パスキーの追加に失敗しました"
      );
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

      <TsaSettingsCard data={data.tsa} onSaved={() => revalidator.revalidate()} />

      {data.email && (
        <>
          <EmailConfirmSettingsCard initial={data.email} onDomainSaved={() => setMailKey((k) => k + 1)} />
          <UsersCard />
          <MailSendingCard key={mailKey} />
        </>
      )}

      <div className="card">
        <h3>Bitcoin への記録（OpenTimestamps）</h3>
        <p>
          {"締結が完了した証拠パッケージ（ZIP）のハッシュを Bitcoin のブロックチェーンに記録する任意の機能です。" +
            "記録した時点でその ZIP があったことを、このシステムに頼らず誰でも確かめられるようになります。"}
        </p>
        <p>現在の状態: <strong>{data.bitcoin.enabled ? "有効" : "無効"}</strong></p>
        <p>有効にする前に次の点を確認してください。</p>
        <ul>
          {data.bitcoin.consentText.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
        <p>送り先（変更できません）:</p>
        <ul>
          {data.bitcoin.calendars.map((url) => (
            <li key={url}>calendar: {url}</li>
          ))}
          {data.bitcoin.explorers.map((e) => (
            <li key={e.apiBase}>
              explorer: {e.name}（{e.apiBase}）
            </li>
          ))}
        </ul>
        <div style={{ display: "flex", gap: 10 }}>
          <button type="button" className="btn btn-primary" onClick={() => void handleToggleBitcoin(true)}>
            同意して有効にする
          </button>
          <button type="button" className="btn" onClick={() => void handleToggleBitcoin(false)}>
            無効にする
          </button>
        </div>
      </div>

      <div className="card">
        <h3>バックアップと復元テスト</h3>
        <div className="notice notice-warn">
          データバックアップにはマスター鍵（DATA_MWK）を含みません。必ず別経路で鍵を保管し、定期的に復元訓練を行ってください。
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

      <div className="card">
        <h3>管理者のパスキー</h3>
        <p>
          パスキーをすべて失くすとログインできなくなります。別の端末（スマートフォンなど）やパスワードマネージャーにもパスキーを作っておくと、端末を失くしても別のパスキーでログインできます。追加できるのはログインから 5 分以内です。
        </p>
        <button type="button" className="btn" onClick={() => void handleAddPasskey()}>
          パスキーを追加
        </button>
        <span role="status" style={{ fontSize: 12, marginLeft: 10 }}>
          {passkeyResult}
        </span>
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
/** The Bitcoin part of a report, when a proof was given. */
function bitcoinCheckOf(report: Record<string, unknown> | null): BitcoinCheckView | null {
  const check = (report?.["checks"] as { bitcoinAnchor?: BitcoinCheckView } | undefined)?.bitcoinAnchor;
  return check && check.detail !== "NOT_PROVIDED" ? check : null;
}

function auditCountsOf(report: Record<string, unknown> | null): { disclosedCount: number; redactedCount: number } | null {
  const c = (report?.["checks"] as { auditChain?: { disclosedCount?: number; redactedCount?: number } } | undefined)?.auditChain;
  return c && typeof c.disclosedCount === "number" && typeof c.redactedCount === "number"
    ? { disclosedCount: c.disclosedCount, redactedCount: c.redactedCount }
    : null;
}

interface AccreditationView {
  serviceName: string;
}
const accreditationText = (a: AccreditationView | null | undefined) =>
  a ? `総務大臣の認定を受けた時刻認証業務（${a.serviceName}）によるタイムスタンプ` : "認定でない TSA";

/**
 * The TSA judgement of a report: at seal time (the server gives it only for a valid result anchored by the ZIP SHA-256),
 * and the current list's when it differs or when there is no seal-time one.
 */
function TsaAccreditation({ report }: { report: Record<string, unknown> | null }) {
  const t = (report?.["checks"] as { tsaTimestamp?: { detail?: string; genTime?: string; accreditedAtSeal?: AccreditationView | null; accreditedNow?: AccreditationView | null; accreditationMismatch?: boolean } } | undefined)
    ?.tsaTimestamp;
  if (t?.detail?.startsWith("TSA_NOT_VERIFIED_AT_SEAL")) {
    return <p>第三者RFC 3161タイムスタンプ: 判定不能（封印時にも検証できなかったトークンです。全体の判定には影響しません）</p>;
  }
  if (t?.detail?.startsWith("TSA_CUSTOM_ROOT_NOT_GIVEN")) {
    return <p>第三者RFC 3161タイムスタンプ: 判定不能（運営者が独自に設定した TSA のトークンで、その証明書が渡されていません。全体の判定には影響しません）</p>;
  }
  if (!t?.genTime) return null;
  const sealShown = t.accreditedAtSeal !== undefined;
  return (
    <div>
      <p>タイムスタンプの時刻: {formatJapanTime(t.genTime)}</p>
      {sealShown && <p>締結時の判定: {accreditationText(t.accreditedAtSeal)}</p>}
      {(t.accreditationMismatch || (!sealShown && t.accreditedNow !== undefined)) && <p>いまの一覧での判定: {accreditationText(t.accreditedNow)}</p>}
    </div>
  );
}

/** The final PDF's document timestamp as the manifest records it (the verifier gives it only for a valid result anchored by the ZIP SHA-256). */
function DocTimestampLine({ report }: { report: Record<string, unknown> | null }) {
  const d = (report?.["checks"] as { documentHash?: { docTimestamp?: { gen_time: string; accredited: { service_name: string } | null; revocation_status: string } | null } } | undefined)
    ?.documentHash?.docTimestamp;
  if (!d) return null;
  return (
    <p>
      完成 PDF の文書タイムスタンプ（マニフェストの記録）: {formatJapanTime(d.gen_time)}・
      {accreditationText(d.accredited ? { serviceName: d.accredited.service_name } : null)}・
      {d.revocation_status === "missing" ? "失効の情報なし" : "失効の情報を含めた"}
    </p>
  );
}

const ERS_REASONS: Array<[string, string]> = [
  ["ZIP_HASH_MISMATCH", "この ZIP の記録ではありません"],
  ["CHAIN_HASH_MISMATCH", "記録の中のつながりが壊れています"],
  ["TOKEN_INVALID", "記録の中のタイムスタンプを検証できません"],
  ["TSA_CUSTOM_ROOT_NOT_GIVEN", "運営者が独自に設定した TSA のタイムスタンプで、その証明書が渡されていません"],
  ["GEN_TIME_NOT_INCREASING", "記録の中の時刻が前より後になっていません"],
  ["RENEWAL_AFTER_EXPIRY", "前のタイムスタンプの証明書が切れたあとに取り直されています"],
  ["MALFORMED_RECORD", ".ers を読めませんでした"],
  ["ARCHIVE_TOO_LARGE", "記録が大きいため、この画面では確かめていません。コマンドの検証器（cli/verify.ts）で確かめてください"],
];
const PDF_REASONS: Array<[string, string]> = [
  ["PDF_PREFIX_MISMATCH", "締結時の完成 PDF と先頭が一致しません（別の PDF です）"],
  ["PDF_APPENDED_CONTENT_NOT_TIMESTAMPS", "先頭は一致しますが、後ろにタイムスタンプ以外の追記があります"],
  ["PDF_TOO_MANY_TIMESTAMPS", "後ろに足したタイムスタンプが 100 回を超えるため、確かめていません"],
];
/** Why the page left the whole ZIP unchecked (indeterminate, pointing at the CLI); null when it did not. */
const ZIP_UNCHECKED_REASONS: Array<[string, string]> = [
  ["ARCHIVE_TOO_LARGE", "この ZIP は大きいため、この画面では確かめていません。コマンドの検証器（cli/verify.ts）で確かめてください"],
  ["VERIFY_RESOURCE_LIMIT", "このブラウザのメモリが足りないため、この画面では確かめていません。コマンドの検証器（cli/verify.ts）で確かめてください"],
  ["VERIFY_BROWSER_UNSUPPORTED", "このブラウザは署名の確認に要る機能（Ed25519）に対応していません。ブラウザを新しくするか、コマンドの検証器（cli/verify.ts）で確かめてください"],
  [
    "OLDER_EVIDENCE_FORMAT",
    "前の版で封印した形式の証拠パッケージのため、この版では確かめていません。封印した版のコマンドの検証器（cli/verify.ts）で確かめてください（形式 v3 は v0.5.0、v2 は v0.2.1、v1 は v0.1.0）",
  ],
];
const zipUncheckedText = (report: Record<string, unknown> | null) => {
  const detail = (report?.["checks"] as { packageStructure?: { detail?: string } } | undefined)?.packageStructure?.detail ?? "";
  return ZIP_UNCHECKED_REASONS.find(([code]) => detail.startsWith(code))?.[1] ?? null;
};
const verdict = (status: string) => (status === "valid" ? "有効" : status === "invalid" ? "無効" : "判定不能");
const reasonText = (reasons: Array<[string, string]>, detail: string) =>
  `${reasons.find(([code]) => detail.startsWith(code))?.[1] ?? "検証できませんでした"}（${detail}）`;

/** The evidence record and the later PDF given beside the ZIP; nothing for the ones not given. */
function LongTermLines({ report }: { report: Record<string, unknown> | null }) {
  const c = report?.["checks"] as
    | {
        evidenceRecord?: { status: string; detail: string; chain: Array<{ genTime: string; accredited: AccreditationView | null }> };
        pdfPrefix?: { status: string; detail: string };
      }
    | undefined;
  const ers = c?.evidenceRecord;
  const pdf = c?.pdfPrefix;
  const last = ers?.chain[ers.chain.length - 1];
  return (
    <>
      {ers && ers.detail !== "not provided" && (
        <p>
          {ers.status === "valid" && last
            ? `取り直しの記録: 有効（${ers.chain.length} 回、最後は ${formatJapanTime(last.genTime)}、${accreditationText(last.accredited)}）`
            : `取り直しの記録: ${verdict(ers.status)}（${reasonText(ERS_REASONS, ers.detail)}）`}
        </p>
      )}
      {pdf && pdf.detail !== "not provided" && (
        <p>
          {pdf.status === "valid"
            ? "PDF: 締結時の完成 PDF の後ろに追記したもの（先頭が一致）"
            : `PDF: ${verdict(pdf.status)}（${reasonText(PDF_REASONS, pdf.detail)}）`}
        </p>
      )}
    </>
  );
}

const EMAIL_STATE_TEXT: Record<string, string> = { confirmed: "確認済み", skipped: "送れないを選択", not_applicable: "対象外" };

/** The confirmation mail per signer: state, the name the mail was signed in (d=), and the verifier's detail. */
export function EmailConfirmationRows({ report }: { report: Record<string, unknown> | null }) {
  const rows = (report?.["checks"] as { emailConfirmations?: Array<{ signerId: string; sequence: number; state: string; status: string; detail: string; dkimDomain?: string }> } | undefined)
    ?.emailConfirmations;
  if (!rows?.length) return null;
  return (
    <table>
      <thead>
        <tr><th>署名者</th><th>メールアドレスの確認</th><th>署名の名義</th><th>内容</th></tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.signerId}>
            <td>#{r.sequence}</td>
            <td>
              <span className={`badge badge-${r.status}`}>{verdict(r.status)}</span>{" "}
              {/* The verifier says not_applicable until it has read the signed intent, so an invalid one may not be known. */}
              {r.status === "invalid" && r.state === "not_applicable" ? "—" : (EMAIL_STATE_TEXT[r.state] ?? r.state)}
            </td>
            <td className="mono">{r.dkimDomain ?? "—"}</td>
            <td>{r.detail}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

const bytesOf = async (file: File) => new Uint8Array(await file.arrayBuffer());

export function VerifyPage() {
  const settings = useLoaderData() as PageVerifySettings;
  const [pkgFile, setPkgFile] = useState<File | null>(null);
  const [packageSha256, setPackageSha256] = useState("");
  const [signerFingerprints, setSignerFingerprints] = useState("");
  const [otsFile, setOtsFile] = useState<File | null>(null);
  const [bitcoinLookup, setBitcoinLookup] = useState(false);
  const [ersFile, setErsFile] = useState<File | null>(null);
  const [pdfFile, setPdfFile] = useState<File | null>(null);
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const [err, setErr] = useState("");
  const [running, setRunning] = useState(false);

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pkgFile) return;
    setErr("");
    setReport(null); // an earlier "valid" must not stay above another file's error
    setRunning(true);
    try {
      const zipSha = packageSha256.trim();
      const signerFps = splitFingerprints(signerFingerprints);
      const malformed = [...(zipSha ? [zipSha] : []), ...signerFps].filter((fp) => !/^[0-9a-fA-F]{64}$/.test(fp));
      if (malformed.length > 0) {
        setErr(`SHA-256 と鍵の指紋は 64 文字の16進数で入力してください: ${malformed.join(", ")}`);
        return;
      }
      const res = await verifyPackage({
        settings,
        zipBytes: await bytesOf(pkgFile),
        packageSha256: zipSha,
        trustedSignerKeyFingerprints: signerFps,
        bitcoinLookup,
        ...(otsFile ? { otsProof: await bytesOf(otsFile) } : {}),
        ...(ersFile ? { evidenceRecord: await bytesOf(ersFile) } : {}),
        ...(pdfFile ? { pdf: await bytesOf(pdfFile) } : {}),
      });
      setReport({ ...res });
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "検証エラー");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="card">
      <h2>Evidence Package ローカル検証</h2>
      <p>
        Evidence Package (ZIP) を、このブラウザの中で検証します。選んだファイルはサーバーに送りません。中身の確認（署名者ごとのパスキーと耐量子の鍵の署名・最終 PDF・監査記録）がすべて通っても、次のどちらかを入れない限り全体は「判定不能（indeterminate）」になります。この画面はサーバーに保存された値を信頼に使いません。
      </p>
      <ul>
        <li>完了通知に載っている ZIP の SHA-256（受け取った完了通知からそのまま写してください）</li>
        <li>全署名者の鍵の指紋（署名者本人から、運営者を通さずに受け取ったもの）</li>
      </ul>
      {err && <div className="notice notice-error">{err}</div>}
      <form onSubmit={(e) => void handleVerify(e)}>
        <label>Evidence Package ZIP *</label>
        <input type="file" accept=".zip" onChange={(e) => setPkgFile(e.target.files?.[0] ?? null)} required />
        <label>完了通知の ZIP の SHA-256（64 文字、任意）</label>
        <input value={packageSha256} onChange={(e) => setPackageSha256(e.target.value)} />
        <label>署名者の鍵の指紋（SHA-256 hex 64 文字、任意・カンマ区切り）</label>
        <input value={signerFingerprints} onChange={(e) => setSignerFingerprints(e.target.value)} />
        <label>Bitcoin への記録の証明（evidence-contract-….zip.ots、任意）</label>
        <input type="file" accept=".ots" onChange={(e) => setOtsFile(e.target.files?.[0] ?? null)} />
        <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <input
            type="checkbox"
            style={{ width: "auto", margin: 0 }}
            checked={bitcoinLookup}
            onChange={(e) => setBitcoinLookup(e.target.checked)}
          />
          Bitcoin のブロックを取りに行って照合する（ブロックの番号だけをこのサーバーに送り、サーバーが mempool.space と Blockstream に問い合わせます）
        </label>
        <label>取り直しの記録（evidence-contract-….zip.ers、任意）</label>
        <input type="file" accept=".ers" onChange={(e) => setErsFile(e.target.files?.[0] ?? null)} />
        <label>完成 PDF（取り直しでタイムスタンプを後ろに足したもの、任意）</label>
        <input type="file" accept=".pdf,application/pdf" onChange={(e) => setPdfFile(e.target.files?.[0] ?? null)} />
        <button type="submit" className="btn btn-primary" disabled={running}>{running ? "検証しています…" : "検証を実行"}</button>
      </form>
      {zipUncheckedText(report) && <p>ZIP: 判定不能（{zipUncheckedText(report)}）</p>}
      {auditCountsOf(report) && (
        <p>監査記録: 全文 {auditCountsOf(report)!.disclosedCount} 件・伏せた {auditCountsOf(report)!.redactedCount} 件</p>
      )}
      <TsaAccreditation report={report} />
      <DocTimestampLine report={report} />
      <LongTermLines report={report} />
      <EmailConfirmationRows report={report} />
      {bitcoinCheckOf(report) && <BitcoinCheckResult check={bitcoinCheckOf(report)!} />}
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
