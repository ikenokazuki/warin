import React, { useEffect, useState } from "react";
import { apiFetch } from "../lib/api.ts";
import { mailFailureHint } from "../lib/mail-failure-text.ts";
import { reauthAware } from "../lib/reauth-text.ts";
import { formatJapanTime } from "../../../src/contracts/messages.ts";
import { portForSecurity, relayUnsaved } from "../lib/relay-form.ts";

interface DnsRecord { purpose: "mx" | "dkim" | "dmarc" | "spf"; name: string; type: "MX" | "TXT"; value: string; zoneValue: string }
interface DnsCheck { purpose: DnsRecord["purpose"]; state: "ok" | "warn" | "ng"; reason: string }
interface MailView {
  enabled: boolean;
  attachEnabled: boolean;
  relay: { host: string; port: number; security: "starttls" | "tls"; username: string | null; passwordSet: boolean } | null;
  spfInclude: string | null;
  dkim: { selector: string; publicKeyB64: string; createdAt: string; previous: { selector: string; publicKeyB64: string } | null } | null;
  testPassedAt: string | null;
  testPending: boolean;
}
interface MailData { domain: string | null; fromAddress: string | null; view: MailView; records: DnsRecord[] }
type TestResult = { sent: true } | { sent: false; command: string; response: string };

const PURPOSE_LABEL: Record<DnsRecord["purpose"], string> = { mx: "受け取り（MX）", dkim: "DKIM の公開鍵", dmarc: "DMARC", spf: "SPF" };
const REASON_LABEL: Record<string, string> = {
  FOUND: "見つかりました",
  MISSING: "見つかりません",
  KEY_MISMATCH: "公開鍵の値が違います",
  DMARC_WEAK: "方針が弱いです（p=quarantine か p=reject にしてください）",
  SPF_MULTIPLE: "SPF のレコードが複数あります（1 つにまとめてください）",
  MX_OTHER: "別のホストを指しています（ほかのメールサーバーで受けて Warin に回しているなら、このままで問題ありません）",
  LOOKUP_FAILED: "問い合わせに失敗しました（あとでやり直してください）",
};
const MARK = { ok: ["badge-valid", "○"], warn: ["badge-indeterminate", "△"], ng: ["badge-invalid", "✕"] } as const;
const SEND_CONSENT = "契約名・当事者の名前とメールアドレス・署名用の URL・確定 PDF の SHA-256 が、中継先を通ります。";
const ATTACH_CONSENT =
  "最終 PDF・合意締結証明書・証拠パッケージ（ZIP）が中継先を通り、中継先によっては一定期間保存されます。自社のメールサーバーを中継先にすれば外に出ません。中継先から先は暗号化されない経路もありえます。中継先に『TLS が使えない相手には送らない』設定があれば有効にしてください。";

type Section = "dns" | "relay" | "dkim" | "test" | "verify" | "enabled" | "attachments";

/** Outgoing mail: DNS values, relay, DKIM key, test mail, and the two consented switches. */
export function MailSendingCard() {
  const [d, setD] = useState<MailData | null>(null);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{ at: Section; text: string } | null>(null);
  const [checks, setChecks] = useState<DnsCheck[] | null>(null);
  const [zone, setZone] = useState(false);
  const [host, setHost] = useState("");
  const [port, setPort] = useState("587");
  const [security, setSecurity] = useState<"starttls" | "tls">("starttls");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [spf, setSpf] = useState("");
  const [test, setTest] = useState<TestResult | null>(null);
  const [code, setCode] = useState("");
  const [consenting, setConsenting] = useState<"enabled" | "attachments" | null>(null);
  const [consent, setConsent] = useState(false);

  const fill = (x: MailData) => {
    setD(x);
    const r = x.view.relay;
    if (r) { setHost(r.host); setPort(String(r.port)); setSecurity(r.security); setUsername(r.username ?? ""); }
    setSpf(x.view.spfInclude ?? "");
  };
  useEffect(() => {
    apiFetch<MailData>("/settings/mail").then(fill, (e) => setLoadError(reauthAware(e, "メールの設定を読み込めませんでした")));
  }, []);

  const run = async (at: Section, fn: () => Promise<string | void>, fallback: string, reload = true) => {
    setBusy(true);
    setStatus(null);
    try {
      const msg = await fn();
      if (reload) setD(await apiFetch<MailData>("/settings/mail")); // not the form: it may hold edits not saved yet
      if (msg) setStatus({ at, text: msg });
    } catch (e) {
      setStatus({ at, text: reauthAware(e, fallback) });
    } finally {
      setBusy(false);
    }
  };
  const put = (path: string, body: unknown) => apiFetch(`/settings/mail/${path}`, { method: "PUT", body: JSON.stringify(body) });
  const copy = (text: string) => void navigator.clipboard?.writeText(text);

  if (loadError) return <div className="card"><h3>メールの送信</h3><div className="notice notice-error">{loadError}</div></div>;
  if (!d) return <div className="card"><h3>メールの送信</h3><p>読み込み中です。</p></div>;
  const v = d.view;

  const saveRelay = (e: React.FormEvent) => {
    e.preventDefault();
    void run("relay", async () => {
      await put("relay", {
        host: host.trim(), port: Number(port), security,
        username: username.trim() === "" ? null : username.trim(),
        ...(password === "" ? {} : { password }),
        spfInclude: spf.trim() === "" ? null : spf.trim(),
      });
      setPassword(""); setChecks(null); setTest(null);
      return "中継先を保存しました。送信は無効に戻り、テストをやり直します。";
    }, "中継先を保存できませんでした");
  };
  const makeKey = () =>
    void run("dkim", async () => {
      await apiFetch("/settings/mail/dkim", { method: "POST" });
      setChecks(null); setTest(null);
      return "DKIM の鍵を作りました。上の表の値を DNS に入れてください。";
    }, "鍵を作れませんでした");
  const checkDns = () =>
    void run("dns", async () => { setChecks(await apiFetch<DnsCheck[]>("/settings/mail/dns-check", { method: "POST" })); }, "DNS を確かめられませんでした", false);
  const sendTest = () =>
    void run("test", async () => {
      const r = await apiFetch<TestResult>("/settings/mail/test", { method: "POST" });
      setTest(r);
      return r.sent ? "テストのメールを送りました。届いたメールの 6 桁の番号を下に入れてください。" : undefined;
    }, "テストのメールを送れませんでした");
  const verify = (e: React.FormEvent) => {
    e.preventDefault();
    void run("verify", async () => {
      const r = await apiFetch<{ passed: boolean }>("/settings/mail/test/verify", { method: "POST", body: JSON.stringify({ code: code.trim() }) });
      setCode("");
      if (r.passed) setTest(null);
      return r.passed ? "確かめられました。" : "番号が違うか、期限が切れています。もう一度テストのメールを送ってください。";
    }, "確かめられませんでした");
  };
  const toggle = (which: "enabled" | "attachments", enabled: boolean) =>
    void run(which, async () => {
      await put(which, { enabled, consent: enabled && consent });
      setConsenting(null); setConsent(false);
      return (which === "enabled" ? "メールの送信を" : "締結完了のメールへの添付を") + (enabled ? "有効にしました。" : "無効にしました。");
    }, "切り替えられませんでした");
  const unsaved = relayUnsaved({ host, port, security, username, password, spf }, v);
  const ready = v.relay !== null && v.dkim !== null && v.testPassedAt !== null;

  // Next to the button that was pressed: the card is longer than a screen, so one place for all results goes unseen.
  const note = (at: Section) => <div role="status">{status?.at === at && <div className="notice">{status.text}</div>}</div>;

  const consentBox = (which: "enabled" | "attachments", text: string, label: string) => (
    <div className="notice notice-warn">
      <label>
        <input type="checkbox" checked={consent} onChange={(e) => setConsent(e.target.checked)} /> {text}
      </label>
      <button type="button" className="btn btn-primary" disabled={busy || !consent} onClick={() => toggle(which, true)}>{label}</button>
      <button type="button" className="btn" disabled={busy} onClick={() => { setConsenting(null); setConsent(false); }}>やめる</button>
    </div>
  );

  return (
    <div className="card">
      <h3 id="mail-sending-heading">メールの送信</h3>
      <p>
        契約の招待・締結完了のお知らせをメールで送る任意の機能です。現在の状態: <strong>{v.enabled ? "有効" : "無効"}</strong>
        {d.fromAddress && <>（差出人: <span className="mono">{d.fromAddress}</span>）</>}
      </p>

      <h4>入れる DNS の値</h4>
      {d.domain === null ? (
        <p>先に、上の「メールアドレスの確認」のカードでメール用のドメインを設定してください。</p>
      ) : d.records.length === 0 ? (
        <p>DKIM の鍵を作ると、入れる値の表が出ます。</p>
      ) : (
        <>
          <p>
            <button type="button" className={zone ? "btn" : "btn btn-primary"} aria-pressed={!zone} onClick={() => setZone(false)}>そのまま入れる値</button>{" "}
            <button type="button" className={zone ? "btn btn-primary" : "btn"} aria-pressed={zone} onClick={() => setZone(true)}>ゾーンファイルの形</button>
          </p>
          {d.records.map((r) => {
            const c = checks?.find((x) => x.purpose === r.purpose);
            const val = zone ? r.zoneValue : r.value;
            return (
              <table key={r.purpose} style={{ marginBottom: 12 }}>
                <tbody>
                  <tr><th>用途</th><td>{PURPOSE_LABEL[r.purpose]}</td></tr>
                  <tr><th>名前</th><td className="mono" style={{ wordBreak: "break-all" }}>{r.name}</td></tr>
                  <tr><th>種類</th><td>{r.type}</td></tr>
                  <tr>
                    <th>値</th>
                    <td>
                      <span className="mono" style={{ wordBreak: "break-all" }}>{val}</span>{" "}
                      <button type="button" className="btn" onClick={() => copy(val)}>コピー</button>
                    </td>
                  </tr>
                  {c && (
                    <tr>
                      <th>確認</th>
                      <td><span className={`badge ${MARK[c.state][0]}`}>{MARK[c.state][1]}</span> {REASON_LABEL[c.reason] ?? c.reason}</td>
                    </tr>
                  )}
                </tbody>
              </table>
            );
          })}
          {v.dkim?.previous && (
            <p>前の鍵（<span className="mono">{v.dkim.previous.selector}</span>）の値は、送ったメールの確かめのため、30 日ほど残してから消してください。</p>
          )}
          <ul>
            <li>DNS の値は反映に時間がかかることがあります。</li>
            <li>中継先の多くは封筒の差出人に自分のドメインを使うので、SPF が無くても DMARC は DKIM で通ります。</li>
            <li>中継先がドメインの確認のために求める値（中継先の DKIM・確認用の TXT など）は、中継先の案内どおりに入れてください。</li>
          </ul>
          <button type="button" className="btn" disabled={busy} onClick={checkDns}>DNS を確かめる</button>
          {note("dns")}
        </>
      )}

      <h4 id="mail-relay-heading">中継先</h4>
      <form aria-labelledby="mail-relay-heading" onSubmit={saveRelay} onChange={() => setStatus(null)}>
        <label htmlFor="mail-relay-host">ホスト名</label>
        <input id="mail-relay-host" value={host} maxLength={253} required onChange={(e) => setHost(e.target.value)} />
        <label htmlFor="mail-relay-port">ポート</label>
        <input id="mail-relay-port" type="number" min={1} max={65535} value={port} required onChange={(e) => setPort(e.target.value)} />
        <label htmlFor="mail-relay-security">方式</label>
        <select id="mail-relay-security" value={security} onChange={(e) => {
          const next = e.target.value as "starttls" | "tls";
          setSecurity(next); setPort(portForSecurity(next, port));
        }}>
          <option value="starttls">STARTTLS（587 番など）</option>
          <option value="tls">TLS（465 番など）</option>
        </select>
        <label htmlFor="mail-relay-user">ユーザー名</label>
        <input id="mail-relay-user" value={username} maxLength={255} autoComplete="off" onChange={(e) => setUsername(e.target.value)} />
        <label htmlFor="mail-relay-pass">パスワード</label>
        <input
          id="mail-relay-pass" type="password" value={password} maxLength={1024} autoComplete="new-password"
          placeholder={v.relay?.passwordSet ? "設定済み・変えるときだけ入れる" : ""} onChange={(e) => setPassword(e.target.value)}
        />
        <label htmlFor="mail-relay-spf">SPF に入れる中継先の値（任意。例: amazonses.com）</label>
        <input id="mail-relay-spf" value={spf} maxLength={253} onChange={(e) => setSpf(e.target.value)} />
        <button type="submit" className="btn" disabled={busy}>保存</button>
      </form>
      {note("relay")}
      <p>送信専用のメールサービス（Amazon SES・Resend など）か自社のメールサーバーを勧めます。Gmail・Microsoft 365 のメールボックスは差出人を書き換えたり断ったりします。</p>

      <h4>DKIM の鍵</h4>
      {v.dkim ? (
        <p>
          今の鍵: <span className="mono">{v.dkim.selector}</span>（{formatJapanTime(v.dkim.createdAt)} に作成）
        </p>
      ) : (
        <p>まだ鍵がありません。</p>
      )}
      <button
        type="button" className="btn" disabled={busy || d.domain === null}
        onClick={() => {
          if (v.dkim && !window.confirm("鍵を作り直すと、送信は無効に戻り、テストと DNS の確かめをやり直します。作り直しますか。")) return;
          makeKey();
        }}
      >
        {v.dkim ? "作り直す" : "鍵を作る"}
      </button>
      {note("dkim")}
      {v.dkim && <p>作り直すと、送信は無効に戻ります。新しい鍵を DNS に入れてから、テストをやり直してください。</p>}

      <h4>テスト</h4>
      <p>テストのメールは、ログイン中の自分のアドレスに送ります。届いた番号を入れると、送信を有効にできます。</p>
      <button type="button" className="btn" disabled={busy || unsaved || v.dkim === null} onClick={sendTest}>テストのメールを送る</button>
      {note("test")}
      {unsaved && <p>{v.relay === null ? "先に、上の「中継先」を入れて「保存」を押してください。" : "「中継先」に保存していない変更があります。先に「保存」を押してください。"}</p>}
      {test && !test.sent && (
        <div className="notice notice-error">
          中継先が断りました: <span className="mono">{test.command}</span> <span className="mono">{test.response}</span>
          <br />
          {mailFailureHint(test.response, test.command)}
        </div>
      )}
      <form onSubmit={verify}>
        <label htmlFor="mail-test-code">届いたメールの番号（6 桁）</label>
        <input id="mail-test-code" value={code} inputMode="numeric" pattern="\d{6}" maxLength={6} autoComplete="one-time-code" onChange={(e) => setCode(e.target.value)} />
        <button type="submit" className="btn" disabled={busy || !/^\d{6}$/.test(code.trim())}>確かめる</button>
      </form>
      {note("verify")}
      <p>
        {v.testPassedAt ? `テストは ${formatJapanTime(v.testPassedAt)} に確かめられました。` : v.testPending ? "番号を待っています。" : "テストはまだです。"}
        {" "}メールが迷惑メールに入ったときは、上の DNS の値（特に DKIM・DMARC・SPF）を見直してください。
      </p>

      <h4>送信の有効・無効</h4>
      {v.enabled ? (
        <button type="button" className="btn" disabled={busy} onClick={() => toggle("enabled", false)}>送信を無効にする</button>
      ) : (
        <>
          <p>中継先と DKIM の鍵を設定し、テストのメールの番号を確かめ、DKIM の公開鍵が DNS に見つかると有効にできます。</p>
          <button type="button" className="btn btn-primary" disabled={busy || !ready} onClick={() => { setConsenting("enabled"); setConsent(false); }}>送信を有効にする</button>
          {consenting === "enabled" && consentBox("enabled", SEND_CONSENT, "同意して有効にする")}
        </>
      )}
      {note("enabled")}

      <h4>締結完了のメールへの添付</h4>
      <p>既定は無効です。有効にすると、締結完了のメールに最終 PDF などを付けて送ります。</p>
      {v.attachEnabled ? (
        <button type="button" className="btn" disabled={busy} onClick={() => toggle("attachments", false)}>添付をやめる</button>
      ) : (
        <>
          <button type="button" className="btn" disabled={busy || !v.enabled} onClick={() => { setConsenting("attachments"); setConsent(false); }}>締結完了のメールに添付する</button>
          {consenting === "attachments" && consentBox("attachments", ATTACH_CONSENT, "同意して添付する")}
        </>
      )}
      {note("attachments")}
    </div>
  );
}
