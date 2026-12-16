import { useEffect, useId, useRef, useState } from "react";
import type { MailProvider, SignerEmailState } from "../../../src/contracts/email-confirmation.ts";
import { formatJapanTime } from "../../../src/contracts/messages.ts";
import { signatureNameLabel } from "../../../src/email/labels.ts";
import { ApiError, apiFetch } from "../lib/api.ts";
import { QrCode } from "./QrCode.tsx";

interface ConfirmationMail {
  to: string;
  subject: string;
  body: string;
  number: string;
  provider: MailProvider;
  composeUrl: string | null;
  mailtoUrl: string;
  expiresAt: string;
}

type LastError = { code: string; at: string } | null;

const SIGNATURE_UNVERIFIED = "メールの提供元の署名を確かめられませんでした";

/** Why the latest mail did not confirm, and what to do next. */
function errorText(code: string, invitedEmail: string): { title: string; next: string } {
  switch (code) {
    case "FROM_MISMATCH":
      return { title: "別のアドレスから届きました", next: `${invitedEmail} から送ってください。` };
    case "NUMBER_NOT_FOUND":
      return { title: "確認番号が見つかりませんでした", next: "本文を書き換えずに送ってください。" };
    case "SUBJECT_MISMATCH":
      return { title: "件名が違います", next: "件名を変えずに、返信や転送ではなく新しいメールとして送ってください。" };
    case "DKIM_UNVERIFIED":
      return { title: SIGNATURE_UNVERIFIED, next: "お使いのメールが署名を付けていないか、途中で書き換えられた可能性があります。" };
    case "DKIM_MICROSOFT365_TENANT":
      return { title: SIGNATURE_UNVERIFIED, next: "会社で自社名義の署名を設定していない Microsoft 365 からのメールは、今は確認できません。" };
    case "DKIM_WORKSPACE_UNSUPPORTED_DOMAIN":
      return { title: SIGNATURE_UNVERIFIED, next: "このドメインでは、会社で自社名義の署名を設定していない Google Workspace からのメールは確認できません。" };
    default:
      return { title: "メールを読み取れませんでした", next: "新しいメールとして、もう一度送ってください。" };
  }
}

const MailIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
    <path d="M3 6h18v12H3zM3 6l9 7 9-7" fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
  </svg>
);

const muted = { margin: 0, color: "var(--text-muted)" } as const;

/** Step 3: the signer sends one mail from the invited address; the page polls until it is checked. */
export function EmailConfirmStep({
  token,
  invitedEmail,
  state,
  onDone,
}: {
  token: string;
  invitedEmail: string;
  state: SignerEmailState;
  onDone(next: SignerEmailState): void;
}) {
  const [current, setCurrent] = useState(state);
  const [mail, setMail] = useState<ConfirmationMail | null>(null);
  const [lastError, setLastError] = useState<LastError>(null);
  const [sent, setSent] = useState(false);
  const [copyNote, setCopyNote] = useState("");
  const [err, setErr] = useState("");
  const [startFailed, setStartFailed] = useState(false);
  const [linkGone, setLinkGone] = useState(false);
  const started = useRef(false);
  const mailRef = useRef<HTMLTableElement>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  // A touch screen is most likely the phone the mail is sent from: its mail app first, no QR code.
  const [coarse] = useState(() => window.matchMedia("(pointer: coarse)").matches);
  const waiting = state.state === "needed" && current.state === "needed" && !linkGone;

  // Once per visit, never per render or poll; again only from the retry button.
  const start = () => {
    setStartFailed(false);
    apiFetch<ConfirmationMail>(`/sign/${token}/email-confirmation/start`, { method: "POST" })
      .then(setMail)
      .catch(() => setStartFailed(true));
  };
  useEffect(() => {
    // The ref absorbs StrictMode's second run.
    if (state.state !== "needed" || started.current) return;
    started.current = true;
    start();
  }, [token, state.state]);

  useEffect(() => {
    // From the start, not only after a button: a mail sent from the QR code on a phone arrives without one.
    // The sign rate limit is per IP and shared by every signing call, so a hidden tab does not poll.
    if (!waiting) return;
    let live = true;
    let inFlight = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      clearTimeout(timer);
      if (!live || inFlight || document.hidden) return; // a hidden tab resumes on visibilitychange
      inFlight = true;
      let next = 3000;
      try {
        const r = await apiFetch<{ emailConfirmation: SignerEmailState; lastError: LastError }>(`/sign/${token}/email-confirmation`);
        if (!live) return;
        setLastError(r.lastError);
        if (r.emailConfirmation.state === "confirmed") {
          setCurrent(r.emailConfirmation);
          return;
        }
        if (r.emailConfirmation.state !== "needed") {
          onDone(r.emailConfirmation);
          return;
        }
      } catch (e) {
        if (!live) return;
        if (e instanceof ApiError && e.status === 429) next = 15000;
        else if (e instanceof ApiError && e.status >= 400 && e.status < 500) {
          // The invite was revoked, expired or used: asking again cannot help.
          setLinkGone(true);
          return;
        }
        // Otherwise (network, server) the next poll tries again.
      } finally {
        inFlight = false;
      }
      if (live) timer = setTimeout(() => void poll(), next);
    };
    const onVisibility = () => void poll();
    document.addEventListener("visibilitychange", onVisibility);
    void poll();
    return () => {
      live = false;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [waiting, token, onDone]);

  if (state.state === "confirmed") {
    // A later contract with the same passkey: nothing to send.
    return (
      <div className="notice">
        <strong>メールアドレス: 確認済み</strong>
        <p style={{ margin: "4px 0" }}>
          {invitedEmail} は、{formatJapanTime(state.confirmedAt)}にこのパスキーで確認済みです。今回は何もする必要はありません。
        </p>
        <p style={muted}>もう一度送っていただくのは、パスキーを作り直したときだけです。</p>
      </div>
    );
  }

  if (linkGone) {
    return (
      <div className="card">
        <h2 style={{ marginTop: 0, fontSize: 18 }}>メールアドレスの確認</h2>
        <div className="notice notice-error" role="alert" style={{ margin: 0 }}>
          この署名用のリンクは使えなくなりました（期限切れ・取り消しなど）。発行者に連絡してください。
        </div>
      </div>
    );
  }

  const copy = async () => {
    if (!mail) return;
    setSent(true);
    try {
      await navigator.clipboard.writeText(`宛先: ${mail.to}\n件名: ${mail.subject}\n本文: ${mail.body}`);
      setCopyNote("コピーしました。");
    } catch {
      // No clipboard here (insecure context, permission): select the mail so it can be copied by hand.
      if (mailRef.current) window.getSelection()?.selectAllChildren(mailRef.current);
      setCopyNote("コピーできませんでした。選択した内容をコピーしてください。");
    }
  };

  const onDialogClose = async () => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const choice = dialog.returnValue;
    dialog.returnValue = "";
    if (choice !== "skip") return;
    try {
      const r = await apiFetch<{ emailConfirmation: SignerEmailState }>(`/sign/${token}/email-confirmation/skip`, {
        method: "POST",
        body: JSON.stringify({ confirm: true }),
      });
      onDone(r.emailConfirmation);
    } catch (e) {
      setErr(e instanceof Error && e.message ? e.message : "処理に失敗しました");
    }
  };

  const previouslySkipped = state.state === "needed" && state.previouslySkipped;
  const prominentSkip = previouslySkipped || lastError !== null;
  const shownError = lastError ? errorText(lastError.code, invitedEmail) : null;
  const markSent = () => setSent(true);
  const skipButton = prominentSkip && (
    <button type="button" className="btn" style={{ justifyContent: "center" }} onClick={() => dialogRef.current?.showModal()}>
      メールを送れない
    </button>
  );
  const copyStatus = (
    <span role="status" style={{ fontSize: 12 }}>
      {copyNote}
    </span>
  );

  const numberAt = mail ? mail.body.lastIndexOf(mail.number) : -1;
  const mailTable = mail && (
    <table ref={mailRef} style={{ borderTop: "1px solid var(--border)" }}>
      <tbody>
        <tr>
          <th scope="row" style={{ width: 72 }}>宛先</th>
          <td className="mono">{mail.to}</td>
        </tr>
        <tr>
          <th scope="row">件名</th>
          <td>{mail.subject}</td>
        </tr>
        <tr>
          <th scope="row" style={{ verticalAlign: "top" }}>本文</th>
          <td>
            {numberAt < 0 ? (
              mail.body
            ) : (
              <>
                {mail.body.slice(0, numberAt)}
                <span className="mono" style={{ display: "inline-block" }}>{mail.number}</span>
                {mail.body.slice(numberAt + mail.number.length)}
              </>
            )}
          </td>
        </tr>
      </tbody>
    </table>
  );

  const sendButtons = coarse ? (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      {mail && (
        <>
          <a className="btn btn-primary" href={mail.mailtoUrl} onClick={markSent} style={{ justifyContent: "center", padding: 12, fontSize: 15 }}>
            <MailIcon />
            メールアプリで送信画面を開く
          </a>
          <button type="button" className="btn" style={{ justifyContent: "center", padding: 11 }} onClick={() => void copy()}>
            内容をコピー
          </button>
        </>
      )}
      {skipButton}
      {copyStatus}
    </div>
  ) : (
    <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
      {mail?.composeUrl && (
        <a className="btn btn-primary" href={mail.composeUrl} target="_blank" rel="noopener" onClick={markSent}>
          <MailIcon />
          {mail.provider === "gmail" ? "Gmail で送信画面を開く" : "Outlook で送信画面を開く"}
        </a>
      )}
      {mail && (
        <>
          <a className={mail.composeUrl ? "btn" : "btn btn-primary"} href={mail.mailtoUrl} onClick={markSent}>
            メールアプリで開く
          </a>
          <button type="button" className="btn" onClick={() => void copy()}>
            内容をコピー
          </button>
        </>
      )}
      {skipButton}
      {copyStatus}
    </div>
  );

  const qr = mail && !coarse && (
    <div style={{ display: "flex", gap: 12, alignItems: "center", fontSize: 13, color: "var(--text-muted)" }}>
      <QrCode text={mail.mailtoUrl} label="送信画面を開く QR コード" size={200} />
      <span>スマートフォンから送る場合は、この QR コードを読み取ってください。同じ内容で送信画面が開きます。</span>
    </div>
  );

  const confirmed = current.state === "confirmed" ? current : null;
  const divider = { borderTop: "1px solid var(--border)", paddingTop: 12, fontSize: 13 } as const;

  return (
    <div className="signer-stage-grid">
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {!confirmed && (
          <>
            <h2 style={{ margin: 0, fontSize: 18 }}>メールアドレスの確認</h2>
            {previouslySkipped && (
              <div className="notice" style={{ margin: 0 }}>
                前回は『メールを送れない』を選びました。
              </div>
            )}
            <div>
              <p style={{ margin: 0, fontSize: 14 }}>
                {!previouslySkipped && "はじめて署名する方にだけ、メールを 1 通送っていただいています。"}
                <strong>{invitedEmail}</strong> から、次の内容のメールを送信してください。宛先・件名・本文は入力済みです。
              </p>
              {/* Near the top, where the signer looks on coming back from the mail app; a correct mail can still follow. */}
              <div role="status" aria-live="polite">
                {shownError && lastError && (
                  <div className="notice notice-error" style={{ margin: "14px 0 0" }}>
                    <strong>{shownError.title}</strong>
                    <p style={{ margin: "4px 0 0", color: "var(--text)" }}>{shownError.next}</p>
                    <p style={{ ...muted, marginTop: 4, fontSize: 12 }}>{formatJapanTime(lastError.at)} に届いたメール</p>
                  </div>
                )}
              </div>
            </div>
            {startFailed && (
              <div className="notice notice-error" role="alert" style={{ margin: 0 }}>
                <p style={{ margin: "0 0 8px" }}>送るメールの内容を用意できませんでした。通信の状態を確かめて、もう一度お試しください。</p>
                <button type="button" className="btn" onClick={start}>
                  もう一度試す
                </button>
              </div>
            )}
            {err && (
              <div className="notice notice-error" role="alert" style={{ margin: 0 }}>
                {err}
              </div>
            )}
            {coarse ? (
              <>
                {sendButtons}
                {mailTable}
              </>
            ) : (
              <>
                {mailTable}
                {sendButtons}
                {qr}
              </>
            )}
          </>
        )}

        {/* One live region for the wait and the confirmation, kept in place so the change is announced. */}
        <div role="status" aria-live="polite" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {confirmed ? (
            <>
              <h2 style={{ margin: 0, fontSize: 18, color: "var(--success)" }}>メールアドレスを確認しました</h2>
              <p style={{ margin: 0 }}>
                {invitedEmail}（{signatureNameLabel(confirmed.nameClass, confirmed.dkimDomain)}）
              </p>
              <p style={muted}>同じパスキーなら、次の契約からこの手順はありません。</p>
            </>
          ) : !mail ? null : sent ? (
            <div style={divider}>
              <strong style={{ fontSize: 15 }}>到着を待っています</strong>
              <p style={{ margin: "4px 0 8px" }}>届くと自動で次の手順に進みます。ふつうは 1 分以内です。</p>
              <strong>届かないとき</strong>
              <p style={{ ...muted, marginTop: 4 }}>
                「送信済み」に入っているか、宛先が変わっていないかを確かめてください。会社のメールでは、社外への送信が制限されていることがあります。
              </p>
            </div>
          ) : (
            <p style={{ ...muted, ...divider }}>
              {coarse
                ? "送信したら、この画面に戻ってください。届くと自動で次の手順に進みます。"
                : "到着を待っています。届くと自動で次の手順に進みます（ふつうは 1 分以内）。"}
            </p>
          )}
        </div>

        {confirmed && (
          <button type="button" className="btn btn-hanko" style={{ alignSelf: "flex-start" }} onClick={() => onDone(confirmed)}>
            押印に進む
          </button>
        )}
        {!confirmed && !prominentSkip && (
          <button
            type="button"
            onClick={() => dialogRef.current?.showModal()}
            style={{ alignSelf: "flex-start", padding: "4px 0", minHeight: 24, border: 0, background: "none", color: "var(--primary)", fontSize: 13, cursor: "pointer" }}
          >
            メールを送れない場合
          </button>
        )}

        <dialog ref={dialogRef} aria-labelledby={titleId} onClose={() => void onDialogClose()}>
          <h1 id={titleId} style={{ fontSize: 18 }}>メールを送れない場合</h1>
          <p>確認なしで進みます。発行者の画面と証拠に『メールの確認なし』と残ります。</p>
          <form method="dialog" style={{ display: "flex", gap: 10, justifyContent: "flex-end" }}>
            <button type="submit" className="btn" value="cancel" autoFocus>
              やめる
            </button>
            <button type="submit" className="btn btn-primary" value="skip">
              確認なしで進む
            </button>
          </form>
        </dialog>
      </div>

      {!confirmed && (
        <aside className="card" style={{ fontSize: 13, display: "flex", flexDirection: "column", gap: 10 }}>
          <h3 style={{ margin: 0, fontSize: 15 }}>このメールについて</h3>
          <p style={{ margin: 0 }}>
            送信したメールには、メールの提供元が電子署名を付けます。この署名で、このメールアドレスの持ち主が、いま登録したパスキーを使うことを確かめます。
          </p>
          <p style={{ margin: 0 }}>署名は提供元が付けるものなので、発行者やこのサービスの運営者が作ることはできません。</p>
          <p style={{ margin: 0 }}>同じパスキーで署名するときは、次の契約からこの手順はありません。</p>
          <p style={muted}>確認番号は消さずに送ってください。末尾に会社の署名などが付いても問題ありません。</p>
        </aside>
      )}
    </div>
  );
}
