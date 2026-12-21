import React, { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router";
import { startRegistration } from "@simplewebauthn/browser";
import { ApiError, apiFetch, setCsrfToken } from "../lib/api.ts";
import { withoutPrfResults } from "../lib/pq-consent-key.ts";
import { ROLE_LABEL, type Role } from "../lib/roles.ts";
import { formatJapanTime } from "../../../src/contracts/messages.ts";

interface InviteView {
  tenantName: string;
  invitedBy: string;
  role: Role;
  email: string;
  displayName: string;
  kind: "new" | "reissue";
  expiresAt: string;
}

const REASON: Record<string, string> = {
  INVITE_NOT_FOUND: "この招待は見つかりません。URL を確かめてください。",
  INVITE_EXPIRED: "この招待は期限が切れています。招いた人に出し直しを頼んでください。",
  INVITE_USED:
    "この招待はすでに使われています。別のタブでこのページを開いていた場合は、このページを読み込み直してからもう一度お試しください。",
  INVITE_REVOKED: "この招待は取り消されています。招いた人に出し直しを頼んでください。",
  USER_DISABLED: "この人は停止中です。管理者に再開を頼んでください。",
};
const reason = (e: unknown, fallback: string) => (e instanceof ApiError && e.code && REASON[e.code]) || (e instanceof Error && e.message) || fallback;

/** Accepting an invite before login: show who invited, then create the passkey. */
export function JoinPage() {
  const token = encodeURIComponent(useParams()["token"] ?? "");
  const navigate = useNavigate();
  const [invite, setInvite] = useState<InviteView | null>(null);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    apiFetch<InviteView>(`/auth/invites/${token}`).then(setInvite, (e) => setErr(reason(e, "招待を読み込めませんでした")));
  }, [token]);

  const join = async () => {
    setErr("");
    setBusy(true);
    try {
      const opts = await apiFetch<{
        challengeId: string;
        options: Parameters<typeof startRegistration>[0]["optionsJSON"];
      }>(`/auth/invites/${token}/register/options`, { method: "POST" });
      const att = await startRegistration({ optionsJSON: opts.options });
      const res = await apiFetch<{ csrfToken: string }>(`/auth/invites/${token}/register/verify`, {
        method: "POST",
        body: JSON.stringify({ challengeId: opts.challengeId, response: withoutPrfResults(att) }),
      });
      setCsrfToken(res.csrfToken);
      navigate("/");
    } catch (e) {
      setErr(reason(e, "パスキーを作れませんでした"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="container">
      <div className="card">
        <h2>Warin への招待</h2>
        {err && <div className="notice notice-error">{err}</div>}
        {invite && (
          <>
            <p>
              <strong>{invite.invitedBy}</strong> さんが、<strong>{invite.tenantName}</strong> に
              {invite.kind === "new" ? `「${ROLE_LABEL[invite.role]}」として` : "パスキーを作り直す人として"}あなたを招いています。
            </p>
            <table>
              <tbody>
                <tr><th>名前</th><td>{invite.displayName}</td></tr>
                <tr><th>メールアドレス</th><td>{invite.email}</td></tr>
                <tr><th>役割</th><td>{ROLE_LABEL[invite.role]}</td></tr>
                <tr><th>期限</th><td>{formatJapanTime(invite.expiresAt)}</td></tr>
              </tbody>
            </table>
            <p>
              <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void join()}>
                パスキーを作る
              </button>
            </p>
          </>
        )}
      </div>
    </div>
  );
}
