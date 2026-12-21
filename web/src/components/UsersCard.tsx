import React, { useCallback, useEffect, useState } from "react";
import { apiFetch } from "../lib/api.ts";
import { mailFailureHint } from "../lib/mail-failure-text.ts";
import { reauthAware } from "../lib/reauth-text.ts";
import { assignableRoles, ROLE_LABEL, type Role } from "../lib/roles.ts";
import { formatJapanTime } from "../../../src/contracts/messages.ts";

interface UserRow { id: string; displayName: string; email: string | null; role: Role; status: "active" | "disabled"; passkeys: number; lastLoginAt: string | null; assignedContracts: number }
interface InviteRow { id: string; email: string; displayName: string; role: Role; kind: "new" | "reissue"; expiresAt: string }
interface Issued { invite: InviteRow; url: string; delivery?: { ok: true } | { ok: false; command: string | null; response: string } }

/** Users of the organization: list, invite, and per-row actions (owner/admin only; the server asks for a recent login). */
export function UsersCard() {
  const [users, setUsers] = useState<UserRow[]>([]);
  const [invites, setInvites] = useState<InviteRow[]>([]);
  const [me, setMe] = useState<{ id: string; role: Role } | null>(null);
  const [mailOn, setMailOn] = useState(false);
  const [status, setStatus] = useState("");
  const [issued, setIssued] = useState<Issued | null>(null); // in memory only: the URL cannot be read again
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("operator");
  const [sendMail, setSendMail] = useState(false);
  const [moveFrom, setMoveFrom] = useState<string | null>(null);
  const [moveTo, setMoveTo] = useState("");

  const load = useCallback(async () => {
    try {
      const r = await apiFetch<{ users: UserRow[]; invites: InviteRow[] }>("/users");
      setUsers(r.users);
      setInvites(r.invites);
    } catch (e) {
      setStatus(reauthAware(e, "ユーザーを読み込めませんでした"));
    }
  }, []);
  useEffect(() => {
    void load();
    apiFetch<{ authenticated: boolean; user?: { id: string; role: string } }>("/auth/me").then((a) => a.user && setMe({ id: a.user.id, role: a.user.role as Role }), () => undefined);
    // Offering "send by mail" only when the server can; a failure here just hides it.
    apiFetch<{ view: { enabled: boolean } }>("/settings/mail").then((m) => setMailOn(m.view.enabled), () => setMailOn(false));
  }, [load]);

  const run = async (fn: () => Promise<string | void>, fallback: string) => {
    setStatus("");
    try {
      const msg = await fn();
      if (msg) setStatus(msg);
      await load();
    } catch (e) {
      setStatus(reauthAware(e, fallback));
    }
  };
  const post = (path: string, body?: unknown) => apiFetch<unknown>(path, { method: "POST", ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  const show = (r: Issued) => {
    setIssued(r);
    return r.delivery ? (r.delivery.ok ? "メールを送りました。" : "メールを送れませんでした。") : undefined;
  };

  const roles = me ? assignableRoles(me.role) : [];
  const stateOf = (u: UserRow) => (u.status === "disabled" ? "停止" : "有効");
  const others = users.filter((u) => u.status === "active" && u.role !== "auditor");

  return (
    <div className="card">
      <h3>ユーザー</h3>
      {status && <div className="notice">{status}</div>}

      {issued && (
        <div className="notice notice-warn">
          <p>
            {issued.invite.displayName}（{issued.invite.email}）への{issued.invite.kind === "new" ? "招待" : "パスキー作り直し"}の URL です。
            この画面を閉じると二度と表示されません。無くしたときは出し直してください。
          </p>
          <p className="mono" style={{ wordBreak: "break-all" }}>{issued.url}</p>
          {issued.delivery && !issued.delivery.ok && (
            <p>メールを送れませんでした。{mailFailureHint(issued.delivery.response, issued.delivery.command)}</p>
          )}
          <button type="button" className="btn" onClick={() => void navigator.clipboard?.writeText(issued.url)}>コピー</button>{" "}
          <button type="button" className="btn" onClick={() => setIssued(null)}>閉じる</button>
        </div>
      )}

      <table>
        <thead>
          <tr><th>名前</th><th>メールアドレス</th><th>役割</th><th>状態</th><th>パスキー</th><th>最後のログイン</th><th>担当の契約</th><th>操作</th></tr>
        </thead>
        <tbody>
          {users.map((u) => {
            const self = u.id === me?.id;
            const canTouch = !self && (me?.role === "owner" || u.role !== "owner");
            return (
              <tr key={u.id}>
                <td>{u.displayName}</td>
                <td>{u.email ?? "—"}</td>
                <td>
                  {canTouch ? (
                    <select
                      aria-label={`${u.displayName} の役割`}
                      value={u.role}
                      onChange={(e) => void run(async () => { await apiFetch(`/users/${u.id}/role`, { method: "PUT", body: JSON.stringify({ role: e.target.value }) }); }, "役割を変更できませんでした")}
                    >
                      {(roles.includes(u.role) ? roles : [u.role, ...roles]).map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                    </select>
                  ) : ROLE_LABEL[u.role]}
                </td>
                <td><span className={`badge ${u.status === "active" ? "badge-valid" : "badge-invalid"}`}>{stateOf(u)}</span></td>
                <td>{u.passkeys}</td>
                <td>{u.lastLoginAt ? formatJapanTime(u.lastLoginAt) : "—"}</td>
                <td>{u.assignedContracts} 件</td>
                <td>
                  {canTouch && (
                    <>
                      {u.status === "active" ? (
                        <button type="button" className="btn" onClick={() => void run(async () => { await post(`/users/${u.id}/disable`); }, "停止できませんでした")}>停止</button>
                      ) : (
                        <button type="button" className="btn" onClick={() => void run(async () => { await post(`/users/${u.id}/enable`); }, "再開できませんでした")}>再開</button>
                      )}{" "}
                      <button
                        type="button"
                        className="btn"
                        onClick={() => {
                          if (!window.confirm(`${u.displayName} のパスキーとログイン中の状態をすべて無効にし、作り直しの URL を出します。よろしいですか。`)) return;
                          void run(async () => show(await post(`/users/${u.id}/passkey-reissue`, { sendMail: sendMail && mailOn }) as Issued), "パスキーの作り直しを出せませんでした");
                        }}
                      >
                        パスキーの作り直し
                      </button>{" "}
                      {u.assignedContracts > 0 && (
                        <button type="button" className="btn" onClick={() => { setMoveFrom(u.id); setMoveTo(""); }}>契約を移す</button>
                      )}
                    </>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>

      {moveFrom && (
        <div className="notice">
          <label htmlFor="move-to">{users.find((u) => u.id === moveFrom)?.displayName} が担当の契約をすべて移す先</label>
          <select id="move-to" value={moveTo} onChange={(e) => setMoveTo(e.target.value)}>
            <option value="">選んでください</option>
            {others.filter((u) => u.id !== moveFrom).map((u) => <option key={u.id} value={u.id}>{u.displayName}（{ROLE_LABEL[u.role]}）</option>)}
          </select>{" "}
          <button
            type="button"
            className="btn btn-primary"
            disabled={!moveTo}
            onClick={() => void run(async () => { const r = (await post(`/users/${moveFrom}/transfer-contracts`, { toUserId: moveTo })) as { moved: number }; setMoveFrom(null); return `${r.moved} 件の契約を移しました。`; }, "契約を移せませんでした")}
          >
            移す
          </button>{" "}
          <button type="button" className="btn" onClick={() => setMoveFrom(null)}>やめる</button>
        </div>
      )}

      {invites.length > 0 && (
        <>
          <h4>招待中</h4>
          <table>
            <thead><tr><th>名前</th><th>メールアドレス</th><th>役割</th><th>種類</th><th>期限</th><th>操作</th></tr></thead>
            <tbody>
              {invites.map((i) => (
                <tr key={i.id}>
                  <td>{i.displayName}</td>
                  <td>{i.email}</td>
                  <td>{ROLE_LABEL[i.role]}</td>
                  <td>{i.kind === "new" ? "新しい人" : "パスキーの作り直し"}</td>
                  <td>{formatJapanTime(i.expiresAt)}</td>
                  <td>
                    <button type="button" className="btn" onClick={() => void run(async () => show(await post(`/users/invites/${i.id}/reissue`, { sendMail: sendMail && mailOn }) as Issued), "招待を出し直せませんでした")}>出し直す</button>{" "}
                    <button type="button" className="btn" onClick={() => void run(async () => { await post(`/users/invites/${i.id}/revoke`); }, "招待を取り消せませんでした")}>取り消す</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      <h4>招待する</h4>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void run(async () => {
            const r = (await post("/users/invites", { email, displayName: name, role, sendMail: sendMail && mailOn })) as Issued;
            setEmail("");
            setName("");
            return show(r);
          }, "招待を作れませんでした");
        }}
      >
        <label htmlFor="inv-email">メールアドレス *</label>
        <input id="inv-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        <label htmlFor="inv-name">表示名 *</label>
        <input id="inv-name" required value={name} onChange={(e) => setName(e.target.value)} />
        <label htmlFor="inv-role">役割</label>
        <select id="inv-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          {roles.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
        </select>
        {mailOn && (
          <p>
            <label><input type="checkbox" checked={sendMail} onChange={(e) => setSendMail(e.target.checked)} /> メールで送る（招待・出し直し・パスキーの作り直しに使います）</label>
          </p>
        )}
        <p><button type="submit" className="btn btn-primary" disabled={!email || !name}>招待を作る</button></p>
      </form>
    </div>
  );
}
