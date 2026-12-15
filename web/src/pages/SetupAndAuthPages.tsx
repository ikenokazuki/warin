import React, { useState } from "react";
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { useLoaderData, useNavigate } from "react-router";
import { apiFetch } from "../lib/api.ts";
import { withoutPrfResults } from "../lib/pq-consent-key.ts";
import { initialSetupStep, type SetupStep } from "../lib/setup-step.ts";

interface SystemStatusData {
  initialized: boolean;
  ownerPasskeyRegistered: boolean;
  setupResumable: boolean;
  /** Added by the /setup loader: whether this browser has a session. */
  authenticated: boolean;
  httpsExpected: boolean;
  expectedOrigin: string;
  rpId: string;
  tsa?: { providerId: string; enabled: boolean; endpoint: string };
}

/** Screen 1: Initial Setup Wizard */
export function SetupPage() {
  const status = useLoaderData() as SystemStatusData;
  const navigate = useNavigate();
  const [tenantName, setTenantName] = useState("株式会社サンプル");
  const [ownerName, setOwnerName] = useState("初期管理者");
  const [ownerEmail, setOwnerEmail] = useState("");
  const [setupToken, setSetupToken] = useState("");
  const [enableTsa, setEnableTsa] = useState(false);
  const [tsaConsent, setTsaConsent] = useState(false);
  const [step, setStep] = useState<SetupStep | "done">(initialSetupStep(status));
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const handleInitOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    try {
      await apiFetch("/setup/initialize", {
        method: "POST",
        body: JSON.stringify({
          tenantName,
          ownerDisplayName: ownerName,
          ownerEmailNormalized: ownerEmail,
          setupToken: setupToken.trim(),
        }),
      });
      if (enableTsa && tsaConsent) {
        await apiFetch("/settings/timestamp", {
          method: "PUT",
          body: JSON.stringify({
            kind: "digicert",
            endpoint: "http://timestamp.digicert.com",
            authMethod: "none",
            enabled: true,
            consented: true,
          }),
        });
      }
      setStep("passkey");
      setMsg("テナントを初期化しました。続けて管理者のWebAuthnパスキーを登録してください。");
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "初期化エラー");
    }
  };

  const handleResume = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    try {
      await apiFetch("/setup/resume", {
        method: "POST",
        body: JSON.stringify({ setupToken: setupToken.trim() }),
      });
      setStep("passkey");
      setMsg("初期設定を再開しました。続けて管理者のWebAuthnパスキーを登録してください。");
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "再開エラー");
    }
  };

  const handleRegisterPasskey = async () => {
    setErr("");
    try {
      const optsRes = await apiFetch<{
        challengeId: string;
        options: Parameters<typeof startRegistration>[0]["optionsJSON"];
      }>("/auth/webauthn/register/options", { method: "POST" });

      const attResp = await startRegistration({ optionsJSON: optsRes.options });
      await apiFetch("/auth/webauthn/register/verify", {
        method: "POST",
        body: JSON.stringify({ challengeId: optsRes.challengeId, response: withoutPrfResults(attResp) }),
      });
      setStep("done");
      setMsg("パスキー登録が完了しました。");
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "パスキー登録エラー");
    }
  };

  const tokenField = (
    <>
      <label htmlFor="setup-token">初期設定のトークン *</label>
      <input
        id="setup-token"
        aria-describedby="setup-token-help"
        value={setupToken}
        onChange={(e) => setSetupToken(e.target.value)}
        autoComplete="off"
        spellCheck={false}
        required
      />
      <p id="setup-token-help" style={{ fontSize: 12, color: "var(--text-muted)" }}>
        サーバーの起動ログに「setup token」として出ています（例: <code>podman logs warin</code>。Quadlet で動かしているときは <code>journalctl --user -u japanese-contract</code>）。起動のたびに変わります。
      </p>
    </>
  );

  return (
    <div className="container" style={{ maxWidth: 680 }}>
      <div className="card">
        <h2>初回セットアップウィザード</h2>
        {!status.httpsExpected && (
          <div className="notice notice-warn">
            現在の接続先 ({status.expectedOrigin}) はHTTPSではありません。WebAuthnはlocalhost以外の環境ではHTTPS（ホストCaddy等）が必須です。
          </div>
        )}
        <div className="notice">
          <strong>鍵管理の重要注意：</strong> DATA_MWK を Podman secret として供給し、DB とは別にバックアップしてください。鍵を紛失した場合、DBのみ復元しても復号できません。
        </div>

        {err && <div className="notice notice-error">{err}</div>}
        {msg && <div className="notice">{msg}</div>}

        {step === "org" && (
          <form onSubmit={(e) => void handleInitOrg(e)}>
            {tokenField}
            <label>組織名</label>
            <input value={tenantName} onChange={(e) => setTenantName(e.target.value)} required />
            <label>初期管理者 表示名</label>
            <input value={ownerName} onChange={(e) => setOwnerName(e.target.value)} required />
            <label>初期管理者 メールアドレス *（招待文と署名の記録に入ります）</label>
            <input
              type="email"
              autoComplete="email"
              value={ownerEmail}
              onChange={(e) => setOwnerEmail(e.target.value)}
              required
            />

            <div className="card" style={{ background: "var(--surface-alt)" }}>
              <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <input
                  type="checkbox"
                  style={{ width: "auto", margin: 0 }}
                  checked={enableTsa}
                  onChange={(e) => setEnableTsa(e.target.checked)}
                />
                DigiCert を有効にする（認定でない TSA）
              </label>
              <p style={{ fontSize: 12, color: "var(--text-muted)" }}>
                送り先は DigiCert の TSA（http://timestamp.digicert.com）と、その証明書が示す失効の情報のサーバーです。PDF の本文や個人情報は送らず、ハッシュだけを送ります。認定 TSA や独自の TSA は、初期設定のあとに管理画面で設定できます。
              </p>
              {enableTsa && (
                <label style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <input
                    type="checkbox"
                    style={{ width: "auto", margin: 0 }}
                    checked={tsaConsent}
                    onChange={(e) => setTsaConsent(e.target.checked)}
                    required
                  />
                  送り先・送る内容・認定でない TSA であることに同意する
                </label>
              )}
            </div>

            <button type="submit" className="btn btn-primary">
              組織・暗号基盤を初期化する
            </button>
          </form>
        )}

        {step === "resume" && (
          <form onSubmit={(e) => void handleResume(e)}>
            <p>
              組織の初期設定は済んでいますが、管理者の有効なパスキーがありません（まだ登録していないか、運営者が無効にしました）。初期設定のトークンを入れると、パスキーの登録から再開できます。
            </p>
            {tokenField}
            <button type="submit" className="btn btn-primary">
              続ける
            </button>
          </form>
        )}

        {step === "passkey" && (
          <div>
            <p>次に管理者の WebAuthn パスキー（User Verification 必須）を登録します。</p>
            <button type="button" className="btn btn-primary" onClick={() => void handleRegisterPasskey()}>
              WebAuthnパスキーを登録する
            </button>
          </div>
        )}

        {step === "done" && (
          <div>
            <p>セットアップが完了しました。</p>
            <button type="button" className="btn btn-primary" onClick={() => navigate("/")}>
              ダッシュボードへ進む
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

/** Screen 2: Login (passkey only; a lost passkey is recovered by the operator, see docs/OPERATIONS.md) */
export function LoginPage() {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [err, setErr] = useState("");

  const handleWebAuthnLogin = async () => {
    setErr("");
    try {
      const opts = await apiFetch<{
        challengeId: string;
        options: Parameters<typeof startAuthentication>[0]["optionsJSON"];
      }>("/auth/webauthn/authenticate/options", {
        method: "POST",
        body: JSON.stringify(email ? { email } : {}),
      });
      const assertion = await startAuthentication({ optionsJSON: opts.options });
      await apiFetch("/auth/webauthn/authenticate/verify", {
        method: "POST",
        body: JSON.stringify({ challengeId: opts.challengeId, response: assertion }),
      });
      navigate("/");
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "WebAuthn認証に失敗しました");
    }
  };

  return (
    <div className="container" style={{ maxWidth: 480 }}>
      <div className="card">
        <h2>ログイン</h2>
        {err && <div className="notice notice-error">{err}</div>}
        <label>メールアドレス（空欄時は初期オーナー）</label>
        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} />

        <button type="button" className="btn btn-primary" onClick={() => void handleWebAuthnLogin()}>
          WebAuthnパスキーでログイン
        </button>
        <p>パスキーをすべて失くしたときは、サーバーの運営者に管理者のパスキーの再設定を頼んでください。</p>
      </div>
    </div>
  );
}
