import React from "react";
import { Link, Outlet, useNavigate, useRouteError } from "react-router";
import { apiFetch } from "../lib/api.ts";

export function AppLayout() {
  const navigate = useNavigate();

  const handleLogout = async () => {
    try {
      await apiFetch("/auth/logout", { method: "POST" });
    } finally {
      navigate("/login");
    }
  };

  return (
    <div>
      <header className="topbar">
        <Link to="/" className="topbar-brand">
          Warin（割印）— 自己所有型電子契約インフラ
        </Link>
        <nav className="topbar-nav">
          <Link to="/">ダッシュボード</Link>
          <Link to="/contracts/new">新規契約作成</Link>
          <Link to="/search">電帳法検索</Link>
          <Link to="/audit">監査ログ</Link>
          <Link to="/admin/keys">鍵・TSA・バックアップ</Link>
          <Link to="/verify">証跡検証</Link>
          <button type="button" className="btn" onClick={() => void handleLogout()}>
            ログアウト
          </button>
        </nav>
      </header>

      <main className="container">
        <Outlet />
      </main>

      <footer className="container" style={{ fontSize: 12, color: "var(--text-muted)", paddingBottom: 32 }}>
        <hr style={{ border: 0, borderTop: "1px solid var(--border)", marginBottom: 12 }} />
        <div>
          本ソフトウェアは電子署名法第3条の推定効や電子帳簿保存法への法的適合を単独で保証するものではありません。
          DigiCert TSA（利用同意時のみ有効）は補助的なRFC 3161時刻証明であり、日本の総務大臣認定タイムスタンプではありません。PAdES従来署名とML-DSA証跡署名は独立して検証されます。
        </div>
      </footer>
    </div>
  );
}

export function RouteErrorBoundary() {
  const err = useRouteError() as Error;
  return (
    <div className="container">
      <div className="card notice-error">
        <h3>画面エラーが発生しました</h3>
        <p>{err?.message ?? "不明なエラー"}</p>
        <Link to="/" className="btn">
          ダッシュボードへ戻る
        </Link>
      </div>
    </div>
  );
}
