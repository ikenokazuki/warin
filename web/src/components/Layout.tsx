import React from "react";
import { Link, Outlet, useNavigate, useRouteError } from "react-router";
import { ApiError, apiFetch, getCachedAuth } from "../lib/api.ts";
import { navItemsFor, type NavItem, type Role } from "../lib/roles.ts";

const NAV: Record<NavItem, [string, string]> = {
  dashboard: ["/", "ダッシュボード"],
  new: ["/contracts/new", "新規契約作成"],
  search: ["/search", "電帳法検索"],
  audit: ["/audit", "監査ログ"],
  admin: ["/admin/settings", "TSA・バックアップ"],
  verify: ["/verify", "証跡検証"],
};

export function AppLayout() {
  const navigate = useNavigate();
  // The route loader has just fetched /auth/me; reading it again here would double the auth requests of every page load.
  const role = (getCachedAuth()?.user?.role as Role | undefined) ?? null;
  // Until the role is known only the entries every role has are shown.
  const items = role ? navItemsFor(role) : (["dashboard", "verify"] as NavItem[]);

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
          {items.map((i) => (
            <Link key={i} to={NAV[i][0]}>
              {NAV[i][1]}
            </Link>
          ))}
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
          タイムスタンプは管理者が設定した TSA から取ります。総務大臣の認定を受けた時刻認証業務かどうかは、各タイムスタンプの表示で確かめられます。
        </div>
      </footer>
    </div>
  );
}

export function RouteErrorBoundary() {
  const err = useRouteError() as Error;
  // A contract that is not there, or not the viewer's to see, looks the same: the server does not say which.
  if (err instanceof ApiError && err.code === "CONTRACT_NOT_FOUND") {
    return (
      <div className="container">
        <div className="card notice-error">
          <h3>契約が見つかりません。</h3>
          <Link to="/" className="btn">
            ダッシュボードへ戻る
          </Link>
        </div>
      </div>
    );
  }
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
