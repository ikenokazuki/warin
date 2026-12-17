/** An API failure as text; a stale login is asked to log in again (the server answers REAUTH_REQUIRED). */
export function reauthAware(e: unknown, fallback: string): string {
  const m = e instanceof Error ? e.message : "";
  return m.includes("REAUTH_REQUIRED")
    ? "安全のため、ログインし直してからもう一度操作してください（ログインから 5 分以内に限り変更できます）。"
    : m || fallback;
}
