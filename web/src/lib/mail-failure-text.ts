/** What a relay's failure text means and what to check, in Japanese (first match wins). */
export function mailFailureHint(response: string | null | undefined, command?: string | null): string {
  const t = `${command ?? ""} ${response ?? ""}`;
  if (/535|AUTH/i.test(t)) return "ユーザー名かパスワードが中継先に断られました。中継先の SMTP 用の認証情報を確かめてください。";
  if (/STARTTLS|TLS|SSL|certificate/i.test(t)) return "暗号化（TLS）の接続ができませんでした。方式とポート（STARTTLS は 587 番、TLS は 465 番）と、中継先の証明書を確かめてください。";
  if (/ECONNREFUSED|ETIMEDOUT|timeout|ENOTFOUND|EHOSTUNREACH|ECONNRESET/i.test(t)) return "中継先につながりませんでした。ホスト名・ポートと、このサーバーから外への通信が許されているかを確かめてください。";
  if (/^\s*55[034]/.test(response ?? "")) return "中継先が差出人を断りました。中継先で、差出人のドメイン（メール用のドメイン）の確認が済んでいるかを確かめてください。";
  return "中継先の応答を確かめてください。";
}
