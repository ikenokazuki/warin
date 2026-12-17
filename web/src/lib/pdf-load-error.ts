/** What the in-app PDF viewer says when a PDF cannot be loaded. pdf.js puts the HTTP status on its ResponseException. */
export function pdfLoadErrorText(err: unknown): string {
  const status = typeof err === "object" && err !== null && "status" in err ? Number((err as { status: unknown }).status) : 0;
  if (status === 404) return "PDF がまだ用意できていません。時間をおいて開き直してください。";
  if (status === 401 || status === 403) return "PDF を読み込めませんでした（期限切れか、見る権限がありません）。ページを開き直してください。";
  return "PDF を読み込めませんでした。時間をおいて、ページを開き直してください。";
}
