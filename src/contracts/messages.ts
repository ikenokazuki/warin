import type { ChatContact } from "./workflow.ts";

/**
 * Copyable texts the issuer sends through their own mail or chat. The send records kept outside
 * this system are part of the evidence, so the texts carry the hashes the counterparty can check.
 */

/** UTC ISO time as Japan time (UTC+9, no daylight saving), e.g. 2026年12月13日 01:30:05（日本時間）. */
export function formatJapanTime(iso: string): string {
  const d = new Date(Date.parse(iso) + 9 * 60 * 60 * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}年${d.getUTCMonth() + 1}月${d.getUTCDate()}日 ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}（日本時間）`;
}

export function buildInviteMessage(i: {
  contractTitle: string;
  issuer: { organizationName: string; displayName: string | null; email: string | null; chat: ChatContact | null };
  recipient: { displayName: string; email: string };
  frozenPdfSha256: string;
  signUrl: string;
  expiresAt: string;
}): string {
  return [
    `【署名のお願い】${i.contractTitle}`,
    "",
    `${i.recipient.displayName} 様`,
    "",
    `${i.issuer.organizationName}${i.issuer.displayName ? ` の ${i.issuer.displayName}` : ""} から、次の契約への署名をお願いします。`,
    "",
    `■ 契約名: ${i.contractTitle}`,
    `■ 発行者: ${i.issuer.organizationName}${i.issuer.displayName ? ` ${i.issuer.displayName}` : ""}`,
    ...(i.issuer.email ? [`  メール: ${i.issuer.email}`] : []),
    ...(i.issuer.chat ? [`  チャット: ${i.issuer.chat.service} ${i.issuer.chat.id}`] : []),
    `■ 宛先: ${i.recipient.displayName}（${i.recipient.email}）`,
    "■ 確定した契約書 PDF の SHA-256:",
    `  ${i.frozenPdfSha256}`,
    `■ 署名用 URL: ${i.signUrl}`,
    `■ 期限: ${formatJapanTime(i.expiresAt)}`,
    "",
    "この連絡を記録として保存してください。",
  ].join("\n");
}

export function buildUserInviteMessage(i: { tenantName: string; invitedBy: string; roleLabel: string; url: string; expiresAt: string }): string {
  return [
    `【Warin へのご招待】${i.tenantName}`,
    "",
    `${i.tenantName} の ${i.invitedBy} さんから、Warin へ招待されています。`,
    "",
    `■ 組織: ${i.tenantName}`,
    `■ 招いた人: ${i.invitedBy}`,
    `■ 役割: ${i.roleLabel}`,
    `■ 参加用 URL: ${i.url}`,
    `■ 期限: ${formatJapanTime(i.expiresAt)}`,
    "",
    "URL を開いてパスキーを作ると、ログインした状態になります。URL は 1 回だけ使えます。",
    "心当たりがなければ、このメールは破棄してください。",
  ].join("\n");
}

export function buildCompletionNoticeMessage(i: {
  contractTitle: string;
  finalPdfSha256: string;
  frozenPdfSha256: string;
  evidenceZipSha256: string;
  dashboardUrl: string;
  signers: Array<{ displayName: string; email: string; confirmedAt: string; signerKeyFingerprint: string }>;
  attachments: "copy" | "none" | { attached: AttachmentPart[]; dropped: AttachmentPart[] };
}): string {
  return [
    `【締結完了のお知らせ】${i.contractTitle}`,
    "",
    `■ 契約名: ${i.contractTitle}`,
    "■ 最終 PDF の SHA-256:",
    `  ${i.finalPdfSha256}`,
    "■ 確定 PDF の SHA-256:",
    `  ${i.frozenPdfSha256}`,
    "■ 証拠パッケージ（ZIP）の SHA-256:",
    `  ${i.evidenceZipSha256}`,
    "",
    "■ 署名した方のダッシュボード（パスキーで入れます）:",
    `  ${i.dashboardUrl}`,
    "",
    "■ 署名者",
    ...i.signers.flatMap((s, n) => [
      `${n + 1}. ${s.displayName}（${s.email}）`,
      `   同意の日時: ${formatJapanTime(s.confirmedAt)}`,
      "   鍵の指紋（SHA-256、パスキーと耐量子の鍵）:",
      `   ${s.signerKeyFingerprint}`,
    ]),
    "",
    completionClosing(i.attachments),
  ].join("\n");
}

/** What a view-only recipient is told to do for a document that is not attached: ask the assignee (or the organization). */
export function viewerContactOf(assignee: { displayName: string; email: string } | null, organizationName: string): string {
  return assignee ? `担当者（${assignee.displayName}・${assignee.email}）` : organizationName;
}

/** The completion notice for a view-only recipient: no signing dashboard (they cannot sign in), documents come attached or from the assignee. */
export function buildViewerCompletionNoticeMessage(i: {
  contractTitle: string;
  finalPdfSha256: string;
  frozenPdfSha256: string;
  evidenceZipSha256: string;
  signers: Array<{ displayName: string; email: string; confirmedAt: string; signerKeyFingerprint: string }>;
  assignee: { displayName: string; email: string } | null;
  organizationName: string;
  attachments: "copy" | "none" | { attached: AttachmentPart[]; dropped: AttachmentPart[] };
}): string {
  const registrar = i.assignee ? `${i.organizationName} の ${i.assignee.displayName} さん` : i.organizationName;
  return [
    `【締結完了のお知らせ】${i.contractTitle}`,
    "",
    `${registrar}が、あなたをこの契約の受取人に登録しました。`,
    "あなたは、この契約の写しを受け取る方です。署名する方ではありません。",
    "",
    `■ 契約名: ${i.contractTitle}`,
    "■ 最終 PDF の SHA-256:",
    `  ${i.finalPdfSha256}`,
    "■ 確定 PDF の SHA-256:",
    `  ${i.frozenPdfSha256}`,
    "■ 証拠パッケージ（ZIP）の SHA-256:",
    `  ${i.evidenceZipSha256}`,
    "",
    "■ 署名者",
    ...i.signers.flatMap((s, n) => [`${n + 1}. ${s.displayName}（${s.email}）`, `   同意の日時: ${formatJapanTime(s.confirmedAt)}`]),
    "",
    completionClosing(i.attachments, viewerContactOf(i.assignee, i.organizationName)),
  ].join("\n");
}

export type AttachmentPart = "certificate" | "final_pdf";
const PART_NAME: Record<AttachmentPart, string> = { certificate: "合意締結証明書", final_pdf: "最終 PDF" };
const SAVE = "この連絡を記録として保存してください。";

function completionClosing(a: "copy" | "none" | { attached: AttachmentPart[]; dropped: AttachmentPart[] }, who?: string): string {
  if (a === "none" && who) return `書類は${who}にお問い合わせください。${SAVE}`;
  if (a === "copy") return `最終 PDF・合意締結証明書・証拠パッケージ（ZIP）を添付します。${SAVE}`;
  if (a === "none") return `最終 PDF・合意締結証明書・証拠パッケージ（ZIP）は、上のダッシュボードから保存してください。${SAVE}`;
  const names = (["final_pdf", "certificate"] as const).filter((p) => a.attached.includes(p)).map((p) => PART_NAME[p]);
  const attachedClause = names.length === 0 ? "" : names.length === 2 ? "最終 PDF と合意締結証明書を添付します。" : `${names[0]}${a.attached[0] === "final_pdf" ? " " : ""}を添付します。`;
  const lead = `${attachedClause}証拠パッケージ（ZIP）は別のメールでお送りします。${SAVE}`;
  return a.dropped.length === 0 ? lead : `${lead}\n大きいため添付していないもの（${a.dropped.map((p) => PART_NAME[p]).join("・")}）は、${who ? `${who}にお問い合わせください。` : "上のダッシュボードから保存してください。"}`;
}

export function buildEvidencePackageMessage(i: {
  contractTitle: string;
  evidenceZipSha256: string;
  attached: boolean;
  dashboardUrl: string;
  verifyUrl: string;
  /** Replaces the dashboard pointer when the mail goes to someone who cannot sign in. */
  contact?: string;
}): string {
  return [
    `【証拠パッケージ】${i.contractTitle}`,
    "",
    `■ 契約名: ${i.contractTitle}`,
    "■ 証拠パッケージ（ZIP）の SHA-256:",
    `  ${i.evidenceZipSha256}`,
    "",
    `■ 確かめ方: ${i.verifyUrl} の検証画面に ZIP と上の SHA-256 を入れてください。検証プログラムでも確かめられます。`,
    "",
    i.attached
      ? "証拠パッケージ（ZIP）を添付します。"
      : i.contact
      ? `証拠パッケージ（ZIP）は大きいため添付していません。${i.contact}にお問い合わせください。`
      : `証拠パッケージ（ZIP）は大きいため添付していません。次のダッシュボードから保存してください。\n  ${i.dashboardUrl}`,
    "このメールと添付を記録として保存してください。",
  ].join("\n");
}
