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
  issuer: { organizationName: string; displayName: string; email: string; chat: ChatContact | null };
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
    `${i.issuer.organizationName} の ${i.issuer.displayName} から、次の契約への署名をお願いします。`,
    "",
    `■ 契約名: ${i.contractTitle}`,
    `■ 発行者: ${i.issuer.organizationName} ${i.issuer.displayName}`,
    `  メール: ${i.issuer.email}`,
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

export function buildCompletionNoticeMessage(i: {
  contractTitle: string;
  finalPdfSha256: string;
  frozenPdfSha256: string;
  evidenceZipSha256: string;
  dashboardUrl: string;
  signers: Array<{ displayName: string; email: string; confirmedAt: string; signerKeyFingerprint: string }>;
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
    "最終 PDF を添付します。証拠パッケージは発行者が保管し、上の SHA-256 で同一性を確かめられます。この連絡を記録として保存してください。",
  ].join("\n");
}
