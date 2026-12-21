import { describe, expect, test } from "bun:test";
import { buildCompletionNoticeMessage, buildInviteMessage, buildViewerCompletionNoticeMessage, formatJapanTime } from "../../src/contracts/messages.ts";

const frozen = "a".repeat(64);
const issuer = {
  organizationName: "株式会社テスト",
  displayName: "管理者 太郎",
  email: "owner@example.jp",
  chat: { service: "Slack", id: "U0OWNER" },
};

describe("Copyable messages", () => {
  test("invite message contains parties, hash, url and expiry", () => {
    const msg = buildInviteMessage({
      contractTitle: "業務委託契約",
      issuer,
      recipient: { displayName: "佐藤 花子", email: "sato@example.jp" },
      frozenPdfSha256: frozen,
      signUrl: "https://contract.example.jp/sign/token123",
      expiresAt: "2026-12-20T00:00:00.000Z",
    });
    for (const s of [
      "業務委託契約",
      frozen,
      "https://contract.example.jp/sign/token123",
      "2026年12月20日 09:00:00（日本時間）",
      "owner@example.jp",
      "sato@example.jp",
      "U0OWNER",
      "記録として保存",
    ]) {
      expect(msg).toContain(s);
    }
    const noChat = buildInviteMessage({
      contractTitle: "業務委託契約",
      issuer: { ...issuer, chat: null },
      recipient: { displayName: "佐藤 花子", email: "sato@example.jp" },
      frozenPdfSha256: frozen,
      signUrl: "https://contract.example.jp/sign/token123",
      expiresAt: "2026-12-20T00:00:00.000Z",
    });
    expect(noChat).not.toContain("チャット");
  });

  test("completion notice has the signer dashboard URL", () => {
    const msg = buildCompletionNoticeMessage({
      contractTitle: "業務委託契約",
      finalPdfSha256: "b".repeat(64),
      frozenPdfSha256: frozen,
      evidenceZipSha256: "c".repeat(64),
      dashboardUrl: "https://example.jp/signer",
      signers: [],
      attachments: "copy",
    });
    expect(msg).toContain("■ 署名した方のダッシュボード（パスキーで入れます）:\n  https://example.jp/signer");
  });

  test("completion notice contains hashes and fingerprints but no zip attachment wording", () => {
    const msg = buildCompletionNoticeMessage({
      contractTitle: "業務委託契約",
      finalPdfSha256: "b".repeat(64),
      frozenPdfSha256: frozen,
      evidenceZipSha256: "c".repeat(64),
      dashboardUrl: "https://example.jp/signer",
      signers: [
        { displayName: "佐藤 花子", email: "sato@example.jp", confirmedAt: "2026-12-13T01:00:00.000Z", signerKeyFingerprint: "0123456789abcdef".repeat(4) },
        { displayName: "鈴木 一郎", email: "suzuki@example.jp", confirmedAt: "2026-12-13T02:00:00.000Z", signerKeyFingerprint: "fedcba9876543210".repeat(4) },
      ],
      attachments: "copy",
    });
    for (const s of [
      "b".repeat(64),
      frozen,
      "c".repeat(64),
      "sato@example.jp",
      "suzuki@example.jp",
      "0123456789abcdef".repeat(4),
      "fedcba9876543210".repeat(4),
      "2026年12月13日 10:00:00（日本時間）",
      "2026年12月13日 11:00:00（日本時間）",
      "最終 PDF・合意締結証明書・証拠パッケージ（ZIP）を添付します",
      "記録として保存",
    ]) {
      expect(msg).toContain(s);
    }
    expect(msg).not.toContain("先頭 16 文字");
    expect(msg).not.toContain("2026-12-13T01:00:00.000Z");
    expect(msg).not.toContain("証拠パッケージを添付");
  });

  test("completion notice wording when attaching", () => {
    const base = { contractTitle: "t", finalPdfSha256: "b".repeat(64), frozenPdfSha256: frozen, evidenceZipSha256: "c".repeat(64), dashboardUrl: "https://example.jp/signer", signers: [] };
    const both = buildCompletionNoticeMessage({ ...base, attachments: { attached: ["certificate", "final_pdf"], dropped: [] } });
    expect(both).toContain("最終 PDF と合意締結証明書を添付します。証拠パッケージ（ZIP）は別のメールでお送りします。");
    const one = buildCompletionNoticeMessage({ ...base, attachments: { attached: ["final_pdf"], dropped: ["certificate"] } });
    expect(one).toContain("最終 PDF を添付します。");
    expect(one).toContain("大きいため添付していないもの（合意締結証明書）は、上のダッシュボードから保存してください。");
    const none = buildCompletionNoticeMessage({ ...base, attachments: { attached: [], dropped: ["certificate", "final_pdf"] } });
    expect(none).not.toContain("を添付します");
    expect(none).toContain("証拠パッケージ（ZIP）は別のメールでお送りします。");
  });

  test("viewer notice names who registered the viewer: the assignee, or the organization alone without one", () => {
    const base = { contractTitle: "t", finalPdfSha256: "b".repeat(64), frozenPdfSha256: frozen, evidenceZipSha256: "c".repeat(64), signers: [], organizationName: "株式会社テスト", attachments: "none" as const };
    const withAssignee = buildViewerCompletionNoticeMessage({ ...base, assignee: { displayName: "担当 次郎", email: "op@example.jp" } });
    expect(withAssignee).toContain("株式会社テスト の 担当 次郎 さんが、あなたをこの契約の受取人に登録しました。");
    const orgOnly = buildViewerCompletionNoticeMessage({ ...base, assignee: null });
    expect(orgOnly).toContain("株式会社テストが、あなたをこの契約の受取人に登録しました。");
    expect(orgOnly).toContain("書類は株式会社テストにお問い合わせください。");
  });

  test("times are shown in Japan time, including across midnight UTC", () => {
    expect(formatJapanTime("2026-12-12T16:30:05.123Z")).toBe("2026年12月13日 01:30:05（日本時間）");
    expect(formatJapanTime("2027-01-01T00:00:00.000Z")).toBe("2027年1月1日 09:00:00（日本時間）");
  });
});
