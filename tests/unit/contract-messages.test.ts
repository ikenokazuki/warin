import { describe, expect, test } from "bun:test";
import { buildCompletionNoticeMessage, buildInviteMessage } from "../../src/contracts/messages.ts";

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
      "2026-12-20T00:00:00.000Z",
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

  test("completion notice contains hashes and fingerprints but no zip attachment wording", () => {
    const msg = buildCompletionNoticeMessage({
      contractTitle: "業務委託契約",
      finalPdfSha256: "b".repeat(64),
      frozenPdfSha256: frozen,
      evidenceZipSha256: "c".repeat(64),
      signers: [
        { displayName: "佐藤 花子", email: "sato@example.jp", confirmedAt: "2026-12-13T01:00:00.000Z", credentialPublicKeyFingerprint: "0123456789abcdef".repeat(4) },
        { displayName: "鈴木 一郎", email: "suzuki@example.jp", confirmedAt: "2026-12-13T02:00:00.000Z", credentialPublicKeyFingerprint: "fedcba9876543210".repeat(4) },
      ],
    });
    for (const s of [
      "b".repeat(64),
      frozen,
      "c".repeat(64),
      "sato@example.jp",
      "suzuki@example.jp",
      "0123456789abcdef",
      "fedcba9876543210",
      "最終 PDF を添付します",
      "記録として保存",
    ]) {
      expect(msg).toContain(s);
    }
    expect(msg).not.toContain("0123456789abcdef0123");
    expect(msg).not.toContain("証拠パッケージを添付");
  });
});
