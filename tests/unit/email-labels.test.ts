import { describe, expect, test } from "bun:test";
import { emailConfirmationLabel, signatureNameLabel } from "../../src/email/labels.ts";

describe("email confirmation labels", () => {
  test("labels each state", () => {
    const base = { dkimSelector: "s", mailSha256: "x", receivedAt: "2026-12-16T00:00:00Z" };
    expect(emailConfirmationLabel({ status: "confirmed", nameClass: "domain", dkimDomain: "example.jp", ...base })).toBe("確認済み（ドメインの署名: example.jp）");
    expect(emailConfirmationLabel({ status: "confirmed", nameClass: "workspace", dkimDomain: "example.jp", ...base })).toBe("確認済み（メールサービスの署名: Google Workspace）");
    expect(emailConfirmationLabel({ status: "skipped", reason: "signer_cannot_send" })).toBe("メールの確認なし（相手方が送れないを選択）");
    expect(emailConfirmationLabel({ status: "not_applicable" })).toBe("対象外（機能が無効）");
    expect(emailConfirmationLabel({ status: "pending" })).toBe("未確認");
    expect(signatureNameLabel("domain", "example.jp")).toBe("example.jp の署名");
    expect(signatureNameLabel("workspace", "example.jp")).toBe("Google Workspace の署名");
  });
});
