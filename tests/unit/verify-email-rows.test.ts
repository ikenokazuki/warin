import { describe, expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { EmailConfirmationRows } from "../../web/src/pages/ComplianceAndAdminPages.tsx";

const row = (status: string, state: string, detail: string) => ({ signerId: `s-${status}-${state}`, sequence: 1, status, state, detail });
const html = (rows: ReturnType<typeof row>[]) =>
  renderToStaticMarkup(createElement(EmailConfirmationRows, { report: { checks: { emailConfirmations: rows } } }));

describe("verify page email rows", () => {
  test("say the status in Japanese", () => {
    const out = html([row("valid", "confirmed", "今の DNS の鍵と一致しました。"), row("indeterminate", "skipped", "x"), row("invalid", "confirmed", "EMAIL_CONFIRMATION_MAIL_HASH_MISMATCH")]);
    expect(out).toContain(">有効</span> 確認済み");
    expect(out).toContain(">判定不能</span> 送れないを選択");
    expect(out).toContain(">無効</span> 確認済み");
    expect(out).not.toMatch(/>(valid|invalid|indeterminate)</);
  });

  test("show no state for an invalid one whose state was not read", () => {
    const out = html([row("invalid", "not_applicable", "EMAIL_CONFIRMATION_NOT_IN_INTENT: the signed intent does not say whether the mail was confirmed")]);
    expect(out).toContain(">無効</span> —");
    expect(out).not.toContain("対象外");
    expect(out).toContain("EMAIL_CONFIRMATION_NOT_IN_INTENT");
  });
});
