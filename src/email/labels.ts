// No DB or Node-only imports: the web bundle reads this file too.
import type { IntentEmailConfirmation } from "../contracts/workflow.ts";

export type EmailConfirmationView = IntentEmailConfirmation | { status: "pending" };

export function signatureNameLabel(nameClass: "domain" | "workspace", dkimDomain: string): string {
  return nameClass === "workspace" ? "Google Workspace の署名" : `${dkimDomain} の署名`;
}

export function emailConfirmationLabel(c: EmailConfirmationView): string {
  switch (c.status) {
    case "confirmed":
      return c.nameClass === "workspace" ? "確認済み（メールサービスの署名: Google Workspace）" : `確認済み（ドメインの署名: ${c.dkimDomain}）`;
    case "skipped":
      return "メールの確認なし（相手方が送れないを選択）";
    case "not_applicable":
      return "対象外（機能が無効）";
    case "pending":
      return "未確認";
  }
}
