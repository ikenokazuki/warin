import { formatJapanTime } from "../../../src/contracts/messages.ts";

export interface SignerInviteStatus {
  title: string;
  signedAt: string;
  signedCount: number;
  signerCount: number;
  contractStatus: string;
  completedAt: string | null;
}

/** The two status lines shown to a signer who already signed. */
export function signerStatusLines(s: SignerInviteStatus): { own: string; contract: string } {
  const progress = `${s.signerCount} 人のうち ${s.signedCount} 人が署名`;
  const contract =
    s.contractStatus === "SIGNED"
      ? `締結: 完了（${progress}）`
      : s.contractStatus === "CANCELLED"
        ? "締結: 取り消し"
        : s.contractStatus === "SUPERSEDED"
          ? "締結: 差し替え済み"
          : `締結: 署名待ち（${progress}）`;
  return { own: `あなたの署名: 済み（${formatJapanTime(s.signedAt)}）`, contract };
}

/** Which PDF the portal's viewer shows: the final one once the evidence is sealed, else the frozen one. */
export function portalPdfView(contractStatus: string, sealed: boolean): { file: "final.pdf" | "document.pdf"; heading: string } {
  if (sealed) return { file: "final.pdf", heading: "最終 PDF（押印・タイムスタンプ入り）" };
  const completed = contractStatus === "SIGNED" || contractStatus === "SUPERSEDED";
  return {
    file: "document.pdf",
    heading: completed ? "署名した文書（最終 PDF の作成待ちのため、押印はまだ入っていません）" : "締結前の文書（押印はまだ入っていません）",
  };
}
