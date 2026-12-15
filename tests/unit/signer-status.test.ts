import { describe, expect, test } from "bun:test";
import { signerStatusLines } from "../../web/src/lib/signer-status.ts";

const base = { title: "業務委託契約", signedAt: "2026-12-13T01:30:05.000Z", signedCount: 2, signerCount: 2, completedAt: null };

describe("signerStatusLines", () => {
  test("completed", () => {
    expect(signerStatusLines({ ...base, contractStatus: "SIGNED" })).toEqual({
      own: "あなたの署名: 済み（2026年12月13日 10:30:05（日本時間））",
      contract: "締結: 完了（2 人のうち 2 人が署名）",
    });
  });
  test("waiting for others", () => {
    expect(signerStatusLines({ ...base, signedCount: 1, contractStatus: "READY_FOR_SIGNATURE" }).contract).toBe(
      "締結: 署名待ち（2 人のうち 1 人が署名）"
    );
  });
  test("cancelled", () => {
    expect(signerStatusLines({ ...base, contractStatus: "CANCELLED" }).contract).toBe("締結: 取り消し");
  });
  test("superseded", () => {
    expect(signerStatusLines({ ...base, contractStatus: "SUPERSEDED" }).contract).toBe("締結: 差し替え済み");
  });
});
