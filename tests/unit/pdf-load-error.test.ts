import { expect, test } from "bun:test";
import { pdfLoadErrorText } from "../../web/src/lib/pdf-load-error.ts";

test("explains a load failure by the HTTP status pdf.js reports, in Japanese only", () => {
  expect(pdfLoadErrorText({ name: "ResponseException", message: "Unexpected server response (404)", status: 404 })).toBe(
    "PDF がまだ用意できていません。時間をおいて開き直してください。"
  );
  for (const status of [401, 403]) {
    expect(pdfLoadErrorText({ status })).toBe("PDF を読み込めませんでした（期限切れか、見る権限がありません）。ページを開き直してください。");
  }
  for (const err of [new Error("Invalid PDF structure."), { status: 500 }, "x", null]) {
    expect(pdfLoadErrorText(err)).toBe("PDF を読み込めませんでした。時間をおいて、ページを開き直してください。");
  }
});
