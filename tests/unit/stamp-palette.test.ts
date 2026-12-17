import { expect, test } from "bun:test";
import { PALETTE_ITEMS, STAMP_TYPE_LABELS } from "../../web/src/lib/stamps.ts";

test("the palette offers only the round seal among seals", () => {
  expect(PALETTE_ITEMS.map((p) => p.type)).toEqual(["personal_round", "handwritten_signature", "text", "date", "checkbox"]);
  expect(PALETTE_ITEMS[0]!.label).toBe("丸印");
  expect(STAMP_TYPE_LABELS.personal_round).toBe("丸印");
});

test("existing fields of removed kinds keep their labels", () => {
  for (const t of ["company_round", "company_square", "date_stamp", "title_stamp"] as const) expect(STAMP_TYPE_LABELS[t]).toBeTruthy();
});
