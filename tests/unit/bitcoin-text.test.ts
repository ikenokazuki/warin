import { describe, expect, test } from "bun:test";
import { recordedBlockNote } from "../../web/src/lib/bitcoin-text.ts";

describe("recordedBlockNote", () => {
  test("only a record still waiting for its check says 未照合", () => {
    expect(recordedBlockNote("anchored", 979994)).toBe("記録されたブロック: 第 979994 番（未照合）");
  });

  test("checked records (no match, disagreement, could not check) and failures show the block without 未照合", () => {
    for (const status of ["mismatch", "conflict", "unverifiable", "failed"] as const) {
      expect(recordedBlockNote(status, 979994)).toBe("記録されたブロック: 第 979994 番");
    }
  });

  test("nothing before a block is known", () => {
    expect(recordedBlockNote("queued", 979994)).toBeNull();
    expect(recordedBlockNote("pending", 979994)).toBeNull();
    expect(recordedBlockNote("anchored", null)).toBeNull();
    expect(recordedBlockNote("mismatch", null)).toBeNull();
  });
});

describe("bitcoinStatusLabel", () => {
  test("known statuses are Japanese, unknown ones pass through", async () => {
    const { bitcoinStatusLabel } = await import("../../web/src/lib/bitcoin-text.ts");
    expect(bitcoinStatusLabel("verified")).toBe("照合しました");
    expect(bitcoinStatusLabel("weird")).toBe("weird");
  });
});
