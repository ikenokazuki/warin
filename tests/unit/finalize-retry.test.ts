import { describe, expect, test } from "bun:test";
import { needsFinalizeRetry } from "../../web/src/lib/finalize-retry.ts";

describe("needsFinalizeRetry", () => {
  test("a SIGNED contract with its evidence package needs nothing", () => {
    expect(needsFinalizeRetry("SIGNED", ["SIGNED", "SIGNED"], true)).toBe(false);
  });

  test("a SIGNED contract whose evidence was not sealed offers the retry", () => {
    expect(needsFinalizeRetry("SIGNED", ["SIGNED", "SIGNED"], false)).toBe(true);
  });

  test("all consents in but the final PDF not made offers the retry", () => {
    expect(needsFinalizeRetry("SIGNER_REVIEWED", ["SIGNED", "SIGNED"], false)).toBe(true);
  });

  test("a signer still to sign, a cancelled contract or no signers offer nothing", () => {
    expect(needsFinalizeRetry("SIGNER_REVIEWED", ["SIGNED", "INVITED"], false)).toBe(false);
    expect(needsFinalizeRetry("CANCELLED", ["SIGNED"], false)).toBe(false);
    expect(needsFinalizeRetry("READY_FOR_SIGNATURE", [], false)).toBe(false);
  });
});
