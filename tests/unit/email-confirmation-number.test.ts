import { describe, expect, test } from "bun:test";
import { confirmationNumberOf } from "../../src/email/confirmation-number.ts";

describe("confirmationNumberOf", () => {
  test("takes the first 128 bits in groups of four", () => {
    expect(confirmationNumberOf("0123456789ABCDEF".repeat(4))).toBe("0123-4567-89ab-cdef-0123-4567-89ab-cdef");
  });
  test("rejects a value that is not 64 hex characters", () => {
    expect(() => confirmationNumberOf("abc")).toThrow();
  });
});
