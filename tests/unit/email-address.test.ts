import { expect, test } from "bun:test";
import { sameMailbox } from "../../src/email/address.ts";

test("gmail.com ignores dots and case in the local part", () => {
  expect(sameMailbox("taro.yamada@gmail.com", "taroyamada@gmail.com")).toBe(true);
  expect(sameMailbox("Taro.Yamada@Gmail.com", "t.a.r.o.yamada@gmail.com")).toBe(true);
});

test("other domains compare exactly (case aside)", () => {
  expect(sameMailbox("taro.yamada@example.jp", "taroyamada@example.jp")).toBe(false);
  expect(sameMailbox("taro.yamada@googlemail.com", "taroyamada@googlemail.com")).toBe(false);
  expect(sameMailbox("taro.yamada@gmail.com", "taroyamada@googlemail.com")).toBe(false);
  expect(sameMailbox("taro+x@gmail.com", "taro@gmail.com")).toBe(false);
  expect(sameMailbox("Taro@Example.jp", "taro@example.jp")).toBe(true);
});
