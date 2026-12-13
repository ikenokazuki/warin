import { afterEach, describe, expect, test } from "bun:test";
import { japanTimeMinutes, localDateIso } from "../../web/src/lib/dates.ts";

const originalTz = process.env.TZ;
afterEach(() => {
  if (originalTz === undefined) delete process.env.TZ;
  else process.env.TZ = originalTz;
});

describe("localDateIso", () => {
  test("uses the local calendar date, not the UTC one", () => {
    process.env.TZ = "Asia/Tokyo";
    // 2026-12-13 01:30 in Japan is still 2026-12-12 in UTC.
    expect(localDateIso(new Date("2026-12-12T16:30:00Z"))).toBe("2026-12-13");
  });

  test("pads month and day to two digits", () => {
    process.env.TZ = "Asia/Tokyo";
    expect(localDateIso(new Date("2027-01-04T03:00:00Z"))).toBe("2027-01-04");
  });
});

describe("japanTimeMinutes", () => {
  test("shows Japan time whatever the browser's zone", () => {
    process.env.TZ = "America/New_York";
    expect(japanTimeMinutes("2026-12-13T15:09:07.000Z")).toBe("2026-12-14 00:09");
  });

  test("returns the input unchanged when it is not a time", () => {
    expect(japanTimeMinutes("not a time")).toBe("not a time");
  });
});
