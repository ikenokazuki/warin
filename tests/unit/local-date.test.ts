import { afterEach, describe, expect, test } from "bun:test";
import { localDateIso } from "../../web/src/lib/dates.ts";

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
