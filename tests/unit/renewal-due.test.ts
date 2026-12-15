import { describe, expect, test } from "bun:test";
import { addMonthsClamped, renewalDueAt } from "../../src/evidence/renewal-job.ts";

const d = (iso: string) => new Date(`${iso}T00:00:00.000Z`);

describe("renewalDueAt", () => {
  test("is 9 years 11 months after genTime, or one month before the certificate expires if earlier", () => {
    expect(renewalDueAt({ genTime: d("2026-12-15"), certNotAfter: d("2037-12-01") })).toEqual(d("2036-11-15"));
    expect(renewalDueAt({ genTime: d("2026-12-15"), certNotAfter: d("2030-01-31") })).toEqual(d("2029-12-31"));
  });
});

describe("addMonthsClamped", () => {
  test("clamps to the end of the month", () => {
    expect(addMonthsClamped(d("2027-03-31"), -1)).toEqual(d("2027-02-28"));
    expect(addMonthsClamped(d("2028-02-29"), 119)).toEqual(d("2038-01-29"));
    expect(addMonthsClamped(d("2026-01-31"), 1)).toEqual(d("2026-02-28"));
  });
});
