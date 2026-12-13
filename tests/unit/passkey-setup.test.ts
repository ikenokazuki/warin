import { describe, expect, test } from "bun:test";
import { passkeySetupActions, prfReportedUnavailable } from "../../web/src/lib/passkey-setup.ts";

describe("signer passkey setup", () => {
  test("a passkey without a PQ key can be enrolled or replaced, so a device without PRF is not a dead end", () => {
    expect(passkeySetupActions("none")).toEqual(["register"]);
    expect(passkeySetupActions("needs_pq_enroll")).toEqual(["enroll_pq", "register"]);
    expect(passkeySetupActions("ready")).toEqual([]);
  });

  test("only an explicit prf.enabled === false at registration counts as no PRF", () => {
    expect(prfReportedUnavailable({ prf: { enabled: false } })).toBe(true);
    expect(prfReportedUnavailable({ prf: { enabled: true } })).toBe(false);
    expect(prfReportedUnavailable({ prf: {} })).toBe(false);
    expect(prfReportedUnavailable({})).toBe(false);
    expect(prfReportedUnavailable(undefined)).toBe(false);
  });
});
