import { describe, expect, test } from "bun:test";
import { portForSecurity, relayUnsaved } from "../../web/src/lib/relay-form.ts";

describe("relay form", () => {
  test("choosing the connection type moves the usual port and keeps an unusual one", () => {
    expect(portForSecurity("tls", "587")).toBe("465");
    expect(portForSecurity("starttls", "465")).toBe("587");
    expect(portForSecurity("tls", "2465")).toBe("2465");
    expect(portForSecurity("tls", "")).toBe("465");
  });

  const saved = { relay: { host: "mail.example.jp", port: 587, security: "tls" as const, username: "warin" }, spfInclude: null };
  const form = { host: "mail.example.jp", port: "587", security: "tls" as const, username: "warin", password: "", spf: "" };

  test("a form equal to the saved settings has nothing unsaved", () => {
    expect(relayUnsaved(form, saved)).toBe(false);
    expect(relayUnsaved({ ...form, host: " mail.example.jp " }, saved)).toBe(false);
  });

  test("a changed field, a typed password or a first setup counts as unsaved", () => {
    expect(relayUnsaved({ ...form, port: "465" }, saved)).toBe(true);
    expect(relayUnsaved({ ...form, password: "x" }, saved)).toBe(true);
    expect(relayUnsaved({ ...form, username: "" }, saved)).toBe(true);
    expect(relayUnsaved({ ...form, spf: "mail.example.jp" }, saved)).toBe(true);
    expect(relayUnsaved(form, { relay: null, spfInclude: null })).toBe(true);
  });
});
