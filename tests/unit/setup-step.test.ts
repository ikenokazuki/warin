import { describe, expect, test } from "bun:test";
import { initialSetupStep } from "../../web/src/lib/setup-step.ts";

describe("initialSetupStep", () => {
  test("an uninitialized server starts with the organization form", () => {
    expect(initialSetupStep({ initialized: false, setupResumable: false, authenticated: false })).toBe("org");
  });

  test("setup done, no passkey yet and no session: resume with the token", () => {
    expect(initialSetupStep({ initialized: true, setupResumable: true, authenticated: false })).toBe("resume");
  });

  test("with the setup session still alive, go straight to the passkey", () => {
    expect(initialSetupStep({ initialized: true, setupResumable: true, authenticated: true })).toBe("passkey");
  });

  test("once a passkey exists, resuming is not offered", () => {
    expect(initialSetupStep({ initialized: true, setupResumable: false, authenticated: false })).toBe("passkey");
  });
});
