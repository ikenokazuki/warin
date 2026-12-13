import { describe, expect, test } from "bun:test";
import { issueSetupToken } from "../../src/auth/setup-token.ts";
import { initializeTenantAndOwner } from "../../src/contracts/workflow.ts";
import { callApi, createTestEnv, TEST_SETUP_TOKEN } from "../helpers/app-fixture.ts";

function setupBody(setupToken?: string): Record<string, string> {
  return {
    tenantName: "Setup Token Co",
    ownerDisplayName: "Owner",
    ownerEmailNormalized: "owner@example.jp",
    ...(setupToken !== undefined ? { setupToken } : {}),
  };
}

async function initialized(env: Awaited<ReturnType<typeof createTestEnv>>): Promise<boolean> {
  const res = await callApi(env.app, "/system/status");
  return ((await res.json()) as { initialized: boolean }).initialized;
}

describe("initial setup requires the startup token", () => {
  test("setup without the token is refused and nothing is created", async () => {
    const env = await createTestEnv("setup-token-missing");
    try {
      const res = await callApi(env.app, "/setup/initialize", { body: setupBody() });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe("SETUP_TOKEN_INVALID");
      expect(await initialized(env)).toBe(false);
    } finally {
      env.close();
    }
  });

  test("setup with a wrong token is refused", async () => {
    const env = await createTestEnv("setup-token-wrong");
    try {
      const res = await callApi(env.app, "/setup/initialize", { body: setupBody(`${TEST_SETUP_TOKEN}x`) });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe("SETUP_TOKEN_INVALID");
      expect(await initialized(env)).toBe(false);
    } finally {
      env.close();
    }
  });

  test("setup with the startup token succeeds", async () => {
    const env = await createTestEnv("setup-token-ok");
    try {
      const res = await callApi(env.app, "/setup/initialize", { body: setupBody(TEST_SETUP_TOKEN) });
      expect(res.status).toBe(201);
      expect(await initialized(env)).toBe(true);
    } finally {
      env.close();
    }
  });

  test("an app started without a token refuses setup", async () => {
    const env = await createTestEnv("setup-token-none", { setupToken: undefined });
    try {
      const res = await callApi(env.app, "/setup/initialize", { body: setupBody("anything") });
      expect(res.status).toBe(403);
      expect(await initialized(env)).toBe(false);
    } finally {
      env.close();
    }
  });
});

describe("issueSetupToken", () => {
  test("issues a fresh random token only while no organization exists", async () => {
    const env = await createTestEnv("setup-token-issue");
    try {
      const a = issueSetupToken(env.db);
      const b = issueSetupToken(env.db);
      expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(b).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(a).not.toBe(b);
      await initializeTenantAndOwner(env.deps, {
        tenantName: "Issued Co",
        ownerDisplayName: "Owner",
        ownerEmailNormalized: "owner@example.jp",
      });
      expect(issueSetupToken(env.db)).toBeUndefined();
    } finally {
      env.close();
    }
  });
});
