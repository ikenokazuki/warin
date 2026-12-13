import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { callApi, createTestEnv } from "../helpers/app-fixture.ts";

describe("server errors are logged", () => {
  test("a 500 answers generically and logs the error with its request id", async () => {
    const env = await createTestEnv("error-logging");
    const logged: string[] = [];
    const originalError = console.error;
    try {
      env.db.close(); // every query now throws: a real internal error
      console.error = (...args: unknown[]) => {
        logged.push(args.map((a) => (a instanceof Error ? `${a.message}` : String(a))).join(" "));
      };
      const res = await callApi(env.app, "/system/status");
      console.error = originalError;
      expect(res.status).toBe(500);
      const body = (await res.json()) as { error: string; message: string; requestId: string };
      expect(body.error).toBe("INTERNAL_ERROR");
      expect(body.message).toBe("Internal server error");
      expect(logged.some((l) => l.includes(body.requestId) && /closed/i.test(l))).toBe(true);
    } finally {
      console.error = originalError;
      rmSync(env.dir, { recursive: true, force: true });
    }
  });
});

describe("package verification is rate limited", () => {
  test("the 11th request within a minute from one address gets 429", async () => {
    const env = await createTestEnv("verify-rate-limit");
    try {
      for (let i = 0; i < 10; i++) {
        const res = await callApi(env.app, "/verify/package", { body: {} });
        expect(res.status).not.toBe(429);
      }
      const res = await callApi(env.app, "/verify/package", { body: {} });
      expect(res.status).toBe(429);
      expect(((await res.json()) as { error: string }).error).toBe("RATE_LIMIT_EXCEEDED");
    } finally {
      env.close();
    }
  });
});
