import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { callApi, createTestEnv, TEST_ORIGIN } from "../helpers/app-fixture.ts";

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

describe("what the 500 log may contain", () => {
  test("an invite token in the path is not written to the log, and the path cannot forge log lines", async () => {
    const env = await createTestEnv("error-logging-token");
    const logged: string[] = [];
    const originalError = console.error;
    const token = "INVITE-TOKEN-SECRET-0123456789";
    try {
      env.db.close();
      console.error = (...args: unknown[]) => {
        logged.push(args.map((a) => (a instanceof Error ? a.message : String(a))).join(" "));
      };
      const res = await env.app.fetch(
        new Request(`http://127.0.0.1/api/v1/sign/${token}%0A[app-server]%20forged`, {
          headers: { Origin: "http://127.0.0.1" },
        }),
        { peerIp: "127.0.0.1" }
      );
      console.error = originalError;
      expect(res.status).toBe(500);
      expect(logged.length).toBeGreaterThan(0);
      expect(logged.some((l) => l.includes(token))).toBe(false);
      expect(logged.some((l) => l.includes("\n[app-server] forged"))).toBe(false);
    } finally {
      console.error = originalError;
      rmSync(env.dir, { recursive: true, force: true });
    }
  });

  test("a malformed JSON body is a 400, not a logged 500", async () => {
    const env = await createTestEnv("error-logging-json");
    const logged: string[] = [];
    const originalError = console.error;
    try {
      console.error = (...args: unknown[]) => {
        logged.push(args.map(String).join(" "));
      };
      const res = await env.app.fetch(
        new Request("http://127.0.0.1/api/v1/setup/initialize", {
          method: "POST",
          headers: { Origin: "http://127.0.0.1", "Content-Type": "application/json" },
          body: "{bad",
        }),
        { peerIp: "127.0.0.1" }
      );
      console.error = originalError;
      expect(res.status).toBe(400);
      expect(((await res.json()) as { error: string }).error).toBe("INVALID_JSON");
      expect(logged).toEqual([]);
    } finally {
      console.error = originalError;
      env.close();
    }
  });
});

describe("auth requests are rate limited", () => {
  test("GET /auth/me is not counted, while the 31st login request within a minute from one address gets 429", async () => {
    const env = await createTestEnv("auth-rate-limit");
    try {
      // Every page load and every reload after an action reads /auth/me; an office behind one NAT shares the address.
      for (let i = 0; i < 40; i++) expect((await callApi(env.app, "/auth/me")).status).toBe(200);
      for (let i = 0; i < 30; i++) expect((await callApi(env.app, "/auth/webauthn/authenticate/options", { body: {} })).status).not.toBe(429);
      const res = await callApi(env.app, "/auth/webauthn/authenticate/options", { body: {} });
      expect(res.status).toBe(429);
      expect(((await res.json()) as { error: string }).error).toBe("RATE_LIMIT_EXCEEDED");
    } finally {
      env.close();
    }
  });
});

describe("the verify page's lookups are rate limited", () => {
  test("the 11th request within a minute from one address gets 429, with a message the page can show", async () => {
    const env = await createTestEnv("verify-rate-limit");
    try {
      for (let i = 0; i < 10; i++) expect((await callApi(env.app, "/verify/dkim-keys", { body: {} })).status).not.toBe(429);
      const res = await callApi(env.app, "/verify/dkim-keys", { body: {} });
      expect(res.status).toBe(429);
      const json = (await res.json()) as { error: string; message: string };
      expect(json.error).toBe("RATE_LIMIT_EXCEEDED");
      expect(json.message).toMatch(/[\u3040-\u30ff]/);
      // Opening the page still works: its settings are not counted (401 here, as nobody is logged in).
      expect((await callApi(env.app, "/verify/settings")).status).toBe(401);
    } finally {
      env.close();
    }
  });

  test("a request over the rate limit is refused before its body is read", async () => {
    const env = await createTestEnv("verify-rate-limit-body");
    try {
      for (let i = 0; i < 10; i++) expect((await callApi(env.app, "/verify/dkim-keys", { body: {} })).status).not.toBe(429);
      let pulled = false;
      const body = new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            pulled = true;
            controller.enqueue(new Uint8Array(1));
            controller.close();
          },
        },
        { highWaterMark: 0 } // nothing is pulled until someone reads
      );
      // No Content-Length: the body limit reads such a body to count it.
      const res = await env.app.fetch(
        new Request(`${TEST_ORIGIN}/api/v1/verify/dkim-keys`, {
          method: "POST",
          headers: { Origin: TEST_ORIGIN, "Content-Type": "application/json" },
          body,
          duplex: "half",
        } as RequestInit),
        { peerIp: "127.0.0.1" }
      );
      expect(res.status).toBe(429);
      expect(pulled).toBe(false);
    } finally {
      env.close();
    }
  });
});
