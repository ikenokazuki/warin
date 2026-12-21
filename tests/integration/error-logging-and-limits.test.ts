import { describe, expect, test } from "bun:test";
import { rmSync } from "node:fs";
import { zipSync } from "fflate";
import { claimVerifySlot } from "../../src/api/routes/verify.ts";
import { callApi, createTestEnv, TEST_ORIGIN, verifyForm } from "../helpers/app-fixture.ts";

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
      const json = (await res.json()) as { error: string; message: string };
      expect(json.error).toBe("RATE_LIMIT_EXCEEDED");
      expect(json.message).toMatch(/[\u3040-\u30ff]/); // the verify page shows it as it comes
    } finally {
      env.close();
    }
  });

  test("a request over the rate limit is refused before its body is read", async () => {
    const env = await createTestEnv("verify-rate-limit-body");
    try {
      for (let i = 0; i < 10; i++) expect((await callApi(env.app, "/verify/package", { body: {} })).status).not.toBe(429);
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
        new Request(`${TEST_ORIGIN}/api/v1/verify/package`, {
          method: "POST",
          headers: { Origin: TEST_ORIGIN, "Content-Type": "multipart/form-data; boundary=x" },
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

describe("package verification runs one at a time", () => {
  test("a request that arrives while another holds the slot gets 503 VERIFY_BUSY, and the slot is freed after each request", async () => {
    const env = await createTestEnv("verify-busy");
    const body = verifyForm({ package: zipSync({ "x.txt": new Uint8Array(1) }) });
    try {
      const release = claimVerifySlot(); // another request is verifying
      expect(release).not.toBeNull();
      let busy: Response;
      try {
        busy = await callApi(env.app, "/verify/package", { body });
      } finally {
        release!(); // the slot is the module's: left held, every later verify in this process would get 503
      }
      expect(busy.status).toBe(503);
      expect(busy.headers.get("Retry-After")).toBe("5");
      const json = (await busy.json()) as { error: string; message: string };
      expect(json.error).toBe("VERIFY_BUSY");
      expect(json.message).toBe("ほかの検証を処理中です。少し待ってからもう一度お試しください。");

      // A refused body and a verified one both leave the slot free.
      expect((await callApi(env.app, "/verify/package", { body: verifyForm({}) })).status).toBe(400);
      expect((await callApi(env.app, "/verify/package", { body })).status).toBe(200);
      expect((await callApi(env.app, "/verify/package", { body })).status).toBe(200);
      const free = claimVerifySlot();
      expect(free).not.toBeNull();
      free!();
    } finally {
      env.close();
    }
  });

  test("a slow request body does not hold the verify slot", async () => {
    const env = await createTestEnv("verify-slow-body");
    const form = verifyForm({ package: zipSync({ "x.txt": new Uint8Array(1) }) });
    try {
      // The bytes of a whole multipart request, sent with their Content-Length: the first chunk when the server starts
      // reading, the rest only once the test says so.
      const whole = new Request(`${TEST_ORIGIN}/api/v1/verify/package`, { method: "POST", body: form });
      const contentType = whole.headers.get("content-type")!; // read before the body: Bun drops it once the body is used
      const bytes = new Uint8Array(await whole.arrayBuffer());
      let reading!: () => void;
      const readingStarted = new Promise<void>((resolve) => (reading = resolve));
      let sendRest!: () => void;
      const restAllowed = new Promise<void>((resolve) => (sendRest = resolve));
      let pulls = 0;
      const body = new ReadableStream<Uint8Array>(
        {
          async pull(controller) {
            if (pulls++ === 0) {
              controller.enqueue(bytes.subarray(0, 16));
              reading();
              return;
            }
            await restAllowed;
            controller.enqueue(bytes.subarray(16));
            controller.close();
          },
        },
        { highWaterMark: 0 } // nothing is pulled until the server reads
      );
      const slow = env.app.fetch(
        new Request(`${TEST_ORIGIN}/api/v1/verify/package`, {
          method: "POST",
          headers: { Origin: TEST_ORIGIN, "Content-Type": contentType, "Content-Length": String(bytes.length) },
          body,
          duplex: "half",
        } as RequestInit),
        { peerIp: "127.0.0.1" }
      );
      await readingStarted;

      // Another request is verified while the first one's body is still arriving.
      expect((await callApi(env.app, "/verify/package", { body: form })).status).toBe(200);
      sendRest();
      expect((await slow).status).toBe(200);
    } finally {
      env.close();
    }
  });
});

describe("the verify API's parts", () => {
  const japanese = /[\u3040-\u30ff]/; // the verify page shows the message as it comes
  const zip = zipSync({ "x.txt": new Uint8Array(1) });

  test("a part of the wrong kind or empty gets 400, and every message the page can show is Japanese", async () => {
    const env = await createTestEnv("verify-parts");
    try {
      const asText = new FormData();
      asText.append("package", "not a file");
      const cases: Array<[string, FormData, number, string]> = [
        ["package sent as text", asText, 400, "VALIDATION_ERROR"],
        ["package empty (a 0-byte file chosen)", verifyForm({ package: new Uint8Array(0) }), 400, "VALIDATION_ERROR"],
        ["no package", verifyForm({ packageSha256: "a".repeat(64) }), 400, "VALIDATION_ERROR"],
        ["packageSha256 sent as a file", verifyForm({ package: zip, packageSha256: new Uint8Array(64).fill(0x61) }), 400, "VALIDATION_ERROR"],
        ["packageSha256 malformed", verifyForm({ package: zip, packageSha256: "abc" }), 400, "VALIDATION_ERROR"],
        ["a fingerprint malformed", verifyForm({ package: zip, trustedSignerKeyFingerprints: ["a".repeat(64), "abc"] }), 400, "VALIDATION_ERROR"],
        ["evidence record over 1 MiB", verifyForm({ package: zip, evidenceRecord: new Uint8Array(1024 * 1024 + 1) }), 413, "EVIDENCE_RECORD_TOO_LARGE"],
        ["ots over 64 KiB", verifyForm({ package: zip, ots: new Uint8Array(65_537) }), 413, "OTS_PROOF_TOO_LARGE"],
      ];
      for (const [name, body, status, error] of cases) {
        const res = await callApi(env.app, "/verify/package", { body });
        const json = (await res.json()) as { error: string; message: string };
        expect({ name, status: res.status, error: json.error, japanese: japanese.test(json.message) }).toEqual({ name, status, error, japanese: true });
      }
    } finally {
      env.close();
    }
  });
});
