import { afterEach, describe, expect, test } from "bun:test";

// A non-literal specifier keeps tsc from resolving the plain .js example.
const workerPath = new URL("../../examples/cloudflare-email-worker/worker.js", import.meta.url).href;
const worker = (await import(workerPath)).default as {
  email(message: unknown, env: unknown, ctx: unknown): Promise<void>;
};

const env = { WARIN_INBOUND_URL: "https://contract.example.jp/inbound/mail", WARIN_INBOUND_SECRET: "s" };
const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

function fakeMessage() {
  const rejects: string[] = [];
  return {
    rejects,
    message: {
      to: "c-abc@confirm.example.jp",
      raw: new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode("Subject: x\r\n\r\nbody"));
          c.close();
        },
      }),
      setReject: (reason: string) => rejects.push(reason),
    },
  };
}

function stubFetch(impl: () => Promise<Response>) {
  globalThis.fetch = (async () => impl()) as unknown as typeof fetch;
}

describe("Cloudflare Email Worker example", () => {
  test("200 accepts the mail", async () => {
    stubFetch(async () => new Response(null, { status: 200 }));
    const { message, rejects } = fakeMessage();
    await worker.email(message, env, {});
    expect(rejects).toEqual([]);
  });

  test("404 rejects as an unknown address", async () => {
    stubFetch(async () => new Response(null, { status: 404 }));
    const { message, rejects } = fakeMessage();
    await worker.email(message, env, {});
    expect(rejects).toEqual(["Unknown address"]);
  });

  test("413 rejects as too large", async () => {
    stubFetch(async () => new Response(null, { status: 413 }));
    const { message, rejects } = fakeMessage();
    await worker.email(message, env, {});
    expect(rejects).toEqual(["Message too large"]);
  });

  test("503 throws so the sender retries", async () => {
    stubFetch(async () => new Response(null, { status: 503 }));
    const { message, rejects } = fakeMessage();
    let threw = false;
    try {
      await worker.email(message, env, {});
    } catch {
      threw = true;
    }
    expect(threw).toBe(true);
    expect(rejects).toEqual([]);
  });

  test("a network error throws so the sender retries", async () => {
    stubFetch(async () => {
      throw new TypeError("network down");
    });
    const { message, rejects } = fakeMessage();
    let threw = false;
    try {
      await worker.email(message, env, {});
    } catch {
      threw = true;
    }
    expect(threw).toBe(true);
    expect(rejects).toEqual([]);
  });
});
