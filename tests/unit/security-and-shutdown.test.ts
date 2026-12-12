import { describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { Hono } from "hono";
import { extractClientIp, formatContentDisposition, normalizeIp } from "../../src/api/middleware/security.ts";
import type { HonoAppEnv } from "../../src/api/types.ts";

describe("Unit: Client IP Verification & Shutdown Pipe Monitor", () => {
  test("normalizeIp strips IPv4-mapped IPv6 prefix and lowercases", () => {
    expect(normalizeIp(" ::ffff:127.0.0.1 ")).toBe("127.0.0.1");
    expect(normalizeIp("2001:DB8::1")).toBe("2001:db8::1");
  });

  test("extractClientIp ignores X-Forwarded-For / X-Real-IP from untrusted peer IPs", async () => {
    const app = new Hono<HonoAppEnv>();
    app.get("/ip", (c) => c.text(extractClientIp(c, ["127.0.0.1"])));

    const res = await app.fetch(
      new Request("http://example.test/ip", {
        headers: {
          "x-forwarded-for": "1.2.3.4",
          "x-real-ip": "5.6.7.8",
        },
      }),
      { peerIp: "198.51.100.10" }
    );
    expect(await res.text()).toBe("198.51.100.10");
  });

  test("extractClientIp takes rightmost untrusted hop when socket peer is a trusted proxy", async () => {
    const app = new Hono<HonoAppEnv>();
    app.get("/ip", (c) => c.text(extractClientIp(c, ["127.0.0.1", "10.0.0.2"])));

    const r1 = await app.fetch(
      new Request("http://example.test/ip", {
        headers: { "x-forwarded-for": "203.0.113.99, 198.51.100.5" },
      }),
      { peerIp: "::ffff:127.0.0.1" }
    );
    expect(await r1.text()).toBe("198.51.100.5");

    const r2 = await app.fetch(
      new Request("http://example.test/ip", {
        headers: { "x-forwarded-for": "198.51.100.5, 10.0.0.2, 127.0.0.1" },
      }),
      { peerIp: "127.0.0.1" }
    );
    expect(await r2.text()).toBe("198.51.100.5");

    const r3 = await app.fetch(
      new Request("http://example.test/ip", {
        headers: { "x-real-ip": "198.51.100.77" },
      }),
      { peerIp: "127.0.0.1" }
    );
    expect(await r3.text()).toBe("198.51.100.77");
  });

  test("formatContentDisposition emits ASCII-safe fallback + RFC 5987 filename* for Japanese filenames", () => {
    const header = formatContentDisposition(
      "inline",
      "TWIN_PLANET様_アダビト_秘密保持契約書_1209.pdf"
    );
    expect([...header].every((ch) => ch.charCodeAt(0) <= 0x7e)).toBe(true);
    expect(header).toContain("inline; filename=");
    expect(header).toContain("filename*=UTF-8''");
    const resp = new Response(new Uint8Array([0x25, 0x50, 0x44, 0x46]), {
      status: 200,
      headers: {
        "Content-Type": "application/pdf",
        "Content-Disposition": header,
      },
    });
    expect(resp.headers.get("content-disposition")).toBe(header);

    const onlyJp = formatContentDisposition("attachment", "契約書.pdf");
    expect([...onlyJp].every((ch) => ch.charCodeAt(0) <= 0x7e)).toBe(true);
    expect(onlyJp).toContain('filename="___.pdf"');
  });

  test("watchLauncherShutdownFd invokes callback promptly on FD 3 pipe EOF", async () => {
    const script = `
      import { watchLauncherShutdownFd } from "./src/process/shutdown-pipe.ts";
      let triggered = false;
      const timer = setTimeout(() => process.exit(2), 3000);
      watchLauncherShutdownFd(() => {
        if (triggered) return;
        triggered = true;
        clearTimeout(timer);
        console.log("SHUTDOWN_CB_OK");
        process.exit(0);
      });
      console.log("READY");
    `;
    const child = spawn("bun", ["-e", script], {
      cwd: process.cwd(),
      env: { ...process.env, LAUNCHER_SHUTDOWN_FD: "3" },
      stdio: ["inherit", "pipe", "pipe", "pipe"],
    });

    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (chunk) => {
      stdout += chunk.toString();
      if (stdout.includes("READY")) {
        (child.stdio[3] as NodeJS.WritableStream).end();
      }
    });
    child.stderr?.on("data", (chunk) => {
      stderr += chunk.toString();
    });

    const exitCode = await new Promise<number | null>((resolve) => {
      child.on("exit", (code) => resolve(code));
    });

    expect(exitCode).toBe(0);
    expect(stdout).toContain("SHUTDOWN_CB_OK");
    expect(stderr).toBe("");
  });
});
