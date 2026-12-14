import { expect, test } from "@playwright/test";
import { execInApp } from "./container.ts";

test.describe.serial("通し試験", () => {
  test("前提: アプリのコンテナから calendar のホスト名が引けない", () => {
    // Name resolution itself must fail: a TLS error after a successful connection would mean the network is reachable.
    const r = execInApp(
      `try { await require("node:dns").promises.lookup("alice.btc.calendar.opentimestamps.org"); console.log("RESOLVED"); } catch (e) { console.log("BLOCKED " + e.code); }`
    );
    // A DNS error code, not just any exception (a typo in the probe would also land in catch).
    expect(r.stdout).toMatch(/BLOCKED E[A-Z_]+/);
  });

  test("前提: 新しいコンテナは未初期設定で、TSA は無効", async ({ request }) => {
    const s = await (await request.get("/api/v1/system/status")).json();
    expect(s.initialized).toBe(false);
    expect(s.tsa.enabled).toBe(false);
  });
});
