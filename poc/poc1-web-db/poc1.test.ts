import { describe, expect, test, beforeAll, afterAll } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdirSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { createPocApp } from "./server.ts";

const TMP_DIR = join(process.cwd(), ".poc-tmp/poc1");
const STATIC_DIR = join(TMP_DIR, "public");
const DB_PATH = join(TMP_DIR, "app.sqlite");
const BACKUP_PATH = join(TMP_DIR, "backup.sqlite");

let db: Database;
let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;

beforeAll(async () => {
  rmSync(TMP_DIR, { recursive: true, force: true });
  mkdirSync(join(STATIC_DIR, "assets"), { recursive: true });

  // 1. Build React + React Router Data Mode bundle via Bun.build
  const buildResult = await Bun.build({
    entrypoints: [join(import.meta.dir, "web-entry.tsx")],
    outdir: join(STATIC_DIR, "assets"),
    target: "browser",
    minify: true,
    naming: "app.js",
  });
  if (!buildResult.success) {
    throw new Error(`Bun.build failed: ${JSON.stringify(buildResult.logs)}`);
  }

  writeFileSync(
    join(STATIC_DIR, "index.html"),
    `<!doctype html><html lang="ja"><body><div id="root"></div><script type="module" src="/assets/app.js"></script></body></html>`
  );

  // 2. Initialize bun:sqlite with WAL, foreign_keys, FULL synchronous, busy_timeout
  db = new Database(DB_PATH);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA synchronous = FULL;");
  db.exec("PRAGMA busy_timeout = 5000;");
  db.exec(`
    CREATE TABLE items (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL
    );
    CREATE TABLE child_items (
      id TEXT PRIMARY KEY,
      item_id TEXT NOT NULL REFERENCES items(id)
    );
  `);

  const app = createPocApp({ db, staticDir: STATIC_DIR, maxBodyBytes: 1024 });
  server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    fetch: app.fetch,
  });
  baseUrl = `http://127.0.0.1:${server.port}`;
});

afterAll(() => {
  server?.stop(true);
  db?.close();
});

describe("PoC-1: Hono + bun:sqlite + React Router Data Mode + Bun.build", () => {
  test("React Router Data Mode SPA bundled cleanly by Bun.build", () => {
    const bundlePath = join(STATIC_DIR, "assets/app.js");
    expect(existsSync(bundlePath)).toBe(true);
  });

  test("Health endpoint returns requestId and dbOk=true", async () => {
    const res = await fetch(`${baseUrl}/api/v1/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; dbOk: boolean; requestId: string };
    expect(body.status).toBe("ok");
    expect(body.dbOk).toBe(true);
    expect(typeof body.requestId).toBe("string");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });

  test("API 404 does NOT fall back to SPA index.html", async () => {
    const res = await fetch(`${baseUrl}/api/v1/nonexistent`, {
      headers: { Accept: "text/html" },
    });
    expect(res.status).toBe(404);
    expect(res.headers.get("content-type")).toContain("application/json");
  });

  test("SPA fallback applies only to non-API HTML navigation", async () => {
    const htmlRes = await fetch(`${baseUrl}/contracts/123`, {
      headers: { Accept: "text/html" },
    });
    expect(htmlRes.status).toBe(200);
    const text = await htmlRes.text();
    expect(text).toContain('<div id="root">');

    const nonHtmlRes = await fetch(`${baseUrl}/contracts/123`, {
      headers: { Accept: "application/json" },
    });
    expect(nonHtmlRes.status).toBe(404);
  });

  test("Static asset is served directly", async () => {
    const res = await fetch(`${baseUrl}/assets/app.js`);
    expect(res.status).toBe(200);
    const js = await res.text();
    expect(js.length).toBeGreaterThan(1000);
  });

  test("Body size limit rejects oversized JSON with 413", async () => {
    const bigPayload = JSON.stringify({ title: "x".repeat(2048) });
    const res = await fetch(`${baseUrl}/api/v1/contracts`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: bigPayload,
    });
    expect(res.status).toBe(413);
  });

  test("CSRF Origin check rejects mismatched Origin on POST", async () => {
    const res = await fetch(`${baseUrl}/api/v1/contracts`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Origin: "https://evil.example.com",
      },
      body: JSON.stringify({ title: "valid" }),
    });
    expect(res.status).toBe(403);
  });

  test("Unhandled route error returns JSON 500 with requestId", async () => {
    const res = await fetch(`${baseUrl}/api/v1/boom`);
    expect(res.status).toBe(500);
    const body = (await res.json()) as { error: string; requestId: string };
    expect(body.error).toBe("INTERNAL_ERROR");
    expect(typeof body.requestId).toBe("string");
  });

  test("bun:sqlite WAL, FK enforcement, rollback, and VACUUM INTO online backup", async () => {
    const modeRow = db.query("PRAGMA journal_mode;").get() as { journal_mode: string };
    expect(modeRow.journal_mode).toBe("wal");

    // Foreign key check
    expect(() => {
      db.query("INSERT INTO child_items (id, item_id) VALUES ('c1', 'missing')").run();
    }).toThrow();

    // Transaction rollback check
    const tx = db.transaction(() => {
      db.query("INSERT INTO items (id, title) VALUES ('rollback-id', 'Should Not Exist')").run();
      throw new Error("force rollback");
    });
    expect(() => tx()).toThrow();
    const missing = db.query("SELECT id FROM items WHERE id = 'rollback-id'").get();
    expect(missing).toBeNull();

    // Write via API then run VACUUM INTO online backup
    const postRes = await fetch(`${baseUrl}/api/v1/contracts`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        Origin: "https://contract.example.jp",
      },
      body: JSON.stringify({ title: "秘密保持契約書" }),
    });
    expect(postRes.status).toBe(201);

    db.exec(`VACUUM INTO '${BACKUP_PATH}';`);

    // Verify backup in separate connection
    const backupDb = new Database(BACKUP_PATH, { readonly: true });
    const integrity = backupDb.query("PRAGMA integrity_check;").get() as {
      integrity_check: string;
    };
    expect(integrity.integrity_check).toBe("ok");
    const rows = backupDb.query("SELECT title FROM items").all() as Array<{ title: string }>;
    expect(rows.some((r) => r.title === "秘密保持契約書")).toBe(true);
    backupDb.close();
  });
});
