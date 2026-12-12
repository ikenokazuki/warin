import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { requestId } from "hono/request-id";
import { serveStatic } from "@hono/bun";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { Database } from "bun:sqlite";

export interface AppOptions {
  db: Database;
  staticDir: string;
  maxBodyBytes?: number;
  allowedOrigin?: string;
}

export function createPocApp(opts: AppOptions): Hono {
  const app = new Hono();
  const maxBodyBytes = opts.maxBodyBytes ?? 10 * 1024;
  const allowedOrigin = opts.allowedOrigin ?? "https://contract.example.jp";

  app.use("*", requestId());

  // Security headers
  app.use("*", async (c, next) => {
    await next();
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none';"
    );
  });

  // Global error handler
  app.onError((err, c) => {
    const reqId = c.get("requestId") ?? "unknown";
    return c.json(
      {
        error: "INTERNAL_ERROR",
        message: err.message,
        requestId: reqId,
      },
      500
    );
  });

  // API boundary: body size limit + Origin check for state-changing requests
  app.use("/api/*", async (c, next) => {
    const method = c.req.method.toUpperCase();
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      const origin = c.req.header("origin");
      if (origin && origin !== allowedOrigin) {
        return c.json({ error: "CSRF_ORIGIN_MISMATCH" }, 403);
      }
    }
    await next();
  });

  app.use(
    "/api/*",
    bodyLimit({
      maxSize: maxBodyBytes,
      onError: (c) => c.json({ error: "PAYLOAD_TOO_LARGE" }, 413),
    })
  );

  app.get("/api/v1/health", (c) => {
    const row = opts.db.query("SELECT 1 AS ok").get() as { ok: number } | null;
    return c.json({
      status: "ok",
      dbOk: row?.ok === 1,
      requestId: c.get("requestId"),
    });
  });

  app.post("/api/v1/contracts", async (c) => {
    const body = (await c.req.json()) as { title?: string };
    if (!body.title || typeof body.title !== "string") {
      return c.json({ error: "INVALID_INPUT" }, 400);
    }
    const id = crypto.randomUUID();
    opts.db
      .query("INSERT INTO items (id, title) VALUES (?1, ?2)")
      .run(id, body.title);
    return c.json({ id, title: body.title }, 201);
  });

  app.get("/api/v1/contracts", (c) => {
    const rows = opts.db.query("SELECT id, title FROM items ORDER BY rowid ASC").all();
    return c.json({ items: rows });
  });

  app.get("/api/v1/boom", () => {
    throw new Error("simulated unhandled error");
  });

  // API 404 must NEVER fall back to SPA index.html
  app.all("/api/*", (c) => {
    return c.json({ error: "NOT_FOUND", requestId: c.get("requestId") }, 404);
  });

  // Static assets from Bun.build output
  app.use("/assets/*", serveStatic({ root: opts.staticDir }));

  // SPA fallback ONLY for HTML navigation requests
  app.get("*", (c) => {
    const accept = c.req.header("accept") ?? "";
    if (accept.includes("text/html")) {
      const html = readFileSync(join(opts.staticDir, "index.html"), "utf8");
      return c.html(html);
    }
    return c.text("Not Found", 404);
  });

  return app;
}
