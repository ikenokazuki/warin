import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { requestId } from "hono/request-id";
import { serveStatic } from "@hono/bun";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ZodError } from "zod";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import {
  csrfAndOriginMiddleware,
  HttpError,
  rateLimitMiddleware,
  securityHeadersMiddleware,
  sessionAndClientMiddleware,
  SlidingWindowRateLimiter,
} from "./middleware/security.ts";
import { createAuthRoutes } from "./routes/auth.ts";
import { createInboundMailRoutes } from "./routes/inbound-mail.ts";
import { createContractRoutes } from "./routes/contracts.ts";
import { createPublicSigningRoutes } from "./routes/signing.ts";
import { createSignerPortalRoutes } from "./routes/signer-portal.ts";
import { createMailSettingsRoutes } from "./routes/mail-settings.ts";
import { createSystemRoutes } from "./routes/system.ts";
import { createUserRoutes } from "./routes/users.ts";
import { createVerifyAndAuditRoutes, VERIFY_RATE_LIMITED_MESSAGE } from "./routes/verify.ts";
import type { ApiServices, HonoAppEnv } from "./types.ts";

function mapErrorToHttpStatus(err: Error): { status: number; code: string; message: string } {
  if (err instanceof HttpError) {
    return { status: err.status, code: err.code, message: err.message };
  }
  if (err instanceof ZodError) {
    return {
      status: 400,
      code: "VALIDATION_ERROR",
      message: err.issues[0]?.message ?? "Invalid request payload",
    };
  }
  const msg = err.message;
  if (msg === "EMAIL_CONFIRMATION_REQUIRED") {
    return { status: 409, code: msg, message: "メールアドレスの確認が済んでいません。" };
  }
  if (msg === "NOT_A_SIGNER_PASSKEY") return { status: 403, code: msg, message: msg };
  if (msg === "SIGNER_NOT_ACTIVE") return { status: 409, code: msg, message: "この招待は取り消されたか、辞退されています。" };
  if (
    msg.includes("NOT_FOUND") ||
    msg === "CONTRACT_NOT_FOUND" ||
    msg === "INVITE_NOT_FOUND"
  ) {
    return { status: 404, code: msg.split(":")[0] ?? "NOT_FOUND", message: msg };
  }
  if (
    msg.includes("ALREADY_") ||
    msg.includes("IMMUTABLE") ||
    msg.includes("INVALID_CONTRACT_TRANSITION") ||
    msg.includes("INVALID_SIGNER_TRANSITION") ||
    msg.includes("CONFLICT") ||
    msg.includes("CHANGED")
  ) {
    return { status: 409, code: msg.split(":")[0] ?? "CONFLICT", message: msg };
  }
  if (
    msg.includes("REAUTH_REQUIRED") ||
    msg.includes("INVITE_") ||
    msg.includes("WEBAUTHN_") ||
    msg.includes("INTENT_") ||
    msg.includes("INVALID_PDF") ||
    msg.includes("STAMP_PNG") ||
    msg.includes("SVG_") ||
    msg.includes("REQUIRED") ||
    msg.includes("UNSUPPORTED_") ||
    msg.startsWith("PQ_") ||
    msg.includes("PQ_KEY_NOT_ENROLLED") ||
    msg.startsWith("PRF_")
  ) {
    return { status: 400, code: msg.split(":")[0] ?? "BAD_REQUEST", message: msg };
  }
  return { status: 500, code: "INTERNAL_ERROR", message: "Internal server error" };
}

export function createApp(services: ApiServices): Hono<HonoAppEnv> {
  const app = new Hono<HonoAppEnv>();

  app.use("*", requestId());
  app.use("*", securityHeadersMiddleware());

  app.onError((err, c) => {
    // A body that is not JSON (c.req.json() throws SyntaxError) is the client's error, not a logged 500.
    const mapped =
      err instanceof SyntaxError && c.req.method !== "GET"
        ? { status: 400, code: "INVALID_JSON", message: "Request body is not valid JSON" }
        : mapErrorToHttpStatus(err);
    if (mapped.status >= 500) {
      // Never log invite tokens (stored only as SHA-256); JSON-quote the path so it cannot forge log lines.
      const path = JSON.stringify(c.req.path.replace(/^\/api\/v1\/(sign|auth\/invites)\/[^/]+/, "/api/v1/$1/:token"));
      console.error(`[app-server] ${c.req.method} ${path} failed (requestId=${c.get("requestId") ?? "unknown"}):`, err);
    }
    return c.json(
      {
        error: mapped.code,
        message: mapped.message,
        requestId: c.get("requestId") ?? "unknown",
      },
      mapped.status as 400 | 401 | 403 | 404 | 409 | 413 | 429 | 500
    );
  });

  // API boundary middleware
  app.use("/api/*", sessionAndClientMiddleware(services.db, services.config));
  app.use("/api/*", csrfAndOriginMiddleware(services.config));

  // Rate limiting on auth and public signing endpoints
  const authLimiter = new SlidingWindowRateLimiter(30, 60_000);
  const signLimiter = new SlidingWindowRateLimiter(60, 60_000);
  // The verify page's lookups go out to explorers and DNS.
  const verifyLimiter = new SlidingWindowRateLimiter(10, 60_000);
  const authLimit = rateLimitMiddleware(authLimiter, (c) => `auth:${c.get("clientIp")}`);
  // GET /auth/me only reads the session cookie (32 random bytes) but runs on every page load: users behind one NAT would share the limit.
  app.use("/api/v1/auth/*", (c, next) => (c.req.method === "GET" && c.req.path === "/api/v1/auth/me" ? next() : authLimit(c, next)));
  const verifyLimit = rateLimitMiddleware(verifyLimiter, (c) => `verify:${c.get("clientIp")}`, VERIFY_RATE_LIMITED_MESSAGE);
  // GET /verify/settings goes nowhere and runs each time the verify page opens.
  app.use("/api/v1/verify/*", (c, next) => (c.req.method === "GET" ? next() : verifyLimit(c, next)));
  // Signer portal: login entries share the auth limit; the whole portal has its own.
  const portalLimiter = new SlidingWindowRateLimiter(60, 60_000);
  for (const path of ["/api/v1/sign/:token/portal/*", "/api/v1/signer-portal/login/*"]) {
    app.use(path, rateLimitMiddleware(authLimiter, (c) => `auth:${c.get("clientIp")}`));
  }
  app.use(
    "/api/v1/signer-portal/*",
    rateLimitMiddleware(portalLimiter, (c) => `portal:${c.get("clientIp")}`)
  );
  app.use(
    "/api/v1/sign/*",
    rateLimitMiddleware(signLimiter, (c) => `sign:${c.get("clientIp")}:${c.req.param("token") ?? ""}`)
  );

  // After the rate limits: a request over its limit is refused before any of its body is read or buffered.
  app.use(
    "/api/*",
    bodyLimit({
      maxSize: APP_PROTOCOL_CONSTANTS.MAX_EVIDENCE_PACKAGE_BYTES,
      onError: (c) => c.json({ error: "PAYLOAD_TOO_LARGE", message: "Request body too large" }, 413),
    })
  );

  const apiV1 = new Hono<HonoAppEnv>();
  apiV1.route("/", createSystemRoutes(services));
  apiV1.route("/settings/mail", createMailSettingsRoutes(services));
  apiV1.route("/auth", createAuthRoutes(services));
  apiV1.route("/contracts", createContractRoutes(services));
  apiV1.route("/users", createUserRoutes(services));
  apiV1.route("/sign", createPublicSigningRoutes(services));
  apiV1.route("/signer-portal", createSignerPortalRoutes(services));
  apiV1.route("/", createVerifyAndAuditRoutes(services));

  app.route("/api/v1", apiV1);

  // Outside /api/*: no session, no CSRF/Origin check; it is guarded by its own shared secret.
  app.route("/inbound/mail", createInboundMailRoutes(services));

  // Never fall back API 404s to SPA index.html
  app.all("/api/*", (c) => {
    return c.json(
      { error: "NOT_FOUND", message: "API route not found", requestId: c.get("requestId") },
      404
    );
  });

  // Static SPA assets
  app.use("/assets/*", serveStatic({ root: services.config.staticDir }));

  // SPA fallback ONLY for HTML navigation requests
  app.get("*", (c) => {
    const accept = c.req.header("accept") ?? "";
    const indexPath = join(services.config.staticDir, "index.html");
    if (accept.includes("text/html") && existsSync(indexPath)) {
      return c.html(readFileSync(indexPath, "utf8"));
    }
    return c.text("Not Found", 404);
  });

  return app;
}
