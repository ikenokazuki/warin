import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { createHash, timingSafeEqual } from "node:crypto";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { isLiveConfirmationAddress, receiveInboundMail } from "../../email/inbound.ts";
import { extractClientIp, rateLimitMiddleware, SlidingWindowRateLimiter } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

const digest = (s: string) => createHash("sha256").update(s, "utf8").digest();

/** HTTPS entrance for Cloudflare Email Routing (or any forwarder): POST the raw mail with the shared secret. */
export function createInboundMailRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const app = new Hono<HonoAppEnv>();
  const limiter = new SlidingWindowRateLimiter(60, 60_000);
  const max = APP_PROTOCOL_CONSTANTS.MAX_INBOUND_MAIL_BYTES;
  // Order: no secret -> 404; rate limit per client IP; wrong secret -> 401; then the size limit and the rest.
  app.use("*", async (c, next) => (services.mail.inboundSecret ? next() : c.json({ error: "NOT_FOUND" }, 404)));
  app.use("*", rateLimitMiddleware(limiter, (c) => `inbound:${extractClientIp(c, services.config.trustedProxyIps)}`));
  app.use("*", async (c, next) => {
    const given = /^Bearer (.+)$/.exec(c.req.header("authorization") ?? "")?.[1] ?? "";
    return timingSafeEqual(digest(given), digest(services.mail.inboundSecret!)) ? next() : c.json({ error: "UNAUTHORIZED" }, 401);
  });
  // Checks Content-Length first and counts the streamed bytes when there is none (chunked), so the limit always holds.
  app.use("*", bodyLimit({ maxSize: max, onError: (c) => c.json({ error: "PAYLOAD_TOO_LARGE" }, 413) }));
  app.post("/", async (c) => {
    const envelopeTo = c.req.header("x-envelope-to");
    if (!envelopeTo) return c.json({ error: "ENVELOPE_TO_REQUIRED" }, 400);
    const raw = new Uint8Array(await c.req.arrayBuffer());
    if (!isLiveConfirmationAddress(services.db, envelopeTo, new Date())) return c.json({ error: "UNKNOWN_RECIPIENT" }, 404);
    await receiveInboundMail(
      { db: services.db, blobStore: services.blobStore, resolveTxt: services.mail.resolveTxt },
      { envelopeTo, raw, entrance: "https" },
    );
    return c.json({ accepted: true });
  });
  return app;
}
