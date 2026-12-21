import type { Context, MiddlewareHandler } from "hono";
import { getCookie } from "hono/cookie";
import { verifySession, type SessionRecord } from "../../auth/sessions.ts";
import { verifySignerSession, type SignerSessionRecord } from "../../auth/signer-sessions.ts";
import { timingSafeEqualHex } from "../../crypto/hashing.ts";
import type { AppRuntimeConfig } from "../../config/env.ts";
import type { HonoAppEnv } from "../types.ts";
import type { Database } from "bun:sqlite";

export const SESSION_COOKIE_NAME = "jc_session";
export const SIGNER_SESSION_COOKIE_NAME = "jc_signer_session";

export class SlidingWindowRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly buckets = new Map<string, number[]>();

  constructor(maxRequests: number, windowMs: number) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
  }

  public allow(key: string, nowMs = Date.now()): boolean {
    const cutoff = nowMs - this.windowMs;
    const prev = this.buckets.get(key) ?? [];
    const active = prev.filter((ts) => ts > cutoff);
    if (active.length >= this.maxRequests) {
      this.buckets.set(key, active);
      return false;
    }
    active.push(nowMs);
    this.buckets.set(key, active);
    if (this.buckets.size > 10_000) {
      for (const [k, arr] of this.buckets.entries()) {
        if (arr.every((ts) => ts <= cutoff)) this.buckets.delete(k);
      }
    }
    return true;
  }
}

export function normalizeIp(ip: string): string {
  const trimmed = ip.trim().toLowerCase();
  return trimmed.startsWith("::ffff:") ? trimmed.slice(7) : trimmed;
}

export function extractClientIp(c: Context<HonoAppEnv>, trustedProxies: string[]): string {
  const peerIp = normalizeIp((c.env as { peerIp?: string } | undefined)?.peerIp ?? "");
  const trustedSet = new Set(trustedProxies.map(normalizeIp).filter(Boolean));

  if (peerIp && trustedSet.has(peerIp)) {
    const rawForwarded = c.req.header("x-forwarded-for");
    if (rawForwarded) {
      const hops = rawForwarded.split(",").map(normalizeIp).filter(Boolean);
      if (hops.length > 0) {
        // Scan right-to-left to skip trusted proxies and prevent client-spoofed leftmost IP
        for (let i = hops.length - 1; i >= 0; i--) {
          if (!trustedSet.has(hops[i]!)) {
            return hops[i]!;
          }
        }
        return hops[0]!;
      }
    }
    const realIp = c.req.header("x-real-ip");
    if (realIp) {
      const normalized = normalizeIp(realIp);
      if (normalized) return normalized;
    }
    return peerIp;
  }

  return peerIp || "unknown";
}

export function formatContentDisposition(
  disposition: "inline" | "attachment",
  filename: string
): string {
  const cleanName =
    filename.replace(/[\x00-\x1F\x7F"\\/;]/g, "_").trim() || "document.pdf";
  let asciiFallback = cleanName.replace(/[^\x20-\x7E]/g, "_").trim();
  if (!/[A-Za-z0-9]/.test(asciiFallback)) {
    asciiFallback = "document.pdf";
  }
  const encodedUtf8 = encodeURIComponent(cleanName).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`
  );
  return `${disposition}; filename="${asciiFallback}"; filename*=UTF-8''${encodedUtf8}`;
}

export function securityHeadersMiddleware(): MiddlewareHandler<HonoAppEnv> {
  return async (c, next) => {
    await next();
    c.header("X-Content-Type-Options", "nosniff");
    c.header("X-Frame-Options", "DENY");
    c.header("Referrer-Policy", "no-referrer");
    c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    const contentType = (c.res.headers.get("content-type") ?? "").toLowerCase();
    if (contentType.startsWith("application/pdf")) {
      c.header(
        "Content-Security-Policy",
        "default-src 'self'; object-src 'self'; frame-ancestors 'none'; base-uri 'self'"
      );
      return;
    }
    c.header(
      "Content-Security-Policy",
      [
        "default-src 'self'",
        "script-src 'self' 'wasm-unsafe-eval'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data: blob:",
        "font-src 'self' data: blob:",
        "connect-src 'self' data: blob:",
        "worker-src 'self' blob:",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'self'",
      ].join("; ")
    );
  };
}

export function sessionAndClientMiddleware(
  db: Database,
  config: AppRuntimeConfig
): MiddlewareHandler<HonoAppEnv> {
  return async (c, next) => {
    c.set("clientIp", extractClientIp(c, config.trustedProxyIps));
    const token = getCookie(c, SESSION_COOKIE_NAME);
    const session = token ? verifySession(db, token) : null;
    c.set("session", session);
    await next();
  };
}

export function csrfAndOriginMiddleware(config: AppRuntimeConfig): MiddlewareHandler<HonoAppEnv> {
  return async (c, next) => {
    const method = c.req.method.toUpperCase();
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      const origin = c.req.header("origin");
      if (origin && origin !== config.expectedOrigin) {
        return c.json({ error: "CSRF_ORIGIN_MISMATCH" }, 403);
      }
      const path = c.req.path;
      const isTokenOrPreSessionRoute =
        path.startsWith("/api/v1/sign/") ||
        path.startsWith("/api/v1/signer-portal/") ||
        path.startsWith("/api/v1/auth/invites/") ||
        path === "/api/v1/setup/initialize" ||
        path === "/api/v1/setup/resume";
      const session = c.get("session");
      if (session && !isTokenOrPreSessionRoute) {
        const csrfHeader = c.req.header("x-csrf-token") ?? "";
        const expectedHex = Buffer.from(session.csrfSecret, "utf8").toString("hex");
        const providedHex = Buffer.from(csrfHeader, "utf8").toString("hex");
        if (!timingSafeEqualHex(providedHex, expectedHex)) {
          return c.json({ error: "CSRF_TOKEN_INVALID" }, 403);
        }
      }
    }
    await next();
  };
}

export function rateLimitMiddleware(
  limiter: SlidingWindowRateLimiter,
  keyFn: (c: Context<HonoAppEnv>) => string,
  message?: string
): MiddlewareHandler<HonoAppEnv> {
  return async (c, next) => {
    const key = keyFn(c);
    if (!limiter.allow(key)) {
      return c.json({ error: "RATE_LIMIT_EXCEEDED", ...(message ? { message } : {}) }, 429);
    }
    await next();
  };
}

export function requireSession(
  c: Context<HonoAppEnv>,
  allowedRoles?: ReadonlyArray<SessionRecord["role"]>
): SessionRecord {
  const session = c.get("session");
  if (!session) {
    throw new HttpError(401, "UNAUTHORIZED", "Authentication required");
  }
  if (allowedRoles && !allowedRoles.includes(session.role)) {
    throw new HttpError(403, "FORBIDDEN", "Insufficient role privileges");
  }
  return session;
}

/** The signer's session from jc_signer_session only; non-GET requests must carry the signer's own CSRF token. */
export function requireSignerSession(c: Context<HonoAppEnv>, db: Database): SignerSessionRecord {
  const token = getCookie(c, SIGNER_SESSION_COOKIE_NAME);
  const session = token ? verifySignerSession(db, token) : null;
  if (!session) throw new HttpError(401, "UNAUTHORIZED", "Signer authentication required");
  const method = c.req.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const provided = Buffer.from(c.req.header("x-csrf-token") ?? "", "utf8").toString("hex");
    const expected = Buffer.from(session.csrfSecret, "utf8").toString("hex");
    if (!timingSafeEqualHex(provided, expected)) throw new HttpError(403, "CSRF_TOKEN_INVALID", "CSRF token invalid");
  }
  return session;
}

export class HttpError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
