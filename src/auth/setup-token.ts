import type { Database } from "bun:sqlite";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * One-time token for the initial setup, issued at startup while no organization exists.
 * It lives only in process memory and changes on every start; the operator reads it from the startup log.
 */
export function issueSetupToken(db: Database): string | undefined {
  const tenant = db.query("SELECT id FROM tenants LIMIT 1").get();
  if (tenant) return undefined;
  return randomBytes(32).toString("base64url");
}

/** Constant-time comparison; false when the server holds no token (default deny). */
export function setupTokenMatches(given: string | undefined, expected: string | undefined): boolean {
  if (!expected || !given) return false;
  const a = createHash("sha256").update(given, "utf8").digest();
  const b = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(a, b);
}
