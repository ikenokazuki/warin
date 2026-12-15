import type { Database } from "bun:sqlite";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Where the initial setup stands: "initialize" while no organization exists, "resume" while it exists but none of
 * its users has an active passkey (never registered, or revoked by reset-owner-passkeys; signers' passkeys do not
 * count), otherwise null.
 */
export function setupStage(db: Database): "initialize" | "resume" | null {
  const tenant = db.query("SELECT id FROM tenants LIMIT 1").get() as { id: string } | null;
  if (!tenant) return "initialize";
  const userPasskey = db
    .query(
      "SELECT wc.id FROM webauthn_credentials wc JOIN users u ON u.id = wc.user_id WHERE u.tenant_id = ?1 AND wc.revoked_at IS NULL LIMIT 1"
    )
    .get(tenant.id);
  return userPasskey ? null : "resume";
}

/**
 * One-time token for the initial setup, issued at startup while no organization user has an active passkey.
 * It lives only in process memory and changes on every start; the operator reads it from the startup log.
 */
export function issueSetupToken(db: Database): string | undefined {
  if (setupStage(db) === null) return undefined;
  return randomBytes(32).toString("base64url");
}

/** Constant-time comparison; false when the server holds no token (default deny). */
export function setupTokenMatches(given: string | undefined, expected: string | undefined): boolean {
  if (!expected || !given) return false;
  const a = createHash("sha256").update(given, "utf8").digest();
  const b = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(a, b);
}
