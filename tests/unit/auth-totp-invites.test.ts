import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import {
  issueSignatureInvite,
  lookupActiveInvite,
  markInviteUsed,
  revokeInvite,
} from "../../src/auth/invitations.ts";
import {
  createSession,
  requireRecentReauth,
  rotateSession,
  verifySession,
} from "../../src/auth/sessions.ts";
import {
  base32Decode,
  computeTotpCode,
  confirmTotpEnrollment,
  enrollTotp,
  verifyConfirmedTotpOrRecovery,
} from "../../src/auth/totp.ts";
import { openDatabase } from "../../src/db/database.ts";

describe("Phase B1 Unit: Sessions, TOTP, and Invitations", () => {
  test("Session lifecycle, idle/max expiry, rotation, and reauth check", () => {
    const db = openDatabase(":memory:");
    const now = Date.now();
    const tIso = new Date(now).toISOString();
    db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t1', 'Org', ?1)").run(tIso);
    db.query(
      "INSERT INTO users (id, tenant_id, display_name, role, status, created_at, updated_at) VALUES ('u1', 't1', 'Admin', 'owner', 'active', ?1, ?1)"
    ).run(tIso);

    const issued = createSession(db, {
      userId: "u1",
      tenantId: "t1",
      authMethod: "webauthn",
      nowMs: now,
    });
    expect(verifySession(db, issued.rawToken, now + 10_000)?.userId).toBe("u1");

    // Recent reauth succeeds at +1m, fails at +10m
    requireRecentReauth(issued.session, 5 * 60 * 1000, now + 60_000);
    expect(() => requireRecentReauth(issued.session, 5 * 60 * 1000, now + 10 * 60_000)).toThrow(
      "REAUTH_REQUIRED"
    );

    // Session rotation invalidates old token
    const rotated = rotateSession(db, issued.session.id, "webauthn", now + 20_000);
    expect(verifySession(db, issued.rawToken, now + 25_000)).toBeNull();
    expect(verifySession(db, rotated.rawToken, now + 25_000)?.id).toBe(rotated.session.id);

    // Idle timeout (> 30 min) revokes session
    expect(verifySession(db, rotated.rawToken, now + 35 * 60 * 1000)).toBeNull();
    db.close();
  });

  test("TOTP enrollment (encrypted with DATA_MWK), confirmation, and single-use recovery codes", () => {
    const db = openDatabase(":memory:");
    const mwk = new Uint8Array(crypto.randomBytes(32));
    const tIso = new Date().toISOString();
    db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t1', 'Org', ?1)").run(tIso);
    db.query(
      "INSERT INTO users (id, tenant_id, display_name, role, status, created_at, updated_at) VALUES ('u1', 't1', 'Admin', 'owner', 'active', ?1, ?1)"
    ).run(tIso);

    const enrolled = enrollTotp(db, mwk, {
      userId: "u1",
      accountLabel: "admin@example.jp",
    });

    // Unconfirmed TOTP cannot authenticate
    const now = Date.now();
    const validCode = computeTotpCode(base32Decode(enrolled.base32SecretOnce), now);
    expect(verifyConfirmedTotpOrRecovery(db, mwk, { userId: "u1", code: validCode, nowMs: now }).ok).toBe(
      false
    );

    // Confirm with valid code
    expect(confirmTotpEnrollment(db, mwk, enrolled.totpCredentialId, validCode, now)).toBe(true);
    const okTotp = verifyConfirmedTotpOrRecovery(db, mwk, {
      userId: "u1",
      code: validCode,
      nowMs: now,
    });
    expect(okTotp).toEqual({ ok: true, method: "totp" });

    // Recovery code works once, then fails on replay
    const recCode = enrolled.recoveryCodesOnce[0]!;
    expect(verifyConfirmedTotpOrRecovery(db, mwk, { userId: "u1", code: recCode }).ok).toBe(true);
    expect(verifyConfirmedTotpOrRecovery(db, mwk, { userId: "u1", code: recCode }).ok).toBe(false);
    db.close();
  });

  test("Invitation token hashing, expiry, single-use, and revocation", () => {
    const db = openDatabase(":memory:");
    const now = Date.now();
    const tIso = new Date(now).toISOString();
    db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t1', 'Org', ?1)").run(tIso);
    db.query(
      "INSERT INTO users (id, tenant_id, display_name, role, status, created_at, updated_at) VALUES ('u1', 't1', 'Op', 'operator', 'active', ?1, ?1)"
    ).run(tIso);
    db.query(
      "INSERT INTO contracts (id, tenant_id, title, counterparty_name, transaction_date, status, current_version, created_by_user_id, created_at, updated_at) VALUES ('c1', 't1', 'NDA', 'Corp', '2026-12-12', 'READY_FOR_SIGNATURE', 1, 'u1', ?1, ?1)"
    ).run(tIso);
    db.query(
      "INSERT INTO signer_identities (id, tenant_id, display_name, identity_assurance_method, created_at) VALUES ('si1', 't1', 'Signer', 'known_contact', ?1)"
    ).run(tIso);
    db.query(
      "INSERT INTO contract_signers (id, contract_id, signer_identity_id, sequence, signer_status) VALUES ('cs1', 'c1', 'si1', 1, 'PENDING')"
    ).run();

    const inv1 = issueSignatureInvite(db, { contractSignerId: "cs1", ttlMs: 60_000, nowMs: now });
    expect(lookupActiveInvite(db, inv1.rawToken, now + 1000).inviteId).toBe(inv1.inviteId);
    expect(() => lookupActiveInvite(db, inv1.rawToken, now + 120_000)).toThrow("INVITE_EXPIRED");

    // Issuing a new invite revokes the old one
    const inv2 = issueSignatureInvite(db, { contractSignerId: "cs1", ttlMs: 60_000, nowMs: now });
    expect(() => lookupActiveInvite(db, inv1.rawToken, now + 1000)).toThrow("INVITE_REVOKED");

    // Marking inv2 used prevents reuse
    markInviteUsed(db, inv2.inviteId, now + 2000);
    expect(() => lookupActiveInvite(db, inv2.rawToken, now + 3000)).toThrow("INVITE_ALREADY_USED");

    // Revoke helper works cleanly
    const inv3 = issueSignatureInvite(db, { contractSignerId: "cs1", ttlMs: 60_000, nowMs: now });
    revokeInvite(db, inv3.inviteId, now + 4000);
    expect(() => lookupActiveInvite(db, inv3.rawToken, now + 5000)).toThrow("INVITE_REVOKED");
    db.close();
  });
});
