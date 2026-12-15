-- Administrator TOTP and recovery codes were removed: organization users log in with passkeys only.
-- An owner who lost every passkey is recovered by the operator (src/reset-owner-passkeys.ts).

DROP TABLE IF EXISTS totp_recovery_codes;
DROP TABLE IF EXISTS totp_credentials;
