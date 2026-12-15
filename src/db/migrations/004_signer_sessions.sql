-- Signer sessions (signer dashboard login), separate from admin sessions.
CREATE TABLE IF NOT EXISTS signer_sessions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  signer_identity_id TEXT NOT NULL REFERENCES signer_identities(id),
  token_hash TEXT NOT NULL UNIQUE,
  csrf_secret TEXT NOT NULL,
  last_active_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

-- Challenges are short-lived, so dropping them is safe; recreated with 'auth_signer' allowed.
DROP TABLE webauthn_challenges;
CREATE TABLE webauthn_challenges (
  id TEXT PRIMARY KEY,
  challenge TEXT NOT NULL UNIQUE,
  challenge_hash TEXT NOT NULL UNIQUE,
  flow_type TEXT NOT NULL CHECK (flow_type IN ('register_user', 'auth_user', 'register_signer', 'enroll_pq', 'sign_intent', 'auth_signer')),
  user_id TEXT REFERENCES users(id),
  signer_identity_id TEXT REFERENCES signer_identities(id),
  intent_id TEXT,
  expected_rp_id TEXT NOT NULL,
  expected_origin TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);
