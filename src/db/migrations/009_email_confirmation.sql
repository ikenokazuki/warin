CREATE TABLE email_confirm_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  receive_domain TEXT,
  test_passed_at TEXT,
  updated_at TEXT NOT NULL
);
INSERT INTO email_confirm_settings (id, enabled, updated_at) VALUES (1, 0, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

CREATE TABLE email_confirm_requests (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  token TEXT NOT NULL UNIQUE,
  receive_domain TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('signer', 'admin_test')),
  contract_signer_id TEXT REFERENCES contract_signers(id),
  email_normalized TEXT,
  signer_key_fingerprint TEXT,
  confirmation_number TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'confirmed', 'closed')),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_error_code TEXT,
  last_error_at TEXT,
  result_json TEXT,
  CHECK ((purpose = 'signer') = (contract_signer_id IS NOT NULL AND email_normalized IS NOT NULL AND signer_key_fingerprint IS NOT NULL))
);
CREATE INDEX idx_email_confirm_requests_signer ON email_confirm_requests (contract_signer_id, signer_key_fingerprint);

CREATE TABLE email_confirmations (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  email_normalized TEXT NOT NULL,
  signer_key_fingerprint TEXT NOT NULL,
  request_id TEXT NOT NULL REFERENCES email_confirm_requests(id),
  name_class TEXT NOT NULL CHECK (name_class IN ('domain', 'workspace')),
  dkim_domain TEXT NOT NULL,
  dkim_selector TEXT NOT NULL,
  dkim_key_record TEXT NOT NULL,
  raw_blob_json TEXT NOT NULL,
  minimized_blob_json TEXT NOT NULL,
  minimized_sha256 TEXT NOT NULL,
  entrance TEXT NOT NULL CHECK (entrance IN ('smtp', 'https')),
  received_at TEXT NOT NULL,
  UNIQUE (tenant_id, email_normalized, signer_key_fingerprint)
);

CREATE TABLE email_confirm_skips (
  contract_signer_id TEXT PRIMARY KEY REFERENCES contract_signers(id),
  reason TEXT NOT NULL CHECK (reason IN ('signer_cannot_send')),
  created_at TEXT NOT NULL
);
