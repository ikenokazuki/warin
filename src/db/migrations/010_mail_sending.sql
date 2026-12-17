CREATE TABLE mail_send_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  attach_enabled INTEGER NOT NULL DEFAULT 0 CHECK (attach_enabled IN (0, 1)),
  relay_host TEXT,
  relay_port INTEGER,
  relay_security TEXT CHECK (relay_security IN ('starttls', 'tls')),
  relay_username TEXT,
  relay_password_enc TEXT,
  spf_include TEXT,
  dkim_selector TEXT,
  dkim_private_enc TEXT,
  dkim_public_b64 TEXT,
  dkim_created_at TEXT,
  dkim_prev_selector TEXT,
  dkim_prev_public_b64 TEXT,
  test_code_sha256 TEXT,
  test_code_expires_at TEXT,
  test_code_attempts INTEGER NOT NULL DEFAULT 0,
  test_passed_at TEXT,
  consented_at TEXT,
  attach_consented_at TEXT,
  updated_at TEXT NOT NULL
);
INSERT INTO mail_send_settings (id, updated_at) VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

CREATE TABLE mail_deliveries (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  contract_id TEXT,
  contract_signer_id TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('invite', 'completion', 'evidence', 'test')),
  to_address TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('sending', 'sent', 'failed', 'unknown')),
  message_id TEXT,
  command TEXT,
  response TEXT,
  created_at TEXT NOT NULL,
  finished_at TEXT
);
CREATE INDEX idx_mail_deliveries_signer ON mail_deliveries (contract_signer_id, kind, created_at);
CREATE INDEX idx_mail_deliveries_contract ON mail_deliveries (contract_id, kind);
