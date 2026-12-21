CREATE TABLE user_invites (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  email_normalized TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'auditor')),
  target_user_id TEXT REFERENCES users(id),
  new_user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  challenge_id TEXT,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  revoked_at TEXT,
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL
);

CREATE TABLE contract_viewers (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  email_normalized TEXT NOT NULL,
  display_name TEXT,
  added_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  UNIQUE (contract_id, email_normalized)
);

ALTER TABLE contracts ADD COLUMN assignee_user_id TEXT REFERENCES users(id);
UPDATE contracts SET assignee_user_id = created_by_user_id;

CREATE TABLE mail_deliveries_new (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  contract_id TEXT,
  contract_signer_id TEXT,
  kind TEXT NOT NULL CHECK (kind IN ('invite', 'completion', 'evidence', 'test', 'user_invite')),
  to_address TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('sending', 'sent', 'failed', 'unknown')),
  message_id TEXT,
  command TEXT,
  response TEXT,
  created_at TEXT NOT NULL,
  finished_at TEXT
);
INSERT INTO mail_deliveries_new SELECT
  id, tenant_id, contract_id, contract_signer_id, kind, to_address, status, message_id, command, response, created_at, finished_at
FROM mail_deliveries;
DROP TABLE mail_deliveries;
ALTER TABLE mail_deliveries_new RENAME TO mail_deliveries;
CREATE INDEX idx_mail_deliveries_signer ON mail_deliveries (contract_signer_id, kind, created_at);
CREATE INDEX idx_mail_deliveries_contract ON mail_deliveries (contract_id, kind);
