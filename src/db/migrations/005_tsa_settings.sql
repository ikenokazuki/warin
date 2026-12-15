-- One configured RFC 3161 TSA (an accredited service, a custom TSA or DigiCert), v0.6.0.
-- Secrets (Basic password, client certificate key) are never stored here: they are read from files.
CREATE TABLE tsa_settings (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  kind TEXT NOT NULL CHECK (kind IN ('accredited', 'custom', 'digicert')),
  accredited_service_id TEXT,
  display_name TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  auth_method TEXT NOT NULL CHECK (auth_method IN ('none', 'basic', 'client_cert')),
  trusted_root_pem TEXT,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  admin_consented_at TEXT,
  consent_version TEXT,
  updated_at TEXT NOT NULL
);

INSERT INTO tsa_settings (id, kind, display_name, endpoint, auth_method, enabled, updated_at)
VALUES (1, 'digicert', 'DigiCert', 'http://timestamp.digicert.com', 'none', 0, '2026-12-15T00:00:00.000Z');

-- Receipts no longer point at timestamp_provider_settings (that table keeps only the OpenTimestamps row).
CREATE TABLE timestamp_receipts_new (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  evidence_package_id TEXT REFERENCES evidence_packages(id),
  provider_id TEXT NOT NULL,
  provider_endpoint TEXT NOT NULL,
  commitment_version INTEGER NOT NULL,
  commitment_salt BLOB NOT NULL,
  message_imprint_algorithm TEXT NOT NULL,
  message_imprint TEXT NOT NULL,
  nonce TEXT,
  request_blob BLOB NOT NULL,
  token_blob BLOB,
  commitment_preimage_blob BLOB,
  tsa_certificate_chain_pem TEXT,
  tsa_policy_oid TEXT,
  tsa_serial_number TEXT,
  gen_time TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending', 'attached', 'failed', 'verification_failed')),
  validation_result TEXT NOT NULL,
  failure_code TEXT,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  next_retry_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  tsa_kind TEXT,
  tsa_display_name TEXT,
  tsa_cert_not_after TEXT,
  accredited_service_id TEXT,
  accredited_service_name TEXT,
  accredited_list_date TEXT
);

INSERT INTO timestamp_receipts_new (
  id, contract_id, evidence_package_id, provider_id, provider_endpoint, commitment_version, commitment_salt,
  message_imprint_algorithm, message_imprint, nonce, request_blob, token_blob, commitment_preimage_blob,
  tsa_certificate_chain_pem, tsa_policy_oid, tsa_serial_number, gen_time, status, validation_result,
  failure_code, attempt_count, next_retry_at, created_at, updated_at
)
SELECT
  id, contract_id, evidence_package_id, provider_id, provider_endpoint, commitment_version, commitment_salt,
  message_imprint_algorithm, message_imprint, nonce, request_blob, token_blob, commitment_preimage_blob,
  tsa_certificate_chain_pem, tsa_policy_oid, tsa_serial_number, gen_time, status, validation_result,
  failure_code, attempt_count, next_retry_at, created_at, updated_at
FROM timestamp_receipts;

DROP TABLE timestamp_receipts;
ALTER TABLE timestamp_receipts_new RENAME TO timestamp_receipts;

DELETE FROM timestamp_provider_settings WHERE provider_id IN ('freetsa', 'digicert');
