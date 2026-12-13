-- Initial schema (v0.3.0). Databases created by earlier versions are refused at startup.
-- Enforces foreign keys, append-only audit triggers, and Electronic Bookkeeping Act search indexes.

CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  settings_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  email_normalized TEXT,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'operator', 'auditor')),
  status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  disabled_at TEXT,
  UNIQUE (tenant_id, email_normalized)
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  token_hash TEXT NOT NULL UNIQUE,
  csrf_secret TEXT NOT NULL,
  auth_method TEXT NOT NULL,
  last_reauth_at TEXT NOT NULL,
  last_active_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signer_identities (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  display_name TEXT NOT NULL,
  organization_name TEXT NOT NULL DEFAULT '',
  department TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL DEFAULT '',
  email_normalized TEXT,
  identity_assurance_method TEXT NOT NULL,
  identity_assurance_note TEXT NOT NULL DEFAULT '',
  identity_checked_by_user_id TEXT REFERENCES users(id),
  identity_checked_at TEXT,
  created_at TEXT NOT NULL,
  chat_service TEXT,
  chat_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_signer_identities_tenant_email ON signer_identities(tenant_id, email_normalized);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id),
  signer_identity_id TEXT REFERENCES signer_identities(id),
  credential_id TEXT NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports_json TEXT NOT NULL DEFAULT '[]',
  aaguid TEXT,
  backup_eligible INTEGER,
  backup_state INTEGER,
  created_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT,
  mldsa65_public_key BLOB,
  CHECK (user_id IS NOT NULL OR signer_identity_id IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id TEXT PRIMARY KEY,
  challenge TEXT NOT NULL UNIQUE,
  challenge_hash TEXT NOT NULL UNIQUE,
  flow_type TEXT NOT NULL CHECK (flow_type IN ('register_user', 'auth_user', 'register_signer', 'enroll_pq', 'sign_intent')),
  user_id TEXT REFERENCES users(id),
  signer_identity_id TEXT REFERENCES signer_identities(id),
  intent_id TEXT,
  expected_rp_id TEXT NOT NULL,
  expected_origin TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS totp_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES users(id),
  signer_identity_id TEXT REFERENCES signer_identities(id),
  secret_envelope_json TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  confirmed_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  CHECK (user_id IS NOT NULL OR signer_identity_id IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS totp_recovery_codes (
  id TEXT PRIMARY KEY,
  totp_credential_id TEXT NOT NULL REFERENCES totp_credentials(id),
  code_hash TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contracts (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  title TEXT NOT NULL,
  contract_number TEXT NOT NULL DEFAULT '',
  contract_type TEXT NOT NULL DEFAULT 'general',
  counterparty_name TEXT NOT NULL,
  transaction_date TEXT NOT NULL,
  amount_minor INTEGER,
  currency TEXT DEFAULT 'JPY',
  status TEXT NOT NULL CHECK (
    status IN (
      'DRAFT',
      'READY_FOR_SIGNATURE',
      'SIGNER_REVIEWED',
      'INTENT_CONFIRMED',
      'SERVER_SIGNING',
      'SIGNED',
      'CANCELLED',
      'SUPERSEDED'
    )
  ),
  current_version INTEGER NOT NULL DEFAULT 1,
  supersedes_contract_id TEXT REFERENCES contracts(id),
  correction_reason TEXT,
  created_by_user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  sender_chat_service TEXT,
  sender_chat_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_contracts_tenant_date ON contracts(tenant_id, transaction_date);
CREATE INDEX IF NOT EXISTS idx_contracts_tenant_amount ON contracts(tenant_id, amount_minor);
CREATE INDEX IF NOT EXISTS idx_contracts_tenant_counterparty ON contracts(tenant_id, counterparty_name);
CREATE INDEX IF NOT EXISTS idx_contracts_tenant_number ON contracts(tenant_id, contract_number);

CREATE TABLE IF NOT EXISTS contract_documents (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  version INTEGER NOT NULL,
  original_filename TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  storage_key TEXT NOT NULL,
  wrapped_dek_json TEXT NOT NULL,
  encryption_key_version INTEGER NOT NULL,
  is_frozen INTEGER NOT NULL DEFAULT 0,
  frozen_pdf_sha256 TEXT,
  frozen_storage_key TEXT,
  frozen_wrapped_dek_json TEXT,
  stamps_config_sha256 TEXT,
  final_pdf_sha256 TEXT,
  final_storage_key TEXT,
  final_wrapped_dek_json TEXT,
  created_at TEXT NOT NULL,
  UNIQUE (contract_id, version)
);

CREATE TABLE IF NOT EXISTS stamp_fields (
  field_id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  document_version INTEGER NOT NULL,
  page_index INTEGER NOT NULL,
  field_type TEXT NOT NULL CHECK (
    field_type IN ('personal_round', 'company_round', 'company_square', 'date_stamp', 'title_stamp', 'handwritten_signature', 'custom_image', 'text', 'date', 'checkbox')
  ),
  signer_id TEXT NOT NULL,
  x_norm REAL NOT NULL,
  y_norm REAL NOT NULL,
  width_norm REAL NOT NULL,
  height_norm REAL NOT NULL,
  rotation_deg REAL NOT NULL DEFAULT 0,
  required INTEGER NOT NULL DEFAULT 1,
  appearance_config_json TEXT NOT NULL DEFAULT '{}',
  frozen_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contract_signers (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  signer_identity_id TEXT NOT NULL REFERENCES signer_identities(id),
  sequence INTEGER NOT NULL,
  role_label TEXT NOT NULL DEFAULT 'Signer',
  signer_status TEXT NOT NULL CHECK (
    signer_status IN ('PENDING', 'INVITED', 'REVIEWED', 'INTENT_CONFIRMED', 'SIGNED', 'DECLINED', 'REVOKED')
  ),
  declared_name TEXT,
  declared_organization TEXT,
  declared_title TEXT,
  intent_document_sha256 TEXT,
  invited_at TEXT,
  viewed_at TEXT,
  signed_at TEXT,
  UNIQUE (contract_id, sequence)
);

CREATE TABLE IF NOT EXISTS signature_invites (
  id TEXT PRIMARY KEY,
  contract_signer_id TEXT NOT NULL REFERENCES contract_signers(id),
  token_hash TEXT NOT NULL UNIQUE,
  delivery_channel TEXT NOT NULL DEFAULT 'link',
  delivery_target TEXT NOT NULL DEFAULT '',
  expires_at TEXT NOT NULL,
  used_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS signature_intents (
  id TEXT PRIMARY KEY,
  contract_signer_id TEXT NOT NULL REFERENCES contract_signers(id),
  document_version INTEGER NOT NULL,
  document_sha256 TEXT NOT NULL,
  stamps_config_sha256 TEXT NOT NULL,
  canonical_intent_json TEXT NOT NULL,
  canonical_intent_hash TEXT NOT NULL,
  webauthn_challenge_hash TEXT,
  auth_method TEXT NOT NULL,
  auth_result_json TEXT NOT NULL,
  confirmed_at TEXT,
  consumed_at TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  stamps_config_canonical_json TEXT,
  webauthn_credential_id TEXT,
  webauthn_client_data_json BLOB,
  webauthn_authenticator_data BLOB,
  webauthn_signature BLOB,
  webauthn_user_handle TEXT,
  mldsa65_signature BLOB
);

CREATE TABLE IF NOT EXISTS signing_operations (
  operation_id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  document_version INTEGER NOT NULL,
  signer_id TEXT REFERENCES contract_signers(id),
  intent_event_id TEXT,
  operation_type TEXT NOT NULL CHECK (operation_type IN ('sign-pades', 'sign-stage-attestation', 'sign-evidence-manifest', 'sign-audit-checkpoint')),
  requested_document_sha256 TEXT NOT NULL,
  result_sha256 TEXT,
  key_id TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED')),
  requested_at TEXT NOT NULL,
  completed_at TEXT,
  failure_code TEXT
);

CREATE TABLE IF NOT EXISTS pdf_signatures (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  document_version INTEGER NOT NULL,
  contract_signer_id TEXT REFERENCES contract_signers(id),
  signature_operation_id TEXT NOT NULL UNIQUE REFERENCES signing_operations(operation_id),
  signature_type TEXT NOT NULL CHECK (signature_type IN ('pades-b-b')),
  algorithm TEXT NOT NULL,
  certificate_fingerprint TEXT NOT NULL,
  pdf_revision INTEGER NOT NULL,
  byte_range_json TEXT NOT NULL,
  signed_pdf_sha256 TEXT NOT NULL,
  signed_pdf_storage_key TEXT NOT NULL,
  signed_pdf_wrapped_dek_json TEXT NOT NULL,
  validation_status TEXT NOT NULL CHECK (validation_status IN ('valid', 'invalid', 'indeterminate')),
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stage_attestations (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  event_id TEXT NOT NULL UNIQUE,
  document_version INTEGER NOT NULL,
  document_sha256 TEXT NOT NULL,
  attestation_schema_version INTEGER NOT NULL,
  canonical_payload_cbor BLOB NOT NULL,
  payload_sha256 TEXT NOT NULL,
  signature_b64 TEXT NOT NULL,
  signing_key_id TEXT NOT NULL,
  signing_key_version INTEGER NOT NULL,
  signature_algorithm TEXT NOT NULL,
  verification_status TEXT NOT NULL CHECK (verification_status IN ('valid', 'invalid', 'indeterminate')),
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_packages (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  document_version INTEGER NOT NULL,
  pdf_sha256 TEXT NOT NULL,
  manifest_cbor BLOB NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  pqc_algorithm TEXT NOT NULL,
  pqc_key_id TEXT NOT NULL,
  pqc_key_version INTEGER NOT NULL,
  pqc_signature_b64 TEXT NOT NULL,
  package_storage_key TEXT NOT NULL,
  package_wrapped_dek_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE (contract_id, document_version)
);

CREATE TABLE IF NOT EXISTS agreement_completion_certificates (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  evidence_package_id TEXT REFERENCES evidence_packages(id),
  certificate_version INTEGER NOT NULL,
  document_version INTEGER NOT NULL,
  document_sha256 TEXT NOT NULL,
  certificate_json_blob_ref TEXT NOT NULL,
  certificate_json_wrapped_dek TEXT NOT NULL,
  certificate_pdf_blob_ref TEXT NOT NULL,
  certificate_pdf_wrapped_dek TEXT NOT NULL,
  canonical_payload_sha256 TEXT NOT NULL,
  certificate_pdf_sha256 TEXT NOT NULL,
  issued_at TEXT NOT NULL,
  issued_by TEXT NOT NULL,
  supersedes_certificate_id TEXT REFERENCES agreement_completion_certificates(id),
  issue_reason TEXT,
  UNIQUE (contract_id, certificate_version)
);

-- Public metadata ONLY: private keys and SIGNING_KEK are NEVER stored in SQLite
CREATE TABLE IF NOT EXISTS crypto_keys (
  id TEXT PRIMARY KEY,
  tenant_id TEXT REFERENCES tenants(id),
  key_purpose TEXT NOT NULL CHECK (key_purpose IN ('pades-signing', 'pqc-evidence-signing', 'local-ca')),
  algorithm TEXT NOT NULL,
  public_key_b64 TEXT NOT NULL,
  public_key_fingerprint TEXT NOT NULL,
  certificate_pem TEXT,
  key_version INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  retired_at TEXT,
  UNIQUE (id, key_version)
);

CREATE TABLE IF NOT EXISTS audit_events (
  sequence INTEGER NOT NULL UNIQUE,
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  schema_version INTEGER NOT NULL,
  actor_id TEXT,
  actor_role TEXT NOT NULL,
  auth_method TEXT NOT NULL DEFAULT 'none',
  event_type TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  document_version INTEGER,
  document_sha256 TEXT,
  intent_event_id TEXT,
  time_source TEXT NOT NULL DEFAULT 'server-utc',
  event_cbor BLOB NOT NULL,
  previous_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_obj ON audit_events(tenant_id, object_type, object_id, sequence);

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
  SELECT RAISE(ABORT, 'audit_events is append-only: DELETE forbidden');
END;

CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  from_sequence INTEGER NOT NULL,
  to_sequence INTEGER NOT NULL,
  root_hash TEXT NOT NULL,
  pqc_key_id TEXT NOT NULL,
  pqc_key_version INTEGER NOT NULL,
  pqc_signature_b64 TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS timestamp_provider_settings (
  provider_id TEXT PRIMARY KEY,
  endpoint TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  admin_consented_at TEXT,
  consent_version TEXT,
  rate_limit_per_second INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO timestamp_provider_settings (
  provider_id, endpoint, enabled, admin_consented_at, consent_version, rate_limit_per_second, created_at, updated_at
) VALUES (
  'freetsa', 'https://freetsa.org/tsr', 0, NULL, NULL, 1, '2026-12-12T00:00:00.000Z', '2026-12-12T00:00:00.000Z'
);

INSERT OR IGNORE INTO timestamp_provider_settings (
  provider_id, endpoint, enabled, admin_consented_at, consent_version, rate_limit_per_second, created_at, updated_at
) VALUES (
  'digicert', 'http://timestamp.digicert.com', 0, NULL, NULL, 2, '2026-12-12T00:00:00.000Z', '2026-12-12T00:00:00.000Z'
);

CREATE TABLE IF NOT EXISTS timestamp_receipts (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  evidence_package_id TEXT REFERENCES evidence_packages(id),
  provider_id TEXT NOT NULL REFERENCES timestamp_provider_settings(provider_id),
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
  updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_pdf_signatures_contract_ver_rev
  ON pdf_signatures(contract_id, document_version, pdf_revision);
