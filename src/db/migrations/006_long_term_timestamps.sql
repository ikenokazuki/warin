-- Long-term timestamps (v0.6.0): document timestamps in the final PDF, later final-PDF versions,
-- evidence records beside the sealed ZIP and the renewal job's state.

-- Final-PDF versions after the first; version 0 stays in contract_documents.final_*.
CREATE TABLE final_pdf_versions (
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  document_version INTEGER NOT NULL,
  version_no INTEGER NOT NULL CHECK (version_no >= 1),
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  storage_key TEXT NOT NULL,
  wrapped_dek_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (contract_id, document_version, version_no)
);

-- One row per document timestamp written into a final-PDF version.
CREATE TABLE pdf_timestamps (
  id TEXT PRIMARY KEY,
  contract_id TEXT NOT NULL,
  document_version INTEGER NOT NULL,
  version_no INTEGER NOT NULL,
  gen_time TEXT NOT NULL,
  tsa_kind TEXT NOT NULL,
  tsa_display_name TEXT NOT NULL,
  tsa_cert_not_after TEXT NOT NULL,
  accredited_service_id TEXT,
  accredited_service_name TEXT,
  accredited_list_date TEXT,
  revocation_status TEXT NOT NULL CHECK (revocation_status IN ('included', 'missing')),
  token_blob BLOB NOT NULL,
  created_at TEXT NOT NULL
);

-- The RFC 4998 evidence record kept beside a sealed ZIP.
CREATE TABLE evidence_records (
  contract_id TEXT NOT NULL,
  document_version INTEGER NOT NULL,
  zip_sha256 TEXT NOT NULL,
  record_der BLOB NOT NULL,
  latest_gen_time TEXT NOT NULL,
  latest_cert_not_after TEXT NOT NULL,
  renewal_count INTEGER NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (contract_id, document_version)
);

-- Renewal attempts per contract document version.
CREATE TABLE timestamp_renewals (
  contract_id TEXT NOT NULL,
  document_version INTEGER NOT NULL,
  failure_count INTEGER NOT NULL DEFAULT 0,
  last_attempt_at TEXT,
  last_failure_code TEXT,
  stopped_at TEXT,
  PRIMARY KEY (contract_id, document_version)
);
