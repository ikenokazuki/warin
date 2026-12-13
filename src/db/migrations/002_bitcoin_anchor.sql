-- Optional Bitcoin anchoring of sealed evidence packages (OpenTimestamps), v0.4.0.
-- One row per evidence package; only the ZIP's SHA-256 ever leaves the server.

CREATE TABLE IF NOT EXISTS bitcoin_anchors (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  contract_id TEXT NOT NULL REFERENCES contracts(id),
  evidence_package_id TEXT NOT NULL UNIQUE REFERENCES evidence_packages(id),
  zip_sha256 TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('queued', 'pending', 'anchored', 'verified', 'conflict', 'mismatch', 'unverifiable', 'failed')),
  proof_ots BLOB,
  lowest_height INTEGER,
  matched_height INTEGER,
  block_hash TEXT,
  block_time TEXT,
  txid TEXT,
  op_return_hex TEXT,
  checked_with_json TEXT,
  check_result_json TEXT,
  failure_code TEXT,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT,
  submit_deadline_at TEXT NOT NULL,
  poll_deadline_at TEXT NOT NULL,
  check_deadline_at TEXT,
  checked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bitcoin_anchors_due ON bitcoin_anchors(status, next_attempt_at);

INSERT OR IGNORE INTO timestamp_provider_settings (
  provider_id, endpoint, enabled, admin_consented_at, consent_version, rate_limit_per_second, created_at, updated_at
) VALUES (
  'opentimestamps', 'https://alice.btc.calendar.opentimestamps.org', 0, NULL, NULL, 1, '2026-12-14T00:00:00.000Z', '2026-12-14T00:00:00.000Z'
);
