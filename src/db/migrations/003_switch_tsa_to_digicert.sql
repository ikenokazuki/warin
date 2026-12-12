-- Switch default external RFC 3161 TSA provider from retired FreeTSA to DigiCert

INSERT OR IGNORE INTO timestamp_provider_settings (
  provider_id, endpoint, enabled, admin_consented_at, consent_version, rate_limit_per_second, created_at, updated_at
) VALUES (
  'digicert', 'http://timestamp.digicert.com', 0, NULL, NULL, 2, '2026-12-12T00:00:00.000Z', '2026-12-12T00:00:00.000Z'
);

UPDATE timestamp_provider_settings
SET enabled = 1,
    admin_consented_at = (SELECT admin_consented_at FROM timestamp_provider_settings WHERE provider_id = 'freetsa'),
    consent_version = (SELECT consent_version FROM timestamp_provider_settings WHERE provider_id = 'freetsa'),
    updated_at = datetime('now')
WHERE provider_id = 'digicert'
  AND EXISTS (
    SELECT 1 FROM timestamp_provider_settings
    WHERE provider_id = 'freetsa' AND enabled = 1 AND admin_consented_at IS NOT NULL
  );

UPDATE timestamp_provider_settings
SET enabled = 0,
    updated_at = datetime('now')
WHERE provider_id = 'freetsa';
