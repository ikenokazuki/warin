-- Every root ever registered for a custom TSA, so that what an earlier one sealed still verifies in the app after the
-- TSA kind changes or the root is replaced (tsa_settings keeps only the current one). Append-only.
CREATE TABLE tsa_custom_roots (
  id INTEGER PRIMARY KEY,
  pem TEXT NOT NULL UNIQUE,
  registered_at TEXT NOT NULL
);

INSERT INTO tsa_custom_roots (pem, registered_at)
SELECT trusted_root_pem, updated_at FROM tsa_settings WHERE trusted_root_pem IS NOT NULL;

CREATE TRIGGER trg_tsa_custom_roots_record
AFTER UPDATE OF trusted_root_pem ON tsa_settings
WHEN NEW.trusted_root_pem IS NOT NULL
BEGIN
  INSERT OR IGNORE INTO tsa_custom_roots (pem, registered_at) VALUES (NEW.trusted_root_pem, NEW.updated_at);
END;

CREATE TRIGGER trg_tsa_custom_roots_no_update
BEFORE UPDATE ON tsa_custom_roots
BEGIN
  SELECT RAISE(ABORT, 'tsa_custom_roots is append-only: UPDATE forbidden');
END;

CREATE TRIGGER trg_tsa_custom_roots_no_delete
BEFORE DELETE ON tsa_custom_roots
BEGIN
  SELECT RAISE(ABORT, 'tsa_custom_roots is append-only: DELETE forbidden');
END;
