import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applyMigrations } from "../../src/db/database.ts";

const MIGRATIONS_DIR = join(import.meta.dir, "../../src/db/migrations");

describe("database schema", () => {
  test("fresh database applies the initial schema, the Bitcoin anchor table and drops the TOTP tables", () => {
    const db = new Database(":memory:");
    db.exec("PRAGMA foreign_keys = ON;");
    const all = ["001_initial.sql", "002_bitcoin_anchor.sql", "003_drop_totp.sql", "004_signer_sessions.sql", "005_tsa_settings.sql", "006_long_term_timestamps.sql", "007_pdf_timestamp_versions.sql", "008_tsa_custom_roots.sql", "009_email_confirmation.sql", "010_mail_sending.sql", "011_users_and_viewers.sql"];
    expect(applyMigrations(db)).toEqual(all);
    const applied = db.query("SELECT version FROM schema_migrations").all() as Array<{ version: string }>;
    expect(applied.map((r) => r.version)).toEqual(all);
    const totpTables = db.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'totp%'").all();
    expect(totpTables).toEqual([]);

    const cols = (table: string) =>
      (db.query(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>).map((c) => c.name);
    expect(cols("webauthn_credentials")).toContain("mldsa65_public_key");
    expect(cols("signature_intents")).toContain("mldsa65_signature");
    expect(cols("contract_documents")).toEqual(
      expect.arrayContaining(["final_pdf_sha256", "final_storage_key", "final_wrapped_dek_json"])
    );

    db.query(
      `INSERT INTO webauthn_challenges (id, challenge, challenge_hash, flow_type, expected_rp_id, expected_origin, expires_at, created_at)
       VALUES ('c1', 'ch', 'h', 'enroll_pq', 'localhost', 'http://localhost', '2099-01-01', '2026-01-01')`
    ).run();
    expect(applyMigrations(db)).toEqual([]);
  });

  test("005 seeds one disabled DigiCert TSA row and keeps receipts made before it", () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-migrations-"));
    try {
      for (const f of ["001_initial.sql", "002_bitcoin_anchor.sql", "003_drop_totp.sql", "004_signer_sessions.sql"]) {
        copyFileSync(join(MIGRATIONS_DIR, f), join(dir, f));
      }
      const db = new Database(":memory:");
      db.exec("PRAGMA foreign_keys = ON;");
      applyMigrations(db, dir);
      const now = "2026-12-15T00:00:00.000Z";
      db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t1', 'Org', ?1)").run(now);
      db.query(
        "INSERT INTO users (id, tenant_id, display_name, role, status, created_at, updated_at) VALUES ('u1', 't1', 'Owner', 'owner', 'active', ?1, ?1)"
      ).run(now);
      db.query(
        "INSERT INTO contracts (id, tenant_id, title, counterparty_name, transaction_date, status, current_version, created_by_user_id, created_at, updated_at) VALUES ('c1', 't1', 'NDA', 'Corp', '2026-12-12', 'SIGNED', 1, 'u1', ?1, ?1)"
      ).run(now);
      db.query(
        `INSERT INTO timestamp_receipts (id, contract_id, provider_id, provider_endpoint, commitment_version, commitment_salt,
           message_imprint_algorithm, message_imprint, request_blob, status, validation_result, created_at, updated_at)
         VALUES ('r1', 'c1', 'digicert', 'http://timestamp.digicert.com', 2, x'00', 'SHA-256', 'ab', x'01', 'failed', 'indeterminate', ?1, ?1)`
      ).run(now);

      expect(applyMigrations(db)).toEqual(["005_tsa_settings.sql", "006_long_term_timestamps.sql", "007_pdf_timestamp_versions.sql", "008_tsa_custom_roots.sql", "009_email_confirmation.sql", "010_mail_sending.sql", "011_users_and_viewers.sql"]);
      expect(db.query("SELECT * FROM tsa_settings").all()).toEqual([
        {
          id: 1,
          kind: "digicert",
          accredited_service_id: null,
          display_name: "DigiCert",
          endpoint: "http://timestamp.digicert.com",
          auth_method: "none",
          trusted_root_pem: null,
          enabled: 0,
          admin_consented_at: null,
          consent_version: null,
          updated_at: expect.any(String),
        },
      ]);
      expect(db.query("SELECT id, provider_id, tsa_kind, accredited_service_name FROM timestamp_receipts").all()).toEqual([
        { id: "r1", provider_id: "digicert", tsa_kind: null, accredited_service_name: null },
      ]);
      expect(db.query("SELECT provider_id FROM timestamp_provider_settings").all()).toEqual([{ provider_id: "opentimestamps" }]);
      expect(db.query("PRAGMA foreign_key_check").all()).toEqual([]);
      expect(() => db.query("INSERT INTO tsa_settings (id, kind, display_name, endpoint, auth_method, updated_at) VALUES (2, 'digicert', 'x', 'x', 'none', 'x')").run()).toThrow();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("008 keeps the custom root saved before it, records each new one once, and never changes or drops one", () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-migrations-"));
    try {
      for (const f of ["001_initial.sql", "002_bitcoin_anchor.sql", "003_drop_totp.sql", "004_signer_sessions.sql", "005_tsa_settings.sql", "006_long_term_timestamps.sql", "007_pdf_timestamp_versions.sql"]) {
        copyFileSync(join(MIGRATIONS_DIR, f), join(dir, f));
      }
      const db = new Database(":memory:");
      applyMigrations(db, dir);
      db.query("UPDATE tsa_settings SET kind = 'custom', trusted_root_pem = 'ROOT-A', updated_at = '2026-12-01' WHERE id = 1").run();

      expect(applyMigrations(db)).toEqual(["008_tsa_custom_roots.sql", "009_email_confirmation.sql", "010_mail_sending.sql", "011_users_and_viewers.sql"]);
      const set = (pem: string | null) => db.query("UPDATE tsa_settings SET trusted_root_pem = ?1, updated_at = '2026-12-02' WHERE id = 1").run(pem);
      for (const pem of [null, "ROOT-B", "ROOT-A", "ROOT-B"]) set(pem);
      expect(db.query("SELECT pem, registered_at FROM tsa_custom_roots ORDER BY id").all()).toEqual([
        { pem: "ROOT-A", registered_at: "2026-12-01" },
        { pem: "ROOT-B", registered_at: "2026-12-02" },
      ]);
      expect(() => db.query("UPDATE tsa_custom_roots SET pem = 'X'").run()).toThrow(/append-only/);
      expect(() => db.query("DELETE FROM tsa_custom_roots").run()).toThrow(/append-only/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("legacy database is refused", () => {
    const db = new Database(":memory:");
    db.exec("CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);");
    db.query("INSERT INTO schema_migrations (version, applied_at) VALUES ('004_passkey_consent_evidence.sql', '2026-12-12')").run();
    expect(() => applyMigrations(db)).toThrow(/LEGACY_DATABASE_UNSUPPORTED/);
    const tenants = db.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'tenants'").all();
    expect(tenants).toEqual([]);
  });
});
