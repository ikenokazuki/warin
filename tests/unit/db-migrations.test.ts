import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { applyMigrations } from "../../src/db/database.ts";

describe("database schema", () => {
  test("fresh database applies the initial schema, the Bitcoin anchor table and drops the TOTP tables", () => {
    const db = new Database(":memory:");
    db.exec("PRAGMA foreign_keys = ON;");
    expect(applyMigrations(db)).toEqual(["001_initial.sql", "002_bitcoin_anchor.sql", "003_drop_totp.sql", "004_signer_sessions.sql"]);
    const applied = db.query("SELECT version FROM schema_migrations").all() as Array<{ version: string }>;
    expect(applied.map((r) => r.version)).toEqual(["001_initial.sql", "002_bitcoin_anchor.sql", "003_drop_totp.sql", "004_signer_sessions.sql"]);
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

  test("legacy database is refused", () => {
    const db = new Database(":memory:");
    db.exec("CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);");
    db.query("INSERT INTO schema_migrations (version, applied_at) VALUES ('004_passkey_consent_evidence.sql', '2026-12-12')").run();
    expect(() => applyMigrations(db)).toThrow(/LEGACY_DATABASE_UNSUPPORTED/);
    const tenants = db.query("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'tenants'").all();
    expect(tenants).toEqual([]);
  });
});
