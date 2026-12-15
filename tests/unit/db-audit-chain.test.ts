import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Database } from "bun:sqlite";
import { createOnlineDatabaseBackup, openDatabase } from "../../src/db/database.ts";
import {
  appendAuditEvent,
  GENESIS_AUDIT_HASH,
  verifyAuditChain,
  verifyAuditChainWithRedactions,
  type RedactedAuditRange,
  type StoredAuditEvent,
} from "../../src/evidence/audit-chain.ts";

describe("Phase A Unit: SQLite Migrations, Append-Only Audit Chain, and Online Backup", () => {
  test("Migrations, WAL/FK pragmas, append-only triggers, tamper detection, and VACUUM INTO backup", () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-contract-db-"));
    const dbPath = join(dir, "app.sqlite");
    const backupPath = join(dir, "backup.sqlite");

    try {
      const db = openDatabase(dbPath);

      const wal = db.query("PRAGMA journal_mode;").get() as { journal_mode: string };
      expect(wal.journal_mode).toBe("wal");
      const fk = db.query("PRAGMA foreign_keys;").get() as { foreign_keys: number };
      expect(fk.foreign_keys).toBe(1);

      // The one TSA row is seeded as DigiCert, disabled (admin consent required)
      const tsa = db.query("SELECT enabled, endpoint FROM tsa_settings WHERE id = 1").get() as { enabled: number; endpoint: string };
      expect(tsa.enabled).toBe(0);
      expect(tsa.endpoint).toBe("http://timestamp.digicert.com");

      // Create tenant & audit events
      db.query("INSERT INTO tenants (id, name, created_at) VALUES (?1, ?2, ?3)").run(
        "tenant-1",
        "Test Org",
        new Date().toISOString()
      );

      appendAuditEvent(db, {
        tenantId: "tenant-1",
        actorId: "user-1",
        actorRole: "owner",
        eventType: "TENANT_INITIALIZED",
        objectType: "tenant",
        objectId: "tenant-1",
      });
      appendAuditEvent(db, {
        tenantId: "tenant-1",
        actorId: "user-1",
        actorRole: "owner",
        eventType: "CONTRACT_CREATED",
        objectType: "contract",
        objectId: "contract-1",
        documentVersion: 1,
      });
      appendAuditEvent(db, {
        tenantId: "tenant-1",
        actorId: "user-1",
        actorRole: "owner",
        eventType: "DOCUMENT_FROZEN",
        objectType: "contract",
        objectId: "contract-1",
        documentVersion: 1,
        documentSha256: "a".repeat(64),
      });

      // SQLite triggers forbid UPDATE and DELETE on audit_events
      expect(() =>
        db.query("UPDATE audit_events SET event_type = 'TAMPERED' WHERE sequence = 1").run()
      ).toThrow(/append-only/);
      expect(() => db.query("DELETE FROM audit_events WHERE sequence = 2").run()).toThrow(
        /append-only/
      );

      const events = db
        .query("SELECT * FROM audit_events ORDER BY sequence ASC")
        .all() as StoredAuditEvent[];
      expect(events.length).toBe(3);

      const verified = verifyAuditChain(events);
      expect(verified.valid).toBe(true);
      expect(verified.checkedCount).toBe(3);

      // Negative 1: deletion (gap in sequence) detected
      const missingMid = [events[0]!, events[2]!];
      expect(verifyAuditChain(missingMid).valid).toBe(false);

      // Negative 2: reordering detected
      const reordered = [events[0]!, events[2]!, events[1]!];
      expect(verifyAuditChain(reordered).valid).toBe(false);

      // Negative 3: content modification detected
      const tamperedCbor = new Uint8Array(events[1]!.event_cbor);
      tamperedCbor[tamperedCbor.length - 1] = (tamperedCbor[tamperedCbor.length - 1] ?? 0) ^ 0x01;
      const modified = [
        events[0]!,
        { ...events[1]!, event_cbor: tamperedCbor },
        events[2]!,
      ];
      expect(verifyAuditChain(modified).valid).toBe(false);

      // Online backup & verification
      createOnlineDatabaseBackup(db, backupPath);
      const restored = new Database(backupPath, { readonly: true });
      const restoredEvents = restored
        .query("SELECT * FROM audit_events ORDER BY sequence ASC")
        .all() as StoredAuditEvent[];
      expect(verifyAuditChain(restoredEvents).valid).toBe(true);
      restored.close();
      db.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("verifies a chain with redacted ranges", () => {
    const db = openDatabase(":memory:");
    db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t', 'T', ?1)").run(new Date().toISOString());
    for (let i = 0; i < 7; i++) {
      appendAuditEvent(db, { tenantId: "t", actorId: null, actorRole: "owner", eventType: "CONTRACT_CREATED", objectType: "contract", objectId: `c${i}` });
    }
    const evs = db.query("SELECT * FROM audit_events ORDER BY sequence").all() as StoredAuditEvent[];
    const range = (a: number, b: number): RedactedAuditRange => ({
      redacted_range: true,
      first_sequence: a,
      last_sequence: b,
      previous_hash: evs[a - 1]!.previous_hash,
      last_event_hash: evs[b - 1]!.event_hash,
    });
    // A range first (from the genesis hash), full records in a row, a range in the middle, a range last.
    const lines = [range(1, 2), evs[2]!, evs[3]!, range(5, 5), evs[5]!, range(7, 7)];
    expect(lines[0]).toMatchObject({ previous_hash: GENESIS_AUDIT_HASH });
    const r = verifyAuditChainWithRedactions(lines);
    expect(r.valid).toBe(true);
    expect(r.checkedCount).toBe(7);
    expect(r.disclosedCount).toBe(3);
    expect(r.redactedCount).toBe(4);
    expect(r.rootHash).toBe(verifyAuditChain(evs).rootHash);
    expect(verifyAuditChainWithRedactions([range(1, 7)]).valid).toBe(true);

    const flip = (h: string) => (h[0] === "a" ? "b" : "a") + h.slice(1);
    const tampered = (i: number, patch: Partial<RedactedAuditRange>) =>
      verifyAuditChainWithRedactions(lines.map((l, j) => (j === i ? { ...(l as RedactedAuditRange), ...patch } : l)));
    expect(tampered(3, { previous_hash: flip(evs[3]!.event_hash) }).error).toBe("PREVIOUS_HASH_MISMATCH at sequence=5");
    expect(tampered(0, { last_event_hash: flip(evs[1]!.event_hash) }).error).toBe("PREVIOUS_HASH_MISMATCH at sequence=3");
    expect(tampered(5, { last_event_hash: flip(evs[6]!.event_hash) }).rootHash).not.toBe(r.rootHash);
    expect(tampered(3, { first_sequence: 4 }).error).toBe("SEQUENCE_GAP_OR_REORDER at expected=5, got=4");
    expect(tampered(0, { last_sequence: 1 }).error).toBe("SEQUENCE_GAP_OR_REORDER at expected=2, got=3");
    expect(tampered(0, { last_sequence: 0 }).error).toBe("REDACTED_RANGE_MALFORMED at sequence=1");
    expect(tampered(0, { last_event_hash: "x".repeat(64) }).error).toBe("REDACTED_EVENT_HASH_MALFORMED at sequence=2");
  });

  test("refuses more ranges than one per gap between full records plus the chain points", () => {
    const db = openDatabase(":memory:");
    db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t', 'T', ?1)").run(new Date().toISOString());
    for (let i = 0; i < 6; i++) {
      appendAuditEvent(db, { tenantId: "t", actorId: null, actorRole: "owner", eventType: "USER_LOGIN", objectType: "session", objectId: `s${i}` });
    }
    const evs = db.query("SELECT * FROM audit_events ORDER BY sequence").all() as StoredAuditEvent[];
    const one = (e: StoredAuditEvent): RedactedAuditRange => ({
      redacted_range: true,
      first_sequence: e.sequence,
      last_sequence: e.sequence,
      previous_hash: e.previous_hash,
      last_event_hash: e.event_hash,
    });
    // 1 full record: 2 gaps, plus 2 splits at chain points.
    const allowed = [one(evs[0]!), one(evs[1]!), one(evs[2]!), one(evs[3]!), evs[4]!, one(evs[5]!)];
    expect(verifyAuditChainWithRedactions(allowed.slice(0, 5)).valid).toBe(true);
    expect(verifyAuditChainWithRedactions(allowed).error).toBe("TOO_MANY_REDACTED_RANGES: 5 ranges for 1 full records");
  });
});
