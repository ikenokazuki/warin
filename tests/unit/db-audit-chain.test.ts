import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Database } from "bun:sqlite";
import { createOnlineDatabaseBackup, openDatabase } from "../../src/db/database.ts";
import {
  appendAuditEvent,
  verifyAuditChain,
  verifyAuditChainWithRedactions,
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

      // Default DigiCert TSA provider row is seeded disabled (admin consent required), and FreeTSA is disabled
      const tsa = db
        .query("SELECT enabled, endpoint FROM timestamp_provider_settings WHERE provider_id = 'digicert'")
        .get() as { enabled: number; endpoint: string };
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

  test("verifies a chain with redacted records", () => {
    const db = openDatabase(":memory:");
    db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t', 'T', ?1)").run(new Date().toISOString());
    for (let i = 0; i < 5; i++) {
      appendAuditEvent(db, { tenantId: "t", actorId: null, actorRole: "owner", eventType: "CONTRACT_CREATED", objectType: "contract", objectId: `c${i}` });
    }
    const evs = db.query("SELECT * FROM audit_events ORDER BY sequence").all() as StoredAuditEvent[];
    const red = (e: StoredAuditEvent) => ({ sequence: e.sequence, previous_hash: e.previous_hash, event_hash: e.event_hash, redacted: true as const });
    const mixed = [evs[0]!, red(evs[1]!), evs[2]!, red(evs[3]!), evs[4]!];
    const r = verifyAuditChainWithRedactions(mixed);
    expect(r.valid).toBe(true);
    expect(r.disclosedCount).toBe(3);
    expect(r.redactedCount).toBe(2);
    expect(r.rootHash).toBe(verifyAuditChain(evs).rootHash);

    const bad = [...mixed];
    const h = evs[1]!.event_hash;
    bad[1] = { ...red(evs[1]!), event_hash: (h[0] === "a" ? "b" : "a") + h.slice(1) };
    const rb = verifyAuditChainWithRedactions(bad);
    expect(rb.valid).toBe(false);
    expect(rb.error).toBe("PREVIOUS_HASH_MISMATCH at sequence=3");
  });
});
