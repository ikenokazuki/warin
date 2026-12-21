import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { copyFileSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applyMigrations } from "../../src/db/database.ts";

const MIGRATIONS_DIR = join(import.meta.dir, "../../src/db/migrations");
const NOW = "2026-12-22T00:00:00.000Z";

/** A database migrated up to 010, with one tenant and two users. */
function dbAt010(): { db: Database; finish: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "jp-users-migration-"));
  for (let i = 1; i <= 10; i++) {
    const f = `${String(i).padStart(3, "0")}_`;
    for (const name of readdirSync(MIGRATIONS_DIR) as string[]) {
      if (name.startsWith(f)) copyFileSync(join(MIGRATIONS_DIR, name), join(dir, name));
    }
  }
  const db = new Database(":memory:");
  db.exec("PRAGMA foreign_keys = ON;");
  applyMigrations(db, dir);
  db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t1', 'Org', ?1)").run(NOW);
  for (const u of ["u1", "u2"]) {
    db.query(
      "INSERT INTO users (id, tenant_id, display_name, role, status, created_at, updated_at) VALUES (?1, 't1', 'U', 'owner', 'active', ?2, ?2)"
    ).run(u, NOW);
  }
  return { db, finish: () => rmSync(dir, { recursive: true, force: true }) };
}

function addContract(db: Database, id: string, creator: string) {
  db.query(
    "INSERT INTO contracts (id, tenant_id, title, counterparty_name, transaction_date, status, current_version, created_by_user_id, created_at, updated_at) VALUES (?1, 't1', 'NDA', 'Corp', '2026-12-12', 'DRAFT', 1, ?2, ?3, ?3)"
  ).run(id, creator, NOW);
}

describe("users-migration (011)", () => {
  test("backfills the assignee of every existing contract with its creator", () => {
    const { db, finish } = dbAt010();
    try {
      addContract(db, "c1", "u1");
      addContract(db, "c2", "u2");
      expect(applyMigrations(db)).toEqual(["011_users_and_viewers.sql"]);
      const rows = db.query("SELECT id, assignee_user_id, created_by_user_id FROM contracts ORDER BY id").all() as Array<{
        id: string; assignee_user_id: string; created_by_user_id: string;
      }>;
      expect(rows.map((r) => r.assignee_user_id)).toEqual(["u1", "u2"]);
      expect(rows.every((r) => r.assignee_user_id === r.created_by_user_id)).toBe(true);
    } finally {
      finish();
    }
  });

  test("keeps every mail delivery row when the kind check is widened", () => {
    const { db, finish } = dbAt010();
    try {
      addContract(db, "c1", "u1");
      const ins = db.query(
        "INSERT INTO mail_deliveries (id, tenant_id, contract_id, contract_signer_id, kind, to_address, status, message_id, command, response, created_at, finished_at) VALUES (?1, 't1', ?2, ?3, ?4, 'a@example.jp', 'sent', 'm', 'cmd', 'resp', ?5, ?5)"
      );
      ins.run("d1", "c1", "s1", "invite", NOW);
      ins.run("d2", "c1", null, "completion", NOW);
      ins.run("d3", null, null, "test", NOW);
      const before = db.query("SELECT * FROM mail_deliveries ORDER BY id").all();
      applyMigrations(db);
      expect(db.query("SELECT * FROM mail_deliveries ORDER BY id").all()).toEqual(before);
      ins.run("d4", null, null, "user_invite", NOW);
      expect(db.query("SELECT COUNT(*) AS n FROM mail_deliveries WHERE kind = 'user_invite'").get()).toEqual({ n: 1 });
      expect(() => ins.run("d5", null, null, "bogus", NOW)).toThrow();
      const idx = (db.query("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'mail_deliveries'").all() as Array<{ name: string }>).map((r) => r.name);
      expect(idx).toEqual(expect.arrayContaining(["idx_mail_deliveries_signer", "idx_mail_deliveries_contract"]));
    } finally {
      finish();
    }
  });

  test("refuses an unknown invite role and a duplicate viewer", () => {
    const { db, finish } = dbAt010();
    try {
      addContract(db, "c1", "u1");
      applyMigrations(db);
      const invite = (role: string) =>
        db.query(
          "INSERT INTO user_invites (id, tenant_id, email_normalized, display_name, role, new_user_id, token_hash, expires_at, created_by_user_id, created_at) VALUES (?1, 't1', 'a@example.jp', 'A', ?2, 'n1', ?1, ?3, 'u1', ?3)"
        ).run(role + "-id", role, NOW);
      expect(() => invite("guest")).toThrow();
      invite("operator");
      const viewer = (id: string) =>
        db.query(
          "INSERT INTO contract_viewers (id, tenant_id, contract_id, email_normalized, added_by_user_id, created_at) VALUES (?1, 't1', 'c1', 'v@example.jp', 'u1', ?2)"
        ).run(id, NOW);
      viewer("v1");
      expect(() => viewer("v2")).toThrow();
    } finally {
      finish();
    }
  });
});
