import { Database } from "bun:sqlite";
import { mkdirSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

const DEFAULT_MIGRATIONS_DIR = join(import.meta.dir, "migrations");

/**
 * Opens SQLite database with WAL, foreign keys, FULL synchronous, and busy_timeout,
 * then applies pending SQL migrations inside transactions.
 */
export function openDatabase(
  dbPath: string,
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR
): Database {
  if (dbPath !== ":memory:") {
    mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
  }
  const db = new Database(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA synchronous = FULL;");
  db.exec("PRAGMA busy_timeout = 5000;");

  applyMigrations(db, migrationsDir);
  return db;
}

export function applyMigrations(
  db: Database,
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR
): string[] {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  const files = readdirSync(migrationsDir)
    .filter((f) => f.endsWith(".sql"))
    .sort();

  const applied = new Set<string>(
    (db.query("SELECT version FROM schema_migrations").all() as Array<{ version: string }>).map(
      (r) => r.version
    )
  );

  const newlyApplied: string[] = [];
  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = readFileSync(join(migrationsDir, file), "utf8");
    const runMigration = db.transaction(() => {
      db.exec(sql);
      db.query("INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)").run(
        file,
        new Date().toISOString()
      );
    });
    runMigration();
    newlyApplied.push(file);
  }
  return newlyApplied;
}

/**
 * Creates a consistent online SQLite backup via VACUUM INTO and verifies integrity_check=ok
 * using a separate read-only connection.
 */
export function createOnlineDatabaseBackup(db: Database, destinationPath: string): void {
  mkdirSync(dirname(destinationPath), { recursive: true, mode: 0o700 });
  // Escape single quotes in SQL path literal
  const escaped = destinationPath.replace(/'/g, "''");
  db.exec(`VACUUM INTO '${escaped}';`);

  const verifyDb = new Database(destinationPath, { readonly: true });
  try {
    const check = verifyDb.query("PRAGMA integrity_check;").get() as {
      integrity_check: string;
    } | null;
    if (!check || check.integrity_check !== "ok") {
      throw new Error(`Backup integrity_check failed: ${check?.integrity_check ?? "null"}`);
    }
  } finally {
    verifyDb.close();
  }
}
