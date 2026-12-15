import type { Database } from "bun:sqlite";
import { loadAppConfig } from "./config/env.ts";
import { openDatabase } from "./db/database.ts";
import { appendAuditEvent } from "./evidence/audit-chain.ts";

/**
 * For an administrator who lost every passkey: revokes the organization users' passkeys and sessions (signers'
 * passkeys stay). Setup then becomes resumable (setupStage), so the next start prints a setup token.
 * Run by the operator inside the container; only the operator can also read that token in the log.
 */
export function resetOwnerPasskeys(db: Database, now = new Date()): { passkeys: number; sessions: number } {
  const nowIso = now.toISOString();
  // IMMEDIATE: the running server may write at the same time; take the write lock before reading the audit chain.
  return db
    .transaction(() => {
      const tenant = db.query("SELECT id FROM tenants LIMIT 1").get() as { id: string } | null;
      if (!tenant) throw new Error("SETUP_NOT_STARTED: まだ初期設定が行われていません。");
      const passkeys = db
        .query(
          "UPDATE webauthn_credentials SET revoked_at = ?1 WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE tenant_id = ?2)"
        )
        .run(nowIso, tenant.id).changes;
      const sessions = db
        .query("UPDATE sessions SET revoked_at = ?1 WHERE revoked_at IS NULL AND tenant_id = ?2")
        .run(nowIso, tenant.id).changes;
      appendAuditEvent(db, {
        tenantId: tenant.id,
        actorId: null,
        actorRole: "system",
        eventType: "USER_PASSKEYS_RESET",
        objectType: "tenant",
        objectId: tenant.id,
        metadata: { passkeys, sessions },
      });
      return { passkeys, sessions };
    })
    .immediate();
}

if (import.meta.main) {
  const db = openDatabase(loadAppConfig().dbPath);
  try {
    const { passkeys, sessions } = resetOwnerPasskeys(db);
    console.log(
      `管理者のパスキー ${passkeys} 件とログイン中のセッション ${sessions} 件を無効にしました。\n` +
        "コンテナを再起動すると、起動ログに初期設定のトークン（「setup token」の行）が出ます。" +
        "サイトの初期設定の画面でそのトークンを入れ、新しいパスキーを登録してください。"
    );
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  } finally {
    db.close();
  }
}
