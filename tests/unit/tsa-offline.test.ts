import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { openDatabase } from "../../src/db/database.ts";
import {
  buildSaltedCoreCommitment,
  requestAndRecordTimestamp,
  type TimestampProvider,
} from "../../src/evidence/tsa.ts";

describe("Phase B1 Unit: TSA Consent Gate & Non-Blocking Failure Queue", () => {
  test("TSA does not send without admin consent, and records failed status without throwing on HTTP 500", async () => {
    const db = openDatabase(":memory:");
    const nowIso = new Date().toISOString();
    db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t1', 'Org', ?1)").run(nowIso);
    db.query(
      "INSERT INTO users (id, tenant_id, display_name, role, status, created_at, updated_at) VALUES ('u1', 't1', 'Owner', 'owner', 'active', ?1, ?1)"
    ).run(nowIso);
    db.query(
      "INSERT INTO contracts (id, tenant_id, title, counterparty_name, transaction_date, status, current_version, created_by_user_id, created_at, updated_at) VALUES ('c1', 't1', 'NDA', 'Corp', '2026-12-12', 'SIGNED', 1, 'u1', ?1, ?1)"
    ).run(nowIso);

    const commitment = buildSaltedCoreCommitment({
      contractId: "c1",
      documentVersion: 1,
      finalPdfSha256: "a".repeat(64),
      padesSignaturesSha256: ["b".repeat(64)],
      stageAttestationHashes: ["c".repeat(64)],
      auditChainRoot: "d".repeat(64),
    });

    let calls = 0;
    const failingProvider: TimestampProvider = {
      providerId: "digicert",
      async submit() {
        calls++;
        throw new Error("TSA_HTTP_500");
      },
    };

    // 1. Without consent -> skipped completely (0 outbound calls)
    const skipped = await requestAndRecordTimestamp(db, {
      contractId: "c1",
      commitment,
      provider: failingProvider,
    });
    expect(skipped).toBeNull();
    expect(calls).toBe(0);

    // 2. Grant admin consent -> submits, catches HTTP 500, stores failed + next_retry_at without throwing
    db.query(
      "UPDATE timestamp_provider_settings SET enabled = 1, admin_consented_at = ?1, consent_version = 'v1' WHERE provider_id = 'digicert'"
    ).run(nowIso);

    const receipt = await requestAndRecordTimestamp(db, {
      contractId: "c1",
      commitment,
      provider: failingProvider,
    });
    expect(calls).toBe(1);
    expect(receipt).not.toBeNull();
    expect(receipt!.status).toBe("failed");
    expect(receipt!.failure_code).toBe("TSA_HTTP_500");
    expect(receipt!.next_retry_at).not.toBeNull();
    expect(crypto.createHash("sha256").update(commitment.preimageBytes).digest("hex")).toBe(
      receipt!.message_imprint
    );
    db.close();
  });
});
