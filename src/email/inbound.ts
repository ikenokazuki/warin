import type { Database } from "bun:sqlite";
import { uuidv7 } from "../crypto/hashing.ts";
import { appendAuditEvent } from "../evidence/audit-chain.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";
import { checkConfirmationMail, type ConfirmationErrorCode, type DkimKeyResolver } from "./confirmation-mail.ts";
import {
  findLiveRequestByAddress,
  getEmailConfirmSettings,
  recordAdminTestResult,
  recordAttemptError,
  recordConfirmation,
} from "./store.ts";

export interface InboundMailDeps {
  db: Database;
  blobStore: EncryptedBlobStore;
  resolveTxt: DkimKeyResolver;
  now?: () => Date;
}

export type InboundOutcome =
  | { kind: "unknown_recipient" }
  | { kind: "processed"; requestId: string; result: "confirmed" | "test_passed" | ConfirmationErrorCode };

/** A signer's request counts only while the feature is on; the admin test must work before it is turned on. */
function liveRequest(db: Database, address: string, now: Date) {
  const req = findLiveRequestByAddress(db, address, now);
  return req && (req.purpose === "admin_test" || getEmailConfirmSettings(db).enabled) ? req : null;
}

export function isLiveConfirmationAddress(db: Database, address: string, now: Date): boolean {
  return liveRequest(db, address, now) !== null;
}

/** The one place every received confirmation mail goes through, whichever entrance it came in by. */
export async function receiveInboundMail(
  deps: InboundMailDeps,
  input: { envelopeTo: string; raw: Uint8Array; entrance: "smtp" | "https" },
): Promise<InboundOutcome> {
  const now = (deps.now ?? (() => new Date()))();
  const { db } = deps;
  const req = liveRequest(db, input.envelopeTo, now);
  if (!req) return { kind: "unknown_recipient" };

  const res = await checkConfirmationMail(input.raw, {
    expectedFrom: req.purpose === "signer" ? req.emailNormalized : null,
    number: req.confirmationNumber,
    resolveKey: deps.resolveTxt,
    now,
  });
  if (!res.ok) {
    recordAttemptError(db, req.id, res.code, now);
    return { kind: "processed", requestId: req.id, result: res.code };
  }

  if (req.purpose === "admin_test") {
    recordAdminTestResult(
      db,
      req.id,
      { from: res.from, nameClass: res.nameClass, dkimDomain: res.dkimDomain, entrance: input.entrance, receivedAt: now.toISOString() },
      now,
    );
    return { kind: "processed", requestId: req.id, result: "test_passed" };
  }

  const id = uuidv7();
  const ctx = { tenantId: req.tenantId, objectId: id, contentType: "message/rfc822" };
  const raw = deps.blobStore.putBlob(input.raw, { ...ctx, version: 1 });
  const minimized = deps.blobStore.putBlob(res.minimized, { ...ctx, version: 2 });
  const contractId = (db.query("SELECT contract_id FROM contract_signers WHERE id = ?").get(req.contractSignerId) as { contract_id: string }).contract_id;
  db.transaction(() => {
    recordConfirmation(db, {
      id,
      tenantId: req.tenantId,
      emailNormalized: req.emailNormalized!,
      signerKeyFingerprint: req.signerKeyFingerprint!,
      requestId: req.id,
      nameClass: res.nameClass,
      dkimDomain: res.dkimDomain,
      dkimSelector: res.dkimSelector,
      dkimKeyRecord: res.keyRecord,
      rawBlobJson: JSON.stringify(raw),
      minimizedBlobJson: JSON.stringify(minimized),
      minimizedSha256: minimized.sha256,
      entrance: input.entrance,
      receivedAt: now.toISOString(),
    });
    appendAuditEvent(db, {
      tenantId: req.tenantId,
      actorId: null,
      actorRole: "system",
      eventType: "EMAIL_CONFIRMATION_CONFIRMED",
      objectType: "contract",
      objectId: contractId,
      metadata: {
        signerId: req.contractSignerId,
        signerKeyFingerprint: req.signerKeyFingerprint,
        nameClass: res.nameClass,
        dkimDomain: res.dkimDomain,
        entrance: input.entrance,
      },
    });
  })();
  return { kind: "processed", requestId: req.id, result: "confirmed" };
}
