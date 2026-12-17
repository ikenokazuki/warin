// The one place that decides who gets which mail. Sign URLs, tokens and mail bodies never reach logs or audit rows.
import type { Database } from "bun:sqlite";
import { issueSignatureInvite } from "../auth/invitations.ts";
import { auditInviteIssued, InviteSubjectError, inviteMessageOf, loadInviteSubject } from "../contracts/invites.ts";
import { getEmailConfirmSettings } from "../email/store.ts";
import { appendAuditEvent } from "../evidence/audit-chain.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";
import { countDeliveriesSince, finishDelivery, startDelivery, type MailKind } from "./deliveries.ts";
import type { MailSenderFactory, SendOutcome } from "./sender.ts";
import { sendConfigOf, sendingEnabled } from "./settings.ts";

const CLOSED = new Set(["SIGNED", "CANCELLED", "SUPERSEDED"]);

export interface MailActor { tenantId: string; userId: string | null; role: string; authMethod?: string }

export class MailSendingDisabledError extends Error {}
export class MailResendLimitError extends Error {}
export class SignerEmailRequiredError extends Error {}
export class ContractNotFoundError extends Error {}
export class ContractNotOpenError extends Error {}
export class SignerAlreadySignedError extends Error {}
export class SignerNotPendingError extends Error {}

export interface MailNotifier {
  sendInvite(i: { contractId: string; contractSignerId: string; actor: MailActor; limit: boolean; now?: Date }): Promise<{ outcome: SendOutcome; expiresAt: string }>;
  inviteUninvited(contractId: string, actor: MailActor): Promise<Array<{ contractSignerId: string; outcome: SendOutcome }>>;
  afterConsent(contractId: string): void;
  contractCompleted(contractId: string): void;
  resendCompletion(contractId: string, actor: MailActor): Promise<SendOutcome[]>;
  idle(): Promise<void>;
}

/** Unsigned signers with an address and no invite row at all, in order. */
export function uninvitedSignerIds(db: Database, contractId: string): string[] {
  return (
    db
      .query(
        `SELECT cs.id FROM contract_signers cs JOIN signer_identities si ON si.id = cs.signer_identity_id
         WHERE cs.contract_id = ?1 AND cs.signer_status NOT IN ('SIGNED', 'DECLINED', 'REVOKED')
           AND si.email_normalized IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM signature_invites i WHERE i.contract_signer_id = cs.id)
         ORDER BY cs.sequence ASC`
      )
      .all(contractId) as Array<{ id: string }>
  ).map((r) => r.id);
}

export function createMailNotifier(d: {
  db: Database;
  blobStore: EncryptedBlobStore;
  dataMwk32: Uint8Array;
  expectedOrigin: string;
  createSender: MailSenderFactory;
  maxMessageBytes?: number;
}): MailNotifier {
  const { db } = d;
  const inflight = new Set<Promise<unknown>>();
  const track = <T>(p: Promise<T>): Promise<T> => {
    inflight.add(p);
    const done = () => inflight.delete(p);
    p.then(done, done);
    return p;
  };

  async function sendInvite(i: Parameters<MailNotifier["sendInvite"]>[0]) {
    const now = i.now ?? new Date();
    if (!sendingEnabled(db)) throw new MailSendingDisabledError();
    const s = loadInviteSubject(db, { tenantId: i.actor.tenantId, contractId: i.contractId, contractSignerId: i.contractSignerId });
    const to = s.signerEmail;
    if (CLOSED.has(s.status)) throw new ContractNotOpenError();
    if (s.signerStatus === "SIGNED") throw new SignerAlreadySignedError();
    if (s.signerStatus === "DECLINED" || s.signerStatus === "REVOKED") throw new SignerNotPendingError();
    if (!to) throw new SignerEmailRequiredError();
    if (i.limit) {
      const since = (ms: number) => new Date(now.getTime() - ms).toISOString();
      const q = { contractSignerId: s.id, kind: "invite" as MailKind };
      if (countDeliveriesSince(db, { ...q, sinceIso: since(60_000) }) >= 1 || countDeliveriesSince(db, { ...q, sinceIso: since(86_400_000) }) >= 10) {
        throw new MailResendLimitError();
      }
    }
    const receiveDomain = getEmailConfirmSettings(db).receiveDomain;
    const cfg = receiveDomain ? sendConfigOf(db, d.dataMwk32, { receiveDomain, fromName: s.tenantName }) : null;
    if (!cfg) throw new MailSendingDisabledError();

    const issued = issueSignatureInvite(db, { contractSignerId: s.id, deliveryChannel: "email", deliveryTarget: to, nowMs: now.getTime() });
    auditInviteIssued(db, i.actor, s, issued, "email");
    const text = inviteMessageOf(s, `${d.expectedOrigin}/sign/${issued.rawToken}`, issued.expiresAt);

    const deliveryId = startDelivery(db, { tenantId: s.tenantId, contractId: s.contractId, contractSignerId: s.id, kind: "invite", to }, now);
    let outcome: SendOutcome;
    try {
      outcome = await d.createSender(cfg)({
        to,
        replyTo: s.creatorEmail,
        subject: `【署名のお願い】${s.title.replace(/[\r\n]+/g, " ")}`,
        text,
        attachments: [],
      });
    } catch (e) {
      outcome = { ok: false, command: null, response: e instanceof Error ? e.message : String(e), retryable: true };
    }
    finishDelivery(db, deliveryId, outcome, new Date());
    appendAuditEvent(db, {
      tenantId: s.tenantId,
      actorId: i.actor.userId,
      actorRole: i.actor.role,
      ...(i.actor.authMethod ? { authMethod: i.actor.authMethod } : {}),
      eventType: outcome.ok ? "MAIL_SENT" : "MAIL_SEND_FAILED",
      objectType: "contract_signer",
      objectId: s.id,
      documentVersion: s.currentVersion,
      documentSha256: s.frozenPdfSha256,
      metadata: outcome.ok
        ? { kind: "invite", contractSignerId: s.id, to, messageId: outcome.messageId }
        : { kind: "invite", contractSignerId: s.id, to, command: outcome.command, response: outcome.response.slice(0, 500) },
    });
    console.error(`[mail] invite contract=${s.contractId} signer=${s.id} ${outcome.ok ? "sent" : "failed"}`);
    return { outcome, expiresAt: issued.expiresAt };
  }

  const inviteUninvited: MailNotifier["inviteUninvited"] = (contractId, actor) =>
    track(
      (async () => {
        if (!sendingEnabled(db)) throw new MailSendingDisabledError();
        const c = db
          .query("SELECT c.status, u.email_normalized AS creator_email FROM contracts c LEFT JOIN users u ON u.id = c.created_by_user_id WHERE c.id = ?1 AND c.tenant_id = ?2")
          .get(contractId, actor.tenantId) as { status: string; creator_email: string | null } | null;
        if (!c) throw new ContractNotFoundError();
        if (c.status === "DRAFT") throw new InviteSubjectError(400, "CONTRACT_NOT_PREPARED", "Prepare/freeze contract before inviting");
        if (CLOSED.has(c.status)) throw new ContractNotOpenError();
        if (!c.creator_email) throw new InviteSubjectError(400, "CREATOR_EMAIL_REQUIRED", "The contract creator must have an email address before inviting");
        const results: Array<{ contractSignerId: string; outcome: SendOutcome }> = [];
        for (const contractSignerId of uninvitedSignerIds(db, contractId)) {
          // Re-check with no await before sendInvite's synchronous part issues the invite: an overlapping run may have invited this signer meanwhile.
          if (!uninvitedSignerIds(db, contractId).includes(contractSignerId)) continue;
          try {
            const { outcome } = await sendInvite({ contractId, contractSignerId, actor, limit: false });
            results.push({ contractSignerId, outcome });
          } catch (e) {
            results.push({ contractSignerId, outcome: { ok: false, command: null, response: e instanceof Error ? e.constructor.name : "ERROR", retryable: false } });
          }
        }
        return results;
      })()
    );

  return {
    sendInvite: (i) => track(sendInvite(i)),
    inviteUninvited,
    afterConsent: (contractId) => {
      try {
        if (!sendingEnabled(db)) return;
        const c = db.query("SELECT tenant_id, status FROM contracts WHERE id = ?1").get(contractId) as { tenant_id: string; status: string } | null;
        if (!c || CLOSED.has(c.status)) return;
        // Same loop as the issuer's bulk button (always limit: false); only the actor differs.
        track(
          inviteUninvited(contractId, { tenantId: c.tenant_id, userId: null, role: "system" }).catch((e) => {
            console.error(`[mail] auto invite contract=${contractId} failed: ${e instanceof Error ? e.constructor.name : "ERROR"}`);
          })
        );
      } catch (e) {
        console.error(`[mail] auto invite contract=${contractId} failed: ${e instanceof Error ? e.constructor.name : "ERROR"}`);
      }
    },
    contractCompleted: () => {},
    resendCompletion: async () => [],
    idle: async () => {
      while (inflight.size > 0) await Promise.allSettled([...inflight]);
    },
  };
}
