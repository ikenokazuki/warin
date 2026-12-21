// The one place that decides who gets which mail. Sign URLs, tokens and mail bodies never reach logs or audit rows.
import type { Database } from "bun:sqlite";
import { issueSignatureInvite } from "../auth/invitations.ts";
import { completionNoticeParts, latestCompletionCertificatePdf, latestFinalPdf } from "../contracts/downloads.ts";
import { auditInviteIssued, InviteSubjectError, inviteMessageOf, loadInviteSubject } from "../contracts/invites.ts";
import { buildCompletionNoticeMessage, buildEvidencePackageMessage, buildUserInviteMessage, buildViewerCompletionNoticeMessage, viewerContactOf, type AttachmentPart } from "../contracts/messages.ts";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { getEmailConfirmSettings } from "../email/store.ts";
import { appendAuditEvent } from "../evidence/audit-chain.ts";
import type { EncryptedBlobStore } from "../storage/encrypted-blob-store.ts";
import { ROLE_LABEL } from "../users/invites.ts";
import { countDeliveriesSince, finishDelivery, hasDelivery, latestDelivery, startDelivery, type MailKind } from "./deliveries.ts";
import type { MailAttachment, MailSenderFactory, OutgoingMail, SendOutcome } from "./sender.ts";
import { attachmentsEnabled, sendConfigOf, sendingEnabled } from "./settings.ts";

const CLOSED = new Set(["SIGNED", "CANCELLED", "SUPERSEDED"]);

export interface MailActor { tenantId: string; userId: string | null; role: string; authMethod?: string }

export class MailSendingDisabledError extends Error {}
export class MailResendLimitError extends Error {}
export class ContractNotCompletedError extends Error {}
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
  resendCompletion(contractId: string, actor: MailActor): Promise<Array<{ to: string; kind: "completion" | "evidence"; outcome: SendOutcome }>>;
  /** The invite's URL goes only into the mail body, never into the delivery row, the audit row or a log line. */
  sendUserInvite(i: { inviteId: string; rawToken: string; actor: MailActor }): Promise<SendOutcome>;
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

/** The resend limit of invite mails: one a minute and ten a day, to one signer or one address. */
function overResendLimit(db: Database, q: { contractSignerId?: string; to?: string; kind: MailKind }, now: Date): boolean {
  const since = (ms: number) => new Date(now.getTime() - ms).toISOString();
  return countDeliveriesSince(db, { ...q, sinceIso: since(60_000) }) >= 1 || countDeliveriesSince(db, { ...q, sinceIso: since(86_400_000) }) >= 10;
}

/**
 * Checked before a user invite is (re)issued for mail, so a refusal leaves the current invite (and, for a passkey
 * reissue, the passkeys) alone. Reads the relay, DKIM and receiving domain as sendUserInvite will.
 */
export function assertUserInviteMailable(db: Database, dataMwk32: Uint8Array, to: string, now: Date = new Date()): void {
  const receiveDomain = getEmailConfirmSettings(db).receiveDomain;
  if (!sendingEnabled(db) || !receiveDomain || !sendConfigOf(db, dataMwk32, { receiveDomain, fromName: "" })) throw new MailSendingDisabledError();
  if (overResendLimit(db, { kind: "user_invite", to }, now)) throw new MailResendLimitError();
}

/** Base64 body lines (76 characters plus CRLF per 57 bytes) plus the text (Japanese in quoted-printable is about 3.2 times its UTF-8 bytes) and the headers. */
export function estimatedMailBytes(textBytes: number, attachmentSizes: number[]): number {
  return Math.ceil(textBytes * 3.2) + 4096 + attachmentSizes.reduce((sum, n) => sum + Math.ceil(n / 57) * 78, 0);
}

/** Signers in party order, then the active assignee, then the view-only recipients; lowercase, no repeats, the earlier role kept. */
export function completionRecipients(db: Database, contractId: string): Array<{ to: string; role: "party" | "viewer" }> {
  const rows = db
    .query(
      `SELECT si.email_normalized AS email FROM contract_signers cs JOIN signer_identities si ON si.id = cs.signer_identity_id
       WHERE cs.contract_id = ?1 ORDER BY cs.sequence ASC`
    )
    .all(contractId) as Array<{ email: string | null }>;
  const assignee = db.query("SELECT u.email_normalized AS email FROM contracts c JOIN users u ON u.id = c.assignee_user_id AND u.status = 'active' WHERE c.id = ?1").get(contractId) as { email: string | null } | null;
  const viewers = db.query("SELECT email_normalized AS email FROM contract_viewers WHERE contract_id = ?1 ORDER BY created_at ASC, id ASC").all(contractId) as Array<{ email: string }>;
  const out = new Map<string, "party" | "viewer">();
  for (const r of [...rows, assignee ?? { email: null }]) if (r.email && !out.has(r.email.toLowerCase())) out.set(r.email.toLowerCase(), "party");
  for (const r of viewers) if (!out.has(r.email.toLowerCase())) out.set(r.email.toLowerCase(), "viewer");
  return [...out].map(([to, role]) => ({ to, role }));
}

const COMPLETION_KINDS = (attach: boolean): Array<"completion" | "evidence"> => (attach ? ["completion", "evidence"] : ["completion"]);
const needsSend = (db: Database, contractId: string, to: string, kind: "completion" | "evidence"): boolean => {
  // Evidence mails exist only if attachments were on when the contract completed.
  if (kind === "evidence" && !hasDelivery(db, contractId, "evidence")) return false;
  const st = latestDelivery(db, { contractId, kind, to })?.status;
  return st === undefined || st === "failed" || st === "unknown";
};

/** The issuer's resend button: sending on, contract completed, and some recipient's latest completion mail is not sent. */
export function completionResendable(db: Database, contractId: string): boolean {
  if (!sendingEnabled(db)) return false;
  const c = db.query("SELECT status FROM contracts WHERE id = ?1").get(contractId) as { status: string } | null;
  if (c?.status !== "SIGNED" || !hasDelivery(db, contractId, "completion")) return false;
  const kinds = COMPLETION_KINDS(attachmentsEnabled(db));
  return completionRecipients(db, contractId).some(({ to }) => kinds.some((k) => needsSend(db, contractId, to, k)));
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

  /** Sends one mail, closes its delivery row (a throwing or silent sender counts as failed) and audits it; bodies never leave here. */
  async function sendAndRecord(
    cfg: NonNullable<ReturnType<typeof sendConfigOf>>,
    deliveryId: string,
    mail: OutgoingMail,
    a: { tenantId: string; actor: MailActor; objectType: string; objectId: string; documentVersion: number | null; documentSha256: string | null; meta: Record<string, unknown> }
  ): Promise<SendOutcome> {
    let outcome: SendOutcome;
    try {
      outcome = await d.createSender(cfg)(mail);
    } catch (e) {
      outcome = { ok: false, command: null, response: e instanceof Error ? e.message : String(e), retryable: true };
    }
    finishDelivery(db, deliveryId, outcome, new Date());
    appendAuditEvent(db, {
      tenantId: a.tenantId,
      actorId: a.actor.userId,
      actorRole: a.actor.role,
      ...(a.actor.authMethod ? { authMethod: a.actor.authMethod } : {}),
      eventType: outcome.ok ? "MAIL_SENT" : "MAIL_SEND_FAILED",
      objectType: a.objectType,
      objectId: a.objectId,
      documentVersion: a.documentVersion,
      documentSha256: a.documentSha256,
      metadata: outcome.ok ? { ...a.meta, messageId: outcome.messageId } : { ...a.meta, command: outcome.command, response: outcome.response.slice(0, 500) },
    });
    return outcome;
  }

  async function sendInvite(i: Parameters<MailNotifier["sendInvite"]>[0]) {
    const now = i.now ?? new Date();
    if (!sendingEnabled(db)) throw new MailSendingDisabledError();
    const s = loadInviteSubject(db, { tenantId: i.actor.tenantId, contractId: i.contractId, contractSignerId: i.contractSignerId });
    const to = s.signerEmail;
    if (CLOSED.has(s.status)) throw new ContractNotOpenError();
    if (s.signerStatus === "SIGNED") throw new SignerAlreadySignedError();
    if (s.signerStatus === "DECLINED" || s.signerStatus === "REVOKED") throw new SignerNotPendingError();
    if (!to) throw new SignerEmailRequiredError();
    if (i.limit && overResendLimit(db, { contractSignerId: s.id, kind: "invite" }, now)) throw new MailResendLimitError();
    const receiveDomain = getEmailConfirmSettings(db).receiveDomain;
    const cfg = receiveDomain ? sendConfigOf(db, d.dataMwk32, { receiveDomain, fromName: s.tenantName }) : null;
    if (!cfg) throw new MailSendingDisabledError();

    const issued = issueSignatureInvite(db, { contractSignerId: s.id, deliveryChannel: "email", deliveryTarget: to, nowMs: now.getTime() });
    auditInviteIssued(db, i.actor, s, issued, "email");
    const text = inviteMessageOf(s, `${d.expectedOrigin}/sign/${issued.rawToken}`, issued.expiresAt);

    const deliveryId = startDelivery(db, { tenantId: s.tenantId, contractId: s.contractId, contractSignerId: s.id, kind: "invite", to }, now);
    const outcome = await sendAndRecord(
      cfg,
      deliveryId,
      { to, replyTo: s.assigneeEmail, subject: `【署名のお願い】${s.title.replace(/[\r\n]+/g, " ")}`, text, attachments: [] },
      { tenantId: s.tenantId, actor: i.actor, objectType: "contract_signer", objectId: s.id, documentVersion: s.currentVersion, documentSha256: s.frozenPdfSha256, meta: { kind: "invite", contractSignerId: s.id, to } }
    );
    console.error(`[mail] invite contract=${s.contractId} signer=${s.id} ${outcome.ok ? "sent" : "failed"}`);
    return { outcome, expiresAt: issued.expiresAt };
  }

  async function sendUserInvite(i: Parameters<MailNotifier["sendUserInvite"]>[0]): Promise<SendOutcome> {
    const now = new Date();
    if (!sendingEnabled(db)) throw new MailSendingDisabledError();
    const r = db
      .query(
        `SELECT ui.tenant_id, ui.email_normalized AS email, ui.role, ui.expires_at, t.name AS tenant_name,
                u.display_name AS invited_by, u.email_normalized AS inviter_email
         FROM user_invites ui JOIN tenants t ON t.id = ui.tenant_id JOIN users u ON u.id = ui.created_by_user_id
         WHERE ui.id = ?1 AND ui.tenant_id = ?2`
      )
      .get(i.inviteId, i.actor.tenantId) as {
      tenant_id: string; email: string; role: keyof typeof ROLE_LABEL; expires_at: string; tenant_name: string; invited_by: string; inviter_email: string | null;
    } | null;
    if (!r) throw new Error("INVITE_NOT_FOUND");
    const receiveDomain = getEmailConfirmSettings(db).receiveDomain;
    const cfg = receiveDomain ? sendConfigOf(db, d.dataMwk32, { receiveDomain, fromName: r.tenant_name }) : null;
    if (!cfg) throw new MailSendingDisabledError();
    const text = buildUserInviteMessage({
      tenantName: r.tenant_name,
      invitedBy: r.invited_by,
      roleLabel: ROLE_LABEL[r.role],
      url: `${d.expectedOrigin}/join/${i.rawToken}`,
      expiresAt: r.expires_at,
    });
    const deliveryId = startDelivery(db, { tenantId: r.tenant_id, contractId: null, contractSignerId: null, kind: "user_invite", to: r.email }, now);
    const outcome = await sendAndRecord(
      cfg,
      deliveryId,
      { to: r.email, replyTo: r.inviter_email, subject: `【Warin へのご招待】${r.tenant_name.replace(/[\r\n]+/g, " ")}`, text, attachments: [] },
      { tenantId: r.tenant_id, actor: i.actor, objectType: "user_invite", objectId: i.inviteId, documentVersion: null, documentSha256: null, meta: { kind: "user_invite", to: r.email } }
    );
    console.error(`[mail] user invite invite=${i.inviteId} ${outcome.ok ? "sent" : "failed"}`);
    return outcome;
  }

  type Kind = "completion" | "evidence";
  type Job = { to: string; kind: Kind; deliveryId: string; viewer?: boolean };

  /**
   * Everything up to the first await: reads what the mails say, then writes every delivery row it will send.
   * Throws before any row exists when something cannot be read, so a later finalize can still send.
   */
  function startCompletion(contractId: string, actor: MailActor, want: (to: string, kind: Kind) => boolean): Promise<Array<Job & { outcome: SendOutcome }>> {
    const c = db
      .query(
        `SELECT c.tenant_id, c.current_version, t.name AS tenant_name, u.email_normalized AS assignee_email, u.display_name AS assignee_name, cd.frozen_pdf_sha256
         FROM contracts c JOIN tenants t ON t.id = c.tenant_id LEFT JOIN users u ON u.id = c.assignee_user_id AND u.status = 'active'
         LEFT JOIN contract_documents cd ON cd.contract_id = c.id AND cd.version = c.current_version WHERE c.id = ?1`
      )
      .get(contractId) as { tenant_id: string; current_version: number; tenant_name: string; assignee_email: string | null; assignee_name: string | null; frozen_pdf_sha256: string | null } | null;
    const receiveDomain = getEmailConfirmSettings(db).receiveDomain;
    const cfg = c && receiveDomain ? sendConfigOf(db, d.dataMwk32, { receiveDomain, fromName: c.tenant_name }) : null;
    if (!c || !cfg) throw new MailSendingDisabledError();
    const parts = completionNoticeParts({ db, blobStore: d.blobStore }, contractId, `${d.expectedOrigin}/signer`);
    if (!parts) throw new ContractNotCompletedError();
    const attach = attachmentsEnabled(db);
    const max = d.maxMessageBytes ?? APP_PROTOCOL_CONSTANTS.MAIL_MAX_MESSAGE_BYTES;
    const subjectTitle = parts.input.contractTitle.replace(/[\r\n]+/g, " ");
    const mails: Record<Kind, Omit<OutgoingMail, "to">> = {
      completion: { replyTo: c.assignee_email, subject: `【締結完了のお知らせ】${subjectTitle}`, text: "", attachments: [] },
      evidence: { replyTo: c.assignee_email, subject: `【証拠パッケージ】${subjectTitle}`, text: "", attachments: [] },
    };
    const textOf = (a: Parameters<typeof buildCompletionNoticeMessage>[0]["attachments"]) => buildCompletionNoticeMessage({ ...parts.input, attachments: a });
    // Same attachments, size limits and subjects as the parties' mails; only the bodies differ (no /signer pointer).
    const viewerMails: Record<Kind, Omit<OutgoingMail, "to">> = { completion: { ...mails.completion }, evidence: { ...mails.evidence } };
    const contact = viewerContactOf(c.assignee_email && c.assignee_name ? { displayName: c.assignee_name, email: c.assignee_email } : null, c.tenant_name);
    const viewerAssignee = c.assignee_email && c.assignee_name ? { displayName: c.assignee_name, email: c.assignee_email } : null;
    const viewerTextOf = (a: Parameters<typeof buildCompletionNoticeMessage>[0]["attachments"]) =>
      buildViewerCompletionNoticeMessage({ ...parts.input, assignee: viewerAssignee, organizationName: c.tenant_name, attachments: a });
    if (!attach) {
      mails.completion.text = textOf("none");
      viewerMails.completion.text = viewerTextOf("none");
    } else {
      const cert = latestCompletionCertificatePdf({ db, blobStore: d.blobStore }, contractId);
      const pdf = latestFinalPdf({ db, blobStore: d.blobStore }, contractId);
      const candidates: Array<{ part: AttachmentPart; file: MailAttachment }> = [
        ...(cert ? [{ part: "certificate" as const, file: { filename: "合意締結証明書.pdf", contentType: "application/pdf", bytes: cert.bytes } }] : []),
        ...(pdf ? [{ part: "final_pdf" as const, file: { filename: pdf.filename, contentType: "application/pdf", bytes: pdf.bytes } }] : []),
      ];
      const attached: typeof candidates = [];
      for (const cand of candidates) {
        const trial = [...attached, cand];
        const text = textOf({ attached: trial.map((x) => x.part), dropped: candidates.filter((x) => !trial.includes(x)).map((x) => x.part) });
        if (estimatedMailBytes(Buffer.byteLength(text), trial.map((x) => x.file.bytes.length)) <= max) attached.push(cand);
      }
      const settled = { attached: attached.map((x) => x.part), dropped: candidates.filter((x) => !attached.includes(x)).map((x) => x.part) };
      mails.completion.text = textOf(settled);
      viewerMails.completion.text = viewerTextOf(settled);
      mails.completion.attachments = viewerMails.completion.attachments = attached.map((x) => x.file);
      const evText = (zipAttached: boolean) =>
        buildEvidencePackageMessage({ contractTitle: parts.input.contractTitle, evidenceZipSha256: parts.zip.sha256, attached: zipAttached, dashboardUrl: parts.input.dashboardUrl, verifyUrl: `${d.expectedOrigin}/verify` });
      const fits = estimatedMailBytes(Buffer.byteLength(evText(true)), [parts.zip.bytes.length]) <= max;
      mails.evidence.text = evText(fits);
      viewerMails.evidence.text = buildEvidencePackageMessage({
        contractTitle: parts.input.contractTitle, evidenceZipSha256: parts.zip.sha256, attached: fits, dashboardUrl: parts.input.dashboardUrl, verifyUrl: `${d.expectedOrigin}/verify`, contact,
      });
      if (fits) mails.evidence.attachments = viewerMails.evidence.attachments = [{ filename: parts.zip.filename, contentType: "application/zip", bytes: parts.zip.bytes }];
    }

    const jobs: Job[] = [];
    for (const { to, role } of completionRecipients(db, contractId)) {
      for (const kind of COMPLETION_KINDS(attach)) {
        if (want(to, kind)) jobs.push({ to, kind, deliveryId: startDelivery(db, { tenantId: c.tenant_id, contractId, contractSignerId: null, kind, to }, new Date()), viewer: role === "viewer" });
      }
    }
    return track(
      (async () => {
        const results: Array<Job & { outcome: SendOutcome }> = [];
        for (const j of jobs) {
          let outcome: SendOutcome;
          try {
            outcome = await sendAndRecord(cfg, j.deliveryId, { to: j.to, ...(j.viewer ? viewerMails : mails)[j.kind] }, {
              tenantId: c.tenant_id, actor, objectType: "contract", objectId: contractId, documentVersion: c.current_version, documentSha256: c.frozen_pdf_sha256, meta: { kind: j.kind, to: j.to },
            });
          } catch (e) {
            outcome = { ok: false, command: null, response: e instanceof Error ? e.constructor.name : "ERROR", retryable: true };
          }
          if (!outcome.ok) console.error(`[mail] ${j.kind} contract=${contractId} failed`);
          results.push({ ...j, outcome });
        }
        return results;
      })()
    );
  }

  const inviteUninvited: MailNotifier["inviteUninvited"] = (contractId, actor) =>
    track(
      (async () => {
        if (!sendingEnabled(db)) throw new MailSendingDisabledError();
        const c = db
          .query("SELECT c.status, u.email_normalized AS assignee_email, u.status AS assignee_status FROM contracts c LEFT JOIN users u ON u.id = c.assignee_user_id WHERE c.id = ?1 AND c.tenant_id = ?2")
          .get(contractId, actor.tenantId) as { status: string; assignee_email: string | null; assignee_status: string | null } | null;
        if (!c) throw new ContractNotFoundError();
        if (c.status === "DRAFT") throw new InviteSubjectError(400, "CONTRACT_NOT_PREPARED", "Prepare/freeze contract before inviting");
        if (CLOSED.has(c.status)) throw new ContractNotOpenError();
        if (c.assignee_status === "active" && !c.assignee_email) throw new InviteSubjectError(400, "CREATOR_EMAIL_REQUIRED", "担当者のメールアドレスが登録されていないため招待できません。");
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
    contractCompleted: (contractId) => {
      try {
        if (!sendingEnabled(db) || hasDelivery(db, contractId, "completion")) return;
        startCompletion(contractId, { tenantId: "", userId: null, role: "system" }, () => true).catch((e) => {
          console.error(`[mail] completion contract=${contractId} failed: ${e instanceof Error ? e.constructor.name : "ERROR"}`);
        });
      } catch (e) {
        console.error(`[mail] completion contract=${contractId} failed: ${e instanceof Error ? e.constructor.name : "ERROR"}`);
      }
    },
    resendCompletion: async (contractId, actor) => {
      if (!sendingEnabled(db)) throw new MailSendingDisabledError();
      const c = db.query("SELECT status FROM contracts WHERE id = ?1 AND tenant_id = ?2").get(contractId, actor.tenantId) as { status: string } | null;
      if (!c) throw new ContractNotFoundError();
      if (c.status !== "SIGNED") throw new ContractNotCompletedError();
      const sinceIso = new Date(Date.now() - 60_000).toISOString();
      if (countDeliveriesSince(db, { contractId, kind: "completion", sinceIso }) + countDeliveriesSince(db, { contractId, kind: "evidence", sinceIso }) >= 1) throw new MailResendLimitError();
      if (!hasDelivery(db, contractId, "completion")) return [];
      return startCompletion(contractId, actor, (to, kind) => needsSend(db, contractId, to, kind)).then((rs) => rs.map(({ to, kind, outcome }) => ({ to, kind, outcome })));
    },
    sendUserInvite: (i) => track(sendUserInvite(i)),
    idle: async () => {
      while (inflight.size > 0) await Promise.allSettled([...inflight]);
    },
  };
}
