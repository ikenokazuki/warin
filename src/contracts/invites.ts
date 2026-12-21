// What both the issuer's invite route and the mail notifier need: the signer row, the audit entry and the invite text.
import type { Database } from "bun:sqlite";
import type { IssuedInvite } from "../auth/invitations.ts";
import { appendAuditEvent } from "../evidence/audit-chain.ts";
import { buildInviteMessage } from "./messages.ts";

/** A refusal the caller maps to its own error type (status 404 or 400). */
export class InviteSubjectError extends Error {
  constructor(public readonly status: 400 | 404, public readonly code: string, message: string) {
    super(message);
    this.name = "InviteSubjectError";
  }
}

export interface InviteSubject {
  id: string;
  tenantId: string;
  contractId: string;
  status: string;
  currentVersion: number;
  title: string;
  frozenPdfSha256: string | null;
  senderChatService: string | null;
  senderChatId: string | null;
  tenantName: string;
  /** The assignee's name and address; both null when the assignee is disabled. */
  assigneeName: string | null;
  assigneeEmail: string | null;
  signerName: string;
  signerEmail: string | null;
  signerStatus: string;
}

export function loadInviteSubject(db: Database, i: { tenantId: string; contractId: string; contractSignerId: string }): InviteSubject {
  const r = db
    .query(
      `SELECT cs.id, c.status, c.current_version, c.title, cd.frozen_pdf_sha256,
              c.sender_chat_service, c.sender_chat_id, t.name AS tenant_name,
              u.display_name AS assignee_name, u.email_normalized AS assignee_email, u.status AS assignee_status,
              si.display_name AS signer_name, si.email_normalized AS signer_email, cs.signer_status
       FROM contract_signers cs
       JOIN contracts c ON c.id = cs.contract_id
       JOIN tenants t ON t.id = c.tenant_id
       JOIN signer_identities si ON si.id = cs.signer_identity_id
       LEFT JOIN users u ON u.id = c.assignee_user_id
       LEFT JOIN contract_documents cd ON cd.contract_id = c.id AND cd.version = c.current_version
       WHERE cs.id = ?1 AND c.id = ?2 AND c.tenant_id = ?3`
    )
    .get(i.contractSignerId, i.contractId, i.tenantId) as {
    id: string; status: string; current_version: number; title: string; frozen_pdf_sha256: string | null;
    sender_chat_service: string | null; sender_chat_id: string | null; tenant_name: string;
    assignee_name: string | null; assignee_email: string | null; assignee_status: string | null; signer_name: string; signer_email: string | null; signer_status: string;
  } | null;
  if (!r) throw new InviteSubjectError(404, "SIGNER_NOT_FOUND", "Signer not found");
  if (r.status === "DRAFT") throw new InviteSubjectError(400, "CONTRACT_NOT_PREPARED", "Prepare/freeze contract before inviting");
  const active = r.assignee_status === "active";
  if (active && !r.assignee_email) {
    throw new InviteSubjectError(400, "CREATOR_EMAIL_REQUIRED", "担当者のメールアドレスが登録されていないため招待できません。");
  }
  return {
    id: r.id, tenantId: i.tenantId, contractId: i.contractId, status: r.status, currentVersion: r.current_version,
    title: r.title, frozenPdfSha256: r.frozen_pdf_sha256, senderChatService: r.sender_chat_service,
    senderChatId: r.sender_chat_id, tenantName: r.tenant_name, assigneeName: active ? r.assignee_name : null,
    assigneeEmail: active ? r.assignee_email : null, signerName: r.signer_name, signerEmail: r.signer_email, signerStatus: r.signer_status,
  };
}

export interface InviteActor { tenantId: string; userId: string | null; role: string; authMethod?: string }

export function auditInviteIssued(db: Database, actor: InviteActor, s: InviteSubject, issued: IssuedInvite, deliveryChannel: string): void {
  appendAuditEvent(db, {
    tenantId: actor.tenantId,
    actorId: actor.userId,
    actorRole: actor.role,
    ...(actor.authMethod ? { authMethod: actor.authMethod } : {}),
    eventType: "INVITATION_ISSUED",
    objectType: "signature_invite",
    objectId: issued.inviteId,
    documentVersion: s.currentVersion,
    documentSha256: s.frozenPdfSha256,
    metadata: { contractSignerId: s.id, deliveryChannel, expiresAt: issued.expiresAt },
  });
}

export function inviteMessageOf(s: InviteSubject, signUrl: string, expiresAt: string): string {
  return buildInviteMessage({
    contractTitle: s.title,
    issuer: {
      organizationName: s.tenantName,
      displayName: s.assigneeName,
      email: s.assigneeEmail,
      chat: s.senderChatService && s.senderChatId ? { service: s.senderChatService, id: s.senderChatId } : null,
    },
    recipient: { displayName: s.signerName, email: s.signerEmail ?? "" },
    frozenPdfSha256: s.frozenPdfSha256 ?? "",
    signUrl,
    expiresAt,
  });
}
