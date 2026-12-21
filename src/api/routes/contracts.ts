import { Hono } from "hono";
import { z } from "zod";
import { issueSignatureInvite } from "../../auth/invitations.ts";
import { requireRecentReauth, type SessionRecord } from "../../auth/sessions.ts";
import { assigneeFilterOf, requireContractAccess } from "../../contracts/access.ts";
import { assertAssignableUser, assigneeView, reassignContract } from "../../contracts/assignee.ts";
import { assertContractTransition, assertDraftMutable, type ContractStatus } from "../../contracts/state-machine.ts";
import {
  addContractSigner,
  createDraftContract,
  exportContractsBulkZip,
  exportContractsCsv,
  finalizeContractIfAllSigned,
  prepareAndFreezeContract,
  resetSignerPasskeys,
  saveStampFields,
  searchContracts,
  uploadContractPdf,
  type ChatContact,
  type ContractSearchQuery,
  type WorkflowDeps,
} from "../../contracts/workflow.ts";
import { pendingEmailConfirmation, sealedEmailConfirmation, shownEmailConfirmation, signerEmailStateForInvite } from "../../contracts/email-confirmation.ts";
import { bitcoinProofOf, completionNoticeParts, evidenceRecordOf, latestCompletionCertificatePdf, latestFinalPdf, sealedEvidenceZip } from "../../contracts/downloads.ts";
import { buildCompletionNoticeMessage, buildViewerCompletionNoticeMessage } from "../../contracts/messages.ts";
import { addViewer, listViewers, removeViewer } from "../../contracts/viewers.ts";
import { auditInviteIssued, InviteSubjectError, inviteMessageOf, loadInviteSubject } from "../../contracts/invites.ts";
import { latestDelivery } from "../../mail/deliveries.ts";
import { completionResendable, ContractNotCompletedError, ContractNotFoundError, ContractNotOpenError, MailResendLimitError, SignerAlreadySignedError, SignerNotPendingError, MailSendingDisabledError, SignerEmailRequiredError } from "../../mail/notifier.ts";
import { attachmentsEnabled, sendingEnabled } from "../../mail/settings.ts";
import { decodeStrictCbor } from "../../crypto/canonicalization.ts";
import { sha256Hex } from "../../crypto/hashing.ts";
import { accreditationLabel } from "../../evidence/accredited-tsa.ts";
import { appendAuditEvent } from "../../evidence/audit-chain.ts";
import { CONTRACT_AUDIT_SCOPE_WHERE } from "../../evidence/contract-audit-scope.ts";
import { getPdfTimestamp } from "../../evidence/long-term.ts";
import type { EvidenceManifest } from "../../evidence/package.ts";
import { issueCompletionCertificate } from "../../evidence/completion-certificate.ts";
import { sanitizeSvg } from "../../pdf/stamps.ts";
import { formatContentDisposition, HttpError, requireSession } from "../middleware/security.ts";
import { tsaContextOf } from "../../evidence/tsa-settings.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";
import { getBitcoinAnchorSummary } from "../../evidence/bitcoin/anchor-store.ts";

function toWorkflowDeps(services: ApiServices): WorkflowDeps {
  return {
    db: services.db,
    blobStore: services.blobStore,
    dataMwk32: services.dataMwk32,
    rpId: services.config.rpId,
    expectedOrigin: services.config.expectedOrigin,
    rpName: services.config.rpName,
    tsa: tsaContextOf(services),
    ...(services.mailNotifier ? { mail: services.mailNotifier } : {}),
  };
}

export function mailHttpError(e: unknown): unknown {
  if (e instanceof InviteSubjectError) return new HttpError(e.status, e.code, e.message);
  if (e instanceof MailSendingDisabledError) return new HttpError(409, "MAIL_SENDING_DISABLED", "メールの送信は有効になっていません。");
  if (e instanceof SignerEmailRequiredError) return new HttpError(400, "SIGNER_EMAIL_REQUIRED", "署名者のメールアドレスがありません。");
  if (e instanceof ContractNotFoundError) return new HttpError(404, "CONTRACT_NOT_FOUND", "Contract not found");
  if (e instanceof ContractNotCompletedError) return new HttpError(409, "CONTRACT_NOT_COMPLETED", "この契約はまだ締結が完了していません。");
  if (e instanceof ContractNotOpenError) return new HttpError(409, "CONTRACT_NOT_OPEN", "この契約はすでに完了または取り消されています。");
  if (e instanceof SignerAlreadySignedError) return new HttpError(409, "SIGNER_ALREADY_SIGNED", "この署名者はすでに署名しています。");
  if (e instanceof SignerNotPendingError) return new HttpError(409, "SIGNER_NOT_PENDING", "この署名者は辞退または取り消されています。");
  if (e instanceof MailResendLimitError) return new HttpError(429, "MAIL_RESEND_LIMIT", "同じ方への招待メールの送り直しは、1 分に 1 回、1 日に 10 回までです。");
  return e;
}

const EmailSchema = z.string().trim().toLowerCase().email().max(255);
const ChatServiceSchema = z.string().trim().min(1).max(40);
const ChatIdSchema = z.string().trim().min(1).max(120);
const CHAT_PAIR_MESSAGE = "Chat service and chat ID must be given together";

function chatContact(service: string | undefined, id: string | undefined): ChatContact | undefined {
  return service !== undefined && id !== undefined ? { service, id } : undefined;
}

function parseSearchParams(
  session: SessionRecord,
  q: Record<string, string | undefined>
): ContractSearchQuery {
  const assigneeUserId = assigneeFilterOf(session);
  return {
    tenantId: session.tenantId,
    ...(assigneeUserId !== undefined ? { assigneeUserId } : {}),
    combinator: q["combinator"] === "OR" ? "OR" : "AND",
    ...(q["dateFrom"] ? { dateFrom: q["dateFrom"] } : {}),
    ...(q["dateTo"] ? { dateTo: q["dateTo"] } : {}),
    ...(q["amountMin"] !== undefined && q["amountMin"] !== ""
      ? { amountMin: Number(q["amountMin"]) }
      : {}),
    ...(q["amountMax"] !== undefined && q["amountMax"] !== ""
      ? { amountMax: Number(q["amountMax"]) }
      : {}),
    ...(q["counterpartyName"] ? { counterpartyName: q["counterpartyName"] } : {}),
    ...(q["contractNumber"] ? { contractNumber: q["contractNumber"] } : {}),
    ...(q["contractType"] ? { contractType: q["contractType"] } : {}),
    ...(q["title"] ? { title: q["title"] } : {}),
    ...(q["status"] ? { status: q["status"] as ContractStatus } : {}),
    ...(q["limit"] ? { limit: Number(q["limit"]) } : {}),
    ...(q["offset"] ? { offset: Number(q["offset"]) } : {}),
  };
}

export function createContractRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

  r.get("/", (c) => {
    const session = requireSession(c);
    const query = parseSearchParams(session, c.req.query());
    const found = searchContracts(services.db, query);
    return c.json({ ...found, items: found.items.map((it) => ({ ...it, assignee: assigneeView(services.db, it.assignee_user_id) })) });
  });

  r.get("/export/csv", (c) => {
    const session = requireSession(c);
    const query = parseSearchParams(session, c.req.query());
    const { items } = searchContracts(services.db, { ...query, limit: 200, offset: 0 });
    const csv = exportContractsCsv(items);
    return new Response(csv, {
      status: 200,
      headers: {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": 'attachment; filename="contracts-export.csv"',
      },
    });
  });

  r.get("/export/zip", (c) => {
    const session = requireSession(c);
    const query = parseSearchParams(session, c.req.query());
    const zipBytes = exportContractsBulkZip(services.db, services.blobStore, query);
    return new Response(zipBytes.slice().buffer, {
      status: 200,
      headers: {
        "Content-Type": "application/zip",
        "Content-Disposition": 'attachment; filename="contracts-bulk-evidence.zip"',
      },
    });
  });

  r.post("/", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const body = z
      .object({
        title: z.string().min(1).max(200),
        contractNumber: z.string().max(100).optional(),
        contractType: z.string().max(64).optional(),
        counterpartyName: z.string().min(1).max(200),
        transactionDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
        amountMinor: z.number().int().nullable().optional(),
        currency: z.string().max(8).optional(),
        supersedesContractId: z.string().nullable().optional(),
        correctionReason: z.string().max(500).nullable().optional(),
        senderChatService: ChatServiceSchema.optional(),
        senderChatId: ChatIdSchema.optional(),
      })
      .refine((v) => (v.senderChatService === undefined) === (v.senderChatId === undefined), {
        message: CHAT_PAIR_MESSAGE,
      })
      .parse(await c.req.json());
    const senderChat = chatContact(body.senderChatService, body.senderChatId);
    if (body.supersedesContractId) requireContractAccess(services.db, session, body.supersedesContractId, "act");

    const res = createDraftContract(toWorkflowDeps(services), {
      tenantId: session.tenantId,
      createdByUserId: session.userId,
      actorRole: session.role,
      title: body.title,
      ...(body.contractNumber !== undefined ? { contractNumber: body.contractNumber } : {}),
      ...(body.contractType !== undefined ? { contractType: body.contractType } : {}),
      counterpartyName: body.counterpartyName,
      transactionDate: body.transactionDate,
      ...(body.amountMinor !== undefined ? { amountMinor: body.amountMinor } : {}),
      ...(body.currency !== undefined ? { currency: body.currency } : {}),
      ...(body.supersedesContractId !== undefined
        ? { supersedesContractId: body.supersedesContractId }
        : {}),
      ...(body.correctionReason !== undefined ? { correctionReason: body.correctionReason } : {}),
      ...(senderChat ? { senderChat } : {}),
    });
    return c.json(res, 201);
  });

  r.get("/:id", (c) => {
    const session = requireSession(c);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "read");
    const contract = services.db.query("SELECT * FROM contracts WHERE id = ?1 AND tenant_id = ?2").get(id, session.tenantId) as Record<string, unknown>;

    const documents = services.db
      .query(
        "SELECT id, version, original_filename, size_bytes, sha256, is_frozen, frozen_pdf_sha256, stamps_config_sha256, created_at FROM contract_documents WHERE contract_id = ?1 ORDER BY version ASC"
      )
      .all(id);
    const signers = services.db
      .query(
        `SELECT cs.*, si.display_name, si.organization_name, si.title AS identity_title,
                si.email_normalized, si.identity_assurance_method, si.identity_assurance_note
         FROM contract_signers cs JOIN signer_identities si ON si.id = cs.signer_identity_id
         WHERE cs.contract_id = ?1 ORDER BY cs.sequence ASC`
      )
      .all(id) as Array<Record<string, unknown> & { id: string; signer_status: string; signer_identity_id: string }>;
    // DB only: no DNS, no requests.
    const signersShown = signers.map((s) => {
      const sealed =
        s.signer_status === "SIGNED"
          ? (services.db
              .query(
                "SELECT canonical_intent_json FROM signature_intents WHERE contract_signer_id = ?1 AND confirmed_at IS NOT NULL AND consumed_at IS NOT NULL ORDER BY consumed_at DESC LIMIT 1"
              )
              .get(s.id) as { canonical_intent_json: string } | null)
          : null;
      const view =
        s.signer_status === "SIGNED"
          ? sealedEmailConfirmation(sealed?.canonical_intent_json)
          : pendingEmailConfirmation(signerEmailStateForInvite(services.db, s.id, s.signer_identity_id));
      const inviteRow = services.db
        .query(
          s.signer_status === "SIGNED"
            ? "SELECT delivery_channel, expires_at FROM signature_invites WHERE contract_signer_id = ?1 AND used_at IS NOT NULL ORDER BY used_at DESC LIMIT 1"
            : "SELECT delivery_channel, expires_at FROM signature_invites WHERE contract_signer_id = ?1 AND revoked_at IS NULL ORDER BY created_at DESC, id DESC LIMIT 1"
        )
        .get(s.id) as { delivery_channel: string; expires_at: string } | null;
      const last = latestDelivery(services.db, { contractSignerId: s.id, kind: "invite" });
      return {
        ...s,
        emailConfirmation: shownEmailConfirmation(view),
        invite: {
          channel: inviteRow ? inviteRow.delivery_channel : null,
          expiresAt: inviteRow ? inviteRow.expires_at : null,
          // Only a mailed invite shows its mail result (not after the link was shown).
          lastMail: last && inviteRow?.delivery_channel === "email" ? { status: last.status, at: last.createdAt, command: last.command, response: last.response } : null,
        },
      };
    });
    const viewers = listViewers(services.db, id).map((v) => {
      const last = latestDelivery(services.db, { contractId: id, kind: "completion", to: v.email });
      return { ...v, lastMail: last ? { status: last.status, at: last.createdAt, command: last.command, response: last.response } : null };
    });
    const stampFields = services.db
      .query(
        "SELECT * FROM stamp_fields WHERE contract_id = ?1 AND document_version = ?2"
      )
      .all(id, contract["current_version"] as number);
    const certificates = services.db
      .query(
        "SELECT id, certificate_version, canonical_payload_sha256, certificate_pdf_sha256, issued_at, supersedes_certificate_id, issue_reason FROM agreement_completion_certificates WHERE contract_id = ?1 ORDER BY certificate_version DESC"
      )
      .all(id);
    const evidence = services.db
      .query(
        "SELECT id, document_version, pdf_sha256, manifest_sha256, created_at FROM evidence_packages WHERE contract_id = ?1 ORDER BY document_version DESC LIMIT 1"
      )
      .get(id);
    const timestamps = services.db
      .query(
        "SELECT id, provider_id, status, gen_time, validation_result, failure_code, attempt_count, created_at, tsa_kind, tsa_display_name, accredited_service_name FROM timestamp_receipts WHERE contract_id = ?1 ORDER BY created_at DESC"
      )
      .all(id);
    // The document timestamp put into the final PDF at completion (version 0), and that of its latest version.
    const docTs = getPdfTimestamp(services.db, id, contract["current_version"] as number, 0);
    const latestTs = services.db
      .query("SELECT version_no, gen_time FROM pdf_timestamps WHERE contract_id = ?1 AND document_version = ?2 ORDER BY version_no DESC LIMIT 1")
      .get(id, contract["current_version"] as number) as { version_no: number; gen_time: string } | null;

    return c.json({
      contract: { ...contract, assignee: assigneeView(services.db, contract["assignee_user_id"] as string) },
      documents,
      signers: signersShown,
      viewers,
      mailSending: { enabled: sendingEnabled(services.db), attachEnabled: attachmentsEnabled(services.db), completionResendable: completionResendable(services.db, id) },
      stampFields,
      certificates,
      evidence,
      timestamps,
      docTimestamp: docTs
        ? {
            genTime: docTs.gen_time,
            label: accreditationLabel(
              docTs.accredited_service_id
                ? {
                    serviceId: docTs.accredited_service_id,
                    serviceName: docTs.accredited_service_name ?? "",
                    listDate: docTs.accredited_list_date ?? "",
                  }
                : null
            ),
            revocationStatus: docTs.revocation_status,
          }
        : null,
      latestDocTimestamp: latestTs ? { versionNo: latestTs.version_no, genTime: latestTs.gen_time } : null,
      bitcoinAnchor: getBitcoinAnchorSummary(services.db, id, contract["current_version"] as number),
    });
  });

  r.put("/:id/assignee", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "read");
    const body = z.object({ userId: z.string().min(1) }).parse(await c.req.json());
    assertAssignableUser(services.db, session.tenantId, body.userId);
    reassignContract(services.db, { tenantId: session.tenantId, contractId: id, toUserId: body.userId, actorUserId: session.userId });
    return c.json({ assignee: assigneeView(services.db, body.userId) });
  });

  r.patch("/:id", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    assertDraftMutable(requireContractAccess(services.db, session, id, "act").status);

    const body = z
      .object({
        title: z.string().min(1).max(200).optional(),
        contractNumber: z.string().max(100).optional(),
        counterpartyName: z.string().min(1).max(200).optional(),
        transactionDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
        amountMinor: z.number().int().nullable().optional(),
      })
      .parse(await c.req.json());

    const nowIso = new Date().toISOString();
    services.db
      .query(
        `UPDATE contracts SET
          title = COALESCE(?1, title),
          contract_number = COALESCE(?2, contract_number),
          counterparty_name = COALESCE(?3, counterparty_name),
          transaction_date = COALESCE(?4, transaction_date),
          amount_minor = CASE WHEN ?5 = 1 THEN ?6 ELSE amount_minor END,
          updated_at = ?7
         WHERE id = ?8`
      )
      .run(
        body.title ?? null,
        body.contractNumber ?? null,
        body.counterpartyName ?? null,
        body.transactionDate ?? null,
        body.amountMinor !== undefined ? 1 : 0,
        body.amountMinor ?? null,
        nowIso,
        id
      );

    return c.json({ ok: true });
  });

  r.post("/:id/documents", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "act");
    const contentType = c.req.header("content-type") ?? "";
    let filename = "contract.pdf";
    let pdfBytes: Uint8Array;

    if (contentType.includes("multipart/form-data")) {
      const form = await c.req.formData();
      const file = form.get("file");
      if (!(file instanceof File)) {
        throw new HttpError(400, "MISSING_FILE", "PDF file is required");
      }
      filename = file.name || "contract.pdf";
      pdfBytes = new Uint8Array(await file.arrayBuffer());
    } else {
      const body = z
        .object({
          filename: z.string().min(1).max(255),
          pdfBase64: z.string().min(1),
        })
        .parse(await c.req.json());
      filename = body.filename;
      pdfBytes = new Uint8Array(Buffer.from(body.pdfBase64, "base64"));
    }

    const res = uploadContractPdf(toWorkflowDeps(services), {
      tenantId: session.tenantId,
      contractId: id,
      actorUserId: session.userId,
      actorRole: session.role,
      filename,
      pdfBytes,
    });
    return c.json(res, 201);
  });

  r.get("/:id/documents/:version", (c) => {
    const session = requireSession(c);
    const id = c.req.param("id");
    const version = Number(c.req.param("version"));
    requireContractAccess(services.db, session, id, "read");

    // The final PDF once the contract is signed; else the frozen or draft PDF
    const docRow = services.db
      .query("SELECT * FROM contract_documents WHERE contract_id = ?1 AND version = ?2")
      .get(id, version) as {
      original_filename: string;
      sha256: string;
      storage_key: string;
      wrapped_dek_json: string;
      encryption_key_version: number;
      is_frozen: number;
      frozen_pdf_sha256: string | null;
      frozen_storage_key: string | null;
      frozen_wrapped_dek_json: string | null;
      final_pdf_sha256: string | null;
      final_storage_key: string | null;
      final_wrapped_dek_json: string | null;
    } | null;
    if (!docRow) throw new HttpError(404, "DOCUMENT_NOT_FOUND", "Document version not found");

    let pdfBytes: Uint8Array;
    const finalPdf = latestFinalPdf(services, id, version);
    if (finalPdf) {
      pdfBytes = finalPdf.bytes;
    } else if (docRow.is_frozen && docRow.frozen_storage_key && docRow.frozen_wrapped_dek_json) {
      pdfBytes = services.blobStore.getBlob(
        docRow.frozen_storage_key,
        docRow.frozen_wrapped_dek_json,
        { tenantId: session.tenantId, objectId: id, version, contentType: "application/pdf-frozen" },
        docRow.frozen_pdf_sha256 ?? undefined,
        docRow.encryption_key_version
      );
    } else {
      pdfBytes = services.blobStore.getBlob(
        docRow.storage_key,
        docRow.wrapped_dek_json,
        { tenantId: session.tenantId, objectId: id, version, contentType: "application/pdf" },
        docRow.sha256,
        docRow.encryption_key_version
      );
    }

    return new Response(pdfBytes.slice().buffer, {
      status: 200,
      headers: {
        "Content-Type": "application/pdf",
        "Content-Disposition": formatContentDisposition("inline", docRow.original_filename),
      },
    });
  });

  r.post("/:id/stamps", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "act");
    const body = z
      .object({
        fields: z.array(
          z.object({
            fieldId: z.string().min(1),
            pageIndex: z.number().int().min(0),
            fieldType: z.enum([
              "personal_round",
              "company_round",
              "company_square",
              "date_stamp",
              "title_stamp",
              "handwritten_signature",
              "custom_image",
              "text",
              "date",
              "checkbox",
            ]),
            signerId: z.string().min(1),
            xNorm: z.number().min(0).max(1),
            yNorm: z.number().min(0).max(1),
            widthNorm: z.number().gt(0).max(1),
            heightNorm: z.number().gt(0).max(1),
            rotationDeg: z.number().min(-360).max(360).default(0),
            appearanceConfig: z.record(z.string(), z.unknown()).default({}),
          })
        ),
      })
      .parse(await c.req.json());

    // Sanitize any custom SVG if provided
    const cleanedFields = body.fields.map((f) => {
      const cfg = { ...f.appearanceConfig };
      if (typeof cfg["customSvg"] === "string") {
        cfg["customSvg"] = sanitizeSvg(cfg["customSvg"]);
      }
      return {
        ...f,
        appearanceConfig: cfg,
      };
    });

    saveStampFields(toWorkflowDeps(services), {
      tenantId: session.tenantId,
      contractId: id,
      fields: cleanedFields,
    });
    return c.json({ ok: true, count: cleanedFields.length });
  });

  r.post("/:id/signers", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "act");
    const body = z
      .object({
        sequence: z.number().int().positive(),
        roleLabel: z.string().min(1).max(64).default("Signer"),
        displayName: z.string().min(1).max(120),
        organizationName: z.string().max(120).default(""),
        title: z.string().max(120).optional(),
        emailNormalized: EmailSchema,
        chatService: ChatServiceSchema.optional(),
        chatId: ChatIdSchema.optional(),
        identityAssuranceMethod: z.string().min(1).max(64),
        identityAssuranceNote: z.string().max(500).default(""),
      })
      .refine((v) => (v.chatService === undefined) === (v.chatId === undefined), {
        message: CHAT_PAIR_MESSAGE,
      })
      .parse(await c.req.json());
    const chat = chatContact(body.chatService, body.chatId);
    if (services.db.query("SELECT 1 FROM contract_viewers WHERE contract_id = ?1 AND email_normalized = ?2").get(id, body.emailNormalized)) {
      throw new HttpError(409, "VIEWER_CONFLICT", "このメールアドレスは、受取人にすでにいます。");
    }

    const res = addContractSigner(toWorkflowDeps(services), {
      tenantId: session.tenantId,
      contractId: id,
      sequence: body.sequence,
      roleLabel: body.roleLabel,
      displayName: body.displayName,
      organizationName: body.organizationName,
      ...(body.title !== undefined ? { title: body.title } : {}),
      emailNormalized: body.emailNormalized,
      ...(chat ? { chat } : {}),
      identityAssuranceMethod: body.identityAssuranceMethod,
      identityAssuranceNote: body.identityAssuranceNote,
      checkedByUserId: session.userId,
    });
    return c.json(res, 201);
  });

  r.post("/:id/viewers", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "act");
    const body = z.object({ email: EmailSchema, displayName: z.string().trim().min(1).max(120).nullable().optional() }).parse(await c.req.json());
    return c.json({ viewer: addViewer(services.db, session, id, { email: body.email, displayName: body.displayName ?? null }) }, 201);
  });

  r.delete("/:id/viewers/:viewerId", (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "act");
    removeViewer(services.db, session, id, c.req.param("viewerId"));
    return c.body(null, 204);
  });

  r.delete("/:id/signers/:signerId", (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const contractId = c.req.param("id");
    const signerId = c.req.param("signerId");

    const contract = requireContractAccess(services.db, session, contractId, "act");
    assertDraftMutable(contract.status);

    const signer = services.db
      .query("SELECT id FROM contract_signers WHERE id = ?1 AND contract_id = ?2")
      .get(signerId, contractId) as { id: string } | null;
    if (!signer) throw new HttpError(404, "SIGNER_NOT_FOUND", "Signer not found");

    const tx = services.db.transaction(() => {
      services.db
        .query(
          "DELETE FROM stamp_fields WHERE contract_id = ?1 AND document_version = ?2 AND signer_id = ?3 AND frozen_at IS NULL"
        )
        .run(contractId, contract.current_version, signerId);
      services.db
        .query("DELETE FROM contract_signers WHERE id = ?1 AND contract_id = ?2")
        .run(signerId, contractId);
    });
    tx();

    return c.json({ ok: true });
  });

  r.post("/:id/signers/:signerId/passkeys/reset", (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    // A reset lets a new passkey sign as this counterparty: gate it like other high-risk operations.
    requireRecentReauth(session);
    requireContractAccess(services.db, session, c.req.param("id"), "act");
    const res = resetSignerPasskeys(toWorkflowDeps(services), {
      tenantId: session.tenantId,
      contractId: c.req.param("id"),
      contractSignerId: c.req.param("signerId"),
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
    });
    return c.json(res);
  });

  r.post("/:id/prepare", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "act");
    const res = await prepareAndFreezeContract(toWorkflowDeps(services), {
      tenantId: session.tenantId,
      contractId: id,
      actorUserId: session.userId,
      actorRole: session.role,
    });
    return c.json(res);
  });

  r.post("/:id/invites", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const contractId = c.req.param("id");
    requireContractAccess(services.db, session, contractId, "act");
    const body = z
      .object({
        contractSignerId: z.string().min(1),
        deliveryChannel: z.enum(["link", "in_person", "email"]).default("link"),
        deliveryTarget: z.string().max(255).default(""),
      })
      .parse(await c.req.json());

    const actor = { tenantId: session.tenantId, userId: session.userId, role: session.role, authMethod: session.authMethod };

    if (body.deliveryChannel === "email") {
      const notifier = services.mailNotifier;
      if (!notifier) throw new HttpError(409, "MAIL_SENDING_DISABLED", "メールの送信は有効になっていません。");
      try {
        const { outcome, expiresAt } = await notifier.sendInvite({ contractId, contractSignerId: body.contractSignerId, actor, limit: true });
        return c.json({ expiresAt, delivery: outcome.ok ? { ok: true } : { ok: false, command: outcome.command, response: outcome.response } }, 201);
      } catch (e) {
        throw mailHttpError(e);
      }
    }

    let signer;
    try {
      signer = loadInviteSubject(services.db, { tenantId: session.tenantId, contractId, contractSignerId: body.contractSignerId });
    } catch (e) {
      throw mailHttpError(e);
    }
    const issued = issueSignatureInvite(services.db, {
      contractSignerId: signer.id,
      deliveryChannel: body.deliveryChannel,
      deliveryTarget: body.deliveryTarget,
    });
    auditInviteIssued(services.db, actor, signer, issued, body.deliveryChannel);

    const signUrl = `${services.config.expectedOrigin}/sign/${issued.rawToken}`;
    return c.json(
      {
        inviteId: issued.inviteId,
        token: issued.rawToken,
        signUrl,
        expiresAt: issued.expiresAt,
        inviteMessage: inviteMessageOf(signer, signUrl, issued.expiresAt),
      },
      201
    );
  });

  r.post("/:id/invites/email-uninvited", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    requireContractAccess(services.db, session, c.req.param("id"), "act");
    const notifier = services.mailNotifier;
    if (!notifier) throw new HttpError(409, "MAIL_SENDING_DISABLED", "メールの送信は有効になっていません。");
    try {
      const results = await notifier.inviteUninvited(c.req.param("id"), {
        tenantId: session.tenantId, userId: session.userId, role: session.role, authMethod: session.authMethod,
      });
      return c.json({ results: results.map((x) => ({ contractSignerId: x.contractSignerId, ok: x.outcome.ok })) }, 201);
    } catch (e) {
      throw mailHttpError(e);
    }
  });

  r.post("/:id/mail/completion", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    requireContractAccess(services.db, session, c.req.param("id"), "act");
    const notifier = services.mailNotifier;
    if (!notifier) throw new HttpError(409, "MAIL_SENDING_DISABLED", "メールの送信は有効になっていません。");
    try {
      const results = await notifier.resendCompletion(c.req.param("id"), {
        tenantId: session.tenantId, userId: session.userId, role: session.role, authMethod: session.authMethod,
      });
      return c.json({
        results: results.map((x) => ({ to: x.to, kind: x.kind, ok: x.outcome.ok, ...(x.outcome.ok ? {} : { command: x.outcome.command, response: x.outcome.response }) })),
      });
    } catch (e) {
      if (e instanceof MailResendLimitError) throw new HttpError(429, "MAIL_RESEND_LIMIT", "締結完了のメールの送り直しは、1 分に 1 回までです。");
      throw mailHttpError(e);
    }
  });

  // Lets the issuer retry when the last consent was recorded but the final PDF or the evidence could not be made.
  r.post("/:id/finalize", async (c) => {
    const session = requireSession(c, ["owner", "admin"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "act");
    return c.json(await finalizeContractIfAllSigned(toWorkflowDeps(services), id));
  });

  r.post("/:id/cancel", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    const contract = requireContractAccess(services.db, session, id, "act");
    const body = z
      .object({ reason: z.string().min(1).max(300).default("cancelled by operator") })
      .parse(await c.req.json().catch(() => ({})));

    assertContractTransition(contract.status, "CANCELLED");
    const nowIso = new Date().toISOString();
    services.db.query("UPDATE contracts SET status = 'CANCELLED', updated_at = ?1 WHERE id = ?2").run(
      nowIso,
      id
    );

    appendAuditEvent(services.db, {
      tenantId: session.tenantId,
      actorId: session.userId,
      actorRole: session.role,
      authMethod: session.authMethod,
      eventType: "CONTRACT_CANCELLED",
      objectType: "contract",
      objectId: id,
      documentVersion: contract.current_version,
      metadata: { reason: body.reason },
    });

    return c.json({ ok: true, status: "CANCELLED" });
  });

  r.get("/:id/stages", (c) => {
    const session = requireSession(c);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "read");

    const events = services.db
      .query(
        `SELECT sequence, id, event_type, actor_id, actor_role, auth_method, object_type, object_id,
                document_version, document_sha256, intent_event_id, time_source, event_hash, created_at
         FROM audit_events
         WHERE ${CONTRACT_AUDIT_SCOPE_WHERE}
         ORDER BY sequence ASC`
      )
      .all(session.tenantId, id);

    return c.json({ events });
  });

  r.get("/:id/completion-certificate", (c) => {
    const session = requireSession(c);
    const id = c.req.param("id");
    const format = c.req.query("format") ?? "json";
    requireContractAccess(services.db, session, id, "read");

    const certs = services.db
      .query(
        "SELECT * FROM agreement_completion_certificates WHERE contract_id = ?1 ORDER BY certificate_version DESC"
      )
      .all(id) as Array<{
      id: string;
      certificate_version: number;
      certificate_json_blob_ref: string;
      certificate_json_wrapped_dek: string;
      certificate_pdf_blob_ref: string;
      certificate_pdf_wrapped_dek: string;
      canonical_payload_sha256: string;
      certificate_pdf_sha256: string;
      issued_at: string;
      supersedes_certificate_id: string | null;
      issue_reason: string | null;
    }>;

    if (certs.length === 0) {
      throw new HttpError(404, "CERTIFICATE_NOT_ISSUED", "Completion certificate not yet issued");
    }

    if (format === "history") {
      return c.json({
        history: certs.map((ct) => ({
          id: ct.id,
          certificateVersion: ct.certificate_version,
          canonicalPayloadSha256: ct.canonical_payload_sha256,
          certificatePdfSha256: ct.certificate_pdf_sha256,
          issuedAt: ct.issued_at,
          supersedesCertificateId: ct.supersedes_certificate_id,
          issueReason: ct.issue_reason,
        })),
      });
    }

    const latest = certs[0]!;
    if (format === "pdf") {
      const pdfBytes = latestCompletionCertificatePdf(services, id)!.bytes;
      return new Response(pdfBytes.slice().buffer, {
        status: 200,
        headers: {
          "Content-Type": "application/pdf",
          "Content-Disposition": `attachment; filename="completion-certificate-v${latest.certificate_version}.pdf"`,
        },
      });
    }

    const jsonBytes = services.blobStore.getBlob(
      latest.certificate_json_blob_ref,
      latest.certificate_json_wrapped_dek,
      {
        tenantId: session.tenantId,
        objectId: latest.id,
        version: latest.certificate_version,
        contentType: "application/json",
      },
      latest.canonical_payload_sha256
    );
    return c.json(JSON.parse(Buffer.from(jsonBytes).toString("utf8")));
  });

  r.post("/:id/completion-certificate/issue", async (c) => {
    const session = requireSession(c, ["owner", "admin", "operator"]);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "act");
    const body = z
      .object({
        reissue: z.boolean().optional(),
        reason: z.string().min(1).max(300).optional(),
      })
      .parse(await c.req.json().catch(() => ({})));

    let supersedesCertificateId: string | null = null;
    if (body.reissue) {
      const latest = services.db
        .query(
          "SELECT id FROM agreement_completion_certificates WHERE contract_id = ?1 ORDER BY certificate_version DESC LIMIT 1"
        )
        .get(id) as { id: string } | null;
      if (latest) supersedesCertificateId = latest.id;
    }

    const cert = await issueCompletionCertificate(services.db, services.blobStore, {
      contractId: id,
      issuedByUserId: session.userId,
      issuedByRole: session.role,
      supersedesCertificateId,
      issueReason: body.reason ?? null,
    });
    return c.json({
      id: cert.id,
      certificateVersion: cert.certificateVersion,
      canonicalPayloadSha256: cert.canonicalPayloadSha256,
      certificatePdfSha256: cert.certificatePdfSha256,
      supersedesCertificateId: cert.canonicalPayload.supersedesCertificateId,
    });
  });

  r.get("/:id/completion-notice", (c) => {
    const session = requireSession(c);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "read");

    const parts = completionNoticeParts(services, id, `${services.config.expectedOrigin}/signer`);
    if (!parts) throw new HttpError(409, "CONTRACT_NOT_COMPLETED", "The contract has not been completed yet");
    const viewers = listViewers(services.db, id);
    const ctx = services.db
      .query("SELECT t.name AS tenant_name, u.display_name AS name, u.email_normalized AS email FROM contracts c JOIN tenants t ON t.id = c.tenant_id LEFT JOIN users u ON u.id = c.assignee_user_id AND u.status = 'active' WHERE c.id = ?1")
      .get(id) as { tenant_name: string; name: string | null; email: string | null };
    return c.json({
      message: buildCompletionNoticeMessage({ ...parts.input, attachments: "copy" }),
      viewerText: viewers.length ? buildViewerCompletionNoticeMessage({ ...parts.input, assignee: ctx.name && ctx.email ? { displayName: ctx.name, email: ctx.email } : null, organizationName: ctx.tenant_name, attachments: "copy" }) : null,
      viewerRecipients: viewers.map((v) => v.email),
    });
  });

  r.get("/:id/evidence", (c) => {
    const session = requireSession(c);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "read");

    const zip = sealedEvidenceZip(services, id);
    if (!zip) throw new HttpError(404, "EVIDENCE_NOT_FOUND", "Evidence package not sealed yet");
    return new Response(zip.bytes.slice().buffer, {
      status: 200,
      headers: {
        "Content-Type": "application/zip",
        "Content-Disposition": `attachment; filename="${zip.filename}"`,
      },
    });
  });

  r.get("/:id/evidence.ots", (c) => {
    const session = requireSession(c);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "read");
    const proof = bitcoinProofOf(services.db, id);
    if (!proof) throw new HttpError(404, "BITCOIN_PROOF_NOT_FOUND", "No Bitcoin proof for this evidence package");
    return new Response(proof.slice().buffer, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": `attachment; filename="evidence-contract-${id}.zip.ots"`,
      },
    });
  });

  r.get("/:id/evidence.ers", (c) => {
    const session = requireSession(c);
    const id = c.req.param("id");
    requireContractAccess(services.db, session, id, "read");
    const record = evidenceRecordOf(services.db, id);
    if (!record) throw new HttpError(404, "EVIDENCE_RECORD_NOT_FOUND", "No evidence record for this evidence package");
    return new Response(record.slice().buffer, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": `attachment; filename="evidence-contract-${id}.zip.ers"`,
      },
    });
  });

  return r;
}
