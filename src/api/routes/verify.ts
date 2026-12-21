import { Hono } from "hono";
import { z } from "zod";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { sha256Hex } from "../../crypto/hashing.ts";
import { auditRowsOf, verifyAuditChain, type StoredAuditEvent } from "../../evidence/audit-chain.ts";
import { bitcoinHeightsForLookup } from "../../evidence/bitcoin/anchor-check.ts";
import { isBitcoinAnchorEnabled } from "../../evidence/bitcoin/anchor-store.ts";
import { DEFAULT_BITCOIN_NETWORK, defaultHeaderCache, fetchHeaderAnswers } from "../../evidence/bitcoin/network.ts";
import { MAX_OTS_PROOF_BYTES } from "../../evidence/bitcoin/ots.ts";
import { loadAccreditedTsaList } from "../../evidence/accredited-tsa.ts";
import { markDkimKeysNotChecked, matchDkimKeysWithDns } from "../../evidence/email-check.ts";
import { getEmailConfirmSettings } from "../../email/store.ts";
import { registeredCustomTsaRootPems } from "../../evidence/tsa-settings.ts";
import { SHA256_HEX, type BitcoinVerifyInput, type EvidenceVerificationReport, type LongTermVerifyInput } from "../../evidence/verifier.ts";
import { verifyPackageInChild } from "../../evidence/verify-child.ts";
import { HttpError, requireSession } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

const MAX_EVIDENCE_RECORD_BYTES = 1024 * 1024;

/** A package too large for this server can still be checked with the CLI, which has no size cap. */
export const VERIFY_TOO_LARGE_MESSAGE =
  "この ZIP は大きいため、この画面では確かめられません。コマンドの検証器（cli/verify.ts）で確かめてください。";
/** The verify page shows the server's message as it comes. */
export const VERIFY_RATE_LIMITED_MESSAGE = "検証の回数が多すぎます。1 分ほど待ってからもう一度お試しください。";

let verifyBusy = false;

/**
 * One package at a time: one can inflate up to MAX_EVIDENCE_UNCOMPRESSED_BYTES and take seconds of CPU.
 * Returns the release, or null while another request holds the slot.
 */
export function claimVerifySlot(): (() => void) | null {
  if (verifyBusy) return null;
  verifyBusy = true;
  return () => {
    verifyBusy = false;
  };
}

let lookupBusy = false;

/**
 * One Bitcoin lookup at a time across requests: it runs before the verify slot, and each can wait on the explorers for up
 * to two requests of timeoutMs. Returns the release, or null while another request is looking up.
 */
export function claimBitcoinLookup(): (() => void) | null {
  if (lookupBusy) return null;
  lookupBusy = true;
  return () => {
    lookupBusy = false;
  };
}

/**
 * The bytes of a non-empty file part within a byte limit, or undefined when the part is absent. The messages are
 * Japanese: the verify page shows them as they come.
 */
async function filePart(
  form: FormData,
  name: string,
  label: string,
  maxBytes: number,
  code: string,
  tooLargeMessage: string
): Promise<Uint8Array | undefined> {
  const part = form.get(name);
  if (part === null) return undefined;
  if (!(part instanceof File) || part.size === 0) {
    throw new HttpError(400, "VALIDATION_ERROR", `${label}は、空でないファイルを選んでください（部分 ${name}）。`);
  }
  if (part.size > maxBytes) throw new HttpError(413, code, tooLargeMessage);
  return new Uint8Array(await part.arrayBuffer());
}

/** A 64-hex SHA-256 text part, with the message the verify page shows. */
function sha256Text(what: string) {
  const error = `${what}は 64 文字の16進数で入力してください。`;
  return z.string({ error }).regex(SHA256_HEX, { error });
}

export function createVerifyAndAuditRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

  r.post("/verify/package", async (c) => {
    if (!/^multipart\/form-data\b/i.test(c.req.header("content-type") ?? "")) {
      throw new HttpError(415, "UNSUPPORTED_MEDIA_TYPE", "Send the package as multipart/form-data (the ZIP in the part named package)");
    }
    let form: FormData;
    try {
      form = await c.req.formData();
    } catch {
      throw new HttpError(400, "INVALID_MULTIPART", "要求の本文が multipart/form-data として読めません。");
    }

    const maxPackage = APP_PROTOCOL_CONSTANTS.MAX_EVIDENCE_PACKAGE_BYTES;
    const zipBytes = await filePart(form, "package", "証拠パッケージ（ZIP）", maxPackage, "PACKAGE_TOO_LARGE", VERIFY_TOO_LARGE_MESSAGE);
    if (!zipBytes) throw new HttpError(400, "VALIDATION_ERROR", "証拠パッケージ（ZIP）を選んでください（部分 package）。");
    const fields = z
      .object({
        packageSha256: sha256Text("完了通知の ZIP の SHA-256").optional(),
        trustedSignerKeyFingerprints: z.array(sha256Text("署名者の鍵の指紋")).optional(),
        bitcoinLookup: z.enum(["true", "false"], { error: "bitcoinLookup は true か false で送ってください。" }).optional(),
      })
      .parse({
        packageSha256: form.get("packageSha256") ?? undefined,
        trustedSignerKeyFingerprints: form.has("trustedSignerKeyFingerprints") ? form.getAll("trustedSignerKeyFingerprints") : undefined,
        bitcoinLookup: form.get("bitcoinLookup") ?? undefined,
      });
    const evidenceRecord = await filePart(
      form,
      "evidenceRecord",
      "取り直しの記録（.ers）",
      MAX_EVIDENCE_RECORD_BYTES,
      "EVIDENCE_RECORD_TOO_LARGE",
      "取り直しの記録（.ers）が大きすぎます（1 MiB まで）。"
    );
    const pdf = await filePart(form, "pdf", "完成 PDF", maxPackage, "PDF_TOO_LARGE", "完成 PDF が大きすぎます（32 MiB まで）。");
    const longTerm: LongTermVerifyInput = { ...(evidenceRecord ? { evidenceRecord } : {}), ...(pdf ? { pdf } : {}) };

    const bitcoin: BitcoinVerifyInput = {};
    const otsProof = await filePart(
      form,
      "ots",
      "Bitcoin への記録の証明（.ots）",
      MAX_OTS_PROOF_BYTES,
      "OTS_PROOF_TOO_LARGE",
      "Bitcoin への記録の証明（.ots）が大きすぎます（64 KiB まで）。"
    );
    if (otsProof) {
      bitcoin.otsProof = otsProof;
      if (fields.bitcoinLookup === "true") {
        if (!isBitcoinAnchorEnabled(services.db)) {
          bitcoin.notes = ["BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER"];
        } else {
          const releaseLookup = claimBitcoinLookup();
          if (!releaseLookup) {
            // Skipped, not queued: the anchor stays unchecked (indeterminate), which never changes the overall status.
            bitcoin.notes = ["BITCOIN_LOOKUP_BUSY"];
          } else {
            // Only block heights go out, to the fixed explorers; answers without an error are cached for 24 hours, failures
            // are not. Before the verify slot: this waits on the network (two requests of timeoutMs each, 20 s by
            // default), not on CPU, so it must not keep others' verification waiting.
            try {
              const network = services.bitcoinNetwork ?? DEFAULT_BITCOIN_NETWORK;
              bitcoin.headerAnswers = await fetchHeaderAnswers(
                bitcoinHeightsForLookup(otsProof, sha256Hex(zipBytes), 3),
                network.explorers,
                network,
                defaultHeaderCache
              );
            } finally {
              releaseLookup();
            }
          }
        }
      }
    }

    // Claimed only now, with the whole body in: a slow sender holds no slot. A second request is refused, not queued.
    const release = claimVerifySlot();
    if (!release) {
      return c.json(
        { error: "VERIFY_BUSY", message: "ほかの検証を処理中です。少し待ってからもう一度お試しください。" },
        503,
        { "Retry-After": "5" }
      );
    }
    let report: EvidenceVerificationReport;
    try {
      // In a child process with limits, never here: a crafted package can make a parser take GiB (pdf-lib has no bound).
      report = await verifyPackageInChild(
        [
          { zipBytes },
          {
            accreditedList: loadAccreditedTsaList(services.config.dataDir),
            // Not only the current TSA's: a package sealed under an earlier custom root stays valid.
            trustedTsaRootPems: registeredCustomTsaRootPems(services.db),
            ...(fields.packageSha256 ? { packageSha256: fields.packageSha256 } : {}),
            ...(fields.trustedSignerKeyFingerprints ? { trustedSignerKeyFingerprints: fields.trustedSignerKeyFingerprints } : {}),
          },
          bitcoin,
          longTerm,
          { capInflatedSize: true },
        ],
        services.verifyLimits
      );
    } finally {
      release();
    }
    // After the slot, as the Bitcoin lookup comes before it: this waits on DNS, not on CPU. Only key names go out.
    return c.json(
      getEmailConfirmSettings(services.db).enabled
        ? await matchDkimKeysWithDns(report, services.mail.resolveTxt)
        : markDkimKeysNotChecked(report, "このサーバーでは鍵を DNS で確かめていません。コマンドの検証器で確かめてください。")
    );
  });

  // The whole chain is checked one record at a time; only one page of records, newest first, is returned.
  r.get("/audit/events", (c) => {
    // The whole tenant's log names every contract: operators see only their own contracts.
    const session = requireSession(c, ["owner", "admin", "auditor"]);
    const q = z
      .object({
        limit: z.coerce.number().int().min(1).max(1000).default(200),
        beforeSequence: z.coerce.number().int().min(1).optional(),
      })
      .parse(c.req.query());
    const chainCheck = verifyAuditChain(auditRowsOf(services.db, session.tenantId));
    const rows = services.db
      .query("SELECT * FROM audit_events WHERE tenant_id = ?1 AND sequence < ?2 ORDER BY sequence DESC LIMIT ?3")
      .all(session.tenantId, q.beforeSequence ?? Number.MAX_SAFE_INTEGER, q.limit + 1) as StoredAuditEvent[];

    return c.json({
      chainStatus: chainCheck,
      hasMore: rows.length > q.limit,
      events: rows.slice(0, q.limit).map((ev) => ({
        sequence: ev.sequence,
        id: ev.id,
        eventType: ev.event_type,
        actorId: ev.actor_id,
        actorRole: ev.actor_role,
        authMethod: ev.auth_method,
        objectType: ev.object_type,
        objectId: ev.object_id,
        documentVersion: ev.document_version,
        documentSha256: ev.document_sha256,
        timeSource: ev.time_source,
        previousHash: ev.previous_hash,
        eventHash: ev.event_hash,
        createdAt: ev.created_at,
      })),
    });
  });

  return r;
}
