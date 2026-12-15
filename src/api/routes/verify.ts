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
import { registeredCustomTsaRootPems } from "../../evidence/tsa-settings.ts";
import { SHA256_HEX, verifyEvidencePackageOffline, type BitcoinVerifyInput, type LongTermVerifyInput } from "../../evidence/verifier.ts";
import { HttpError, requireSession } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

const MAX_EVIDENCE_RECORD_BYTES = 1024 * 1024;

/** A package too large for this server can still be checked with the CLI, which has no size cap. */
export const VERIFY_TOO_LARGE_MESSAGE =
  "この ZIP は大きいため、この画面では確かめられません。コマンドの検証器（cli/verify.ts）で確かめてください。";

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

/** The bytes of a non-empty file part within a byte limit, or undefined when the part is absent. */
async function filePart(form: FormData, name: string, maxBytes: number, code: string, message: string): Promise<Uint8Array | undefined> {
  const part = form.get(name);
  if (part === null) return undefined;
  if (!(part instanceof File) || part.size === 0) throw new HttpError(400, "VALIDATION_ERROR", `${name} must be a non-empty file part`);
  if (part.size > maxBytes) throw new HttpError(413, code, message);
  return new Uint8Array(await part.arrayBuffer());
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
      throw new HttpError(400, "INVALID_MULTIPART", "Request body is not valid multipart/form-data");
    }

    const maxPackage = APP_PROTOCOL_CONSTANTS.MAX_EVIDENCE_PACKAGE_BYTES;
    const zipBytes = await filePart(form, "package", maxPackage, "PACKAGE_TOO_LARGE", VERIFY_TOO_LARGE_MESSAGE);
    if (!zipBytes) throw new HttpError(400, "VALIDATION_ERROR", "package (the evidence ZIP) is required");
    const fields = z
      .object({
        packageSha256: z.string().regex(SHA256_HEX).optional(),
        trustedSignerKeyFingerprints: z.array(z.string().regex(SHA256_HEX)).optional(),
        bitcoinLookup: z.enum(["true", "false"]).optional(),
      })
      .parse({
        packageSha256: form.get("packageSha256") ?? undefined,
        trustedSignerKeyFingerprints: form.has("trustedSignerKeyFingerprints") ? form.getAll("trustedSignerKeyFingerprints") : undefined,
        bitcoinLookup: form.get("bitcoinLookup") ?? undefined,
      });
    const evidenceRecord = await filePart(form, "evidenceRecord", MAX_EVIDENCE_RECORD_BYTES, "EVIDENCE_RECORD_TOO_LARGE", "Evidence record exceeds size limit");
    const pdf = await filePart(form, "pdf", maxPackage, "PDF_TOO_LARGE", "PDF exceeds size limit");
    const longTerm: LongTermVerifyInput = { ...(evidenceRecord ? { evidenceRecord } : {}), ...(pdf ? { pdf } : {}) };

    const bitcoin: BitcoinVerifyInput = {};
    const otsProof = await filePart(form, "ots", MAX_OTS_PROOF_BYTES, "OTS_PROOF_TOO_LARGE", "OpenTimestamps proof exceeds size limit");
    if (otsProof) {
      bitcoin.otsProof = otsProof;
      if (fields.bitcoinLookup === "true") {
        if (isBitcoinAnchorEnabled(services.db)) {
          // Only block heights go out, to the fixed explorers; answers are cached for 24 hours. Before the slot: this waits
          // on the network (two requests of timeoutMs each, 20 s by default), not on CPU, and must not keep others waiting.
          const network = services.bitcoinNetwork ?? DEFAULT_BITCOIN_NETWORK;
          bitcoin.headerAnswers = await fetchHeaderAnswers(
            bitcoinHeightsForLookup(otsProof, sha256Hex(zipBytes), 3),
            network.explorers,
            network,
            defaultHeaderCache
          );
        } else {
          bitcoin.notes = ["BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER"];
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
    try {
      const report = await verifyEvidencePackageOffline(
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
        { capInflatedSize: true }
      );
      return c.json(report);
    } finally {
      release();
    }
  });

  // The whole chain is checked one record at a time; only one page of records, newest first, is returned.
  r.get("/audit/events", (c) => {
    const session = requireSession(c, ["owner", "admin", "operator", "auditor"]);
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
