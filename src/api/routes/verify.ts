import { Hono } from "hono";
import { z } from "zod";
import { dkimKeyName } from "../../email/name-class.ts";
import { getEmailConfirmSettings } from "../../email/store.ts";
import { loadAccreditedTsaList } from "../../evidence/accredited-tsa.ts";
import { auditRowsOf, verifyAuditChain, type StoredAuditEvent } from "../../evidence/audit-chain.ts";
import { isBitcoinAnchorEnabled } from "../../evidence/bitcoin/anchor-store.ts";
import { DEFAULT_BITCOIN_NETWORK, defaultHeaderCache, fetchHeaderAnswers } from "../../evidence/bitcoin/network.ts";
import { lookUpDkimKeys, MAX_DKIM_KEY_LOOKUPS } from "../../evidence/email-check.ts";
import { bundledTsaRootPems } from "../../evidence/tsa.ts";
import { registeredCustomTsaRootPems } from "../../evidence/tsa-settings.ts";
import { requireSession } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

/** The verify page shows the server's message as it comes. */
export const VERIFY_RATE_LIMITED_MESSAGE = "検証のための問い合わせが多すぎます。1 分ほど待ってからもう一度お試しください。";

let lookupBusy = false;

/**
 * One Bitcoin lookup at a time across requests: each can wait on the explorers for up to two requests of timeoutMs.
 * Returns the release, or null while another request is looking up.
 */
export function claimBitcoinLookup(): (() => void) | null {
  if (lookupBusy) return null;
  lookupBusy = true;
  return () => {
    lookupBusy = false;
  };
}

const isDkimKeyName = (name: string) => {
  const at = name.indexOf("._domainkey.");
  return at > 0 && dkimKeyName({ s: name.slice(0, at), d: name.slice(at + "._domainkey.".length) }) === name;
};

/**
 * What the verify page needs from the server. The package is verified in the browser (web/src/verify) and never sent:
 * these routes see block heights and DNS names only.
 */
export function createVerifyAndAuditRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

  r.get("/verify/settings", (c) => {
    requireSession(c);
    return c.json({
      // Not only the current TSA's: a package sealed under an earlier custom root stays valid.
      trustedTsaRootPems: [...bundledTsaRootPems(), ...registeredCustomTsaRootPems(services.db)],
      accreditedList: loadAccreditedTsaList(services.config.dataDir),
    });
  });

  // The answer is part of the verifier's Bitcoin input: headerAnswers, or a note saying why there are none.
  r.post("/verify/bitcoin-headers", async (c) => {
    requireSession(c);
    const { heights } = z.object({ heights: z.array(z.number().int().min(0)).min(1).max(3) }).parse(await c.req.json());
    if (!isBitcoinAnchorEnabled(services.db)) return c.json({ notes: ["BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER"] });
    const release = claimBitcoinLookup();
    // Skipped, not queued: the anchor stays unchecked (indeterminate), which never changes the overall status.
    if (!release) return c.json({ notes: ["BITCOIN_LOOKUP_BUSY"] });
    try {
      // Only block heights go out, to the fixed explorers; answers without an error are cached for 24 hours, failures are not.
      const network = services.bitcoinNetwork ?? DEFAULT_BITCOIN_NETWORK;
      return c.json({ headerAnswers: await fetchHeaderAnswers(heights, network.explorers, network, defaultHeaderCache) });
    } finally {
      release();
    }
  });

  r.post("/verify/dkim-keys", async (c) => {
    requireSession(c);
    const { names } = z
      .object({ names: z.array(z.string().refine(isDkimKeyName, "Not a DKIM key name (<selector>._domainkey.<domain>)")).min(1).max(MAX_DKIM_KEY_LOOKUPS) })
      .parse(await c.req.json());
    return c.json({ answers: getEmailConfirmSettings(services.db).enabled ? await lookUpDkimKeys(names, services.mail.resolveTxt) : null });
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
