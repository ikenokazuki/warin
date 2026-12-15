import { Hono } from "hono";
import { z } from "zod";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { sha256Hex } from "../../crypto/hashing.ts";
import { verifyAuditChain, type StoredAuditEvent } from "../../evidence/audit-chain.ts";
import { bitcoinHeightsForLookup } from "../../evidence/bitcoin/anchor-check.ts";
import { isBitcoinAnchorEnabled } from "../../evidence/bitcoin/anchor-store.ts";
import { DEFAULT_BITCOIN_NETWORK, defaultHeaderCache, fetchHeaderAnswers } from "../../evidence/bitcoin/network.ts";
import { MAX_OTS_PROOF_BYTES } from "../../evidence/bitcoin/ots.ts";
import { loadAccreditedTsaList } from "../../evidence/accredited-tsa.ts";
import { getTsaSettings } from "../../evidence/tsa-settings.ts";
import { SHA256_HEX, verifyEvidencePackageOffline, type BitcoinVerifyInput } from "../../evidence/verifier.ts";
import { HttpError, requireSession } from "../middleware/security.ts";
import type { ApiServices, HonoAppEnv } from "../types.ts";

export function createVerifyAndAuditRoutes(services: ApiServices): Hono<HonoAppEnv> {
  const r = new Hono<HonoAppEnv>();

  r.post("/verify/package", async (c) => {
    const body = z
      .object({
        packageZipBase64: z.string().min(1),
        packageSha256: z.string().regex(SHA256_HEX).optional(),
        trustedSignerKeyFingerprints: z.array(z.string().regex(SHA256_HEX)).optional(),
        otsProofBase64: z.string().min(1).optional(),
        bitcoinLookup: z.boolean().optional(),
      })
      .parse(await c.req.json());

    const zipBytes = new Uint8Array(Buffer.from(body.packageZipBase64, "base64"));
    if (zipBytes.length > APP_PROTOCOL_CONSTANTS.MAX_EVIDENCE_PACKAGE_BYTES) {
      throw new HttpError(413, "PACKAGE_TOO_LARGE", "Evidence package exceeds size limit");
    }

    const bitcoin: BitcoinVerifyInput = {};
    if (body.otsProofBase64) {
      const otsProof = new Uint8Array(Buffer.from(body.otsProofBase64, "base64"));
      if (otsProof.length > MAX_OTS_PROOF_BYTES) {
        throw new HttpError(413, "OTS_PROOF_TOO_LARGE", "OpenTimestamps proof exceeds size limit");
      }
      bitcoin.otsProof = otsProof;
      if (body.bitcoinLookup) {
        if (isBitcoinAnchorEnabled(services.db)) {
          // Only block heights go out, to the fixed explorers; answers are cached for 24 hours.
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

    const tsaSettings = getTsaSettings(services.db);
    const report = await verifyEvidencePackageOffline(
      { zipBytes },
      {
        accreditedList: loadAccreditedTsaList(services.config.dataDir),
        ...(tsaSettings.kind === "custom" && tsaSettings.trustedRootPem ? { trustedTsaRootPem: tsaSettings.trustedRootPem } : {}),
        ...(body.packageSha256 ? { packageSha256: body.packageSha256 } : {}),
        ...(body.trustedSignerKeyFingerprints
          ? { trustedSignerKeyFingerprints: body.trustedSignerKeyFingerprints }
          : {}),
      },
      bitcoin
    );
    return c.json(report);
  });

  r.get("/audit/events", (c) => {
    const session = requireSession(c, ["owner", "admin", "operator", "auditor"]);
    const rows = services.db
      .query("SELECT * FROM audit_events WHERE tenant_id = ?1 ORDER BY sequence ASC")
      .all(session.tenantId) as StoredAuditEvent[];

    const chainCheck = verifyAuditChain(rows);

    return c.json({
      chainStatus: chainCheck,
      events: rows.map((ev) => ({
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
