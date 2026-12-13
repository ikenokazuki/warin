import { Hono } from "hono";
import { z } from "zod";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { verifyAuditChain, type StoredAuditEvent } from "../../evidence/audit-chain.ts";
import { SHA256_HEX, verifyEvidencePackageOffline } from "../../evidence/verifier.ts";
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
      })
      .parse(await c.req.json());

    const zipBytes = new Uint8Array(Buffer.from(body.packageZipBase64, "base64"));
    if (zipBytes.length > APP_PROTOCOL_CONSTANTS.MAX_EVIDENCE_PACKAGE_BYTES) {
      throw new HttpError(413, "PACKAGE_TOO_LARGE", "Evidence package exceeds size limit");
    }

    const report = await verifyEvidencePackageOffline(
      { zipBytes },
      {
        ...(body.packageSha256 ? { packageSha256: body.packageSha256 } : {}),
        ...(body.trustedSignerKeyFingerprints
          ? { trustedSignerKeyFingerprints: body.trustedSignerKeyFingerprints }
          : {}),
      }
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
