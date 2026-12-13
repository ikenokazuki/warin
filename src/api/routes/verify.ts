import { Hono } from "hono";
import { z } from "zod";
import { APP_PROTOCOL_CONSTANTS } from "../../config/env.ts";
import { encodeCanonicalCbor } from "../../crypto/canonicalization.ts";
import { sha256Hex, uuidv7 } from "../../crypto/hashing.ts";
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
        trustedPqcFingerprints: z.array(z.string().regex(SHA256_HEX)).optional(),
        trustedCaPems: z.array(z.string()).optional(),
        trustedSignerCredentialFingerprints: z.array(z.string().regex(SHA256_HEX)).optional(),
      })
      .parse(await c.req.json());

    const zipBytes = new Uint8Array(Buffer.from(body.packageZipBase64, "base64"));
    if (zipBytes.length > APP_PROTOCOL_CONSTANTS.MAX_UDS_FRAME_BYTES) {
      throw new HttpError(413, "PACKAGE_TOO_LARGE", "Evidence package exceeds size limit");
    }

    const report = await verifyEvidencePackageOffline(
      { zipBytes },
      {
        ...(body.trustedPqcFingerprints
          ? { trustedPqcFingerprints: body.trustedPqcFingerprints }
          : {}),
        ...(body.trustedCaPems ? { trustedCaPems: body.trustedCaPems } : {}),
        ...(body.trustedSignerCredentialFingerprints
          ? { trustedSignerCredentialFingerprints: body.trustedSignerCredentialFingerprints }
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
    const checkpoints = services.db
      .query("SELECT * FROM audit_checkpoints WHERE tenant_id = ?1 ORDER BY to_sequence DESC LIMIT 20")
      .all(session.tenantId);

    return c.json({
      chainStatus: chainCheck,
      checkpoints,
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

  r.post("/audit/checkpoint", async (c) => {
    const session = requireSession(c, ["owner", "admin", "auditor"]);
    const rows = services.db
      .query("SELECT * FROM audit_events WHERE tenant_id = ?1 ORDER BY sequence ASC")
      .all(session.tenantId) as StoredAuditEvent[];
    const chain = verifyAuditChain(rows);
    if (!chain.valid) {
      throw new HttpError(409, "AUDIT_CHAIN_BROKEN", chain.error ?? "Broken audit chain");
    }
    if (rows.length === 0) {
      throw new HttpError(400, "NO_AUDIT_EVENTS", "No audit events to checkpoint");
    }

    const pqcKey = services.db
      .query(
        "SELECT id, key_version FROM crypto_keys WHERE key_purpose = 'pqc-evidence-signing' AND retired_at IS NULL ORDER BY key_version DESC LIMIT 1"
      )
      .get() as { id: string; key_version: number } | null;
    if (!pqcKey) throw new HttpError(500, "PQC_KEY_MISSING", "Active PQC key missing");

    const fromSeq = rows[0]!.sequence;
    const toSeq = rows[rows.length - 1]!.sequence;
    const checkpointPayload = encodeCanonicalCbor({
      tenantId: session.tenantId,
      fromSequence: fromSeq,
      toSequence: toSeq,
      rootHash: chain.rootHash,
      eventCount: chain.checkedCount,
      createdAt: new Date().toISOString(),
    });
    const cpHash = sha256Hex(checkpointPayload);
    const cpId = uuidv7();

    const signed = await services.signerClient.send({
      op: "sign-audit-checkpoint",
      protocolVersion: APP_PROTOCOL_CONSTANTS.UDS_PROTOCOL_VERSION,
      operationId: `audit-cp-${cpId}`,
      requestNonce: crypto.randomUUID(),
      rootHash: cpHash,
      keyId: pqcKey.id,
      keyVersion: pqcKey.key_version,
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
      payloadLength: checkpointPayload.length,
      payloadBase64: Buffer.from(checkpointPayload).toString("base64"),
    });
    if (!signed.ok || signed.op !== "sign-audit-checkpoint") {
      throw new HttpError(500, "CHECKPOINT_SIGN_FAILED", signed.ok ? "bad op" : signed.message);
    }

    const createdAt = new Date().toISOString();
    services.db
      .query(
        `INSERT INTO audit_checkpoints (
          id, tenant_id, from_sequence, to_sequence, root_hash,
          pqc_key_id, pqc_key_version, pqc_signature_b64, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`
      )
      .run(
        cpId,
        session.tenantId,
        fromSeq,
        toSeq,
        chain.rootHash,
        signed.keyId,
        signed.keyVersion,
        signed.signatureB64,
        createdAt
      );

    return c.json({
      id: cpId,
      fromSequence: fromSeq,
      toSequence: toSeq,
      rootHash: chain.rootHash,
      pqcKeyId: signed.keyId,
      pqcKeyVersion: signed.keyVersion,
      pqcSignatureB64: signed.signatureB64,
      createdAt,
    });
  });

  return r;
}
