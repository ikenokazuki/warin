import type { Database } from "bun:sqlite";

/** SQL condition over audit_events: ?1 = tenant_id, ?2 = contract_id. Shared by /stages and the evidence ZIP. */
export const CONTRACT_AUDIT_SCOPE_WHERE = `tenant_id = ?1
  AND (
    (object_type = 'contract' AND object_id = ?2)
    OR (object_type = 'contract_document' AND object_id IN (SELECT id FROM contract_documents WHERE contract_id = ?2))
    OR (object_type = 'contract_signer' AND object_id IN (SELECT id FROM contract_signers WHERE contract_id = ?2))
    OR (object_type = 'signature_intent' AND object_id IN (
      SELECT si.id FROM signature_intents si
      JOIN contract_signers cs ON cs.id = si.contract_signer_id
      WHERE cs.contract_id = ?2
    ))
    OR (object_type = 'signature_invite' AND object_id IN (
      SELECT inv.id FROM signature_invites inv
      JOIN contract_signers cs ON cs.id = inv.contract_signer_id
      WHERE cs.contract_id = ?2
    ))
    OR (object_type = 'webauthn_credential' AND object_id IN (
      SELECT wc.id FROM webauthn_credentials wc
      JOIN contract_signers cs ON cs.signer_identity_id = wc.signer_identity_id
      WHERE cs.contract_id = ?2
    ))
    OR (object_type = 'completion_certificate' AND object_id IN (SELECT id FROM agreement_completion_certificates WHERE contract_id = ?2))
    OR (object_type = 'evidence_package' AND object_id IN (SELECT id FROM evidence_packages WHERE contract_id = ?2))
    OR (object_type = 'timestamp_receipt' AND object_id IN (SELECT id FROM timestamp_receipts WHERE contract_id = ?2))
    OR (object_type = 'bitcoin_anchor' AND object_id IN (SELECT id FROM bitcoin_anchors WHERE contract_id = ?2))
  )`;

export function contractAuditEventIds(db: Database, tenantId: string, contractId: string): Set<string> {
  const rows = db
    .query(`SELECT id FROM audit_events WHERE ${CONTRACT_AUDIT_SCOPE_WHERE}`)
    .all(tenantId, contractId) as Array<{ id: string }>;
  return new Set(rows.map((r) => r.id));
}
