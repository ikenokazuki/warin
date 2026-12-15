import { describe, expect, test } from "bun:test";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { contractAuditEventIds } from "../../src/evidence/contract-audit-scope.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import { zipSync } from "fflate";
import { addFrozenContract, callApi, sessionFor, createFrozenContract, createTestEnv, loadEvidenceZip, registerSignerPasskey, signAllParties } from "../helpers/app-fixture.ts";

const CONSENT_FILES = [
  "intent.json",
  "stamps-config.json",
  "webauthn-client-data.json",
  "webauthn-authenticator-data.bin",
  "webauthn-signature.bin",
  "webauthn-credential-public-key.cose",
  "webauthn-credential.json",
];

describe("Evidence package v3", () => {
  test("v3 package contains frozen pdf and consent files", async () => {
    const env = await createTestEnv("evidence-v3-package");
    try {
      const fc = await createFrozenContract(env, {
        parties: [
          { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" },
          { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" },
        ],
      });
      const pkgId = await signAllParties(env, fc);
      const { files } = loadEvidenceZip(env, pkgId);

      const frozen = env.db
        .query("SELECT frozen_pdf_sha256 FROM contract_documents WHERE contract_id = ?1 AND version = 1")
        .get(fc.contractId) as { frozen_pdf_sha256: string };
      expect(files["document-frozen.pdf"]).toBeDefined();
      expect(sha256Hex(files["document-frozen.pdf"]!)).toBe(frozen.frozen_pdf_sha256);

      const manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      expect(manifest.protocol_version).toBe("jp-contract-evidence-v4");
      expect(manifest.frozen_pdf).toEqual({
        size_bytes: files["document-frozen.pdf"]!.length,
        sha256: frozen.frozen_pdf_sha256,
      });

      for (const [i, signer] of fc.signers.entries()) {
        const dir = `signer-consents/${String(i + 1).padStart(6, "0")}-${signer.contractSignerId}/`;
        for (const name of CONSENT_FILES) expect(files[dir + name]).toBeDefined();
        const consent = manifest.signers[i]!.consent;
        expect(consent.intent_sha256).toBe(sha256Hex(files[dir + "intent.json"]!));
        expect(consent.stamps_config_sha256).toBe(sha256Hex(files[dir + "stamps-config.json"]!));
        expect(consent.credential_public_key_sha256).toBe(sha256Hex(files[dir + "webauthn-credential-public-key.cose"]!));
        expect(consent.credential_record_sha256).toBe(sha256Hex(files[dir + "webauthn-credential.json"]!));
        expect(consent.registered_in_contract_id).toBe(fc.contractId);
        expect(consent.registered_after_reset).toBe(false);
        expect(consent.origin).toBe("http://127.0.0.1");
      }
      expect("webauthn_summary" in manifest.signers[0]!).toBe(false);
    } finally {
      env.close();
    }
  });

  test("the ZIP of one contract carries no content of another, and still verifies", async () => {
    const env = await createTestEnv("evidence-v4-redact");
    try {
      const a = await createFrozenContract(env, {
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      const b = await addFrozenContract(env, {
        tenantId: a.tenantId,
        ownerUserId: a.ownerUserId,
        parties: [{ displayName: "別件 太郎", organizationName: "別件商事", email: "other@example.jp" }],
      });
      env.db.query("UPDATE contracts SET title = '別件の契約' WHERE id = ?1").run(b.contractId);
      await registerSignerPasskey(env, b.signers[0]!.inviteToken);
      const { files, zipBytes } = loadEvidenceZip(env, await signAllParties(env, a));
      const raw = Buffer.from(files["audit-events.jsonl"]!).toString("utf8");
      for (const s of ["別件の契約", "別件商事", "別件 太郎", "other@example.jp", b.contractId]) {
        expect(raw.includes(s)).toBe(false);
      }
      const own = contractAuditEventIds(env.db, a.tenantId, a.contractId);
      const lines = raw.trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
      expect(lines.some((l) => l["redacted"] === true)).toBe(true);
      const secrets = ["別件の契約", "別件商事", "別件 太郎", "other@example.jp"];
      for (const l of lines) {
        if (l["redacted"] === true) {
          expect(Object.keys(l).sort()).toEqual(["event_hash", "previous_hash", "redacted", "sequence"]);
        } else {
          expect(own.has(String(l["id"]))).toBe(true);
          // metadata lives inside the CBOR, which the raw text search cannot see
          const decoded = JSON.stringify(decodeStrictCbor<unknown>(new Uint8Array(Buffer.from(String(l["event_cbor_b64"]), "base64"))));
          for (const sec of [...secrets, b.contractId]) expect(decoded.includes(sec)).toBe(false);
        }
      }
      // B's records found independently of the scope SQL: all must be redacted in A's ZIP
      const bSignerIds = b.signers.map((x) => x.contractSignerId);
      const bInviteIds = (env.db
        .query(`SELECT id FROM signature_invites WHERE contract_signer_id IN (${bSignerIds.map(() => "?").join(",")})`)
        .all(...bSignerIds) as Array<{ id: string }>).map((r) => r.id);
      const bObjectIds = [b.contractId, ...bSignerIds, ...bInviteIds];
      const bSeqs = (env.db
        .query(`SELECT sequence FROM audit_events WHERE object_id IN (${bObjectIds.map(() => "?").join(",")})`)
        .all(...bObjectIds) as Array<{ sequence: number }>).map((r) => r.sequence);
      expect(bSeqs.length).toBeGreaterThan(0);
      for (const seq of bSeqs) {
        const l = lines.find((x) => x["sequence"] === seq)!;
        expect(Object.keys(l).sort()).toEqual(["event_hash", "previous_hash", "redacted", "sequence"]);
      }

      const report = await verifyEvidencePackageOffline({ zipBytes }, {});
      const manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      expect(report.checks.auditChain.status).toBe("valid");
      expect(report.checks.auditChain.eventCount).toBe(manifest.audit_chain.event_count);
      expect(report.checks.auditChain.rootHash).toBe(manifest.audit_chain.root_hash);
      expect(report.checks.auditChain.disclosedCount).toBe(manifest.audit_chain.disclosed_event_count);
      expect(report.checks.auditChain.detail).toContain("disclosed");

      const rewrite = (fn: (l: Record<string, unknown>[]) => void) => {
        const ls = lines.map((l) => ({ ...l }));
        fn(ls);
        return zipSync({ ...files, "audit-events.jsonl": Buffer.from(ls.map((l) => JSON.stringify(l)).join("\n") + "\n") });
      };
      const flip = (h: unknown) => (String(h)[0] === "a" ? "b" : "a") + String(h).slice(1);
      const t1 = rewrite((ls) => { const r = ls.find((l) => l["redacted"])!; r["event_hash"] = flip(r["event_hash"]); });
      expect((await verifyEvidencePackageOffline({ zipBytes: t1 }, {})).checks.auditChain.status).toBe("invalid");
      const t2 = rewrite((ls) => { ls.find((l) => !l["redacted"])!["event_type"] = "CONTRACT_CANCELLED"; });
      expect((await verifyEvidencePackageOffline({ zipBytes: t2 }, {})).checks.auditChain.status).toBe("invalid");
    } finally {
      env.close();
    }
  });

  test("stages show the invitation audit of the contract", async () => {
    const env = await createTestEnv("evidence-v4-stages-invite");
    try {
      const a = await createFrozenContract(env, {
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      const session = sessionFor(env, a.tenantId, a.ownerUserId);
      const inv = await callApi(env.app, `/contracts/${a.contractId}/invites`, {
        method: "POST",
        session,
        body: { contractSignerId: a.signers[0]!.contractSignerId },
      });
      expect(inv.status).toBeLessThan(300);
      const body = (await (await callApi(env.app, `/contracts/${a.contractId}/stages`, { session })).json()) as {
        events: Array<{ event_type: string }>;
      };
      expect(body.events.map((e) => e.event_type)).toContain("INVITATION_ISSUED");
    } finally {
      env.close();
    }
  });
});
