import { describe, expect, test } from "bun:test";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { contractAuditEventIds } from "../../src/evidence/contract-audit-scope.ts";
import { verifyEvidencePackageOffline } from "../../src/evidence/verifier.ts";
import { appendAuditEvent, GENESIS_AUDIT_HASH } from "../../src/evidence/audit-chain.ts";
import type { TimestampProvider } from "../../src/evidence/tsa.ts";
import { finalizeContractIfAllSigned } from "../../src/contracts/workflow.ts";
import { zipSync } from "fflate";
import {
  addFrozenContract,
  addTenant,
  callApi,
  confirmIntentWithPasskey,
  sessionFor,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  registerSignerPasskey,
  sealedPackageId,
  signAllParties,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { createTestTsa } from "../helpers/test-tsa.ts";

type AuditLine = Record<string, unknown>;
const RANGE_KEYS = ["first_sequence", "last_event_hash", "last_sequence", "previous_hash", "redacted_range"];

function auditLines(files: Record<string, Uint8Array>): AuditLine[] {
  return Buffer.from(files["audit-events.jsonl"]!).toString("utf8").trim().split("\n").map((l) => JSON.parse(l) as AuditLine);
}

const isRange = (l: AuditLine) => l["redacted_range"] === true;

/** An organization-wide record (a login): never part of a contract's records. */
function appendLogin(env: TestEnv, tenantId: string): void {
  appendAuditEvent(env.db, { tenantId, actorId: null, actorRole: "owner", eventType: "USER_LOGIN", objectType: "session", objectId: crypto.randomUUID() });
}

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
  test("v3 package holds the frozen pdf as the start of document.pdf, and consent files", async () => {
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
      expect(files["document-frozen.pdf"]).toBeUndefined();

      const manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      expect(manifest.protocol_version).toBe("jp-contract-evidence-v5");
      expect(manifest.frozen_pdf.sha256).toBe(frozen.frozen_pdf_sha256);
      expect(manifest.frozen_pdf.size_bytes).toBeLessThanOrEqual(files["document.pdf"]!.length);
      expect(sha256Hex(files["document.pdf"]!.subarray(0, manifest.frozen_pdf.size_bytes))).toBe(frozen.frozen_pdf_sha256);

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
      const lines = auditLines(files);
      expect(lines.some(isRange)).toBe(true);
      const secrets = ["別件の契約", "別件商事", "別件 太郎", "other@example.jp"];
      for (const l of lines) {
        if (isRange(l)) {
          expect(Object.keys(l).sort()).toEqual(RANGE_KEYS);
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
        expect(lines.some((l) => isRange(l) && Number(l["first_sequence"]) <= seq && seq <= Number(l["last_sequence"]))).toBe(true);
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
      const t2 = rewrite((ls) => { ls.find((l) => !isRange(l))!["event_type"] = "CONTRACT_CANCELLED"; });
      expect((await verifyEvidencePackageOffline({ zipBytes: t2 }, {})).checks.auditChain.status).toBe("invalid");
      // Any of a range's hashes or numbers changed, in every range of the package
      for (const [i] of lines.entries()) {
        if (!isRange(lines[i]!)) continue;
        const tamperings: Array<(r: AuditLine) => void> = [
          (r) => { r["previous_hash"] = flip(r["previous_hash"]); },
          (r) => { r["last_event_hash"] = flip(r["last_event_hash"]); },
          (r) => { r["first_sequence"] = Number(r["first_sequence"]) + 1; },
          (r) => { r["last_sequence"] = Number(r["last_sequence"]) + 1; },
          (r) => { r["last_sequence"] = Number(r["last_sequence"]) - 1; },
        ];
        for (const tamper of tamperings) {
          const t = rewrite((ls) => tamper(ls[i]!));
          expect((await verifyEvidencePackageOffline({ zipBytes: t }, {})).checks.auditChain.status).toBe("invalid");
        }
      }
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

  test("collapses other contracts' events into ranges", async () => {
    const env = await createTestEnv("evidence-v4-ranges");
    try {
      const a = await createFrozenContract(env, {
        parties: [
          { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" },
          { displayName: "鈴木 一郎", organizationName: "第三者株式会社", email: "suzuki@example.jp" },
        ],
      });
      const b = await addFrozenContract(env, {
        tenantId: a.tenantId,
        ownerUserId: a.ownerUserId,
        parties: [
          { displayName: "別件 太郎", organizationName: "別件商事", email: "other@example.jp" },
          { displayName: "別件 次郎", organizationName: "別件商事", email: "other2@example.jp" },
        ],
      });
      // The two contracts take turns at every step, with a login between each.
      const auths = { a: [] as Awaited<ReturnType<typeof registerSignerPasskey>>[], b: [] as Awaited<ReturnType<typeof registerSignerPasskey>>[] };
      for (const i of [0, 1]) {
        auths.a.push(await registerSignerPasskey(env, a.signers[i]!.inviteToken));
        appendLogin(env, a.tenantId);
        auths.b.push(await registerSignerPasskey(env, b.signers[i]!.inviteToken));
        appendLogin(env, a.tenantId);
      }
      for (const i of [0, 1]) {
        await confirmIntentWithPasskey(env, a.signers[i]!.inviteToken, auths.a[i]!);
        appendLogin(env, a.tenantId);
        await confirmIntentWithPasskey(env, b.signers[i]!.inviteToken, auths.b[i]!);
        appendLogin(env, a.tenantId);
      }
      for (const fc of [a, b]) {
        const { files, zipBytes } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
        const lines = auditLines(files);
        const ranges = lines.filter(isRange).length;
        const full = lines.length - ranges;
        expect(ranges).toBeGreaterThan(4);
        expect(ranges).toBeLessThanOrEqual(full + 1);
        const report = await verifyEvidencePackageOffline({ zipBytes }, {});
        expect(report.checks.auditChain.status).toBe("valid");
        expect(report.checks.auditChain.disclosedCount).toBe(full);
        expect(lines.length).toBeLessThan(report.checks.auditChain.eventCount);
      }
    } finally {
      env.close();
    }
  });

  test("the contract's records first, in a row and last all verify", async () => {
    const env = await createTestEnv("evidence-v4-ranges-edges");
    try {
      // A tenant made without any audit record, so the contract's own record is the first of the log
      const { tenantId, ownerUserId } = addTenant(env, "株式会社テスト", "owner@example.jp");
      const fc = await addFrozenContract(env, {
        tenantId,
        ownerUserId,
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      appendLogin(env, tenantId);
      appendLogin(env, tenantId);
      const { files, zipBytes } = loadEvidenceZip(env, await signAllParties(env, fc));
      const lines = auditLines(files);
      expect(isRange(lines[0]!)).toBe(false);
      expect(lines[0]!["sequence"]).toBe(1);
      expect(lines[0]!["previous_hash"]).toBe(GENESIS_AUDIT_HASH);
      expect(isRange(lines[1]!)).toBe(false);
      expect(lines[1]!["sequence"]).toBe(2);
      expect(isRange(lines.at(-1)!)).toBe(false);
      expect(lines.filter(isRange)).toHaveLength(1);
      const report = await verifyEvidencePackageOffline({ zipBytes }, {});
      expect(report.checks.auditChain.status).toBe("valid");
      expect(report.checks.auditChain.redactedCount).toBe(2);
    } finally {
      env.close();
    }
  });

  test("ends a range where the TSA commitment points into other contracts' records", async () => {
    const tsa = await createTestTsa();
    let duringSubmit = () => {};
    const provider: TimestampProvider = {
      providerId: tsa.provider.providerId,
      async submit(tsq) {
        duringSubmit();
        return tsa.provider.submit(tsq);
      },
    };
    const env = await createTestEnv("evidence-v4-ranges-tsa", { tsa: { provider, trustedRootPems: [tsa.rootPem] } });
    try {
      env.db.query("UPDATE tsa_settings SET enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
      const fc = await createFrozenContract(env, {
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      // The first seal fails when it writes the ZIP; the contract is signed, its certificate issued.
      const store = env.deps.blobStore;
      const put = store.putBlob.bind(store);
      store.putBlob = (...args: Parameters<typeof put>) => {
        if (args[1].contentType === "application/zip") throw new Error("DISK_FULL");
        return put(...args);
      };
      const auth = await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      const first = await confirmIntentWithPasskey(env, fc.signers[0]!.inviteToken, auth);
      expect(first.confirmed.finalizeError).toBe("FINALIZE_FAILED");
      store.putBlob = put;
      // Retried later: logins came after the contract's last record, and more while the TSA answers.
      appendLogin(env, fc.tenantId);
      appendLogin(env, fc.tenantId);
      duringSubmit = () => {
        duringSubmit = () => {};
        appendLogin(env, fc.tenantId);
        appendLogin(env, fc.tenantId);
      };
      expect((await finalizeContractIfAllSigned(env.deps, fc.contractId)).completed).toBe(true);
      const pkg = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      const files = pkg.files;
      const root = (JSON.parse(Buffer.from(files["tsa/meta.json"]!).toString("utf8")) as { coreInput: { auditChainRoot: string } })
        .coreInput.auditChainRoot;
      const lines = auditLines(files);
      const at = lines.findIndex((l) => isRange(l) && l["last_event_hash"] === root);
      expect(at).toBeGreaterThan(-1);
      expect(Number(lines[at]!["last_sequence"]) - Number(lines[at]!["first_sequence"])).toBe(1);
      // The run of logins goes on after the point, in a range of its own
      expect(isRange(lines[at + 1]!)).toBe(true);
      expect(Number(lines[at + 1]!["last_sequence"]) - Number(lines[at + 1]!["first_sequence"])).toBe(1);
      const report = await verifyEvidencePackageOffline({ zipBytes: pkg.zipBytes }, { trustedTsaRootPem: tsa.rootPem });
      expect(report.checks.auditChain.status).toBe("valid");
      expect(report.checks.tsaTimestamp.status).toBe("valid");

      // The two ranges joined into one: the chain still links, but the TSA commitment's point is no longer a line's end.
      const joined = { ...lines[at]!, last_sequence: lines[at + 1]!["last_sequence"], last_event_hash: lines[at + 1]!["last_event_hash"] };
      const ls = [...lines.slice(0, at), joined, ...lines.slice(at + 2)];
      const zip = zipSync({ ...files, "audit-events.jsonl": Buffer.from(ls.map((l) => JSON.stringify(l)).join("\n") + "\n") });
      const rejoined = await verifyEvidencePackageOffline({ zipBytes: zip }, { trustedTsaRootPem: tsa.rootPem });
      expect(rejoined.checks.tsaTimestamp.status).toBe("invalid");
      expect(rejoined.checks.tsaTimestamp.detail).toBe("TSA_NOT_OF_THIS_PACKAGE: auditChainRoot");
      expect(rejoined.overallStatus).toBe("invalid");
    } finally {
      env.close();
    }
  });

  test("ends a range where the completion certificate points into other contracts' records", async () => {
    const env = await createTestEnv("evidence-v4-ranges-certificate");
    try {
      const fc = await createFrozenContract(env, {
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      const auth = await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      // Logins come before the certificate reads the chain (each read of the final PDF), and one after it, while its
      // JSON is stored, before the certificate's own record.
      const store = env.deps.blobStore;
      const get = store.getBlob.bind(store);
      const put = store.putBlob.bind(store);
      store.getBlob = (...args: Parameters<typeof get>) => {
        if (args[2].contentType === "application/pdf") appendLogin(env, fc.tenantId);
        return get(...args);
      };
      let once = true;
      store.putBlob = (...args: Parameters<typeof put>) => {
        if (once && args[1].contentType === "application/json") {
          once = false;
          appendLogin(env, fc.tenantId);
        }
        return put(...args);
      };
      await confirmIntentWithPasskey(env, fc.signers[0]!.inviteToken, auth);
      store.getBlob = get;
      store.putBlob = put;
      expect(once).toBe(false);
      const { files, zipBytes } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      const point = (JSON.parse(Buffer.from(files["completion-certificate.json"]!).toString("utf8")) as {
        auditChain: { rootHash: string; eventCount: number };
      }).auditChain;
      const lines = auditLines(files);
      const at = lines.findIndex((l) => isRange(l) && l["last_event_hash"] === point.rootHash);
      expect(at).toBeGreaterThan(-1);
      expect(lines[at]!["last_sequence"]).toBe(point.eventCount);
      // The run of logins goes on after the point, in a range of its own
      expect(isRange(lines[at + 1]!)).toBe(true);
      expect((await verifyEvidencePackageOffline({ zipBytes }, {})).checks.auditChain.status).toBe("valid");

      // The two ranges joined into one: the chain still links, but the certificate's point is no longer a line's end.
      const joined = { ...lines[at]!, last_sequence: lines[at + 1]!["last_sequence"], last_event_hash: lines[at + 1]!["last_event_hash"] };
      const ls = [...lines.slice(0, at), joined, ...lines.slice(at + 2)];
      const zip = zipSync({ ...files, "audit-events.jsonl": Buffer.from(ls.map((l) => JSON.stringify(l)).join("\n") + "\n") });
      const report = await verifyEvidencePackageOffline({ zipBytes: zip }, {});
      expect(report.checks.auditChain.status).toBe("invalid");
      expect(report.checks.auditChain.detail).toStartWith("CERTIFICATE_CHAIN_POINT_NOT_A_LINE_END");
      expect(report.overallStatus).toBe("invalid");

      // A certificate that names no point, with the manifest's hash made to match it, names no line's end either.
      const certJson = JSON.parse(Buffer.from(files["completion-certificate.json"]!).toString("utf8")) as Record<string, unknown>;
      const noPoint = Buffer.from(JSON.stringify({ ...certJson, auditChain: {} }));
      const m = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
      m.completion_certificate.json_sha256 = sha256Hex(noPoint);
      const forged = zipSync({ ...files, "completion-certificate.json": noPoint, "evidence.cbor": encodeCanonicalCbor(m) });
      const noPointReport = await verifyEvidencePackageOffline({ zipBytes: forged }, {});
      expect(noPointReport.checks.completionCertificate.status).toBe("valid");
      expect(noPointReport.checks.auditChain.detail).toStartWith("CERTIFICATE_CHAIN_POINT_NOT_A_LINE_END");
    } finally {
      env.close();
    }
  });

  test("without a TSA, a range does not end at the seal's chain root", async () => {
    const env = await createTestEnv("evidence-v4-ranges-no-tsa");
    try {
      const fc = await createFrozenContract(env, {
        parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }],
      });
      // The first seal fails when it writes the ZIP; the contract is signed, its certificate issued.
      const store = env.deps.blobStore;
      const put = store.putBlob.bind(store);
      store.putBlob = (...args: Parameters<typeof put>) => {
        if (args[1].contentType === "application/zip") throw new Error("DISK_FULL");
        return put(...args);
      };
      const auth = await registerSignerPasskey(env, fc.signers[0]!.inviteToken);
      expect((await confirmIntentWithPasskey(env, fc.signers[0]!.inviteToken, auth)).confirmed.finalizeError).toBe("FINALIZE_FAILED");
      store.putBlob = put;
      // Retried later: two logins before it, and one more after its chain check (while it reads the certificate back).
      appendLogin(env, fc.tenantId);
      appendLogin(env, fc.tenantId);
      const get = store.getBlob.bind(store);
      let once = true;
      store.getBlob = (...args: Parameters<typeof get>) => {
        if (once && args[2].contentType === "application/json") {
          once = false;
          appendLogin(env, fc.tenantId);
        }
        return get(...args);
      };
      expect((await finalizeContractIfAllSigned(env.deps, fc.contractId)).completed).toBe(true);
      store.getBlob = get;
      expect(once).toBe(false);
      const logins = (env.db.query("SELECT sequence FROM audit_events WHERE event_type = 'USER_LOGIN' ORDER BY sequence").all() as Array<{ sequence: number }>).map((r) => r.sequence);
      expect(logins).toHaveLength(3);
      const { files, zipBytes } = loadEvidenceZip(env, sealedPackageId(env, fc.contractId));
      expect(files["tsa/meta.json"]).toBeUndefined();
      // No package names the seal's chain root without a TSA, so the three logins stay one range.
      const ranges = auditLines(files).filter(isRange);
      expect(ranges.map((r) => [r["first_sequence"], r["last_sequence"]])).toContainEqual([logins[0], logins[2]]);
      expect((await verifyEvidencePackageOffline({ zipBytes }, {})).checks.auditChain.status).toBe("valid");
    } finally {
      env.close();
    }
  });
});
