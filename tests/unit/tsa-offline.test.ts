import { describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openDatabase } from "../../src/db/database.ts";
import {
  buildRfc3161TimeStampReq,
  buildSaltedCoreCommitment,
  requestAndRecordTimestamp,
  timeStampTokenFromResponse,
  verifyTimeStampToken,
} from "../../src/evidence/tsa.ts";
import { HttpTsaProvider } from "../../src/evidence/tsa-client.ts";
import { readTsaSecrets, resolveActiveTsa, tsaSecretsPresence, type TsaContext } from "../../src/evidence/tsa-settings.ts";
import { createTestTsa, serveTestTsa } from "../helpers/test-tsa.ts";

const codeOf = (p: Promise<unknown>) =>
  p.then(
    () => "resolved",
    (e: unknown) => (e instanceof Error ? e.message : String(e))
  );

describe("Phase B1 Unit: TSA Consent Gate & Non-Blocking Failure Queue", () => {
  test("no TSA is resolved without admin consent, and an HTTP failure is recorded without throwing", async () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-tsa-offline-"));
    const db = openDatabase(":memory:");
    try {
      const nowIso = new Date().toISOString();
      db.query("INSERT INTO tenants (id, name, created_at) VALUES ('t1', 'Org', ?1)").run(nowIso);
      db.query(
        "INSERT INTO users (id, tenant_id, display_name, role, status, created_at, updated_at) VALUES ('u1', 't1', 'Owner', 'owner', 'active', ?1, ?1)"
      ).run(nowIso);
      db.query(
        "INSERT INTO contracts (id, tenant_id, title, counterparty_name, transaction_date, status, current_version, created_by_user_id, created_at, updated_at) VALUES ('c1', 't1', 'NDA', 'Corp', '2026-12-12', 'SIGNED', 1, 'u1', ?1, ?1)"
      ).run(nowIso);

      const commitment = buildSaltedCoreCommitment({
        contractId: "c1",
        documentVersion: 1,
        finalPdfSha256: "a".repeat(64),
        frozenPdfSha256: "b".repeat(64),
        signerIntentSha256: ["c".repeat(64)],
        auditChainRoot: "d".repeat(64),
      });

      const tsa = await createTestTsa();
      const ctx: TsaContext = {
        dataDir: dir,
        secretsDir: join(dir, "secrets"),
        overrides: { provider: tsa.provider, trustedRootPems: [tsa.rootPem] },
      };

      // 1. Disabled by default, and enabled without consent -> no TSA at all (0 outbound calls)
      expect(resolveActiveTsa(db, ctx)).toBeNull();
      db.query("UPDATE tsa_settings SET enabled = 1 WHERE id = 1").run();
      expect(resolveActiveTsa(db, ctx)).toBeNull();
      expect(tsa.provider.calls).toBe(0);

      // 2. Consent -> submits, catches HTTP 503, stores failed + next_retry_at without throwing
      db.query("UPDATE tsa_settings SET admin_consented_at = ?1, consent_version = 'tsa-v1' WHERE id = 1").run(nowIso);
      const active = resolveActiveTsa(db, ctx)!;
      expect(active.settings.kind).toBe("digicert");
      expect(active.trustedRootPems).toEqual([tsa.rootPem]);
      tsa.provider.failNext(1);
      const receipt = await requestAndRecordTimestamp(db, { contractId: "c1", commitment, active });
      expect(tsa.provider.calls).toBe(1);
      expect(receipt.status).toBe("failed");
      expect(receipt.failure_code).toBe("TSA_HTTP_503");
      expect(receipt.next_retry_at).not.toBeNull();
      expect(receipt.provider_endpoint).toBe("http://timestamp.digicert.com");
      expect(crypto.createHash("sha256").update(commitment.preimageBytes).digest("hex")).toBe(receipt.message_imprint);

      // 3. Next time the TSA answers -> attached and verified against the given roots
      const ok = await requestAndRecordTimestamp(db, { contractId: "c1", commitment, active });
      expect(ok.status).toBe("attached");
      expect(ok.validation_result).toBe("valid");
    } finally {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("HttpTsaProvider", () => {
  const settings = (endpoint: string, authMethod: "none" | "basic" | "client_cert") => ({
    kind: "custom" as const,
    endpoint,
    authMethod,
    accreditedServiceId: null,
  });
  const request = () => {
    const imprint = new Uint8Array(crypto.createHash("sha256").update(crypto.randomBytes(32)).digest());
    return { imprint, ...buildRfc3161TimeStampReq(imprint) };
  };
  const basicAuth = { user: "warin", password: "p4ss:W0rd-xyz" };

  test("Basic auth: the right password gets a token that verifies, a wrong one is TSA_HTTP_401", async () => {
    const tsa = await createTestTsa();
    const srv = serveTestTsa(tsa, { basicAuth });
    try {
      const { imprint, tsqDer, nonceHex } = request();
      const tsr = await new HttpTsaProvider(settings(srv.url, "basic"), { basicAuth }).submit(tsqDer);
      const verified = await verifyTimeStampToken({
        tokenDer: timeStampTokenFromResponse(tsr),
        expectedMessageImprint: imprint,
        expectedNonceHex: nonceHex,
        trustedRootPems: [tsa.rootPem],
      });
      expect(verified.status).toBe("valid");
      expect(verified.signerCertificateDer).toEqual(tsa.signerCertDer);
      expect(verified.signerNotAfterIso).toMatch(/^\d{4}-\d{2}-\d{2}T/);

      // A changed TSTInfo byte (the serial number) breaks the CMS signature even though imprint and nonce still match
      const token = timeStampTokenFromResponse(tsr);
      const serial = Buffer.from(verified.serialNumberHex!, "hex");
      const at = Buffer.from(token).indexOf(serial);
      expect(at).toBeGreaterThan(0);
      const tampered = new Uint8Array(token);
      tampered[at + serial.length - 1]! ^= 0x01;
      const broken = await verifyTimeStampToken({
        tokenDer: tampered,
        expectedMessageImprint: imprint,
        expectedNonceHex: nonceHex,
        trustedRootPems: [tsa.rootPem],
      });
      expect(broken.status).toBe("invalid");
      expect(broken.reason).toBe("TSA_CMS_SIGNATURE_INVALID");

      const wrong = new HttpTsaProvider(settings(srv.url, "basic"), { basicAuth: { ...basicAuth, password: "wrong" } });
      expect(await codeOf(wrong.submit(tsqDer))).toBe("TSA_HTTP_401");
    } finally {
      srv.stop();
    }
  });

  test("redirects are refused, replies over 1 MiB are refused, and a missing secret file stops before sending", async () => {
    const tsa = await createTestTsa();
    const target = serveTestTsa(tsa);
    const redirecting = serveTestTsa(tsa, { redirectTo: target.url });
    const oversized = serveTestTsa(tsa, { oversizeBytes: 1024 * 1024 + 1 });
    try {
      const { tsqDer } = request();
      expect(await codeOf(new HttpTsaProvider(settings(redirecting.url, "none"), {}).submit(tsqDer))).toBe("TSA_REDIRECT_REFUSED");
      expect(await codeOf(new HttpTsaProvider(settings(oversized.url, "none"), {}).submit(tsqDer))).toBe("TSA_RESPONSE_TOO_LARGE");
      expect(await codeOf(new HttpTsaProvider(settings(target.url, "basic"), {}).submit(tsqDer))).toBe("TSA_SECRET_MISSING");
      expect(await codeOf(new HttpTsaProvider(settings(target.url, "client_cert"), { clientCertPem: "x" }).submit(tsqDer))).toBe(
        "TSA_SECRET_MISSING"
      );
      expect(tsa.provider.calls).toBe(0);
    } finally {
      target.stop();
      redirecting.stop();
      oversized.stop();
    }
  });

  test("requests to the TSA are at least 500 ms apart, also when they start together", async () => {
    const sentAt: number[] = [];
    const fetchImpl = (async () => {
      sentAt.push(Date.now());
      return new Response(new Uint8Array([0x30, 0x00]));
    }) as unknown as typeof fetch;
    const provider = new HttpTsaProvider(settings("http://tsa.test.invalid/tsr", "none"), {}, fetchImpl);
    const { tsqDer } = request();
    await provider.submit(tsqDer);
    await Promise.all([provider.submit(tsqDer), provider.submit(tsqDer)]);
    expect(sentAt).toHaveLength(3);
    for (let i = 1; i < sentAt.length; i++) expect(sentAt[i]! - sentAt[i - 1]!).toBeGreaterThanOrEqual(500);
  });

  test("secrets are read from the files only", () => {
    const dir = mkdtempSync(join(tmpdir(), "jp-tsa-secrets-"));
    try {
      expect(readTsaSecrets(dir)).toEqual({});
      expect(tsaSecretsPresence(dir)).toEqual({ basicAuth: false, clientCert: false, clientKey: false });
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "tsa-basic-auth"), "warin:p4ss:W0rd-xyz\n");
      writeFileSync(join(dir, "tsa-client-cert"), "CERT PEM\n");
      expect(readTsaSecrets(dir)).toEqual({ basicAuth, clientCertPem: "CERT PEM\n" });
      expect(tsaSecretsPresence(dir)).toEqual({ basicAuth: true, clientCert: true, clientKey: false });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
