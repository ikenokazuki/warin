import { describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import type { AccreditedTsaList } from "../../src/evidence/accredited-tsa.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import {
  addUser,
  callApi,
  createFrozenContract,
  createTestEnv,
  initHttpSession,
  loadEvidenceZip,
  sessionFor,
  signAllParties,
  verifyForm,
  type HttpSession,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { createTestTsa } from "../helpers/test-tsa.ts";

const PASSWORD = "p4ss-W0rd-xyz-secret";

const put = (env: TestEnv, session: HttpSession, body: Record<string, unknown>) =>
  callApi(env.app, "/settings/timestamp", { method: "PUT", session, body });
const errorOf = async (res: Response) => ((await res.json()) as { error: string }).error;

const custom = (over: Record<string, unknown> = {}) => ({
  kind: "custom",
  displayName: "社内 TSA",
  endpoint: "https://tsa.example.jp/tsr",
  authMethod: "basic",
  enabled: true,
  consented: true,
  ...over,
});

describe("TSA settings API", () => {
  test("a custom TSA needs its root, enabling needs consent, credentials need https, and only http(s) URLs without credentials are taken", async () => {
    const env = await createTestEnv("tsa-settings-validate");
    try {
      const session = await initHttpSession(env.app);
      const { rootPem } = await createTestTsa();

      let res = await put(env, session, custom());
      expect(res.status).toBe(400);
      expect(await errorOf(res)).toBe("TSA_ROOT_REQUIRED");

      res = await put(env, session, custom({ trustedRootPem: rootPem, consented: false }));
      expect(res.status).toBe(400);
      expect(await errorOf(res)).toBe("ADMIN_CONSENT_REQUIRED");

      // Credentials never go over plain http
      for (const authMethod of ["basic", "client_cert"]) {
        res = await put(env, session, custom({ trustedRootPem: rootPem, authMethod, endpoint: "http://tsa.example.jp/tsr" }));
        expect(res.status).toBe(400);
        expect(await errorOf(res)).toBe("TSA_HTTPS_REQUIRED");
      }
      res = await put(env, session, custom({ trustedRootPem: rootPem, authMethod: "none", endpoint: "http://tsa.example.jp/tsr" }));
      expect(res.status).toBe(200);

      res = await put(env, session, { ...custom(), kind: "accredited", accreditedServiceId: "no-such-service" });
      expect(res.status).toBe(400);
      expect(await errorOf(res)).toBe("TSA_SERVICE_UNKNOWN");

      for (const bad of [
        { trustedRootPem: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" },
        { trustedRootPem: rootPem, endpoint: "ftp://tsa.example.jp/tsr" },
        { trustedRootPem: rootPem, endpoint: `https://warin:${PASSWORD}@tsa.example.jp/tsr` },
      ]) {
        res = await put(env, session, custom(bad));
        expect(res.status).toBe(400);
        expect(await errorOf(res)).toBe("VALIDATION_ERROR");
      }

      const operatorId = addUser(env, session.tenantId, "operator", "operator@example.jp");
      res = await put(env, sessionFor(env, session.tenantId, operatorId), custom({ trustedRootPem: rootPem }));
      expect(res.status).toBe(403);
    } finally {
      env.close();
    }
  });

  test("secrets come only from files: GET says whether each was found, and neither the API nor the DB holds the password", async () => {
    const env = await createTestEnv("tsa-settings-secrets");
    try {
      const session = await initHttpSession(env.app);
      const { rootPem } = await createTestTsa();
      mkdirSync(join(env.dir, "secrets"), { recursive: true });
      writeFileSync(join(env.dir, "secrets", "tsa-basic-auth"), `warin:${PASSWORD}\n`);

      const saved = await put(env, session, custom({ trustedRootPem: rootPem }));
      expect(saved.status).toBe(200);
      expect(await saved.text()).not.toContain(PASSWORD);

      const res = await callApi(env.app, "/settings/timestamp", { session });
      const text = await res.text();
      expect(text).not.toContain(PASSWORD);
      const body = JSON.parse(text) as {
        settings: { kind: string; displayName: string; endpoint: string; authMethod: string; trustedRootPem: string; enabled: boolean };
        secrets: { basicAuth: boolean; clientCert: boolean; clientKey: boolean };
        accreditedServices: Array<{ id: string; name: string; provider: string }>;
        accreditedListDate: string;
        notice: string;
      };
      expect(body.settings).toMatchObject({
        kind: "custom",
        displayName: "社内 TSA",
        endpoint: "https://tsa.example.jp/tsr",
        authMethod: "basic",
        trustedRootPem: rootPem,
        enabled: true,
      });
      expect(body.secrets).toEqual({ basicAuth: true, clientCert: false, clientKey: false });
      expect(body.accreditedListDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      expect(body.notice.startsWith("選んだ TSA へは、PDF の本文ではなくハッシュだけを送ります。")).toBe(true);

      const row = env.db.query("SELECT * FROM tsa_settings").all();
      expect(JSON.stringify(row)).not.toContain(PASSWORD);

      const events = env.db
        .query("SELECT event_cbor FROM audit_events WHERE event_type = 'TSA_CONSENT_UPDATED'")
        .all() as Array<{ event_cbor: Uint8Array }>;
      expect(events.map((e) => decodeStrictCbor<{ metadata: unknown }>(new Uint8Array(e.event_cbor)).metadata)).toEqual([
        { kind: "custom", serviceId: null, endpointHost: "tsa.example.jp", authMethod: "basic", enabled: true },
      ]);

      const status = (await (await callApi(env.app, "/system/status")).json()) as { tsa: { enabled: boolean } };
      expect(status.tsa.enabled).toBe(true);
    } finally {
      env.close();
    }
  });

  test("the connection test labels an accredited TSA from the list, and warns that the list may be stale when it is not there", async () => {
    const tsa = await createTestTsa();
    const list: AccreditedTsaList = {
      listDate: "2026-12-01",
      sourceUrl: "https://example.invalid/list",
      services: [
        {
          id: "svc-test",
          name: "試験サービス",
          provider: "試験株式会社",
          certificates: [
            {
              sha256: createHash("sha256").update(tsa.signerCertDer).digest("hex"),
              subject: "CN=Test TSA Signer",
              notAfter: "2099-12-31",
              firstListed: "2026-01-01",
              lastListed: null,
            },
          ],
        },
      ],
    };
    const env = await createTestEnv("tsa-settings-test", {
      tsa: { provider: tsa.provider, trustedRootPems: [tsa.rootPem], accreditedList: list },
    });
    try {
      const session = await initHttpSession(env.app);
      const runTest = () => callApi(env.app, "/settings/timestamp/test", { method: "POST", session });

      let res = await runTest();
      expect(res.status).toBe(409);
      expect(await errorOf(res)).toBe("TSA_NOT_ENABLED");

      const saved = await put(env, session, {
        kind: "accredited",
        accreditedServiceId: "svc-test",
        endpoint: "https://tsa.example.jp/",
        authMethod: "none",
        enabled: true,
        consented: true,
      });
      expect(saved.status).toBe(200);
      const got = (await (await callApi(env.app, "/settings/timestamp", { session })).json()) as {
        settings: { displayName: string; accreditedServiceId: string };
        accreditedServices: Array<{ id: string; name: string; provider: string }>;
        accreditedListDate: string;
      };
      expect(got.settings.displayName).toBe("試験サービス");
      expect(got.accreditedServices).toEqual([{ id: "svc-test", name: "試験サービス", provider: "試験株式会社" }]);
      expect(got.accreditedListDate).toBe("2026-12-01");

      type TestResult = {
        status: string;
        genTime: string | null;
        signerSubject: string | null;
        signerNotAfter: string | null;
        label: string;
        listMaybeStale: boolean;
        revocationHosts: string[];
      };
      res = await runTest();
      expect(res.status).toBe(200);
      const accredited = (await res.json()) as TestResult;
      expect(accredited.status).toBe("valid");
      expect(accredited.label).toBe("総務大臣の認定を受けた時刻認証業務（試験サービス）によるタイムスタンプ");
      expect(accredited.listMaybeStale).toBe(false);
      expect(accredited.revocationHosts).toEqual([]);
      expect(accredited.genTime).not.toBeNull();
      expect(accredited.signerSubject).toContain("Test TSA Signer");
      expect(accredited.signerNotAfter).not.toBeNull();

      list.services[0]!.certificates = [];
      const stale = (await (await runTest()).json()) as TestResult;
      expect(stale.status).toBe("valid");
      expect(stale.label).toBe("認定でない TSA");
      expect(stale.listMaybeStale).toBe(true);
      expect(tsa.provider.calls).toBe(2);

      const operatorId = addUser(env, session.tenantId, "operator", "operator@example.jp");
      res = await callApi(env.app, "/settings/timestamp/test", { method: "POST", session: sessionFor(env, session.tenantId, operatorId) });
      expect(res.status).toBe(403);
    } finally {
      env.close();
    }
  });

  test("what a custom TSA sealed stays valid in the app after the kind changes and after its root is replaced", async () => {
    const tsa = await createTestTsa();
    const env = await createTestEnv("tsa-custom-roots", { tsa: { provider: tsa.provider } });
    try {
      const fc = await createFrozenContract(env, { parties: [{ displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" }] });
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      expect((await put(env, session, custom({ trustedRootPem: tsa.rootPem, authMethod: "none" }))).status).toBe(200);
      const { zipBytes } = loadEvidenceZip(env, await signAllParties(env, fc));
      const receipt = env.db.query("SELECT id, status FROM timestamp_receipts WHERE contract_id = ?1").get(fc.contractId) as { id: string; status: string };
      expect(receipt.status).toBe("attached");

      // The public verify page, the receipt check and the backup restore check.
      const statuses = async () => {
        const body = verifyForm({ package: zipBytes, packageSha256: sha256Hex(zipBytes) });
        const pkg = (await (await callApi(env.app, "/verify/package", { body })).json()) as { overallStatus: string; checks: { tsaTimestamp: { status: string } } };
        const again = (await (await callApi(env.app, `/timestamps/${receipt.id}/verify`, { session })).json()) as { status: string };
        const backup = new Uint8Array(await (await callApi(env.app, "/backup/create", { method: "POST", session })).arrayBuffer());
        const restore = (await (
          await callApi(env.app, "/backup/restore/validate", { session, body: { backupZipBase64: Buffer.from(backup).toString("base64") } })
        ).json()) as { valid: boolean; errors: string[] };
        return { pkg: [pkg.checks.tsaTimestamp.status, pkg.overallStatus], receipt: again.status, restore: restore.errors };
      };
      const allValid = { pkg: ["valid", "valid"], receipt: "valid", restore: [] };
      expect(await statuses()).toEqual(allValid);

      const digicert = { kind: "digicert", endpoint: "http://timestamp.digicert.com", authMethod: "none", enabled: false, consented: false };
      expect((await put(env, session, digicert)).status).toBe(200);
      expect(await statuses()).toEqual(allValid);

      const replaced = await createTestTsa();
      expect((await put(env, session, custom({ trustedRootPem: replaced.rootPem, authMethod: "none" }))).status).toBe(200);
      expect(await statuses()).toEqual(allValid);
      // Saving the same root again keeps one copy of it.
      expect((await put(env, session, custom({ trustedRootPem: replaced.rootPem, authMethod: "none" }))).status).toBe(200);
      expect(env.db.query("SELECT pem FROM tsa_custom_roots ORDER BY id").all()).toEqual([{ pem: tsa.rootPem }, { pem: replaced.rootPem }]);
    } finally {
      env.close();
    }
  });

  test("stores only the certificate of a custom root", async () => {
    const env = await createTestEnv("tsa-settings-root-only");
    try {
      const session = await initHttpSession(env.app);
      const { rootPem } = await createTestTsa();
      const keyPem = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }) as string;
      const stored = () => ({
        settings: (env.db.query("SELECT trusted_root_pem AS pem FROM tsa_settings WHERE id = 1").get() as { pem: string | null }).pem,
        roots: (env.db.query("SELECT pem FROM tsa_custom_roots ORDER BY id").all() as Array<{ pem: string }>).map((r) => r.pem),
      });
      const before = stored();

      // A private key after the certificate (or before it), or a second certificate: refused, and stored nowhere
      for (const pem of [rootPem + keyPem, keyPem + rootPem, rootPem + rootPem]) {
        const res = await put(env, session, custom({ trustedRootPem: pem }));
        expect({ status: res.status, error: await errorOf(res) }).toEqual({ status: 400, error: "TSA_ROOT_NOT_CERTIFICATE" });
      }
      expect(stored()).toEqual(before);
      expect(JSON.stringify([env.db.query("SELECT * FROM tsa_settings").all(), env.db.query("SELECT * FROM tsa_custom_roots").all()])).not.toContain("PRIVATE KEY");

      // The certificate alone, with a line before it and CRLF line ends as tools write it: one CERTIFICATE block, made afresh
      const res = await put(env, session, custom({ trustedRootPem: `subject=CN=Test TSA Root\r\n${rootPem.replaceAll("\n", "\r\n")}` }));
      expect(res.status).toBe(200);
      expect(stored()).toEqual({ settings: rootPem, roots: [...before.roots, rootPem] });
      expect(rootPem).toMatch(/^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+\/=]{1,64}\n)+-----END CERTIFICATE-----\n$/);
    } finally {
      env.close();
    }
  });
});
