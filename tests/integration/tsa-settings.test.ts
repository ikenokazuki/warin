import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { decodeStrictCbor } from "../../src/crypto/canonicalization.ts";
import type { AccreditedTsaList } from "../../src/evidence/accredited-tsa.ts";
import { addUser, callApi, createTestEnv, initHttpSession, sessionFor, type HttpSession, type TestEnv } from "../helpers/app-fixture.ts";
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
});
