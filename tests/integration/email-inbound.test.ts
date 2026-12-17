import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { auditRowsOf } from "../../src/evidence/audit-chain.ts";
import { buildConfirmationMail, CONFIRMATION_SUBJECT } from "../../src/email/confirmation-mail.ts";
import { createSystemDkimResolver, createSystemMxResolver } from "../../src/email/dns.ts";
import { isLiveConfirmationAddress, receiveInboundMail } from "../../src/email/inbound.ts";
import {
  createAdminTestRequest, createSignerConfirmRequest, findConfirmation, getEmailConfirmSettings, latestAdminTestRequest,
  latestRequestFor, recordAdminTestResult, setEmailConfirmEnabled, setReceiveDomain,
} from "../../src/email/store.ts";
import { dkimTxtForTest, signMailForTest } from "../helpers/dkim-sign.ts";
import { createFrozenContract, createTestEnv, type TestEnv } from "../helpers/app-fixture.ts";

const SECRET = "s".repeat(40);
const FP = "ab".repeat(32);
const encodedWord = (s: string) => `=?UTF-8?B?${Buffer.from(s, "utf8").toString("base64")}?=`;

describe("inbound mail", () => {
  let key: CryptoKeyPair;
  let txt: string;
  let env: TestEnv;
  let contractSignerId: string;
  let tenantId: string;
  const resolverCalls: string[] = [];

  beforeAll(async () => {
    key = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    txt = await dkimTxtForTest(key.publicKey, "ed25519-sha256");
    env = await createTestEnv("inbound", {
      mail: {
        resolveTxt: async (name) => {
          resolverCalls.push(name);
          if (name !== "sel._domainkey.example.jp") throw new Error("ENOTFOUND");
          return [txt];
        },
        resolveMx: async () => [],
        inboundSecret: SECRET,
      },
    });
    const fc = await createFrozenContract(env, { parties: [{ displayName: "甲", organizationName: "甲社", email: "a@example.jp" }] });
    tenantId = fc.tenantId;
    contractSignerId = fc.signers[0]!.contractSignerId;
    setReceiveDomain(env.db, "confirm.example.jp", new Date());
    enableFeature();
  });
  /** The admin flow: the test mail passes, then the feature is turned on. */
  function enableFeature(): void {
    const t = createAdminTestRequest(env.db, { tenantId, now: new Date() });
    recordAdminTestResult(env.db, t.id, { from: "x@example.jp", nameClass: "domain", dkimDomain: "example.jp", entrance: "https", receivedAt: new Date().toISOString() }, new Date());
    setEmailConfirmEnabled(env.db, true, new Date());
  }
  afterAll(() => env.close());

  const deps = () => ({ db: env.db, blobStore: env.deps.blobStore, resolveTxt: async (n: string) => {
    if (n !== "sel._domainkey.example.jp") throw new Error("ENOTFOUND");
    return [txt];
  } });

  async function mailFrom(from: string, number: string, to: string): Promise<Uint8Array> {
    const body = buildConfirmationMail({ serviceHost: "warin.example.com", number }).body;
    const raw =
      `From: ${from}\r\nTo: ${to}\r\nSubject: ${encodedWord(CONFIRMATION_SUBJECT)}\r\n` +
      `Content-Type: text/plain; charset=utf-8\r\n\r\n${Buffer.from(body, "utf8").toString("latin1")}\r\n`;
    const signed = await signMailForTest(raw, { d: "example.jp", s: "sel", key: key.privateKey, alg: "ed25519-sha256" });
    return Buffer.from(signed, "latin1");
  }
  const address = (r: { token: string; receiveDomain: string }) => `${r.token}@${r.receiveDomain}`;
  const signerReq = (fp: string) =>
    createSignerConfirmRequest(env.db, { tenantId, contractSignerId, emailNormalized: "a@example.jp", signerKeyFingerprint: fp, now: new Date() });
  const post = (headers: Record<string, string>, body: Uint8Array | string = "x", peerIp = "127.0.0.1", app = env.app) =>
    app.fetch(new Request("http://127.0.0.1/inbound/mail", { method: "POST", headers, body: body as BodyInit }), { peerIp });

  test("confirms a signer and stores the raw and minimized mail", async () => {
    const fp = "01".repeat(32);
    const req = signerReq(fp);
    const raw = await mailFrom("a@example.jp", req.confirmationNumber, address(req));
    const out = await receiveInboundMail(deps(), { envelopeTo: address(req), raw, entrance: "https" });
    expect(out).toEqual({ kind: "processed", requestId: req.id, result: "confirmed" });
    const c = findConfirmation(env.db, tenantId, "a@example.jp", fp)!;
    expect(c.nameClass).toBe("domain");
    const ctx = (version: number) => ({ tenantId, objectId: c.id, version, contentType: "message/rfc822" });
    const blob = (json: string, version: number, sha?: string) => {
      const ref = JSON.parse(json) as { storageKey: string; wrappedDekJson: string };
      return env.deps.blobStore.getBlob(ref.storageKey, ref.wrappedDekJson, ctx(version), sha);
    };
    expect(Buffer.from(blob(c.rawBlobJson, 1)).equals(Buffer.from(raw))).toBe(true);
    const min = blob(c.minimizedBlobJson, 2);
    expect(createHash("sha256").update(min).digest("hex")).toBe(c.minimizedSha256);

    const events = [...auditRowsOf(env.db, tenantId)].filter((e) => e.event_type === "EMAIL_CONFIRMATION_CONFIRMED");
    expect(events).toHaveLength(1);
    const cbor = Buffer.from(events[0]!.event_cbor).toString("latin1");
    expect(cbor).toContain("dkimDomain");
    for (const secret of [req.token, req.confirmationNumber, "From: a@example.jp"]) expect(cbor).not.toContain(secret);
    expect(latestRequestFor(env.db, contractSignerId, fp)!.status).toBe("confirmed");
  });

  test("records the reason for a wrong sender", async () => {
    const fp = "02".repeat(32);
    const req = signerReq(fp);
    const raw = await mailFrom("someone@example.jp", req.confirmationNumber, address(req));
    const out = await receiveInboundMail(deps(), { envelopeTo: address(req), raw, entrance: "smtp" });
    expect(out).toMatchObject({ kind: "processed", result: "FROM_MISMATCH" });
    const after = latestRequestFor(env.db, contractSignerId, fp)!;
    expect(after.lastErrorCode).toBe("FROM_MISMATCH");
    expect(after.status).toBe("pending");
  });

  test("ignores an unknown or expired address", async () => {
    const req = signerReq("03".repeat(32));
    const raw = await mailFrom("a@example.jp", req.confirmationNumber, address(req));
    const before = env.db.query("SELECT COUNT(*) AS n FROM email_confirmations").get();
    expect(await receiveInboundMail(deps(), { envelopeTo: "nope@confirm.example.jp", raw, entrance: "https" })).toEqual({ kind: "unknown_recipient" });
    const later = () => new Date(Date.now() + 8 * 24 * 3600_000);
    expect(await receiveInboundMail({ ...deps(), now: later }, { envelopeTo: address(req), raw, entrance: "https" })).toEqual({ kind: "unknown_recipient" });
    expect(env.db.query("SELECT COUNT(*) AS n FROM email_confirmations").get()).toEqual(before);
    expect(latestRequestFor(env.db, contractSignerId, "03".repeat(32))!.status).toBe("pending");
  });

  test("ignores signer mail while the feature is disabled", async () => {
    const fp = "05".repeat(32);
    const req = signerReq(fp);
    const raw = await mailFrom("a@example.jp", req.confirmationNumber, address(req));
    setEmailConfirmEnabled(env.db, false, new Date());
    try {
      resolverCalls.length = 0;
      expect(isLiveConfirmationAddress(env.db, address(req), new Date())).toBe(false);
      expect(await receiveInboundMail(deps(), { envelopeTo: address(req), raw, entrance: "https" })).toEqual({ kind: "unknown_recipient" });
      expect(resolverCalls).toEqual([]);
      expect(findConfirmation(env.db, tenantId, "a@example.jp", fp)).toBeNull();
      expect(latestRequestFor(env.db, contractSignerId, fp)!.status).toBe("pending");
      expect(latestRequestFor(env.db, contractSignerId, fp)!.lastErrorCode).toBeNull();
    } finally {
      setEmailConfirmEnabled(env.db, true, new Date());
    }
  });

  test("accepts the admin test while disabled", async () => {
    setEmailConfirmEnabled(env.db, false, new Date());
    try {
      const req = createAdminTestRequest(env.db, { tenantId, now: new Date() });
      const raw = await mailFrom("anyone@example.jp", req.confirmationNumber, address(req));
      expect(isLiveConfirmationAddress(env.db, address(req), new Date())).toBe(true);
      expect(await receiveInboundMail(deps(), { envelopeTo: address(req), raw, entrance: "https" })).toEqual({ kind: "processed", requestId: req.id, result: "test_passed" });
    } finally {
      setEmailConfirmEnabled(env.db, true, new Date());
    }
  });

  test("passes the admin test from any sender", async () => {
    const req = createAdminTestRequest(env.db, { tenantId, now: new Date() });
    const raw = await mailFrom("anyone@example.jp", req.confirmationNumber, address(req));
    const out = await receiveInboundMail(deps(), { envelopeTo: address(req), raw, entrance: "https" });
    expect(out).toEqual({ kind: "processed", requestId: req.id, result: "test_passed" });
    expect(getEmailConfirmSettings(env.db).testPassedAt).not.toBeNull();
    expect(latestAdminTestRequest(env.db)!.status).toBe("confirmed");
  });

  describe("HTTPS entrance", () => {
    const auth = { authorization: `Bearer ${SECRET}`, "x-envelope-to": "x@confirm.example.jp" };
    test("refuses without the secret", async () => {
      expect((await post({ "x-envelope-to": "x@confirm.example.jp" })).status).toBe(401);
      expect((await post({ ...auth, authorization: "Bearer wrong" })).status).toBe(401);
    });
    test("returns 404 when the secret file is absent", async () => {
      const bare = await createTestEnv("inbound-bare");
      try {
        expect((await post(auth, "x", "127.0.0.1", bare.app)).status).toBe(404);
        // nothing runs before the 404: not the size limit, not the rate limit
        const big = { ...auth, "content-length": String(256 * 1024 + 1) };
        expect((await post(big, "x", "198.51.100.9", bare.app)).status).toBe(404);
        for (let i = 0; i < 61; i++) await post(auth, "x", "198.51.100.9", bare.app);
        expect((await post(auth, "x", "198.51.100.9", bare.app)).status).toBe(404);
      } finally {
        bare.close();
      }
    });
    test("answers 401 before it reads or limits the body of a request with a wrong secret", async () => {
      const res = await post({ ...auth, authorization: "Bearer wrong" }, new Uint8Array(256 * 1024 + 1), "198.51.100.20");
      expect(res.status).toBe(401);
    });
    test("requires X-Envelope-To", async () => {
      expect((await post({ authorization: `Bearer ${SECRET}` }, "x", "198.51.100.21")).status).toBe(400);
    });
    test("rate limits per client IP, not for everyone", async () => {
      const bad = { ...auth, authorization: "Bearer wrong" };
      for (let i = 0; i < 60; i++) expect((await post(bad, "x", "203.0.113.1")).status).toBe(401);
      expect((await post(bad, "x", "203.0.113.1")).status).toBe(429);
      expect((await post(bad, "x", "198.51.100.7")).status).toBe(401);
    });
    test("refuses a body over 256 KiB", async () => {
      expect((await post(auth, new Uint8Array(256 * 1024 + 1))).status).toBe(413);
    });
    test("refuses a chunked body over 256 KiB that has no Content-Length", async () => {
      const chunk = new Uint8Array(64 * 1024);
      const stream = new ReadableStream<Uint8Array>({
        start(ctl) {
          for (let i = 0; i < 5; i++) ctl.enqueue(chunk);
          ctl.close();
        },
      });
      const req = new Request("http://127.0.0.1/inbound/mail", { method: "POST", headers: auth, body: stream, duplex: "half" } as RequestInit);
      expect(req.headers.get("content-length")).toBeNull();
      expect((await env.app.fetch(req, { peerIp: "127.0.0.1" })).status).toBe(413);
    });
    test("answers 404 for an unknown recipient", async () => {
      const res = await post(auth);
      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({ error: "UNKNOWN_RECIPIENT" });
    });
    test("accepts a mail for a live token", async () => {
      const fp = "04".repeat(32);
      const req = signerReq(fp);
      const raw = await mailFrom("a@example.jp", req.confirmationNumber, address(req));
      const res = await post({ ...auth, "x-envelope-to": address(req) }, raw);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ accepted: true });
      expect(findConfirmation(env.db, tenantId, "a@example.jp", fp)).not.toBeNull();
    });
  });

  describe("system DNS resolvers", () => {
    test("query the fully qualified name, join TXT chunks, and lowercase MX", async () => {
      const seen: string[] = [];
      const fake = {
        resolveTxt: async (n: string) => (seen.push(n), [["v=DKIM1; k=ed", "25519; p=AA"], ["second"]]),
        resolveMx: async (n: string) => (seen.push(n), [{ exchange: "MX1.Example.COM", priority: 10 }]),
      } as unknown as Resolver;
      expect(await createSystemDkimResolver(5000, fake)("sel._domainkey.example.jp")).toEqual([
        "v=DKIM1; k=ed25519; p=AA",
        "second",
        "v=DKIM1; k=ed25519; p=AAsecond",
      ]);
      expect(await createSystemMxResolver(3000, fake)("example.jp.")).toEqual(["mx1.example.com"]);
      expect(seen).toEqual(["sel._domainkey.example.jp.", "example.jp."]);
    });
    test("also offer the joins of consecutive records, for one record the runtime returns split", async () => {
      // Bun returns each character string of one TXT record as its own record: a 2048-bit key comes back as 255 + 155.
      const fake = { resolveTxt: async () => [["v=DKIM1; k=rsa; p=AB"], ["CD"], ["EF"]] } as unknown as Resolver;
      expect(await createSystemDkimResolver(5000, fake)("sel._domainkey.example.jp")).toEqual([
        "v=DKIM1; k=rsa; p=AB",
        "CD",
        "EF",
        "v=DKIM1; k=rsa; p=ABCD",
        "v=DKIM1; k=rsa; p=ABCDEF",
        "CDEF",
      ]);
    });
    test("throw a lookup error instead of swallowing it", async () => {
      const bad = { resolveTxt: async () => { throw new Error("ENOTFOUND"); }, resolveMx: async () => { throw new Error("ENODATA"); } } as unknown as Resolver;
      await expect(createSystemDkimResolver(5000, bad)("a.example.jp")).rejects.toThrow("ENOTFOUND");
      await expect(createSystemMxResolver(3000, bad)("example.jp")).rejects.toThrow("ENODATA");
    });
  });
});
