import { describe, expect, test } from "bun:test";
import {
  collectValidationData,
  createGuardedFetcher,
  isBlockedAddress,
  revocationUrlsOf,
  type RevocationFetcher,
} from "../../src/evidence/revocation.ts";
import { createHash, randomBytes } from "node:crypto";
import { buildRfc3161TimeStampReq, timeStampTokenFromResponse, verifyTimeStampToken } from "../../src/evidence/tsa.ts";
import { createTestCrl, createTestOcspResponse, createTestTsa } from "../helpers/test-tsa.ts";

describe("isBlockedAddress", () => {
  test.each([
    "0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.255",
    "192.0.0.1", "192.168.1.1", "198.18.0.1", "198.19.255.255", "224.0.0.1", "240.0.0.1", "255.255.255.255",
    "::", "::1", "fc00::1", "fd00::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:10.1.2.3",
    "not-an-ip",
  ])("blocks %s", (ip) => expect(isBlockedAddress(ip)).toBe(true));
  test.each(["93.184.216.34", "172.32.0.1", "100.63.0.1", "198.20.0.1", "2606:4700::1", "::ffff:93.184.216.34"])(
    "allows %s",
    (ip) => expect(isBlockedAddress(ip)).toBe(false)
  );
});

describe("createGuardedFetcher", () => {
  const ok = (bytes = new Uint8Array([1, 2, 3])) => (async () => new Response(bytes)) as unknown as typeof fetch;
  test("refuses a host that resolves to a private address without calling fetch", async () => {
    let calls = 0;
    const f = createGuardedFetcher({ resolve: async () => ["93.184.216.34", "127.0.0.1"], fetchImpl: (async () => (calls++, new Response("x"))) as unknown as typeof fetch });
    await expect(f.fetch("http://ocsp.example/")).rejects.toThrow("REVOCATION_ADDRESS_BLOCKED");
    expect(calls).toBe(0);
  });
  test("refuses literal private IPs, ftp and https", async () => {
    const f = createGuardedFetcher({ resolve: async () => ["93.184.216.34"], fetchImpl: ok() });
    await expect(f.fetch("http://[::ffff:127.0.0.1]/")).rejects.toThrow("REVOCATION_ADDRESS_BLOCKED");
    await expect(f.fetch("http://169.254.169.254/latest")).rejects.toThrow("REVOCATION_ADDRESS_BLOCKED");
    await expect(f.fetch("ftp://ocsp.example/")).rejects.toThrow("REVOCATION_SCHEME_REFUSED");
    await expect(f.fetch("https://ocsp.example/")).rejects.toThrow("REVOCATION_HTTPS_UNSUPPORTED");
  });
  test("connects to the resolved IP with the original name as Host", async () => {
    let seen: { url: string; init: RequestInit } | undefined;
    const f = createGuardedFetcher({
      resolve: async () => ["93.184.216.34"],
      fetchImpl: (async (url: string, init: RequestInit) => ((seen = { url, init }), new Response(new Uint8Array([9])))) as unknown as typeof fetch,
    });
    expect(await f.fetch("http://ocsp.example:8080/path?q=1", { contentType: "application/ocsp-request", bytes: new Uint8Array([1]) })).toEqual(new Uint8Array([9]));
    expect(new URL(seen!.url).hostname).toBe("93.184.216.34");
    expect(new URL(seen!.url).pathname + new URL(seen!.url).search).toBe("/path?q=1");
    const h = seen!.init.headers as Record<string, string>;
    expect(h.Host).toBe("ocsp.example:8080");
    expect(h["Content-Type"]).toBe("application/ocsp-request");
    expect(seen!.init.method).toBe("POST");
    expect(seen!.init.redirect).toBe("manual");
  });
  test("refuses redirects", async () => {
    const f = createGuardedFetcher({ resolve: async () => ["93.184.216.34"], fetchImpl: (async () => new Response(null, { status: 302, headers: { Location: "http://127.0.0.1/" } })) as unknown as typeof fetch });
    await expect(f.fetch("http://ocsp.example/")).rejects.toThrow("REVOCATION_REDIRECT_REFUSED");
  });
  test("refuses a reply over maxBytes, also when streamed without a length", async () => {
    const f = createGuardedFetcher({ resolve: async () => ["93.184.216.34"], fetchImpl: ok(new Uint8Array(11)), maxBytes: 10 });
    await expect(f.fetch("http://ocsp.example/")).rejects.toThrow("REVOCATION_RESPONSE_TOO_LARGE");
    const g = createGuardedFetcher({ resolve: async () => ["93.184.216.34"], fetchImpl: ok(new Uint8Array(10)), maxBytes: 10 });
    expect((await g.fetch("http://ocsp.example/")).length).toBe(10);
  });
});

describe("revocation URLs and validation data", () => {
  test("revocationUrlsOf reads the OCSP and CRL URLs", async () => {
    const tsa = await createTestTsa({ ocspUrl: "http://ocsp.example/ocsp", crlUrl: "http://crl.example/a.crl" });
    expect(revocationUrlsOf([tsa.signerCertDer, tsa.rootDer])).toEqual({ ocsp: ["http://ocsp.example/ocsp"], crl: ["http://crl.example/a.crl"] });
  });

  test("collects an OCSP response and skips the root", async () => {
    const tsa = await createTestTsa({ ocspUrl: "http://ocsp.example/ocsp", crlUrl: "http://crl.example/a.crl" });
    const resp = await createTestOcspResponse(tsa, tsa.signerCertDer);
    const urls: string[] = [];
    const fetcher: RevocationFetcher = { fetch: async (url) => (urls.push(url), resp) };
    const v = await collectValidationData([tsa.signerCertDer, tsa.rootDer], fetcher);
    expect(v.ocsps.length).toBe(1);
    expect(v.crls.length).toBe(0);
    expect(v.revocationStatus).toBe("included");
    expect(v.certs.length).toBe(2);
    expect(urls).toEqual(["http://ocsp.example/ocsp"]);
    expect(v.hosts.sort()).toEqual(["crl.example", "ocsp.example"]);
  });

  test("falls back to the CRL when OCSP fails", async () => {
    const tsa = await createTestTsa({ ocspUrl: "http://ocsp.example/ocsp", crlUrl: "http://crl.example/a.crl" });
    const crl = await createTestCrl(tsa);
    const fetcher: RevocationFetcher = { fetch: async (url) => { if (url.includes("ocsp")) throw new Error("down"); return crl; } };
    const v = await collectValidationData([tsa.signerCertDer, tsa.rootDer], fetcher);
    expect(v.ocsps.length).toBe(0);
    expect(v.crls.length).toBe(1);
    expect(v.revocationStatus).toBe("included");
  });

  test("a fetcher that throws gives missing, never an exception, and every certificate", async () => {
    const tsa = await createTestTsa({ ocspUrl: "http://ocsp.example/ocsp", crlUrl: "http://crl.example/a.crl" });
    const v = await collectValidationData([tsa.signerCertDer, tsa.rootDer], { fetch: async () => { throw new Error("boom"); } });
    expect(v.revocationStatus).toBe("missing");
    expect(v.certs.length).toBe(2);
    const garbage = await collectValidationData([new Uint8Array([1, 2, 3]), tsa.rootDer], { fetch: async () => new Uint8Array(0) });
    expect(garbage.revocationStatus).toBe("missing");
    expect(garbage.certs.length).toBe(2);
  });

  test("an OCSP reply for another certificate is not accepted", async () => {
    const tsa = await createTestTsa({ ocspUrl: "http://ocsp.example/ocsp" });
    const other = await createTestTsa();
    const resp = await createTestOcspResponse(other, other.signerCertDer);
    const v = await collectValidationData([tsa.signerCertDer, tsa.rootDer], { fetch: async () => resp });
    expect(v.ocsps.length).toBe(0);
    expect(v.revocationStatus).toBe("missing");
  });
});

describe("verifyTimeStampToken chain", () => {
  test("chainDer is the validated path: signer first, trusted root last", async () => {
    const tsa = await createTestTsa();
    const imprint = new Uint8Array(createHash("sha256").update(randomBytes(8)).digest());
    const { tsqDer, nonceHex } = buildRfc3161TimeStampReq(imprint);
    const v = await verifyTimeStampToken({
      tokenDer: timeStampTokenFromResponse(await tsa.provider.submit(tsqDer)),
      expectedMessageImprint: imprint,
      expectedNonceHex: nonceHex,
      trustedRootPems: [tsa.rootPem],
    });
    expect(v.status).toBe("valid");
    expect(v.chainDer!.length).toBe(2);
    expect(Buffer.from(v.chainDer![0]!)).toEqual(Buffer.from(tsa.signerCertDer));
    expect(Buffer.from(v.chainDer![1]!)).toEqual(Buffer.from(tsa.rootDer));
  });
});
