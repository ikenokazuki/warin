import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import type { TimestampProvider } from "../../src/evidence/tsa.ts";

export interface TestTsa {
  rootPem: string;
  rootDer: Uint8Array;
  signerCertDer: Uint8Array;
  /** calls counts every submit; failNext(n) makes the next n submits throw TSA_HTTP_503. */
  provider: TimestampProvider & { calls: number; failNext(n: number): void };
}

const webcrypto = globalThis.crypto;
pkijs.setEngine(
  "bun-webcrypto",
  webcrypto as unknown as pkijs.ICryptoEngine,
  new pkijs.CryptoEngine({
    name: "bun-webcrypto",
    crypto: webcrypto,
    subtle: webcrypto.subtle,
  })
);

function derToPem(der: Uint8Array, label: string): string {
  const lines = Buffer.from(der).toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/** tamper: sign tokens whose content-type attribute or ESS signing-certificate-v2 hash is wrong (verification must refuse them). */
export async function createTestTsa(
  opts: { notAfter?: Date; subjectCn?: string; tamper?: { contentTypeOid?: string; wrongEssCertHash?: boolean } } = {}
): Promise<TestTsa> {
  const alg = {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  };
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = opts.notAfter ?? new Date(now.getTime() + 365 * 24 * 3600_000);

  const caKeys = (await webcrypto.subtle.generateKey(alg, true, ["sign", "verify"])) as CryptoKeyPair;
  const caCert = new pkijs.Certificate();
  caCert.version = 2;
  caCert.serialNumber = new asn1js.Integer({ valueHex: crypto.randomBytes(8).buffer });
  caCert.issuer.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: "Test TSA Root CA" }) })
  );
  caCert.subject = caCert.issuer;
  caCert.notBefore.value = notBefore;
  caCert.notAfter.value = notAfter;
  caCert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.19",
      critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: true }).toSchema().toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.15",
      critical: true,
      extnValue: new asn1js.BitString({ valueHex: new Uint8Array([0b00000110]) }).toBER(false),
    }),
  ];
  await caCert.subjectPublicKeyInfo.importKey(caKeys.publicKey);
  await caCert.sign(caKeys.privateKey, "SHA-256");
  const rootPem = derToPem(new Uint8Array(caCert.toSchema().toBER(false)), "CERTIFICATE");

  const tsaKeys = (await webcrypto.subtle.generateKey(alg, true, ["sign", "verify"])) as CryptoKeyPair;
  const tsaCert = new pkijs.Certificate();
  tsaCert.version = 2;
  tsaCert.serialNumber = new asn1js.Integer({ valueHex: crypto.randomBytes(8).buffer });
  tsaCert.issuer = caCert.subject;
  tsaCert.subject.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: opts.subjectCn ?? "Test TSA Signer" }) })
  );
  tsaCert.notBefore.value = notBefore;
  tsaCert.notAfter.value = notAfter;
  tsaCert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.19",
      critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: false }).toSchema().toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.15",
      critical: true,
      extnValue: new asn1js.BitString({ valueHex: new Uint8Array([0b10000000]) }).toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.37",
      critical: true,
      extnValue: new pkijs.ExtKeyUsage({ keyPurposes: ["1.3.6.1.5.5.7.3.8"] }).toSchema().toBER(false),
    }),
  ];
  await tsaCert.subjectPublicKeyInfo.importKey(tsaKeys.publicKey);
  await tsaCert.sign(caKeys.privateKey, "SHA-256");

  const tsaCertDer = new Uint8Array(tsaCert.toSchema().toBER(false));
  const essCertHash = new Uint8Array(
    crypto.createHash("sha256").update(opts.tamper?.wrongEssCertHash ? new Uint8Array(caCert.toSchema().toBER(false)) : tsaCertDer).digest()
  );
  let failing = 0;
  const provider: TestTsa["provider"] = {
    providerId: "test-tsa",
    calls: 0,
    failNext(n: number) {
      failing = n;
    },
    async submit(tsqDer: Uint8Array): Promise<Uint8Array> {
      provider.calls++;
      if (failing > 0) {
        failing--;
        throw new Error("TSA_HTTP_503");
      }
      const reqAsn1 = asn1js.fromBER(tsqDer.slice().buffer);
      const tsReq = new pkijs.TimeStampReq({ schema: reqAsn1.result });

      const tstInfo = new pkijs.TSTInfo({
        version: 1,
        policy: "1.2.3.4.1",
        messageImprint: tsReq.messageImprint,
        serialNumber: new asn1js.Integer({ valueHex: crypto.randomBytes(8).buffer }),
        genTime: new Date(),
        ...(tsReq.nonce ? { nonce: tsReq.nonce } : {}),
      });
      const tstRaw = new Uint8Array(tstInfo.toSchema().toBER(false));
      const tstDigest = new Uint8Array(crypto.createHash("sha256").update(tstRaw).digest());

      const signedAttrs = new pkijs.SignedAndUnsignedAttributes({
        type: 0,
        attributes: [
          new pkijs.Attribute({
            type: "1.2.840.113549.1.9.3",
            values: [new asn1js.ObjectIdentifier({ value: opts.tamper?.contentTypeOid ?? "1.2.840.113549.1.9.16.1.4" })],
          }),
          // ESS signing-certificate-v2 (RFC 5035): SHA-256 (the default algorithm) of the signer certificate
          new pkijs.Attribute({
            type: "1.2.840.113549.1.9.16.2.47",
            values: [
              new asn1js.Sequence({
                value: [
                  new asn1js.Sequence({
                    value: [new asn1js.Sequence({ value: [new asn1js.OctetString({ valueHex: essCertHash.buffer })] })],
                  }),
                ],
              }),
            ],
          }),
          new pkijs.Attribute({
            type: "1.2.840.113549.1.9.4",
            values: [new asn1js.OctetString({ valueHex: tstDigest.buffer })],
          }),
        ],
      });

      const signedData = new pkijs.SignedData({
        version: 3,
        encapContentInfo: new pkijs.EncapsulatedContentInfo({
          eContentType: "1.2.840.113549.1.9.16.1.4",
          eContent: new asn1js.OctetString({ valueHex: tstRaw.buffer }),
        }),
        certificates: [tsaCert, caCert],
        signerInfos: [
          new pkijs.SignerInfo({
            version: 1,
            sid: new pkijs.IssuerAndSerialNumber({
              issuer: tsaCert.issuer,
              serialNumber: tsaCert.serialNumber,
            }),
            signedAttrs,
          }),
        ],
      });

      await signedData.sign(tsaKeys.privateKey, 0, "SHA-256");

      const tsResp = new pkijs.TimeStampResp({
        status: new pkijs.PKIStatusInfo({ status: 0 }),
        timeStampToken: new pkijs.ContentInfo({
          contentType: pkijs.ContentInfo.SIGNED_DATA,
          content: signedData.toSchema(true),
        }),
      });
      return new Uint8Array(tsResp.toSchema().toBER(false));
    },
  };

  return {
    rootPem,
    rootDer: new Uint8Array(caCert.toSchema().toBER(false)),
    signerCertDer: tsaCertDer,
    provider,
  };
}

/** Serves the test TSA over HTTP on 127.0.0.1 (random port), optionally behind Basic auth, a redirect or an oversized reply. */
export function serveTestTsa(
  tsa: TestTsa,
  opts: { basicAuth?: { user: string; password: string }; redirectTo?: string; oversizeBytes?: number } = {}
): { url: string; stop(): void } {
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      if (opts.basicAuth) {
        const expected = `Basic ${Buffer.from(`${opts.basicAuth.user}:${opts.basicAuth.password}`).toString("base64")}`;
        if (req.headers.get("authorization") !== expected) return new Response("unauthorized", { status: 401 });
      }
      if (opts.redirectTo) return Response.redirect(opts.redirectTo, 302);
      if (opts.oversizeBytes !== undefined) return new Response(new Uint8Array(opts.oversizeBytes));
      if (req.headers.get("content-type") !== "application/timestamp-query") return new Response("bad type", { status: 415 });
      const tsr = await tsa.provider.submit(new Uint8Array(await req.arrayBuffer()));
      return new Response(tsr.slice().buffer, { headers: { "Content-Type": "application/timestamp-reply" } });
    },
  });
  return { url: `http://127.0.0.1:${server.port}/tsa`, stop: () => server.stop(true) };
}
