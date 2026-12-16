import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import type { TimestampProvider } from "../../src/evidence/tsa.ts";

export interface TestTsa {
  rootPem: string;
  rootDer: Uint8Array;
  signerCertDer: Uint8Array;
  /** The root's key and certificate, which sign the test OCSP responses and CRLs. */
  caKey: CryptoKey;
  caCert: pkijs.Certificate;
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

const RSA_ALG = {
  name: "RSASSA-PKCS1-v1_5",
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
};

export interface TestCa {
  cert: pkijs.Certificate;
  key: CryptoKey;
  pem: string;
}

/** A CA certificate (keyCertSign and cRLSign), self-signed or issued by `issuer`. cA: false leaves the key usage but not the CA flag. keyUsage: the key-usage byte (0x80 adds digitalSignature, which a TLS server certificate needs). */
export async function createTestCa(opts: { cn: string; issuer?: TestCa; cA?: boolean; keyUsage?: number; notBefore?: Date; notAfter?: Date }): Promise<TestCa> {
  const keys = (await webcrypto.subtle.generateKey(RSA_ALG, true, ["sign", "verify"])) as CryptoKeyPair;
  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({ valueHex: crypto.randomBytes(8).buffer });
  cert.subject.typesAndValues.push(new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: opts.cn }) }));
  cert.issuer = opts.issuer?.cert.subject ?? cert.subject;
  cert.notBefore.value = opts.notBefore ?? new Date(Date.now() - 60_000);
  cert.notAfter.value = opts.notAfter ?? new Date(Date.now() + 365 * 24 * 3600_000);
  cert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.19",
      critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: opts.cA ?? true }).toSchema().toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.15",
      critical: true,
      extnValue: new asn1js.BitString({ valueHex: new Uint8Array([opts.keyUsage ?? 0b00000110]) }).toBER(false),
    }),
  ];
  await cert.subjectPublicKeyInfo.importKey(keys.publicKey);
  await cert.sign(opts.issuer?.key ?? keys.privateKey, "SHA-256");
  return { cert, key: keys.privateKey, pem: derToPem(new Uint8Array(cert.toSchema().toBER(false)), "CERTIFICATE") };
}

/**
 * tamper: sign tokens whose content-type attribute or ESS signing-certificate-v2 hash is wrong (verification must refuse them).
 * eku: the signer certificate's extended key usage; null leaves it out. Default: critical, id-kp-timeStamping only (RFC 3161 2.3).
 * issuer: the CA that issues the TSA certificate (rootPem and caCert are then its own); default a new self-signed root.
 * tokenCerts: the certificates the token carries besides the TSA's own; default the issuer.
 */
export async function createTestTsa(
  opts: {
    notAfter?: Date;
    genTime?: () => Date;
    subjectCn?: string;
    ocspUrl?: string;
    crlUrl?: string;
    tamper?: { contentTypeOid?: string; wrongEssCertHash?: boolean };
    eku?: { critical: boolean; purposes: string[] } | null;
    issuer?: TestCa;
    tokenCerts?: pkijs.Certificate[];
  } = {}
): Promise<TestTsa> {
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = opts.notAfter ?? new Date(now.getTime() + 365 * 24 * 3600_000);

  const ca = opts.issuer ?? (await createTestCa({ cn: "Test TSA Root CA", notBefore, notAfter }));
  const caCert = ca.cert;

  const tsaKeys = (await webcrypto.subtle.generateKey(RSA_ALG, true, ["sign", "verify"])) as CryptoKeyPair;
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
  ];
  const eku = opts.eku === undefined ? { critical: true, purposes: ["1.3.6.1.5.5.7.3.8"] } : opts.eku;
  if (eku) {
    tsaCert.extensions.push(
      new pkijs.Extension({
        extnID: "2.5.29.37",
        critical: eku.critical,
        extnValue: new pkijs.ExtKeyUsage({ keyPurposes: eku.purposes }).toSchema().toBER(false),
      })
    );
  }
  const uri = (value: string) => new pkijs.GeneralName({ type: 6, value });
  if (opts.ocspUrl) {
    tsaCert.extensions.push(
      new pkijs.Extension({
        extnID: "1.3.6.1.5.5.7.1.1",
        extnValue: new pkijs.InfoAccess({
          accessDescriptions: [new pkijs.AccessDescription({ accessMethod: "1.3.6.1.5.5.7.48.1", accessLocation: uri(opts.ocspUrl) })],
        })
          .toSchema()
          .toBER(false),
      })
    );
  }
  if (opts.crlUrl) {
    tsaCert.extensions.push(
      new pkijs.Extension({
        extnID: "2.5.29.31",
        extnValue: new pkijs.CRLDistributionPoints({
          distributionPoints: [new pkijs.DistributionPoint({ distributionPoint: [uri(opts.crlUrl)] })],
        })
          .toSchema()
          .toBER(false),
      })
    );
  }
  await tsaCert.subjectPublicKeyInfo.importKey(tsaKeys.publicKey);
  await tsaCert.sign(ca.key, "SHA-256");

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
        genTime: opts.genTime?.() ?? new Date(),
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
        certificates: [tsaCert, ...(opts.tokenCerts ?? [caCert])],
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
    rootPem: ca.pem,
    rootDer: new Uint8Array(caCert.toSchema().toBER(false)),
    signerCertDer: tsaCertDer,
    caKey: ca.key,
    caCert,
    provider,
  };
}

/** A successful OCSP response saying certDer (issued by the test root) is good, signed by the root. */
export async function createTestOcspResponse(tsa: TestTsa, certDer: Uint8Array): Promise<Uint8Array> {
  const cert = new pkijs.Certificate({ schema: asn1js.fromBER(certDer.slice().buffer).result });
  const req = new pkijs.OCSPRequest();
  await req.createForCertificate(cert, { hashAlgorithm: "SHA-256", issuerCertificate: tsa.caCert });
  const basic = new pkijs.BasicOCSPResponse({
    tbsResponseData: new pkijs.ResponseData({
      responderID: tsa.caCert.subject,
      producedAt: new Date(),
      responses: [
        new pkijs.SingleResponse({
          certID: req.tbsRequest.requestList[0]!.reqCert,
          certStatus: new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 0 }, isHexOnly: true, valueHex: new ArrayBuffer(0) }),
          thisUpdate: new Date(),
        }),
      ],
    }),
  });
  await basic.sign(tsa.caKey, "SHA-256");
  return new Uint8Array(
    new pkijs.OCSPResponse({
      responseStatus: new asn1js.Enumerated({ value: 0 }),
      responseBytes: new pkijs.ResponseBytes({
        responseType: "1.3.6.1.5.5.7.48.1.1",
        response: new asn1js.OctetString({ valueHex: basic.toSchema().toBER(false) }),
      }),
    })
      .toSchema()
      .toBER(false)
  );
}

/** An empty CRL issued by the test root. */
export async function createTestCrl(tsa: TestTsa): Promise<Uint8Array> {
  const crl = new pkijs.CertificateRevocationList({
    issuer: tsa.caCert.subject,
    thisUpdate: new pkijs.Time({ type: 0, value: new Date() }),
    nextUpdate: new pkijs.Time({ type: 0, value: new Date(Date.now() + 86_400_000) }),
  });
  await crl.sign(tsa.caKey, "SHA-256");
  return new Uint8Array(crl.toSchema(true).toBER(false));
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
