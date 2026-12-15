import { describe, expect, test } from "bun:test";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import { buildRfc3161TimeStampReq, timeStampTokenFromResponse, verifyTimeStampToken } from "../../src/evidence/tsa.ts";
import { createTestCa, createTestTsa, type TestTsa } from "../helpers/test-tsa.ts";

const SHA256_OID = "2.16.840.1.101.3.4.2.1";
const TST_INFO_OID = "1.2.840.113549.1.9.16.1.4";
const sha256 = (data: Uint8Array | string) => new Uint8Array(crypto.createHash("sha256").update(data).digest());
const parseCert = (der: Uint8Array) => new pkijs.Certificate({ schema: asn1js.fromBER(der.slice().buffer).result });

/** A self-signed time-stamping certificate for a key the attacker holds (optionally named like the trusted root). */
async function attackerCert(subject: pkijs.RelativeDistinguishedNames | null) {
  const keys = (await globalThis.crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;
  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({ valueHex: crypto.randomBytes(8).buffer });
  if (subject) cert.subject = subject;
  else cert.subject.typesAndValues.push(new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: "Evil" }) }));
  cert.issuer = cert.subject;
  cert.notBefore.value = new Date(Date.now() - 86_400_000);
  cert.notAfter.value = new Date(Date.now() + 86_400_000);
  cert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.37",
      critical: true,
      extnValue: new pkijs.ExtKeyUsage({ keyPurposes: ["1.3.6.1.5.5.7.3.8"] }).toSchema().toBER(false),
    }),
  ];
  await cert.subjectPublicKeyInfo.importKey(keys.publicKey);
  await cert.sign(keys.privateKey, "SHA-256");
  return { cert, keys };
}

/**
 * A token over an arbitrary imprint, signed by the attacker's key, that carries the genuine TSA certificate.
 * Variant 1: issuer-and-serial sid naming the attacker cert, attacker cert first, genuine cert last.
 * Variant 2: subject-key-identifier sid, genuine cert first, attacker cert named like the trusted root.
 */
async function forgedToken(legit: TestTsa, variant: 1 | 2, imprint: Uint8Array): Promise<Uint8Array> {
  const legitCert = parseCert(legit.signerCertDer);
  const { cert: evil, keys } = await attackerCert(variant === 2 ? parseCert(legit.rootDer).subject : null);
  const tstInfo = new pkijs.TSTInfo({
    version: 1,
    policy: "1.2.3.4.1",
    messageImprint: new pkijs.MessageImprint({
      hashAlgorithm: new pkijs.AlgorithmIdentifier({ algorithmId: SHA256_OID }),
      hashedMessage: new asn1js.OctetString({ valueHex: imprint.slice().buffer }),
    }),
    serialNumber: new asn1js.Integer({ value: 1 }),
    genTime: new Date(Date.now() - 1000),
  });
  const tstRaw = new Uint8Array(tstInfo.toSchema().toBER(false));
  const signedAttrs = new pkijs.SignedAndUnsignedAttributes({
    type: 0,
    attributes: [
      new pkijs.Attribute({ type: "1.2.840.113549.1.9.3", values: [new asn1js.ObjectIdentifier({ value: TST_INFO_OID })] }),
      new pkijs.Attribute({ type: "1.2.840.113549.1.9.4", values: [new asn1js.OctetString({ valueHex: sha256(tstRaw).buffer })] }),
    ],
  });
  const ski = new Uint8Array(
    crypto.createHash("sha1").update(new Uint8Array(evil.subjectPublicKeyInfo.subjectPublicKey.valueBlock.valueHexView)).digest()
  );
  const sid =
    variant === 1
      ? new pkijs.IssuerAndSerialNumber({ issuer: evil.issuer, serialNumber: evil.serialNumber })
      : new asn1js.Primitive({ idBlock: { tagClass: 3, tagNumber: 0 }, valueHex: ski.buffer });
  const signedData = new pkijs.SignedData({
    version: 3,
    encapContentInfo: new pkijs.EncapsulatedContentInfo({
      eContentType: TST_INFO_OID,
      eContent: new asn1js.OctetString({ valueHex: tstRaw.buffer }),
    }),
    certificates: variant === 1 ? [evil, legitCert] : [legitCert, evil],
    signerInfos: [
      new pkijs.SignerInfo({
        version: variant === 1 ? 1 : 3,
        sid: sid as unknown as pkijs.IssuerAndSerialNumber,
        signedAttrs,
      }),
    ],
  });
  await signedData.sign(keys.privateKey, 0, "SHA-256");
  return new Uint8Array(
    new pkijs.ContentInfo({ contentType: pkijs.ContentInfo.SIGNED_DATA, content: signedData.toSchema(true) }).toSchema().toBER(false)
  );
}

describe("verifyTimeStampToken refuses tokens not signed by a certificate that chains to a trusted root", () => {
  for (const variant of [1, 2] as const) {
    test(`forgery variant ${variant}: an attacker key carrying the genuine TSA certificate is invalid`, async () => {
      const legit = await createTestTsa();
      const imprint = sha256("forged document");
      const v = await verifyTimeStampToken({
        tokenDer: await forgedToken(legit, variant, imprint),
        expectedMessageImprint: imprint,
        expectedNonceHex: null,
        trustedRootPems: [legit.rootPem],
      });
      expect(v.status).toBe("invalid");
      expect(v.signerCertificateDer).toBeUndefined();
    });
  }

  test("a genuine token verifies, and returns the certificate that signed it", async () => {
    const tsa = await createTestTsa();
    const imprint = sha256("document");
    const { tsqDer, nonceHex } = buildRfc3161TimeStampReq(imprint);
    const v = await verifyTimeStampToken({
      tokenDer: timeStampTokenFromResponse(await tsa.provider.submit(tsqDer)),
      expectedMessageImprint: imprint,
      expectedNonceHex: nonceHex,
      trustedRootPems: [tsa.rootPem],
    });
    expect(v.status).toBe("valid");
    expect(v.signerCertificateDer).toEqual(tsa.signerCertDer);
  });

  test("the imprint must be a SHA-256 hash", async () => {
    const tsa = await createTestTsa();
    const imprint = sha256("document");
    const tsq = new pkijs.TimeStampReq({
      version: 1,
      messageImprint: new pkijs.MessageImprint({
        hashAlgorithm: new pkijs.AlgorithmIdentifier({ algorithmId: "2.16.840.1.101.3.4.2.3", algorithmParams: new asn1js.Null() }),
        hashedMessage: new asn1js.OctetString({ valueHex: imprint.slice().buffer }),
      }),
      certReq: true,
    });
    const v = await verifyTimeStampToken({
      tokenDer: timeStampTokenFromResponse(await tsa.provider.submit(new Uint8Array(tsq.toSchema().toBER(false)))),
      expectedMessageImprint: imprint,
      expectedNonceHex: null,
      trustedRootPems: [tsa.rootPem],
    });
    expect(v.status).toBe("invalid");
    expect(v.reason).toBe("UNSUPPORTED_IMPRINT_ALGORITHM");
  });

  for (const [name, tamper, reason] of [
    ["content-type attribute", { contentTypeOid: "1.2.840.113549.1.7.1" }, "CONTENT_TYPE_ATTRIBUTE_MISMATCH"],
    ["ESS signing-certificate-v2 hash", { wrongEssCertHash: true }, "ESS_SIGNING_CERTIFICATE_MISMATCH"],
  ] as const) {
    test(`a token signed by the genuine TSA with a wrong ${name} is invalid`, async () => {
      const tsa = await createTestTsa({ tamper });
      const imprint = sha256("document");
      const { tsqDer, nonceHex } = buildRfc3161TimeStampReq(imprint);
      const v = await verifyTimeStampToken({
        tokenDer: timeStampTokenFromResponse(await tsa.provider.submit(tsqDer)),
        expectedMessageImprint: imprint,
        expectedNonceHex: nonceHex,
        trustedRootPems: [tsa.rootPem],
      });
      expect(v.status).toBe("invalid");
      expect(v.reason).toBe(reason);
    });
  }
  // RFC 3161 2.3: the signer certificate's extended key usage is critical and holds id-kp-timeStamping alone.
  for (const [name, eku, reason] of [
    ["a non-critical EKU", { critical: false, purposes: ["1.3.6.1.5.5.7.3.8"] }, "TSA_CERT_EKU_NOT_CRITICAL"],
    ["timeStamping plus another purpose", { critical: true, purposes: ["1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.4"] }, "TSA_CERT_EKU_NOT_TIMESTAMPING_ONLY"],
    ["no EKU", null, "MISSING_TIME_STAMPING_EKU"],
  ] as const) {
    test(`a token whose signer certificate has ${name} is invalid`, async () => {
      const tsa = await createTestTsa({ eku: eku && { critical: eku.critical, purposes: [...eku.purposes] } });
      const imprint = sha256("document");
      const { tsqDer, nonceHex } = buildRfc3161TimeStampReq(imprint);
      const v = await verifyTimeStampToken({
        tokenDer: timeStampTokenFromResponse(await tsa.provider.submit(tsqDer)),
        expectedMessageImprint: imprint,
        expectedNonceHex: nonceHex,
        trustedRootPems: [tsa.rootPem],
      });
      expect(v.status).toBe("invalid");
      expect(v.reason).toBe(reason);
    });
  }
});

// Four of the five bundled anchors are CAs that are not self-signed: these pin the pkijs behaviour they rely on.
describe("verifyTimeStampToken with an anchor that is not self-signed", () => {
  const verifyWith = async (tsa: TestTsa, anchorPem: string) => {
    const imprint = sha256("document");
    const { tsqDer, nonceHex } = buildRfc3161TimeStampReq(imprint);
    return verifyTimeStampToken({
      tokenDer: timeStampTokenFromResponse(await tsa.provider.submit(tsqDer)),
      expectedMessageImprint: imprint,
      expectedNonceHex: nonceHex,
      trustedRootPems: [anchorPem],
    });
  };

  test("an intermediate CA given as the only anchor verifies its TSA's token, with or without the root in the token", async () => {
    const root = await createTestCa({ cn: "Test Root" });
    const anchor = await createTestCa({ cn: "Test Timestamping CA", issuer: root });
    for (const tokenCerts of [[anchor.cert, root.cert], [anchor.cert]]) {
      const v = await verifyWith(await createTestTsa({ issuer: anchor, tokenCerts }), anchor.pem);
      expect(v.status).toBe("valid");
      expect(v.chainDer).toHaveLength(2);
    }
  });

  test("a certificate under the anchor without the CA flag cannot issue a TSA certificate", async () => {
    const root = await createTestCa({ cn: "Test Root" });
    const anchor = await createTestCa({ cn: "Test Timestamping CA", issuer: root });
    const notCa = await createTestCa({ cn: "Test Not A CA", issuer: anchor, cA: false });
    const refused = await verifyWith(await createTestTsa({ issuer: notCa, tokenCerts: [notCa.cert] }), anchor.pem);
    expect(refused.status).toBe("invalid");
    expect(refused.reason).toStartWith("TSA_CHAIN_INVALID");
    // The same chain with the flag set verifies, so the refusal is the flag's.
    const subCa = await createTestCa({ cn: "Test Sub CA", issuer: anchor });
    expect((await verifyWith(await createTestTsa({ issuer: subCa, tokenCerts: [subCa.cert] }), anchor.pem)).status).toBe("valid");
  });
});
