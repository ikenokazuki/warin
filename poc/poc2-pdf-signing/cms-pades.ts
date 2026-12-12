import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";

// Ensure pkijs uses Node/WebCrypto engine cleanly in Bun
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

export interface TestCertBundle {
  caCertDer: Uint8Array;
  caCertPem: string;
  signerCertDer: Uint8Array;
  signerCertPem: string;
  signerPrivateKeyPem: string;
  algorithm: "RSA-3072" | "ECDSA-P256";
}

function derToPem(der: Uint8Array, label: string): string {
  const b64 = Buffer.from(der).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

export async function generateTestCertBundle(
  algorithm: "RSA-3072" | "ECDSA-P256"
): Promise<TestCertBundle> {
  const isRsa = algorithm === "RSA-3072";
  const signAlg = isRsa
    ? { name: "RSASSA-PKCS1-v1_5", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }
    : { name: "ECDSA", namedCurve: "P-256" };
  const signParams = isRsa ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } : { name: "ECDSA", hash: "SHA-256" };

  // 1. CA KeyPair & Self-signed Root CA Certificate
  const caKeys = (await webcrypto.subtle.generateKey(signAlg, true, ["sign", "verify"])) as CryptoKeyPair;
  const caCert = new pkijs.Certificate();
  caCert.version = 2;
  caCert.serialNumber = new asn1js.Integer({ value: 1001 });
  caCert.issuer.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.6", value: new asn1js.PrintableString({ value: "JP" }) }),
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.10", value: new asn1js.Utf8String({ value: "PoC Contract Test CA" }) }),
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: `PoC Root CA (${algorithm})` }) })
  );
  caCert.subject = caCert.issuer;
  const now = new Date();
  caCert.notBefore.value = new Date(now.getTime() - 60_000);
  caCert.notAfter.value = new Date(now.getTime() + 365 * 24 * 3600_000);
  caCert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.19", // BasicConstraints
      critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: true }).toSchema().toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.15", // KeyUsage: keyCertSign | cRLSign
      critical: true,
      extnValue: new asn1js.BitString({ valueHex: new Uint8Array([0b00000110]) }).toBER(false),
    }),
  ];
  await caCert.subjectPublicKeyInfo.importKey(caKeys.publicKey);
  await caCert.sign(caKeys.privateKey, "SHA-256");
  const caCertDer = new Uint8Array(caCert.toSchema().toBER(false));

  // 2. Signer KeyPair & End-Entity Certificate
  const signerKeys = (await webcrypto.subtle.generateKey(signAlg, true, ["sign", "verify"])) as CryptoKeyPair;
  const signerCert = new pkijs.Certificate();
  signerCert.version = 2;
  signerCert.serialNumber = new asn1js.Integer({ value: 2002 });
  signerCert.issuer = caCert.subject;
  signerCert.subject.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.6", value: new asn1js.PrintableString({ value: "JP" }) }),
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.10", value: new asn1js.Utf8String({ value: "PoC Contract Service Operator" }) }),
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: `PoC Witness Signer (${algorithm})` }) })
  );
  signerCert.notBefore.value = new Date(now.getTime() - 60_000);
  signerCert.notAfter.value = new Date(now.getTime() + 365 * 24 * 3600_000);
  signerCert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.19",
      critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: false }).toSchema().toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.15", // digitalSignature | nonRepudiation
      critical: true,
      extnValue: new asn1js.BitString({ valueHex: new Uint8Array([0b11000000]) }).toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.37", // EKU: emailProtection + documentSigning (1.3.6.1.5.5.7.3.36)
      critical: false,
      extnValue: new pkijs.ExtKeyUsage({
        keyPurposes: ["1.2.840.113583.1.1.5", "1.3.6.1.5.5.7.3.36"],
      })
        .toSchema()
        .toBER(false),
    }),
  ];
  await signerCert.subjectPublicKeyInfo.importKey(signerKeys.publicKey);
  await signerCert.sign(caKeys.privateKey, "SHA-256");
  const signerCertDer = new Uint8Array(signerCert.toSchema().toBER(false));

  const pkcs8 = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", signerKeys.privateKey));

  // Keep signParams referenced to ensure algorithm consistency
  void signParams;

  return {
    caCertDer,
    caCertPem: derToPem(caCertDer, "CERTIFICATE"),
    signerCertDer,
    signerCertPem: derToPem(signerCertDer, "CERTIFICATE"),
    signerPrivateKeyPem: derToPem(pkcs8, "PRIVATE KEY"),
    algorithm,
  };
}

/**
 * Builds a CAdES-BES / PAdES-B-B detached CMS SignedData DER bytes.
 * Includes id-aa-signingCertificateV2 (1.2.840.113549.1.9.16.2.47) in SignedAttributes.
 */
export async function buildPadesCmsDetached(
  dataToSign: Uint8Array,
  bundle: TestCertBundle
): Promise<Uint8Array> {
  const signerCertAsn1 = asn1js.fromBER(bundle.signerCertDer.slice().buffer);
  const caCertAsn1 = asn1js.fromBER(bundle.caCertDer.slice().buffer);
  const signerCert = new pkijs.Certificate({ schema: signerCertAsn1.result });
  const caCert = new pkijs.Certificate({ schema: caCertAsn1.result });

  // SHA-256 digest of detached PDF ByteRange data
  const messageDigestBytes = new Uint8Array(
    crypto.createHash("sha256").update(dataToSign).digest()
  );

  // SHA-256 digest of signer DER certificate for ESSCertIDv2
  const certHashBytes = new Uint8Array(
    crypto.createHash("sha256").update(bundle.signerCertDer).digest()
  );

  // Build SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2 }
  // ESSCertIDv2 ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT sha256, certHash OCTET STRING, issuerSerial IssuerSerial OPTIONAL }
  const signingCertificateV2Schema = new asn1js.Sequence({
    value: [
      new asn1js.Sequence({
        value: [
          new asn1js.Sequence({
            value: [new asn1js.OctetString({ valueHex: certHashBytes.buffer })],
          }),
        ],
      }),
    ],
  });

  const signedAttrs = new pkijs.SignedAndUnsignedAttributes({
    type: 0,
    attributes: [
      new pkijs.Attribute({
        type: "1.2.840.113549.1.9.3", // contentType
        values: [new asn1js.ObjectIdentifier({ value: "1.2.840.113549.1.7.1" })],
      }),
      new pkijs.Attribute({
        type: "1.2.840.113549.1.9.4", // messageDigest
        values: [new asn1js.OctetString({ valueHex: messageDigestBytes.buffer })],
      }),
      new pkijs.Attribute({
        type: "1.2.840.113549.1.9.16.2.47", // id-aa-signingCertificateV2
        values: [signingCertificateV2Schema],
      }),
    ],
  });

  // Import private key from PKCS#8 PEM
  const privateKeyObj = crypto.createPrivateKey(bundle.signerPrivateKeyPem);
  const pkcs8Der = privateKeyObj.export({ type: "pkcs8", format: "der" });
  const isRsa = bundle.algorithm === "RSA-3072";
  const cryptoKey = await webcrypto.subtle.importKey(
    "pkcs8",
    pkcs8Der,
    isRsa ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } : { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );

  const signedData = new pkijs.SignedData({
    version: 1,
    encapContentInfo: new pkijs.EncapsulatedContentInfo({
      eContentType: "1.2.840.113549.1.7.1", // id-data (detached: no eContent)
    }),
    certificates: [signerCert, caCert],
    signerInfos: [
      new pkijs.SignerInfo({
        version: 1,
        sid: new pkijs.IssuerAndSerialNumber({
          issuer: signerCert.issuer,
          serialNumber: signerCert.serialNumber,
        }),
        signedAttrs,
      }),
    ],
  });

  // Sign detached content
  await signedData.sign(cryptoKey, 0, "SHA-256", dataToSign.slice().buffer);

  const cmsContentInfo = new pkijs.ContentInfo({
    contentType: pkijs.ContentInfo.SIGNED_DATA,
    content: signedData.toSchema(true),
  });

  return new Uint8Array(cmsContentInfo.toSchema().toBER(false));
}
