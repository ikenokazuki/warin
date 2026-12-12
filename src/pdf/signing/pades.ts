import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";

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

export interface PadesSigningIdentity {
  caCertDer: Uint8Array;
  signerCertDer: Uint8Array;
  signerPrivateKeyPkcs8Der: Uint8Array;
  algorithm: "RSA-3072" | "ECDSA-P256";
}

export function pemToDer(pem: string): Uint8Array {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  return new Uint8Array(Buffer.from(b64, "base64"));
}

export function derToPem(der: Uint8Array, label: string): string {
  const b64 = Buffer.from(der).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/**
 * Generates an organization-local Root CA and PAdES witness signing certificate pair.
 * Note: Self-signed / local CA certificates are not automatically trusted by external PDF viewers.
 */
export async function generateLocalPadesAuthority(
  organizationName: string,
  algorithm: "RSA-3072" | "ECDSA-P256" = "RSA-3072"
): Promise<{
  caCertDer: Uint8Array;
  caCertPem: string;
  caPrivateKeyPkcs8Der: Uint8Array;
  signerCertDer: Uint8Array;
  signerCertPem: string;
  signerPublicKeySpkiDer: Uint8Array;
  signerPrivateKeyPkcs8Der: Uint8Array;
}> {
  const isRsa = algorithm === "RSA-3072";
  const keyGenAlg = isRsa
    ? { name: "RSASSA-PKCS1-v1_5", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }
    : { name: "ECDSA", namedCurve: "P-256" };

  const caKeys = (await webcrypto.subtle.generateKey(keyGenAlg, true, ["sign", "verify"])) as CryptoKeyPair;
  const now = new Date();

  const caCert = new pkijs.Certificate();
  caCert.version = 2;
  caCert.serialNumber = new asn1js.Integer({ valueHex: crypto.randomBytes(16).buffer });
  caCert.issuer.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.6", value: new asn1js.PrintableString({ value: "JP" }) }),
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.10", value: new asn1js.Utf8String({ value: organizationName }) }),
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: `${organizationName} Local Contract CA` }) })
  );
  caCert.subject = caCert.issuer;
  caCert.notBefore.value = new Date(now.getTime() - 60_000);
  caCert.notAfter.value = new Date(now.getTime() + 10 * 365 * 24 * 3600_000);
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
  const caCertDer = new Uint8Array(caCert.toSchema().toBER(false));
  const caPrivateKeyPkcs8Der = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", caKeys.privateKey));

  const signerKeys = (await webcrypto.subtle.generateKey(keyGenAlg, true, ["sign", "verify"])) as CryptoKeyPair;
  const signerCert = new pkijs.Certificate();
  signerCert.version = 2;
  signerCert.serialNumber = new asn1js.Integer({ valueHex: crypto.randomBytes(16).buffer });
  signerCert.issuer = caCert.subject;
  signerCert.subject.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.6", value: new asn1js.PrintableString({ value: "JP" }) }),
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.10", value: new asn1js.Utf8String({ value: organizationName }) }),
    new pkijs.AttributeTypeAndValue({ type: "2.5.4.3", value: new asn1js.Utf8String({ value: `${organizationName} Witness Signer` }) })
  );
  signerCert.notBefore.value = new Date(now.getTime() - 60_000);
  signerCert.notAfter.value = new Date(now.getTime() + 3 * 365 * 24 * 3600_000);
  signerCert.extensions = [
    new pkijs.Extension({
      extnID: "2.5.29.19",
      critical: true,
      extnValue: new pkijs.BasicConstraints({ cA: false }).toSchema().toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.15",
      critical: true,
      extnValue: new asn1js.BitString({ valueHex: new Uint8Array([0b11000000]) }).toBER(false),
    }),
    new pkijs.Extension({
      extnID: "2.5.29.37",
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
  const signerPublicKeySpkiDer = new Uint8Array(await webcrypto.subtle.exportKey("spki", signerKeys.publicKey));
  const signerPrivateKeyPkcs8Der = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", signerKeys.privateKey));

  return {
    caCertDer,
    caCertPem: derToPem(caCertDer, "CERTIFICATE"),
    caPrivateKeyPkcs8Der,
    signerCertDer,
    signerCertPem: derToPem(signerCertDer, "CERTIFICATE"),
    signerPublicKeySpkiDer,
    signerPrivateKeyPkcs8Der,
  };
}

/**
 * Builds an ETSI EN 319 142-1 PAdES-B-B (ETSI.CAdES.detached) CMS SignedData DER
 * including id-aa-signingCertificateV2 (OID 1.2.840.113549.1.9.16.2.47).
 */
export async function buildPadesCmsDetached(
  dataToSign: Uint8Array,
  identity: PadesSigningIdentity
): Promise<Uint8Array> {
  const signerCert = new pkijs.Certificate({
    schema: asn1js.fromBER(identity.signerCertDer.slice().buffer).result,
  });
  const caCert = new pkijs.Certificate({
    schema: asn1js.fromBER(identity.caCertDer.slice().buffer).result,
  });

  const messageDigestBytes = new Uint8Array(crypto.createHash("sha256").update(dataToSign).digest());
  const certHashBytes = new Uint8Array(
    crypto.createHash("sha256").update(identity.signerCertDer).digest()
  );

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
        type: "1.2.840.113549.1.9.3",
        values: [new asn1js.ObjectIdentifier({ value: "1.2.840.113549.1.7.1" })],
      }),
      new pkijs.Attribute({
        type: "1.2.840.113549.1.9.4",
        values: [new asn1js.OctetString({ valueHex: messageDigestBytes.buffer })],
      }),
      new pkijs.Attribute({
        type: "1.2.840.113549.1.9.16.2.47",
        values: [signingCertificateV2Schema],
      }),
    ],
  });

  const isRsa = identity.algorithm === "RSA-3072";
  const cryptoKey = await webcrypto.subtle.importKey(
    "pkcs8",
    identity.signerPrivateKeyPkcs8Der.slice().buffer,
    isRsa ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } : { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"]
  );

  const signedData = new pkijs.SignedData({
    version: 1,
    encapContentInfo: new pkijs.EncapsulatedContentInfo({
      eContentType: "1.2.840.113549.1.7.1",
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

  await signedData.sign(cryptoKey, 0, "SHA-256", dataToSign.slice().buffer);

  const cmsContentInfo = new pkijs.ContentInfo({
    contentType: pkijs.ContentInfo.SIGNED_DATA,
    content: signedData.toSchema(true),
  });

  return new Uint8Array(cmsContentInfo.toSchema().toBER(false));
}
