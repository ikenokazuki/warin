import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import { inspectPdfByteRanges } from "./incremental.ts";
import { pemToDer } from "./pades.ts";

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

export type CertTrustStatus = "trusted" | "untrusted" | "indeterminate";

export interface PdfSignatureValidationItem {
  index: number;
  byteRange: [number, number, number, number];
  cryptographicValid: boolean;
  hasSigningCertificateV2: boolean;
  signingCertV2HashMatches: boolean;
  certificateTrustStatus: CertTrustStatus;
  signerCertificateFingerprint: string;
  signerCommonName: string;
  reason?: string;
}

export interface PdfValidationReport {
  overallCryptographicValid: boolean;
  signatureCount: number;
  signatures: PdfSignatureValidationItem[];
  error?: string;
}

function extractSigningCertV2Hash(signerInfo: pkijs.SignerInfo): Uint8Array | null {
  const attrs = signerInfo.signedAttrs?.attributes ?? [];
  const attr = attrs.find((a) => a.type === "1.2.840.113549.1.9.16.2.47");
  if (!attr || !attr.values || attr.values.length === 0) return null;

  try {
    const sc2Seq = attr.values[0] as asn1js.Sequence;
    const certsSeq = sc2Seq.valueBlock.value[0] as asn1js.Sequence;
    const essCertIdV2 = certsSeq.valueBlock.value[0] as asn1js.Sequence;
    // ESSCertIDv2: [hashAlgorithm (optional SEQUENCE)], certHash (OCTET STRING)
    for (const elem of essCertIdV2.valueBlock.value) {
      if (elem instanceof asn1js.OctetString) {
        return new Uint8Array(elem.valueBlock.valueHexView);
      }
    }
    return null;
  } catch {
    return null;
  }
}

function getCommonName(cert: pkijs.Certificate): string {
  const cn = cert.subject.typesAndValues.find((tv) => tv.type === "2.5.4.3");
  return cn ? String(cn.value.valueBlock.value) : "unknown";
}

/**
 * Pure offline cryptographic & structure verifier for PAdES (ETSI.CAdES.detached) PDF signatures.
 * Separates mathematical signature validity from certificate chain trust status.
 */
export async function validatePdfSignaturesOffline(
  pdfBytes: Uint8Array,
  trustedCaPems: string[] = []
): Promise<PdfValidationReport> {
  let inspected;
  try {
    inspected = inspectPdfByteRanges(Buffer.from(pdfBytes));
  } catch (err) {
    return {
      overallCryptographicValid: false,
      signatureCount: 0,
      signatures: [],
      error: err instanceof Error ? err.message : "BYTERANGE_ERROR",
    };
  }

  if (inspected.length === 0) {
    return {
      overallCryptographicValid: false,
      signatureCount: 0,
      signatures: [],
      error: "NO_PDF_SIGNATURES_FOUND",
    };
  }

  const trustedCerts = trustedCaPems.map((pem) => {
    const der = pemToDer(pem);
    return new pkijs.Certificate({ schema: asn1js.fromBER(der.slice().buffer).result });
  });

  const items: PdfSignatureValidationItem[] = [];
  let allCryptoOk = true;

  for (let i = 0; i < inspected.length; i++) {
    const sigEntry = inspected[i]!;
    try {
      const asn1 = asn1js.fromBER(sigEntry.cmsDer.slice().buffer);
      if (asn1.offset === -1) {
        throw new Error("INVALID_CMS_ASN1");
      }
      const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
      const signedData = new pkijs.SignedData({ schema: contentInfo.content });

      const cryptoOk = await signedData.verify({
        signer: 0,
        data: sigEntry.signedDataBytes.slice().buffer,
        checkChain: false,
      });

      const certs = (signedData.certificates ?? []).filter(
        (c): c is pkijs.Certificate => c instanceof pkijs.Certificate
      );
      const signerInfo = signedData.signerInfos[0];
      if (!signerInfo || certs.length === 0) {
        throw new Error("MISSING_SIGNER_INFO_OR_CERT");
      }

      // Match signer certificate by IssuerAndSerialNumber
      let signerCert = certs[0]!;
      if (signerInfo.sid instanceof pkijs.IssuerAndSerialNumber) {
        const targetSerialHex = Buffer.from(
          signerInfo.sid.serialNumber.valueBlock.valueHexView
        ).toString("hex");
        const matched = certs.find(
          (c) =>
            Buffer.from(c.serialNumber.valueBlock.valueHexView).toString("hex") === targetSerialHex
        );
        if (matched) signerCert = matched;
      }

      const signerCertDer = new Uint8Array(signerCert.toSchema().toBER(false));
      const signerFp = crypto.createHash("sha256").update(signerCertDer).digest("hex");

      const essHash = extractSigningCertV2Hash(signerInfo);
      const hasSigningCertV2 = essHash !== null;
      const signingCertV2HashMatches =
        essHash !== null &&
        Buffer.from(essHash).equals(crypto.createHash("sha256").update(signerCertDer).digest());

      let trustStatus: CertTrustStatus = "indeterminate";
      if (trustedCerts.length > 0) {
        const chainEngine = new pkijs.CertificateChainValidationEngine({
          trustedCerts,
          certs,
        });
        const chainRes = await chainEngine.verify();
        trustStatus = chainRes.result ? "trusted" : "untrusted";
      }

      const sigValid = Boolean(cryptoOk) && hasSigningCertV2 && signingCertV2HashMatches;
      if (!sigValid) allCryptoOk = false;

      items.push({
        index: i + 1,
        byteRange: sigEntry.byteRange,
        cryptographicValid: sigValid,
        hasSigningCertificateV2: hasSigningCertV2,
        signingCertV2HashMatches,
        certificateTrustStatus: trustStatus,
        signerCertificateFingerprint: signerFp,
        signerCommonName: getCommonName(signerCert),
      });
    } catch (err) {
      allCryptoOk = false;
      items.push({
        index: i + 1,
        byteRange: sigEntry.byteRange,
        cryptographicValid: false,
        hasSigningCertificateV2: false,
        signingCertV2HashMatches: false,
        certificateTrustStatus: "indeterminate",
        signerCertificateFingerprint: "",
        signerCommonName: "unknown",
        reason: err instanceof Error ? err.message : "CMS_VERIFY_FAILED",
      });
    }
  }

  return {
    overallCryptographicValid: allCryptoOk,
    signatureCount: items.length,
    signatures: items,
  };
}
