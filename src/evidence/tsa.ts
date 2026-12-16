import type { Database } from "bun:sqlite";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { encodeCanonicalCbor } from "../crypto/canonicalization.ts";
import { uuidv7 } from "../crypto/hashing.ts";
import type { ActiveTsa } from "./tsa-settings.ts";
import { classifyAccreditation } from "./accredited-tsa.ts";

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

const TRUST_ANCHORS_DIR = join(import.meta.dir, "trust-anchors");

/** Every anchor bundled in trust-anchors/: DigiCert's root and the CAs that issue the listed accredited TSAs' certificates (not all self-signed). */
export function bundledTsaRootPems(): string[] {
  return readdirSync(TRUST_ANCHORS_DIR)
    .filter((f) => f.endsWith(".pem"))
    .sort()
    .map((f) => readFileSync(join(TRUST_ANCHORS_DIR, f), "utf8"));
}

/** The DER of the first CERTIFICATE block; other PEM blocks and text around it are not read. */
function pemToDer(pem: string): Uint8Array {
  const b64 = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(pem)?.[1] ?? "";
  return new Uint8Array(Buffer.from(b64.replace(/\s+/g, ""), "base64"));
}

export function certificateFromDer(der: Uint8Array): pkijs.Certificate {
  return new pkijs.Certificate({ schema: asn1js.fromBER(der.slice().buffer).result });
}

/** Parses one PEM certificate; throws if it is not one. */
export function certificateFromPem(pem: string): pkijs.Certificate {
  if (!pem.includes("-----BEGIN CERTIFICATE-----")) throw new Error("NOT_A_CERTIFICATE_PEM");
  return certificateFromDer(pemToDer(pem));
}

/**
 * The certificate of a PEM text, written afresh from its DER as one CERTIFICATE block; null when the text holds any
 * other PEM block (a private key, say) or more than one. Throws if the block is not a certificate.
 */
export function singleCertificatePem(pem: string): string | null {
  const labels = [...pem.matchAll(/-----BEGIN ([^-]*)-----/g)].map((m) => m[1]);
  if (labels.length !== 1 || labels[0] !== "CERTIFICATE") return null;
  const lines = Buffer.from(certificateFromPem(pem).toSchema().toBER(false)).toString("base64").match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

const DN_NAMES: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
};

export function dnString(name: pkijs.RelativeDistinguishedNames): string {
  return name.typesAndValues
    .map((t) => `${DN_NAMES[t.type] ?? t.type}=${String((t.value.valueBlock as { value?: unknown }).value ?? "")}`)
    .join(", ");
}

export interface CoreCommitmentInput {
  contractId: string;
  documentVersion: number;
  finalPdfSha256: string;
  frozenPdfSha256: string;
  /** intent_sha256 of each signer's consent, in signer order. */
  signerIntentSha256: string[];
  auditChainRoot: string;
}

/**
 * Computes a salted SHA-256 commitment over the Evidence Core Manifest elements.
 * Only this commitment (NOT the document or PII) is sent to an external RFC 3161 TSA.
 */
export function buildSaltedCoreCommitment(
  input: CoreCommitmentInput,
  existingSalt?: Uint8Array
): {
  commitmentVersion: 2;
  salt: Uint8Array;
  preimageBytes: Uint8Array;
  messageImprint: Uint8Array;
} {
  const salt = existingSalt ?? new Uint8Array(crypto.randomBytes(32));
  const coreBytes = encodeCanonicalCbor({
    commitment_version: 2,
    contract_id: input.contractId,
    document_version: input.documentVersion,
    final_pdf_sha256: input.finalPdfSha256,
    frozen_pdf_sha256: input.frozenPdfSha256,
    signer_intent_sha256: input.signerIntentSha256,
    audit_chain_root: input.auditChainRoot,
  });

  const preimageBytes = new Uint8Array(
    Buffer.concat([
      Buffer.from("jp-contract-evidence-core-commitment-v1:", "utf8"),
      Buffer.from(salt),
      Buffer.from(coreBytes),
    ])
  );
  const messageImprint = new Uint8Array(
    crypto.createHash("sha256").update(preimageBytes).digest()
  );

  return {
    commitmentVersion: 2,
    salt,
    preimageBytes,
    messageImprint,
  };
}

export function buildRfc3161TimeStampReq(messageImprint: Uint8Array): {
  tsqDer: Uint8Array;
  nonceHex: string;
} {
  const nonceBytes = new Uint8Array(crypto.randomBytes(8));
  nonceBytes[0] = (nonceBytes[0]! & 0x7f) || 1;
  const nonceHex = Buffer.from(nonceBytes).toString("hex");

  const tsReq = new pkijs.TimeStampReq({
    version: 1,
    messageImprint: new pkijs.MessageImprint({
      hashAlgorithm: new pkijs.AlgorithmIdentifier({
        algorithmId: "2.16.840.1.101.3.4.2.1", // SHA-256
        algorithmParams: new asn1js.Null(),
      }),
      hashedMessage: new asn1js.OctetString({
        valueHex: messageImprint.slice().buffer,
      }),
    }),
    nonce: new asn1js.Integer({ valueHex: nonceBytes.buffer }),
    certReq: true,
  });

  return {
    tsqDer: new Uint8Array(tsReq.toSchema().toBER(false)),
    nonceHex,
  };
}

/**
 * Whether issuer names lead from the signer, through the token's other certificates, to a given root's subject.
 * Names only, no signatures: a path that exists by name but fails on a certificate counts as reaching the root.
 */
function reachesRootByName(signer: pkijs.Certificate, others: pkijs.Certificate[], roots: pkijs.Certificate[]): boolean {
  const seen = new Set<pkijs.Certificate>();
  for (let frontier = [signer]; frontier.length > 0; ) {
    if (frontier.some((c) => roots.some((r) => c.issuer.isEqual(r.subject)))) return true;
    frontier = others.filter((o) => !seen.has(o) && frontier.some((c) => c.issuer.isEqual(o.subject)));
    for (const o of frontier) seen.add(o);
  }
  return false;
}

export interface TimestampTokenVerifyResult {
  status: "valid" | "invalid" | "indeterminate";
  reason: string;
  genTimeIso?: string;
  policyOid?: string;
  serialNumberHex?: string;
  certificateChainPem?: string;
  signerCertificateDer?: Uint8Array;
  signerNotAfterIso?: string;
  chainDer?: Uint8Array[];
  /** Set on TSA_CHAIN_INVALID when no name in the token's chain leads to a given root: unchecked, not shown bad. genTimeIso and signerNotAfterIso are then set too. */
  noPathToTrustedRoot?: true;
}

const TST_INFO_OID = "1.2.840.113549.1.9.16.1.4";
const SHA1_OID = "1.3.14.3.2.26";
const SHA256_OID = "2.16.840.1.101.3.4.2.1";
const CONTENT_TYPE_ATTR = "1.2.840.113549.1.9.3";
const ESS_SIGNING_CERT_ATTR = "1.2.840.113549.1.9.16.2.12";
const ESS_SIGNING_CERT_V2_ATTR = "1.2.840.113549.1.9.16.2.47";
const HASH_BY_OID: Record<string, string> = {
  [SHA1_OID]: "sha1",
  [SHA256_OID]: "sha256",
  "2.16.840.1.101.3.4.2.2": "sha384",
  "2.16.840.1.101.3.4.2.3": "sha512",
};

const children = (block: unknown): unknown[] => {
  const v = (block as { valueBlock?: { value?: unknown } } | undefined)?.valueBlock?.value;
  return Array.isArray(v) ? v : [];
};

/** ESS signing-certificate (SHA-1) and -v2 attributes, when present, must name the signer certificate in their first ESSCertID. */
function essNamesSigner(attrs: pkijs.Attribute[], signerCertDer: Uint8Array): boolean {
  for (const attr of attrs) {
    const v2 = attr.type === ESS_SIGNING_CERT_V2_ATTR;
    if (!v2 && attr.type !== ESS_SIGNING_CERT_ATTR) continue;
    // SigningCertificate(V2) -> certs -> first ESSCertID(v2) -> its fields
    const certId = children(children(children(attr.values[0])[0])[0]);
    let algorithm = v2 ? SHA256_OID : SHA1_OID;
    let hash = certId[0];
    if (v2 && hash instanceof asn1js.Sequence) {
      const oid = children(hash)[0];
      algorithm = oid instanceof asn1js.ObjectIdentifier ? oid.getValue() : "";
      hash = certId[1];
    }
    const name = HASH_BY_OID[algorithm];
    if (!name || !(hash instanceof asn1js.OctetString)) return false;
    const expected = crypto.createHash(name).update(signerCertDer).digest();
    if (!expected.equals(Buffer.from(hash.valueBlock.valueHexView))) return false;
  }
  return true;
}

/** The TimeStampToken (CMS ContentInfo, DER) of a TimeStampResp; throws a code if the TSA did not grant one. */
export function timeStampTokenFromResponse(tsrDer: Uint8Array): Uint8Array {
  const asn1 = asn1js.fromBER(tsrDer.slice().buffer);
  if (asn1.offset === -1) throw new Error("INVALID_TSR_ASN1");
  const tsResp = new pkijs.TimeStampResp({ schema: asn1.result });
  const pkiStatus = tsResp.status.status;
  if (pkiStatus !== 0 && pkiStatus !== 1) throw new Error(`TSA_PKI_STATUS_${pkiStatus}`);
  if (!tsResp.timeStampToken) throw new Error("MISSING_TIMESTAMP_TOKEN");
  return new Uint8Array(tsResp.timeStampToken.toSchema().toBER(false));
}

/**
 * Verifies an RFC 3161 TimeStampToken offline: imprint, nonce, CMS signature, time-stamping EKU and the
 * chain to one of the trusted roots, all as of the token's genTime.
 */
export async function verifyTimeStampToken(opts: {
  tokenDer: Uint8Array;
  expectedMessageImprint: Uint8Array;
  expectedNonceHex: string | null;
  trustedRootPems: readonly string[];
}): Promise<TimestampTokenVerifyResult> {
  // Outside the try: a root that does not parse is the caller's input, not the token's, so it throws instead of making the token invalid.
  const rootCerts = opts.trustedRootPems.map(certificateFromPem);
  try {
    const asn1 = asn1js.fromBER(opts.tokenDer.slice().buffer);
    if (asn1.offset === -1) {
      return { status: "invalid", reason: "INVALID_TOKEN_ASN1" };
    }
    const contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
    const signedData = new pkijs.SignedData({ schema: contentInfo.content });
    const eContent = signedData.encapContentInfo.eContent;
    if (!eContent || signedData.encapContentInfo.eContentType !== TST_INFO_OID) {
      return { status: "invalid", reason: "MISSING_TST_INFO" };
    }
    const tstRaw = new Uint8Array(eContent.getValue());
    const tstAsn1 = asn1js.fromBER(tstRaw.slice().buffer);
    if (tstAsn1.offset === -1) {
      return { status: "invalid", reason: "INVALID_TST_INFO_ASN1" };
    }
    const tstInfo = new pkijs.TSTInfo({ schema: tstAsn1.result });

    if (tstInfo.messageImprint.hashAlgorithm.algorithmId !== SHA256_OID) {
      return { status: "invalid", reason: "UNSUPPORTED_IMPRINT_ALGORITHM" };
    }
    const tokenImprint = new Uint8Array(
      tstInfo.messageImprint.hashedMessage.valueBlock.valueHexView
    );
    if (!Buffer.from(tokenImprint).equals(Buffer.from(opts.expectedMessageImprint))) {
      return { status: "invalid", reason: "MESSAGE_IMPRINT_MISMATCH" };
    }

    if (opts.expectedNonceHex) {
      if (!tstInfo.nonce) return { status: "invalid", reason: "MISSING_NONCE" };
      const tokenNonce = Buffer.from(tstInfo.nonce.valueBlock.valueHexView)
        .toString("hex")
        .replace(/^0+/, "")
        .toLowerCase();
      const expectedNorm = opts.expectedNonceHex.replace(/^0+/, "").toLowerCase();
      if (tokenNonce !== expectedNorm) {
        return { status: "invalid", reason: "NONCE_MISMATCH" };
      }
    }

    const certs = (signedData.certificates ?? []).filter(
      (c): c is pkijs.Certificate => c instanceof pkijs.Certificate
    );
    if (certs.length === 0) {
      return { status: "indeterminate", reason: "NO_TSA_CERT_IN_TOKEN" };
    }

    const signerInfo = signedData.signerInfos.length === 1 ? signedData.signerInfos[0]! : null;
    if (!signerInfo) {
      return { status: "invalid", reason: "NOT_ONE_SIGNER_INFO" };
    }
    const signedAttrs = signerInfo.signedAttrs?.attributes ?? [];
    if (signedAttrs.length === 0) {
      return { status: "invalid", reason: "MISSING_SIGNED_ATTRIBUTES" };
    }
    const contentTypes = signedAttrs.filter((a) => a.type === CONTENT_TYPE_ATTR);
    const contentType = contentTypes.length === 1 ? contentTypes[0]!.values[0] : undefined;
    if (!(contentType instanceof asn1js.ObjectIdentifier) || contentType.getValue() !== TST_INFO_OID) {
      return { status: "invalid", reason: "CONTENT_TYPE_ATTRIBUTE_MISMATCH" };
    }

    // The imprint was compared above; pkijs would otherwise demand the hashed data itself for a TSTInfo.
    // The signature covers the signed attributes (content type checked above), not this field, so relabelling it locally changes nothing that is checked.
    signedData.encapContentInfo.eContentType = "1.2.840.113549.1.7.1";
    // pkijs finds the signer certificate from the sid (issuer and serial, or subject key identifier) and checks the signature with it.
    let signerCert: pkijs.Certificate;
    try {
      const verified = await signedData.verify({ signer: 0, checkChain: false, extendedMode: true });
      if (verified.signatureVerified !== true || !verified.signerCertificate) {
        return { status: "invalid", reason: "TSA_CMS_SIGNATURE_INVALID" };
      }
      signerCert = verified.signerCertificate;
    } catch {
      return { status: "invalid", reason: "TSA_CMS_SIGNATURE_INVALID" };
    }
    const signerCertDer = new Uint8Array(signerCert.toSchema().toBER(false));
    if (!essNamesSigner(signedAttrs, signerCertDer)) {
      return { status: "invalid", reason: "ESS_SIGNING_CERTIFICATE_MISMATCH" };
    }

    // RFC 3161 2.3: one critical extended key usage holding id-kp-timeStamping alone, so a CA's other certificates cannot sign tokens.
    const ekuExts = signerCert.extensions?.filter((e) => e.extnID === "2.5.29.37") ?? [];
    const ekuParsed = ekuExts.length === 1 ? (ekuExts[0]!.parsedValue as pkijs.ExtKeyUsage | undefined) : undefined;
    if (!ekuParsed?.keyPurposes.includes("1.3.6.1.5.5.7.3.8")) {
      return { status: "invalid", reason: "MISSING_TIME_STAMPING_EKU" };
    }
    if (ekuParsed.keyPurposes.length !== 1) {
      return { status: "invalid", reason: "TSA_CERT_EKU_NOT_TIMESTAMPING_ONLY" };
    }
    if (!ekuExts[0]!.critical) {
      return { status: "invalid", reason: "TSA_CERT_EKU_NOT_CRITICAL" };
    }

    const genTime = tstInfo.genTime;
    if (genTime < signerCert.notBefore.value || genTime > signerCert.notAfter.value) {
      return { status: "invalid", reason: "TSA_CERT_EXPIRED_AT_GENTIME" };
    }

    if (opts.trustedRootPems.length === 0) {
      return { status: "indeterminate", reason: "NO_TRUSTED_TSA_ROOT" };
    }
    const isSigner = (c: pkijs.Certificate) => Buffer.from(c.tbsView).equals(Buffer.from(signerCert.tbsView));
    // pkijs validates the last certificate given, so the signer goes last. Other certificates named like a trusted
    // root (cross-signed copies) are left out: pkijs abandons the whole search when one branch has no issuer, and
    // leaving candidates out can only make a chain fail, never pass. The signer itself is never left out.
    const others = certs.filter((c) => !isSigner(c) && !rootCerts.some((r) => c.subject.isEqual(r.subject)));
    const chainEngine = new pkijs.CertificateChainValidationEngine({
      trustedCerts: rootCerts,
      certs: [...others, signerCert],
      checkDate: genTime,
    });
    const chainResult = await chainEngine.verify();
    const leaf = chainResult.certificatePath?.[0];
    if (!chainResult.result || !leaf || !isSigner(leaf)) {
      return {
        status: "invalid",
        reason: `TSA_CHAIN_INVALID: ${chainResult.resultMessage}`,
        // Without a path the token is still tied to its package by its times: the caller compares them with the manifest.
        ...(reachesRootByName(signerCert, others, rootCerts)
          ? {}
          : { noPathToTrustedRoot: true as const, genTimeIso: genTime.toISOString(), signerNotAfterIso: signerCert.notAfter.value.toISOString() }),
      };
    }

    // The validated path only: signer first, trusted root last (revocation checks need each certificate's issuer).
    const chainDer = (chainResult.certificatePath ?? []).map((c) => new Uint8Array(c.toSchema().toBER(false)));
    const chainPem = chainDer
      .map((der) => {
        const lines = Buffer.from(der).toString("base64").match(/.{1,64}/g) ?? [];
        return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----`;
      })
      .join("\n");

    return {
      status: "valid",
      reason: "VERIFIED_OFFLINE",
      genTimeIso: genTime.toISOString(),
      policyOid: tstInfo.policy,
      serialNumberHex: Buffer.from(tstInfo.serialNumber.valueBlock.valueHexView).toString("hex"),
      certificateChainPem: chainPem,
      signerCertificateDer: signerCertDer,
      signerNotAfterIso: signerCert.notAfter.value.toISOString(),
      chainDer,
    };
  } catch (err) {
    return {
      status: "invalid",
      reason: err instanceof Error ? err.message : "TSA_VERIFY_EXCEPTION",
    };
  }
}

/**
 * Verifies an RFC 3161 TimeStampResp offline against the trusted roots and the commitment preimage.
 */
export async function verifyTimestampResponseOffline(opts: {
  tsrDer: Uint8Array;
  commitmentPreimage: Uint8Array;
  expectedMessageImprint: Uint8Array;
  expectedNonceHex: string | null;
  trustedRootPems: readonly string[];
}): Promise<TimestampTokenVerifyResult> {
  const preimageHash = crypto.createHash("sha256").update(opts.commitmentPreimage).digest();
  if (!preimageHash.equals(Buffer.from(opts.expectedMessageImprint))) {
    return { status: "invalid", reason: "COMMITMENT_PREIMAGE_MISMATCH" };
  }
  let tokenDer: Uint8Array;
  try {
    tokenDer = timeStampTokenFromResponse(opts.tsrDer);
  } catch (err) {
    return { status: "invalid", reason: err instanceof Error ? err.message : "INVALID_TSR" };
  }
  return verifyTimeStampToken({
    tokenDer,
    expectedMessageImprint: opts.expectedMessageImprint,
    expectedNonceHex: opts.expectedNonceHex,
    trustedRootPems: opts.trustedRootPems,
  });
}

/** One RFC 3161 TSA; the endpoint and any credentials belong to the provider. */
export interface TimestampProvider {
  readonly providerId: string;
  submit(tsqDer: Uint8Array): Promise<Uint8Array>;
}

export interface TimestampReceiptRow {
  id: string;
  contract_id: string;
  evidence_package_id: string | null;
  provider_id: string;
  provider_endpoint: string;
  commitment_version: number;
  commitment_salt: Uint8Array;
  commitment_preimage_blob: Uint8Array | null;
  message_imprint_algorithm: string;
  message_imprint: string;
  nonce: string | null;
  request_blob: Uint8Array;
  token_blob: Uint8Array | null;
  tsa_certificate_chain_pem: string | null;
  tsa_policy_oid: string | null;
  tsa_serial_number: string | null;
  gen_time: string | null;
  status: "pending" | "attached" | "failed" | "verification_failed";
  validation_result: string;
  failure_code: string | null;
  attempt_count: number;
  next_retry_at: string | null;
  created_at: string;
  updated_at: string;
  tsa_kind: string | null;
  tsa_display_name: string | null;
  tsa_cert_not_after: string | null;
  accredited_service_id: string | null;
  accredited_service_name: string | null;
  accredited_list_date: string | null;
}

/** Consent gate of a row in timestamp_provider_settings (only the OpenTimestamps row is left there). */
export function isTimestampProviderConsentedAndEnabled(db: Database, providerId: string): { enabled: boolean } {
  const row = db
    .query("SELECT enabled, admin_consented_at FROM timestamp_provider_settings WHERE provider_id = ?1")
    .get(providerId) as { enabled: number; admin_consented_at: string | null } | null;
  return { enabled: row?.enabled === 1 && row.admin_consented_at !== null };
}

/** What is recorded about the TSA of a verified token: its kind, name, signer expiry and the accredited-list judgement (by certificate hash only). */
export function tsaSealFacts(active: ActiveTsa, verified: TimestampTokenVerifyResult) {
  return {
    kind: active.settings.kind,
    displayName: active.settings.displayName,
    certNotAfter: verified.signerNotAfterIso ?? null,
    accredited:
      verified.signerCertificateDer && verified.genTimeIso
        ? classifyAccreditation(active.accreditedList, verified.signerCertificateDer, new Date(verified.genTimeIso))
        : null,
  };
}

/** tsaSealFacts as the receipt's columns. */
export function tsaSealColumns(active: ActiveTsa, verified: TimestampTokenVerifyResult): Array<string | null> {
  const f = tsaSealFacts(active, verified);
  return [
    f.kind,
    f.displayName,
    f.certNotAfter,
    f.accredited?.serviceId ?? null,
    f.accredited?.serviceName ?? null,
    f.accredited?.listDate ?? null,
  ];
}

/**
 * Requests an RFC 3161 timestamp from the active TSA (resolveActiveTsa: enabled with admin consent),
 * never failing contract completion.
 */
export async function requestAndRecordTimestamp(
  db: Database,
  opts: {
    contractId: string;
    commitment: ReturnType<typeof buildSaltedCoreCommitment>;
    active: ActiveTsa;
  }
): Promise<TimestampReceiptRow> {
  const { provider, trustedRootPems, settings } = opts.active;
  const { tsqDer, nonceHex } = buildRfc3161TimeStampReq(opts.commitment.messageImprint);
  const id = uuidv7();
  const nowIso = new Date().toISOString();
  const imprintHex = Buffer.from(opts.commitment.messageImprint).toString("hex");

  db.query(
    `INSERT INTO timestamp_receipts (
      id, contract_id, provider_id, provider_endpoint, commitment_version,
      commitment_salt, commitment_preimage_blob, message_imprint_algorithm, message_imprint, nonce,
      request_blob, status, validation_result, attempt_count, created_at, updated_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'pending', 'indeterminate', 0, ?12, ?12)`
  ).run(
    id,
    opts.contractId,
    provider.providerId,
    settings.endpoint,
    opts.commitment.commitmentVersion,
    opts.commitment.salt,
    opts.commitment.preimageBytes,
    "SHA-256",
    imprintHex,
    nonceHex,
    tsqDer,
    nowIso
  );

  try {
    const tsrDer = await provider.submit(tsqDer);
    const verified = await verifyTimestampResponseOffline({
      tsrDer,
      commitmentPreimage: opts.commitment.preimageBytes,
      expectedMessageImprint: opts.commitment.messageImprint,
      expectedNonceHex: nonceHex,
      trustedRootPems,
    });

    const updatedAt = new Date().toISOString();
    if (verified.status === "valid") {
      db.query(
        `UPDATE timestamp_receipts
         SET token_blob = ?1, tsa_certificate_chain_pem = ?2, tsa_policy_oid = ?3,
             tsa_serial_number = ?4, gen_time = ?5, status = 'attached',
             validation_result = 'valid', attempt_count = 1, updated_at = ?6,
             tsa_kind = ?8, tsa_display_name = ?9, tsa_cert_not_after = ?10,
             accredited_service_id = ?11, accredited_service_name = ?12, accredited_list_date = ?13
         WHERE id = ?7`
      ).run(
        tsrDer,
        verified.certificateChainPem ?? null,
        verified.policyOid ?? null,
        verified.serialNumberHex ?? null,
        verified.genTimeIso ?? null,
        updatedAt,
        id,
        ...tsaSealColumns(opts.active, verified)
      );
    } else {
      db.query(
        `UPDATE timestamp_receipts
         SET token_blob = ?1, status = 'verification_failed',
             validation_result = ?2, failure_code = ?3, attempt_count = 1, updated_at = ?4
         WHERE id = ?5`
      ).run(tsrDer, verified.status, verified.reason, updatedAt, id);
    }
  } catch (err) {
    const failureCode = err instanceof Error ? err.message : "TSA_SUBMIT_FAILED";
    const nextRetryAt = new Date(Date.now() + 60_000).toISOString();
    db.query(
      `UPDATE timestamp_receipts
       SET status = 'failed', validation_result = 'indeterminate',
           failure_code = ?1, attempt_count = 1, next_retry_at = ?2, updated_at = ?3
       WHERE id = ?4`
    ).run(failureCode, nextRetryAt, new Date().toISOString(), id);
  }

  return db
    .query("SELECT * FROM timestamp_receipts WHERE id = ?1")
    .get(id) as TimestampReceiptRow;
}
