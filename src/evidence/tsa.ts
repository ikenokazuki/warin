import type { Database } from "bun:sqlite";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { encodeCanonicalCbor } from "../crypto/canonicalization.ts";
import { uuidv7 } from "../crypto/hashing.ts";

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

export const DIGICERT_TRUST_ANCHOR_PATH = join(
  import.meta.dir,
  "trust-anchors/digicert-trusted-root-g4.pem"
);

export function loadDefaultTsaRootPem(): string {
  return readFileSync(DIGICERT_TRUST_ANCHOR_PATH, "utf8");
}

function pemToDer(pem: string): Uint8Array {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  return new Uint8Array(Buffer.from(b64, "base64"));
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

export interface OfflineTimestampVerifyResult {
  status: "valid" | "invalid" | "indeterminate";
  reason: string;
  genTimeIso?: string;
  policyOid?: string;
  serialNumberHex?: string;
  certificateChainPem?: string;
}

/**
 * Verifies an RFC 3161 TimeStampResp offline against a pinned Root CA PEM and preimage.
 */
export async function verifyTimestampResponseOffline(opts: {
  tsrDer: Uint8Array;
  commitmentPreimage: Uint8Array;
  expectedMessageImprint: Uint8Array;
  expectedNonceHex: string | null;
  trustedRootPem: string;
}): Promise<OfflineTimestampVerifyResult> {
  try {
    const asn1 = asn1js.fromBER(opts.tsrDer.slice().buffer);
    if (asn1.offset === -1) {
      return { status: "invalid", reason: "INVALID_TSR_ASN1" };
    }
    const tsResp = new pkijs.TimeStampResp({ schema: asn1.result });
    const pkiStatus = tsResp.status.status;
    if (pkiStatus !== 0 && pkiStatus !== 1) {
      return { status: "invalid", reason: `TSA_PKI_STATUS_${pkiStatus}` };
    }
    if (!tsResp.timeStampToken) {
      return { status: "invalid", reason: "MISSING_TIMESTAMP_TOKEN" };
    }

    const signedData = new pkijs.SignedData({ schema: tsResp.timeStampToken.content });
    const eContent = signedData.encapContentInfo.eContent;
    if (!eContent) {
      return { status: "invalid", reason: "MISSING_TST_INFO" };
    }
    const tstRaw = new Uint8Array(eContent.getValue());
    const tstAsn1 = asn1js.fromBER(tstRaw.slice().buffer);
    if (tstAsn1.offset === -1) {
      return { status: "invalid", reason: "INVALID_TST_INFO_ASN1" };
    }
    const tstInfo = new pkijs.TSTInfo({ schema: tstAsn1.result });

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

    let sigOk = false;
    try {
      sigOk = await signedData.verify({
        signer: 0,
        data: opts.commitmentPreimage.slice().buffer,
        checkChain: false,
      });
    } catch {
      return { status: "invalid", reason: "TSA_CMS_OR_IMPRINT_VERIFY_FAILED" };
    }
    if (!sigOk) {
      return { status: "invalid", reason: "TSA_CMS_SIGNATURE_INVALID" };
    }

    const sid = signedData.signerInfos[0]?.sid as
      | { issuer?: pkijs.RelativeDistinguishedNames; serialNumber?: asn1js.Integer }
      | undefined;
    const matchedSignerCert =
      sid?.issuer && sid?.serialNumber
        ? certs.find(
            (c) =>
              c.issuer.isEqual(sid.issuer!) &&
              Buffer.from(c.serialNumber.valueBlock.valueHexView).equals(
                Buffer.from(sid.serialNumber!.valueBlock.valueHexView)
              )
          )
        : undefined;
    const signerCert = matchedSignerCert ?? certs[0]!;
    const ekuExt = signerCert.extensions?.find((e) => e.extnID === "2.5.29.37");
    const ekuParsed = ekuExt?.parsedValue as pkijs.ExtKeyUsage | undefined;
    if (!ekuParsed?.keyPurposes.includes("1.3.6.1.5.5.7.3.8")) {
      return { status: "invalid", reason: "MISSING_TIME_STAMPING_EKU" };
    }

    const genTime = tstInfo.genTime;
    if (genTime < signerCert.notBefore.value || genTime > signerCert.notAfter.value) {
      return { status: "invalid", reason: "TSA_CERT_EXPIRED_AT_GENTIME" };
    }

    const rootCert = new pkijs.Certificate({
      schema: asn1js.fromBER(pemToDer(opts.trustedRootPem).slice().buffer).result,
    });
    // Exclude cross-signed certificates sharing the root subject so pkijs resolves directly to trustedRootPem
    const chainCerts = certs.filter((c) => !c.subject.isEqual(rootCert.subject));
    const chainEngine = new pkijs.CertificateChainValidationEngine({
      trustedCerts: [rootCert],
      certs: chainCerts.length > 0 ? chainCerts : certs,
      checkDate: genTime,
    });
    const chainResult = await chainEngine.verify();
    if (!chainResult.result) {
      return { status: "invalid", reason: `TSA_CHAIN_INVALID: ${chainResult.resultMessage}` };
    }

    const chainPem = certs
      .map((c) => {
        const b64 = Buffer.from(c.toSchema().toBER(false)).toString("base64");
        const lines = b64.match(/.{1,64}/g) ?? [];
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
    };
  } catch (err) {
    return {
      status: "invalid",
      reason: err instanceof Error ? err.message : "TSA_VERIFY_EXCEPTION",
    };
  }
}

export interface TimestampProvider {
  readonly providerId: string;
  submit(tsqDer: Uint8Array, endpoint: string): Promise<Uint8Array>;
}

/**
 * RFC 3161 HTTP provider for DigiCert Timestamp Authority.
 * Note: International RFC 3161 TSA; NOT a Japanese government-accredited TSA.
 */
export class DigiCertTsaProvider implements TimestampProvider {
  public readonly providerId = APP_PROTOCOL_CONSTANTS.DEFAULT_TSA_PROVIDER_ID;
  private lastRequestAtMs = 0;

  public async submit(tsqDer: Uint8Array, endpoint: string): Promise<Uint8Array> {
    const now = Date.now();
    const elapsed = now - this.lastRequestAtMs;
    if (elapsed < 500) {
      await Bun.sleep(500 - elapsed);
    }
    this.lastRequestAtMs = Date.now();

    const resp = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/timestamp-query" },
      body: tsqDer.slice().buffer,
      signal: AbortSignal.timeout(10_000),
    });

    if (!resp.ok) {
      throw new Error(`TSA_HTTP_${resp.status}`);
    }
    return new Uint8Array(await resp.arrayBuffer());
  }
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
}

export function isTimestampProviderConsentedAndEnabled(
  db: Database,
  providerId: string = APP_PROTOCOL_CONSTANTS.DEFAULT_TSA_PROVIDER_ID
): {
  enabled: boolean;
  endpoint: string;
} {
  const row = db
    .query(
      "SELECT endpoint, enabled, admin_consented_at FROM timestamp_provider_settings WHERE provider_id = ?1"
    )
    .get(providerId) as {
    endpoint: string;
    enabled: number;
    admin_consented_at: string | null;
  } | null;

  if (!row) {
    return {
      enabled: false,
      endpoint: APP_PROTOCOL_CONSTANTS.DEFAULT_TSA_ENDPOINT,
    };
  }
  return {
    enabled: row.enabled === 1 && row.admin_consented_at !== null,
    endpoint: row.endpoint,
  };
}

/**
 * Requests an RFC 3161 timestamp if admin consent is active, never failing contract completion.
 */
export async function requestAndRecordTimestamp(
  db: Database,
  opts: {
    contractId: string;
    commitment: ReturnType<typeof buildSaltedCoreCommitment>;
    provider?: TimestampProvider;
    trustedRootPem?: string;
  }
): Promise<TimestampReceiptRow | null> {
  const setting = isTimestampProviderConsentedAndEnabled(
    db,
    APP_PROTOCOL_CONSTANTS.DEFAULT_TSA_PROVIDER_ID
  );
  if (!setting.enabled) {
    return null;
  }

  const provider = opts.provider ?? new DigiCertTsaProvider();
  const trustedRootPem = opts.trustedRootPem ?? loadDefaultTsaRootPem();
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
    setting.endpoint,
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
    const tsrDer = await provider.submit(tsqDer, setting.endpoint);
    const verified = await verifyTimestampResponseOffline({
      tsrDer,
      commitmentPreimage: opts.commitment.preimageBytes,
      expectedMessageImprint: opts.commitment.messageImprint,
      expectedNonceHex: nonceHex,
      trustedRootPem,
    });

    const updatedAt = new Date().toISOString();
    if (verified.status === "valid") {
      db.query(
        `UPDATE timestamp_receipts
         SET token_blob = ?1, tsa_certificate_chain_pem = ?2, tsa_policy_oid = ?3,
             tsa_serial_number = ?4, gen_time = ?5, status = 'attached',
             validation_result = 'valid', attempt_count = 1, updated_at = ?6
         WHERE id = ?7`
      ).run(
        tsrDer,
        verified.certificateChainPem ?? null,
        verified.policyOid ?? null,
        verified.serialNumberHex ?? null,
        verified.genTimeIso ?? null,
        updatedAt,
        id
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
