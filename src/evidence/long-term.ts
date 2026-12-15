import type { Database } from "bun:sqlite";
import { uuidv7 } from "../crypto/hashing.ts";
import { appendDocTimestamp, appendDss } from "../pdf/doc-timestamp.ts";
import type { AccreditationResult } from "./accredited-tsa.ts";
import { collectValidationData, type RevocationFetcher } from "./revocation.ts";
import {
  buildRfc3161TimeStampReq,
  timeStampTokenFromResponse,
  tsaSealFacts,
  verifyTimeStampToken,
  type TimestampTokenVerifyResult,
} from "./tsa.ts";
import type { ActiveTsa, TsaKind } from "./tsa-settings.ts";

/** One document timestamp written into a final-PDF version. */
export interface PdfTimestampRecord {
  genTime: string;
  tokenDer: Uint8Array;
  certNotAfter: string;
  accredited: AccreditationResult | null;
  revocationStatus: "included" | "missing";
  kind: TsaKind;
  displayName: string;
}

/** A stamp function for the active TSA that throws (the verify reason, or the TSA's error) unless the token verifies; `last` holds the last token and its result. */
export function verifiedStamper(active: ActiveTsa) {
  const last: { tokenDer: Uint8Array; verified: TimestampTokenVerifyResult } = {
    tokenDer: new Uint8Array(),
    verified: { status: "indeterminate", reason: "NOT_STAMPED" },
  };
  const stamp = async (imprint: Uint8Array): Promise<Uint8Array> => {
    const { tsqDer, nonceHex } = buildRfc3161TimeStampReq(imprint);
    last.tokenDer = timeStampTokenFromResponse(await active.provider.submit(tsqDer));
    last.verified = await verifyTimeStampToken({
      tokenDer: last.tokenDer,
      expectedMessageImprint: imprint,
      expectedNonceHex: nonceHex,
      trustedRootPems: active.trustedRootPems,
    });
    if (last.verified.status !== "valid") throw new Error(last.verified.reason);
    return last.tokenDer;
  };
  return { stamp, last };
}

/**
 * Appends a document timestamp from the active TSA, then a DSS with its chain and the revocation data found.
 * Throws (the verify reason, or the TSA's error) if no token that verifies comes back: a PDF never carries an unverified token.
 */
export async function stampPdf(
  active: ActiveTsa,
  pdf: Uint8Array,
  revocation: RevocationFetcher
): Promise<{ pdf: Uint8Array; record: PdfTimestampRecord }> {
  const { stamp, last } = verifiedStamper(active);
  const stamped = await appendDocTimestamp(pdf, stamp);
  const { tokenDer, verified } = last;
  const facts = tsaSealFacts(active, verified);
  const vd = await collectValidationData(verified.chainDer ?? [], revocation);
  return {
    pdf: appendDss(stamped, vd),
    record: {
      genTime: verified.genTimeIso!,
      tokenDer,
      certNotAfter: facts.certNotAfter!,
      accredited: facts.accredited,
      revocationStatus: vd.revocationStatus,
      kind: facts.kind,
      displayName: facts.displayName,
    },
  };
}

/** The stored document timestamp of one final-PDF version (0 = as completed), or null. */
export function getPdfTimestamp(db: Database, contractId: string, documentVersion: number, versionNo: number) {
  return db
    .query(
      `SELECT gen_time, accredited_service_id, accredited_service_name, accredited_list_date, revocation_status
       FROM pdf_timestamps WHERE contract_id = ?1 AND document_version = ?2 AND version_no = ?3`
    )
    .get(contractId, documentVersion, versionNo) as {
    gen_time: string;
    accredited_service_id: string | null;
    accredited_service_name: string | null;
    accredited_list_date: string | null;
    revocation_status: "included" | "missing";
  } | null;
}

export function savePdfTimestamp(
  db: Database,
  opts: { contractId: string; documentVersion: number; versionNo: number; record: PdfTimestampRecord }
): void {
  const r = opts.record;
  db.query(
    `INSERT INTO pdf_timestamps (
      id, contract_id, document_version, version_no, gen_time, tsa_kind, tsa_display_name, tsa_cert_not_after,
      accredited_service_id, accredited_service_name, accredited_list_date, revocation_status, token_blob, created_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)`
  ).run(
    uuidv7(),
    opts.contractId,
    opts.documentVersion,
    opts.versionNo,
    r.genTime,
    r.kind,
    r.displayName,
    r.certNotAfter,
    r.accredited?.serviceId ?? null,
    r.accredited?.serviceName ?? null,
    r.accredited?.listDate ?? null,
    r.revocationStatus,
    r.tokenDer,
    new Date().toISOString()
  );
}
