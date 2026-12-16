import * as asn1js from "asn1js";
import { createHash } from "node:crypto";
import { classifyAccreditation, type AccreditationResult, type AccreditedTsaList } from "./accredited-tsa.ts";
import { verifyTimeStampToken } from "./tsa.ts";

// RFC 4998 evidence record: one hash algorithm (SHA-256), one chain, each archive timestamp carrying only its timeStamp.
const SHA256_OID_DER = Uint8Array.of(0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01);
const SHA256_OID = "2.16.840.1.101.3.4.2.1";
const NULL_DER = Uint8Array.of(0x05, 0x00);

type Stamp = (messageImprint: Uint8Array) => Promise<Uint8Array>;

export interface ErsChainEntry {
  genTime: string;
  certNotAfter: string;
  accredited: AccreditationResult | null;
}

const sha256 = (b: Uint8Array) => new Uint8Array(createHash("sha256").update(b).digest());
const concat = (parts: Uint8Array[]) => Buffer.concat(parts) as Uint8Array;

function der(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const body = concat(parts);
  const n = body.length;
  const len = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : n < 0x10000 ? [0x82, n >> 8, n & 0xff] : [0x83, n >> 16, (n >> 8) & 0xff, n & 0xff];
  return concat([Uint8Array.of(tag, ...len), body]);
}
const seq = (...parts: Uint8Array[]) => der(0x30, ...parts);

function encode(timeStamps: Uint8Array[]): Uint8Array {
  const chain = seq(...timeStamps.map((ts) => seq(ts)));
  return seq(
    Uint8Array.of(0x02, 0x01, 0x01),
    seq(seq(SHA256_OID_DER, NULL_DER)),
    seq(chain)
  );
}

/** The raw DER of each timeStamp in the single chain; throws a short reason if the record is not the plain form we write. */
function parse(record: Uint8Array): Uint8Array[] {
  const bad = (why: string): never => {
    throw new Error(why);
  };
  const parsed = asn1js.fromBER(record.slice().buffer);
  if (parsed.offset === -1) bad("MALFORMED_RECORD");
  if (parsed.offset !== record.length) bad("TRAILING_BYTES");
  const kids = (b: unknown): asn1js.BaseBlock[] => (b instanceof asn1js.Sequence ? (b.valueBlock.value as asn1js.BaseBlock[]) : bad("MALFORMED_RECORD"));
  const root = kids(parsed.result);
  if (root.length !== 3) bad("UNSUPPORTED_RECORD_FIELDS");
  const version = root[0];
  if (!(version instanceof asn1js.Integer) || version.valueBlock.valueDec !== 1) bad("UNSUPPORTED_VERSION");
  const algs = kids(root[1]);
  const alg = algs.length === 1 ? kids(algs[0]) : [];
  const oid = alg[0];
  if (!(oid instanceof asn1js.ObjectIdentifier) || oid.getValue() !== SHA256_OID || alg.length > 2 || (alg[1] && !(alg[1] instanceof asn1js.Null))) {
    bad("UNSUPPORTED_DIGEST_ALGORITHM");
  }
  const chains = kids(root[2]);
  if (chains.length !== 1) bad("NOT_ONE_CHAIN");
  const atss = kids(chains[0]);
  if (atss.length === 0) bad("EMPTY_CHAIN");
  return atss.map((ats) => {
    const f = kids(ats);
    if (f.length !== 1 || !(f[0] instanceof asn1js.Sequence)) bad("UNSUPPORTED_ARCHIVE_TIMESTAMP");
    return new Uint8Array(f[0]!.valueBeforeDecodeView);
  });
}

/** An evidence record whose first archive timestamp covers H(ZIP). */
export async function buildEvidenceRecord(zipSha256: Uint8Array, stamp: Stamp): Promise<Uint8Array> {
  return encode([await stamp(zipSha256)]);
}

/** RFC 4998 5.2 timestamp renewal: append a timestamp over the hash of the previous timeStamp. */
export async function renewEvidenceRecord(record: Uint8Array, stamp: Stamp): Promise<Uint8Array> {
  const stamps = parse(record);
  return encode([...stamps, await stamp(sha256(stamps[stamps.length - 1]!))]);
}

export async function verifyEvidenceRecord(
  record: Uint8Array,
  zipSha256: Uint8Array,
  opts: { trustedRootPems: readonly string[]; accreditedList?: AccreditedTsaList; innerTokenNotAfter?: string }
): Promise<{ status: "valid" | "invalid" | "indeterminate"; detail: string; chain: ErsChainEntry[] }> {
  const chain: ErsChainEntry[] = [];
  const fail = (detail: string) => ({ status: "invalid" as const, detail, chain });
  try {
    const stamps = parse(record);
    let imprint = zipSha256;
    let expiry = opts.innerTokenNotAfter ? Date.parse(opts.innerTokenNotAfter) : Infinity;
    if (Number.isNaN(expiry)) return fail("MALFORMED_RECORD: BAD_INNER_NOT_AFTER");
    let prevGen = -Infinity;
    for (const [i, tokenDer] of stamps.entries()) {
      const v = await verifyTimeStampToken({ tokenDer, expectedMessageImprint: imprint, expectedNonceHex: null, trustedRootPems: opts.trustedRootPems });
      if (v.status !== "valid" && v.reason === "MESSAGE_IMPRINT_MISMATCH") return fail(i === 0 ? "ZIP_HASH_MISMATCH" : `CHAIN_HASH_MISMATCH at ${i}`);
      // A renewal token may be from the operator's own TSA (the record names no kind): no path to a given root is unchecked.
      if (v.status !== "valid" && v.noPathToTrustedRoot) return { status: "indeterminate" as const, detail: `TSA_CUSTOM_ROOT_NOT_GIVEN at ${i}`, chain };
      if (v.status !== "valid" || !v.genTimeIso || !v.signerNotAfterIso || !v.signerCertificateDer) return fail(`TOKEN_INVALID at ${i}`);
      const gen = Date.parse(v.genTimeIso);
      if (gen <= prevGen) return fail(`GEN_TIME_NOT_INCREASING at ${i}`);
      if (gen >= expiry) return fail(`RENEWAL_AFTER_EXPIRY at ${i}`);
      chain.push({
        genTime: v.genTimeIso,
        certNotAfter: v.signerNotAfterIso,
        accredited: opts.accreditedList ? classifyAccreditation(opts.accreditedList, v.signerCertificateDer, new Date(gen)) : null,
      });
      prevGen = gen;
      expiry = Date.parse(v.signerNotAfterIso);
      imprint = sha256(tokenDer);
    }
    return { status: "valid", detail: "OK", chain };
  } catch (err) {
    return fail(`MALFORMED_RECORD: ${err instanceof Error ? err.message : "unreadable"}`);
  }
}
