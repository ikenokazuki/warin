import * as asn1js from "asn1js";
import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { buildEvidenceRecord, renewEvidenceRecord, verifyEvidenceRecord } from "../../src/evidence/ers.ts";
import { buildRfc3161TimeStampReq, timeStampTokenFromResponse } from "../../src/evidence/tsa.ts";
import { createTestTsa, type TestTsa } from "../helpers/test-tsa.ts";

const sha = (b: Uint8Array) => new Uint8Array(createHash("sha256").update(b).digest());
const t0 = Date.now();
const day = 86_400_000;
const zip = sha(new TextEncoder().encode("zip"));
const stampWith = (tsa: TestTsa) => async (imprint: Uint8Array) =>
  timeStampTokenFromResponse(await tsa.provider.submit(buildRfc3161TimeStampReq(imprint).tsqDer));

/** The timeStamp DER of each archive timestamp in the record. */
function tokensOf(record: Uint8Array): Uint8Array[] {
  const root = asn1js.fromBER(record.slice().buffer).result as asn1js.Sequence;
  const chain = ((root.valueBlock.value[2] as asn1js.Sequence).valueBlock.value[0] as asn1js.Sequence).valueBlock.value;
  return chain.map((ats) => new Uint8Array(((ats as asn1js.Sequence).valueBlock.value[0] as asn1js.Sequence).valueBeforeDecodeView));
}

describe("RFC 4998 evidence record", () => {
  test("builds a record that verifies against the ZIP", async () => {
    const tsa = await createTestTsa();
    const rec = await buildEvidenceRecord(zip, stampWith(tsa));
    const ok = await verifyEvidenceRecord(rec, zip, { trustedRootPems: [tsa.rootPem] });
    expect(ok.status).toBe("valid");
    expect(ok.chain).toHaveLength(1);
    const bad = await verifyEvidenceRecord(rec, sha(zip), { trustedRootPems: [tsa.rootPem] });
    expect(bad).toMatchObject({ status: "invalid", detail: "ZIP_HASH_MISMATCH" });
  });

  test("renews by stamping the previous timestamp", async () => {
    const tsa = await createTestTsa();
    const seen: Uint8Array[] = [];
    const record = await buildEvidenceRecord(zip, stampWith(tsa));
    const rec = await renewEvidenceRecord(record, async (imprint) => {
      seen.push(imprint);
      return stampWith(tsa)(imprint);
    });
    const v = await verifyEvidenceRecord(rec, zip, { trustedRootPems: [tsa.rootPem] });
    expect(v.status).toBe("valid");
    expect(v.chain).toHaveLength(2);
    expect(seen[0]).toEqual(sha(tokensOf(record)[0]!));
    expect(tokensOf(rec)).toHaveLength(2);
  });

  test("refuses a renewal after the previous certificate expired", async () => {
    const first = await createTestTsa({ notAfter: new Date(t0 + 10 * day) });
    const second = await createTestTsa({ genTime: () => new Date(t0 + 20 * day) });
    const rec = await renewEvidenceRecord(await buildEvidenceRecord(zip, stampWith(first)), stampWith(second));
    const v = await verifyEvidenceRecord(rec, zip, { trustedRootPems: [first.rootPem, second.rootPem] });
    expect(v).toMatchObject({ status: "invalid", detail: "RENEWAL_AFTER_EXPIRY at 1" });
  });

  test("refuses a genTime that does not increase", async () => {
    const a = await createTestTsa({ genTime: () => new Date(t0 + 20 * day) });
    const b = await createTestTsa({ genTime: () => new Date(t0 + 10 * day) });
    const rec = await renewEvidenceRecord(await buildEvidenceRecord(zip, stampWith(a)), stampWith(b));
    expect(await verifyEvidenceRecord(rec, zip, { trustedRootPems: [a.rootPem, b.rootPem] })).toMatchObject({
      status: "invalid",
      detail: "GEN_TIME_NOT_INCREASING at 1",
    });
  });

  test("refuses a first timestamp made after the inner token's certificate expired", async () => {
    const tsa = await createTestTsa();
    const rec = await buildEvidenceRecord(zip, stampWith(tsa));
    const v = await verifyEvidenceRecord(rec, zip, { trustedRootPems: [tsa.rootPem], innerTokenNotAfter: new Date(Date.now() - 86_400_000).toISOString() });
    expect(v).toMatchObject({ status: "invalid", detail: "RENEWAL_AFTER_EXPIRY at 0" });
  });

  test("an unreadable innerTokenNotAfter fails closed", async () => {
    const tsa = await createTestTsa();
    const rec = await buildEvidenceRecord(zip, stampWith(tsa));
    const v = await verifyEvidenceRecord(rec, zip, { trustedRootPems: [tsa.rootPem], innerTokenNotAfter: "not-a-date" });
    expect(v).toMatchObject({ status: "invalid", detail: "MALFORMED_RECORD: BAD_INNER_NOT_AFTER" });
  });

  test("a token that does not verify is invalid", async () => {
    const tsa = await createTestTsa();
    const other = await createTestTsa();
    const rec = await buildEvidenceRecord(zip, stampWith(tsa));
    expect(await verifyEvidenceRecord(rec, zip, { trustedRootPems: [other.rootPem] })).toMatchObject({ detail: "TOKEN_INVALID at 0" });
  });

  test("breaking the chain link or the structure is refused, never thrown", async () => {
    const a = await createTestTsa();
    const b = await createTestTsa();
    const roots = [a.rootPem, b.rootPem];
    // second token stamps the wrong thing (the ZIP hash instead of the previous token's hash)
    const wrong = await renewEvidenceRecord(await buildEvidenceRecord(zip, stampWith(a)), async () => stampWith(b)(zip));
    expect(await verifyEvidenceRecord(wrong, zip, { trustedRootPems: roots })).toMatchObject({ detail: "CHAIN_HASH_MISMATCH at 1" });
    const rec = await buildEvidenceRecord(zip, stampWith(a));
    for (const junk of [new Uint8Array([1, 2, 3]), new Uint8Array([...rec, 0])]) {
      expect((await verifyEvidenceRecord(junk, zip, { trustedRootPems: roots })).status).toBe("invalid");
    }
  });

  test("the DER round-trips through asn1js unchanged", async () => {
    const tsa = await createTestTsa();
    const rec = await renewEvidenceRecord(await buildEvidenceRecord(zip, stampWith(tsa)), stampWith(tsa));
    const parsed = asn1js.fromBER(rec.slice().buffer);
    expect(parsed.offset).toBe(rec.length);
    expect(Buffer.from(parsed.result.toBER(false)).equals(rec)).toBe(true);
  });
});
