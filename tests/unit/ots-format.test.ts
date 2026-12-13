import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sha256Bytes, sha256Hex } from "../../src/crypto/hashing.ts";
import {
  MAX_OTS_PROOF_BYTES,
  OtsFormatError,
  bitcoinHeights,
  findBitcoinTransaction,
  listAttestations,
  mergeTimestamp,
  newPendingFile,
  parseOtsFile,
  parseTimestamp,
  serializeOtsFile,
} from "../../src/evidence/bitcoin/ots.ts";

const FIXTURES = join(import.meta.dir, "../fixtures/ots");
const readFixture = (name: string) => new Uint8Array(readFileSync(join(FIXTURES, name)));
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const fromHex = (h: string) => new Uint8Array(Buffer.from(h, "hex"));

const zip = readFixture("zip-stand-in.bin");
const complete = readFixture("complete.ots");
const pending = readFixture("pending.ots");
const block = JSON.parse(readFileSync(join(FIXTURES, "block-979994.json"), "utf8")) as {
  height: number;
  hash: string;
  headerHex: string;
};

const HEADER_LENGTH = 31 + 1 + 1 + 32; // magic + version + file hash op + digest

function concat(...parts: Array<Uint8Array | number[]>): Uint8Array {
  return new Uint8Array(Buffer.concat(parts.map((p) => Buffer.from(p instanceof Uint8Array ? p : Uint8Array.from(p)))));
}
function withByte(bytes: Uint8Array, index: number, value: number): Uint8Array {
  const copy = bytes.slice();
  copy[index] = value;
  return copy;
}
function varuint(n: number): number[] {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    out.push(b);
  } while (n > 0);
  return out;
}
const varbytes = (b: Uint8Array | number[]) => concat(varuint(b.length), b);
const PENDING_TAG = fromHex("83dfe30d2ef90c8e");
const UNKNOWN_TAG = fromHex("0606060606060606");
const pendingAtt = (uri: string) => concat([0x00], PENDING_TAG, varbytes(varbytes(Buffer.from(uri, "utf8"))));
const unknownAtt = (payload: number[] = []) => concat([0x00], UNKNOWN_TAG, varbytes(payload));
const SHA256 = [0x08];
const appendOp = (arg: Uint8Array | number[]) => concat([0xf0], varbytes(arg));
const prependOp = (arg: Uint8Array | number[]) => concat([0xf1], varbytes(arg));

/** A file with the fixture's header (magic, version 1, sha256, digest) and the given tree. */
function fileWithTree(tree: Uint8Array): Uint8Array {
  return concat(complete.slice(0, HEADER_LENGTH), tree);
}

function expectCode(fn: () => unknown, code: string): void {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(OtsFormatError);
    expect((err as OtsFormatError).code).toBe(code);
    return;
  }
  throw new Error(`expected OtsFormatError ${code}`);
}

describe("OpenTimestamps proof format", () => {
  test("parses the completed fixture", () => {
    const f = parseOtsFile(complete);
    expect(hex(f.digest)).toBe(sha256Hex(zip));
    expect(bitcoinHeights(f)).toEqual([979994]);
    const btc = listAttestations(f.timestamp).find((a) => a.attestation.kind === "bitcoin")!;
    expect(hex(btc.msg)).toBe(block.headerHex.slice(72, 136));
    const uris = listAttestations(f.timestamp)
      .filter((a) => a.attestation.kind === "pending")
      .map((a) => (a.attestation as { uri: string }).uri)
      .sort();
    expect(uris).toEqual([
      "https://alice.btc.calendar.opentimestamps.org",
      "https://bob.btc.calendar.opentimestamps.org",
      "https://finney.calendar.eternitywall.com",
    ]);
  });

  test("round-trips both fixtures byte for byte", () => {
    for (const b of [complete, pending]) expect(hex(serializeOtsFile(parseOtsFile(b)))).toBe(hex(b));
  });

  test("pending fixture has no bitcoin attestation", () => {
    expect(bitcoinHeights(parseOtsFile(pending))).toEqual([]);
  });

  test("finds the bitcoin transaction", () => {
    expect(findBitcoinTransaction(parseOtsFile(complete).timestamp)).toEqual({
      txid: "353881ff6fe8c2146faaa44b5119f7111f3a9607199bcdf89288088d96305b49",
      opReturnHex: "516cc30008643cda339baa962ed3e38c56dce5b8fa280cfce8ddcb35208a6ee4",
    });
  });

  test("no transaction when the prefix does not end with OP_RETURN push32", () => {
    const f = parseOtsFile(fileWithTree(concat(prependOp([1, 2]), appendOp([3]), SHA256, SHA256, unknownAtt())));
    expect(findBitcoinTransaction(f.timestamp)).toBeNull();
  });

  test("the transaction shown is the one that leads to the asked height", () => {
    const BITCOIN_TAG = fromHex("0588960d73d71901");
    const bitcoinAtt = (height: number) => concat([0x00], BITCOIN_TAG, varbytes(varuint(height)));
    const P = fromHex("01000000016a20");
    const S = fromHex("00000000");
    const branch = (nonce: number, height: number) =>
      concat(appendOp([nonce]), SHA256, prependOp(P), appendOp(S), SHA256, SHA256, bitcoinAtt(height));
    const f = parseOtsFile(fileWithTree(concat([0xff], branch(1, 900005), branch(2, 900000))));
    const txOf = (nonce: number) => {
      const c = sha256Bytes(concat(f.digest, [nonce]));
      const txid = hex(Uint8Array.from(sha256Bytes(sha256Bytes(concat(P, c, S)))).reverse());
      return { txid, opReturnHex: hex(c) };
    };
    expect(findBitcoinTransaction(f.timestamp)).toEqual(txOf(1));
    expect(findBitcoinTransaction(f.timestamp, 900000)).toEqual(txOf(2));
    expect(findBitcoinTransaction(f.timestamp, 900005)).toEqual(txOf(1));
    expect(findBitcoinTransaction(f.timestamp, 900001)).toBeNull();
  });

  test("merging the three raw calendar answers equals the pending fixture", () => {
    const digest = sha256Bytes(zip);
    const f = newPendingFile(digest);
    for (const n of ["alice", "bob", "finney"]) {
      mergeTimestamp(f.timestamp, parseTimestamp(readFixture(`calendar-${n}.bin`), digest));
    }
    expect(hex(serializeOtsFile(f))).toBe(hex(pending));
  });

  test("an empty timestamp cannot be written", () => {
    expectCode(() => serializeOtsFile(newPendingFile(sha256Bytes(zip))), "OTS_EMPTY_TIMESTAMP");
  });

  test("merging trees that start from different values is refused", () => {
    const a = newPendingFile(sha256Bytes(zip)).timestamp;
    const b = newPendingFile(new Uint8Array(32)).timestamp;
    expectCode(() => mergeTimestamp(a, b), "OTS_MERGE_MISMATCH");
  });

  test.each([
    ["truncated", complete.slice(0, complete.length - 3), "OTS_TRUNCATED"],
    ["bad magic", withByte(complete, 0, complete[0]! ^ 0xff), "OTS_BAD_MAGIC"],
    ["version 2", withByte(complete, 31, 2), "OTS_UNSUPPORTED_VERSION"],
    ["sha1 file hash", withByte(complete, 32, 0x02), "OTS_UNSUPPORTED_FILE_HASH"],
    ["trailing bytes", concat(complete, [0]), "OTS_TRAILING_BYTES"],
    ["too large", new Uint8Array(MAX_OTS_PROOF_BYTES + 1), "OTS_TOO_LARGE"],
  ])("%s is refused with a code", (_name, bytes, code) => {
    expectCode(() => parseOtsFile(bytes as Uint8Array), code as string);
  });

  test("unknown op is refused", () => {
    expectCode(() => parseOtsFile(fileWithTree(concat([0x99], unknownAtt()))), "OTS_UNKNOWN_OP");
  });

  test("a tree deeper than 256 is refused", () => {
    expectCode(() => parseOtsFile(fileWithTree(concat(new Array(300).fill(0x08), unknownAtt()))), "OTS_TOO_DEEP");
  });

  test("more than 10,000 nodes is refused while the file is still small", () => {
    const branch = (i: number) => concat(appendOp([i]), new Array(249).fill(0x08), unknownAtt());
    const parts: Uint8Array[] = [];
    for (let i = 0; i < 40; i++) parts.push(concat([0xff], branch(i)));
    parts.push(branch(40));
    const file = fileWithTree(concat(...parts));
    expect(file.length).toBeLessThan(MAX_OTS_PROOF_BYTES);
    expectCode(() => parseOtsFile(file), "OTS_TOO_MANY_NODES");
  });

  test("an argument longer than 4096 bytes is refused", () => {
    expectCode(() => parseOtsFile(fileWithTree(concat(appendOp(new Uint8Array(4097)), unknownAtt()))), "OTS_ARG_TOO_LONG");
  });

  test("a result longer than 4096 bytes is refused", () => {
    expectCode(() => parseOtsFile(fileWithTree(concat(new Array(8).fill(0xf3), unknownAtt()))), "OTS_RESULT_TOO_LONG");
  });

  test("a pending URI with a disallowed character is refused", () => {
    expectCode(() => parseOtsFile(fileWithTree(pendingAtt("https://a b"))), "OTS_BAD_URI");
  });

  test("a varuint that never ends is refused", () => {
    const bytes = concat(complete.slice(0, 31), new Array(10).fill(0x80), complete.slice(32));
    expectCode(() => parseOtsFile(bytes), "OTS_BAD_VARUINT");
  });

  test("a proof with thousands of distinct attestations at one node is read quickly", () => {
    const parts: Uint8Array[] = [];
    let size = HEADER_LENGTH;
    let n = 0;
    while (size + 26 < MAX_OTS_PROOF_BYTES) {
      parts.push(concat([0xff], unknownAtt([n >> 8, n & 0xff])));
      size += 13;
      n++;
    }
    parts.push(unknownAtt([0xff, 0xff]));
    const file = fileWithTree(concat(...parts));
    expect(n).toBeGreaterThan(4000);
    const started = performance.now();
    const f = parseOtsFile(file);
    expect(performance.now() - started).toBeLessThan(1000);
    expect(listAttestations(f.timestamp)).toHaveLength(n + 1);
  });

  test("a proof with thousands of sibling operations at one node is read quickly", () => {
    const child = (i: number) => concat(appendOp([i >> 8, i & 0xff]), unknownAtt());
    const parts: Uint8Array[] = [];
    let size = HEADER_LENGTH;
    let n = 0;
    while (size + 31 < MAX_OTS_PROOF_BYTES) {
      parts.push(concat([0xff], child(n)));
      size += 16;
      n++;
    }
    parts.push(child(0xffff));
    const file = fileWithTree(concat(...parts));
    expect(n).toBeGreaterThan(4000);
    const started = performance.now();
    const f = parseOtsFile(file);
    expect(performance.now() - started).toBeLessThan(1000);
    expect(f.timestamp.ops).toHaveLength(n + 1);
    const mergeStarted = performance.now();
    mergeTimestamp(f.timestamp, parseOtsFile(file).timestamp);
    expect(performance.now() - mergeStarted).toBeLessThan(1000);
    expect(f.timestamp.ops).toHaveLength(n + 1);
  });

  test("unknown attestation is kept and skipped", () => {
    const bytes = fileWithTree(unknownAtt([0x61, 0x62, 0x63]));
    const f = parseOtsFile(bytes);
    const atts = listAttestations(f.timestamp);
    expect(atts).toHaveLength(1);
    expect(atts[0]!.attestation.kind).toBe("unknown");
    expect(bitcoinHeights(f)).toEqual([]);
    expect(hex(serializeOtsFile(f))).toBe(hex(bytes));
  });
});
