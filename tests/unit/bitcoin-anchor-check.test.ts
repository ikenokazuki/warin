import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import {
  bitcoinHeightsForLookup,
  checkBitcoinAnchor,
  notProvidedAnchorCheck,
  type ExplorerHeaderAnswer,
} from "../../src/evidence/bitcoin/anchor-check.ts";
import { explorerLinks } from "../../src/evidence/bitcoin/explorers.ts";
import { parseOtsFile, serializeOtsFile, type OtsTimestamp } from "../../src/evidence/bitcoin/ots.ts";

const FIXTURES = join(import.meta.dir, "../fixtures/ots");
const readFixture = (name: string) => new Uint8Array(readFileSync(join(FIXTURES, name)));
const zip = readFixture("zip-stand-in.bin");
const complete = readFixture("complete.ots");
const pending = readFixture("pending.ots");
const block = JSON.parse(readFileSync(join(FIXTURES, "block-979994.json"), "utf8")) as {
  height: number;
  hash: string;
  headerHex: string;
};
const TXID = "353881ff6fe8c2146faaa44b5119f7111f3a9607199bcdf89288088d96305b49";

function flipHex(h: string, index: number): string {
  const c = h[index] === "0" ? "1" : "0";
  return h.slice(0, index) + c + h.slice(index + 1);
}

const answer = (over: Partial<ExplorerHeaderAnswer> = {}): ExplorerHeaderAnswer => ({
  explorerId: "mempool",
  explorerName: "mempool.space",
  height: 979994,
  blockHashHex: block.hash,
  headerHex: block.headerHex,
  ...over,
});
const blockstream = (over: Partial<ExplorerHeaderAnswer> = {}) =>
  answer({ explorerId: "blockstream", explorerName: "Blockstream", ...over });

/** The completed fixture with one more Bitcoin attestation (another height) on the same merkle-root node. */
function withExtraBitcoinAttestation(height: number): Uint8Array {
  const f = parseOtsFile(complete);
  const visit = (n: OtsTimestamp): boolean => {
    if (n.attestations.some((a) => a.kind === "bitcoin")) {
      n.attestations.push({ kind: "bitcoin", height });
      return true;
    }
    return n.ops.some(({ next }) => visit(next));
  };
  visit(f.timestamp);
  return serializeOtsFile(f);
}

describe("checkBitcoinAnchor", () => {
  test("fixture with matching headers from both explorers is valid", () => {
    const r = checkBitcoinAnchor(complete, sha256Hex(zip), [answer(), blockstream()]);
    expect(r.status).toBe("valid");
    expect(r.detail).toBe("MATCHED");
    expect(r.matched).toEqual({ height: 979994, blockHash: block.hash, blockTime: "2026-12-13T15:09:07.000Z" });
    expect(r.checkedWith).toEqual(["mempool.space", "Blockstream"]);
    expect(r.transaction?.txid).toBe(TXID);
    expect(r.links.block.map((l) => l.url)).toEqual([
      `https://mempool.space/block/${block.hash}`,
      `https://blockstream.info/block/${block.hash}`,
    ]);
    expect(r.links.tx.map((l) => l.url)).toEqual([
      `https://mempool.space/tx/${TXID}`,
      `https://blockstream.info/tx/${TXID}`,
    ]);
  });

  test("another ZIP is invalid", () => {
    const r = checkBitcoinAnchor(complete, "00".repeat(32), [answer()]);
    expect([r.status, r.detail]).toEqual(["invalid", "ZIP_SHA256_MISMATCH"]);
  });

  test("a broken proof is invalid with its code", () => {
    const r = checkBitcoinAnchor(complete.slice(0, 40), sha256Hex(zip));
    expect([r.status, r.detail]).toEqual(["invalid", "OTS_TRUNCATED"]);
  });

  test("no answers is indeterminate and still shows the height and height links", () => {
    const r = checkBitcoinAnchor(complete, sha256Hex(zip));
    expect([r.status, r.detail, r.lowestHeight]).toEqual(["indeterminate", "NOT_CHECKED", 979994]);
    expect(r.links.block.map((l) => l.url)).toEqual([
      "https://mempool.space/block/979994",
      "https://blockstream.info/block-height/979994",
    ]);
  });

  test("wrong header from every explorer is invalid", () => {
    const r = checkBitcoinAnchor(complete, sha256Hex(zip), [answer({ headerHex: flipHex(block.headerHex, 40) })]);
    expect([r.status, r.detail]).toEqual(["invalid", "ALL_MISMATCH"]);
  });

  test("one explorer matches and one does not is a conflict", () => {
    const r = checkBitcoinAnchor(complete, sha256Hex(zip), [
      answer(),
      blockstream({ headerHex: flipHex(block.headerHex, 40) }),
    ]);
    expect([r.status, r.detail, r.attestations[0]!.result]).toEqual(["indeterminate", "CONFLICT", "conflict"]);
  });

  test("an explorer error is not counted", () => {
    const r = checkBitcoinAnchor(complete, sha256Hex(zip), [
      { explorerId: "mempool", explorerName: "mempool.space", height: 979994, error: "HTTP_503" },
      blockstream(),
    ]);
    expect(r.status).toBe("valid");
    expect(r.checkedWith).toEqual(["Blockstream"]);
  });

  test("one attestation matches and another does not: valid with a note, lowest matching height shown", () => {
    const proof = withExtraBitcoinAttestation(979990);
    const r = checkBitcoinAnchor(proof, sha256Hex(zip), [
      answer(),
      answer({ height: 979990, headerHex: flipHex(block.headerHex, 80) }),
    ]);
    expect(r.status).toBe("valid");
    expect(r.matched?.height).toBe(979994);
    expect(r.lowestHeight).toBe(979990);
    expect(r.notes.some((n) => n.includes("979990"))).toBe(true);
  });

  test("mismatch with an unchecked attestation left is indeterminate", () => {
    const proof = withExtraBitcoinAttestation(979990);
    const r = checkBitcoinAnchor(proof, sha256Hex(zip), [answer({ headerHex: flipHex(block.headerHex, 40) })]);
    expect([r.status, r.detail]).toEqual(["indeterminate", "PARTIALLY_CHECKED"]);
  });

  test("pending only is indeterminate and lists calendars", () => {
    const r = checkBitcoinAnchor(pending, sha256Hex(zip));
    expect([r.status, r.detail, r.lowestHeight, r.pendingCalendars.length]).toEqual([
      "indeterminate",
      "PENDING_ONLY",
      null,
      3,
    ]);
  });

  test("unknown ZIP hash (directory) is indeterminate", () => {
    const r = checkBitcoinAnchor(complete, null);
    expect([r.status, r.detail]).toEqual(["indeterminate", "ZIP_SHA256_UNKNOWN"]);
  });

  test("no proof given is indeterminate NOT_PROVIDED", () => {
    expect(checkBitcoinAnchor(undefined, sha256Hex(zip))).toEqual(notProvidedAnchorCheck());
    expect(notProvidedAnchorCheck().detail).toBe("NOT_PROVIDED");
  });

  test("heights for lookup are the lowest first, capped, and empty for a broken proof", () => {
    expect(bitcoinHeightsForLookup(withExtraBitcoinAttestation(979990), 1)).toEqual([979990]);
    expect(bitcoinHeightsForLookup(complete, 3)).toEqual([979994]);
    expect(bitcoinHeightsForLookup(complete.slice(0, 10), 3)).toEqual([]);
  });

  test("links refuse non-hex and negative values", () => {
    expect(explorerLinks({ blockHash: "../x", txid: "zz", height: -1 })).toEqual({ block: [], tx: [] });
  });
});
