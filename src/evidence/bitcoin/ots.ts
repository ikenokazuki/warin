import { createHash } from "node:crypto";
import { ripemd160, sha1 } from "@noble/hashes/legacy.js";
import { keccak_256 } from "@noble/hashes/sha3.js";

/**
 * Minimal reader and writer for OpenTimestamps proofs (`.ots`, detached timestamp file, major version 1).
 * The format was checked against the public specification of the reference implementation; no code is taken from it.
 * Every input is treated as untrusted: sizes, depth and node count are bounded, and failures raise OtsFormatError.
 */

export type OtsOp =
  | { kind: "append" | "prepend"; arg: Uint8Array }
  | { kind: "sha1" | "ripemd160" | "sha256" | "keccak256" | "reverse" | "hexlify" };

export type OtsAttestation =
  | { kind: "pending"; uri: string }
  | { kind: "bitcoin"; height: number }
  | { kind: "unknown"; tag: Uint8Array; payload: Uint8Array };

export interface OtsTimestamp {
  msg: Uint8Array;
  attestations: OtsAttestation[];
  ops: Array<{ op: OtsOp; next: OtsTimestamp }>;
}

/** A detached proof whose file hash is SHA-256 (the only file hash Warin accepts). */
export interface OtsFile {
  digest: Uint8Array;
  timestamp: OtsTimestamp;
}

export class OtsFormatError extends Error {
  constructor(
    public readonly code: string,
    message?: string
  ) {
    super(message ?? code);
    this.name = "OtsFormatError";
  }
}

export const MAX_OTS_PROOF_BYTES = 65_536;
const MAX_DEPTH = 256;
const MAX_NODES = 10_000;
const MAX_ARG_LENGTH = 4096;
const MAX_RESULT_LENGTH = 4096;
const MAX_HEXLIFY_INPUT = MAX_RESULT_LENGTH / 2;
const MAX_URI_LENGTH = 1000;
const MAX_PAYLOAD_LENGTH = 8192;
const MAX_VARUINT_BYTES = 9;

const MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
const MAJOR_VERSION = 1;
const FILE_HASH_SHA256 = 0x08;
const PENDING_TAG = Buffer.from("83dfe30d2ef90c8e", "hex");
const BITCOIN_TAG = Buffer.from("0588960d73d71901", "hex");
const URI_CHARS = /^[A-Za-z0-9\-._/:]*$/;

const OP_TAGS = {
  append: 0xf0,
  prepend: 0xf1,
  reverse: 0xf2,
  hexlify: 0xf3,
  sha1: 0x02,
  ripemd160: 0x03,
  sha256: 0x08,
  keccak256: 0x67,
} as const;
const OP_BY_TAG = new Map<number, OtsOp["kind"]>(
  Object.entries(OP_TAGS).map(([k, v]) => [v, k as OtsOp["kind"]])
);

class Reader {
  private pos = 0;
  constructor(private readonly buf: Uint8Array) {}

  byte(): number {
    if (this.pos >= this.buf.length) throw new OtsFormatError("OTS_TRUNCATED");
    return this.buf[this.pos++]!;
  }

  bytes(n: number): Uint8Array {
    if (this.pos + n > this.buf.length) throw new OtsFormatError("OTS_TRUNCATED");
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  varuint(): number {
    let value = 0;
    let mult = 1;
    for (let i = 0; i < MAX_VARUINT_BYTES; i++) {
      const b = this.byte();
      value += (b & 0x7f) * mult;
      if ((b & 0x80) === 0) {
        if (value > Number.MAX_SAFE_INTEGER) throw new OtsFormatError("OTS_BAD_VARUINT");
        return value;
      }
      mult *= 128;
    }
    throw new OtsFormatError("OTS_BAD_VARUINT");
  }

  varbytes(max: number, tooLongCode: string, min = 0): Uint8Array {
    const n = this.varuint();
    if (n > max) throw new OtsFormatError(tooLongCode);
    if (n < min) throw new OtsFormatError("OTS_TRUNCATED");
    return this.bytes(n);
  }

  eof(): boolean {
    return this.pos === this.buf.length;
  }
}

class Writer {
  private readonly chunks: Uint8Array[] = [];
  bytes(b: Uint8Array | number[]): void {
    this.chunks.push(b instanceof Uint8Array ? b : Uint8Array.from(b));
  }
  varuint(n: number): void {
    const out: number[] = [];
    do {
      let b = n & 0x7f;
      n = Math.floor(n / 128);
      if (n > 0) b |= 0x80;
      out.push(b);
    } while (n > 0);
    this.bytes(out);
  }
  varbytes(b: Uint8Array): void {
    this.varuint(b.length);
    this.bytes(b);
  }
  result(): Uint8Array {
    return new Uint8Array(Buffer.concat(this.chunks));
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  return Buffer.compare(a, b);
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return compareBytes(a, b) === 0;
}

function sha256(msg: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(msg).digest());
}

function applyOp(op: OtsOp, msg: Uint8Array): Uint8Array {
  let result: Uint8Array;
  switch (op.kind) {
    case "append":
      result = new Uint8Array(Buffer.concat([msg, op.arg]));
      break;
    case "prepend":
      result = new Uint8Array(Buffer.concat([op.arg, msg]));
      break;
    case "reverse":
      result = msg.slice().reverse();
      break;
    case "hexlify":
      if (msg.length > MAX_HEXLIFY_INPUT) throw new OtsFormatError("OTS_RESULT_TOO_LONG");
      result = new Uint8Array(Buffer.from(Buffer.from(msg).toString("hex"), "ascii"));
      break;
    case "sha1":
      result = sha1(msg);
      break;
    case "ripemd160":
      result = ripemd160(msg);
      break;
    case "sha256":
      result = sha256(msg);
      break;
    case "keccak256":
      result = keccak_256(msg);
      break;
  }
  if (result.length > MAX_RESULT_LENGTH) throw new OtsFormatError("OTS_RESULT_TOO_LONG");
  return result;
}

function readOp(r: Reader, tag: number): OtsOp {
  const kind = OP_BY_TAG.get(tag);
  if (!kind) throw new OtsFormatError("OTS_UNKNOWN_OP", `Unknown operation tag 0x${tag.toString(16)}`);
  if (kind === "append" || kind === "prepend") {
    return { kind, arg: r.varbytes(MAX_ARG_LENGTH, "OTS_ARG_TOO_LONG", 1) };
  }
  return { kind };
}

function readAttestation(r: Reader): OtsAttestation {
  const tag = r.bytes(8);
  const payload = r.varbytes(MAX_PAYLOAD_LENGTH, "OTS_ARG_TOO_LONG");
  const pr = new Reader(payload);
  let att: OtsAttestation;
  if (equalBytes(tag, PENDING_TAG)) {
    const uri = Buffer.from(pr.varbytes(MAX_URI_LENGTH, "OTS_BAD_URI")).toString("latin1");
    if (!URI_CHARS.test(uri)) throw new OtsFormatError("OTS_BAD_URI");
    att = { kind: "pending", uri };
  } else if (equalBytes(tag, BITCOIN_TAG)) {
    att = { kind: "bitcoin", height: pr.varuint() };
  } else {
    return { kind: "unknown", tag, payload };
  }
  if (!pr.eof()) throw new OtsFormatError("OTS_TRAILING_BYTES");
  return att;
}

function readTimestamp(r: Reader, msg: Uint8Array, depth: number, counter: { nodes: number }): OtsTimestamp {
  if (depth > MAX_DEPTH) throw new OtsFormatError("OTS_TOO_DEEP");
  if (++counter.nodes > MAX_NODES) throw new OtsFormatError("OTS_TOO_MANY_NODES");
  const ts: OtsTimestamp = { msg, attestations: [], ops: [] };
  const seenAttestations = new Set<string>();
  const opsByKey = new Map<string, OtsTimestamp>();

  const readTagOrAttestation = (tag: number) => {
    if (tag === 0x00) {
      const att = readAttestation(r);
      const key = attestationKey(att);
      if (!seenAttestations.has(key)) {
        seenAttestations.add(key);
        ts.attestations.push(att);
      }
      return;
    }
    const op = readOp(r, tag);
    const next = readTimestamp(r, applyOp(op, msg), depth + 1, counter);
    const key = opKey(op);
    const existing = opsByKey.get(key);
    if (existing) mergeTimestamp(existing, next);
    else {
      opsByKey.set(key, next);
      ts.ops.push({ op, next });
    }
  };

  let tag = r.byte();
  while (tag === 0xff) {
    readTagOrAttestation(r.byte());
    tag = r.byte();
  }
  readTagOrAttestation(tag);
  return ts;
}

function attestationTag(a: OtsAttestation): Uint8Array {
  if (a.kind === "pending") return PENDING_TAG;
  if (a.kind === "bitcoin") return BITCOIN_TAG;
  return a.tag;
}

/** Same order as the reference implementation, so that serialized proofs are byte-identical. */
// Keys equal exactly when compareAttestations / compareOps return 0, so lookups replace linear scans.
function attestationKey(a: OtsAttestation): string {
  if (a.kind === "pending") return `p:${a.uri}`;
  if (a.kind === "bitcoin") return `b:${a.height}`;
  return `u:${Buffer.from(a.tag).toString("hex")}:${Buffer.from(a.payload).toString("hex")}`;
}

function opKey(op: OtsOp): string {
  return "arg" in op ? `${op.kind}:${Buffer.from(op.arg).toString("hex")}` : op.kind;
}

function compareAttestations(a: OtsAttestation, b: OtsAttestation): number {
  const byTag = compareBytes(attestationTag(a), attestationTag(b));
  if (byTag !== 0) return byTag;
  if (a.kind === "pending" && b.kind === "pending") return a.uri < b.uri ? -1 : a.uri > b.uri ? 1 : 0;
  if (a.kind === "bitcoin" && b.kind === "bitcoin") return a.height - b.height;
  if (a.kind === "unknown" && b.kind === "unknown") return compareBytes(a.payload, b.payload);
  return 0;
}

function compareOps(a: OtsOp, b: OtsOp): number {
  const byTag = OP_TAGS[a.kind] - OP_TAGS[b.kind];
  if (byTag !== 0) return byTag;
  if ("arg" in a && "arg" in b) return compareBytes(a.arg, b.arg);
  return 0;
}

function writeAttestation(w: Writer, a: OtsAttestation): void {
  w.bytes(attestationTag(a));
  const pw = new Writer();
  if (a.kind === "pending") pw.varbytes(new Uint8Array(Buffer.from(a.uri, "latin1")));
  else if (a.kind === "bitcoin") pw.varuint(a.height);
  else pw.bytes(a.payload);
  w.varbytes(pw.result());
}

function writeOp(w: Writer, op: OtsOp): void {
  w.bytes([OP_TAGS[op.kind]]);
  if ("arg" in op) w.varbytes(op.arg);
}

function writeTimestamp(w: Writer, ts: OtsTimestamp): void {
  if (ts.attestations.length === 0 && ts.ops.length === 0) throw new OtsFormatError("OTS_EMPTY_TIMESTAMP");
  const atts = [...ts.attestations].sort(compareAttestations);
  const ops = [...ts.ops].sort((x, y) => compareOps(x.op, y.op));
  for (const a of atts.slice(0, -1)) {
    w.bytes([0xff, 0x00]);
    writeAttestation(w, a);
  }
  if (ops.length === 0) {
    w.bytes([0x00]);
    writeAttestation(w, atts[atts.length - 1]!);
    return;
  }
  if (atts.length > 0) {
    w.bytes([0xff, 0x00]);
    writeAttestation(w, atts[atts.length - 1]!);
  }
  for (const { op, next } of ops.slice(0, -1)) {
    w.bytes([0xff]);
    writeOp(w, op);
    writeTimestamp(w, next);
  }
  const last = ops[ops.length - 1]!;
  writeOp(w, last.op);
  writeTimestamp(w, last.next);
}

export function parseOtsFile(bytes: Uint8Array): OtsFile {
  if (bytes.length > MAX_OTS_PROOF_BYTES) throw new OtsFormatError("OTS_TOO_LARGE");
  const r = new Reader(bytes);
  if (!equalBytes(r.bytes(MAGIC.length), MAGIC)) throw new OtsFormatError("OTS_BAD_MAGIC");
  if (r.varuint() !== MAJOR_VERSION) throw new OtsFormatError("OTS_UNSUPPORTED_VERSION");
  if (r.byte() !== FILE_HASH_SHA256) throw new OtsFormatError("OTS_UNSUPPORTED_FILE_HASH");
  const digest = r.bytes(32);
  const timestamp = readTimestamp(r, digest, 1, { nodes: 0 });
  if (!r.eof()) throw new OtsFormatError("OTS_TRAILING_BYTES");
  return { digest, timestamp };
}

export function serializeOtsFile(file: OtsFile): Uint8Array {
  if (file.digest.length !== 32 || !equalBytes(file.digest, file.timestamp.msg)) {
    throw new OtsFormatError("OTS_MERGE_MISMATCH", "The timestamp does not start from the file digest");
  }
  const w = new Writer();
  w.bytes(MAGIC);
  w.varuint(MAJOR_VERSION);
  w.bytes([FILE_HASH_SHA256]);
  w.bytes(file.digest);
  writeTimestamp(w, file.timestamp);
  return w.result();
}

/** Reads a bare timestamp tree (as a calendar returns it) that starts from startMsg. */
export function parseTimestamp(bytes: Uint8Array, startMsg: Uint8Array, maxBytes = MAX_OTS_PROOF_BYTES): OtsTimestamp {
  if (bytes.length > maxBytes) throw new OtsFormatError("OTS_TOO_LARGE");
  const r = new Reader(bytes);
  const ts = readTimestamp(r, startMsg.slice(), 1, { nodes: 0 });
  if (!r.eof()) throw new OtsFormatError("OTS_TRAILING_BYTES");
  return ts;
}

export function newPendingFile(digest: Uint8Array): OtsFile {
  return { digest: digest.slice(), timestamp: { msg: digest.slice(), attestations: [], ops: [] } };
}

export function mergeTimestamp(into: OtsTimestamp, other: OtsTimestamp): void {
  if (!equalBytes(into.msg, other.msg)) throw new OtsFormatError("OTS_MERGE_MISMATCH");
  const seenAttestations = new Set(into.attestations.map(attestationKey));
  for (const att of other.attestations) {
    const key = attestationKey(att);
    if (seenAttestations.has(key)) continue;
    seenAttestations.add(key);
    into.attestations.push(att);
  }
  const opsByKey = new Map(into.ops.map((o) => [opKey(o.op), o.next] as const));
  for (const { op, next } of other.ops) {
    const key = opKey(op);
    const existing = opsByKey.get(key);
    if (existing) mergeTimestamp(existing, next);
    else {
      opsByKey.set(key, next);
      into.ops.push({ op, next });
    }
  }
}

export function listAttestations(ts: OtsTimestamp): Array<{ msg: Uint8Array; attestation: OtsAttestation }> {
  const out: Array<{ msg: Uint8Array; attestation: OtsAttestation }> = [];
  const walk = (node: OtsTimestamp) => {
    for (const attestation of node.attestations) out.push({ msg: node.msg, attestation });
    for (const { next } of node.ops) walk(next);
  };
  walk(ts);
  return out;
}

export function bitcoinHeights(file: OtsFile): number[] {
  const heights = new Set<number>();
  for (const { attestation } of listAttestations(file.timestamp)) {
    if (attestation.kind === "bitcoin") heights.add(attestation.height);
  }
  return [...heights].sort((a, b) => a - b);
}

const OP_RETURN_PUSH32 = Buffer.from("6a20", "hex");

/**
 * Finds the Bitcoin transaction in the proof: a 32-byte value C wrapped by one prepend and one append into M,
 * where the prepended bytes end with OP_RETURN PUSH32 and M is then hashed twice with SHA-256 (the txid).
 * With height, only a transaction whose branch ends in a Bitcoin attestation at that height (one proof can hold several).
 * Display only: inclusion in the block is proved by the merkle root, not by this.
 */
export function findBitcoinTransaction(ts: OtsTimestamp, height?: number): { txid: string; opReturnHex: string } | null {
  const sha256Child = (node: OtsTimestamp) => node.ops.find((o) => o.op.kind === "sha256")?.next;
  const reaches = (node: OtsTimestamp): boolean =>
    node.attestations.some((a) => a.kind === "bitcoin" && a.height === height) || node.ops.some(({ next }) => reaches(next));
  const visit = (c: OtsTimestamp): { txid: string; opReturnHex: string } | null => {
    if (c.msg.length === 32) {
      for (const first of c.ops) {
        if (first.op.kind !== "append" && first.op.kind !== "prepend") continue;
        const wantSecond = first.op.kind === "append" ? "prepend" : "append";
        for (const second of first.next.ops) {
          if (second.op.kind !== wantSecond) continue;
          const prefix = first.op.kind === "prepend" ? first.op.arg : (second.op as { arg: Uint8Array }).arg;
          if (prefix.length < 2 || !equalBytes(prefix.slice(-2), OP_RETURN_PUSH32)) continue;
          const once = sha256Child(second.next);
          const twice = once ? sha256Child(once) : undefined;
          if (!twice || (height !== undefined && !reaches(twice))) continue;
          return {
            txid: Buffer.from(twice.msg).reverse().toString("hex"),
            opReturnHex: Buffer.from(c.msg).toString("hex"),
          };
        }
      }
    }
    for (const { next } of c.ops) {
      const found = visit(next);
      if (found) return found;
    }
    return null;
  };
  return visit(ts);
}
