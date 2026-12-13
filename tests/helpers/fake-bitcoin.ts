import { createHash, randomBytes } from "node:crypto";
import type { BitcoinExplorer } from "../../src/evidence/bitcoin/explorers.ts";

/** A local stand-in for one OpenTimestamps calendar and an Esplora explorer (127.0.0.1, random port). */
export interface FakeBitcoin {
  calendarUrl: string;
  explorer: BitcoinExplorer;
  /** Same server, /bad-api/: serves a header whose merkle root differs by one byte (with its matching hash). */
  wrongExplorer: BitcoinExplorer;
  /** From now on GET /timestamp/<c> answers with a path into a block at this height. */
  confirm(height: number): void;
  /** "METHOD /path" of every request received. */
  requests: string[];
  /** Height → txid (display order) of the last transaction this calendar put in a block at that height. */
  txids: Map<number, string>;
  stop(): void;
}

export interface FakeBitcoinOptions {
  calendarStatus?: number;
  calendarBody?: Uint8Array;
  calendarDelayMs?: number;
  explorerDown?: boolean;
  redirectTo?: string;
  /** The calendar lies: the block its proof points at (as this server's explorer serves it) has another merkle root. */
  badAttestation?: boolean;
  /** Once confirmed, GET /timestamp answers with these bytes instead of a path into a block. */
  upgradeBody?: Uint8Array;
}

export const FAKE_BLOCK_TIME = 1797174547; // 2026-12-13T15:09:07Z
const PENDING_TAG = Buffer.from("83dfe30d2ef90c8e", "hex");
const BITCOIN_TAG = Buffer.from("0588960d73d71901", "hex");
const TX_PREFIX = Buffer.from(
  "0100000001" + "11".repeat(32) + "00000000" + "00" + "feffffff" + "01" + "0000000000000000" + "22" + "6a20",
  "hex"
);
const TX_SUFFIX = Buffer.from("18f40e00", "hex");

function varuint(n: number): Buffer {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    out.push(b);
  } while (n > 0);
  return Buffer.from(out);
}
const varbytes = (b: Buffer) => Buffer.concat([varuint(b.length), b]);
const sha256 = (b: Buffer) => createHash("sha256").update(b).digest();
const dsha = (b: Buffer) => sha256(sha256(b));

function header(merkleRoot: Buffer): { hash: string; headerHex: string } {
  const time = Buffer.alloc(4);
  time.writeUInt32LE(FAKE_BLOCK_TIME);
  const h = Buffer.concat([Buffer.from("00000020", "hex"), Buffer.alloc(32, 7), merkleRoot, time, Buffer.from("17020000", "hex"), randomBytes(4)]);
  return { hash: Buffer.from(dsha(h)).reverse().toString("hex"), headerHex: h.toString("hex") };
}

export function startFakeBitcoin(opts: FakeBitcoinOptions = {}): FakeBitcoin {
  const requests: string[] = [];
  const txids = new Map<number, string>();
  const blocks = new Map<number, { good: { hash: string; headerHex: string }; bad: { hash: string; headerHex: string } }>();
  let confirmedHeight: number | null = null;
  let calendarUrl = "";

  const explorerAnswer = (path: string, prefix: "/api/" | "/bad-api/") => {
    if (opts.explorerDown) return new Response("down", { status: 503 });
    const rest = path.slice(prefix.length);
    const pick = (b: { good: { hash: string; headerHex: string }; bad: { hash: string; headerHex: string } }) =>
      prefix === "/api/" ? b.good : b.bad;
    const byHeight = /^block-height\/(\d+)$/.exec(rest);
    if (byHeight) {
      const b = blocks.get(Number(byHeight[1]));
      return b ? new Response(pick(b).hash) : new Response("Block not found", { status: 404 });
    }
    const byHash = /^block\/([0-9a-f]{64})\/header$/.exec(rest);
    if (byHash) {
      for (const b of blocks.values()) if (pick(b).hash === byHash[1]) return new Response(pick(b).headerHex);
      return new Response("Block not found", { status: 404 });
    }
    return new Response("not found", { status: 404 });
  };

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      requests.push(`${req.method} ${url.pathname}`);
      if (opts.redirectTo) return Response.redirect(opts.redirectTo, 302);

      if (req.method === "POST" && url.pathname === "/digest") {
        const digest = Buffer.from(await req.arrayBuffer());
        if (opts.calendarDelayMs) await Bun.sleep(opts.calendarDelayMs);
        if (opts.calendarStatus) return new Response("unavailable", { status: opts.calendarStatus });
        if (opts.calendarBody) return new Response(Buffer.from(opts.calendarBody));
        if (digest.length !== 32) return new Response("bad digest", { status: 400 });
        const tree = Buffer.concat([
          Buffer.from([0xf0]),
          varbytes(randomBytes(8)),
          Buffer.from([0x08, 0x00]),
          PENDING_TAG,
          varbytes(varbytes(Buffer.from(calendarUrl, "latin1"))),
        ]);
        return new Response(tree);
      }

      const ts = /^\/timestamp\/([0-9a-f]+)$/.exec(url.pathname);
      if (req.method === "GET" && ts) {
        if (confirmedHeight === null) return new Response("Pending confirmation in Bitcoin blockchain", { status: 404 });
        if (opts.upgradeBody) return new Response(Buffer.from(opts.upgradeBody));
        const commitment = Buffer.from(ts[1]!, "hex");
        const sibling = randomBytes(32);
        const txid = dsha(Buffer.concat([TX_PREFIX, commitment, TX_SUFFIX]));
        const root = dsha(Buffer.concat([txid, sibling]));
        const wrongRoot = Buffer.from(root);
        wrongRoot[0] = wrongRoot[0]! ^ 0xff;
        blocks.set(confirmedHeight, { good: header(opts.badAttestation ? wrongRoot : root), bad: header(wrongRoot) });
        txids.set(confirmedHeight, Buffer.from(txid).reverse().toString("hex"));
        const tree = Buffer.concat([
          Buffer.from([0xf1]),
          varbytes(TX_PREFIX),
          Buffer.from([0xf0]),
          varbytes(TX_SUFFIX),
          Buffer.from([0x08, 0x08, 0xf0]),
          varbytes(sibling),
          Buffer.from([0x08, 0x08, 0x00]),
          BITCOIN_TAG,
          varbytes(varuint(confirmedHeight)),
        ]);
        return new Response(tree);
      }

      if (url.pathname.startsWith("/api/")) return explorerAnswer(url.pathname, "/api/");
      if (url.pathname.startsWith("/bad-api/")) return explorerAnswer(url.pathname, "/bad-api/");
      return new Response("not found", { status: 404 });
    },
  });

  calendarUrl = `http://127.0.0.1:${server.port}`;
  return {
    calendarUrl,
    explorer: { id: `fake-${server.port}`, name: `Fake explorer ${server.port}`, apiBase: `${calendarUrl}/api` },
    wrongExplorer: { id: `fake-bad-${server.port}`, name: `Wrong explorer ${server.port}`, apiBase: `${calendarUrl}/bad-api` },
    confirm(height: number) {
      confirmedHeight = height;
    },
    requests,
    txids,
    stop() {
      server.stop(true);
    },
  };
}
