import { createHash } from "node:crypto";

/** A public Bitcoin block explorer with an Esplora-style API, and the pages people can open on it. */
export interface BitcoinExplorer {
  id: string;
  name: string;
  /** Esplora API base, without a trailing slash. */
  apiBase: string;
  web?: {
    blockByHash(hash: string): string;
    blockByHeight(height: number): string;
    tx(txid: string): string;
  };
}

/**
 * Two explorers run by different companies. Neither is "official": Bitcoin has no operator.
 * The page URLs were opened in a real browser on 2026-12-14.
 */
export const DEFAULT_BITCOIN_EXPLORERS: readonly BitcoinExplorer[] = [
  {
    id: "mempool",
    name: "mempool.space",
    apiBase: "https://mempool.space/api",
    web: {
      blockByHash: (hash) => `https://mempool.space/block/${hash}`,
      blockByHeight: (height) => `https://mempool.space/block/${height}`,
      tx: (txid) => `https://mempool.space/tx/${txid}`,
    },
  },
  {
    id: "blockstream",
    name: "Blockstream",
    apiBase: "https://blockstream.info/api",
    web: {
      blockByHash: (hash) => `https://blockstream.info/block/${hash}`,
      blockByHeight: (height) => `https://blockstream.info/block-height/${height}`,
      tx: (txid) => `https://blockstream.info/tx/${txid}`,
    },
  },
];

export interface ExplorerLinks {
  block: Array<{ name: string; url: string }>;
  tx: Array<{ name: string; url: string }>;
}

const HEX64 = /^[0-9a-fA-F]{64}$/;
const HEX160 = /^[0-9a-fA-F]{160}$/;

/** Builds links only from a 64-hex hash/txid or a non-negative integer height; anything else is left out. */
export function explorerLinks(
  input: { height?: number | null; blockHash?: string | null; txid?: string | null },
  explorers: readonly BitcoinExplorer[] = DEFAULT_BITCOIN_EXPLORERS
): ExplorerLinks {
  const links: ExplorerLinks = { block: [], tx: [] };
  const hash = input.blockHash && HEX64.test(input.blockHash) ? input.blockHash.toLowerCase() : null;
  const height =
    typeof input.height === "number" && Number.isSafeInteger(input.height) && input.height >= 0 ? input.height : null;
  const txid = input.txid && HEX64.test(input.txid) ? input.txid.toLowerCase() : null;
  for (const ex of explorers) {
    if (!ex.web) continue;
    if (hash) links.block.push({ name: ex.name, url: ex.web.blockByHash(hash) });
    else if (height !== null) links.block.push({ name: ex.name, url: ex.web.blockByHeight(height) });
    if (txid) links.tx.push({ name: ex.name, url: ex.web.tx(txid) });
  }
  return links;
}

/**
 * Checks an 80-byte block header: its double SHA-256 (shown reversed) must equal the block hash,
 * and its merkle root (bytes 36..68, internal byte order) must equal the value the proof computed.
 */
export function checkHeader(
  headerHex: string,
  blockHashHex: string,
  merkleRoot: Uint8Array
): { result: "match" | "mismatch" | "error"; detail?: string; blockTime?: string } {
  if (merkleRoot.length !== 32) return { result: "mismatch" };
  // An answer that does not agree with itself says nothing about the proof: count it as that explorer's error.
  if (!HEX160.test(headerHex) || !HEX64.test(blockHashHex)) return { result: "error", detail: "BAD_HEADER" };
  const header = Buffer.from(headerHex, "hex");
  const once = createHash("sha256").update(header).digest();
  const hash = Buffer.from(createHash("sha256").update(once).digest()).reverse().toString("hex");
  if (hash !== blockHashHex.toLowerCase()) return { result: "error", detail: "HEADER_HASH_MISMATCH" };
  if (!header.subarray(36, 68).equals(Buffer.from(merkleRoot))) return { result: "mismatch" };
  return { result: "match", blockTime: new Date(header.readUInt32LE(68) * 1000).toISOString() };
}
