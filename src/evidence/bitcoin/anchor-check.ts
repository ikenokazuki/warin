import { checkHeader, explorerLinks, type ExplorerLinks } from "./explorers.ts";
import {
  OtsFormatError,
  bitcoinHeights,
  findBitcoinTransaction,
  listAttestations,
  parseOtsFile,
  type OtsFile,
} from "./ots.ts";

/** One explorer's answer for one height: the block hash and 80-byte header, or why it could not answer. */
export interface ExplorerHeaderAnswer {
  explorerId: string;
  explorerName: string;
  height: number;
  blockHashHex?: string;
  headerHex?: string;
  error?: string;
}

export type AttestationResult = "match" | "mismatch" | "conflict" | "unchecked";

export interface BitcoinAnchorCheck {
  status: "valid" | "invalid" | "indeterminate";
  /** NOT_PROVIDED | OTS_* | ZIP_SHA256_MISMATCH | ZIP_SHA256_UNKNOWN | PENDING_ONLY | NOT_CHECKED | MATCHED | ALL_MISMATCH | CONFLICT | PARTIALLY_CHECKED */
  detail: string;
  zipMatches: boolean;
  /** The lowest Bitcoin height in the proof, checked or not. */
  lowestHeight: number | null;
  matched?: { height: number; blockHash: string; blockTime: string };
  attestations: Array<{
    height: number;
    result: AttestationResult;
    explorers: Array<{ name: string; result: "match" | "mismatch" | "error"; detail?: string }>;
  }>;
  pendingCalendars: string[];
  transaction?: { txid: string; opReturnHex: string };
  /** Names of the explorers that answered. */
  checkedWith: string[];
  links: ExplorerLinks;
  notes: string[];
}

export function notProvidedAnchorCheck(): BitcoinAnchorCheck {
  return {
    status: "indeterminate",
    detail: "NOT_PROVIDED",
    zipMatches: false,
    lowestHeight: null,
    attestations: [],
    pendingCalendars: [],
    checkedWith: [],
    links: { block: [], tx: [] },
    notes: [],
  };
}

/**
 * Bitcoin heights in the proof, lowest first, at most max. [] when the proof cannot be read, when the ZIP's SHA-256
 * is unknown, or when the proof is for another ZIP: explorer answers could not be used then, so nothing is asked.
 */
export function bitcoinHeightsForLookup(otsBytes: Uint8Array, zipSha256Hex: string | null, max: number): number[] {
  if (zipSha256Hex === null) return [];
  try {
    const file = parseOtsFile(otsBytes);
    if (Buffer.from(file.digest).toString("hex") !== zipSha256Hex.toLowerCase()) return [];
    return bitcoinHeights(file).slice(0, max);
  } catch {
    return [];
  }
}

/**
 * Judges an OpenTimestamps proof for a ZIP. Network-free: block headers come in as answers.
 * valid: the proof starts from the ZIP's SHA-256 and at least one Bitcoin attestation matches.
 * invalid: unreadable proof, another ZIP, or every attestation checked and none matches.
 * indeterminate: anything else (not checked, pending only, explorers disagree, partly checked).
 */
export function checkBitcoinAnchor(
  otsBytes: Uint8Array | undefined,
  zipSha256Hex: string | null,
  answers: ExplorerHeaderAnswer[] = []
): BitcoinAnchorCheck {
  if (!otsBytes) return notProvidedAnchorCheck();

  let file: OtsFile;
  try {
    file = parseOtsFile(otsBytes);
  } catch (err) {
    return { ...notProvidedAnchorCheck(), status: "invalid", detail: err instanceof OtsFormatError ? err.code : "OTS_INVALID" };
  }

  const all = listAttestations(file.timestamp);
  const bitcoin = all.flatMap((a) => (a.attestation.kind === "bitcoin" ? [{ msg: a.msg, height: a.attestation.height }] : []));
  const pendingCalendars = [
    ...new Set(all.flatMap((a) => (a.attestation.kind === "pending" ? [a.attestation.uri] : []))),
  ];
  const lowestHeight = bitcoin.length > 0 ? Math.min(...bitcoin.map((b) => b.height)) : null;
  // Until a height matches, the links point at the lowest height, so the transaction shown is the one leading there.
  const transaction = findBitcoinTransaction(file.timestamp, lowestHeight ?? undefined) ?? undefined;
  const digestHex = Buffer.from(file.digest).toString("hex");

  const base: BitcoinAnchorCheck = {
    ...notProvidedAnchorCheck(),
    lowestHeight,
    pendingCalendars,
    ...(transaction ? { transaction } : {}),
  };

  if (zipSha256Hex !== null && digestHex !== zipSha256Hex.toLowerCase()) {
    return { ...base, status: "invalid", detail: "ZIP_SHA256_MISMATCH" };
  }
  const zipMatches = zipSha256Hex !== null;
  const links = explorerLinks({ height: lowestHeight, txid: transaction?.txid ?? null });

  if (zipSha256Hex === null) {
    return { ...base, links, detail: "ZIP_SHA256_UNKNOWN" };
  }
  if (bitcoin.length === 0) {
    return { ...base, zipMatches, links, detail: "PENDING_ONLY" };
  }

  const checkedWith: string[] = [];
  const matches: Array<{ height: number; blockHash: string; blockTime: string }> = [];
  const attestations: BitcoinAnchorCheck["attestations"] = bitcoin
    .sort((a, b) => a.height - b.height)
    .map(({ msg, height }) => {
      const explorers: BitcoinAnchorCheck["attestations"][number]["explorers"] = [];
      let matchedAnswer: { blockHash: string; blockTime: string } | undefined;
      for (const ans of answers.filter((a) => a.height === height)) {
        if (ans.error || !ans.blockHashHex || !ans.headerHex) {
          explorers.push({ name: ans.explorerName, result: "error", detail: ans.error ?? "NO_ANSWER" });
          continue;
        }
        const res = checkHeader(ans.headerHex, ans.blockHashHex, msg);
        if (res.result === "error") {
          explorers.push({ name: ans.explorerName, result: "error", detail: res.detail ?? "BAD_HEADER" });
          continue;
        }
        if (!checkedWith.includes(ans.explorerName)) checkedWith.push(ans.explorerName);
        explorers.push({ name: ans.explorerName, result: res.result });
        if (res.result === "match" && res.blockTime) {
          matchedAnswer = { blockHash: ans.blockHashHex.toLowerCase(), blockTime: res.blockTime };
        }
      }
      const answered = explorers.filter((e) => e.result !== "error");
      let result: AttestationResult = "unchecked";
      if (answered.length > 0 && answered.every((e) => e.result === "match")) result = "match";
      else if (answered.length > 0 && answered.every((e) => e.result === "mismatch")) result = "mismatch";
      else if (answered.length > 0) result = "conflict";
      if (result === "match" && matchedAnswer) matches.push({ height, ...matchedAnswer });
      return { height, result, explorers };
    });

  const notes = attestations
    .filter((a) => a.result === "mismatch" || a.result === "conflict")
    .map((a) => `BITCOIN_ATTESTATION_${a.result.toUpperCase()}: height ${a.height}`);
  const checked = { ...base, zipMatches, checkedWith, attestations, notes };

  if (matches.length > 0) {
    const matched = matches[0]!;
    const matchedTx = findBitcoinTransaction(file.timestamp, matched.height) ?? undefined;
    const { transaction: _lowest, ...rest } = checked;
    return {
      ...rest,
      ...(matchedTx ? { transaction: matchedTx } : {}),
      status: "valid",
      detail: "MATCHED",
      matched,
      links: explorerLinks({ height: matched.height, blockHash: matched.blockHash, txid: matchedTx?.txid ?? null }),
    };
  }
  const has = (r: AttestationResult) => attestations.some((a) => a.result === r);
  if (has("conflict")) return { ...checked, links, detail: "CONFLICT" };
  if (has("mismatch") && !has("unchecked")) return { ...checked, links, status: "invalid", detail: "ALL_MISMATCH" };
  if (has("mismatch")) return { ...checked, links, detail: "PARTIALLY_CHECKED" };
  return { ...checked, links, detail: "NOT_CHECKED" };
}
