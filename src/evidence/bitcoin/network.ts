import type { ExplorerHeaderAnswer } from "./anchor-check.ts";
import { DEFAULT_BITCOIN_EXPLORERS, type BitcoinExplorer } from "./explorers.ts";
import { mergeTimestamp, parseTimestamp, type OtsTimestamp } from "./ots.ts";

/** Public OpenTimestamps calendars (run by two independent operators). Only these are ever contacted. */
export const DEFAULT_OTS_CALENDARS: readonly string[] = [
  "https://alice.btc.calendar.opentimestamps.org",
  "https://bob.btc.calendar.opentimestamps.org",
  "https://finney.calendar.eternitywall.com",
];

export interface BitcoinNetworkConfig {
  calendars: readonly string[];
  explorers: readonly BitcoinExplorer[];
  timeoutMs: number;
}

export const DEFAULT_BITCOIN_NETWORK: BitcoinNetworkConfig = {
  calendars: DEFAULT_OTS_CALENDARS,
  explorers: DEFAULT_BITCOIN_EXPLORERS,
  timeoutMs: 10_000,
};

const MAX_CALENDAR_RESPONSE_BYTES = 10_000;
const MAX_BLOCK_HASH_RESPONSE_BYTES = 100;
const MAX_HEADER_RESPONSE_BYTES = 200;
const USER_AGENT = "warin";
const CALENDAR_HEADERS = {
  Accept: "application/vnd.opentimestamps.v1",
  "User-Agent": USER_AGENT,
};

class FetchFailure extends Error {}

const trimSlash = (url: string) => url.replace(/\/+$/, "");
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const reason = (e: unknown) => (e instanceof Error ? e.message || e.name : String(e));

async function readLimited(res: Response, maxBytes: number): Promise<Uint8Array> {
  const declared = Number(res.headers.get("content-length") ?? "0");
  if (declared > maxBytes) {
    await res.body?.cancel();
    throw new FetchFailure("RESPONSE_TOO_LARGE");
  }
  if (!res.body) return new Uint8Array();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new FetchFailure("RESPONSE_TOO_LARGE");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}

function guardedFetch(url: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  return fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(timeoutMs) });
}

/** Sends the digest to every configured calendar at once and merges every readable answer into one tree. */
export async function submitDigest(
  digest: Uint8Array,
  cfg: BitcoinNetworkConfig
): Promise<{ timestamp: OtsTimestamp | null; responded: string[]; failed: Record<string, string> }> {
  const results = await Promise.all(
    cfg.calendars.map(async (calendar) => {
      try {
        const res = await guardedFetch(
          `${trimSlash(calendar)}/digest`,
          {
            method: "POST",
            headers: { ...CALENDAR_HEADERS, "Content-Type": "application/octet-stream" },
            body: digest.slice(),
          },
          cfg.timeoutMs
        );
        if (res.status !== 200) {
          await res.body?.cancel();
          throw new FetchFailure(`HTTP_${res.status}`);
        }
        const body = await readLimited(res, MAX_CALENDAR_RESPONSE_BYTES);
        return { calendar, tree: parseTimestamp(body, digest, MAX_CALENDAR_RESPONSE_BYTES) };
      } catch (e) {
        return { calendar, error: reason(e) };
      }
    })
  );
  const timestamp: OtsTimestamp = { msg: digest.slice(), attestations: [], ops: [] };
  const responded: string[] = [];
  const failed: Record<string, string> = {};
  for (const r of results) {
    if (r.tree) {
      mergeTimestamp(timestamp, r.tree);
      responded.push(r.calendar);
    } else {
      failed[r.calendar] = r.error ?? "UNKNOWN";
    }
  }
  return { timestamp: responded.length ? timestamp : null, responded, failed };
}

/**
 * Asks one calendar whether the commitment has reached a Bitcoin block.
 * Null without any traffic when the URL is not one of the configured calendars (the URL comes from a stored proof).
 * Null while still pending (404). Throws on any other answer.
 */
export async function fetchUpgrade(
  calendarUrl: string,
  commitment: Uint8Array,
  cfg: BitcoinNetworkConfig
): Promise<OtsTimestamp | null> {
  const wanted = trimSlash(calendarUrl);
  const calendar = cfg.calendars.find((c) => trimSlash(c) === wanted);
  if (!calendar) return null;
  const res = await guardedFetch(
    `${trimSlash(calendar)}/timestamp/${toHex(commitment)}`,
    { method: "GET", headers: CALENDAR_HEADERS },
    cfg.timeoutMs
  );
  if (res.status === 404) {
    await res.body?.cancel();
    return null;
  }
  if (res.status !== 200) {
    await res.body?.cancel();
    throw new FetchFailure(`HTTP_${res.status}`);
  }
  const body = await readLimited(res, MAX_CALENDAR_RESPONSE_BYTES);
  return parseTimestamp(body, commitment, MAX_CALENDAR_RESPONSE_BYTES);
}

/** Small in-memory cache of explorer answers (successful ones only). Oldest entries go first. */
export class HeaderCache {
  private readonly entries = new Map<string, { at: number; answer: ExplorerHeaderAnswer }>();
  constructor(
    private readonly maxEntries = 500,
    private readonly ttlMs = 24 * 60 * 60 * 1000
  ) {}

  get(key: string): ExplorerHeaderAnswer | undefined {
    const hit = this.entries.get(key);
    if (!hit) return undefined;
    if (Date.now() - hit.at > this.ttlMs) {
      this.entries.delete(key);
      return undefined;
    }
    return { ...hit.answer };
  }

  set(key: string, answer: ExplorerHeaderAnswer): void {
    this.entries.delete(key);
    this.entries.set(key, { at: Date.now(), answer: { ...answer } });
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest === undefined) break;
      this.entries.delete(oldest);
    }
  }
}

export const defaultHeaderCache = new HeaderCache();

async function fetchText(url: string, maxBytes: number, timeoutMs: number): Promise<string> {
  const res = await guardedFetch(url, { method: "GET", headers: { "User-Agent": USER_AGENT } }, timeoutMs);
  if (res.status !== 200) {
    await res.body?.cancel();
    throw new FetchFailure(`HTTP_${res.status}`);
  }
  return new TextDecoder().decode(await readLimited(res, maxBytes)).trim().toLowerCase();
}

async function headerAnswer(height: number, explorer: BitcoinExplorer, timeoutMs: number): Promise<ExplorerHeaderAnswer> {
  const base = { explorerId: explorer.id, explorerName: explorer.name, height };
  if (!Number.isSafeInteger(height) || height < 0) return { ...base, error: "BAD_HEIGHT" };
  try {
    const api = trimSlash(explorer.apiBase);
    const blockHashHex = await fetchText(`${api}/block-height/${height}`, MAX_BLOCK_HASH_RESPONSE_BYTES, timeoutMs);
    if (!/^[0-9a-f]{64}$/.test(blockHashHex)) return { ...base, error: "BAD_BLOCK_HASH" };
    const headerHex = await fetchText(`${api}/block/${blockHashHex}/header`, MAX_HEADER_RESPONSE_BYTES, timeoutMs);
    if (!/^[0-9a-f]{160}$/.test(headerHex)) return { ...base, error: "BAD_HEADER" };
    return { ...base, blockHashHex, headerHex };
  } catch (e) {
    return { ...base, error: reason(e) };
  }
}

/** Fetches the block hash and 80-byte header for every height from every explorer, in parallel. */
export async function fetchHeaderAnswers(
  heights: number[],
  explorers: readonly BitcoinExplorer[],
  cfg: Pick<BitcoinNetworkConfig, "timeoutMs">,
  cache?: HeaderCache
): Promise<ExplorerHeaderAnswer[]> {
  const jobs = heights.flatMap((height) =>
    explorers.map(async (explorer) => {
      const key = `${explorer.id}\n${explorer.apiBase}\n${height}`;
      const cached = cache?.get(key);
      if (cached) return cached;
      const answer = await headerAnswer(height, explorer, cfg.timeoutMs);
      if (!answer.error) cache?.set(key, answer);
      return answer;
    })
  );
  return Promise.all(jobs);
}
