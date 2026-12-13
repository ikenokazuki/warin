import { afterEach, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { checkHeader } from "../../src/evidence/bitcoin/explorers.ts";
import {
  HeaderCache,
  fetchHeaderAnswers,
  fetchUpgrade,
  submitDigest,
  type BitcoinNetworkConfig,
} from "../../src/evidence/bitcoin/network.ts";
import { listAttestations, type OtsTimestamp } from "../../src/evidence/bitcoin/ots.ts";
import { startFakeBitcoin, type FakeBitcoin } from "../helpers/fake-bitcoin.ts";

const started: Array<{ stop(): void }> = [];
function fake(opts: Parameters<typeof startFakeBitcoin>[0] = {}): FakeBitcoin {
  const f = startFakeBitcoin(opts);
  started.push(f);
  return f;
}
afterEach(() => {
  while (started.length) started.pop()!.stop();
});

const cfg = (calendars: string[], explorers: BitcoinNetworkConfig["explorers"] = []): BitcoinNetworkConfig => ({
  calendars,
  explorers,
  timeoutMs: 2000,
});
const digest = () => new Uint8Array(randomBytes(32));
const pendingUris = (ts: OtsTimestamp) =>
  listAttestations(ts).flatMap((a) => (a.attestation.kind === "pending" ? [a.attestation.uri] : []));

/** The value right before the calendar's pending attestation: what GET /timestamp/<c> is asked with. */
function pendingCommitment(ts: OtsTimestamp): Uint8Array {
  return listAttestations(ts).find((a) => a.attestation.kind === "pending")!.msg;
}

describe("OpenTimestamps calendars and Esplora explorers", () => {
  test("submits to every calendar and merges the answers", async () => {
    const a = fake();
    const b = fake();
    const res = await submitDigest(digest(), cfg([a.calendarUrl, b.calendarUrl]));
    expect(res.responded.sort()).toEqual([a.calendarUrl, b.calendarUrl].sort());
    expect(pendingUris(res.timestamp!).sort()).toEqual([a.calendarUrl, b.calendarUrl].sort());
  });

  test("one calendar down still succeeds", async () => {
    const a = fake();
    const b = fake({ calendarStatus: 503 });
    const res = await submitDigest(digest(), cfg([a.calendarUrl, b.calendarUrl]));
    expect(res.responded).toEqual([a.calendarUrl]);
    expect(Object.keys(res.failed)).toEqual([b.calendarUrl]);
  });

  test("all calendars down returns null", async () => {
    const a = fake({ calendarStatus: 503 });
    const res = await submitDigest(digest(), cfg([a.calendarUrl]));
    expect(res.timestamp).toBeNull();
    expect(res.responded).toEqual([]);
  });

  test("oversized or malformed calendar response is ignored", async () => {
    const good = fake();
    const big = fake({ calendarBody: new Uint8Array(10_001) });
    const broken = fake({ calendarBody: Uint8Array.of(0x99) });
    const res = await submitDigest(digest(), cfg([good.calendarUrl, big.calendarUrl, broken.calendarUrl]));
    expect(res.responded).toEqual([good.calendarUrl]);
    expect(Object.keys(res.failed).sort()).toEqual([big.calendarUrl, broken.calendarUrl].sort());
    expect(pendingUris(res.timestamp!)).toEqual([good.calendarUrl]);
  });

  test("upgrade only asks configured calendars", async () => {
    const outsider = fake();
    const configured = fake();
    const res = await fetchUpgrade(outsider.calendarUrl, digest(), cfg([configured.calendarUrl]));
    expect(res).toBeNull();
    expect(outsider.requests).toEqual([]);
  });

  test("upgrade returns null while pending and a tree after confirm", async () => {
    const f = fake();
    const sub = await submitDigest(digest(), cfg([f.calendarUrl]));
    const c = pendingCommitment(sub.timestamp!);
    expect(await fetchUpgrade(f.calendarUrl, c, cfg([f.calendarUrl]))).toBeNull();
    f.confirm(900000);
    const tree = await fetchUpgrade(`${f.calendarUrl}/`, c, cfg([f.calendarUrl]));
    expect(listAttestations(tree!).some((a) => a.attestation.kind === "bitcoin" && a.attestation.height === 900000)).toBe(true);
  });

  test("redirects are not followed", async () => {
    const target = fake();
    const redirecting = fake({ redirectTo: `${target.calendarUrl}/digest` });
    const res = await submitDigest(digest(), cfg([redirecting.calendarUrl]));
    expect(res.timestamp).toBeNull();
    expect(Object.keys(res.failed)).toEqual([redirecting.calendarUrl]);
    expect(target.requests).toEqual([]);
  });

  test("header answers come from each explorer and are cached", async () => {
    const f = fake();
    const sub = await submitDigest(digest(), cfg([f.calendarUrl]));
    f.confirm(900000);
    const tree = (await fetchUpgrade(f.calendarUrl, pendingCommitment(sub.timestamp!), cfg([f.calendarUrl])))!;
    const root = listAttestations(tree).find((a) => a.attestation.kind === "bitcoin")!.msg;
    const cache = new HeaderCache();
    const first = await fetchHeaderAnswers([900000], [f.explorer, f.wrongExplorer], { timeoutMs: 2000 }, cache);
    expect(first.map((a) => a.explorerName)).toEqual([f.explorer.name, f.wrongExplorer.name]);
    expect(checkHeader(first[0]!.headerHex!, first[0]!.blockHashHex!, root).result).toBe("match");
    expect(checkHeader(first[1]!.headerHex!, first[1]!.blockHashHex!, root).result).toBe("mismatch");
    const before = f.requests.length;
    const second = await fetchHeaderAnswers([900000], [f.explorer, f.wrongExplorer], { timeoutMs: 2000 }, cache);
    expect(second).toEqual(first);
    expect(f.requests.length).toBe(before);
  });

  test("a malformed or missing explorer answer becomes an error", async () => {
    const odd = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response("a".repeat(63)) });
    started.push({ stop: () => odd.stop(true) });
    const down = fake({ explorerDown: true });
    const answers = await fetchHeaderAnswers(
      [5],
      [{ id: "odd", name: "Odd", apiBase: `http://127.0.0.1:${odd.port}/api` }, down.explorer],
      { timeoutMs: 2000 }
    );
    expect(answers.map((a) => [a.explorerName, Boolean(a.error), a.headerHex])).toEqual([
      ["Odd", true, undefined],
      [down.explorer.name, true, undefined],
    ]);
  });
});
