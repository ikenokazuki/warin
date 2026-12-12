import * as crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { Database } from "bun:sqlite";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { udsConnect, udsWriteFrame, udsReadFrame, udsClose } from "./uds-ffi.ts";

const SOCKET_PATH = "/run/ipc/signer.sock";
const DATA_MWK_PATH = "/run/secrets/data-mwk";
const SIGNING_KEK_PATH = "/run/secrets/signing-kek";
const SIGNING_KEY_FILE = "/data/keys/signing/poc-mldsa.key.json";
const WORKER_JOURNAL_FILE = "/data/worker-journal/operations.journal";
const APP_DB_PATH = "/data/db/app.sqlite";

function checkProcSelfStatus(): Record<string, string> {
  const raw = readFileSync("/proc/self/status", "utf8");
  const out: Record<string, string> = {};
  for (const line of raw.split("\n")) {
    const idx = line.indexOf(":");
    if (idx > 0) {
      out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return out;
}

function tryReadExpectEacces(path: string): { ok: boolean; errCode?: string } {
  try {
    readFileSync(path);
    return { ok: true };
  } catch (e: unknown) {
    const code = (e as { code?: string }).code ?? "ERR";
    return { ok: false, errCode: code };
  }
}

function callWorker(req: unknown): Record<string, unknown> {
  const fd = udsConnect(SOCKET_PATH);
  try {
    udsWriteFrame(fd, Buffer.from(JSON.stringify(req), "utf8"));
    const respBytes = udsReadFrame(fd);
    return JSON.parse(Buffer.from(respBytes).toString("utf8")) as Record<string, unknown>;
  } finally {
    udsClose(fd);
  }
}

async function callWorkerWithRetry(req: unknown): Promise<Record<string, unknown>> {
  for (let i = 0; i < 30; i++) {
    try {
      return callWorker(req);
    } catch {
      await Bun.sleep(100);
    }
  }
  throw new Error("Worker UDS unreachable after retries");
}

// Wait for intruder probe to attempt UDS connection and be rejected by SO_PEERCRED
let healthResp = await callWorkerWithRetry({ op: "health" });
if (process.env.POC_RUN_INTRUDER === "1") {
  for (let i = 0; i < 40; i++) {
    if ((healthResp.rejectedPeersCount as number) >= 1) break;
    await Bun.sleep(100);
    healthResp = await callWorkerWithRetry({ op: "health" });
  }
}

const status = checkProcSelfStatus();
const mwkHex = readFileSync(DATA_MWK_PATH, "utf8").trim();

// Verify SQLite WAL inside distroless container as App UID 10001
const db = new Database(APP_DB_PATH);
db.exec("PRAGMA journal_mode = WAL;");
db.exec("PRAGMA foreign_keys = ON;");
db.exec("CREATE TABLE IF NOT EXISTS poc_events (id TEXT PRIMARY KEY, val TEXT NOT NULL);");
db.query("INSERT OR REPLACE INTO poc_events (id, val) VALUES ('boot', 'ok')").run();
const integrity = db.query("PRAGMA integrity_check;").get() as { integrity_check: string };
db.close();

// Talk to Signer Worker over UDS
const pubKeyBytes = new Uint8Array(Buffer.from(healthResp.pubKeyHex as string, "hex"));

// 1. Perform signing request
const payload = Buffer.from("distroless-uds-poc6-contract-payload", "utf8");
const docSha = crypto.createHash("sha256").update(payload).digest("hex");
const opId = `op-${crypto.randomUUID()}`;
const sign1 = await callWorkerWithRetry({
  op: "sign-test",
  operationId: opId,
  requestNonce: crypto.randomUUID(),
  documentSha256: docSha,
  payloadBase64: payload.toString("base64"),
});

const sigBytes1 = new Uint8Array(Buffer.from(sign1.signatureHex as string, "hex"));
const sigValid1 = ml_dsa65.verify(sigBytes1, payload, pubKeyBytes, {
  context: new TextEncoder().encode("jp-contract-poc6"),
});

// 2. Hash mismatch must be rejected by Worker
const badHashResp = await callWorkerWithRetry({
  op: "sign-test",
  operationId: `op-${crypto.randomUUID()}`,
  requestNonce: crypto.randomUUID(),
  documentSha256: "0".repeat(64),
  payloadBase64: payload.toString("base64"),
});

// 3. Crash Worker, wait for launcher respawn, and re-send SAME operationId -> must return cached signature without double-signing!
await callWorkerWithRetry({ op: "simulate-crash-exit" });
await Bun.sleep(400);
const healthAfterCrash = await callWorkerWithRetry({ op: "health" });
const signRetryAfterCrash = await callWorkerWithRetry({
  op: "sign-test",
  operationId: opId,
  requestNonce: crypto.randomUUID(),
  documentSha256: docSha,
  payloadBase64: payload.toString("base64"),
});

const report = {
  role: "app-process",
  uid: status.Uid,
  gid: status.Gid,
  noNewPrivs: status.NoNewPrivs,
  capEff: status.CapEff,
  capPrm: status.CapPrm,
  canReadDataMwk: mwkHex.length >= 32,
  accessToSigningKek: tryReadExpectEacces(SIGNING_KEK_PATH),
  accessToSigningKeyFile: tryReadExpectEacces(SIGNING_KEY_FILE),
  accessToWorkerJournal: tryReadExpectEacces(WORKER_JOURNAL_FILE),
  sqliteIntegrity: integrity.integrity_check,
  udsHealthOk: healthResp.ok,
  rejectedPeersObserved: healthResp.rejectedPeersCount,
  sign1Ok: sign1.ok,
  sign1VerifiedByApp: sigValid1,
  badHashError: badHashResp.error,
  crashRespawnHealthOk: healthAfterCrash.ok,
  idempotentRetryCachedAfterCrash: signRetryAfterCrash.idempotentCached,
  idempotentSignatureMatches: signRetryAfterCrash.signatureHex === sign1.signatureHex,
};

console.log("[app-poc6-report]", JSON.stringify(report, null, 2));

const allGood =
  String(report.uid).startsWith("10001\t") &&
  String(report.gid).startsWith("10001\t") &&
  report.noNewPrivs === "1" &&
  report.capEff === "0000000000000000" &&
  report.canReadDataMwk === true &&
  report.accessToSigningKek.ok === false &&
  report.accessToSigningKek.errCode === "EACCES" &&
  report.accessToSigningKeyFile.ok === false &&
  report.accessToSigningKeyFile.errCode === "EACCES" &&
  report.accessToWorkerJournal.ok === false &&
  report.accessToWorkerJournal.errCode === "EACCES" &&
  report.sqliteIntegrity === "ok" &&
  report.udsHealthOk === true &&
  (process.env.POC_RUN_INTRUDER !== "1" || (report.rejectedPeersObserved as number) >= 1) &&
  report.sign1Ok === true &&
  report.sign1VerifiedByApp === true &&
  report.badHashError === "HASH_MISMATCH" &&
  report.crashRespawnHealthOk === true &&
  report.idempotentRetryCachedAfterCrash === true &&
  report.idempotentSignatureMatches === true;

process.exit(allGood ? 0 : 1);
