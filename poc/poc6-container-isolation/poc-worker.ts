import * as crypto from "node:crypto";
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  udsListen,
  udsAcceptVerified,
  udsReadFrame,
  udsWriteFrame,
  udsClose,
} from "./uds-ffi.ts";
import { WorkerJournal } from "./worker-journal.ts";

const SOCKET_PATH = "/run/ipc/signer.sock";
const JOURNAL_PATH = "/data/worker-journal/operations.journal";
const SIGNING_KEK_PATH = "/run/secrets/signing-kek";
const SIGNING_KEY_FILE = "/data/keys/signing/poc-mldsa.key.json";
const APP_DB_PATH = "/data/db/app.sqlite";
const DATA_MWK_PATH = "/run/secrets/data-mwk";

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

// 1. Verify own isolation status & negative access to App files
const status = checkProcSelfStatus();
const kekHex = readFileSync(SIGNING_KEK_PATH, "utf8").trim();
if (kekHex.length < 32) {
  throw new Error("SIGNING_KEK unreadable or too short");
}

// Initialize or load wrapped ML-DSA key in /data/keys/signing (Worker-only)
let mldsaSecretKey: Uint8Array;
let mldsaPublicKey: Uint8Array;
const kekKey = crypto.createHash("sha256").update(kekHex).digest();

if (existsSync(SIGNING_KEY_FILE)) {
  const stored = JSON.parse(readFileSync(SIGNING_KEY_FILE, "utf8")) as {
    ivHex: string;
    tagHex: string;
    ctHex: string;
    pubHex: string;
  };
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    kekKey,
    Buffer.from(stored.ivHex, "hex")
  );
  decipher.setAuthTag(Buffer.from(stored.tagHex, "hex"));
  mldsaSecretKey = new Uint8Array(
    Buffer.concat([decipher.update(Buffer.from(stored.ctHex, "hex")), decipher.final()])
  );
  mldsaPublicKey = new Uint8Array(Buffer.from(stored.pubHex, "hex"));
} else {
  const kp = ml_dsa65.keygen();
  mldsaSecretKey = kp.secretKey;
  mldsaPublicKey = kp.publicKey;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", kekKey, iv);
  const ct = Buffer.concat([cipher.update(kp.secretKey), cipher.final()]);
  const tag = cipher.getAuthTag();
  writeFileSync(
    SIGNING_KEY_FILE,
    JSON.stringify({
      ivHex: iv.toString("hex"),
      tagHex: tag.toString("hex"),
      ctHex: ct.toString("hex"),
      pubHex: Buffer.from(kp.publicKey).toString("hex"),
    }),
    { mode: 0o600 }
  );
}

const journal = new WorkerJournal(JOURNAL_PATH);
const sockMode = process.env.POC_RUN_INTRUDER === "1" ? 0o666 : 0o660;
const listenFd = udsListen(SOCKET_PATH, sockMode);

const workerBootReport = {
  role: "signer-worker",
  uid: status.Uid,
  gid: status.Gid,
  noNewPrivs: status.NoNewPrivs,
  capEff: status.CapEff,
  capPrm: status.CapPrm,
  canReadSigningKek: true,
  canAccessSigningKeyDir: true,
  accessToDataMwk: tryReadExpectEacces(DATA_MWK_PATH),
  accessToAppSqlite: tryReadExpectEacces(APP_DB_PATH),
  recoveredTruncatedTail: journal.recoveredTruncatedTail,
};
console.log("[worker-boot]", JSON.stringify(workerBootReport));

let rejectedPeersCount = 0;

// Poll loop over UDS (non-blocking 10ms)
const timer = setInterval(() => {
  try {
    const acc = udsAcceptVerified(listenFd, 10001, 10);
    if (acc.status === "timeout") return;
    if (acc.status === "rejected") {
      rejectedPeersCount += 1;
      console.log(
        "[worker-peercred-rejected]",
        JSON.stringify({ uid: acc.uid, gid: acc.gid, pid: acc.pid })
      );
      return;
    }

    const cfd = acc.fd;
    try {
      const reqBytes = udsReadFrame(cfd);
      const req = JSON.parse(Buffer.from(reqBytes).toString("utf8")) as {
        op: string;
        operationId?: string;
        requestNonce?: string;
        documentSha256?: string;
        payloadBase64?: string;
      };

      if (req.op === "health") {
        udsWriteFrame(
          cfd,
          Buffer.from(
            JSON.stringify({
              ok: true,
              peerUid: acc.uid,
              rejectedPeersCount,
              workerStatus: workerBootReport,
              pubKeyHex: Buffer.from(mldsaPublicKey).toString("hex"),
            })
          )
        );
        return;
      }

      if (req.op === "sign-test") {
        const payload = Buffer.from(req.payloadBase64 ?? "", "base64");
        const actualSha = crypto.createHash("sha256").update(payload).digest("hex");
        if (actualSha !== req.documentSha256) {
          udsWriteFrame(cfd, Buffer.from(JSON.stringify({ ok: false, error: "HASH_MISMATCH" })));
          return;
        }
        const begin = journal.beginOperation(
          req.operationId!,
          req.requestNonce!,
          req.documentSha256!
        );
        if (begin.cachedCompleted) {
          udsWriteFrame(
            cfd,
            Buffer.from(
              JSON.stringify({
                ok: true,
                idempotentCached: true,
                signatureHex: begin.cachedCompleted.signatureHex,
              })
            )
          );
          return;
        }
        const sig = ml_dsa65.sign(payload, mldsaSecretKey, {
          context: new TextEncoder().encode("jp-contract-poc6"),
        });
        const sigHex = Buffer.from(sig).toString("hex");
        const resSha = crypto.createHash("sha256").update(sig).digest("hex");
        journal.completeOperation(
          req.operationId!,
          req.requestNonce!,
          req.documentSha256!,
          sigHex,
          resSha
        );
        udsWriteFrame(
          cfd,
          Buffer.from(JSON.stringify({ ok: true, idempotentCached: false, signatureHex: sigHex }))
        );
        return;
      }

      if (req.op === "simulate-crash-exit") {
        // Test helper: write response then exit hard to verify launcher respawn + journal recovery
        udsWriteFrame(cfd, Buffer.from(JSON.stringify({ ok: true, exiting: true })));
        udsClose(cfd);
        process.exit(42);
      }

      udsWriteFrame(cfd, Buffer.from(JSON.stringify({ ok: false, error: "UNKNOWN_OP" })));
    } finally {
      udsClose(cfd);
    }
  } catch (err) {
    console.error("[worker-error]", err);
  }
}, 5);

// Watch shutdown pipe FD 3 if open
process.on("SIGTERM", () => {
  clearInterval(timer);
  udsClose(listenFd);
  process.exit(0);
});
