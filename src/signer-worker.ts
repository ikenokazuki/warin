import { loadWorkerConfig } from "./config/env.ts";
import { loadSecretKey32 } from "./crypto/encryption.ts";
import { watchLauncherShutdownFd } from "./process/shutdown-pipe.ts";
import {
  udsAcceptVerified,
  udsClose,
  udsListen,
  udsReadFrame,
  udsWriteFrame,
} from "./process/uds-ffi.ts";
import { WorkerJournal } from "./signer/journal.ts";
import { LocalEncryptedKeyProvider } from "./signer/key-provider.ts";
import { SignerWorkerCore } from "./signer/worker.ts";

async function main(): Promise<void> {
  const cfg = loadWorkerConfig();
  const signingKek = loadSecretKey32(cfg.signingKekFile, "SIGNING_KEK");
  const keyProvider = new LocalEncryptedKeyProvider(cfg.signingKeysDir, signingKek);
  signingKek.fill(0);

  await keyProvider.ensureInitialized(process.env["ORG_NAME"] ?? "Japanese Contract Authority");
  const journal = new WorkerJournal(cfg.journalPath);
  const core = new SignerWorkerCore(keyProvider, journal);

  // Socket mode 0666 allows UID 10001 (different GID) to connect without sharing GID 10002;
  // udsAcceptVerified strictly enforces SO_PEERCRED uid === expectedPeerUid (10001) before any read.
  const listenFd = udsListen(cfg.udsSocketPath, 0o666);
  console.error(
    `[signer-worker] listening on ${cfg.udsSocketPath} (expectedPeerUid=${cfg.expectedPeerUid}, recoveredTail=${journal.recoveredTruncatedTail})`
  );

  let running = true;
  let stopShutdownWatch: (() => void) | null = null;
  const shutdown = () => {
    if (!running) return;
    running = false;
    stopShutdownWatch?.();
  };
  stopShutdownWatch = watchLauncherShutdownFd(shutdown);
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);

  while (running) {
    const acc = udsAcceptVerified(
      listenFd,
      !cfg.allowAllSocketUsersForTest,
      cfg.expectedPeerUid,
      20
    );
    if (acc.status === "timeout") {
      await Bun.sleep(2);
      continue;
    }
    if (acc.status === "rejected") {
      console.error(
        `[signer-worker] rejected unauthorized UDS peer uid=${acc.uid} gid=${acc.gid} pid=${acc.pid}`
      );
      continue;
    }

    const clientFd = acc.fd;
    try {
      const reqBytes = udsReadFrame(clientFd);
      const resp = await core.handleRawRequest(reqBytes);
      udsWriteFrame(clientFd, Buffer.from(JSON.stringify(resp), "utf8"));
    } catch (err) {
      const msg = err instanceof Error ? err.message : "UDS_IO_ERROR";
      console.error(`[signer-worker] UDS handling error: ${msg}`);
    } finally {
      udsClose(clientFd);
    }
  }

  udsClose(listenFd);
  process.exit(0);
}

main().catch((err) => {
  console.error("[signer-worker] fatal error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
