import { createApp } from "./api/app.ts";
import { loadAppConfig } from "./config/env.ts";
import { syncPublicKeysFromWorker } from "./contracts/workflow.ts";
import { loadSecretKey32 } from "./crypto/encryption.ts";
import { openDatabase } from "./db/database.ts";
import { watchLauncherShutdownFd } from "./process/shutdown-pipe.ts";
import { UdsSignerClient } from "./process/uds-client.ts";
import { EncryptedBlobStore } from "./storage/encrypted-blob-store.ts";

async function main(): Promise<void> {
  const config = loadAppConfig();
  const dataMwk32 = loadSecretKey32(config.dataMwkFile, "DATA_MWK");
  const db = openDatabase(config.dbPath);
  const blobStore = new EncryptedBlobStore(config.blobsDir, dataMwk32, 1);
  const signerClient = new UdsSignerClient(config.udsSocketPath);

  // Sync Worker's public key metadata into SQLite on startup if Worker is ready
  for (let i = 0; i < 20; i++) {
    try {
      await syncPublicKeysFromWorker(db, signerClient, null);
      break;
    } catch {
      await Bun.sleep(150);
    }
  }

  const app = createApp({
    config,
    db,
    blobStore,
    signerClient,
    dataMwk32,
  });

  const server = Bun.serve({
    hostname: config.host,
    port: config.port,
    fetch: (req, srv) => app.fetch(req, { peerIp: srv.requestIP(req)?.address }),
  });

  console.error(
    `[app-server] listening on http://${config.host}:${server.port} (origin=${config.expectedOrigin}, rpId=${config.rpId})`
  );

  let shuttingDown = false;
  let stopShutdownWatch: (() => void) | null = null;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    stopShutdownWatch?.();
    server.stop(true);
    db.close();
    dataMwk32.fill(0);
    process.exit(0);
  };
  stopShutdownWatch = watchLauncherShutdownFd(shutdown);
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

main().catch((err) => {
  console.error("[app-server] fatal error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
