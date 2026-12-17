import { createApp } from "./api/app.ts";
import { APP_PROTOCOL_CONSTANTS, loadAppConfig } from "./config/env.ts";
import { loadSecretKey32 } from "./crypto/encryption.ts";
import { createSystemDkimResolver, createSystemMxResolver } from "./email/dns.ts";
import { isLiveConfirmationAddress, receiveInboundMail } from "./email/inbound.ts";
import { startSmtpReceiver, starttlsSupported } from "./email/smtp-receiver.ts";
import { openDatabase } from "./db/database.ts";
import { markStaleSending } from "./mail/deliveries.ts";
import { createMailNotifier } from "./mail/notifier.ts";
import { createSmtpSender } from "./mail/sender.ts";
import { startBitcoinAnchorJob } from "./evidence/bitcoin/job.ts";
import { DEFAULT_BITCOIN_NETWORK } from "./evidence/bitcoin/network.ts";
import { startTimestampRenewalJob } from "./evidence/renewal-job.ts";
import { issueSetupToken, setupStage } from "./auth/setup-token.ts";
import { existsSync, readFileSync } from "node:fs";
import { EncryptedBlobStore } from "./storage/encrypted-blob-store.ts";

async function main(): Promise<void> {
  const config = loadAppConfig();
  const dataMwk32 = loadSecretKey32(config.dataMwkFile, "DATA_MWK");
  const db = openDatabase(config.dbPath);
  markStaleSending(db, new Date());
  const blobStore = new EncryptedBlobStore(config.blobsDir, dataMwk32, 1);

  const inboundSecret = existsSync(config.mail.inboundSecretFile) ? readFileSync(config.mail.inboundSecretFile, "utf8").trim() : undefined;
  if (inboundSecret !== undefined && inboundSecret.length < 32) throw new Error("mail inbound secret must be at least 32 characters");

  const hasCert = existsSync(config.mail.tlsCertFile);
  const hasKey = existsSync(config.mail.tlsKeyFile);
  if (hasCert !== hasKey) throw new Error("mail TLS needs both the certificate file and the key file (only one exists)");

  const setupToken = issueSetupToken(db);
  const resolveTxt = createSystemDkimResolver();
  const app = createApp({
    config,
    db,
    blobStore,
    dataMwk32,
    mailNotifier: createMailNotifier({ db, blobStore, dataMwk32, expectedOrigin: config.expectedOrigin, createSender: createSmtpSender }),
    mail: {
      resolveTxt,
      resolveMx: createSystemMxResolver(),
      ...(inboundSecret ? { inboundSecret } : {}),
    },
    ...(setupToken ? { setupToken } : {}),
  });

  // Does nothing (no traffic) until an administrator turns Bitcoin anchoring on.
  const bitcoinJob = startBitcoinAnchorJob({ db, network: DEFAULT_BITCOIN_NETWORK });
  // Does nothing (no traffic) while no TSA is enabled or nothing is due.
  const renewalJob = startTimestampRenewalJob({ db, blobStore, tsa: { dataDir: config.dataDir, secretsDir: config.tsaSecretsDir } });

  // Off unless MAIL_SMTP_PORT is set. Receive-only: no AUTH, no relay.
  const smtp =
    config.mail.smtpPort === null
      ? undefined
      : startSmtpReceiver({
          hostname: config.mail.smtpHost,
          port: config.mail.smtpPort,
          serverName: config.rpId,
          ...(hasCert && hasKey
            ? { tls: { cert: readFileSync(config.mail.tlsCertFile, "utf8"), key: readFileSync(config.mail.tlsKeyFile, "utf8") } }
            : {}),
          maxMessageBytes: APP_PROTOCOL_CONSTANTS.MAX_INBOUND_MAIL_BYTES,
          isLiveRecipient: (address) => isLiveConfirmationAddress(db, address, new Date()),
          onMessage: async (envelopeTo, raw) => {
            for (const to of envelopeTo) await receiveInboundMail({ db, blobStore, resolveTxt }, { envelopeTo: to, raw, entrance: "smtp" });
          },
        });
  if (smtp && hasCert && !starttlsSupported(Bun.version)) console.error("[app-server] STARTTLS needs Bun 1.4.0 or later; receiving without TLS");
  if (smtp) console.error(`[app-server] SMTP receiver listening on ${config.mail.smtpHost}:${smtp.port}`);

  const server = Bun.serve({
    hostname: config.host,
    port: config.port,
    // Bun's default, made explicit. It closes a connection on which no byte arrives for 10 s; an upload that keeps
    // sending is not cut (a 32 MiB verify request at 5 Mbit/s, 53 s, succeeds). 4 s or less would also close uploads
    // still arriving (measured on Bun 1.4.0). There is no limit on a request's total time (docs/THREAT_MODEL.md).
    idleTimeout: 10,
    fetch: (req, srv) => app.fetch(req, { peerIp: srv.requestIP(req)?.address }),
  });

  console.error(
    `[app-server] listening on http://${config.host}:${server.port} (origin=${config.expectedOrigin}, rpId=${config.rpId})`
  );
  if (setupToken) {
    const purpose =
      setupStage(db) === "resume"
        ? "初期設定の続きのトークン。有効な管理者のパスキーが無いため、初期設定の画面でこのトークンを入れると再開できる"
        : "初期設定のトークン";
    console.error(`[app-server] setup token (${purpose}、起動ごとに変わる): ${setupToken}`);
  }

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    server.stop(true);
    smtp?.stop();
    bitcoinJob.stop();
    renewalJob.stop();
    db.close();
    dataMwk32.fill(0);
    process.exit(0);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

main().catch((err) => {
  console.error("[app-server] fatal error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
