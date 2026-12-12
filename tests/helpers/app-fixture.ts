import type { Database } from "bun:sqlite";
import * as crypto from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PDFDocument, StandardFonts } from "pdf-lib";
import { createApp } from "../../src/api/app.ts";
import { loadAppConfig } from "../../src/config/env.ts";
import type { WorkflowDeps } from "../../src/contracts/workflow.ts";
import { openDatabase } from "../../src/db/database.ts";
import { WorkerJournal } from "../../src/signer/journal.ts";
import { LocalEncryptedKeyProvider } from "../../src/signer/key-provider.ts";
import { DirectWorkerSignerClient, SignerWorkerCore } from "../../src/signer/worker.ts";
import { EncryptedBlobStore } from "../../src/storage/encrypted-blob-store.ts";

export const TEST_ORIGIN = "http://127.0.0.1";
export const TEST_RP_ID = "127.0.0.1";

export interface TestEnv {
  dir: string;
  db: Database;
  deps: WorkflowDeps;
  app: ReturnType<typeof createApp>;
  close(): void;
}

/** One app + workflow deps sharing a throwaway data dir. Call close() in finally. */
export async function createTestEnv(prefix: string): Promise<TestEnv> {
  const dir = mkdtempSync(join(tmpdir(), `${prefix}-`));
  const dataMwk32 = new Uint8Array(crypto.randomBytes(32));
  const signingKek = new Uint8Array(crypto.randomBytes(32));
  const db = openDatabase(join(dir, "db.sqlite"));
  const blobStore = new EncryptedBlobStore(join(dir, "blobs"), dataMwk32, 1);
  const keyProvider = new LocalEncryptedKeyProvider(join(dir, "keys"), signingKek);
  await keyProvider.ensureInitialized("Test Org");
  const worker = new SignerWorkerCore(keyProvider, new WorkerJournal(join(dir, "ops.journal")));
  const signerClient = new DirectWorkerSignerClient(worker);
  const config = loadAppConfig({
    dataDir: dir,
    dbPath: join(dir, "db.sqlite"),
    blobsDir: join(dir, "blobs"),
    backupsDir: join(dir, "backups"),
    staticDir: join(process.cwd(), "dist/public"),
    rpId: TEST_RP_ID,
    expectedOrigin: TEST_ORIGIN,
    secureCookies: false,
  });
  const app = createApp({ config, db, blobStore, signerClient, dataMwk32 });
  const deps: WorkflowDeps = {
    db,
    blobStore,
    signerClient,
    dataMwk32,
    rpId: TEST_RP_ID,
    expectedOrigin: TEST_ORIGIN,
    rpName: config.rpName,
  };
  return {
    dir,
    db,
    deps,
    app,
    close() {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

export interface HttpSession {
  tenantId: string;
  ownerUserId: string;
  cookie: string;
  csrfToken: string;
}

export async function callApi(
  app: TestEnv["app"],
  path: string,
  init: { method?: string; session?: HttpSession; body?: unknown } = {}
): Promise<Response> {
  const headers: Record<string, string> = { Origin: TEST_ORIGIN };
  if (init.body !== undefined) headers["Content-Type"] = "application/json";
  if (init.session) {
    headers["Cookie"] = init.session.cookie;
    headers["X-CSRF-Token"] = init.session.csrfToken;
  }
  return app.fetch(
    new Request(`${TEST_ORIGIN}/api/v1${path}`, {
      method: init.method ?? (init.body !== undefined ? "POST" : "GET"),
      headers,
      ...(init.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    }),
    { peerIp: "127.0.0.1" }
  );
}

export async function initHttpSession(
  app: TestEnv["app"],
  body: Record<string, unknown> = {
    tenantName: "株式会社テスト",
    ownerDisplayName: "管理者",
    ownerEmailNormalized: "owner@example.jp",
  }
): Promise<HttpSession> {
  const res = await callApi(app, "/setup/initialize", { body });
  if (res.status !== 201) throw new Error(`setup failed: ${res.status} ${await res.text()}`);
  const cookie = (res.headers.get("set-cookie") ?? "").split(";")[0]!;
  const json = (await res.json()) as { tenantId: string; ownerUserId: string; csrfToken: string };
  return { tenantId: json.tenantId, ownerUserId: json.ownerUserId, cookie, csrfToken: json.csrfToken };
}

export async function makeSimplePdf(text = "Test Contract"): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const page = doc.addPage([595, 842]);
  page.drawText(text, { x: 40, y: 780, size: 14, font });
  return new Uint8Array(await doc.save());
}
