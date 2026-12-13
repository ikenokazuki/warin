import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as crypto from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PDFDocument, StandardFonts } from "pdf-lib";
import { createApp } from "../../src/api/app.ts";
import { loadAppConfig } from "../../src/config/env.ts";
import { openDatabase } from "../../src/db/database.ts";
import { WorkerJournal } from "../../src/signer/journal.ts";
import { LocalEncryptedKeyProvider } from "../../src/signer/key-provider.ts";
import { DirectWorkerSignerClient, SignerWorkerCore } from "../../src/signer/worker.ts";
import { EncryptedBlobStore } from "../../src/storage/encrypted-blob-store.ts";
import { derivePqConsentKey, PQ_PRF_SALT, signPqEnroll } from "../../web/src/lib/pq-consent-key.ts";
import { pqConsentSignatureB64 } from "../helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

let tempDir: string;
let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let db: ReturnType<typeof openDatabase>;
const rpId = "127.0.0.1";
let expectedOrigin: string;

beforeAll(async () => {
  tempDir = mkdtempSync(join(tmpdir(), "jp-contract-api-"));
  const dataMwk = new Uint8Array(crypto.randomBytes(32));
  const signingKek = new Uint8Array(crypto.randomBytes(32));

  db = openDatabase(join(tempDir, "db/app.sqlite"));
  const blobStore = new EncryptedBlobStore(join(tempDir, "blobs"), dataMwk, 1);
  const keyProvider = new LocalEncryptedKeyProvider(join(tempDir, "worker-keys"), signingKek);
  await keyProvider.ensureInitialized("API Test Authority");
  const journal = new WorkerJournal(join(tempDir, "worker-journal/ops.journal"));
  const worker = new SignerWorkerCore(keyProvider, journal);
  const signerClient = new DirectWorkerSignerClient(worker);

  // Start server on ephemeral port first to know expectedOrigin
  const cfg = loadAppConfig({
    dataDir: tempDir,
    dbPath: join(tempDir, "db/app.sqlite"),
    blobsDir: join(tempDir, "blobs"),
    backupsDir: join(tempDir, "backups"),
    staticDir: join(process.cwd(), "dist/public"),
    rpId,
    expectedOrigin: "http://127.0.0.1:0",
    secureCookies: false,
  });

  const appRef: { current: ReturnType<typeof createApp> | null } = { current: null };
  server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch: (req, srv) => appRef.current!.fetch(req, { peerIp: srv.requestIP(req)?.address }),
  });
  baseUrl = `http://127.0.0.1:${server.port}`;
  expectedOrigin = baseUrl;
  cfg.expectedOrigin = expectedOrigin;

  appRef.current = createApp({
    config: cfg,
    db,
    blobStore,
    signerClient,
    dataMwk32: dataMwk,
  });
});

afterAll(() => {
  server?.stop(true);
  db?.close();
  rmSync(tempDir, { recursive: true, force: true });
});

async function makePdf(): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const p = doc.addPage([595, 842]);
  p.drawText("HTTP API Integration Contract", { x: 50, y: 780, size: 15, font });
  return new Uint8Array(await doc.save());
}

describe("Phase C Integration: Hono /api/v1 Routes, Security Boundaries, SPA Fallback & Signing Flow", () => {
  test("Setup -> Auth -> CSRF/Origin -> Contract -> Invite Sign -> Certificate -> Verify -> Search -> Backup", async () => {
    // 1. System status & health before setup
    const status0 = (await (await fetch(`${baseUrl}/api/v1/system/status`)).json()) as {
      initialized: boolean;
      workerHealthy: boolean;
    };
    expect(status0.initialized).toBe(false);
    expect(status0.workerHealthy).toBe(true);

    // 2. API 404 never falls back to SPA, while HTML nav does
    const api404 = await fetch(`${baseUrl}/api/v1/does-not-exist`, {
      headers: { Accept: "text/html" },
    });
    expect(api404.status).toBe(404);
    expect(api404.headers.get("content-type")).toContain("application/json");

    const spaHtml = await fetch(`${baseUrl}/search`, {
      headers: { Accept: "text/html" },
    });
    expect(spaHtml.status).toBe(200);
    expect(await spaHtml.text()).toContain('<div id="root">');

    // 3. Setup initialize -> receives session cookie + csrfToken
    const initRes = await fetch(`${baseUrl}/api/v1/setup/initialize`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: expectedOrigin },
      body: JSON.stringify({
        tenantName: "API Test Corp",
        ownerDisplayName: "Owner User",
        ownerEmailNormalized: "owner@api.test",
      }),
    });
    expect(initRes.status).toBe(201);
    const setCookieHeader = initRes.headers.get("set-cookie") ?? "";
    const cookiePair = setCookieHeader.split(";")[0]!;
    expect(cookiePair).toContain("jc_session=");
    const initBody = (await initRes.json()) as { csrfToken: string };
    const csrfToken = initBody.csrfToken;

    // 4. Security boundaries: missing CSRF token -> 403; wrong Origin -> 403
    const noCsrfRes = await fetch(`${baseUrl}/api/v1/contracts`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookiePair, Origin: expectedOrigin },
      body: JSON.stringify({
        title: "Forbidden",
        counterpartyName: "X",
        transactionDate: "2026-12-12",
      }),
    });
    expect(noCsrfRes.status).toBe(403);

    const badOriginRes = await fetch(`${baseUrl}/api/v1/contracts`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Cookie: cookiePair,
        "X-CSRF-Token": csrfToken,
        Origin: "https://evil.example.com",
      },
      body: JSON.stringify({
        title: "Forbidden",
        counterpartyName: "X",
        transactionDate: "2026-12-12",
      }),
    });
    expect(badOriginRes.status).toBe(403);

    // 5. DigiCert TSA consent enforcement: enabled=true without consented=true must fail 400
    const badTsa = await fetch(`${baseUrl}/api/v1/settings/timestamp`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Cookie: cookiePair,
        "X-CSRF-Token": csrfToken,
        Origin: expectedOrigin,
      },
      body: JSON.stringify({ enabled: true, consented: false }),
    });
    expect(badTsa.status).toBe(400);

    // 6. Create contract, upload PDF, save stamps, add signer, prepare, issue invite
    const authedHeaders = {
      "Content-Type": "application/json",
      Cookie: cookiePair,
      "X-CSRF-Token": csrfToken,
      Origin: expectedOrigin,
    };

    const createRes = await fetch(`${baseUrl}/api/v1/contracts`, {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({
        title: "HTTP経由契約書",
        contractNumber: "HTTP-001",
        counterpartyName: "取引先API社",
        transactionDate: "2026-12-12",
        amountMinor: 500000,
      }),
    });
    expect(createRes.status).toBe(201);
    const { contractId } = (await createRes.json()) as { contractId: string };

    const pdfBytes = await makePdf();
    const uploadRes = await fetch(`${baseUrl}/api/v1/contracts/${contractId}/documents`, {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({
        filename: "contract.pdf",
        pdfBase64: Buffer.from(pdfBytes).toString("base64"),
      }),
    });
    expect(uploadRes.status).toBe(201);

    const addSignerRes = await fetch(`${baseUrl}/api/v1/contracts/${contractId}/signers`, {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({
        sequence: 1,
        roleLabel: "契約相手",
        displayName: "高橋次郎",
        organizationName: "取引先API社",
        emailNormalized: "takahashi@api.test",
        identityAssuranceMethod: "known_contact_verified",
        identityAssuranceNote: "既存担当メール確認",
      }),
    });
    expect(addSignerRes.status).toBe(201);
    const { contractSignerId } = (await addSignerRes.json()) as { contractSignerId: string };

    const stampRes = await fetch(`${baseUrl}/api/v1/contracts/${contractId}/stamps`, {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({
        fields: [
          {
            fieldId: "f1",
            pageIndex: 0,
            fieldType: "personal_round",
            signerId: contractSignerId,
            xNorm: 0.7,
            yNorm: 0.7,
            widthNorm: 0.12,
            heightNorm: 0.08,
            rotationDeg: 0,
            appearanceConfig: { label: "高橋" },
          },
        ],
      }),
    });
    expect(stampRes.status).toBe(200);

    const prepRes = await fetch(`${baseUrl}/api/v1/contracts/${contractId}/prepare`, {
      method: "POST",
      headers: authedHeaders,
    });
    expect(prepRes.status).toBe(200);

    const inviteRes = await fetch(`${baseUrl}/api/v1/contracts/${contractId}/invites`, {
      method: "POST",
      headers: authedHeaders,
      body: JSON.stringify({ contractSignerId }),
    });
    expect(inviteRes.status).toBe(201);
    const { token } = (await inviteRes.json()) as { token: string };

    // 7. Public accountless signing flow via /api/v1/sign/:token
    const pubInfo = await fetch(`${baseUrl}/api/v1/sign/${token}`);
    expect(pubInfo.status).toBe(200);

    const idRes = await fetch(`${baseUrl}/api/v1/sign/${token}/identity`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: expectedOrigin },
      body: JSON.stringify({
        declaredName: "高橋 次郎",
        declaredOrganization: "取引先API社",
        declaredTitle: "部長",
      }),
    });
    expect(idRes.status).toBe(200);

    const signerAuth = new TestVirtualAuthenticator();
    await signerAuth.init();
    const regOpts = (await (
      await fetch(`${baseUrl}/api/v1/sign/${token}/webauthn/register/options`, {
        method: "POST",
        headers: { Origin: expectedOrigin },
      })
    ).json()) as { challengeId: string; options: { challenge: string } };

    const regVer = await fetch(`${baseUrl}/api/v1/sign/${token}/webauthn/register/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: expectedOrigin },
      body: JSON.stringify({
        challengeId: regOpts.challengeId,
        response: await signerAuth.register(regOpts.options.challenge, expectedOrigin, rpId),
      }),
    });
    expect(regVer.status).toBe(200);

    const enrollOpts = (await (
      await fetch(`${baseUrl}/api/v1/sign/${token}/pq/enroll/options`, {
        method: "POST",
        headers: { Origin: expectedOrigin },
      })
    ).json()) as { challengeId: string; options: { challenge: string } };
    const pqKey = await derivePqConsentKey(signerAuth.prf(PQ_PRF_SALT));
    const enrollRes = await fetch(`${baseUrl}/api/v1/sign/${token}/pq/enroll/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: expectedOrigin },
      body: JSON.stringify({
        challengeId: enrollOpts.challengeId,
        response: await signerAuth.authenticate(enrollOpts.options.challenge, expectedOrigin, rpId),
        mldsa65PublicKey: Buffer.from(pqKey.publicKey).toString("base64"),
        mldsa65Signature: Buffer.from(signPqEnroll(pqKey.secretKey, enrollOpts.options.challenge)).toString("base64"),
      }),
    });
    expect(enrollRes.status).toBe(200);

    const intentReq = (await (
      await fetch(`${baseUrl}/api/v1/sign/${token}/intent`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: expectedOrigin },
        body: JSON.stringify({ authMethod: "webauthn" }),
      })
    ).json()) as {
      intentId: string;
      canonicalIntentHash: string;
      webauthn: { challengeId: string; options: { challenge: string } };
    };

    const confirmRes = await fetch(`${baseUrl}/api/v1/sign/${token}/intent/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: expectedOrigin },
      body: JSON.stringify({
        intentId: intentReq.intentId,
        webauthnChallengeId: intentReq.webauthn.challengeId,
        webauthnResponse: await signerAuth.authenticate(
          intentReq.webauthn.options.challenge,
          expectedOrigin,
          rpId
        ),
        mldsa65SignatureB64: await pqConsentSignatureB64(signerAuth, intentReq.canonicalIntentHash),
      }),
    });
    expect(confirmRes.status).toBe(200);

    const completeRes = (await (
      await fetch(`${baseUrl}/api/v1/sign/${token}/complete`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: expectedOrigin },
        body: JSON.stringify({ intentId: intentReq.intentId }),
      })
    ).json()) as { contractCompleted: boolean };
    expect(completeRes.contractCompleted).toBe(true);

    // 8. Completion certificate (JSON & PDF), reissue, Evidence download, /verify/package
    const certJsonRes = await fetch(
      `${baseUrl}/api/v1/contracts/${contractId}/completion-certificate?format=json`,
      { headers: { Cookie: cookiePair } }
    );
    expect(certJsonRes.status).toBe(200);

    const certPdfRes = await fetch(
      `${baseUrl}/api/v1/contracts/${contractId}/completion-certificate?format=pdf`,
      { headers: { Cookie: cookiePair } }
    );
    expect(certPdfRes.status).toBe(200);
    expect(certPdfRes.headers.get("content-type")).toBe("application/pdf");

    const reissueRes = await fetch(
      `${baseUrl}/api/v1/contracts/${contractId}/completion-certificate/issue`,
      {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({ reissue: true, reason: "HTTP再発行テスト" }),
      }
    );
    expect(reissueRes.status).toBe(200);

    const evZipRes = await fetch(`${baseUrl}/api/v1/contracts/${contractId}/evidence`, {
      headers: { Cookie: cookiePair },
    });
    expect(evZipRes.status).toBe(200);
    const evZipBytes = new Uint8Array(await evZipRes.arrayBuffer());

    const settingsData = (await (
      await fetch(`${baseUrl}/api/v1/settings`, { headers: { Cookie: cookiePair } })
    ).json()) as { keys: Array<{ key_purpose: string; public_key_fingerprint: string }> };
    const pqcFp = settingsData.keys.find((k) => k.key_purpose === "pqc-evidence-signing")!
      .public_key_fingerprint;

    const verifyApiRes = (await (
      await fetch(`${baseUrl}/api/v1/verify/package`, {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({
          packageZipBase64: Buffer.from(evZipBytes).toString("base64"),
          trustedPqcFingerprints: [pqcFp],
        }),
      })
    ).json()) as { overallStatus: string };
    expect(verifyApiRes.overallStatus).toBe("valid");

    // 9. Audit checkpoint + Backup create & validate via HTTP
    const cpRes = await fetch(`${baseUrl}/api/v1/audit/checkpoint`, {
      method: "POST",
      headers: authedHeaders,
    });
    expect(cpRes.status).toBe(200);

    const backupRes = await fetch(`${baseUrl}/api/v1/backup/create`, {
      method: "POST",
      headers: authedHeaders,
    });
    expect(backupRes.status).toBe(200);
    const backupBytes = new Uint8Array(await backupRes.arrayBuffer());

    const restoreCheck = (await (
      await fetch(`${baseUrl}/api/v1/backup/restore/validate`, {
        method: "POST",
        headers: authedHeaders,
        body: JSON.stringify({
          backupZipBase64: Buffer.from(backupBytes).toString("base64"),
          trustedPqcFingerprints: [pqcFp],
        }),
      })
    ).json()) as { valid: boolean; verifiedEvidencePackages: number };
    expect(restoreCheck.valid).toBe(true);
    expect(restoreCheck.verifiedEvidencePackages).toBe(1);
  });
});
