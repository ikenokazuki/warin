import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { PDFDocument, StandardFonts } from "pdf-lib";
import { pqConsentSignatureB64 } from "../tests/helpers/app-fixture.ts";
import { TestVirtualAuthenticator } from "../tests/helpers/virtual-authenticator.ts";
import { derivePqConsentKey, PQ_PRF_SALT, signPqEnroll } from "../web/src/lib/pq-consent-key.ts";

const BASE_URL = process.env["SMOKE_BASE_URL"] ?? "http://127.0.0.1:13000";
const RP_ID = "127.0.0.1";
const ORIGIN = BASE_URL;
const CONTAINER = process.env["SMOKE_CONTAINER"] ?? "jc-prod-smoke";

/** The one-time setup token the server prints to its startup log (stderr). */
function readSetupToken(): string {
  const logs = spawnSync("podman", ["logs", CONTAINER], { encoding: "utf8" });
  const token = `${logs.stdout}${logs.stderr}`.match(/setup token[^:]*: ([A-Za-z0-9_-]{43})/)?.[1];
  if (!token) throw new Error(`no setup token in the logs of ${CONTAINER}`);
  return token;
}

async function waitForHealth(): Promise<void> {
  let lastErr = "";
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${BASE_URL}/api/v1/health`);
      const text = await r.text();
      if (r.ok) {
        const body = JSON.parse(text) as { status: string; dbOk: boolean };
        if (body.status === "ok" && body.dbOk) return;
        lastErr = `HTTP ${r.status}: ${text}`;
      } else {
        lastErr = `HTTP ${r.status}: ${text}`;
      }
    } catch (e) {
      lastErr = e instanceof Error ? e.message : String(e);
    }
    await Bun.sleep(250);
  }
  throw new Error(`Container health endpoint did not become ready (${lastErr})`);
}

async function makePdf(): Promise<Uint8Array> {
  const doc = await PDFDocument.create();
  const font = await doc.embedFont(StandardFonts.Helvetica);
  const p = doc.addPage([595, 842]);
  p.drawText("Podman Production Container Smoke Test", { x: 50, y: 780, size: 15, font });
  return new Uint8Array(await doc.save());
}

const args = process.argv.slice(2);
const phaseIdx = args.indexOf("--phase");
const phase = phaseIdx >= 0 ? args[phaseIdx + 1] : "full";
const outDirIdx = args.indexOf("--out-dir");
const outDir = outDirIdx >= 0 ? args[outDirIdx + 1]! : "/tmp";

await waitForHealth();

if (phase === "full") {
  // Verify SPA served from distroless image
  const spaRes = await fetch(`${BASE_URL}/`, { headers: { Accept: "text/html" } });
  if (spaRes.status !== 200 || !(await spaRes.text()).includes('<div id="root">')) {
    throw new Error("SPA root HTML check failed");
  }

  // 1. Setup initialize
  const initRes = await fetch(`${BASE_URL}/api/v1/setup/initialize`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN },
    body: JSON.stringify({
      tenantName: "Smoke Test Corp",
      ownerDisplayName: "Smoke Owner",
      ownerEmailNormalized: "owner@smoke.local",
      setupToken: readSetupToken(),
    }),
  });
  if (initRes.status !== 201) throw new Error(`setup/initialize failed: ${initRes.status}`);
  const cookiePair = (initRes.headers.get("set-cookie") ?? "").split(";")[0]!;
  const { csrfToken } = (await initRes.json()) as { csrfToken: string };
  const authed = {
    "Content-Type": "application/json",
    Cookie: cookiePair,
    "X-CSRF-Token": csrfToken,
    Origin: ORIGIN,
  };

  // Register owner passkey (required for re-login after container recreate)
  const ownerAuth = new TestVirtualAuthenticator();
  await ownerAuth.init();
  const ownerRegOpts = (await (
    await fetch(`${BASE_URL}/api/v1/auth/webauthn/register/options`, {
      method: "POST",
      headers: authed,
    })
  ).json()) as { challengeId: string; options: { challenge: string } };
  const ownerRegVerify = await fetch(`${BASE_URL}/api/v1/auth/webauthn/register/verify`, {
    method: "POST",
    headers: authed,
    body: JSON.stringify({
      challengeId: ownerRegOpts.challengeId,
      response: await ownerAuth.register(ownerRegOpts.options.challenge, ORIGIN, RP_ID),
    }),
  });
  if (!ownerRegVerify.ok) throw new Error("Owner passkey registration failed");

  // 2. Contract -> PDF -> Signer -> Stamps -> Prepare -> Invite
  const { contractId } = (await (
    await fetch(`${BASE_URL}/api/v1/contracts`, {
      method: "POST",
      headers: authed,
      body: JSON.stringify({
        title: "実コンテナスモーク契約",
        contractNumber: "SMK-001",
        counterpartyName: "スモーク商事",
        transactionDate: "2026-12-12",
        amountMinor: 100000,
      }),
    })
  ).json()) as { contractId: string };

  const pdfBytes = await makePdf();
  const upRes = await fetch(`${BASE_URL}/api/v1/contracts/${contractId}/documents`, {
    method: "POST",
    headers: authed,
    body: JSON.stringify({
      filename: "smoke.pdf",
      pdfBase64: Buffer.from(pdfBytes).toString("base64"),
    }),
  });
  if (!upRes.ok) throw new Error("PDF upload failed");

  const signerRes = await fetch(`${BASE_URL}/api/v1/contracts/${contractId}/signers`, {
    method: "POST",
    headers: authed,
    body: JSON.stringify({
      sequence: 1,
      roleLabel: "署名者",
      displayName: "田中テスト",
      organizationName: "スモーク商事",
      emailNormalized: "tanaka@smoke.local",
      identityAssuranceMethod: "known_contact_verified",
      identityAssuranceNote: "smoke test",
    }),
  });
  if (!signerRes.ok) throw new Error(`Add signer failed: ${await signerRes.text()}`);
  const { contractSignerId } = (await signerRes.json()) as { contractSignerId: string };

  const stampRes = await fetch(`${BASE_URL}/api/v1/contracts/${contractId}/stamps`, {
    method: "POST",
    headers: authed,
    body: JSON.stringify({
      fields: [
        {
          fieldId: "s1",
          pageIndex: 0,
          fieldType: "personal_round",
          signerId: contractSignerId,
          xNorm: 0.7,
          yNorm: 0.7,
          widthNorm: 0.12,
          heightNorm: 0.08,
          rotationDeg: 0,
          appearanceConfig: { label: "Tanaka" },
        },
      ],
    }),
  });
  if (!stampRes.ok) throw new Error(`Save stamps failed: ${await stampRes.text()}`);

  const prepRes = await fetch(`${BASE_URL}/api/v1/contracts/${contractId}/prepare`, {
    method: "POST",
    headers: authed,
  });
  if (!prepRes.ok) throw new Error(`Prepare failed: ${await prepRes.text()}`);

  const { token } = (await (
    await fetch(`${BASE_URL}/api/v1/contracts/${contractId}/invites`, {
      method: "POST",
      headers: authed,
      body: JSON.stringify({ contractSignerId }),
    })
  ).json()) as { token: string };

  // 3. Sign via public invite flow: passkey + ML-DSA-65 key derived from the passkey PRF
  await fetch(`${BASE_URL}/api/v1/sign/${token}/identity`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN },
    body: JSON.stringify({
      declaredName: "田中 テスト",
      declaredOrganization: "スモーク商事",
      declaredTitle: "代表取締役",
    }),
  });

  const sAuth = new TestVirtualAuthenticator();
  await sAuth.init();
  const sRegOpts = (await (
    await fetch(`${BASE_URL}/api/v1/sign/${token}/webauthn/register/options`, {
      method: "POST",
      headers: { Origin: ORIGIN },
    })
  ).json()) as { challengeId: string; options: { challenge: string } };
  await fetch(`${BASE_URL}/api/v1/sign/${token}/webauthn/register/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN },
    body: JSON.stringify({
      challengeId: sRegOpts.challengeId,
      response: await sAuth.register(sRegOpts.options.challenge, ORIGIN, RP_ID),
    }),
  });

  const enrollOpts = (await (
    await fetch(`${BASE_URL}/api/v1/sign/${token}/pq/enroll/options`, {
      method: "POST",
      headers: { Origin: ORIGIN },
    })
  ).json()) as { challengeId: string; options: { challenge: string } };
  const pqKey = await derivePqConsentKey(sAuth.prf(PQ_PRF_SALT));
  const enrollRes = await fetch(`${BASE_URL}/api/v1/sign/${token}/pq/enroll/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN },
    body: JSON.stringify({
      challengeId: enrollOpts.challengeId,
      response: await sAuth.authenticate(enrollOpts.options.challenge, ORIGIN, RP_ID),
      mldsa65PublicKey: Buffer.from(pqKey.publicKey).toString("base64"),
      mldsa65Signature: Buffer.from(signPqEnroll(pqKey.secretKey, enrollOpts.options.challenge)).toString("base64"),
    }),
  });
  if (!enrollRes.ok) throw new Error(`PQ key enrollment failed: ${await enrollRes.text()}`);

  const intent = (await (
    await fetch(`${BASE_URL}/api/v1/sign/${token}/intent`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: ORIGIN },
      body: JSON.stringify({ authMethod: "webauthn" }),
    })
  ).json()) as {
    intentId: string;
    canonicalIntentHash: string;
    webauthn: { challengeId: string; options: { challenge: string } };
  };
  const confirmRes = await fetch(`${BASE_URL}/api/v1/sign/${token}/intent/confirm`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: ORIGIN },
    body: JSON.stringify({
      intentId: intent.intentId,
      webauthnChallengeId: intent.webauthn.challengeId,
      webauthnResponse: await sAuth.authenticate(intent.webauthn.options.challenge, ORIGIN, RP_ID),
      mldsa65SignatureB64: await pqConsentSignatureB64(sAuth, intent.canonicalIntentHash),
    }),
  });
  if (!confirmRes.ok) throw new Error(`Consent failed: ${await confirmRes.text()}`);
  const completeBody = (await confirmRes.json()) as { contractCompleted: boolean };
  if (!completeBody.contractCompleted) throw new Error("Contract not completed");

  // 4. Download Evidence Package & verify with host standalone CLI
  const evRes = await fetch(`${BASE_URL}/api/v1/contracts/${contractId}/evidence`, {
    headers: { Cookie: cookiePair },
  });
  const evBytes = new Uint8Array(await evRes.arrayBuffer());
  // The package hash kept outside the package is the external anchor.
  const packageSha256 = createHash("sha256").update(evBytes).digest("hex");

  const pkgPath = join(outDir, "smoke-evidence.zip");
  writeFileSync(pkgPath, evBytes);

  const cliVerify = spawnSync(
    "bun",
    ["run", "cli/verify.ts", "--package", pkgPath, "--package-sha256", packageSha256, "--json"],
    { cwd: process.cwd(), encoding: "utf8" }
  );
  if (cliVerify.status !== 0) {
    throw new Error(`CLI verify failed: ${cliVerify.stdout} ${cliVerify.stderr}`);
  }
  const cliReport = JSON.parse(cliVerify.stdout) as { overallStatus: string };
  if (cliReport.overallStatus !== "valid") {
    throw new Error(`Unexpected CLI overallStatus: ${cliReport.overallStatus}`);
  }

  // 5. Backup create & restore validate inside container
  const bkRes = await fetch(`${BASE_URL}/api/v1/backup/create`, {
    method: "POST",
    headers: authed,
  });
  if (!bkRes.ok) throw new Error("Backup create failed");
  const bkBytes = new Uint8Array(await bkRes.arrayBuffer());
  const valRes = (await (
    await fetch(`${BASE_URL}/api/v1/backup/restore/validate`, {
      method: "POST",
      headers: authed,
      body: JSON.stringify({
        backupZipBase64: Buffer.from(bkBytes).toString("base64"),
      }),
    })
  ).json()) as { valid: boolean; verifiedEvidencePackages: number };
  if (!valRes.valid || valRes.verifiedEvidencePackages !== 1) {
    throw new Error(`Backup validate failed: ${JSON.stringify(valRes)}`);
  }

  writeFileSync(
    join(outDir, "smoke-state.json"),
    JSON.stringify({ contractId, packageSha256, cookiePair, csrfToken })
  );
  console.log(`[smoke-full] PASSED contractId=${contractId} packageSha256=${packageSha256}`);
} else {
  // Phase: after-restart (verify persisted DB, keys, session/evidence after container stop+rm+recreate)
  const statePath = join(outDir, "smoke-state.json");
  const state = JSON.parse(await Bun.file(statePath).text()) as {
    contractId: string;
    packageSha256: string;
    cookiePair: string;
    csrfToken: string;
  };
  const statusAfter = (await (await fetch(`${BASE_URL}/api/v1/system/status`)).json()) as {
    initialized: boolean;
    ownerPasskeyRegistered: boolean;
  };
  if (!statusAfter.initialized || !statusAfter.ownerPasskeyRegistered) {
    throw new Error(`Post-restart status check failed: ${JSON.stringify(statusAfter)}`);
  }

  const evAfter = await fetch(`${BASE_URL}/api/v1/contracts/${state.contractId}/evidence`, {
    headers: { Cookie: state.cookiePair },
  });
  if (!evAfter.ok) throw new Error(`Post-restart evidence download failed: ${evAfter.status}`);
  const evAfterBytes = new Uint8Array(await evAfter.arrayBuffer());
  // multipart/form-data: fetch writes the Content-Type with its boundary.
  const verifyForm = new FormData();
  verifyForm.append("package", new Blob([evAfterBytes]), "evidence.zip");
  verifyForm.append("packageSha256", state.packageSha256);
  const verifyAfter = (await (
    await fetch(`${BASE_URL}/api/v1/verify/package`, {
      method: "POST",
      headers: {
        Cookie: state.cookiePair,
        "X-CSRF-Token": state.csrfToken,
        Origin: ORIGIN,
      },
      body: verifyForm,
    })
  ).json()) as { overallStatus: string };
  if (verifyAfter.overallStatus !== "valid") {
    throw new Error(`Post-restart evidence verify failed: ${JSON.stringify(verifyAfter)}`);
  }
  console.log(`[smoke-after-restart] PASSED contractId=${state.contractId} overallStatus=valid`);
}
