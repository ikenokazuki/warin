import type { Database } from "bun:sqlite";
import * as crypto from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PDFDocument, StandardFonts } from "pdf-lib";
import { createApp } from "../../src/api/app.ts";
import { loadAppConfig } from "../../src/config/env.ts";
import { issueSignatureInvite } from "../../src/auth/invitations.ts";
import { createSession } from "../../src/auth/sessions.ts";
import { uuidv7 } from "../../src/crypto/hashing.ts";
import { unzipSync } from "fflate";
import {
  addContractSigner,
  confirmSigningIntent,
  createDraftContract,
  createInviteSignerWebAuthnRegOptions,
  createPqEnrollChallenge,
  createSigningIntentChallenge,
  declareSignerIdentityAndReview,
  initializeTenantAndOwner,
  prepareAndFreezeContract,
  saveStampFields,
  uploadContractPdf,
  verifyInviteSignerWebAuthnReg,
  verifyPqEnroll,
  type ChatContact,
  type WorkflowDeps,
} from "../../src/contracts/workflow.ts";
import { createMailNotifier, type MailNotifier } from "../../src/mail/notifier.ts";
import { createSmtpSender, type MailSender } from "../../src/mail/sender.ts";
import { createDkimKey, saveRelay, setAttachmentsEnabled } from "../../src/mail/settings.ts";
import { setReceiveDomain } from "../../src/email/store.ts";
import { openDatabase } from "../../src/db/database.ts";
import type { BitcoinNetworkConfig } from "../../src/evidence/bitcoin/network.ts";
import type { TsaOverrides } from "../../src/evidence/tsa-settings.ts";
import type { ChildLimits } from "../../src/evidence/verify-child.ts";
import type { ApiServices } from "../../src/api/types.ts";
import { EncryptedBlobStore } from "../../src/storage/encrypted-blob-store.ts";
import { derivePqConsentKey, PQ_PRF_SALT, signPqConsent, signPqEnroll } from "../../web/src/lib/pq-consent-key.ts";
import { TestVirtualAuthenticator } from "./virtual-authenticator.ts";

export const TEST_ORIGIN = "http://127.0.0.1";
export const TEST_RP_ID = "127.0.0.1";
export const TEST_SETUP_TOKEN = "test-setup-token-0123456789abcdefghijklmnopq";

/** Mail services whose DNS throws when called: no test reaches the network. */
export const NO_DNS_MAIL: ApiServices["mail"] = {
  resolveTxt: async () => {
    throw new Error("DNS is not available in tests");
  },
  resolveMx: async () => {
    throw new Error("DNS is not available in tests");
  },
};

export interface TestEnv {
  dir: string;
  db: Database;
  deps: WorkflowDeps;
  app: ReturnType<typeof createApp>;
  mailNotifier: MailNotifier;
  close(): void;
}

/** One app + workflow deps sharing a throwaway data dir. Call close() in finally. */
export async function createTestEnv(
  prefix: string,
  opts: { setupToken?: string | undefined; bitcoinNetwork?: BitcoinNetworkConfig; tsa?: TsaOverrides; verifyLimits?: ChildLimits; mail?: ApiServices["mail"]; mailSender?: MailSender; mailMaxMessageBytes?: number } = {}
): Promise<TestEnv> {
  const setupToken = "setupToken" in opts ? opts.setupToken : TEST_SETUP_TOKEN;
  const dir = mkdtempSync(join(tmpdir(), `${prefix}-`));
  const dataMwk32 = new Uint8Array(crypto.randomBytes(32));
  const db = openDatabase(join(dir, "db.sqlite"));
  const blobStore = new EncryptedBlobStore(join(dir, "blobs"), dataMwk32, 1);
  const config = loadAppConfig({
    dataDir: dir,
    dbPath: join(dir, "db.sqlite"),
    blobsDir: join(dir, "blobs"),
    backupsDir: join(dir, "backups"),
    staticDir: join(process.cwd(), "dist/public"),
    rpId: TEST_RP_ID,
    expectedOrigin: TEST_ORIGIN,
    secureCookies: false,
    tsaSecretsDir: join(dir, "secrets"),
  });
  const mail = { ...(opts.mail ?? NO_DNS_MAIL), ...(opts.mailSender ? { createSender: () => opts.mailSender! } : {}) };
  const mailNotifier = createMailNotifier({
    db,
    blobStore,
    dataMwk32,
    expectedOrigin: TEST_ORIGIN,
    createSender: mail.createSender ?? createSmtpSender,
    ...(opts.mailMaxMessageBytes !== undefined ? { maxMessageBytes: opts.mailMaxMessageBytes } : {}),
  });
  const app = createApp({
    config,
    db,
    blobStore,
    dataMwk32,
    mailNotifier,
    mail,
    ...(setupToken ? { setupToken } : {}),
    ...(opts.bitcoinNetwork ? { bitcoinNetwork: opts.bitcoinNetwork } : {}),
    ...(opts.tsa ? { tsa: opts.tsa } : {}),
    ...(opts.verifyLimits ? { verifyLimits: opts.verifyLimits } : {}),
  });
  const deps: WorkflowDeps = {
    db,
    blobStore,
    dataMwk32,
    rpId: TEST_RP_ID,
    expectedOrigin: TEST_ORIGIN,
    rpName: config.rpName,
    tsa: { dataDir: dir, secretsDir: config.tsaSecretsDir, ...(opts.tsa ? { overrides: opts.tsa } : {}) },
    mail: mailNotifier,
  };
  return {
    dir,
    db,
    deps,
    app,
    mailNotifier,
    close() {
      db.close();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** Turns outgoing mail on by writing the settings straight to the DB (domain first: changing it resets sending). */
export function enableMailForTest(env: TestEnv, opts: { attachments?: boolean } = {}): void {
  const now = new Date();
  const mwk = env.deps.dataMwk32;
  setReceiveDomain(env.db, "confirm.example.jp", now);
  saveRelay(env.db, mwk, { host: "smtp.example.jp", port: 587, security: "starttls", username: "relay-user", password: "relay-pass", spfInclude: null }, now);
  createDkimKey(env.db, mwk, now);
  env.db.query("UPDATE mail_send_settings SET test_passed_at = ?1, enabled = 1, consented_at = ?1 WHERE id = 1").run(now.toISOString());
  if (opts.attachments) setAttachmentsEnabled(env.db, { enabled: true, consent: true }, now);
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
  // A FormData body is sent as multipart/form-data; fetch writes its Content-Type with the boundary.
  const form = init.body instanceof FormData;
  if (init.body !== undefined && !form) headers["Content-Type"] = "application/json";
  if (init.session) {
    headers["Cookie"] = init.session.cookie;
    headers["X-CSRF-Token"] = init.session.csrfToken;
  }
  return app.fetch(
    new Request(`${TEST_ORIGIN}/api/v1${path}`, {
      method: init.method ?? (init.body !== undefined ? "POST" : "GET"),
      headers,
      ...(init.body !== undefined ? { body: form ? (init.body as FormData) : JSON.stringify(init.body) } : {}),
    }),
    { peerIp: "127.0.0.1" }
  );
}

/** The multipart body of POST /verify/package: bytes become file parts; a string, or each string of an array, a text part. */
export function verifyForm(parts: Record<string, Uint8Array | string | string[]>): FormData {
  const form = new FormData();
  for (const [name, value] of Object.entries(parts)) {
    if (value instanceof Uint8Array) form.append(name, new Blob([new Uint8Array(value)]), name);
    else for (const v of [value].flat()) form.append(name, v);
  }
  return form;
}

export async function initHttpSession(
  app: TestEnv["app"],
  body: Record<string, unknown> = {
    tenantName: "株式会社テスト",
    ownerDisplayName: "管理者",
    ownerEmailNormalized: "owner@example.jp",
  }
): Promise<HttpSession> {
  const res = await callApi(app, "/setup/initialize", { body: { setupToken: TEST_SETUP_TOKEN, ...body } });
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

export interface PartyInput {
  displayName: string;
  organizationName: string;
  email: string;
  chat?: ChatContact;
}

export interface FrozenContract {
  tenantId: string;
  ownerUserId: string;
  contractId: string;
  signers: Array<{ contractSignerId: string; signerIdentityId: string; inviteToken: string; stampFieldId: string }>;
}

/**
 * Initializes the tenant directly (no HTTP setup), then builds a frozen contract with one
 * company_round stamp per party (stampFieldId; field ids are unique across the DB) and an invite per party.
 */
export async function createFrozenContract(
  env: TestEnv,
  opts: { parties: PartyInput[]; ownerEmail?: string; senderChat?: ChatContact }
): Promise<FrozenContract> {
  const { tenantId, ownerUserId } = await initializeTenantAndOwner(env.deps, {
    tenantName: "株式会社テスト",
    ownerDisplayName: "管理者",
    ownerEmailNormalized: opts.ownerEmail ?? "owner@example.jp",
  });
  return addFrozenContract(env, { tenantId, ownerUserId, parties: opts.parties, ...(opts.senderChat ? { senderChat: opts.senderChat } : {}) });
}

/** Same as createFrozenContract but for a tenant that already exists. */
export async function addFrozenContract(
  env: TestEnv,
  opts: { tenantId: string; ownerUserId: string; parties: PartyInput[]; senderChat?: ChatContact; uninvited?: number[] }
): Promise<FrozenContract> {
  const { tenantId, ownerUserId } = opts;
  const { contractId } = createDraftContract(env.deps, {
    tenantId,
    createdByUserId: ownerUserId,
    actorRole: "owner",
    title: "業務委託契約",
    counterpartyName: opts.parties[0]?.organizationName ?? "相手方",
    transactionDate: "2026-12-13",
    ...(opts.senderChat ? { senderChat: opts.senderChat } : {}),
  });
  uploadContractPdf(env.deps, {
    tenantId,
    contractId,
    actorUserId: ownerUserId,
    actorRole: "owner",
    filename: "contract.pdf",
    pdfBytes: await makeSimplePdf(),
  });
  const added = opts.parties.map((p, i) =>
    addContractSigner(env.deps, {
      tenantId,
      contractId,
      sequence: i + 1,
      roleLabel: i === 0 ? "甲" : "乙",
      displayName: p.displayName,
      organizationName: p.organizationName,
      emailNormalized: p.email,
      ...(p.chat ? { chat: p.chat } : {}),
      identityAssuranceMethod: "known_contact_verified",
      identityAssuranceNote: "確認済み",
      checkedByUserId: ownerUserId,
    })
  );
  saveStampFields(env.deps, {
    tenantId,
    contractId,
    fields: added.map((a, i) => ({
      fieldId: `${contractId}-stamp-${i + 1}`,
      pageIndex: 0,
      fieldType: "company_round" as const,
      signerId: a.contractSignerId,
      // Four to a row, so that 20 parties and more fit on the page.
      xNorm: 0.1 + (i % 4) * 0.2,
      yNorm: 0.72 - Math.floor(i / 4) * 0.1,
      widthNorm: 0.12,
      heightNorm: 0.085,
      rotationDeg: 0,
      appearanceConfig: { label: `印${i + 1}`, colorHex: "#c82828" },
    })),
  });
  await prepareAndFreezeContract(env.deps, { tenantId, contractId, actorUserId: ownerUserId, actorRole: "owner" });
  return {
    tenantId,
    ownerUserId,
    contractId,
    signers: added.map((a, i) => ({
      ...a,
      inviteToken: opts.uninvited?.includes(i) ? "" : issueSignatureInvite(env.db, { contractSignerId: a.contractSignerId }).rawToken,
      stampFieldId: `${contractId}-stamp-${i + 1}`,
    })),
  };
}

/** Declares identity, registers a fresh passkey and enrolls its PRF-derived ML-DSA key. Returns the authenticator. */
export async function registerSignerPasskey(
  env: TestEnv,
  inviteToken: string,
  auth?: TestVirtualAuthenticator
): Promise<TestVirtualAuthenticator> {
  const authenticator = await registerSignerPasskeyOnly(env, inviteToken, auth);
  await enrollSignerPqKey(env.deps, inviteToken, authenticator);
  return authenticator;
}

/** Enrolls the ML-DSA key derived from the authenticator's PRF, as the signer's browser does. */
export async function enrollSignerPqKey(deps: WorkflowDeps, inviteToken: string, auth: TestVirtualAuthenticator): Promise<void> {
  const ch = await createPqEnrollChallenge(deps, inviteToken);
  const { publicKey, secretKey } = await derivePqConsentKey(auth.prf(PQ_PRF_SALT));
  await verifyPqEnroll(deps, {
    inviteToken,
    challengeId: ch.challengeId,
    webauthnResponse: await auth.authenticate(ch.options.challenge, deps.expectedOrigin, deps.rpId),
    mldsa65PublicKeyB64: Buffer.from(publicKey).toString("base64"),
    mldsa65SignatureB64: Buffer.from(signPqEnroll(secretKey, ch.options.challenge)).toString("base64"),
  });
}

/** Declares identity and registers a fresh passkey without enrolling the ML-DSA key. */
export async function registerSignerPasskeyOnly(
  env: TestEnv,
  inviteToken: string,
  auth?: TestVirtualAuthenticator
): Promise<TestVirtualAuthenticator> {
  declareSignerIdentityAndReview(env.deps, {
    inviteToken,
    declaredName: "申告 氏名",
    declaredOrganization: "申告 組織",
    declaredTitle: "担当",
  });
  const authenticator = auth ?? new TestVirtualAuthenticator();
  if (!auth) await authenticator.init();
  const reg = await createInviteSignerWebAuthnRegOptions(env.deps, inviteToken);
  await verifyInviteSignerWebAuthnReg(env.deps, {
    inviteToken,
    challengeId: reg.challengeId,
    response: await authenticator.register(reg.options.challenge, TEST_ORIGIN, TEST_RP_ID),
  });
  return authenticator;
}

/** The browser's ML-DSA-65 consent signature (base64) over the canonical intent hash, from the authenticator's PRF. */
export async function pqConsentSignatureB64(auth: TestVirtualAuthenticator, canonicalIntentHash: string): Promise<string> {
  const { secretKey } = await derivePqConsentKey(auth.prf(PQ_PRF_SALT));
  return Buffer.from(signPqConsent(secretKey, canonicalIntentHash)).toString("base64");
}

/** Creates a signing intent and confirms it with the authenticator's passkey and its PRF-derived ML-DSA key. */
export async function confirmIntentWithPasskey(
  env: TestEnv,
  inviteToken: string,
  auth: TestVirtualAuthenticator
): Promise<
  Awaited<ReturnType<typeof createSigningIntentChallenge>> & { confirmed: Awaited<ReturnType<typeof confirmSigningIntent>> }
> {
  const intent = await createSigningIntentChallenge(env.deps, { inviteToken });
  const confirmed = await confirmSigningIntent(env.deps, {
    inviteToken,
    intentId: intent.intentId,
    webauthnChallengeId: intent.webauthn!.challengeId,
    webauthnResponse: await auth.authenticate(intent.webauthn!.options.challenge, TEST_ORIGIN, TEST_RP_ID),
    mldsa65SignatureB64: await pqConsentSignatureB64(auth, intent.canonicalIntentHash),
  });
  return { ...intent, confirmed };
}

/** Logs a user in without HTTP (for tenants built with createFrozenContract). */
export function sessionFor(env: TestEnv, tenantId: string, userId: string): HttpSession {
  const issued = createSession(env.db, { userId, tenantId, authMethod: "test" });
  return { tenantId, ownerUserId: userId, cookie: `jc_session=${issued.rawToken}`, csrfToken: issued.session.csrfSecret };
}

export function addUser(env: TestEnv, tenantId: string, role: string, email: string): string {
  const id = uuidv7();
  const now = new Date().toISOString();
  env.db
    .query(
      `INSERT INTO users (id, tenant_id, email_normalized, display_name, role, status, created_at, updated_at)
       VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?6)`
    )
    .run(id, tenantId, email, role, role, now);
  return id;
}

/** A second tenant in the same DB (initializeTenantAndOwner refuses more than one). */
export function addTenant(env: TestEnv, name: string, ownerEmail: string): { tenantId: string; ownerUserId: string } {
  const tenantId = uuidv7();
  env.db.query("INSERT INTO tenants (id, name, created_at) VALUES (?1, ?2, ?3)").run(tenantId, name, new Date().toISOString());
  return { tenantId, ownerUserId: addUser(env, tenantId, "owner", ownerEmail) };
}

/** Every party registers a passkey and consents; the last consent seals the package. Returns its id. */
export async function signAllParties(env: TestEnv, fc: FrozenContract): Promise<string> {
  for (const signer of fc.signers) {
    const auth = await registerSignerPasskey(env, signer.inviteToken);
    await confirmIntentWithPasskey(env, signer.inviteToken, auth);
  }
  return sealedPackageId(env, fc.contractId);
}

/** The evidence package the last consent sealed. */
export function sealedPackageId(env: TestEnv, contractId: string): string {
  const pkg = env.db.query("SELECT id FROM evidence_packages WHERE contract_id = ?1").get(contractId) as {
    id: string;
  } | null;
  if (!pkg) throw new Error("contract did not complete");
  return pkg.id;
}

export function loadEvidenceZip(env: TestEnv, packageId: string): { zipBytes: Uint8Array; files: Record<string, Uint8Array> } {
  const row = env.db
    .query(
      `SELECT ep.package_storage_key, ep.package_wrapped_dek_json, ep.document_version, c.tenant_id
       FROM evidence_packages ep JOIN contracts c ON c.id = ep.contract_id WHERE ep.id = ?1`
    )
    .get(packageId) as {
    package_storage_key: string;
    package_wrapped_dek_json: string;
    document_version: number;
    tenant_id: string;
  };
  const zipBytes = env.deps.blobStore.getBlob(row.package_storage_key, row.package_wrapped_dek_json, {
    tenantId: row.tenant_id,
    objectId: packageId,
    version: row.document_version,
    contentType: "application/zip",
  });
  return { zipBytes, files: unzipSync(zipBytes) };
}
