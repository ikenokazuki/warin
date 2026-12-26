import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { unzipSync, zipSync } from "fflate";
import { finalizeContractIfAllSigned } from "../../src/contracts/workflow.ts";
import { decodeStrictCbor, encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { CONFIRMATION_SUBJECT } from "../../src/email/confirmation-mail.ts";
import { confirmationNumberOf } from "../../src/email/confirmation-number.ts";
import { receiveInboundMail } from "../../src/email/inbound.ts";
import { createAdminTestRequest, recordAdminTestResult, setEmailConfirmEnabled, setReceiveDomain } from "../../src/email/store.ts";
import { loadBundledAccreditedTsaList } from "../../src/evidence/accredited-tsa.ts";
import { checkEmailConfirmation } from "../../src/evidence/email-check.ts";
import type { EvidenceManifest } from "../../src/evidence/package.ts";
import { verifyEvidencePackageOffline, type EvidenceVerificationReport } from "../../src/evidence/verifier.ts";
import { dkimTxtForTest, signMailForTest } from "../helpers/dkim-sign.ts";
import {
  callApi,
  confirmIntentWithPasskey,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  registerSignerPasskey,
  sealedPackageId,
  type FrozenContract,
  type TestEnv,
} from "../helpers/app-fixture.ts";
import { verifyAsPage } from "../helpers/page-verify.ts";
import { reportsOf } from "../helpers/verify-worker.ts";

const A = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };
const KEY_NAME = "sel._domainkey.example.jp";
const STORED_KEY = "鍵は保存されたものです。第三者の鍵の記録や、同じ鍵で署名された別のメールで確かめられます。";
const NOT_APPLICABLE = "対象外（メールの確認は使われていません）";
const V4_FIXTURE = join(import.meta.dir, "../fixtures/evidence/v4");
const encodedWord = (s: string) => `=?UTF-8?B?${Buffer.from(s, "utf8").toString("base64")}?=`;
const manifestOf = (files: Record<string, Uint8Array>) => decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
const withManifest = (files: Record<string, Uint8Array>, edit: (m: EvidenceManifest) => void) => {
  const m = manifestOf(files);
  edit(m);
  return { ...files, "evidence.cbor": encodeCanonicalCbor(m) };
};
const verify = (files: Record<string, Uint8Array>) => verifyEvidencePackageOffline({ zipBytes: zipSync(files) }, {});

interface Sealed {
  env: TestEnv;
  fc: FrozenContract;
  txt: string;
  dnsCalls: string[];
  zipBytes: Uint8Array;
  files: Record<string, Uint8Array>;
  dir: string;
}

/** A contract with one signer, A, who sent the confirmation mail DKIM-signed by example.jp (Task 8's flow). */
async function confirmedSigner(name: string): Promise<Omit<Sealed, "zipBytes" | "files"> & { token: string; auth: Awaited<ReturnType<typeof registerSignerPasskey>> }> {
  const key = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const txt = await dkimTxtForTest(key.publicKey, "ed25519-sha256");
  const dnsCalls: string[] = [];
  const env = await createTestEnv(name, {
    mail: {
      resolveTxt: async (n) => {
        dnsCalls.push(n);
        if (n !== KEY_NAME) throw new Error("ENOTFOUND");
        return [txt];
      },
      resolveMx: async () => [],
    },
  });
  const fc = await createFrozenContract(env, { parties: [A] });
  setReceiveDomain(env.db, "confirm.example.jp", new Date());
  const t = createAdminTestRequest(env.db, { tenantId: fc.tenantId, now: new Date() });
  recordAdminTestResult(env.db, t.id, { from: "x@example.jp", nameClass: "domain", dkimDomain: "example.jp", entrance: "https", receivedAt: new Date().toISOString() }, new Date());
  setEmailConfirmEnabled(env.db, true, new Date());
  const token = fc.signers[0]!.inviteToken;
  const auth = await registerSignerPasskey(env, token);
  const s = (await (await callApi(env.app, `/sign/${token}/email-confirmation/start`, { method: "POST" })).json()) as { to: string; body: string };
  const raw =
    `From: ${A.email}\r\nTo: ${s.to}\r\nSubject: ${encodedWord(CONFIRMATION_SUBJECT)}\r\n` +
    `Content-Type: text/plain; charset=utf-8\r\n\r\n${Buffer.from(s.body, "utf8").toString("latin1")}\r\n`;
  const signed = await signMailForTest(raw, { d: "example.jp", s: "sel", key: key.privateKey, alg: "ed25519-sha256" });
  const res = await receiveInboundMail(
    { db: env.db, blobStore: env.deps.blobStore, resolveTxt: async () => [txt] },
    { envelopeTo: s.to, raw: Buffer.from(signed, "latin1"), entrance: "https" }
  );
  expect(res).toMatchObject({ result: "confirmed" });
  const dir = `signer-consents/000001-${fc.signers[0]!.contractSignerId}/`;
  return { env, fc, txt, dnsCalls, dir, token, auth };
}

describe("verify email confirmation", () => {
  let p: Sealed;

  beforeAll(async () => {
    const c = await confirmedSigner("vec");
    await confirmIntentWithPasskey(c.env, c.token, c.auth);
    const { zipBytes, files } = loadEvidenceZip(c.env, sealedPackageId(c.env, c.fc.contractId));
    p = { ...c, zipBytes, files };
  });
  afterAll(() => p?.env.close());

  test("reports a stored key as indeterminate offline", async () => {
    const report = await verifyEvidencePackageOffline({ zipBytes: p.zipBytes }, { packageSha256: sha256Hex(p.zipBytes) });
    expect(report.checks.emailConfirmations).toEqual([
      {
        signerId: p.fc.signers[0]!.contractSignerId,
        sequence: 1,
        state: "confirmed",
        status: "indeterminate",
        detail: STORED_KEY,
        nameClass: "domain",
        dkimDomain: "example.jp",
        keyLookup: { name: KEY_NAME, storedPublicKey: p.txt.slice(p.txt.indexOf("p=") + 2).replace(/\s/g, "") },
      },
    ]);
    expect(report.overallStatus).toBe("valid");
  });

  test("reports a name this verifier does not know without a key lookup", async () => {
    // A mail signed by a name that is not the From domain's: this version of the verifier cannot tie the two.
    const key = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const keyRecord = new Uint8Array(Buffer.from(await dkimTxtForTest(key.publicKey, "ed25519-sha256"), "utf8"));
    const fingerprint = "ab".repeat(32);
    const raw = `From: ${A.email}\r\nSubject: ${encodedWord(CONFIRMATION_SUBJECT)}\r\n\r\nnumber ${confirmationNumberOf(fingerprint)}\r\n`;
    const mail = new Uint8Array(Buffer.from(await signMailForTest(raw, { d: "mailer.example.com", s: "sel", key: key.privateKey, alg: "ed25519-sha256" }), "latin1"));
    const c = { dkimDomain: "mailer.example.com", dkimSelector: "sel", mailSha256: sha256Hex(mail), receivedAt: "2026-12-16T00:00:00.000Z" };
    const intent = { protocol: "contract-sign-intent-v4", signer: { email: A.email }, emailConfirmation: { status: "confirmed", nameClass: "domain", ...c } };
    const entry = { status: "confirmed", name_class: "domain", dkim_domain: c.dkimDomain, dkim_selector: c.dkimSelector, mail_sha256: c.mailSha256, dkim_key_record_sha256: sha256Hex(keyRecord), received_at: c.receivedAt, email: A.email };
    const signer = { signer_id: "s1", sequence: 1, consent: { signer_key_fingerprint: fingerprint }, email_confirmation: entry } as unknown as EvidenceManifest["signers"][number];
    const dir = "signer-consents/000001-s1/";
    const files = { [dir + "intent.json"]: new Uint8Array(Buffer.from(JSON.stringify(intent))), [dir + "email-confirmation.eml"]: mail, [dir + "email-dkim-key.txt"]: keyRecord };
    expect(await checkEmailConfirmation(signer, files, true)).toEqual({
      signerId: "s1",
      sequence: 1,
      state: "confirmed",
      status: "indeterminate",
      detail: "この版の検証器が知らない、署名の名義とアドレスの組です。",
      nameClass: "unknown",
      dkimDomain: "mailer.example.com",
    });
  });

  test("marks invalid when the minimized mail is altered", async () => {
    const mail = new Uint8Array(p.files[p.dir + "email-confirmation.eml"]!);
    mail[mail.length - 3]! ^= 0x01; // the last character of the body before its CRLF
    const report = await verify({ ...p.files, [p.dir + "email-confirmation.eml"]: mail });
    expect(report.checks.emailConfirmations[0]).toMatchObject({ state: "confirmed", status: "invalid" });
    expect(report.overallStatus).toBe("invalid");
  });

  test("marks invalid when the key file is swapped", async () => {
    const other = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const keyRecord = new Uint8Array(Buffer.from(await dkimTxtForTest(other.publicKey, "ed25519-sha256"), "utf8"));
    // The manifest names the new file, so only the DKIM check can catch it.
    const files = withManifest({ ...p.files, [p.dir + "email-dkim-key.txt"]: keyRecord }, (m) => {
      const ec = m.signers[0]!.email_confirmation!;
      if (ec.status === "confirmed") ec.dkim_key_record_sha256 = sha256Hex(keyRecord);
    });
    const report = await verify(files);
    expect(report.checks.emailConfirmations[0]).toMatchObject({ status: "invalid" });
    expect(report.checks.emailConfirmations[0]!.detail).toContain("DKIM_FAILED");
    expect(report.overallStatus).toBe("invalid");
  });

  test("marks invalid when the manifest's email_confirmation is not the intent's", async () => {
    const ec = manifestOf(p.files).signers[0]!.email_confirmation!;
    const variants: unknown[] = [
      { status: "not_applicable" },
      { ...ec, dkim_domain: "other.example.jp" },
      { ...ec, dkim_key_record_sha256: "0".repeat(64) },
      null,
    ];
    for (const entry of variants) {
      const report = await verify(withManifest(p.files, (m) => Object.assign(m.signers[0]!, { email_confirmation: entry })));
      expect({ entry, consent: report.checks.signerConsents[0]!.status, email: report.checks.emailConfirmations[0]!.status }).toEqual({
        entry,
        consent: "valid",
        email: "invalid",
      });
      expect(report.overallStatus).toBe("invalid");
    }
  });

  test("marks a signer invalid when the manifest and the intent protocol disagree", async () => {
    // A v4 intent whose manifest entry is gone, and a v5 package relabelled v4: the intent is v4 in both.
    const stripped = withManifest(p.files, (m) => delete m.signers[0]!.email_confirmation);
    const relabelled = withManifest(p.files, (m) => (m.protocol_version = "jp-contract-evidence-v4"));
    for (const files of [stripped, relabelled]) {
      const report = await verify(files);
      expect(report.checks.signerConsents[0]!.status).toBe("invalid");
      expect(report.overallStatus).toBe("invalid");
    }
    // A v3 intent (v0.6.1's package as v5) given a manifest entry.
    const v4Files = unzipSync(new Uint8Array(readFileSync(join(V4_FIXTURE, "package.zip"))));
    const added = withManifest(v4Files, (m) => {
      m.protocol_version = "jp-contract-evidence-v5";
      m.signers[0]!.email_confirmation = { status: "not_applicable" };
    });
    const report = await verify(added);
    expect(report.checks.signerConsents.map((c) => c.status)).toEqual(["invalid", "valid"]);
    expect(report.checks.emailConfirmations.map((c) => c.status)).toEqual(["invalid", "indeterminate"]);
    expect(report.overallStatus).toBe("invalid");
  });

  test("server looks up DNS only when the feature is on", async () => {
    const post = async () => {
      p.dnsCalls.length = 0;
      return verifyAsPage(p.env, { zipBytes: p.zipBytes, packageSha256: sha256Hex(p.zipBytes) });
    };
    setEmailConfirmEnabled(p.env.db, false, new Date());
    const off = await post();
    expect(p.dnsCalls).toEqual([]);
    expect(off.checks.emailConfirmations[0]!.status).toBe("indeterminate");
    expect(off.checks.emailConfirmations[0]!.detail).toContain("このサーバーでは鍵を DNS で確かめていません");
    expect(off.overallStatus).toBe("valid");

    setEmailConfirmEnabled(p.env.db, true, new Date());
    const on = await post();
    expect(p.dnsCalls).toEqual([KEY_NAME]);
    expect(on.checks.emailConfirmations[0]).toMatchObject({ status: "valid", detail: "今の DNS の鍵と一致しました。" });
    expect(on.overallStatus).toBe("valid");
  });

  test("the verify page's worker reports the same", async () => {
    const settings = { trustedTsaRootPems: [], accreditedList: loadBundledAccreditedTsaList() };
    const { worker, direct } = await reportsOf({ settings, zipBytes: p.zipBytes, packageSha256: sha256Hex(p.zipBytes) });
    expect(worker).toEqual(direct);
    // The signature of the mail is checked in the browser; only the stored key could not be compared with DNS.
    expect(worker).toMatchObject({ overallStatus: "valid", checks: { emailConfirmations: [{ state: "confirmed", status: "indeterminate" }] } });
    const mail = new Uint8Array(p.files[p.dir + "email-confirmation.eml"]!);
    mail[mail.length - 3]! ^= 0x01;
    const altered = await reportsOf({ settings, zipBytes: zipSync({ ...p.files, [p.dir + "email-confirmation.eml"]: mail }) });
    expect(altered.worker).toEqual(altered.direct);
    expect(altered.worker).toMatchObject({ overallStatus: "invalid" });
  });

  test("reports every signer of a v4 package as not applicable", async () => {
    const zipBytes = new Uint8Array(readFileSync(join(V4_FIXTURE, "package.zip")));
    const trust = { trustedTsaRootPems: [readFileSync(join(V4_FIXTURE, "tsa-root.pem"), "utf8")], packageSha256: sha256Hex(zipBytes) };
    const report = await verifyEvidencePackageOffline({ zipBytes }, trust);
    expect(report.checks.emailConfirmations.map((c) => [c.state, c.status, c.detail])).toEqual([
      ["not_applicable", "indeterminate", NOT_APPLICABLE],
      ["not_applicable", "indeterminate", NOT_APPLICABLE],
    ]);
    expect(report.overallStatus).toBe("valid");
  });

  test("CLI --offline does not resolve", () => {
    const tmp = mkdtempSync(join(tmpdir(), "vec-cli-"));
    try {
      const zip = join(tmp, "evidence.zip");
      writeFileSync(zip, p.zipBytes);
      const run = (args: string[]) => spawnSync("bun", ["run", "cli/verify.ts", "--package", zip, "--offline", ...args], { cwd: process.cwd(), encoding: "utf8" });
      const json = run(["--json"]);
      expect(json.status).toBe(0);
      const check = (JSON.parse(json.stdout) as EvidenceVerificationReport).checks.emailConfirmations[0]!;
      expect(check.status).toBe("indeterminate");
      expect(check.detail).toContain("--offline");
      const text = run([]);
      expect(text.stdout).toContain(`- Email #1:     indeterminate (confirmed, example.jp, domain) ${STORED_KEY}DNS を引いていません（--offline）。`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("sealing refuses a mail that differs from its record", async () => {
    const c = await confirmedSigner("vec-mismatch");
    try {
      c.env.db.query("UPDATE email_confirmations SET minimized_sha256 = ?").run("0".repeat(64));
      const { confirmed } = await confirmIntentWithPasskey(c.env, c.token, c.auth);
      expect(confirmed.finalizeError).toBe("FINALIZE_FAILED");
      const err = await finalizeContractIfAllSigned(c.env.deps, c.fc.contractId).then(() => null, (e: unknown) => e);
      expect(String(err)).toContain("EMAIL_CONFIRMATION_MAIL_MISMATCH");
      expect(c.env.db.query("SELECT COUNT(*) AS n FROM evidence_packages").get()).toEqual({ n: 0 });
    } finally {
      c.env.close();
    }
  });
});
