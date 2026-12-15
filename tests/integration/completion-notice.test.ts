import { describe, expect, test } from "bun:test";
import { getDocument } from "pdfjs-dist/legacy/build/pdf.mjs";
import { formatJapanTime } from "../../src/contracts/messages.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { signerKeyFingerprint } from "../../src/crypto/pqc/mldsa.ts";
import {
  callApi,
  createFrozenContract,
  createTestEnv,
  loadEvidenceZip,
  sessionFor,
  signAllParties,
} from "../helpers/app-fixture.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

describe("Completion notice and invite message endpoints", () => {
  test("invite response includes the invite message", async () => {
    const env = await createTestEnv("invite-message");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      const res = await callApi(env.app, `/contracts/${fc.contractId}/invites`, {
        session,
        body: { contractSignerId: fc.signers[0]!.contractSignerId },
      });
      expect(res.status).toBe(201);
      const body = (await res.json()) as { signUrl: string; expiresAt: string; inviteMessage: string };
      expect(body.inviteMessage).toContain(body.signUrl);
      expect(body.inviteMessage).toContain(formatJapanTime(body.expiresAt));
      expect(body.inviteMessage).toContain("sato@example.jp");
      expect(body.inviteMessage).toContain("owner@example.jp");
    } finally {
      env.close();
    }
  });

  test("completion notice endpoint", async () => {
    const env = await createTestEnv("completion-notice");
    try {
      const fc = await createFrozenContract(env, { parties: [sato] });
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      const before = await callApi(env.app, `/contracts/${fc.contractId}/completion-notice`, { session });
      expect(before.status).toBe(409);
      expect(((await before.json()) as { error: string }).error).toBe("CONTRACT_NOT_COMPLETED");

      const pkgId = await signAllParties(env, fc);
      const res = await callApi(env.app, `/contracts/${fc.contractId}/completion-notice`, { session });
      expect(res.status).toBe(200);
      const { message } = (await res.json()) as { message: string };

      const zipRes = await callApi(env.app, `/contracts/${fc.contractId}/evidence`, { session });
      const zipSha = sha256Hex(new Uint8Array(await zipRes.arrayBuffer()));
      expect(message).toContain(zipSha);

      const { files } = loadEvidenceZip(env, pkgId);
      const dir = `signer-consents/000001-${fc.signers[0]!.contractSignerId}/`;
      const fingerprint = signerKeyFingerprint(
        files[dir + "webauthn-credential-public-key.cose"]!,
        files[dir + "mldsa65-public-key.bin"]!
      );
      expect(message).toContain(fingerprint);
      const cert = JSON.parse(Buffer.from(files["completion-certificate.json"]!).toString("utf8")) as {
        parties: Array<{ signerKeyFingerprint: string }>;
      };
      expect(cert.parties[0]!.signerKeyFingerprint).toBe(fingerprint);
    } finally {
      env.close();
    }
  });

  test("the certificate shows each signer's consent time", async () => {
    const env = await createTestEnv("cert-consent-time");
    try {
      const fc = await createFrozenContract(env, { parties: [sato, { ...sato, displayName: "鈴木 一郎", email: "suzuki@example.jp" }] });
      const session = sessionFor(env, fc.tenantId, fc.ownerUserId);
      const pkgId = await signAllParties(env, fc);
      const { files } = loadEvidenceZip(env, pkgId);
      const cert = JSON.parse(Buffer.from(files["completion-certificate.json"]!).toString("utf8")) as {
        schemaVersion: number;
        parties: Array<{ signerId: string; agreedServerRecordedAt: string }>;
      };
      expect(cert.schemaVersion).toBe(2);
      expect(cert.parties).toHaveLength(2);

      const pdf = await getDocument({ data: new Uint8Array(files["completion-certificate.pdf"]!), useSystemFonts: true }).promise;
      let pdfText = "";
      for (let i = 1; i <= pdf.numPages; i++) {
        pdfText += (await (await pdf.getPage(i)).getTextContent()).items.map((it) => ("str" in it ? it.str : "")).join("");
      }
      const noticeRes = await callApi(env.app, `/contracts/${fc.contractId}/completion-notice`, { session });
      const { message } = (await noticeRes.json()) as { message: string };

      for (const p of cert.parties) {
        const intent = env.db
          .query(
            "SELECT confirmed_at FROM signature_intents WHERE contract_signer_id = ?1 AND consumed_at IS NOT NULL ORDER BY consumed_at DESC LIMIT 1"
          )
          .get(p.signerId) as { confirmed_at: string };
        expect(p.agreedServerRecordedAt).toBe(intent.confirmed_at);
        expect(pdfText).toContain(intent.confirmed_at);
        expect(message).toContain(formatJapanTime(intent.confirmed_at));
      }
    } finally {
      env.close();
    }
  });
});
