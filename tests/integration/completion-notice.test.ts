import { describe, expect, test } from "bun:test";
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
});
