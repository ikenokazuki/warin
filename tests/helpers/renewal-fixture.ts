import { evidenceRecordOf, latestFinalPdf } from "../../src/contracts/downloads.ts";
import { addMonthsClamped, runTimestampRenewalOnce } from "../../src/evidence/renewal-job.ts";
import { buildRfc3161TimeStampReq, timeStampTokenFromResponse } from "../../src/evidence/tsa.ts";
import { addFrozenContract, createFrozenContract, createTestEnv, loadEvidenceZip, signAllParties, type TestEnv } from "./app-fixture.ts";
import { createTestTsa } from "./test-tsa.ts";

const party = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

export interface RenewedContract {
  zipBytes: Uint8Array;
  /** document.pdf of the ZIP (final-PDF version 0). */
  documentPdf: Uint8Array;
  /** The evidence record and final PDF after the first renewal (one archive timestamp, version 1). */
  ers: Uint8Array;
  pdf: Uint8Array;
}

/**
 * Two one-signer contracts sealed with the test TSA at a base the test controls, both renewed once on their due date by
 * the renewal job. The revocation fetcher is a stub, so nothing leaves the process. renewAgain() runs the job a month
 * before the TSA certificate expires and returns contract a's final PDF then (version 2: two appended steps) and record.
 * stampAt(ms) is a stamp function that asks the test TSA for a token with that genTime.
 */
export async function renewedContracts(prefix: string): Promise<{
  env: TestEnv;
  tsaRootPem: string;
  tsaSignerCertDer: Uint8Array;
  /** notAfter of the TSA certificate (every token's, the ZIP's included), in ms. */
  certNotAfter: number;
  stampAt(ms: number): (imprint: Uint8Array) => Promise<Uint8Array>;
  a: RenewedContract;
  b: RenewedContract;
  renewAgain(): Promise<{ pdf: Uint8Array; ers: Uint8Array }>;
}> {
  const base = new Date(Math.floor(Date.now() / 1000) * 1000);
  let t = base.getTime();
  const now = () => new Date(t);
  const certNotAfter = addMonthsClamped(base, 15 * 12);
  const tsa = await createTestTsa({ ocspUrl: "http://ocsp.test.invalid/", notAfter: certNotAfter, genTime: now });
  const env = await createTestEnv(prefix, {
    tsa: {
      provider: tsa.provider,
      trustedRootPems: [tsa.rootPem],
      revocation: {
        fetch: async () => {
          throw new Error("REVOCATION_OFFLINE");
        },
      },
    },
  });
  env.db.query("UPDATE tsa_settings SET enabled = 1, admin_consented_at = ?1 WHERE id = 1").run(new Date().toISOString());
  const run = () => runTimestampRenewalOnce({ db: env.db, blobStore: env.deps.blobStore, tsa: env.deps.tsa, now });

  const first = await createFrozenContract(env, { parties: [party] });
  const second = await addFrozenContract(env, { tenantId: first.tenantId, ownerUserId: first.ownerUserId, parties: [{ ...party, email: "sato2@example.jp" }] });
  const sealed: Array<{ contractId: string; zipBytes: Uint8Array; documentPdf: Uint8Array }> = [];
  for (const fc of [first, second]) {
    const { zipBytes, files } = loadEvidenceZip(env, await signAllParties(env, fc));
    sealed.push({ contractId: fc.contractId, zipBytes, documentPdf: files["document.pdf"]! });
  }
  t = addMonthsClamped(base, 119).getTime();
  const renewal = await run();
  if (renewal.renewed !== 2) throw new Error(`renewal fixture: expected 2 renewals, got ${JSON.stringify(renewal)}`);
  const current = (contractId: string) => ({
    ers: evidenceRecordOf(env.db, contractId)!,
    pdf: latestFinalPdf(env.deps, contractId)!.bytes,
  });
  const [a, b] = sealed.map((s) => ({ zipBytes: s.zipBytes, documentPdf: s.documentPdf, ...current(s.contractId) }));
  return {
    env,
    tsaRootPem: tsa.rootPem,
    tsaSignerCertDer: tsa.signerCertDer,
    certNotAfter: certNotAfter.getTime(),
    stampAt: (ms) => async (imprint) => {
      t = ms;
      return timeStampTokenFromResponse(await tsa.provider.submit(buildRfc3161TimeStampReq(imprint).tsqDer));
    },
    a: a!,
    b: b!,
    renewAgain: async () => {
      t = addMonthsClamped(certNotAfter, -1).getTime();
      await run();
      return current(sealed[0]!.contractId);
    },
  };
}
