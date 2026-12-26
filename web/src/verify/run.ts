import { sha256Hex } from "../../../src/crypto/hashing.ts";
import type { AccreditedTsaList } from "../../../src/evidence/accredited-tsa.ts";
import { bitcoinHeightsForLookup } from "../../../src/evidence/bitcoin/anchor-check.ts";
import { applyDkimKeyAnswers, dkimKeyLookupsOf, markDkimKeysNotChecked, type DkimKeyAnswer } from "../../../src/evidence/email-check.ts";
import {
  buildFatalReport,
  CLI_POINTER,
  verifyEvidencePackageOffline,
  type BitcoinVerifyInput,
  type EvidenceVerificationReport,
} from "../../../src/evidence/verifier.ts";

/** GET /verify/settings: what the verifier cannot read by itself in a browser. */
export interface PageVerifySettings {
  /** The bundled TSA roots and every custom root ever registered. */
  trustedTsaRootPems: string[];
  accreditedList: AccreditedTsaList;
}

export interface PageVerifyInput {
  settings: PageVerifySettings;
  zipBytes: Uint8Array;
  packageSha256?: string;
  trustedSignerKeyFingerprints?: string[];
  otsProof?: Uint8Array;
  /** Fetch the block headers for the .ots (through the server; only block heights are sent). */
  bitcoinLookup?: boolean;
  evidenceRecord?: Uint8Array;
  pdf?: Uint8Array;
}

/** Asks the server what a browser cannot ask: explorers and DNS. The body names block heights or DNS names, nothing else. */
export type VerifyLookup = (path: "/verify/bitcoin-headers" | "/verify/dkim-keys", body: { heights: number[] } | { names: string[] }) => Promise<unknown>;

// What engines say when memory runs out. The verifier turns errors on a crafted package into "invalid"; these are not one.
const OUT_OF_MEMORY = /allocation failed|allocation size overflow|out of memory/i;

const unchecked = (reason: string) => buildFatalReport(new Date().toISOString(), `${reason}; ${CLI_POINTER}`, "indeterminate");
const outOfMemory = () => unchecked("VERIFY_RESOURCE_LIMIT: this browser ran out of memory while verifying the package");

const ranOutOfMemory = (report: EvidenceVerificationReport) =>
  Object.values(report.checks)
    .flat()
    .some((c) => c.status === "invalid" && OUT_OF_MEMORY.test(c.detail));

/** Passkeys and DKIM keys may be Ed25519; without it in WebCrypto a genuine signature would look invalid. */
async function hasEd25519(): Promise<boolean> {
  try {
    await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}

/** The verify page's whole check. The files stay here; only `lookup` talks to the server. */
export async function runPageVerification(
  input: PageVerifyInput,
  lookup: VerifyLookup,
  verify: typeof verifyEvidencePackageOffline = verifyEvidencePackageOffline
): Promise<EvidenceVerificationReport> {
  if (!(await hasEd25519())) return unchecked("VERIFY_BROWSER_UNSUPPORTED: this browser's WebCrypto has no Ed25519");

  const bitcoin: BitcoinVerifyInput = {};
  if (input.otsProof) {
    bitcoin.otsProof = input.otsProof;
    const heights = input.bitcoinLookup ? bitcoinHeightsForLookup(input.otsProof, sha256Hex(input.zipBytes), 3) : [];
    if (heights.length > 0) {
      const answer = (await lookup("/verify/bitcoin-headers", { heights }).catch(() => ({ notes: ["BITCOIN_LOOKUP_FAILED"] }))) as Pick<BitcoinVerifyInput, "headerAnswers" | "notes">;
      Object.assign(bitcoin, answer);
    }
  }

  let report: EvidenceVerificationReport;
  try {
    report = await verify(
      { zipBytes: input.zipBytes },
      {
        ...input.settings,
        ...(input.packageSha256 ? { packageSha256: input.packageSha256 } : {}),
        ...(input.trustedSignerKeyFingerprints?.length ? { trustedSignerKeyFingerprints: input.trustedSignerKeyFingerprints } : {}),
      },
      bitcoin,
      { ...(input.evidenceRecord ? { evidenceRecord: input.evidenceRecord } : {}), ...(input.pdf ? { pdf: input.pdf } : {}) },
      { capInflatedSize: true } // the ZIP may be someone else's
    );
  } catch (err) {
    if (err instanceof Error && OUT_OF_MEMORY.test(err.message)) return outOfMemory();
    throw err;
  }
  if (ranOutOfMemory(report)) return outOfMemory();

  const names = dkimKeyLookupsOf(report);
  if (names.length === 0) return report;
  try {
    const { answers } = (await lookup("/verify/dkim-keys", { names })) as { answers: DkimKeyAnswer[] | null };
    return answers
      ? applyDkimKeyAnswers(report, answers)
      : markDkimKeysNotChecked(report, "このサーバーでは鍵を DNS で確かめていません。コマンドの検証器で確かめてください。");
  } catch {
    return markDkimKeysNotChecked(report, "鍵を DNS で確かめられませんでした。時間をおいてもう一度検証するか、コマンドの検証器で確かめてください。");
  }
}
