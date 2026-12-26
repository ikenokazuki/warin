import type { EvidenceVerificationReport } from "../../../src/evidence/verifier.ts";
import type { PageVerifyInput } from "../verify/run.ts";
import type { VerifyAnswer, VerifyRequest } from "../verify/worker.ts";
import { getCsrfToken } from "./api.ts";

// A genuine package takes about a second, with a 20 MB PDF about five; a crafted one must not run for ever.
const TIME_LIMIT_MS = 60_000;

/** Verifies the package in a worker of this browser. The files are not sent anywhere. */
export async function verifyPackage(input: PageVerifyInput): Promise<EvidenceVerificationReport> {
  const worker = new Worker("/assets/verify-worker.js", { type: "module" });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const answer = await new Promise<VerifyAnswer>((resolve, reject) => {
      const giveUp = (why: string) => reject(new Error(`判定不能: ${why}この画面では確かめていません。コマンドの検証器（cli/verify.ts）で確かめてください。`));
      timer = setTimeout(() => giveUp("確かめるのに 1 分より長くかかるため、"), TIME_LIMIT_MS);
      worker.onerror = () => giveUp("検証のプログラムを読み込めなかったか、途中で止まったため（メモリの不足など）、");
      worker.onmessage = (e: MessageEvent<VerifyAnswer>) => resolve(e.data);
      worker.postMessage({ input, csrfToken: getCsrfToken() } satisfies VerifyRequest);
    });
    if ("error" in answer) throw new Error(answer.error);
    return answer.report;
  } finally {
    clearTimeout(timer);
    worker.terminate();
  }
}
