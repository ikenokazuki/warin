import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildVerifyWorker } from "../../src/build-verify-worker.ts";
import { runPageVerification, type PageVerifyInput } from "../../web/src/verify/run.ts";
import type { VerifyAnswer, VerifyRequest } from "../../web/src/verify/worker.ts";

let workerUrl: Promise<string> | undefined;

async function build(): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), "verify-worker-"));
  try {
    await buildVerifyWorker(dir);
    return URL.createObjectURL(new Blob([readFileSync(join(dir, "verify-worker.js"))], { type: "text/javascript" }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The report of the built worker, and of the same check run in this process with Node's own modules. No lookup succeeds in either. */
export async function reportsOf(input: PageVerifyInput): Promise<{ worker: unknown; direct: unknown }> {
  const worker = new Worker(await (workerUrl ??= build()));
  try {
    const answer = await new Promise<VerifyAnswer>((resolve, reject) => {
      worker.onmessage = (e: MessageEvent<VerifyAnswer>) => resolve(e.data);
      worker.onerror = (e) => reject(new Error(e.message));
      worker.postMessage({ input, csrfToken: "" } satisfies VerifyRequest);
    });
    if ("error" in answer) throw new Error(answer.error);
    const direct = await runPageVerification(input, () => Promise.reject(new Error("offline")));
    return { worker: { ...answer.report, verifiedAt: "" }, direct: { ...structuredClone(direct), verifiedAt: "" } };
  } finally {
    worker.terminate();
  }
}
