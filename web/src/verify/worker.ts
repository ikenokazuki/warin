import "./node-platform.ts";
import { apiFetch, setCsrfToken } from "../lib/api.ts";
import { runPageVerification, type PageVerifyInput } from "./run.ts";

export interface VerifyRequest {
  input: PageVerifyInput;
  csrfToken: string;
}
export type VerifyAnswer = { report: Awaited<ReturnType<typeof runPageVerification>> } | { error: string };

self.onmessage = async (e: MessageEvent<VerifyRequest>) => {
  setCsrfToken(e.data.csrfToken);
  let answer: VerifyAnswer;
  try {
    answer = { report: await runPageVerification(e.data.input, (path, body) => apiFetch(path, { method: "POST", body: JSON.stringify(body) })) };
  } catch (err) {
    answer = { error: err instanceof Error ? err.message : String(err) };
  }
  (self as unknown as Worker).postMessage(answer);
};
