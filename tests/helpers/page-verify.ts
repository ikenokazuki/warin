import type { EvidenceVerificationReport } from "../../src/evidence/verifier.ts";
import { runPageVerification, type PageVerifyInput, type PageVerifySettings, type VerifyLookup } from "../../web/src/verify/run.ts";
import { callApi, sessionFor, type TestEnv } from "./app-fixture.ts";

/** GET or POST as the env's first owner; throws on anything but 200. */
export async function asOwner(env: TestEnv, path: string, body?: object): Promise<unknown> {
  const owner = env.db.query("SELECT id, tenant_id FROM users WHERE role = 'owner' ORDER BY created_at, id LIMIT 1").get() as { id: string; tenant_id: string };
  const res = await callApi(env.app, path, { session: sessionFor(env, owner.tenant_id, owner.id), ...(body ? { body } : {}) });
  if (res.status !== 200) throw new Error(`${path}: HTTP ${res.status}`);
  return res.json();
}

/** The verify page's check, as its worker runs it: the settings and the lookups come from this env's API. */
export async function verifyAsPage(env: TestEnv, input: Omit<PageVerifyInput, "settings">): Promise<EvidenceVerificationReport> {
  const lookup: VerifyLookup = (path, body) => asOwner(env, path, body);
  return runPageVerification({ ...input, settings: (await asOwner(env, "/verify/settings")) as PageVerifySettings }, lookup);
}
