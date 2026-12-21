import { describe, expect, test } from "bun:test";
import { unzipSync } from "fflate";
import { uuidv7 } from "../../src/crypto/hashing.ts";
import {
  addFrozenContract,
  addUser,
  callApi,
  createFrozenContract,
  createTestEnv,
  initHttpSession,
  sessionFor,
  signAllParties,
  type FrozenContract,
  type HttpSession,
  type TestEnv,
} from "../helpers/app-fixture.ts";

const sato = { displayName: "佐藤 花子", organizationName: "相手方株式会社", email: "sato@example.jp" };

interface Team {
  owner: FrozenContract;
  opA: HttpSession;
  opB: HttpSession;
  contractOfA: FrozenContract;
  contractOfB: FrozenContract;
}

/** One tenant: the owner (with a contract of their own) and two operators, each assigned one frozen contract. */
async function team(env: TestEnv): Promise<Team> {
  const owner = await createFrozenContract(env, { parties: [sato] });
  const idA = addUser(env, owner.tenantId, "operator", "op-a@example.jp");
  const idB = addUser(env, owner.tenantId, "operator", "op-b@example.jp");
  return {
    owner,
    opA: sessionFor(env, owner.tenantId, idA),
    opB: sessionFor(env, owner.tenantId, idB),
    contractOfA: await addFrozenContract(env, { tenantId: owner.tenantId, ownerUserId: idA, parties: [sato] }),
    contractOfB: await addFrozenContract(env, { tenantId: owner.tenantId, ownerUserId: idB, parties: [sato] }),
  };
}

/** Status, code and message: what tells one error from another (requestId differs on every call). */
async function outcome(res: Response): Promise<{ status: number; error: string | undefined; message: string | undefined }> {
  const body = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
  return { status: res.status, error: body.error, message: body.message };
}

// A valid viewer body: without the access check, POST /viewers would add a viewer to the other operator's contract.
const call = (env: TestEnv, session: HttpSession, method: string, path: string) =>
  callApi(env.app, path, { method, session, ...(method === "POST" || method === "PATCH" ? { body: { email: "intruder@example.com" } } : {}) });

// passkeys/reset and finalize are owner/admin only: an operator gets 403 there before any contract lookup.
const contractRoutes = (id: string, signerId: string, viewerId: string): Array<[string, string]> => [
  ["GET", `/contracts/${id}`],
  ["GET", `/contracts/${id}/documents/1`],
  ["GET", `/contracts/${id}/stages`],
  ["GET", `/contracts/${id}/completion-certificate`],
  ["GET", `/contracts/${id}/completion-notice`],
  ["GET", `/contracts/${id}/evidence`],
  ["GET", `/contracts/${id}/evidence.ots`],
  ["GET", `/contracts/${id}/evidence.ers`],
  ["PATCH", `/contracts/${id}`],
  ["POST", `/contracts/${id}/documents`],
  ["POST", `/contracts/${id}/stamps`],
  ["POST", `/contracts/${id}/signers`],
  ["DELETE", `/contracts/${id}/signers/${signerId}`],
  ["POST", `/contracts/${id}/prepare`],
  ["POST", `/contracts/${id}/invites`],
  ["POST", `/contracts/${id}/invites/email-uninvited`],
  ["POST", `/contracts/${id}/mail/completion`],
  ["POST", `/contracts/${id}/cancel`],
  ["POST", `/contracts/${id}/completion-certificate/issue`],
  ["POST", `/contracts/${id}/viewers`],
  ["DELETE", `/contracts/${id}/viewers/${viewerId}`],
];

describe("contract-access", () => {
  test("hides other operators' contracts on every contract route", async () => {
    const env = await createTestEnv("contract-access-routes");
    try {
      const t = await team(env);
      const signerId = t.contractOfA.signers[0]!.contractSignerId;
      expect((await call(env, t.opA, "GET", `/contracts/${t.contractOfA.contractId}`)).status).toBe(200);
      const added = await callApi(env.app, `/contracts/${t.contractOfA.contractId}/viewers`, { session: t.opA, body: { email: "keep@example.com" } });
      expect(added.status).toBe(201);
      const viewerId = ((await added.json()) as { viewer: { id: string } }).viewer.id;

      const missing = uuidv7();
      for (const [method, path] of contractRoutes(t.contractOfA.contractId, signerId, viewerId)) {
        const got = await outcome(await call(env, t.opB, method, path));
        const ofMissing = await outcome(await call(env, t.opB, method, path.replace(t.contractOfA.contractId, missing)));
        expect({ method, path, ...got }).toEqual({ method, path, status: 404, error: "CONTRACT_NOT_FOUND", message: "Contract not found" });
        expect(got).toEqual(ofMissing);
      }
      const row = env.db.query("SELECT status, title FROM contracts WHERE id = ?1").get(t.contractOfA.contractId);
      expect(row).toEqual({ status: "READY_FOR_SIGNATURE", title: "業務委託契約" });
      expect(env.db.query("SELECT id, email_normalized FROM contract_viewers WHERE contract_id = ?1").all(t.contractOfA.contractId)).toEqual([{ id: viewerId, email_normalized: "keep@example.com" }]);
    } finally {
      env.close();
    }
  });

  test("lists, searches and exports only the operator's own contracts", async () => {
    const env = await createTestEnv("contract-access-list");
    try {
      const owner = await initHttpSession(env.app);
      const opA = sessionFor(env, owner.tenantId, addUser(env, owner.tenantId, "operator", "op-a@example.jp"));
      const opB = sessionFor(env, owner.tenantId, addUser(env, owner.tenantId, "operator", "op-b@example.jp"));
      const create = async (session: HttpSession, title: string) => {
        const res = await callApi(env.app, "/contracts", { session, body: { title, counterpartyName: "相手方株式会社", transactionDate: "2026-12-22" } });
        expect(res.status).toBe(201);
        return ((await res.json()) as { contractId: string }).contractId;
      };
      const idA = await create(opA, "甲の契約");
      const idB = await create(opB, "乙の契約");
      const ids = async (session: HttpSession, query = "") =>
        ((await (await callApi(env.app, `/contracts${query}`, { session })).json()) as { items: Array<{ id: string }>; total: number });

      expect((await ids(owner)).total).toBe(2);
      expect(await ids(opA)).toEqual({ items: [expect.objectContaining({ id: idA })], total: 1 });
      // An OR search must not widen the operator's scope.
      expect(await ids(opA, "?combinator=OR&title=%E4%B9%99&status=CANCELLED")).toEqual({ items: [], total: 0 });

      const csv = await (await callApi(env.app, "/contracts/export/csv", { session: opA })).text();
      expect(csv).toContain(idA);
      expect(csv).not.toContain(idB);

      const zip = unzipSync(new Uint8Array(await (await callApi(env.app, "/contracts/export/zip", { session: opA })).arrayBuffer()));
      const zipCsv = Buffer.from(zip["contracts.csv"]!).toString("utf8");
      expect(zipCsv).toContain(idA);
      expect(zipCsv).not.toContain(idB);
      expect((JSON.parse(Buffer.from(zip["manifest.json"]!).toString("utf8")) as { count: number }).count).toBe(1);
    } finally {
      env.close();
    }
  });

  test("lets admins and auditors read every contract and auditors act on none", async () => {
    const env = await createTestEnv("contract-access-roles");
    try {
      const t = await team(env);
      const id = t.contractOfB.contractId;
      const admin = sessionFor(env, t.owner.tenantId, addUser(env, t.owner.tenantId, "admin", "admin@example.jp"));
      const auditor = sessionFor(env, t.owner.tenantId, addUser(env, t.owner.tenantId, "auditor", "auditor@example.jp"));
      expect((await call(env, admin, "GET", `/contracts/${id}`)).status).toBe(200);
      expect((await call(env, auditor, "GET", `/contracts/${id}`)).status).toBe(200);
      expect((await call(env, auditor, "POST", `/contracts/${id}/cancel`)).status).toBe(403);
      expect((await call(env, auditor, "POST", `/contracts/${id}/signers`)).status).toBe(403);
      expect(env.db.query("SELECT status FROM contracts WHERE id = ?1").get(id)).toEqual({ status: "READY_FOR_SIGNATURE" });
    } finally {
      env.close();
    }
  });

  test("hides renewal warnings and receipts of other operators' contracts", async () => {
    const env = await createTestEnv("contract-access-receipts");
    try {
      const t = await team(env);
      const idB = t.contractOfB.contractId;
      await signAllParties(env, t.contractOfB);
      const receiptId = uuidv7();
      const now = new Date().toISOString();
      env.db
        .query(
          `INSERT INTO timestamp_receipts (id, contract_id, provider_id, provider_endpoint, commitment_version, commitment_salt,
             message_imprint_algorithm, message_imprint, request_blob, status, validation_result, created_at, updated_at)
           VALUES (?1, ?2, 'test', 'https://tsa.example.jp/tsr', 1, X'00', 'sha256', '00', X'00', 'failed', 'none', ?3, ?3)`
        )
        .run(receiptId, idB, now);

      expect((await call(env, t.opB, "GET", `/timestamps/${receiptId}/verify`)).status).toBe(200);
      const ofOther = await outcome(await call(env, t.opA, "GET", `/timestamps/${receiptId}/verify`));
      expect(ofOther).toEqual({ status: 404, error: "RECEIPT_NOT_FOUND", message: "Receipt not found" });
      expect(ofOther).toEqual(await outcome(await call(env, t.opA, "GET", `/timestamps/${uuidv7()}/verify`)));

      type Warnings = { failing: Array<{ contractId: string }>; dueWithoutTsa: Array<{ contractId: string }> };
      const warned = async (session: HttpSession) => {
        const w = (await (await call(env, session, "GET", "/timestamps/renewal-status")).json()) as Warnings;
        return [...w.failing, ...w.dueWithoutTsa].map((x) => x.contractId);
      };
      expect(await warned(t.opB)).toEqual([idB]);
      expect(await warned(sessionFor(env, t.owner.tenantId, t.owner.ownerUserId))).toContain(idB);
      expect(await warned(t.opA)).toEqual([]);
    } finally {
      env.close();
    }
  });

  test("keeps the audit log away from operators", async () => {
    const env = await createTestEnv("contract-access-audit");
    try {
      const owner = await initHttpSession(env.app);
      const operator = sessionFor(env, owner.tenantId, addUser(env, owner.tenantId, "operator", "op@example.jp"));
      const auditor = sessionFor(env, owner.tenantId, addUser(env, owner.tenantId, "auditor", "auditor@example.jp"));
      expect((await callApi(env.app, "/audit/events", { session: operator })).status).toBe(403);
      expect((await callApi(env.app, "/audit/events", { session: auditor })).status).toBe(200);
    } finally {
      env.close();
    }
  });

  test("refuses superseding another operator's contract", async () => {
    const env = await createTestEnv("contract-access-supersede");
    try {
      const t = await team(env);
      // Signed, so that nothing but the assignee rule stands in the way of superseding it.
      await signAllParties(env, t.contractOfB);
      const res = await callApi(env.app, "/contracts", {
        session: t.opA,
        body: { title: "訂正", counterpartyName: "相手方株式会社", transactionDate: "2026-12-22", supersedesContractId: t.contractOfB.contractId },
      });
      expect(await outcome(res)).toEqual({ status: 404, error: "CONTRACT_NOT_FOUND", message: "Contract not found" });
      expect(env.db.query("SELECT status FROM contracts WHERE id = ?1").get(t.contractOfB.contractId)).toEqual({ status: "SIGNED" });
      expect(env.db.query("SELECT COUNT(*) AS n FROM contracts WHERE title = '訂正'").get()).toEqual({ n: 0 });
    } finally {
      env.close();
    }
  });
});
