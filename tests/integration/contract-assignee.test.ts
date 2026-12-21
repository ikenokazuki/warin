import { describe, expect, test } from "bun:test";
import type { OutgoingMail } from "../../src/mail/sender.ts";
import { addFrozenContract, addTenant, addUser, callApi, createFrozenContract, createTestEnv, enableMailForTest, sessionFor, signAllParties } from "../helpers/app-fixture.ts";

const PARTY = { displayName: "相手 一郎", organizationName: "相手株式会社", email: "one@example.com" };

async function setup() {
  const sent: OutgoingMail[] = [];
  const env = await createTestEnv("contract-assignee", { mailSender: async (m) => (sent.push(m), { ok: true, messageId: "<m@example.jp>" }) });
  enableMailForTest(env);
  const fc = await createFrozenContract(env, { parties: [PARTY] });
  const owner = sessionFor(env, fc.tenantId, fc.ownerUserId);
  const mk = (role: string, email: string, name = role) => {
    const id = addUser(env, fc.tenantId, role, email);
    env.db.query("UPDATE users SET display_name = ?1 WHERE id = ?2").run(name, id);
    return id;
  };
  const put = (session: typeof owner, contractId: string, userId: string) => callApi(env.app, `/contracts/${contractId}/assignee`, { method: "PUT", session, body: { userId } });
  const list = async (session: typeof owner) => ((await (await callApi(env.app, "/contracts", { session })).json()) as { items: Array<{ id: string; assignee: { id: string } }> }).items;
  return { env, fc, owner, mk, put, list, sent };
}

describe("contract-assignee", () => {
  test("shows the assignee on the list and the detail", async () => {
    const { env, fc, owner, list } = await setup();
    try {
      const expected = { id: fc.ownerUserId, displayName: "管理者", email: "owner@example.jp", status: "active" };
      expect((await list(owner))[0]!.assignee).toEqual(expected);
      const d = (await (await callApi(env.app, `/contracts/${fc.contractId}`, { session: owner })).json()) as { contract: { assignee: unknown } };
      expect(d.contract.assignee).toEqual(expected);
    } finally {
      env.close();
    }
  });

  test("lets an admin move a contract to another operator, even after signing", async () => {
    const { env, fc, mk, put, list } = await setup();
    try {
      const adminId = mk("admin", "admin@example.jp");
      const a = mk("operator", "a@example.jp");
      const b = mk("operator", "b@example.jp");
      const admin = sessionFor(env, fc.tenantId, adminId);
      const c = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: a, parties: [PARTY] });
      await signAllParties(env, c);
      const res = await put(admin, c.contractId, b);
      expect(res.status).toBe(200);
      expect(((await res.json()) as { assignee: { id: string } }).assignee.id).toBe(b);
      const ev = env.db.query("SELECT actor_id, object_type, object_id FROM audit_events WHERE event_type = 'CONTRACT_ASSIGNEE_CHANGED'").all();
      expect(ev).toEqual([{ actor_id: adminId, object_type: "contract", object_id: c.contractId }]);
      expect((await list(sessionFor(env, fc.tenantId, b))).map((x) => x.id)).toEqual([c.contractId]);
      expect(await list(sessionFor(env, fc.tenantId, a))).toEqual([]);
      // Same assignee again: nothing changes, nothing is audited.
      expect((await put(admin, c.contractId, b)).status).toBe(200);
      expect(env.db.query("SELECT COUNT(*) AS n FROM audit_events WHERE event_type = 'CONTRACT_ASSIGNEE_CHANGED'").get()).toEqual({ n: 1 });
    } finally {
      env.close();
    }
  });

  test("refuses moving a contract to an auditor, a disabled user or a user of another tenant", async () => {
    const { env, fc, owner, mk, put } = await setup();
    try {
      const auditor = mk("auditor", "aud@example.jp");
      const off = mk("operator", "off@example.jp");
      env.db.query("UPDATE users SET status = 'disabled' WHERE id = ?1").run(off);
      const other = addTenant(env, "別の組織", "other@example.jp").ownerUserId;
      for (const id of [auditor, off, other, "no-such-user"]) {
        const res = await put(owner, fc.contractId, id);
        expect({ id, status: res.status, error: ((await res.json()) as { error: string }).error }).toEqual({ id, status: 400, error: "INVALID_ASSIGNEE" });
      }
      expect(env.db.query("SELECT assignee_user_id AS a FROM contracts WHERE id = ?1").get(fc.contractId)).toEqual({ a: fc.ownerUserId });
    } finally {
      env.close();
    }
  });

  test("refuses an operator moving a contract", async () => {
    const { env, fc, mk, put } = await setup();
    try {
      const a = mk("operator", "a@example.jp");
      const b = mk("operator", "b@example.jp");
      const c = await addFrozenContract(env, { tenantId: fc.tenantId, ownerUserId: a, parties: [PARTY] });
      const res = await put(sessionFor(env, fc.tenantId, a), c.contractId, b);
      expect(res.status).toBe(403);
    } finally {
      env.close();
    }
  });

  test("uses the current assignee as the invite sender and reply-to", async () => {
    const { env, fc, owner, mk, put, sent } = await setup();
    try {
      const b = mk("operator", "b@example.jp", "担当 次郎");
      expect((await put(owner, fc.contractId, b)).status).toBe(200);
      const res = await callApi(env.app, `/contracts/${fc.contractId}/invites`, { session: owner, body: { contractSignerId: fc.signers[0]!.contractSignerId, deliveryChannel: "email" } });
      expect(res.status).toBe(201);
      expect(sent[0]!.replyTo).toBe("b@example.jp");
      expect(sent[0]!.text).toContain("担当 次郎");
      expect(sent[0]!.text).toContain("b@example.jp");
      expect(sent[0]!.text).not.toContain("owner@example.jp");
    } finally {
      env.close();
    }
  });

  test("drops a disabled assignee from the sender, reply-to and completion recipients", async () => {
    const { env, fc, owner, mk, put, sent } = await setup();
    try {
      const b = mk("operator", "b@example.jp", "担当 次郎");
      await put(owner, fc.contractId, b);
      env.db.query("UPDATE users SET status = 'disabled' WHERE id = ?1").run(b);
      const res = await callApi(env.app, `/contracts/${fc.contractId}/invites`, { session: owner, body: { contractSignerId: fc.signers[0]!.contractSignerId, deliveryChannel: "email" } });
      expect(res.status).toBe(201);
      expect(sent[0]!.replyTo ?? null).toBeNull();
      expect(sent[0]!.text).toContain("■ 発行者: 株式会社テスト\n");
      expect(sent[0]!.text).not.toContain("担当 次郎");
      expect(sent[0]!.text).not.toContain("b@example.jp");
      // Mailing the invite replaced the fixture's token with the one in the mail.
      const mailed = sent[0]!.text.match(/\/sign\/([A-Za-z0-9_-]{43})/)![1]!;
      await signAllParties(env, { ...fc, signers: [{ ...fc.signers[0]!, inviteToken: mailed }] });
      await env.mailNotifier.idle();
      const done = sent.filter((m) => m.subject.startsWith("【締結完了のお知らせ】"));
      expect(done.map((m) => m.to)).toEqual(["one@example.com"]);
      expect(done[0]!.replyTo ?? null).toBeNull();
    } finally {
      env.close();
    }
  });

  test("sends the completion mail to the assignee instead of the creator", async () => {
    const { env, fc, owner, mk, put, sent } = await setup();
    try {
      const b = mk("operator", "b@example.jp");
      await put(owner, fc.contractId, b);
      await signAllParties(env, fc);
      await env.mailNotifier.idle();
      const done = sent.filter((m) => m.subject.startsWith("【締結完了のお知らせ】"));
      expect(done.map((m) => m.to).sort()).toEqual(["b@example.jp", "one@example.com"]);
      expect(done.every((m) => m.replyTo === "b@example.jp")).toBe(true);
    } finally {
      env.close();
    }
  });
});
