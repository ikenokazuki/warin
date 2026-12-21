import { describe, expect, test } from "bun:test";
import type { OutgoingMail, SendOutcome } from "../../src/mail/sender.ts";
import { addFrozenContract, addUser, callApi, confirmIntentWithPasskey, registerSignerPasskey, createFrozenContract, createTestEnv, enableMailForTest, loadEvidenceZip, sessionFor, signAllParties } from "../helpers/app-fixture.ts";

const PARTIES = [
  { displayName: "相手 一郎", organizationName: "相手株式会社", email: "one@example.com" },
  { displayName: "相手 二郎", organizationName: "相手株式会社", email: "two@example.com" },
];
const OK: SendOutcome = { ok: true, messageId: "<m@example.jp>" };
const FAIL: SendOutcome = { ok: false, command: "RCPT TO", response: "550 no", retryable: false };
const V = "viewer@example.com";

async function setup(opts: { attachments?: boolean; mail?: boolean; failFor?: Set<string> } = {}) {
  const sent: OutgoingMail[] = [];
  const failFor = opts.failFor ?? new Set<string>();
  const env = await createTestEnv("contract-viewers", { mailSender: async (m) => (sent.push(m), failFor.has(m.to) ? FAIL : OK) });
  if (opts.mail !== false) enableMailForTest(env, { attachments: opts.attachments ?? false });
  const fc = await createFrozenContract(env, { parties: PARTIES });
  const owner = sessionFor(env, fc.tenantId, fc.ownerUserId);
  const add = (email = V, displayName?: string, id = fc.contractId) => callApi(env.app, `/contracts/${id}/viewers`, { session: owner, body: { email, ...(displayName ? { displayName } : {}) } });
  const code = async (res: Response) => ((await res.json()) as { error: string }).error;
  const to = (m: OutgoingMail[], addr = V) => m.filter((x) => x.to === addr);
  return { env, fc, owner, add, code, sent, failFor, to };
}
const detail = async (s: Awaited<ReturnType<typeof setup>>) =>
  (await (await callApi(s.env.app, `/contracts/${s.fc.contractId}`, { session: s.owner })).json()) as { viewers: Array<{ id: string; email: string; lastMail: { status: string } | null }> };

describe("contract-viewers", () => {
  test("adds and removes viewers before signing and records both", async () => {
    const s = await setup();
    try {
      const res = await s.add(V.toUpperCase(), "写し 太郎");
      expect(res.status).toBe(201);
      const { viewer } = (await res.json()) as { viewer: { id: string; email: string; displayName: string } };
      expect(viewer).toMatchObject({ email: V, displayName: "写し 太郎" });
      expect((await detail(s)).viewers.map((v) => v.email)).toEqual([V]);
      const del = await callApi(s.env.app, `/contracts/${s.fc.contractId}/viewers/${viewer.id}`, { method: "DELETE", session: s.owner });
      expect(del.status).toBe(204);
      expect((await detail(s)).viewers).toEqual([]);
      const st = (await (await callApi(s.env.app, `/contracts/${s.fc.contractId}/stages`, { session: s.owner })).json()) as { events: Array<{ event_type: string }> };
      expect(st.events.map((e) => e.event_type).filter((t) => t.startsWith("CONTRACT_VIEWER"))).toEqual(["CONTRACT_VIEWER_ADDED", "CONTRACT_VIEWER_REMOVED"]);
    } finally {
      s.env.close();
    }
  });

  test("refuses a viewer once the contract is signed", async () => {
    const s = await setup();
    try {
      const id = ((await (await s.add()).json()) as { viewer: { id: string } }).viewer.id;
      await signAllParties(s.env, s.fc);
      const res = await s.add("late@example.com");
      expect({ status: res.status, ...((await res.json()) as object) }).toMatchObject({ status: 409, error: "VIEWER_LOCKED", message: "締結・取り消し・差し替えのあとは、受取人を変えられません。" });
      const del = await callApi(s.env.app, `/contracts/${s.fc.contractId}/viewers/${id}`, { method: "DELETE", session: s.owner });
      expect({ status: del.status, error: await s.code(del) }).toEqual({ status: 409, error: "VIEWER_LOCKED" });
      for (const st of ["CANCELLED", "SUPERSEDED"]) {
        s.env.db.query("UPDATE contracts SET status = ?1 WHERE id = ?2").run(st, s.fc.contractId);
        expect(await s.code(await s.add("late@example.com"))).toBe("VIEWER_LOCKED");
      }
    } finally {
      s.env.close();
    }
  });

  test("refuses an eleventh viewer, a signer's address and the assignee's address", async () => {
    const s = await setup();
    try {
      for (let i = 0; i < 10; i++) expect((await s.add(`v${i}@example.com`)).status).toBe(201);
      expect(await s.code(await s.add("v10@example.com"))).toBe("VIEWER_LIMIT");
      expect(await s.code(await s.add("v1@example.com"))).toBe("VIEWER_LIMIT");
    } finally {
      s.env.close();
    }
    const t = await setup();
    try {
      for (const email of ["ONE@example.com", "owner@example.jp"]) {
        const res = await t.add(email);
        expect({ status: res.status, error: await t.code(res) }).toEqual({ status: 409, error: "VIEWER_CONFLICT" });
      }
      expect((await t.add()).status).toBe(201);
      expect(await t.code(await t.add())).toBe("VIEWER_CONFLICT");
      // The same address as a viewer cannot be added as a signer.
      const res = await callApi(t.env.app, `/contracts/${t.fc.contractId}/signers`, {
        session: t.owner,
        body: { sequence: 3, displayName: "三郎", emailNormalized: V, identityAssuranceMethod: "known_contact_verified" },
      });
      expect({ status: res.status, error: await t.code(res) }).toEqual({ status: 409, error: "VIEWER_CONFLICT" });
    } finally {
      t.env.close();
    }
  });

  test("never mails a viewer before completion", async () => {
    const s = await setup();
    try {
      const three = [...PARTIES, { displayName: "相手 三郎", organizationName: "相手株式会社", email: "three@example.com" }];
      const mk = async () => {
        const fc = await addFrozenContract(s.env, { tenantId: s.fc.tenantId, ownerUserId: s.fc.ownerUserId, parties: three, uninvited: [1, 2] });
        expect((await s.add(V, undefined, fc.contractId)).status).toBe(201);
        return fc;
      };
      // The automatic invites after the first consent.
      const auto = await mk();
      await confirmIntentWithPasskey(s.env, auto.signers[0]!.inviteToken, await registerSignerPasskey(s.env, auto.signers[0]!.inviteToken));
      await s.env.mailNotifier.idle();
      expect(s.sent.map((m) => m.to)).toEqual(["two@example.com", "three@example.com"]);
      // The issuer's manual send.
      const manual = await mk();
      const res = await callApi(s.env.app, `/contracts/${manual.contractId}/invites/email-uninvited`, { method: "POST", session: s.owner });
      expect(res.status).toBe(201);
      await s.env.mailNotifier.idle();
      expect(s.sent).toHaveLength(4);
      expect(s.sent.every((m) => m.subject.startsWith("【署名のお願い】"))).toBe(true);
      expect(s.to(s.sent)).toHaveLength(0);
    } finally {
      s.env.close();
    }
  });

  test("mails viewers the completion notice with attachments when attachments are on", async () => {
    const s = await setup({ attachments: true });
    try {
      await s.add();
      await signAllParties(s.env, s.fc);
      await s.env.mailNotifier.idle();
      const mine = s.to(s.sent);
      expect(mine.map((m) => m.subject.slice(0, 5)).sort()).toEqual(["【締結完了", "【証拠パッ"]);
      for (const m of mine) expect(m.text).not.toContain("/signer");
      // Spec 5.9: the notice says who put this person on the contract, also when the documents are attached.
      expect(mine.find((m) => m.subject.startsWith("【締結完了"))!.text).toContain("株式会社テスト の 管理者 さんが、あなたをこの契約の受取人に登録しました。");
      const party = s.to(s.sent, "one@example.com");
      for (const kind of ["【締結完了のお知らせ】", "【証拠パッケージ】"]) {
        const a = mine.find((m) => m.subject.startsWith(kind))!;
        const b = party.find((m) => m.subject.startsWith(kind))!;
        expect(a.attachments.map((x) => [x.filename, x.bytes.length])).toEqual(b.attachments.map((x) => [x.filename, x.bytes.length]));
        expect(a.attachments.length).toBeGreaterThan(0);
      }
      expect(party.find((m) => m.subject.startsWith("【締結完了"))!.text).toContain("/signer");
    } finally {
      s.env.close();
    }
  });

  test("tells viewers to ask the assignee when attachments are off", async () => {
    const s = await setup();
    try {
      await s.add();
      await signAllParties(s.env, s.fc);
      await s.env.mailNotifier.idle();
      const m = s.to(s.sent);
      expect(m).toHaveLength(1);
      expect(m[0]!.attachments).toHaveLength(0);
      expect(m[0]!.text).toContain("担当者（管理者・owner@example.jp）にお問い合わせください。");
      expect(m[0]!.text).not.toContain("/signer");
      expect(m[0]!.replyTo).toBe("owner@example.jp");
    } finally {
      s.env.close();
    }
  });

  test("resends the completion mail to a viewer whose send failed", async () => {
    const s = await setup({ failFor: new Set([V]) });
    try {
      await s.add();
      await signAllParties(s.env, s.fc);
      await s.env.mailNotifier.idle();
      expect((await detail(s)).viewers[0]!.lastMail?.status).toBe("failed");
      s.failFor.clear();
      s.sent.length = 0;
      s.env.db.query("UPDATE mail_deliveries SET created_at = '2020-01-01T00:00:00.000Z'").run();
      const res = await callApi(s.env.app, `/contracts/${s.fc.contractId}/mail/completion`, { method: "POST", session: s.owner, body: {} });
      expect(res.status).toBe(200);
      expect(s.sent.map((m) => m.to)).toEqual([V]);
      expect((await detail(s)).viewers[0]!.lastMail?.status).toBe("sent");
    } finally {
      s.env.close();
    }
  });

  test("keeps viewers out of the signing intent, the certificate and the manifest", async () => {
    const s = await setup();
    try {
      await s.add();
      const pkg = await signAllParties(s.env, s.fc);
      const { files } = loadEvidenceZip(s.env, pkg);
      const needle = Buffer.from(V);
      for (const [name, bytes] of Object.entries(files)) {
        if (name === "audit-events.jsonl") continue;
        expect({ name, found: Buffer.from(bytes).includes(needle) }).toEqual({ name, found: false });
      }
      const cert = await callApi(s.env.app, `/contracts/${s.fc.contractId}/completion-certificate`, { session: s.owner });
      expect(Buffer.from(await cert.arrayBuffer()).includes(needle)).toBe(false);
      const audit = Buffer.from(files["audit-events.jsonl"]!).toString("utf8");
      expect(audit).toContain("CONTRACT_VIEWER_ADDED");
    } finally {
      s.env.close();
    }
  });

  test("gives the viewer copy text while sending is off", async () => {
    const s = await setup({ mail: false });
    try {
      await signAllParties(s.env, s.fc);
      const none = (await (await callApi(s.env.app, `/contracts/${s.fc.contractId}/completion-notice`, { session: s.owner })).json()) as { viewerText: string | null; viewerRecipients: string[] };
      expect(none).toMatchObject({ viewerText: null, viewerRecipients: [] });
    } finally {
      s.env.close();
    }
    const t = await setup({ mail: false });
    try {
      await t.add();
      await signAllParties(t.env, t.fc);
      const r = (await (await callApi(t.env.app, `/contracts/${t.fc.contractId}/completion-notice`, { session: t.owner })).json()) as { message: string; viewerText: string; viewerRecipients: string[] };
      expect(r.viewerRecipients).toEqual([V]);
      expect(r.viewerText).not.toContain("/signer");
      expect(r.message).toContain("/signer");
    } finally {
      t.env.close();
    }
  });

  test("copies viewers, after the creation record, and the active non-auditor assignee to a superseding contract", async () => {
    const s = await setup();
    try {
      const op = addUser(s.env, s.fc.tenantId, "operator", "op@example.jp");
      s.env.db.query("UPDATE contracts SET assignee_user_id = ?1 WHERE id = ?2").run(op, s.fc.contractId);
      await s.add();
      await signAllParties(s.env, s.fc);
      const body = (id: string | null) => ({ title: "訂正", counterpartyName: "相手", transactionDate: "2026-12-14", supersedesContractId: id });
      const make = async () => {
        const res = await callApi(s.env.app, "/contracts", { session: s.owner, body: body(s.fc.contractId) });
        expect(res.status).toBe(201);
        const id = ((await res.json()) as { contractId: string }).contractId;
        return { id, row: s.env.db.query("SELECT assignee_user_id AS a FROM contracts WHERE id = ?1").get(id) as { a: string }, viewers: (await (await callApi(s.env.app, `/contracts/${id}`, { session: s.owner })).json()) as { viewers: Array<{ email: string }> } };
      };
      s.env.db.query("UPDATE contracts SET status = 'SIGNED' WHERE id = ?1").run(s.fc.contractId);
      const a = await make();
      expect(a.row.a).toBe(op);
      expect(a.viewers.viewers.map((v) => v.email)).toEqual([V]);
      // The new contract's own record (sealed into its evidence) starts with its creation.
      const events = s.env.db.query("SELECT event_type FROM audit_events WHERE object_id = ?1 ORDER BY sequence").all(a.id) as Array<{ event_type: string }>;
      expect(events.map((e) => e.event_type).slice(0, 2)).toEqual(["CONTRACT_CREATED", "CONTRACT_VIEWER_ADDED"]);
      // A disabled assignee: the creator takes over.
      s.env.db.query("UPDATE contracts SET status = 'SIGNED' WHERE id = ?1").run(s.fc.contractId);
      s.env.db.query("UPDATE users SET status = 'disabled', disabled_at = ?1 WHERE id = ?2").run(new Date().toISOString(), op);
      expect((await make()).row.a).toBe(s.fc.ownerUserId);
      // An assignee who has since become an auditor (spec 5.3: an auditor cannot be an assignee): the creator takes over.
      s.env.db.query("UPDATE contracts SET status = 'SIGNED' WHERE id = ?1").run(s.fc.contractId);
      s.env.db.query("UPDATE users SET status = 'active', disabled_at = NULL, role = 'auditor' WHERE id = ?1").run(op);
      expect((await make()).row.a).toBe(s.fc.ownerUserId);
    } finally {
      s.env.close();
    }
  });

  test("sends one mail to a reassigned assignee who was a viewer", async () => {
    const s = await setup();
    try {
      expect((await s.add("op@example.jp")).status).toBe(201);
      const op = addUser(s.env, s.fc.tenantId, "operator", "op@example.jp");
      const res = await callApi(s.env.app, `/contracts/${s.fc.contractId}/assignee`, { method: "PUT", session: s.owner, body: { userId: op } });
      expect(res.status).toBe(200);
      expect((await detail(s)).viewers.map((v) => v.email)).toEqual(["op@example.jp"]);
      await signAllParties(s.env, s.fc);
      await s.env.mailNotifier.idle();
      const m = s.to(s.sent, "op@example.jp");
      expect(m).toHaveLength(1);
      expect(m[0]!.text).toContain("/signer");
    } finally {
      s.env.close();
    }
  });
});
