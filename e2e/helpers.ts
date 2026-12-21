import { readFileSync } from "node:fs";
import { expect, test, type CDPSession, type Page } from "@playwright/test";
import { PDFDocument, StandardFonts } from "pdf-lib";

export const pageErrors: string[] = [];
export const consoleErrors: string[] = [];

/** One named check. Soft by default so the other checks on the same screen still run; hard when later steps need it. */
export async function check(name: string, cond: boolean, detail = "", opts: { hard?: boolean } = {}): Promise<void> {
  await test.step(name, async () => {
    const message = detail ? `${name} — ${detail}` : name;
    if (opts.hard) expect(cond, message).toBe(true);
    else expect.soft(cond, message).toBe(true);
  });
}

export function watchPage(page: Page, who: string): void {
  page.on("pageerror", (e) => pageErrors.push(`${who} pageerror: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error") consoleErrors.push(`${who} console: ${m.text()}`);
  });
}

function labelXPath(label: string, exact: boolean): string {
  return exact ? `//label[normalize-space(.)="${label}"]` : `//label[contains(normalize-space(.), "${label}")]`;
}

export function inputByLabel(page: Page, label: string, { nth = 0, exact = false } = {}) {
  return page.locator(`xpath=${labelXPath(label, exact)}/following-sibling::input[1]`).nth(nth);
}

export async function fill(page: Page, label: string, value: string, opts: { nth?: number; exact?: boolean } = {}): Promise<void> {
  await inputByLabel(page, label, opts).fill(value);
}

export async function click(page: Page, text: string, nth = 0): Promise<void> {
  const button = page.locator(`xpath=//button[contains(normalize-space(.), "${text}")]`).nth(nth);
  await button.waitFor({ state: "visible", timeout: 20_000 });
  await button.click();
}

export async function waitText(page: Page, text: string, timeout = 30_000): Promise<void> {
  await page.waitForFunction((t) => !!document.body && document.body.innerText.includes(t), text, { timeout, polling: 250 });
}

export const hasText = (page: Page, text: string): Promise<boolean> =>
  page.evaluate((t) => document.body.innerText.includes(t), text);

export async function waitPath(page: Page, suffixOrPrefix: { endsWith?: string; startsWith?: string; not?: string }, timeout = 60_000): Promise<void> {
  await page.waitForFunction(
    (p) =>
      (p.endsWith === undefined || location.pathname.endsWith(p.endsWith)) &&
      (p.startsWith === undefined || location.pathname.startsWith(p.startsWith)) &&
      (p.not === undefined || location.pathname !== p.not),
    suffixOrPrefix,
    { timeout, polling: 250 }
  );
}

/** Calls the API from the page. The CSRF token is fetched once per page load: /auth/* is rate limited to 30 requests a minute. */
export async function api(page: Page, method: string, path: string, body?: unknown): Promise<{ status: number; json: any }> {
  return page.evaluate(
    async ({ method, path, body }) => {
      const w = window as unknown as { __e2eCsrf?: string };
      if (w.__e2eCsrf === undefined) {
        // The role-aware menu adds an /auth/me per page load, so this one can meet the 30-a-minute limit: wait it out.
        for (let i = 0; i < 5 && w.__e2eCsrf === undefined; i++) {
          const me = await (await fetch("/api/v1/auth/me", { credentials: "include" })).json();
          if (me.error === "RATE_LIMIT_EXCEEDED") await new Promise((r) => setTimeout(r, 15_000));
          else w.__e2eCsrf = me.csrfToken ?? "";
        }
      }
      const res = await fetch("/api/v1" + path, {
        method,
        credentials: "include",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": w.__e2eCsrf ?? "" },
        body: body === undefined ? null : JSON.stringify(body),
      });
      const text = await res.text();
      let json: unknown;
      try {
        json = JSON.parse(text);
      } catch {
        json = text;
      }
      return { status: res.status, json };
    },
    { method, path, body }
  );
}

/** Forgets the cached CSRF token (a new session has a new one). */
export async function forgetCsrf(page: Page): Promise<void> {
  await page.evaluate(() => {
    delete (window as unknown as { __e2eCsrf?: string }).__e2eCsrf;
  });
}

export async function addAuthenticator(page: Page, { prf }: { prf: boolean }): Promise<{ cdp: CDPSession; authenticatorId: string }> {
  const c = await page.context().newCDPSession(page);
  await c.send("WebAuthn.enable");
  const { authenticatorId } = await c.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
      hasPrf: prf,
    },
  });
  return { cdp: c, authenticatorId };
}

/** A one-page A4 PDF made on the spot, so no document file lives in the repository. */
export async function makeContractPdf(): Promise<Buffer> {
  const doc = await PDFDocument.create();
  const page = doc.addPage([595.28, 841.89]);
  page.drawText("Warin E2E test contract", { x: 72, y: 760, size: 18, font: await doc.embedFont(StandardFonts.Helvetica) });
  return Buffer.from(await doc.save());
}

export interface Party {
  displayName: string;
  organizationName: string;
  emailNormalized: string;
  identityAssuranceMethod: string;
}

export async function placeStampsAndPrepare(owner: Page, cid: string): Promise<void> {
  const det = await api(owner, "GET", `/contracts/${cid}`);
  if (det.status !== 200) throw new Error(`contract detail failed: ${JSON.stringify(det)}`);
  const signers = [...det.json.signers].sort((a: { sequence: number }, b: { sequence: number }) => a.sequence - b.sequence);
  const fields = signers.map((s: { id: string }, i: number) => ({
    fieldId: `${cid}-f${i + 1}`, pageIndex: 0, fieldType: "company_round", signerId: s.id,
    xNorm: 0.1 + 0.4 * i, yNorm: 0.7, widthNorm: 0.15, heightNorm: 0.1, rotationDeg: 0, appearanceConfig: {},
  }));
  const st = await api(owner, "POST", `/contracts/${cid}/stamps`, { fields });
  const prep = await api(owner, "POST", `/contracts/${cid}/prepare`, {});
  if (st.status !== 200 || prep.status !== 200) throw new Error(`prepare failed: ${JSON.stringify([st, prep])}`);
}

export async function prepareContract(owner: Page, title: string, parties: Party[], pdf: Buffer): Promise<{ cid: string; ids: string[] }> {
  const created = await api(owner, "POST", "/contracts", { title, counterpartyName: "相手方株式会社", transactionDate: "2026-12-13" });
  if (created.status !== 201) throw new Error(`contract create failed: ${JSON.stringify(created)}`);
  const cid: string = created.json.contractId;
  const ids: string[] = [];
  for (const [i, p] of parties.entries()) {
    const r = await api(owner, "POST", `/contracts/${cid}/signers`, { sequence: i + 1, roleLabel: i === 0 ? "甲" : "乙", ...p });
    ids.push(r.json.contractSignerId);
  }
  await owner.evaluate(
    async ({ cid, b64 }) => {
      const w = window as unknown as { __e2eCsrf?: string };
      if (w.__e2eCsrf === undefined) {
        // The role-aware menu adds an /auth/me per page load, so this one can meet the 30-a-minute limit: wait it out.
        for (let i = 0; i < 5 && w.__e2eCsrf === undefined; i++) {
          const me = await (await fetch("/api/v1/auth/me", { credentials: "include" })).json();
          if (me.error === "RATE_LIMIT_EXCEEDED") await new Promise((r) => setTimeout(r, 15_000));
          else w.__e2eCsrf = me.csrfToken ?? "";
        }
      }
      const form = new FormData();
      form.append("file", new File([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], "contract.pdf", { type: "application/pdf" }));
      await fetch(`/api/v1/contracts/${cid}/documents`, { method: "POST", credentials: "include", headers: { "X-CSRF-Token": w.__e2eCsrf ?? "" }, body: form });
    },
    { cid, b64: pdf.toString("base64") }
  );
  await placeStampsAndPrepare(owner, cid);
  return { cid, ids };
}

/** Landing → stamp → identity → passkey (+ ML-DSA key enrollment) → consent. Returns the signer's key fingerprint shown on the completed page. */
export async function signFlow(
  page: Page,
  tag: string,
  { register, expectTexts = [], expectAllDone = true }: { register: boolean; expectTexts?: string[]; expectAllDone?: boolean }
): Promise<string | null> {
  await waitText(page, "文書内容の確認・ご自身での押印");
  const nameInput = inputByLabel(page, "署名者氏名 *", { exact: true });
  if (!(await nameInput.inputValue())) await nameInput.fill("署名者");
  await click(page, "この位置に押印する");
  await click(page, "文書内容・押印を確認し、本人認証へ進む");
  await waitPath(page, { endsWith: "/auth" });
  if (register) {
    await click(page, "パスキーを登録する");
    // Registration is followed by the ML-DSA key enrollment (a second passkey prompt) in the same click.
    await waitText(page, "署名する内容を確認する");
    await check(`${tag}: パスキーの登録に続けて耐量子の鍵を登録できる`, !(await hasText(page, "耐量子の鍵を登録する")));
  } else {
    await waitText(page, "署名する内容を確認する");
    await check(`${tag}: 登録済みのパスキーがあれば登録ボタンは出ない`, !(await hasText(page, "パスキーを登録する")));
  }
  await click(page, "署名する内容を確認する");
  await waitText(page, "パスキーで、次の内容に同意して署名します");
  for (const t of expectTexts) await check(`${tag}: 同意の画面に「${t}」が出る`, await hasText(page, t));
  await click(page, "この内容で押印・締結する（パスキー）");
  await waitPath(page, { endsWith: "/completed" });
  if (expectAllDone) {
    await waitText(page, "全署名者の締結が完了しました");
    await check(`${tag}: 最後の同意で締結が完了する`, true);
  } else {
    await waitText(page, "あなたの署名が記録されました");
    await check(`${tag}: 他の署名者が残っていれば署名だけ記録される`, !(await hasText(page, "全署名者の締結が完了しました")));
  }
  const fp = await page.evaluate(() => {
    const h = [...document.querySelectorAll("h3")].find((e) => e.textContent?.includes("あなたの鍵の指紋"));
    return h?.parentElement?.querySelector(".mono")?.textContent?.trim() ?? null;
  });
  await check(
    `${tag}: 完了画面に自分の鍵の指紋（64 桁）とコピーのボタンが出る`,
    /^[0-9a-f]{64}$/.test(fp ?? "") && (await hasText(page, "指紋をコピー")),
    fp ?? "なし"
  );
  return fp;
}

export interface VerifyReport {
  overallStatus: string;
  checks: Record<string, any>;
}

/** Fills the verify page's trust inputs, runs it and waits until the page shows the server's verdict. */
export async function verifyOnPage(page: Page, { zipSha = "", fps = "" }: { zipSha?: string; fps?: string }): Promise<VerifyReport> {
  await fill(page, "完了通知の ZIP の SHA-256", zipSha);
  await fill(page, "署名者の鍵の指紋", fps);
  // /verify/* allows 10 requests a minute; one run of the walkthrough makes 7.
  const respP = page.waitForResponse((r) => r.url().endsWith("/api/v1/verify/package"), { timeout: 30_000 });
  await click(page, "検証を実行");
  const resp = await respP;
  expect(resp.status(), "検証の API").toBe(200);
  const report = (await resp.json()) as VerifyReport;
  await page.waitForFunction(
    (st) => document.querySelector("pre.mono")?.textContent?.includes(`"overallStatus": "${st}"`) ?? false,
    report.overallStatus,
    { timeout: 10_000, polling: 250 }
  );
  return report;
}

/** A pending OpenTimestamps proof made for another ZIP (the repository's fixture). */
export const PENDING_OTS = new URL("../tests/fixtures/ots/pending.ots", import.meta.url);

/** The pending fixture with its file digest swapped for this ZIP's SHA-256: still pending, now about this ZIP. */
export function pendingOtsFor(zipSha256Hex: string): Buffer {
  if (!/^[0-9a-f]{64}$/.test(zipSha256Hex)) throw new Error(`not a SHA-256 hex: ${zipSha256Hex}`);
  const buf = Buffer.from(readFileSync(PENDING_OTS));
  // 31-byte magic + version byte, then the SHA-256 file-hash op (0x08) and its 32-byte digest.
  if (buf[32] !== 0x08) throw new Error("pending.ots: no SHA-256 op at byte 32");
  Buffer.from(zipSha256Hex, "hex").copy(buf, 33);
  return buf;
}
