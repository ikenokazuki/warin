import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";
import { BASE_URL, containerLogs, execInApp, runSqlWhileStopped } from "./container.ts";
import {
  addAuthenticator, api, check, click, consoleErrors, fill, forgetCsrf, hasText, heightOtsFor, inputByLabel, makeContractPdf,
  PENDING_OTS, pageErrors, pendingOtsFor, prepareContract, placeStampsAndPrepare, signFlow, verifyOnPage, waitPath, waitText, watchPage,
} from "./helpers.ts";

// A zone whose calendar date differs from UTC right now, so a UTC-based default shows up as the wrong day.
const TZ = new Date().getUTCHours() >= 10 ? "Pacific/Kiritimati" : "Pacific/Pago_Pago";
const OWNER = { displayName: "鈴木 一郎", organizationName: "株式会社E2E", emailNormalized: "owner@example.jp", identityAssuranceMethod: "internal_directory_verified" };
const SATO = { displayName: "佐藤 花子", organizationName: "相手方株式会社", emailNormalized: "sato@example.jp", identityAssuranceMethod: "known_contact_verified" };

test.describe.serial("通し試験", () => {
  const contexts: BrowserContext[] = [];
  let owner: Page; // issuer (owner) with a PRF passkey, in a zone off UTC
  let cp: Page; // counterparty with a PRF passkey
  let np: Page; // a counterparty whose passkey has no PRF
  let np2: Page; // the same counterparty on a device with PRF
  let pdf: Buffer;
  let cid1 = "";
  let signUrl1 = "";
  let cp1Fp: string | null = null;
  let zipSha = "";
  let finalSha = "";
  let dashboardUrl = "";
  let ownerAuth: Awaited<ReturnType<typeof addAuthenticator>>;
  let noticeFps: string[] = [];
  let zipBytes: Buffer = Buffer.alloc(0);
  let c2 = { cid: "", ids: [] as string[] };
  let c4 = { cid: "", ids: [] as string[] };
  let signUrl4 = "";
  const verifyStatuses: number[] = []; // /verify/* allows 10 requests a minute per IP
  const ownerSent: string[] = []; // every request of the owner's page that carries a body, its workers' included

  test.beforeAll(async ({ browser }) => {
    pdf = await makeContractPdf();
    const open = async (who: string, prf: boolean, extra: Parameters<typeof browser.newContext>[0] = {}) => {
      const ctx = await browser.newContext({ baseURL: BASE_URL, viewport: { width: 1280, height: 900 }, ...extra });
      contexts.push(ctx);
      const page = await ctx.newPage();
      watchPage(page, who);
      const auth = await addAuthenticator(page, { prf });
      if (who === "owner") ownerAuth = auth;
      return page;
    };
    owner = await open("owner", true, { timezoneId: TZ, permissions: ["clipboard-read", "clipboard-write"] });
    owner.on("response", (r) => {
      if (r.url().includes("/api/v1/verify/")) verifyStatuses.push(r.status());
    });
    owner.on("request", (r) => {
      if (r.method() !== "GET") ownerSent.push(`${r.method()} ${new URL(r.url()).pathname} ${r.postData() ?? ""}`);
    });
    cp = await open("counterparty", true);
    np = await open("noprf", false);
    np2 = await open("prf2", true);
  });

  test.afterAll(async () => {
    for (const ctx of contexts) await ctx.close();
  });

  test("前提: アプリのコンテナから calendar のホスト名が引けない", () => {
    // Name resolution itself must fail: a TLS error after a successful connection would mean the network is reachable.
    const r = execInApp(
      `try { await require("node:dns").promises.lookup("alice.btc.calendar.opentimestamps.org"); console.log("RESOLVED"); } catch (e) { console.log("BLOCKED " + e.code); }`
    );
    // A DNS error code, not just any exception (a typo in the probe would also land in catch).
    expect(r.stdout).toMatch(/BLOCKED E[A-Z_]+/);
  });

  test("前提: 新しいコンテナは未初期設定で、TSA は無効", async ({ request }) => {
    const s = await (await request.get("/api/v1/system/status")).json();
    expect(s.initialized).toBe(false);
    expect(s.tsa.enabled).toBe(false);
  });

  // One test with a step per section: a soft check that fails does not hide the later sections (serial skips
  // every test after a failed one), while a hard check or an exception still stops the run.
  test("通し試験の本体", async () => {
    test.setTimeout(600_000);
    try {
      // pdf.js has drawn a page into the in-app viewer: a canvas not yet drawn keeps its default 300 px width.
      const pdfDrawn = (page: Page) =>
        page
          .waitForFunction(() => [...document.querySelectorAll<HTMLCanvasElement>(".pdf-page-box canvas")].some((c) => c.width > 300), null, { timeout: 30_000, polling: 250 })
          .then(() => true, () => false);

      await test.step("1. 初期設定", async () => {
        await owner.goto("/setup", { waitUntil: "networkidle" });
        const setupToken = (containerLogs().match(/setup token[^:]*: ([A-Za-z0-9_-]{43})/) ?? [])[1];
        await check("初期設定: 起動ログに使い捨てのトークンが出る", !!setupToken, "", { hard: true });
        await fill(owner, "初期設定のトークン", "wrong-token");
        await fill(owner, "組織名", "株式会社E2E", { exact: true });
        await fill(owner, "初期管理者 表示名", "鈴木 一郎");
        await fill(owner, "初期管理者 メールアドレス", "owner@example.jp");
        const emailRequired = await inputByLabel(owner, "初期管理者 メールアドレス").evaluate((e) => (e as HTMLInputElement).required && (e as HTMLInputElement).type === "email");
        await check("初期設定: 管理者のメールアドレスが必須", emailRequired);
        await click(owner, "組織・暗号基盤を初期化する");
        await waitText(owner, "初期設定のトークンが違います");
        await check("初期設定: 違うトークンでは初期化できない", true);
        await fill(owner, "初期設定のトークン", setupToken ?? "");
        await click(owner, "組織・暗号基盤を初期化する");
        await waitText(owner, "WebAuthnパスキーを登録する");
        // The setup session is lost before the first passkey (another browser, cleared cookies, 30 minutes idle).
        await owner.context().clearCookies();
        const landing: string[] = [];
        for (const path of ["/login", "/"]) {
          await owner.goto(path, { waitUntil: "networkidle" });
          await waitPath(owner, { endsWith: "/setup" }, 10_000).catch(() => undefined);
          landing.push(`${path} → ${new URL(owner.url()).pathname}`);
        }
        await check(
          "初期設定: パスキーの登録前にセッションを失うと、トップとログインの画面から初期設定の画面へ案内される",
          landing.every((l) => l.endsWith("→ /setup")),
          landing.join(", ")
        );
        await fill(owner, "初期設定のトークン", setupToken ?? "");
        await click(owner, "続ける");
        await waitText(owner, "WebAuthnパスキーを登録する");
        await check("初期設定: パスキーの登録前にセッションを失っても、トークンで再開できる", true);
        await click(owner, "WebAuthnパスキーを登録する");
        await waitText(owner, "セットアップが完了しました");
        await check("初期設定: 管理者のパスキーを登録して完了", true);
      });

      await test.step("2. 契約 1 の作成", async () => {
        await owner.goto("/contracts/new", { waitUntil: "networkidle" });
        const localToday = new Intl.DateTimeFormat("en-CA", { timeZone: TZ }).format(new Date());
        const txDate = await inputByLabel(owner, "取引年月日 *", { exact: true }).inputValue();
        await check(`作成画面: 取引年月日の既定値が現地の日付（${TZ}）`, txDate === localToday, `${txDate} / 期待 ${localToday}`);
        await fill(owner, "契約タイトル *", "E2E 業務委託契約 1", { exact: true });
        await fill(owner, "取引先名（電帳法検索用） *", "相手方株式会社", { exact: true });
        const selfEmail = await inputByLabel(owner, "メールアドレス *", { exact: true, nth: 0 }).inputValue();
        await check("作成画面: 自社署名者のメールに発行者のメールが入っている", selfEmail === "owner@example.jp", selfEmail);
        if (!(await inputByLabel(owner, "自社署名者名 *", { exact: true }).inputValue())) await fill(owner, "自社署名者名 *", "鈴木 一郎", { exact: true });
        await fill(owner, "署名者名 *", "佐藤 花子", { exact: true });
        await fill(owner, "会社・組織名 *", "相手方株式会社", { exact: true });
        await fill(owner, "メールアドレス *", "sato@example.jp", { exact: true, nth: 1 });
        await fill(owner, "チャットのサービス名", "Slack", { nth: 1 });
        await fill(owner, "チャットの ID・名前", "sato-hanako", { nth: 1 });
        await owner.locator("input[type=file]").first().setInputFiles({ name: "contract.pdf", mimeType: "application/pdf", buffer: pdf });
        await click(owner, "作成して押印位置エディタへ進む");
        await waitPath(owner, { endsWith: "/edit" });
        cid1 = await owner.evaluate(() => location.pathname.split("/")[2] ?? "");
        await check("作成画面: 契約を作成して押印位置エディタへ進む", !!cid1, "", { hard: true });
        await placeStampsAndPrepare(owner, cid1);
      });

      await test.step("3. 自社の署名", async () => {
        await owner.goto(`/contracts/${cid1}`, { waitUntil: "networkidle" });
        await click(owner, "この画面から今すぐ押印・署名する");
        await waitPath(owner, { startsWith: "/sign/" });
        await signFlow(owner, "self1", { register: true, expectAllDone: false, expectTexts: ["sato@example.jp", "Slack", "sato-hanako", "owner@example.jp"] });
      });

      await test.step("4. 招待", async () => {
        await owner.goto(`/contracts/${cid1}`, { waitUntil: "networkidle" });
        await click(owner, "署名依頼リンクを発行・コピー");
        const invite = await owner.locator('textarea[aria-label="招待文"]').first().inputValue({ timeout: 20_000 });
        signUrl1 = (invite.match(/https?:\/\/\S+\/sign\/\S+/) ?? [])[0] ?? "";
        await check("詳細画面: 招待文に署名リンクと発行者のメールが入る", !!signUrl1 && invite.includes("owner@example.jp"));
      });

      await test.step("5. 相手方の署名", async () => {
        await cp.goto(signUrl1, { waitUntil: "networkidle" });
        cp1Fp = await signFlow(cp, "cp1", { register: true, expectTexts: ["owner@example.jp", "鈴木 一郎"] });
        await check("相手方: 完了画面に完了通知の案内が出る", await hasText(cp, "完了通知（証拠パッケージの SHA-256 を記載）"));
      });

      await test.step("6. 完了通知", async () => {
        await owner.goto(`/contracts/${cid1}`, { waitUntil: "networkidle" });
        const notice = await owner.locator('textarea[aria-label="完了通知の文面"]').inputValue({ timeout: 30_000 });
        zipSha = (notice.match(/証拠パッケージ（ZIP）の SHA-256:\s*\n\s*([0-9a-f]{64})/) ?? [])[1] ?? "";
        await check("詳細画面: 完了通知に ZIP の SHA-256（64 桁）が入る", !!zipSha, "", { hard: true });
        finalSha = (notice.match(/最終 PDF の SHA-256:\s*\n\s*([0-9a-f]{64})/) ?? [])[1] ?? "";
        dashboardUrl = (notice.match(/■ 署名した方のダッシュボード（パスキーで入れます）:\s*\n\s*(\S+)/) ?? [])[1] ?? "";
        await check("詳細画面: 完了通知に最終 PDF の SHA-256 と署名者のダッシュボードの URL が入る", !!finalSha && dashboardUrl.endsWith("/signer"), dashboardUrl, { hard: true });
        noticeFps = [...notice.matchAll(/鍵の指紋（SHA-256、パスキーと耐量子の鍵）:\s*\n\s*([0-9a-f]{64})/g)].map((m) => m[1] ?? "");
        await check("詳細画面: 完了通知に署名者全員の鍵の指紋（64 桁）が入る", noticeFps.length === 2 && noticeFps[0] !== noticeFps[1], `${noticeFps.length} 件`, { hard: true });
        await check("相手方: 完了画面に出た指紋が完了通知の指紋と一致する", cp1Fp !== null && noticeFps.includes(cp1Fp));
        await check("詳細画面: 完了通知の同意の日時が日本時間", /同意の日時: \d{4}年\d{1,2}月\d{1,2}日 \d{2}:\d{2}:\d{2}（日本時間）/.test(notice));
        await click(owner, "完了通知の文面をコピー");
        await waitText(owner, "コピーしました");
        const status = await owner.evaluate(() => [...document.querySelectorAll('[role="status"]')].map((e) => e.textContent).join(" | "));
        let clip = "";
        try {
          clip = await owner.evaluate(() => navigator.clipboard.readText());
        } catch (e) {
          clip = `ERR ${(e as Error).message}`;
        }
        await check("詳細画面: 完了通知のコピーでクリップボードに同じ文面が入る", clip === notice, `status="${status.trim()}"`);
        const newTab = await owner.locator('a[target="_blank"][href*="/documents/"]').count();
        await click(owner, "PDF を見る");
        await check("詳細画面: PDF は別のタブで開かず、「PDF を見る」で画面の中に描かれる", newTab === 0 && (await pdfDrawn(owner)), `target=_blank ${newTab} 件`);
        await check("詳細画面: 「PDF を保存」は download 付きのリンク", (await owner.locator('a[download]:has-text("PDF を保存")').count()) >= 1);
      });

      await test.step("6b. 相手方の入り直し", async () => {
        const pdfSha = async (page: Page) =>
          page.evaluate(async () => {
            const id = (document.querySelector("li h3") as HTMLElement | null)?.closest("li")?.querySelector("a[href$='final.pdf']")?.getAttribute("href") ?? "";
            const res = await fetch(id, { credentials: "include" });
            const d = await crypto.subtle.digest("SHA-256", await res.arrayBuffer());
            return res.ok ? [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("") : `HTTP ${res.status}`;
          });
        await cp.goto(signUrl1, { waitUntil: "networkidle" });
        await waitText(cp, "締結: 完了（2 人のうち 2 人が署名）");
        await check("入り直し: 招待 URL では状態だけが見え、ダッシュボードの URL が出る", (await hasText(cp, `${new URL(BASE_URL).origin}/signer`)) && (await hasText(cp, "ブックマークしておくと、次からはここから入れます。")));
        await click(cp, "パスキーでダッシュボードへ");
        await waitPath(cp, { endsWith: "/signer" });
        await waitText(cp, "E2E 業務委託契約");
        await check("入り直し: 招待 URL からパスキーで入ると一覧に契約 1 件", (await cp.locator("li h3").count()) === 1);
        await check("入り直し: 取得した最終 PDF の SHA-256 が完了通知と同じ", (await pdfSha(cp)) === finalSha);
        await click(cp, "ログアウト");
        await waitText(cp, "パスキーでログイン");
        await cp.goto("/signer", { waitUntil: "networkidle" });
        await click(cp, "パスキーでログイン");
        await waitText(cp, "E2E 業務委託契約");
        await check("入り直し: /signer からパスキーでログインして一覧に契約 1 件", (await cp.locator("li h3").count()) === 1);
        await check("入り直し: 完了通知のダッシュボードの URL が /signer を指す", dashboardUrl === `${new URL(BASE_URL).origin}/signer`, dashboardUrl);
        await click(cp, "PDF を見る");
        await check("ポータル: 「PDF を見る」で最終 PDF が画面の中に描かれる", (await hasText(cp, "最終 PDF（押印・タイムスタンプ入り）")) && (await pdfDrawn(cp)));
        await cp.setViewportSize({ width: 390, height: 844 });
        const widths = await cp.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
        await check("ポータル: スマートフォンの幅でも横にはみ出さない", widths[0]! <= widths[1]!, widths.join(" / "));
        // A page wider than the frame must start at the frame's left edge: centred overflow spills left, out of scroll reach.
        const edges = await cp.evaluate(() => {
          const box = document.querySelector(".pdf-page-box")!;
          return [Math.round(box.getBoundingClientRect().left), Math.round(box.parentElement!.getBoundingClientRect().left), getComputedStyle(box).touchAction];
        });
        await check("ポータル: スマートフォンの幅でも PDF の左端まで見られる", Number(edges[0]) >= Number(edges[1]), edges.join(" / "));
        await check("ポータル: PDF の上で指でスクロールできる（touch-action が none でない）", edges[2] !== "none", String(edges[2]));
        await cp.setViewportSize({ width: 1280, height: 900 });
        // A final PDF that is not there (yet): the viewer says so in Japanese and hides its empty frame.
        await click(cp, "PDF を閉じる");
        await cp.route("**/final.pdf", (route) => route.fulfill({ status: 404, body: "" }));
        await click(cp, "PDF を見る");
        const missing = await cp
          .waitForFunction(() => document.body.innerText.includes("PDF がまだ用意できていません"), null, { timeout: 30_000, polling: 250 })
          .then(() => true, () => false);
        await check("ポータル: PDF が無いときは理由が出て、空の枠は出ない", missing && !(await cp.locator(".pdf-stage-wrap").first().isVisible()));
        await cp.unroute("**/final.pdf");
      });

      await test.step("7. 契約 2 と締結のやり直し", async () => {
        // Signing order is free: the counterparty (signer #2) consents first with its saved passkey.
        c2 = await prepareContract(owner, "E2E 業務委託契約 2", [OWNER, SATO], pdf);
        const inv2 = await api(owner, "POST", `/contracts/${c2.cid}/invites`, { contractSignerId: c2.ids[1], deliveryChannel: "link" });
        await cp.goto(inv2.json.signUrl, { waitUntil: "networkidle" });
        await signFlow(cp, "cp2-first", { register: false, expectAllDone: false });
        await cp.goto("/signer", { waitUntil: "networkidle" });
        if (await hasText(cp, "パスキーでログイン")) await click(cp, "パスキーでログイン");
        await waitText(cp, "E2E 業務委託契約 2");
        const card2 = cp.locator("li", { has: cp.locator("h3", { hasText: "E2E 業務委託契約 2" }) });
        await card2.locator("button", { hasText: "PDF を見る" }).click();
        await check("ポータル: 締結前の文書を画面の中で読める", (await card2.innerText()).includes("締結前の文書（押印はまだ入っていません）") && (await pdfDrawn(cp)));
        await owner.goto(`/contracts/${c2.cid}`, { waitUntil: "networkidle" });
        await click(owner, "この画面から今すぐ押印・署名する");
        await waitPath(owner, { startsWith: "/sign/" });
        await signFlow(owner, "self2-last", { register: false });

        // Finalize is idempotent: retrying returns the same final PDF and evidence package.
        const ev2 = (await api(owner, "GET", `/contracts/${c2.cid}`)).json.evidence;
        const fin2a = await api(owner, "POST", `/contracts/${c2.cid}/finalize`, {});
        const fin2b = await api(owner, "POST", `/contracts/${c2.cid}/finalize`, {});
        await check(
          "締結のやり直し: 締結済みの契約で 2 回呼んでも同じ証拠パッケージと最終 PDF を返す",
          fin2a.status === 200 && fin2b.status === 200 && fin2a.json.evidencePackageId === ev2.id && fin2b.json.evidencePackageId === ev2.id && fin2a.json.finalPdfSha256 === fin2b.json.finalPdfSha256,
          JSON.stringify([fin2a.json, fin2b.json, ev2.id])
        );

        // The evidence was not sealed after the contract became SIGNED (e.g. a disk error): the issuer retries from the page.
        await runSqlWhileStopped("DELETE FROM evidence_packages WHERE contract_id = ?", [c2.cid]);
        await owner.goto(`/contracts/${c2.cid}`, { waitUntil: "networkidle" });
        await check("締結のやり直し: 証拠パッケージが無い締結済みの契約に「締結の処理をやり直す」が出る", await hasText(owner, "締結の処理をやり直す"), "", { hard: true });
        await click(owner, "締結の処理をやり直す");
        await owner.locator('textarea[aria-label="完了通知の文面"]').waitFor({ timeout: 30_000 });
        const det2b = await api(owner, "GET", `/contracts/${c2.cid}`);
        await check("締結のやり直し: ボタンで証拠パッケージが作り直され、完了通知が出る", !!det2b.json.evidence && !(await hasText(owner, "締結の処理をやり直す")));
        const again = await api(owner, "POST", `/contracts/${c2.cid}/finalize`, {});
        await check("締結のやり直し: 作り直したあとにもう一度呼んでも同じ証拠パッケージ", again.json.evidencePackageId === det2b.json.evidence?.id);
        await forgetCsrf(owner);
      });

      await test.step("8. ログインし直し", async () => {
        // Re-login while still logged in (the passkey reset needs a recent re-authentication).
        await owner.goto("/login", { waitUntil: "networkidle" });
        await click(owner, "WebAuthnパスキーでログイン");
        await owner.waitForFunction(() => location.pathname !== "/login" || !!document.querySelector(".notice-error"), undefined, { timeout: 30_000, polling: 250 });
        const relogin = await owner.evaluate(() => (location.pathname !== "/login" ? "ok" : (document.querySelector(".notice-error") as HTMLElement | null)?.innerText ?? "?"));
        await check("ログイン: ログイン中に /login を開き、パスキーでログインし直せる", relogin === "ok", relogin);
        await forgetCsrf(owner); // new session, new CSRF secret

        // Add a second admin passkey. The server excludes passkeys it already knows, so the original is
        // removed from the virtual authenticator first; the added one must then log in on its own.
        const { cdp, authenticatorId } = ownerAuth;
        const before = (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials;
        for (const cr of before) await cdp.send("WebAuthn.removeCredential", { authenticatorId, credentialId: cr.credentialId });
        await owner.goto("/admin/settings", { waitUntil: "networkidle" });
        await click(owner, "パスキーを追加");
        await waitText(owner, "パスキーを追加しました");
        const after = (await cdp.send("WebAuthn.getCredentials", { authenticatorId })).credentials;
        await check("管理者のパスキー: 追加すると新しいパスキーだけが残る", after.length === 1 && !before.some((b) => b.credentialId === after[0]?.credentialId));
        await click(owner, "ログアウト");
        await waitPath(owner, { endsWith: "/login" });
        await click(owner, "WebAuthnパスキーでログイン");
        await owner.waitForFunction(() => location.pathname !== "/login", undefined, { timeout: 30_000, polling: 250 });
        await check("管理者のパスキー: 追加したパスキーでログインできる", true);
        await forgetCsrf(owner);
      });

      await test.step("9. 再設定", async () => {
        const c3 = await prepareContract(owner, "E2E 業務委託契約 3", [SATO], pdf);
        await owner.goto(`/contracts/${c3.cid}`, { waitUntil: "networkidle" });
        await click(owner, "パスキーを再設定");
        await owner.waitForFunction(() => document.querySelector("dialog")?.open === true, undefined, { timeout: 10_000 });
        const focused = await owner.evaluate(() => document.activeElement?.textContent?.trim());
        await check("再設定: ダイアログが開き、「やめる」にフォーカスがある", focused === "やめる", `focused="${focused}"`);
        await click(owner, "やめる");
        await owner.waitForFunction(() => document.querySelector("dialog")?.open === false, undefined, { timeout: 10_000 });
        await check("再設定: 「やめる」では何も失効しない", !(await hasText(owner, "失効")));
        await click(owner, "パスキーを再設定");
        await owner.waitForFunction(() => document.querySelector("dialog")?.open === true, undefined, { timeout: 10_000 });
        await click(owner, "再設定する");
        await waitText(owner, "パスキーを再設定しました（失効 1 件）");
        await check("再設定: 再設定すると相手方のパスキーが 1 件失効する", true);
        const inv3 = await api(owner, "POST", `/contracts/${c3.cid}/invites`, { contractSignerId: c3.ids[0], deliveryChannel: "link" });
        await cp.goto(inv3.json.signUrl, { waitUntil: "networkidle" });
        const nameInput = inputByLabel(cp, "署名者氏名 *", { exact: true });
        if (!(await nameInput.inputValue())) await nameInput.fill("佐藤 花子");
        await click(cp, "この位置に押印する");
        await click(cp, "文書内容・押印を確認し、本人認証へ進む");
        await waitPath(cp, { endsWith: "/auth" });
        await waitText(cp, "パスキーを登録する");
        await check("再設定のあと: 相手方は新しいパスキーの登録を求められる", true);
      });

      await test.step("10. 証拠パッケージと検証画面", async () => {
        const zipB64 = await owner.evaluate(async (cid) => {
          const res = await fetch(`/api/v1/contracts/${cid}/evidence`, { credentials: "include" });
          const buf = new Uint8Array(await res.arrayBuffer());
          let s = "";
          for (const b of buf) s += String.fromCharCode(b);
          return res.ok ? btoa(s) : `HTTP ${res.status}`;
        }, cid1);
        await check("証拠パッケージ: ZIP を取得できる", !zipB64.startsWith("HTTP"), zipB64.startsWith("HTTP") ? zipB64 : "", { hard: true });
        zipBytes = Buffer.from(zipB64, "base64");

        // The ZIP hash from the notice (or every signer's key fingerprint) is the external anchor.
        await check("証拠パッケージ: 取得した ZIP の SHA-256 が完了通知の値と一致する", createHash("sha256").update(zipBytes).digest("hex") === zipSha);
        await owner.goto("/verify", { waitUntil: "networkidle" });
        await owner.locator("input[type=file]").first().setInputFiles({ name: `evidence-${cid1}.zip`, mimeType: "application/zip", buffer: zipBytes });
        ownerSent.length = 0;
        const rNone = await verifyOnPage(owner, {});
        await check("検証画面: 何も入れないと「判定不能」（indeterminate）", rNone.overallStatus === "indeterminate" && rNone.checks["externalAnchor"]?.status === "indeterminate", rNone.overallStatus);
        await check(
          "検証画面: 何も入れなくても中身の確認（署名者ごとの署名）は valid と表示する",
          rNone.checks["signerConsents"]?.length === 2 && rNone.checks["signerConsents"].every((c: { status: string }) => c.status === "valid")
        );
        const rSha = await verifyOnPage(owner, { zipSha });
        await check("検証画面: 完了通知の ZIP の SHA-256 を入れると「有効」（valid）", rSha.overallStatus === "valid", rSha.overallStatus);
        const rFps = await verifyOnPage(owner, { fps: noticeFps.join(",") });
        await check("検証画面: 全署名者の鍵の指紋を入れても「有効」（valid）", rFps.overallStatus === "valid", rFps.overallStatus);
        const rOne = await verifyOnPage(owner, { fps: noticeFps[0] ?? "" });
        await check("検証画面: 1 人分の指紋だけでは「判定不能」", rOne.overallStatus === "indeterminate", rOne.overallStatus);
        const rBad = await verifyOnPage(owner, { zipSha: "0".repeat(64) });
        await check("検証画面: 違う SHA-256 を入れると「無効」（invalid）", rBad.overallStatus === "invalid", rBad.overallStatus);
        const again = await verifyOnPage(owner, { zipSha });
        await owner.locator("input[type=file]").first().setInputFiles({ name: "broken.zip", mimeType: "application/zip", buffer: zipBytes.subarray(0, 1000) });
        const rBroken = await verifyOnPage(owner, {});
        await check("検証画面: 有効のあとで壊れた ZIP を入れると、前の「有効」は残らず「無効」になる", again.overallStatus === "valid" && rBroken.overallStatus === "invalid", rBroken.overallStatus);
        await check("検証画面: ZIP も入れた値もサーバーに送らない", ownerSent.length === 0, ownerSent.join(" / ").slice(0, 300));
        await fill(owner, "完了通知の ZIP の SHA-256", "");
        await fill(owner, "署名者の鍵の指紋", (noticeFps[0] ?? "").slice(0, 16));
        await click(owner, "検証を実行");
        await waitText(owner, "SHA-256 と鍵の指紋は 64 文字の16進数で入力してください", 10_000);
        await check("検証画面: 16 文字の指紋は形式エラーで断る", true);
      });

      await test.step("11. PRF なしと対応端末", async () => {
        // A passkey without PRF cannot make the ML-DSA key: the page says so and the signer cannot consent.
        c4 = await prepareContract(owner, "E2E 業務委託契約 4", [
          { displayName: "山田 太郎", organizationName: "PRF なし株式会社", emailNormalized: "noprf@example.jp", identityAssuranceMethod: "known_contact_verified" },
        ], pdf);
        signUrl4 = (await api(owner, "POST", `/contracts/${c4.cid}/invites`, { contractSignerId: c4.ids[0], deliveryChannel: "link" })).json.signUrl;
        await np.goto(signUrl4, { waitUntil: "networkidle" });
        await waitText(np, "文書内容の確認・ご自身での押印");
        const npName = inputByLabel(np, "署名者氏名 *", { exact: true });
        if (!(await npName.inputValue())) await npName.fill("山田 太郎");
        await click(np, "この位置に押印する");
        await click(np, "文書内容・押印を確認し、本人認証へ進む");
        await waitPath(np, { endsWith: "/auth" });
        await click(np, "パスキーを登録する");
        await waitText(np, "耐量子の署名に必要なパスキーの機能（PRF）が使えません", 30_000);
        await check("PRF なし: 非対応の文面が出る", true);
        await check("PRF なし: 「署名する内容を確認する」が出ず、同意に進めない", !(await hasText(np, "署名する内容を確認する")));
        await check("PRF なし: PRF なしと答えたパスキーは登録せず、「パスキーを登録する」のまま", (await hasText(np, "パスキーを登録する")) && !(await hasText(np, "耐量子の鍵を登録する")));
        const npIntent = await np.evaluate(async (url) => {
          const token = new URL(url).pathname.split("/")[2];
          return (await fetch(`/api/v1/sign/${token}/intent`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })).status;
        }, signUrl4);
        await check("PRF なし: サーバーも鍵の登録が無い署名者の同意の準備を断る", npIntent >= 400, `status=${npIntent}`);

        // A server that shows one document and asks to sign another: the page must stop the signer.
        const toAuth = np2.getByRole("button", { name: "文書内容・押印を確認し、本人認証へ進む" });
        await np2.route("**/api/v1/sign/*/document", (route) => route.fulfill({ contentType: "application/pdf", body: Buffer.concat([pdf, Buffer.from("\n% another\n")]) }));
        await np2.goto(signUrl4, { waitUntil: "networkidle" });
        await waitText(np2, "署名対象の文書と違います");
        await click(np2, "この位置に押印する");
        await check("文書のすり替え: 表示した PDF が署名対象と違うと、警告が出て本人認証へ進めない", await toAuth.isDisabled());
        await np2.unroute("**/api/v1/sign/*/document");
        await np2.goto(`${signUrl4}/auth`, { waitUntil: "networkidle" });
        await waitText(np2, "先に文書を確認してください");
        await check("文書のすり替え: 文書を見ていない画面では署名に進めない", !(await hasText(np2, "パスキーを登録する")));

        // The same link on a device with PRF: register there and reach the consent step.
        await np2.goto(signUrl4, { waitUntil: "networkidle" });
        if (await hasText(np2, "文書内容・押印を確認し、本人認証へ進む")) {
          const n2 = inputByLabel(np2, "署名者氏名 *", { exact: true });
          if (!(await n2.inputValue())) await n2.fill("山田 太郎");
          if (await hasText(np2, "この位置に押印する")) await click(np2, "この位置に押印する");
          await click(np2, "文書内容・押印を確認し、本人認証へ進む");
        }
        await waitPath(np2, { endsWith: "/auth" });
        await click(np2, "パスキーを登録する");
        await waitText(np2, "署名する内容を確認する", 30_000);
        await check("PRF なし→対応端末: 同じリンクでパスキーを登録し、同意の準備まで進める", true);

        for (const [change, text] of [
          [{ documentSha256: "0".repeat(64) }, "表示した文書と、署名する文書が違います"],
          [{ contractId: "another" }, "画面に出す内容と、署名する内容が違います"],
        ] as const) {
          await np2.route("**/api/v1/sign/*/intent", async (route) => {
            const response = await route.fetch();
            const json = await response.json();
            await route.fulfill({ response, json: { ...json, intentPayload: { ...json.intentPayload, ...change } } });
          });
          await click(np2, "署名する内容を確認する");
          await waitText(np2, text);
          await check(`署名の内容のすり替え: 「${text}」と出て、署名に進めない`, !(await hasText(np2, "この内容で押印・締結する（パスキー）")));
          await np2.unroute("**/api/v1/sign/*/intent");
        }
        await click(np2, "署名する内容を確認する");
        await waitText(np2, "この内容で押印・締結する（パスキー）");
        await check("署名の内容のすり替え: 元に戻すと署名の画面まで進める", true);
      });

      await test.step("Bitcoin（検証画面）", async () => {
        // Nothing here leaves the container: the server does not look blocks up while the feature is off.
        await owner.goto("/verify", { waitUntil: "networkidle" });
        const lookup = owner.getByLabel(/Bitcoin のブロックを取りに行って照合する/);
        await check("Bitcoin（検証画面）: 照合のチェックは既定で外れている", !(await lookup.isChecked({ timeout: 10_000 })));
        await owner.locator("input[type=file]").first().setInputFiles({ name: `evidence-${cid1}.zip`, mimeType: "application/zip", buffer: zipBytes });
        const otsInput = inputByLabel(owner, "Bitcoin への記録の証明");
        const shown = (text: string) => waitText(owner, text, 10_000).then(() => true, () => false);

        await otsInput.setInputFiles({ name: `evidence-${cid1}.zip.ots`, mimeType: "application/octet-stream", buffer: pendingOtsFor(zipSha) });
        const rPending = await verifyOnPage(owner, { zipSha });
        const pending = rPending.checks["bitcoinAnchor"];
        await check(
          "Bitcoin（検証画面）: この ZIP の「待ち」の .ots は「待ち」と表示され、ZIP の判定は変わらない",
          pending?.detail === "PENDING_ONLY" && rPending.overallStatus === "valid" && (await shown("まだ Bitcoin のブロックに入っていない「待ち」の証明です")),
          `${pending?.detail} / ${rPending.overallStatus}`
        );

        await otsInput.setInputFiles({ name: "other.zip.ots", mimeType: "application/octet-stream", buffer: readFileSync(PENDING_OTS) });
        const rOther = await verifyOnPage(owner, { zipSha });
        const other = rOther.checks["bitcoinAnchor"];
        await check(
          "Bitcoin（検証画面）: 別の ZIP の .ots は「別の ZIP の証明」と表示され、有効にならない",
          other?.detail === "ZIP_SHA256_MISMATCH" && other?.status !== "valid" && (await shown("この .ots は別の ZIP の証明です")),
          `${other?.detail} / ${other?.status}`
        );
        // What the page's worker does send (this also proves that ownerSent sees it).
        ownerSent.length = 0;
        await otsInput.setInputFiles({ name: `evidence-${cid1}.zip.ots`, mimeType: "application/octet-stream", buffer: heightOtsFor(zipSha) });
        await lookup.check();
        const rHeight = await verifyOnPage(owner, { zipSha });
        await check(
          "Bitcoin（検証画面）: 照合を選ぶと、ブロックの番号だけをサーバーに送る",
          ownerSent.length === 1 && ownerSent[0] === 'POST /api/v1/verify/bitcoin-headers {"heights":[11]}' &&
            rHeight.checks["bitcoinAnchor"]?.notes.includes("BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER") && rHeight.overallStatus === "valid",
          `${ownerSent.join(" / ").slice(0, 300)} ${JSON.stringify(rHeight.checks["bitcoinAnchor"]?.notes)}`
        );
        await check("回数の制限: 検証で 429 を受けていない", !verifyStatuses.includes(429), verifyStatuses.join(","));
      });

      await test.step("Bitcoin（管理画面）", async () => {
        // Saving the setting needs a recent re-authentication.
        // /auth/* (except GET /auth/me) allows 30 requests in any 60 seconds. If the run has used them up, the login
        // itself gets the 429: wait out the window.
        for (let attempt = 1; ; attempt++) {
          await owner.goto("/login", { waitUntil: "networkidle" });
          let outcome = await (
            await owner.waitForFunction(
              () =>
                document.body?.innerText.includes("RATE_LIMIT_EXCEEDED")
                  ? "limited"
                  : [...document.querySelectorAll("button")].some((b) => b.textContent?.includes("WebAuthnパスキーでログイン"))
                    ? "ready"
                    : false,
              undefined,
              { timeout: 30_000, polling: 250 }
            )
          ).jsonValue();
          if (outcome === "ready") {
            await click(owner, "WebAuthnパスキーでログイン");
            outcome = await (
              await owner.waitForFunction(
                () =>
                  location.pathname !== "/login"
                    ? "in"
                    : document.body?.innerText.includes("RATE_LIMIT_EXCEEDED")
                      ? "limited"
                      : false,
                undefined,
                { timeout: 30_000, polling: 250 }
              )
            ).jsonValue();
          }
          if (outcome === "in") break;
          if (attempt === 2) throw new Error("ログインし直し: 1 分待っても RATE_LIMIT_EXCEEDED");
          await owner.waitForTimeout(61_000);
        }
        await forgetCsrf(owner);
        await owner.goto("/admin/settings", { waitUntil: "networkidle" });
        const card = owner.locator(".card").filter({ has: owner.getByRole("heading", { name: "Bitcoin への記録（OpenTimestamps）" }) });
        const settings = (await api(owner, "GET", "/settings/bitcoin-anchor")).json;
        const cardText = await card.innerText({ timeout: 10_000 });
        const items = await card.locator("li").allInnerTexts();
        const consent: string[] = settings.consentText ?? [];
        await check(
          "Bitcoin（管理画面）: 状態「無効」・同意の文言・送り先（calendar 3 か所・explorer 2 つ）が出る",
          cardText.includes("現在の状態: 無効") &&
            consent.length > 0 &&
            consent.every((line) => cardText.includes(line)) &&
            items.filter((t) => t.startsWith("calendar: ")).length === 3 &&
            items.filter((t) => t.startsWith("explorer: ")).length === 2,
          items.join(" / ")
        );
        // No contract is sealed while it is on, so nothing is queued for the calendars.
        // Always turn it off again; a failure to enable stays the error the run reports.
        let enableError: unknown;
        try {
          await click(owner, "同意して有効にする");
          await waitText(owner, "Bitcoin への記録を有効にしました");
          await expect(card).toContainText("現在の状態: 有効");
          await check("Bitcoin（管理画面）: 同意して有効にすると「有効」になる", true);
        } catch (e) {
          enableError = e;
        }
        try {
          await click(owner, "無効にする");
          await waitText(owner, "Bitcoin への記録を無効にしました");
          await expect(card).toContainText("現在の状態: 無効");
          await check("Bitcoin（管理画面）: 無効にすると「無効」に戻る", true);
        } catch (e) {
          if (enableError === undefined) throw e;
          await check("Bitcoin（管理画面）: 無効にすると「無効」に戻る", false, e instanceof Error ? e.message : String(e));
        }
        if (enableError !== undefined) throw enableError;
        await check(
          "管理画面: 管理者のパスキーを追加するボタンがある",
          await owner.getByRole("button", { name: "パスキーを追加" }).isVisible()
        );
      });

      await test.step("ユーザー: 担当者を招待し、所有者の契約が見えないことを確かめる", async () => {
        // GET /auth/me (every page load) is not rate limited; the join page's invite, passkey options and verify are the
        // only counted auth requests here. The owner's login (the previous step) is still well inside the 5 minutes the invite needs.
        await forgetCsrf(owner);
        await owner.goto("/admin/settings", { waitUntil: "networkidle" });
        await owner.locator("#inv-email").fill("operator@example.jp");
        await owner.locator("#inv-name").fill("佐々木 次郎");
        await click(owner, "招待を作る");
        await waitText(owner, "二度と表示されません");
        const joinUrl = (await owner.locator(".notice-warn .mono").innerText()).trim();
        await check("ユーザー: 招待の URL が 1 度だけ画面に出る", /\/join\/[A-Za-z0-9_-]{43}$/.test(joinUrl), "");
        const joinPath = new URL(joinUrl).pathname;

        // A separate context: its own cookies and its own authenticator.
        const opCtx = await owner.context().browser()!.newContext({ baseURL: BASE_URL, viewport: { width: 1280, height: 900 } });
        contexts.push(opCtx);
        const op = await opCtx.newPage();
        watchPage(op, "operator");
        await addAuthenticator(op, { prf: true });
        await op.goto(joinPath, { waitUntil: "networkidle" });
        await waitText(op, "Warin への招待");
        await click(op, "パスキーを作る");
        await waitPath(op, { endsWith: "/" });
        await waitText(op, "最近の契約");
        await check(
          "担当者: 招待の URL でパスキーを作ってログインでき、所有者の契約が一覧に出ない",
          !(await hasText(op, "E2E 業務委託契約 1")) && !(await hasText(op, "相手方株式会社")),
        );
        await op.goto(`/contracts/${cid1}`, { waitUntil: "networkidle" });
        await waitText(op, "契約が見つかりません。");
        await check(
          "担当者: 所有者の契約の URL を直接開くと「契約が見つかりません。」と出て、ダッシュボードへ戻れる",
          (await op.getByRole("link", { name: "ダッシュボードへ戻る" }).isVisible()) && !(await hasText(op, "E2E 業務委託契約 1")),
        );

        const mine = await api(op, "POST", "/contracts", { title: "E2E 担当者の契約", counterpartyName: "担当者の取引先", transactionDate: "2026-12-13" });
        const opCid: string = mine.json.contractId;
        await check("担当者: 契約を作れる", mine.status === 201 || mine.status === 200, `status=${mine.status}`, { hard: true });
        await op.goto(`/contracts/${opCid}`, { waitUntil: "networkidle" });
        await op.getByLabel("受取人のメールアドレス").fill("viewer@example.com");
        await op.getByLabel("受取人の名前（任意）").fill("閲覧 太郎");
        await click(op, "受取人を追加");
        await waitText(op, "viewer@example.com");
        await check("担当者: 契約に受取人を 1 人足せる", await hasText(op, "閲覧 太郎"));

        await owner.goto("/", { waitUntil: "networkidle" });
        await waitText(owner, "E2E 担当者の契約");
        const row = owner.locator("table tbody tr").filter({ hasText: "E2E 担当者の契約" });
        await check("所有者: ダッシュボードに担当者の契約が担当者つきで出る", (await row.innerText()).includes("佐々木 次郎"));
      });

      await test.step("監査ログ", async () => {
        // Pages of 5 records, so the second one is read with 「さらに読み込む」.
        const pattern = "**/api/v1/audit/events*";
        await owner.route(pattern, (route) => {
          const url = new URL(route.request().url());
          url.searchParams.set("limit", "5");
          return route.continue({ url: url.toString() });
        });
        // Through the menu, not goto: a reload would drop the cached CSRF token.
        await owner.getByRole("link", { name: "監査ログ" }).click();
        await waitText(owner, "VALID");
        const rows = owner.locator("table tbody tr");
        await expect(rows).toHaveCount(5);
        await check("監査ログ: イベントが日本語名と記録上の種別の両方で出る", /[ぁ-んァ-ヶ一-龠].*\n+[A-Z_]+/.test(await rows.first().locator("td").nth(1).innerText()));
        await click(owner, "さらに読み込む");
        await expect(rows).toHaveCount(10);
        await owner.unroute(pattern);
        const seqs = (await owner.locator("table tbody tr td:first-child").allInnerTexts()).map(Number);
        await check(
          "監査ログ: 新しい順に 1 ページずつ出て、「さらに読み込む」で続きが番号の抜けなく出る",
          seqs.every((s, i) => i === 0 || s === seqs[i - 1]! - 1),
          seqs.join(",")
        );
      });

      await test.step("12. favicon とログアウト", async () => {
        const icon = await owner.evaluate(async () => {
          const href = document.querySelector('link[rel="icon"]')?.getAttribute("href");
          if (!href) return "no icon link";
          const res = await fetch(href);
          return `${res.status} ${res.headers.get("content-type")}`;
        });
        await check("favicon: アイコンの link があり、SVG が 200 で返る", /^200 image\/svg\+xml/.test(icon), icon);
        // /auth/* allows 30 requests a minute per IP; this late in the run the window can be full.
        let out = await api(owner, "POST", "/auth/logout", {});
        for (let i = 0; i < 4 && out.status === 429; i++) {
          await new Promise((r) => setTimeout(r, 20_000));
          out = await api(owner, "POST", "/auth/logout", {});
        }
        await check("ログアウトできる", out.status === 200, `status=${out.status}`);
      });
    } finally {
      await test.info().attach("console-errors", { body: consoleErrors.join("\n"), contentType: "text/plain" });
      await check("画面: 捕まらない JavaScript の例外が出ない", pageErrors.length === 0, pageErrors.join(" / "));
    }
  });
});
