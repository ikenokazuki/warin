import { describe, expect, test } from "bun:test";
import {
  applyDkimKeyAnswers,
  dkimKeyLookupsOf,
  markDkimKeysNotChecked,
  matchDkimKeysWithDns,
  type EmailConfirmationCheck,
} from "../../src/evidence/email-check.ts";
import { buildFatalReport, type EvidenceVerificationReport } from "../../src/evidence/verifier.ts";

// RFC 8463's example key, and another 32-byte key.
const KEY = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
const OTHER = Buffer.alloc(32, 7).toString("base64");
const NAME = "sel._domainkey.example.jp";
const STORED = "鍵は保存されたものです。";

const check = (sequence: number, name?: string): EmailConfirmationCheck => ({
  signerId: `signer-${sequence}`,
  sequence,
  state: "confirmed",
  status: "indeterminate",
  detail: STORED,
  nameClass: "domain",
  dkimDomain: "example.jp",
  ...(name ? { keyLookup: { name, storedPublicKey: KEY } } : {}),
});

function reportOf(emailConfirmations: EmailConfirmationCheck[]): EvidenceVerificationReport {
  const r = buildFatalReport("2026-12-16T00:00:00.000Z", "unused", "indeterminate");
  return { ...r, overallStatus: "valid", checks: { ...r.checks, emailConfirmations } };
}

describe("dkim key answers", () => {
  test("marks valid when the DNS key matches", () => {
    // DNS may split p= with spaces, and the name may hold other TXT records.
    const answer = { name: NAME, records: ["v=spf1 -all", `v=DKIM1; k=ed25519; p=${KEY.slice(0, 20)} ${KEY.slice(20)}`] };
    const out = applyDkimKeyAnswers(reportOf([check(1, NAME)]), [answer]);
    expect(out.checks.emailConfirmations[0]).toMatchObject({ status: "valid", detail: "今の DNS の鍵と一致しました。" });
    expect(out.overallStatus).toBe("valid");
  });

  test("stays indeterminate when the DNS key differs", () => {
    const out = applyDkimKeyAnswers(reportOf([check(1, NAME)]), [{ name: NAME, records: [`v=DKIM1; k=ed25519; p=${OTHER}`] }]);
    expect(out.checks.emailConfirmations[0]).toMatchObject({ status: "indeterminate", detail: `${STORED}今の DNS に同じ鍵がありません。` });
  });

  test("says the key is not in DNS on a not-found answer", () => {
    for (const code of ["ENOTFOUND", "ENODATA"]) {
      const out = applyDkimKeyAnswers(reportOf([check(1, NAME)]), [{ name: NAME, error: `queryTxt ${code}`, code }]);
      expect(out.checks.emailConfirmations[0]).toMatchObject({ status: "indeterminate", detail: `${STORED}今の DNS に同じ鍵がありません。` });
    }
  });

  test("says DNS could not be looked up on any other error", async () => {
    const dnsError = (code?: string) => async (): Promise<string[]> => {
      throw Object.assign(new Error(`queryTxt ${code ?? "failed"} ${NAME}.`), code ? { code } : {});
    };
    const timeout = await matchDkimKeysWithDns(reportOf([check(1, NAME)]), dnsError("ETIMEOUT"));
    expect(timeout.checks.emailConfirmations[0]).toMatchObject({ status: "indeterminate", detail: `${STORED}DNS を引けませんでした（ETIMEOUT）。` });
    const noCode = await matchDkimKeysWithDns(reportOf([check(1, NAME)]), dnsError());
    expect(noCode.checks.emailConfirmations[0]).toMatchObject({ status: "indeterminate", detail: `${STORED}DNS を引けませんでした（エラー）。` });
    const notFound = await matchDkimKeysWithDns(reportOf([check(1, NAME)]), dnsError("ENOTFOUND"));
    expect(notFound.checks.emailConfirmations[0]!.detail).toBe(`${STORED}今の DNS に同じ鍵がありません。`);
    const same = await matchDkimKeysWithDns(reportOf([check(1, NAME)]), async () => [`v=DKIM1; k=ed25519; p=${KEY}`]);
    expect(same.checks.emailConfirmations[0]).toMatchObject({ status: "valid", detail: "今の DNS の鍵と一致しました。" });
  });

  test("caps lookups at 16 names", () => {
    const names = Array.from({ length: 20 }, (_, i) => `s${i}._domainkey.example.jp`);
    const report = reportOf([...names, ...names].map((n, i) => check(i + 1, n)));
    expect(dkimKeyLookupsOf(report)).toEqual(names.slice(0, 16));
  });

  test("never touches checks without keyLookup", () => {
    const untouched: EmailConfirmationCheck[] = [
      { signerId: "a", sequence: 1, state: "skipped", status: "indeterminate", detail: "メールの確認なし（相手方が送れないを選択）" },
      { signerId: "b", sequence: 2, state: "not_applicable", status: "indeterminate", detail: "対象外（メールの確認は使われていません）" },
      { ...check(3), nameClass: "unknown", detail: "この版の検証器が知らない、署名の名義とアドレスの組です。" },
    ];
    const report = reportOf([...untouched, check(4, NAME)]);
    expect(dkimKeyLookupsOf(report)).toEqual([NAME]);
    const answered = applyDkimKeyAnswers(report, [{ name: NAME, records: [`v=DKIM1; k=ed25519; p=${KEY}`] }]);
    const marked = markDkimKeysNotChecked(report, "DNS を引いていません（--offline）。");
    expect(answered.checks.emailConfirmations.slice(0, 3)).toEqual(untouched);
    expect(marked.checks.emailConfirmations.slice(0, 3)).toEqual(untouched);
    expect(marked.checks.emailConfirmations[3]!.detail).toBe(`${STORED}DNS を引いていません（--offline）。`);
  });
});
