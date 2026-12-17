import { describe, expect, test } from "bun:test";
import { mailFailureHint } from "../../web/src/lib/mail-failure-text.ts";

describe("mail failure hint", () => {
  const cases: Array<[string, string | null, string]> = [
    ["535 5.7.8 Authentication failed", "AUTH", "ユーザー名かパスワード"],
    ["Invalid login", "AUTH", "ユーザー名かパスワード"],
    ["STARTTLS is required", null, "暗号化（TLS）"],
    ["self-signed certificate", null, "暗号化（TLS）"],
    ["connect ECONNREFUSED 192.0.2.1:587", null, "中継先につながりませんでした"],
    ["getaddrinfo ENOTFOUND smtp.example.jp", null, "中継先につながりませんでした"],
    ["Connection timeout", null, "中継先につながりませんでした"],
    ["550 5.7.1 sender not allowed", "MAIL FROM", "差出人を断りました"],
    ["554 rejected", "MAIL FROM", "差出人を断りました"],
    ["452 mailbox full", "RCPT TO", "中継先の応答を確かめてください"],
  ];
  for (const [response, command, expected] of cases) {
    test(`${response}`, () => expect(mailFailureHint(response, command)).toContain(expected));
  }
  test("first match wins: AUTH before TLS", () => expect(mailFailureHint("535 TLS auth", null)).toContain("ユーザー名"));
});
