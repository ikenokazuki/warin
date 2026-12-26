import { describe, expect, test } from "bun:test";
import { createSigningIntentChallenge } from "../../src/contracts/workflow.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { intentMismatch, sha256HexOf, type IntentToCheck } from "../../web/src/lib/signing-check.ts";
import { callApi, createFrozenContract, createTestEnv, registerSignerPasskey } from "../helpers/app-fixture.ts";

// Names a canonicalizer could get wrong: a surrogate pair, a combining mark, quotes and a backslash.
const party = { displayName: '佐藤 😀 か\u3099 "花\\子"', organizationName: "相手方株式会社", email: "sato@example.jp" };

/** The intent as the browser gets it (through JSON), and the PDF the signer's page downloads. */
async function received(prefix: string): Promise<{ intent: IntentToCheck; viewed: string }> {
  const env = await createTestEnv(prefix);
  try {
    const fc = await createFrozenContract(env, { parties: [party, { ...party, email: "suzuki@example.jp" }] });
    const token = fc.signers[0]!.inviteToken;
    await registerSignerPasskey(env, token);
    const pdf = new Uint8Array(await (await callApi(env.app, `/sign/${token}/document`)).arrayBuffer());
    const intent = JSON.parse(JSON.stringify(await createSigningIntentChallenge(env.deps, { inviteToken: token }))) as IntentToCheck;
    return { intent, viewed: await sha256HexOf(pdf) };
  } finally {
    env.close();
  }
}

describe("what the signer saw is what the passkey signs", () => {
  test("accepts the intent the server really sends for the PDF it really serves", async () => {
    const { intent, viewed } = await received("signing-check-ok");
    expect(await intentMismatch(intent, viewed)).toBeNull();
  });

  test("refuses an intent over another document than the one shown", async () => {
    const { intent } = await received("signing-check-doc");
    expect(await intentMismatch(intent, sha256Hex("another PDF"))).toContain("表示した文書");
  });

  test("refuses an intent whose shown content is not what its hash covers", async () => {
    const { intent, viewed } = await received("signing-check-content");
    const shown = { ...intent, intentPayload: { ...intent.intentPayload, contractTitle: "別の契約" } };
    expect(await intentMismatch(shown, viewed)).toContain("署名する内容");
  });

  test("refuses a passkey challenge that is not the intent's hash", async () => {
    const { intent, viewed } = await received("signing-check-challenge");
    const swapped = { ...intent, webauthn: { ...intent.webauthn, options: { ...intent.webauthn.options, challenge: "A".repeat(43) } } };
    expect(await intentMismatch(swapped, viewed)).toContain("署名する内容");
  });
});
