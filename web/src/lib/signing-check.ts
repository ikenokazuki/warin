import { bufferToBase64URLString } from "@simplewebauthn/browser";
import { canonicalizeJcs } from "../../../src/crypto/canonicalization.ts";

/** The parts of the signing intent response that decide what the passkey signs. */
export interface IntentToCheck {
  canonicalIntentHash: string;
  intentPayload: { documentSha256: string };
  webauthn: { options: { challenge: string } };
}

const sha256 = async (bytes: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)));
const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

export const sha256HexOf = async (bytes: Uint8Array): Promise<string> => hex(await sha256(bytes));

/**
 * Why this intent must not be signed, or null: it has to name the PDF the signer was shown, and the value both keys sign
 * has to be the hash of the content on the screen. Catches a server that mixes documents up; a server that serves
 * altered JavaScript can remove this check.
 */
export async function intentMismatch(intent: IntentToCheck, viewedSha256: string): Promise<string | null> {
  if (intent.intentPayload.documentSha256 !== viewedSha256) {
    return "表示した文書と、署名する文書が違います。署名せずに、発行者に連絡してください。";
  }
  const signed = await sha256(new TextEncoder().encode(canonicalizeJcs(intent.intentPayload)));
  if (hex(signed) !== intent.canonicalIntentHash || bufferToBase64URLString(signed.buffer) !== intent.webauthn.options.challenge) {
    return "画面に出す内容と、署名する内容が違います。署名せずに、発行者に連絡してください。";
  }
  return null;
}
