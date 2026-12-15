import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import type {
  AuthenticationResponseJSON,
  CredentialCreationOptions,
  CredentialRequestOptions,
} from "@simplewebauthn/browser";

// The signer's ML-DSA-65 key is derived in the browser from the passkey PRF output.
// The PRF output, the seed and the secret key never leave this module.

/** SHA-256("warin/pq-consent-key/v1"). Fixed: changing it changes every signer key. */
export const PQ_PRF_SALT_HEX = "19691fb83665780e04fa1ed7b40ac637a1aa59f8fe32ab9a9324158d2e164571";
export const PQ_PRF_SALT: Uint8Array = hexToBytes(PQ_PRF_SALT_HEX);

export const PQ_CONTEXT_CONSENT = "warin-signer-consent-v1";
export const PQ_CONTEXT_ENROLL = "warin-pq-enroll-v1";

const SEED_INFO = new TextEncoder().encode("warin ml-dsa-65 seed v1");

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function base64UrlToBytes(value: string): Uint8Array {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Standard base64 (the API takes ML-DSA keys and signatures in this form). */
export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export async function derivePqConsentKey(
  prfOutput: Uint8Array
): Promise<{ publicKey: Uint8Array; secretKey: Uint8Array }> {
  const raw = new Uint8Array(prfOutput);
  prfOutput.fill(0);
  let ikm: CryptoKey;
  try {
    ikm = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits"]);
  } finally {
    raw.fill(0);
  }
  const seed = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: SEED_INFO },
      ikm,
      256
    )
  );
  try {
    const { publicKey, secretKey } = ml_dsa65.keygen(seed);
    return { publicKey, secretKey };
  } finally {
    seed.fill(0);
  }
}

function signAndWipe(secretKey: Uint8Array, message: Uint8Array, context: string): Uint8Array {
  try {
    return ml_dsa65.sign(message, secretKey, { context: new TextEncoder().encode(context) });
  } finally {
    secretKey.fill(0);
  }
}

/** Signs the 32-byte intent hash. Wipes secretKey. */
export function signPqConsent(secretKey: Uint8Array, intentSha256Hex: string): Uint8Array {
  if (!/^[0-9a-f]{64}$/.test(intentSha256Hex)) throw new Error("intent hash must be 64 hex characters");
  return signAndWipe(secretKey, hexToBytes(intentSha256Hex), PQ_CONTEXT_CONSENT);
}

/** Signs the enrollment challenge bytes. Wipes secretKey. */
export function signPqEnroll(secretKey: Uint8Array, challengeB64url: string): Uint8Array {
  return signAndWipe(secretKey, base64UrlToBytes(challengeB64url), PQ_CONTEXT_ENROLL);
}

export function withPrfCreate(options: CredentialCreationOptions): CredentialCreationOptions {
  if (!options.publicKey) return options;
  return {
    ...options,
    publicKey: { ...options.publicKey, extensions: { ...options.publicKey.extensions, prf: {} } },
  };
}

export function withPrfGet(options: CredentialRequestOptions): CredentialRequestOptions {
  if (!options.publicKey) return options;
  return {
    ...options,
    publicKey: {
      ...options.publicKey,
      extensions: { ...options.publicKey.extensions, prf: { eval: { first: new Uint8Array(PQ_PRF_SALT) } } },
    },
  };
}

/** Removes the PRF result from the response (it must not reach the server) and returns it separately. */
export function takePrfOutput(response: AuthenticationResponseJSON): {
  response: AuthenticationResponseJSON;
  prfOutput: Uint8Array | null;
} {
  const { prf, ...rest } = response.clientExtensionResults as Record<string, unknown> & {
    prf?: { results?: { first?: ArrayBuffer | ArrayBufferView } };
  };
  const first = prf?.results?.first;
  let prfOutput: Uint8Array | null = null;
  // Copy the PRF bytes, then wipe the browser's buffer so only the returned copy (wiped by derivePqConsentKey) holds them.
  const source =
    first instanceof ArrayBuffer
      ? new Uint8Array(first)
      : first && ArrayBuffer.isView(first)
        ? new Uint8Array(first.buffer, first.byteOffset, first.byteLength)
        : null;
  if (source) {
    prfOutput = new Uint8Array(source);
    source.fill(0);
  }
  return { response: { ...response, clientExtensionResults: rest }, prfOutput };
}

/** Registration responses must not carry PRF output: drops prf.results (wiping the buffers) and keeps the rest. */
export function withoutPrfResults<T extends { clientExtensionResults: object }>(response: T): T {
  const { prf, ...rest } = response.clientExtensionResults as Record<string, unknown> & {
    prf?: { results?: Record<string, unknown> } & Record<string, unknown>;
  };
  if (!prf) return response;
  const { results, ...prfRest } = prf;
  for (const v of Object.values(results ?? {})) {
    if (v instanceof ArrayBuffer) new Uint8Array(v).fill(0);
    else if (ArrayBuffer.isView(v)) new Uint8Array(v.buffer, v.byteOffset, v.byteLength).fill(0);
  }
  return { ...response, clientExtensionResults: { ...rest, prf: prfRest } };
}
