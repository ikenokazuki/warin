import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { canonicalizeJcs } from "../canonicalization.ts";
import { sha256Hex } from "../hashing.ts";

/** Contexts of the signer's own ML-DSA-65 key (derived in the browser from the passkey PRF). */
export const PQ_CONTEXTS = {
  SIGNER_CONSENT: new TextEncoder().encode("warin-signer-consent-v1"),
  PQ_ENROLL: new TextEncoder().encode("warin-pq-enroll-v1"),
} as const;

export const ML_DSA_65_ALGORITHM = "ML-DSA-65" as const;
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
export const ML_DSA_65_SIGNATURE_BYTES = 3309;

/** One fingerprint for a signer's key pair: the passkey (COSE) and the ML-DSA-65 public key. */
export function signerKeyFingerprint(passkeyPublicKeyCose: Uint8Array, mldsa65PublicKey: Uint8Array): string {
  return sha256Hex(
    canonicalizeJcs({
      mldsa65PublicKey: Buffer.from(mldsa65PublicKey).toString("base64url"),
      passkeyPublicKey: Buffer.from(passkeyPublicKeyCose).toString("base64url"),
    })
  );
}

export function verifyMlDsa65(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
  context: Uint8Array
): boolean {
  try {
    return ml_dsa65.verify(signature, message, publicKey, { context });
  } catch {
    return false;
  }
}
