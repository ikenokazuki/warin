import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { sha256Hex } from "../hashing.ts";

export const PQC_CONTEXTS = {
  EVIDENCE_MANIFEST: new TextEncoder().encode("jp-contract-evidence-manifest-v1"),
  STAGE_ATTESTATION: new TextEncoder().encode("jp-contract-stage-attestation-v1"),
  AUDIT_CHECKPOINT: new TextEncoder().encode("jp-contract-audit-checkpoint-v1"),
} as const;

export const ML_DSA_65_ALGORITHM = "ML-DSA-65" as const;

export interface MlDsaKeyPair {
  algorithm: typeof ML_DSA_65_ALGORITHM;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export function generateMlDsaKeyPair(seed?: Uint8Array): MlDsaKeyPair {
  const kp = ml_dsa65.keygen(seed);
  return {
    algorithm: ML_DSA_65_ALGORITHM,
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
  };
}

export function signMlDsa65(
  message: Uint8Array,
  secretKey: Uint8Array,
  context: Uint8Array
): Uint8Array {
  return ml_dsa65.sign(message, secretKey, { context });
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

export function publicKeyFingerprintSha256(publicKey: Uint8Array): string {
  return sha256Hex(publicKey);
}

export type TrustBundleVerifyStatus = "valid" | "invalid" | "indeterminate";

export interface TrustBundleVerifyResult {
  status: TrustBundleVerifyStatus;
  publicKeyFingerprint: string;
  reason: string;
}

/**
 * Verifies an ML-DSA-65 signature AND checks whether the public key fingerprint
 * is present in an externally supplied Trust Bundle.
 */
export function verifyWithTrustBundle(opts: {
  signature: Uint8Array;
  message: Uint8Array;
  publicKey: Uint8Array;
  context: Uint8Array;
  trustedFingerprintsHex?: ReadonlySet<string>;
}): TrustBundleVerifyResult {
  const fp = publicKeyFingerprintSha256(opts.publicKey);
  const mathOk = verifyMlDsa65(opts.signature, opts.message, opts.publicKey, opts.context);
  if (!mathOk) {
    return {
      status: "invalid",
      publicKeyFingerprint: fp,
      reason: "ML_DSA_SIGNATURE_INVALID",
    };
  }
  if (!opts.trustedFingerprintsHex || opts.trustedFingerprintsHex.size === 0) {
    return {
      status: "indeterminate",
      publicKeyFingerprint: fp,
      reason: "NO_TRUST_BUNDLE_SUPPLIED",
    };
  }
  if (!opts.trustedFingerprintsHex.has(fp.toLowerCase())) {
    return {
      status: "indeterminate",
      publicKeyFingerprint: fp,
      reason: "PUBLIC_KEY_NOT_IN_TRUST_BUNDLE",
    };
  }
  return {
    status: "valid",
    publicKeyFingerprint: fp,
    reason: "VERIFIED_AGAINST_TRUST_BUNDLE",
  };
}
