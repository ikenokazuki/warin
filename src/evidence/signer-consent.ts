import { verifyAuthenticationResponse, type AuthenticationResponseJSON } from "@simplewebauthn/server";
import { canonicalizeJcs } from "../crypto/canonicalization.ts";
import { sha256Hex, timingSafeEqualHex } from "../crypto/hashing.ts";
import { PQ_CONTEXTS, signerKeyFingerprint, verifyMlDsa65 } from "../crypto/pqc/mldsa.ts";
import type { SignerConsentManifest } from "./package.ts";
import type { TrustBundleVerifyStatus } from "./verifier.ts";

export const SIGNER_CONSENT_FILE_NAMES = {
  intentJson: "intent.json",
  stampsConfigJson: "stamps-config.json",
  clientDataJson: "webauthn-client-data.json",
  authenticatorData: "webauthn-authenticator-data.bin",
  signature: "webauthn-signature.bin",
  credentialPublicKeyCose: "webauthn-credential-public-key.cose",
  credentialRecordJson: "webauthn-credential.json",
  mldsa65PublicKey: "mldsa65-public-key.bin",
  mldsa65Signature: "mldsa65-signature.bin",
} as const;

/** Only a signer whose intent says "confirmed" has these: the minimized mail and the DKIM key record (TXT) it verified with. */
export const EMAIL_CONFIRMATION_FILE_NAMES = { mail: "email-confirmation.eml", keyRecord: "email-dkim-key.txt" } as const;

export interface SignerConsentFiles {
  intentJson: Uint8Array;
  stampsConfigJson: Uint8Array;
  clientDataJson: Uint8Array;
  authenticatorData: Uint8Array;
  signature: Uint8Array;
  credentialPublicKeyCose: Uint8Array;
  credentialRecordJson: Uint8Array;
  mldsa65PublicKey: Uint8Array;
  mldsa65Signature: Uint8Array;
}

const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;

const b64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
const utf8 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("utf8");

/**
 * Verifies one signer's consent without the server: the passkey assertion and the ML-DSA-65 signature
 * over the same intent. Whether the keys belong to the signer is decided by the package's external anchor.
 */
export async function verifySignerConsentOffline(opts: {
  files: SignerConsentFiles;
  manifest: SignerConsentManifest;
  signerId: string;
  sequence: number;
  frozenPdfSha256: string;
  contractId: string;
  documentVersion: number;
  /** Sequences of every signer the manifest lists; the intent must name exactly these. */
  signerSequences: number[];
  /** contract-sign-intent-v4 in jp-contract-evidence-v5; v3 in v4, and for a signer who consented before v5. */
  expectedIntentProtocol: "contract-sign-intent-v3" | "contract-sign-intent-v4";
}): Promise<{ status: TrustBundleVerifyStatus; reason: string; signerKeyFingerprint: string }> {
  const { files, manifest } = opts;
  const fingerprint = signerKeyFingerprint(files.credentialPublicKeyCose, files.mldsa65PublicKey);
  const invalid = (reason: string) => ({
    status: "invalid" as const,
    reason,
    signerKeyFingerprint: fingerprint,
  });

  try {
    if (!timingSafeEqualHex(sha256Hex(files.credentialPublicKeyCose), manifest.credential_public_key_sha256)) {
      return invalid("CREDENTIAL_PUBLIC_KEY_HASH_MISMATCH");
    }
    if (!timingSafeEqualHex(sha256Hex(files.mldsa65PublicKey), manifest.mldsa65_public_key_sha256)) {
      return invalid("PQ_PUBLIC_KEY_HASH_MISMATCH");
    }
    if (!timingSafeEqualHex(fingerprint, manifest.signer_key_fingerprint)) {
      return invalid("SIGNER_KEY_FINGERPRINT_MISMATCH");
    }
    if (!timingSafeEqualHex(sha256Hex(files.credentialRecordJson), manifest.credential_record_sha256)) {
      return invalid("CREDENTIAL_RECORD_HASH_MISMATCH");
    }

    // 1. intent.json is byte-exact what the manifest committed to
    const intentSha256 = sha256Hex(files.intentJson);
    if (!timingSafeEqualHex(intentSha256, manifest.intent_sha256)) return invalid("INTENT_HASH_MISMATCH");

    // 2. clientDataJSON binds the challenge to the intent
    const clientData = JSON.parse(utf8(files.clientDataJson)) as {
      type?: unknown;
      challenge?: unknown;
      origin?: unknown;
    };
    if (clientData.type !== "webauthn.get") return invalid("CLIENT_DATA_TYPE_MISMATCH");
    if (
      typeof clientData.challenge !== "string" ||
      Buffer.from(clientData.challenge, "base64url").toString("hex") !== intentSha256
    ) {
      return invalid("CHALLENGE_NOT_BOUND_TO_INTENT");
    }
    if (clientData.origin !== manifest.origin) return invalid("ORIGIN_MISMATCH");

    // 3. authenticatorData: rpIdHash, UP and UV
    const ad = files.authenticatorData;
    if (ad.length < 37) return invalid("AUTHENTICATOR_DATA_TOO_SHORT");
    if (!timingSafeEqualHex(Buffer.from(ad.subarray(0, 32)).toString("hex"), sha256Hex(manifest.rp_id))) {
      return invalid("RP_ID_HASH_MISMATCH");
    }
    const flags = ad[32]!;
    if ((flags & FLAG_USER_PRESENT) === 0 || (flags & FLAG_USER_VERIFIED) === 0) {
      return invalid("USER_PRESENCE_OR_VERIFICATION_FLAG_MISSING");
    }

    // 4. signature over authenticatorData || SHA-256(clientDataJSON) with the COSE key (ES256/RS256/EdDSA)
    const response: AuthenticationResponseJSON = {
      id: manifest.credential_id,
      rawId: manifest.credential_id,
      type: "public-key",
      response: {
        clientDataJSON: b64url(files.clientDataJson),
        authenticatorData: b64url(ad),
        signature: b64url(files.signature),
      },
      clientExtensionResults: {},
    };
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: b64url(Buffer.from(intentSha256, "hex")),
      expectedOrigin: manifest.origin,
      expectedRPID: manifest.rp_id,
      credential: {
        id: manifest.credential_id,
        publicKey: new Uint8Array(files.credentialPublicKeyCose),
        counter: 0,
      },
      requireUserVerification: true,
    });
    if (!verification.verified) return invalid("PASSKEY_SIGNATURE_INVALID");

    // 4b. ML-DSA-65 signature over the same intent hash with the signer's own PQ key
    if (
      !verifyMlDsa65(
        files.mldsa65Signature,
        new Uint8Array(Buffer.from(intentSha256, "hex")),
        files.mldsa65PublicKey,
        PQ_CONTEXTS.SIGNER_CONSENT
      )
    ) {
      return invalid("PQ_SIGNATURE_INVALID");
    }

    // 5. the intent is canonical JCS (one reading for every parser) and points at this contract,
    //    the frozen PDF and the exported stamp configuration
    const intentText = utf8(files.intentJson);
    const intent = JSON.parse(intentText) as {
      protocol?: unknown;
      envelopeId?: unknown;
      documentVersion?: unknown;
      documentSha256?: unknown;
      stampsConfigSha256?: unknown;
      rpId?: unknown;
      signer?: { signerId?: unknown; sequence?: unknown; keyFingerprint?: unknown };
      otherSigners?: Array<{ sequence?: unknown }>;
    };
    if (canonicalizeJcs(intent) !== intentText) return invalid("INTENT_NOT_CANONICAL_JCS");
    if (intent.protocol !== opts.expectedIntentProtocol) return invalid("INTENT_PROTOCOL_MISMATCH");
    if (intent.envelopeId !== opts.contractId) return invalid("INTENT_ENVELOPE_MISMATCH");
    if (intent.documentVersion !== opts.documentVersion) return invalid("INTENT_DOCUMENT_VERSION_MISMATCH");
    if (intent.rpId !== manifest.rp_id) return invalid("INTENT_RP_ID_MISMATCH");
    if (intent.documentSha256 !== opts.frozenPdfSha256) return invalid("INTENT_DOCUMENT_HASH_MISMATCH");
    const stampsSha256 = sha256Hex(files.stampsConfigJson);
    if (intent.stampsConfigSha256 !== stampsSha256 || stampsSha256 !== manifest.stamps_config_sha256) {
      return invalid("STAMPS_CONFIG_HASH_MISMATCH");
    }

    // 6. the intent belongs to this signer
    if (intent.signer?.signerId !== opts.signerId || intent.signer?.sequence !== opts.sequence) {
      return invalid("INTENT_SIGNER_MISMATCH");
    }
    // 6b. the parties the signer consented to are exactly the signers in the package
    const named = [intent.signer.sequence, ...(intent.otherSigners ?? []).map((s) => s.sequence)];
    const listed = [...opts.signerSequences].sort((a, b) => a - b);
    const namedSorted = [...named].sort((a, b) => Number(a) - Number(b));
    if (namedSorted.length !== listed.length || namedSorted.some((s, i) => s !== listed[i])) {
      return invalid("SIGNER_SET_MISMATCH");
    }
    // 7. the intent names exactly these two keys
    if (intent.signer?.keyFingerprint !== fingerprint) return invalid("INTENT_SIGNER_KEY_MISMATCH");
  } catch (err) {
    return invalid(`CONSENT_EVIDENCE_MALFORMED: ${err instanceof Error ? err.message : String(err)}`);
  }

  return {
    status: "valid",
    reason: "Passkey and ML-DSA-65 signatures verified over the intent",
    signerKeyFingerprint: fingerprint,
  };
}
