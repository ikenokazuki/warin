import { describe, expect, test } from "bun:test";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type WebAuthnCredential,
} from "@simplewebauthn/server";
import * as cborg from "cborg";
import * as crypto from "node:crypto";

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

/**
 * RFC 8785 minimal JCS canonical JSON serializer for flat/nested JSON objects
 */
function canonicalJson(val: unknown): string {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return "[" + val.map((item) => canonicalJson(item)).join(",") + "]";
  }
  const obj = val as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return (
    "{" +
    keys
      .filter((k) => obj[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`)
      .join(",") +
    "}"
  );
}

/**
 * Minimal software virtual WebAuthn authenticator (ES256 / P-256)
 */
class VirtualPasskeyAuthenticator {
  private privateKey!: CryptoKey;
  private publicKeyX!: Uint8Array;
  private publicKeyY!: Uint8Array;
  public credentialId: Uint8Array;
  public counter = 0;

  constructor() {
    this.credentialId = crypto.randomBytes(32);
  }

  async init(): Promise<void> {
    const kp = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    )) as CryptoKeyPair;
    this.privateKey = kp.privateKey;
    const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    this.publicKeyX = Buffer.from(jwk.x!, "base64url");
    this.publicKeyY = Buffer.from(jwk.y!, "base64url");
  }

  private buildCosePublicKey(): Uint8Array {
    // COSE EC2 P-256 ES256 key map with integer keys
    const map = new Map<number, unknown>([
      [1, 2], // kty: EC2
      [3, -7], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, this.publicKeyX],
      [-3, this.publicKeyY],
    ]);
    return cborg.encode(map);
  }

  async createRegistrationResponse(opts: {
    challenge: string;
    origin: string;
    rpId: string;
    uv?: boolean;
  }) {
    const uv = opts.uv ?? true;
    const clientData = {
      type: "webauthn.create",
      challenge: opts.challenge,
      origin: opts.origin,
      crossOrigin: false,
    };
    const clientDataJSON = Buffer.from(JSON.stringify(clientData), "utf8");
    const rpIdHash = crypto.createHash("sha256").update(opts.rpId).digest();

    // flags: UP (0x01) | UV (0x04 if uv) | AT (0x40) | BE (0x08) | BS (0x10)
    const flags = 0x01 | (uv ? 0x04 : 0x00) | 0x40;
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(this.counter, 0);
    const aaguid = Buffer.alloc(16, 0);
    const credLen = Buffer.alloc(2);
    credLen.writeUInt16BE(this.credentialId.length, 0);
    const coseKey = this.buildCosePublicKey();

    const authData = Buffer.concat([
      rpIdHash,
      Buffer.from([flags]),
      signCount,
      aaguid,
      credLen,
      this.credentialId,
      coseKey,
    ]);

    const attestationObject = cborg.encode({
      fmt: "none",
      attStmt: {},
      authData: new Uint8Array(authData),
    });

    const idB64 = toBase64Url(this.credentialId);
    return {
      id: idB64,
      rawId: idB64,
      type: "public-key" as const,
      response: {
        clientDataJSON: toBase64Url(clientDataJSON),
        attestationObject: toBase64Url(attestationObject),
        transports: ["internal" as const],
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform" as const,
    };
  }

  async createAssertionResponse(opts: {
    challenge: string;
    origin: string;
    rpId: string;
    uv?: boolean;
  }) {
    const uv = opts.uv ?? true;
    this.counter += 1;
    const clientData = {
      type: "webauthn.get",
      challenge: opts.challenge,
      origin: opts.origin,
      crossOrigin: false,
    };
    const clientDataJSON = Buffer.from(JSON.stringify(clientData), "utf8");
    const clientDataHash = crypto.createHash("sha256").update(clientDataJSON).digest();
    const rpIdHash = crypto.createHash("sha256").update(opts.rpId).digest();

    const flags = 0x01 | (uv ? 0x04 : 0x00);
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(this.counter, 0);
    const authenticatorData = Buffer.concat([rpIdHash, Buffer.from([flags]), signCount]);

    const signedPayload = Buffer.concat([authenticatorData, clientDataHash]);
    // WebCrypto ECDSA produces raw IEEE P1363 (r || s, 64 bytes); WebAuthn expects ASN.1 DER
    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.privateKey, signedPayload)
    );
    const derSig = rawEcdsaToDer(rawSig);

    const idB64 = toBase64Url(this.credentialId);
    return {
      id: idB64,
      rawId: idB64,
      type: "public-key" as const,
      response: {
        clientDataJSON: toBase64Url(clientDataJSON),
        authenticatorData: toBase64Url(authenticatorData),
        signature: toBase64Url(derSig),
        userHandle: toBase64Url(Buffer.from("signer-user-1")),
      },
      clientExtensionResults: {},
      authenticatorAttachment: "platform" as const,
    };
  }
}

function rawEcdsaToDer(raw: Uint8Array): Uint8Array {
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    const trimmed = bytes.subarray(start);
    const needsPad = (trimmed[0]! & 0x80) !== 0;
    const out = new Uint8Array(2 + trimmed.length + (needsPad ? 1 : 0));
    out[0] = 0x02;
    out[1] = trimmed.length + (needsPad ? 1 : 0);
    if (needsPad) {
      out[2] = 0x00;
      out.set(trimmed, 3);
    } else {
      out.set(trimmed, 2);
    }
    return out;
  };
  const r = encodeInt(raw.subarray(0, 32));
  const s = encodeInt(raw.subarray(32, 64));
  const seq = new Uint8Array(2 + r.length + s.length);
  seq[0] = 0x30;
  seq[1] = r.length + s.length;
  seq.set(r, 2);
  seq.set(s, 2 + r.length);
  return seq;
}

describe("PoC-3: @simplewebauthn/server v14 Bun compatibility & intent binding", () => {
  const rpID = "contract.example.jp";
  const expectedOrigin = "https://contract.example.jp";
  const rpName = "Japanese Contract Infra";

  test("Registration, intent-bound authentication, and all negative security checks", async () => {
    const auth = new VirtualPasskeyAuthenticator();
    await auth.init();

    // 1. Registration with userVerification: required
    const regOpts = await generateRegistrationOptions({
      rpName,
      rpID,
      userName: "tanaka@counterparty.example.jp",
      userDisplayName: "Tanaka Taro",
      attestationType: "none",
      authenticatorSelection: {
        userVerification: "required",
        residentKey: "preferred",
      },
    });

    const regResp = await auth.createRegistrationResponse({
      challenge: regOpts.challenge,
      origin: expectedOrigin,
      rpId: rpID,
      uv: true,
    });

    const regVerify = await verifyRegistrationResponse({
      response: regResp,
      expectedChallenge: regOpts.challenge,
      expectedOrigin,
      expectedRPID: rpID,
      requireUserVerification: true,
    });

    expect(regVerify.verified).toBe(true);
    expect(regVerify.registrationInfo).toBeDefined();

    const storedCred: WebAuthnCredential = {
      id: regVerify.registrationInfo!.credential.id,
      publicKey: regVerify.registrationInfo!.credential.publicKey,
      counter: regVerify.registrationInfo!.credential.counter,
      ...(regVerify.registrationInfo!.credential.transports
        ? { transports: regVerify.registrationInfo!.credential.transports }
        : {}),
    };

    // 2. Intent-bound authentication challenge lifecycle
    interface ChallengeRecord {
      challenge: string;
      intentHash: string;
      documentVersion: number;
      documentSha256: string;
      expiresAtMs: number;
      consumed: boolean;
    }

    const intentPayload = {
      protocol: "contract-sign-intent-v1",
      envelopeId: "env-001",
      signerId: "signer-001",
      documentVersion: 1,
      documentSha256: "a".repeat(64),
      signerDisplayName: "Tanaka Taro",
      counterpartyName: "Example KK",
      action: "APPROVE_AND_SIGN",
      nonce: toBase64Url(crypto.randomBytes(16)),
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
    };
    const intentHash = crypto
      .createHash("sha256")
      .update(canonicalJson(intentPayload))
      .digest("hex");

    const authOpts = await generateAuthenticationOptions({
      rpID,
      userVerification: "required",
      allowCredentials: [
        {
          id: storedCred.id,
          ...(storedCred.transports ? { transports: storedCred.transports } : {}),
        },
      ],
    });

    const challengeStore = new Map<string, ChallengeRecord>();
    challengeStore.set(authOpts.challenge, {
      challenge: authOpts.challenge,
      intentHash,
      documentVersion: 1,
      documentSha256: "a".repeat(64),
      expiresAtMs: Date.now() + 300_000,
      consumed: false,
    });

    const verifyIntentAssertion = async (
      response: Awaited<ReturnType<VirtualPasskeyAuthenticator["createAssertionResponse"]>>,
      challengeKey: string,
      currentDocSha256: string,
      nowMs = Date.now()
    ) => {
      const rec = challengeStore.get(challengeKey);
      if (!rec) throw new Error("CHALLENGE_NOT_FOUND");
      if (rec.consumed) throw new Error("CHALLENGE_REPLAYED");
      if (nowMs > rec.expiresAtMs) throw new Error("CHALLENGE_EXPIRED");
      if (rec.documentSha256 !== currentDocSha256) throw new Error("DOCUMENT_CHANGED");

      const res = await verifyAuthenticationResponse({
        response,
        expectedChallenge: rec.challenge,
        expectedOrigin,
        expectedRPID: rpID,
        credential: storedCred,
        requireUserVerification: true,
      });
      if (res.verified) {
        rec.consumed = true;
        storedCred.counter = res.authenticationInfo.newCounter;
      }
      return res;
    };

    // Negative 1: UV=0 must fail
    const noUvResp = await auth.createAssertionResponse({
      challenge: authOpts.challenge,
      origin: expectedOrigin,
      rpId: rpID,
      uv: false,
    });
    await expect(verifyIntentAssertion(noUvResp, authOpts.challenge, "a".repeat(64))).rejects.toThrow();

    // Negative 2: Wrong origin must fail
    const badOriginResp = await auth.createAssertionResponse({
      challenge: authOpts.challenge,
      origin: "https://phishing.example.com",
      rpId: rpID,
      uv: true,
    });
    await expect(
      verifyIntentAssertion(badOriginResp, authOpts.challenge, "a".repeat(64))
    ).rejects.toThrow();

    // Negative 3: Wrong rpID must fail
    const badRpResp = await auth.createAssertionResponse({
      challenge: authOpts.challenge,
      origin: expectedOrigin,
      rpId: "other.example.jp",
      uv: true,
    });
    await expect(
      verifyIntentAssertion(badRpResp, authOpts.challenge, "a".repeat(64))
    ).rejects.toThrow();

    // Negative 4: Expired challenge must fail
    const validResp = await auth.createAssertionResponse({
      challenge: authOpts.challenge,
      origin: expectedOrigin,
      rpId: rpID,
      uv: true,
    });
    await expect(
      verifyIntentAssertion(validResp, authOpts.challenge, "a".repeat(64), Date.now() + 600_000)
    ).rejects.toThrow("CHALLENGE_EXPIRED");

    // Negative 5: Document modified after challenge issued must fail
    await expect(
      verifyIntentAssertion(validResp, authOpts.challenge, "b".repeat(64))
    ).rejects.toThrow("DOCUMENT_CHANGED");

    // Positive: Valid assertion passes and consumes challenge
    const okRes = await verifyIntentAssertion(validResp, authOpts.challenge, "a".repeat(64));
    expect(okRes.verified).toBe(true);
    expect(okRes.authenticationInfo.userVerified).toBe(true);

    // Negative 6: Replay of same challenge must fail
    await expect(
      verifyIntentAssertion(validResp, authOpts.challenge, "a".repeat(64))
    ).rejects.toThrow("CHALLENGE_REPLAYED");
  });
});
