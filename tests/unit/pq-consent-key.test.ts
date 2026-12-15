import { describe, expect, spyOn, test } from "bun:test";
import type { AuthenticationResponseJSON } from "@simplewebauthn/browser";
import { canonicalizeJcs } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import {
  ML_DSA_65_PUBLIC_KEY_BYTES,
  ML_DSA_65_SIGNATURE_BYTES,
  PQ_CONTEXTS,
  signerKeyFingerprint,
  verifyMlDsa65,
} from "../../src/crypto/pqc/mldsa.ts";
import {
  PQ_CONTEXT_CONSENT,
  PQ_CONTEXT_ENROLL,
  PQ_PRF_SALT,
  PQ_PRF_SALT_HEX,
  derivePqConsentKey,
  signPqConsent,
  signPqEnroll,
  takePrfOutput,
  withoutPrfResults,
} from "../../web/src/lib/pq-consent-key.ts";
import { TestVirtualAuthenticator } from "../helpers/virtual-authenticator.ts";

const KNOWN_PK_SHA256 = "08b8ed016cdb8e01d0d0f763cc77615015e0212da1982c99c4a668251199303a";

describe("PQ consent key derived from the passkey PRF", () => {
  test("prf salt is sha256 of the label", () => {
    expect(PQ_PRF_SALT_HEX).toBe(sha256Hex("warin/pq-consent-key/v1"));
    expect(Buffer.from(PQ_PRF_SALT).toString("hex")).toBe(PQ_PRF_SALT_HEX);
  });

  test("known answer", async () => {
    const { publicKey, secretKey } = await derivePqConsentKey(new Uint8Array(32).fill(1));
    expect(publicKey.length).toBe(ML_DSA_65_PUBLIC_KEY_BYTES);
    expect(publicKey.length).toBe(1952);
    expect(secretKey.length).toBe(4032);
    expect(sha256Hex(publicKey)).toBe(KNOWN_PK_SHA256);
  });

  test("derivePqConsentKey zeroes the copy it hands to importKey", async () => {
    const handed: Uint8Array[] = [];
    const original = crypto.subtle.importKey.bind(crypto.subtle);
    const spy = spyOn(crypto.subtle, "importKey").mockImplementation(((format: string, data: BufferSource, ...rest: unknown[]) => {
      if (data instanceof Uint8Array) handed.push(data);
      return (original as (...a: unknown[]) => Promise<CryptoKey>)(format, data, ...rest);
    }) as typeof crypto.subtle.importKey);
    try {
      await derivePqConsentKey(new Uint8Array(32).fill(5));
    } finally {
      spy.mockRestore();
    }
    expect(handed.length).toBe(1);
    expect(handed[0]!.every((b) => b === 0)).toBe(true);
  });

  test("takePrfOutput zeroes the browser's PRF result after copying it", () => {
    const buffer = new Uint8Array(32).fill(9).buffer;
    const big = new Uint8Array(48).fill(8);
    const view = new Uint8Array(big.buffer, 8, 32);
    for (const first of [buffer, view]) {
      const { prfOutput } = takePrfOutput({
        id: "x",
        rawId: "x",
        type: "public-key",
        response: { clientDataJSON: "", authenticatorData: "", signature: "" },
        clientExtensionResults: { prf: { results: { first } } } as never,
      });
      expect(prfOutput?.length).toBe(32);
      expect(prfOutput!.every((b) => b !== 0)).toBe(true);
    }
    expect(new Uint8Array(buffer).every((b) => b === 0)).toBe(true);
    expect(view.every((b) => b === 0)).toBe(true);
    // Only the PRF bytes are wiped, not the rest of a larger buffer.
    expect(big.subarray(0, 8).every((b) => b === 8) && big.subarray(40).every((b) => b === 8)).toBe(true);
  });

  test("derivePqConsentKey zeroes the prf output it was given", async () => {
    const prf = new Uint8Array(32).fill(7);
    await derivePqConsentKey(prf);
    expect(prf.every((b) => b === 0)).toBe(true);
  });

  test("same prf output gives the same key, different gives different", async () => {
    const a1 = await derivePqConsentKey(new Uint8Array(32).fill(2));
    const a2 = await derivePqConsentKey(new Uint8Array(32).fill(2));
    const b = await derivePqConsentKey(new Uint8Array(32).fill(3));
    expect(sha256Hex(a1.publicKey)).toBe(sha256Hex(a2.publicKey));
    expect(sha256Hex(a1.publicKey)).not.toBe(sha256Hex(b.publicKey));
  });

  test("consent signature verifies on the server only with the consent context", async () => {
    const { publicKey, secretKey } = await derivePqConsentKey(new Uint8Array(32).fill(4));
    const intentHash = sha256Hex("intent");
    const sig = signPqConsent(secretKey, intentHash);
    expect(sig.length).toBe(ML_DSA_65_SIGNATURE_BYTES);
    expect(sig.length).toBe(3309);
    const msg = new Uint8Array(Buffer.from(intentHash, "hex"));
    expect(verifyMlDsa65(sig, msg, publicKey, PQ_CONTEXTS.SIGNER_CONSENT)).toBe(true);
    expect(verifyMlDsa65(sig, msg, publicKey, PQ_CONTEXTS.PQ_ENROLL)).toBe(false);
    expect(secretKey.every((b) => b === 0)).toBe(true);
  });

  test("enroll signature verifies on the server only with the enroll context", async () => {
    const { publicKey, secretKey } = await derivePqConsentKey(new Uint8Array(32).fill(5));
    const challenge = Buffer.from("enroll-challenge-bytes").toString("base64url");
    const sig = signPqEnroll(secretKey, challenge);
    const msg = new Uint8Array(Buffer.from(challenge, "base64url"));
    expect(verifyMlDsa65(sig, msg, publicKey, PQ_CONTEXTS.PQ_ENROLL)).toBe(true);
    expect(verifyMlDsa65(sig, msg, publicKey, PQ_CONTEXTS.SIGNER_CONSENT)).toBe(false);
  });

  test("web and server contexts are the same bytes", () => {
    expect(Buffer.from(PQ_CONTEXTS.SIGNER_CONSENT).toString("utf8")).toBe(PQ_CONTEXT_CONSENT);
    expect(Buffer.from(PQ_CONTEXTS.PQ_ENROLL).toString("utf8")).toBe(PQ_CONTEXT_ENROLL);
    expect(PQ_CONTEXT_CONSENT).toBe("warin-signer-consent-v1");
    expect(PQ_CONTEXT_ENROLL).toBe("warin-pq-enroll-v1");
  });

  test("takePrfOutput strips prf and keeps other results", () => {
    const buf = new Uint8Array(32).fill(9).buffer;
    const response = {
      id: "x",
      rawId: "x",
      type: "public-key",
      response: { clientDataJSON: "", authenticatorData: "", signature: "" },
      clientExtensionResults: { prf: { results: { first: buf } }, credProps: { rk: true } },
    } as unknown as AuthenticationResponseJSON;
    const out = takePrfOutput(response);
    const ext = out.response.clientExtensionResults as Record<string, unknown>;
    expect("prf" in ext).toBe(false);
    expect(ext.credProps).toEqual({ rk: true });
    expect(out.prfOutput).not.toBeNull();
    expect(Buffer.from(out.prfOutput!).equals(Buffer.alloc(32, 9))).toBe(true);
  });

  test("takePrfOutput returns null when the authenticator gave no prf", () => {
    const response = {
      id: "x",
      rawId: "x",
      type: "public-key",
      response: { clientDataJSON: "", authenticatorData: "", signature: "" },
      clientExtensionResults: {},
    } as unknown as AuthenticationResponseJSON;
    expect(takePrfOutput(response).prfOutput).toBeNull();
  });

  test("signer key fingerprint is sha256 of the JCS of both keys", () => {
    const cose = new Uint8Array([1, 2, 3, 250]);
    const pk = new Uint8Array([9, 8, 7, 255, 0]);
    const expected = sha256Hex(
      canonicalizeJcs({
        mldsa65PublicKey: Buffer.from(pk).toString("base64url"),
        passkeyPublicKey: Buffer.from(cose).toString("base64url"),
      })
    );
    expect(signerKeyFingerprint(cose, pk)).toBe(expected);
  });

  test("virtual authenticator prf is stable per credential and differs across credentials", async () => {
    const a = new TestVirtualAuthenticator();
    const b = new TestVirtualAuthenticator();
    const salt = PQ_PRF_SALT;
    expect(a.prf(salt).length).toBe(32);
    expect(Buffer.from(a.prf(salt)).equals(Buffer.from(a.prf(salt)))).toBe(true);
    expect(Buffer.from(a.prf(salt)).equals(Buffer.from(b.prf(salt)))).toBe(false);
  });
});

describe("withoutPrfResults", () => {
  test("removes prf.results and keeps prf.enabled", () => {
    const first = new Uint8Array([1, 2, 3]).buffer;
    const out = withoutPrfResults({
      clientExtensionResults: { prf: { enabled: true, results: { first } }, credProps: { rk: true } },
    });
    expect(out.clientExtensionResults as object).toEqual({ prf: { enabled: true }, credProps: { rk: true } });
  });
  test("zero-fills the results buffer", () => {
    const first = new Uint8Array([1, 2, 3]).buffer;
    const second = new Uint8Array([4, 5]);
    withoutPrfResults({ clientExtensionResults: { prf: { results: { first, second } } } });
    expect([...new Uint8Array(first)]).toEqual([0, 0, 0]);
    expect([...second]).toEqual([0, 0]);
  });
  test("returns the same content without prf", () => {
    expect(withoutPrfResults({ clientExtensionResults: {} })).toEqual({ clientExtensionResults: {} });
  });
});
