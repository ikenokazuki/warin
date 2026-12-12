import { describe, expect, test } from "bun:test";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as cborg from "cborg";
import * as crypto from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const DOMAIN_CONTEXT = new TextEncoder().encode("jp-contract-evidence-v1");

// DER SPKI header for id-ml-dsa-65 (OID 2.16.840.1.101.3.4.3.18):
// SEQUENCE (30 82 07 B2)
//   SEQUENCE (30 0B)
//     OID 2.16.840.1.101.3.4.3.18 (06 09 60 86 48 01 65 03 04 03 12)
//   BIT STRING (03 82 07 A1 00) + 1952 bytes raw pubkey
const ML_DSA_65_SPKI_PREFIX = Buffer.from(
  "308207b2300b0609608648016503040312038207a100",
  "hex"
);

function canonicalJson(val: unknown): string {
  if (val === null || typeof val !== "object") {
    if (typeof val === "number" && !Number.isInteger(val)) {
      throw new Error("Non-integer float rejected in contract canonical payload");
    }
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

function encodeCanonicalCbor(obj: unknown): Uint8Array {
  return cborg.encode(obj, cborg.rfc8949EncodeOptions);
}

function runOpenssl(args: string[]): { status: number; stdout: string; stderr: string } {
  const escaped = args.map((a) => `'${a.replace(/'/g, "'\\''")}'`).join(" ");
  const res = spawnSync("nix-shell", ["-p", "openssl", "--run", `openssl ${escaped}`], {
    encoding: "utf8",
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

describe("PoC-4: ML-DSA-65 + OpenSSL 3.6.2 Interop + RFC 8949 CBOR + Trust Bundle", () => {
  test("ML-DSA-65 key lengths, deterministic seed, sign/verify, context & tamper detection", () => {
    const seed = new Uint8Array(32).fill(0x42);
    const keys1 = ml_dsa65.keygen(seed);
    const keys2 = ml_dsa65.keygen(seed);

    // Deterministic seed yields identical keys and FIPS 204 sizes
    expect(Buffer.from(keys1.publicKey).equals(Buffer.from(keys2.publicKey))).toBe(true);
    expect(keys1.publicKey.length).toBe(1952);
    expect(keys1.secretKey.length).toBe(4032);

    const manifest = encodeCanonicalCbor({
      protocol_version: "jp-contract-evidence-v1",
      envelope_id: "env-123",
      document_sha256: "deadbeef".repeat(8),
      amount_minor: 500000,
    });

    const sig = ml_dsa65.sign(manifest, keys1.secretKey, {
      context: DOMAIN_CONTEXT,
      extraEntropy: false, // deterministic hedged mode disabled for reproducible test vector
    });
    expect(sig.length).toBe(3309);
    expect(ml_dsa65.verify(sig, manifest, keys1.publicKey, { context: DOMAIN_CONTEXT })).toBe(true);

    // Negative 1: 1-byte manifest flip
    const tamperedManifest = new Uint8Array(manifest);
    tamperedManifest[0] = tamperedManifest[0]! ^ 0x01;
    expect(
      ml_dsa65.verify(sig, tamperedManifest, keys1.publicKey, { context: DOMAIN_CONTEXT })
    ).toBe(false);

    // Negative 2: 1-byte signature flip
    const tamperedSig = new Uint8Array(sig);
    tamperedSig[100] = tamperedSig[100]! ^ 0x01;
    expect(
      ml_dsa65.verify(tamperedSig, manifest, keys1.publicKey, { context: DOMAIN_CONTEXT })
    ).toBe(false);

    // Negative 3: Wrong public key
    const otherKeys = ml_dsa65.keygen(new Uint8Array(32).fill(0x99));
    expect(
      ml_dsa65.verify(sig, manifest, otherKeys.publicKey, { context: DOMAIN_CONTEXT })
    ).toBe(false);

    // Negative 4: Wrong domain context
    expect(
      ml_dsa65.verify(sig, manifest, keys1.publicKey, {
        context: new TextEncoder().encode("wrong-context"),
      })
    ).toBe(false);
  });

  test("Cross-implementation FIPS 204 interoperability between @noble/post-quantum and OpenSSL 3.6.2", () => {
    const workDir = mkdtempSync(join(tmpdir(), "poc4-mldsa-"));
    try {
      const msg = Buffer.from("cross-impl-evidence-manifest-payload-v1", "utf8");
      const msgPath = join(workDir, "msg.bin");
      writeFileSync(msgPath, msg);

      // Direction A: OpenSSL 3.6.2 signs -> @noble/post-quantum verifies
      const osslSk = join(workDir, "ossl-sk.pem");
      const osslPkDer = join(workDir, "ossl-pk.der");
      const osslSig = join(workDir, "ossl-sig.bin");

      expect(runOpenssl(["genpkey", "-algorithm", "ML-DSA-65", "-out", osslSk]).status).toBe(0);
      expect(
        runOpenssl(["pkey", "-in", osslSk, "-pubout", "-outform", "DER", "-out", osslPkDer]).status
      ).toBe(0);
      expect(
        runOpenssl([
          "pkeyutl",
          "-sign",
          "-inkey",
          osslSk,
          "-rawin",
          "-pkeyopt",
          "context-string:jp-contract-evidence-v1",
          "-in",
          msgPath,
          "-out",
          osslSig,
        ]).status
      ).toBe(0);

      const pkDerBytes = readFileSync(osslPkDer);
      expect(pkDerBytes.length).toBe(ML_DSA_65_SPKI_PREFIX.length + 1952);
      const rawOsslPubKey = new Uint8Array(pkDerBytes.subarray(ML_DSA_65_SPKI_PREFIX.length));
      const osslSigBytes = new Uint8Array(readFileSync(osslSig));

      expect(
        ml_dsa65.verify(osslSigBytes, msg, rawOsslPubKey, { context: DOMAIN_CONTEXT })
      ).toBe(true);

      // Direction B: @noble/post-quantum signs -> OpenSSL 3.6.2 verifies
      const nobleKeys = ml_dsa65.keygen();
      const nobleSig = ml_dsa65.sign(msg, nobleKeys.secretKey, { context: DOMAIN_CONTEXT });

      const nobleSpkiPath = join(workDir, "noble-pk.der");
      const nobleSigPath = join(workDir, "noble-sig.bin");
      writeFileSync(
        nobleSpkiPath,
        Buffer.concat([ML_DSA_65_SPKI_PREFIX, Buffer.from(nobleKeys.publicKey)])
      );
      writeFileSync(nobleSigPath, nobleSig);

      const verifyRes = runOpenssl([
        "pkeyutl",
        "-verify",
        "-pubin",
        "-inkey",
        nobleSpkiPath,
        "-keyform",
        "DER",
        "-rawin",
        "-pkeyopt",
        "context-string:jp-contract-evidence-v1",
        "-in",
        msgPath,
        "-sigfile",
        nobleSigPath,
      ]);
      expect(verifyRes.status).toBe(0);
      expect(verifyRes.stdout).toContain("Signature Verified Successfully");
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });

  test("RFC 8949 deterministic CBOR and RFC 8785 JCS produce identical bytes regardless of key insertion order", () => {
    const objA = {
      z_key: "last",
      a_key: 1000,
      nested: { b: true, a: "日本語契約" },
    };
    const objB = {
      nested: { a: "日本語契約", b: true },
      a_key: 1000,
      z_key: "last",
    };

    const cborA = encodeCanonicalCbor(objA);
    const cborB = encodeCanonicalCbor(objB);
    expect(Buffer.from(cborA).equals(Buffer.from(cborB))).toBe(true);

    const jcsA = canonicalJson(objA);
    const jcsB = canonicalJson(objB);
    expect(jcsA).toBe(jcsB);

    // Floating point rejected
    expect(() => canonicalJson({ amount: 100.5 })).toThrow(/Non-integer/);
  });

  test("Trust Bundle verification distinguishes valid / indeterminate / invalid", () => {
    const trustedKeys = ml_dsa65.keygen();
    const attackerKeys = ml_dsa65.keygen();
    const trustedFingerprint = crypto
      .createHash("sha256")
      .update(trustedKeys.publicKey)
      .digest("hex");
    const trustBundleFingerprints = new Set([trustedFingerprint]);

    const manifest = encodeCanonicalCbor({ contractId: "c1", docHash: "abc" });

    const verifyWithTrustBundle = (
      pubKey: Uint8Array,
      sig: Uint8Array,
      payload: Uint8Array
    ): "valid" | "indeterminate" | "invalid" => {
      const mathOk = ml_dsa65.verify(sig, payload, pubKey, { context: DOMAIN_CONTEXT });
      if (!mathOk) return "invalid";
      const fp = crypto.createHash("sha256").update(pubKey).digest("hex");
      if (!trustBundleFingerprints.has(fp)) return "indeterminate";
      return "valid";
    };

    const sigTrusted = ml_dsa65.sign(manifest, trustedKeys.secretKey, { context: DOMAIN_CONTEXT });
    expect(verifyWithTrustBundle(trustedKeys.publicKey, sigTrusted, manifest)).toBe("valid");

    // Attacker replaces both pubkey and signature -> mathematically valid but untrusted => indeterminate
    const sigAttacker = ml_dsa65.sign(manifest, attackerKeys.secretKey, {
      context: DOMAIN_CONTEXT,
    });
    expect(verifyWithTrustBundle(attackerKeys.publicKey, sigAttacker, manifest)).toBe(
      "indeterminate"
    );

    // Tampered payload => invalid
    const badManifest = new Uint8Array(manifest);
    const lastIdx = badManifest.length - 1;
    badManifest[lastIdx] = (badManifest[lastIdx] ?? 0) ^ 0x01;
    expect(verifyWithTrustBundle(trustedKeys.publicKey, sigTrusted, badManifest)).toBe("invalid");
  });
});
