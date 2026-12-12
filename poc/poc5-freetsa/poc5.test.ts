import { describe, expect, test } from "bun:test";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const webcrypto = globalThis.crypto;
pkijs.setEngine(
  "bun-webcrypto",
  webcrypto as unknown as pkijs.ICryptoEngine,
  new pkijs.CryptoEngine({
    name: "bun-webcrypto",
    crypto: webcrypto,
    subtle: webcrypto.subtle,
  })
);

function pemToDer(pem: string): Uint8Array {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  return new Uint8Array(Buffer.from(b64, "base64"));
}

export interface VerifiedTimestampResult {
  valid: boolean;
  reason?: string;
  genTime?: Date;
  policyOid?: string;
  serialNumberHex?: string;
}

/**
 * Fully offline RFC 3161 TimeStampResp verifier using pinned CA certificate(s).
 */
export async function verifyTimestampResponseOffline(opts: {
  tsrDer: Uint8Array;
  commitmentPreimage: Uint8Array;
  expectedMessageImprint: Uint8Array;
  expectedNonceHex: string;
  trustedRootPem: string;
  now?: Date;
}): Promise<VerifiedTimestampResult> {
  const asn1 = asn1js.fromBER(opts.tsrDer.slice().buffer);
  if (asn1.offset === -1) {
    return { valid: false, reason: "INVALID_ASN1" };
  }

  const tsResp = new pkijs.TimeStampResp({ schema: asn1.result });
  const status = tsResp.status.status;
  if (status !== 0 && status !== 1) {
    return { valid: false, reason: `TSA_STATUS_${status}` };
  }
  if (!tsResp.timeStampToken) {
    return { valid: false, reason: "MISSING_TIMESTAMP_TOKEN" };
  }

  // Parse CMS SignedData inside timeStampToken
  const signedData = new pkijs.SignedData({ schema: tsResp.timeStampToken.content });

  // Verify encapsulated TSTInfo
  const eContentOctet = signedData.encapContentInfo.eContent;
  if (!eContentOctet) {
    return { valid: false, reason: "MISSING_TST_INFO" };
  }
  // In pkijs, eContent is an OctetString holding the DER-encoded TSTInfo
  const tstRaw = new Uint8Array(eContentOctet.valueBlock.valueHexView);
  const tstAsn1 = asn1js.fromBER(tstRaw.slice().buffer);
  if (tstAsn1.offset === -1) {
    return { valid: false, reason: "INVALID_TST_INFO_ASN1" };
  }
  const tstInfo = new pkijs.TSTInfo({ schema: tstAsn1.result });

  // 1. Check messageImprint
  const tokenImprint = new Uint8Array(tstInfo.messageImprint.hashedMessage.valueBlock.valueHexView);
  if (!Buffer.from(tokenImprint).equals(Buffer.from(opts.expectedMessageImprint))) {
    return { valid: false, reason: "MESSAGE_IMPRINT_MISMATCH" };
  }

  // 2. Check nonce
  if (!tstInfo.nonce) {
    return { valid: false, reason: "MISSING_NONCE" };
  }
  const tokenNonceHex = Buffer.from(tstInfo.nonce.valueBlock.valueHexView)
    .toString("hex")
    .replace(/^0+/, "");
  const expectedNonceNorm = opts.expectedNonceHex.toLowerCase().replace(/^0+/, "");
  if (tokenNonceHex.toLowerCase() !== expectedNonceNorm) {
    return { valid: false, reason: "NONCE_MISMATCH" };
  }

  // 3. Verify CMS cryptographic signature + TSTInfo imprint against commitmentPreimage
  const certs = signedData.certificates ?? [];
  const x509Certs = certs.filter((c): c is pkijs.Certificate => c instanceof pkijs.Certificate);
  if (x509Certs.length === 0) {
    return { valid: false, reason: "NO_SIGNER_CERT_IN_TOKEN" };
  }

  let verifyResult = false;
  try {
    verifyResult = await signedData.verify({
      signer: 0,
      data: opts.commitmentPreimage.slice().buffer,
      checkChain: false,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("TSTInfo verification is failed")) {
      return { valid: false, reason: "MESSAGE_IMPRINT_MISMATCH" };
    }
    return { valid: false, reason: `CMS_VERIFY_ERROR: ${msg}` };
  }
  if (!verifyResult) {
    return { valid: false, reason: "CMS_SIGNATURE_INVALID" };
  }

  // 4. Verify certificate chain against pinned Root CA
  const rootDer = pemToDer(opts.trustedRootPem);
  const rootCert = new pkijs.Certificate({ schema: asn1js.fromBER(rootDer.slice().buffer).result });

  // Identify signer cert matching SignerInfo sid
  const signerCert = x509Certs[0]!;
  // Check id-kp-timeStamping EKU (1.3.6.1.5.5.7.3.8)
  const ekuExt = signerCert.extensions?.find((e) => e.extnID === "2.5.29.37");
  if (!ekuExt || !ekuExt.parsedValue) {
    return { valid: false, reason: "MISSING_TIME_STAMPING_EKU" };
  }
  const ekuParsed = ekuExt.parsedValue as pkijs.ExtKeyUsage;
  if (!ekuParsed.keyPurposes.includes("1.3.6.1.5.5.7.3.8")) {
    return { valid: false, reason: "MISSING_TIME_STAMPING_EKU" };
  }

  // Check certificate validity window at genTime (or now)
  const checkTime = tstInfo.genTime;
  const notBefore = signerCert.notBefore.value;
  const notAfter = signerCert.notAfter.value;
  if (checkTime < notBefore || checkTime > notAfter) {
    return { valid: false, reason: "TSA_CERT_EXPIRED_AT_GENTIME" };
  }

  const chainEngine = new pkijs.CertificateChainValidationEngine({
    trustedCerts: [rootCert],
    certs: x509Certs,
    checkDate: opts.now ?? checkTime,
  });
  const chainResult = await chainEngine.verify();
  if (!chainResult.result) {
    return { valid: false, reason: `CHAIN_INVALID: ${chainResult.resultMessage}` };
  }

  return {
    valid: true,
    genTime: tstInfo.genTime,
    policyOid: tstInfo.policy,
    serialNumberHex: Buffer.from(tstInfo.serialNumber.valueBlock.valueHexView).toString("hex"),
  };
}

describe("PoC-5: RFC 3161 TSA & FreeTSA Trust Anchor Offline Verification", () => {
  test("Pinned FreeTSA 2016 Root CA and 2026 TSA cert parse cleanly with id-kp-timeStamping EKU", () => {
    const caPem = readFileSync(
      join(import.meta.dir, "trust-anchors/freetsa-cacert-2016.pem"),
      "utf8"
    );
    const tsaPem = readFileSync(
      join(import.meta.dir, "trust-anchors/freetsa-tsa-2026.pem"),
      "utf8"
    );

    const caDer = pemToDer(caPem);
    const tsaDer = pemToDer(tsaPem);
    const caFp = crypto.createHash("sha256").update(caDer).digest("hex").toUpperCase();
    const tsaFp = crypto.createHash("sha256").update(tsaDer).digest("hex").toUpperCase();

    expect(caFp).toBe("A6379E7CECC05FAA3CBF076013D745E327BBBAA38C0B9AF22469D4701D18AABC");
    expect(tsaFp).toBe("32E841A95CC1164101FFDE41298EF2FC75C1C4372EF095E88A6BBD47DFB191FC");

    const tsaCert = new pkijs.Certificate({ schema: asn1js.fromBER(tsaDer.slice().buffer).result });
    const eku = tsaCert.extensions?.find((e) => e.extnID === "2.5.29.37")
      ?.parsedValue as pkijs.ExtKeyUsage;
    expect(eku.keyPurposes).toContain("1.3.6.1.5.5.7.3.8");
  });

  test("pkijs TimeStampReq -> OpenSSL ts -reply -> Offline verify & negative tamper checks", async () => {
    const workDir = mkdtempSync(join(tmpdir(), "poc5-tsa-"));
    try {
      // Create test Root CA + TSA Cert (with id-kp-timeStamping critical EKU) + OpenSSL ts config
      const osslCfg = `
[ ca ]
default_ca = CA_default
[ CA_default ]
serial = ${workDir}/serial
database = ${workDir}/index.txt
default_md = sha256
policy = policy_anything
[ policy_anything ]
commonName = supplied
[ v3_tsa ]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, timeStamping
[ tsa ]
default_tsa = tsa_config1
[ tsa_config1 ]
dir = ${workDir}
serial = ${workDir}/tsa_serial
crypto_device = builtin
signer_cert = ${workDir}/tsa.crt
certs = ${workDir}/cacert.pem
signer_key = ${workDir}/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.5.6
digests = sha256, sha384, sha512
accuracy = secs:1, millisecs:500, microsecs:100
ordering = yes
tsa_name = yes
ess_cert_id_chain = yes
ess_cert_id_alg = sha256
`;
      writeFileSync(join(workDir, "openssl.cnf"), osslCfg);
      writeFileSync(join(workDir, "index.txt"), "");
      writeFileSync(join(workDir, "serial"), "01\n");
      writeFileSync(join(workDir, "tsa_serial"), "01\n");

      const setupRes = spawnSync(
        "nix-shell",
        [
          "-p",
          "openssl",
          "--run",
          `
          openssl req -x509 -newkey rsa:2048 -nodes -keyout ${workDir}/ca.key -out ${workDir}/cacert.pem -days 30 -subj "/CN=PoC-TSA-Root" &&
          openssl req -newkey rsa:2048 -nodes -keyout ${workDir}/tsa.key -out ${workDir}/tsa.csr -subj "/CN=PoC-TSA-Signer" &&
          openssl x509 -req -in ${workDir}/tsa.csr -CA ${workDir}/cacert.pem -CAkey ${workDir}/ca.key -CAcreateserial -out ${workDir}/tsa.crt -days 30 -extfile ${workDir}/openssl.cnf -extensions v3_tsa
        `,
        ],
        { encoding: "utf8" }
      );
      expect(setupRes.status).toBe(0);

      // Build RFC 3161 TimeStampReq with pkijs
      const salt = crypto.randomBytes(32);
      const commitmentPreimage = Buffer.concat([salt, Buffer.from("evidence-core-manifest")]);
      const imprint = crypto.createHash("sha256").update(commitmentPreimage).digest();
      const nonceBytes = crypto.randomBytes(8);
      nonceBytes[0] = (nonceBytes[0]! & 0x7f) || 1;
      const nonceHex = nonceBytes.toString("hex");

      const tsReq = new pkijs.TimeStampReq({
        version: 1,
        messageImprint: new pkijs.MessageImprint({
          hashAlgorithm: new pkijs.AlgorithmIdentifier({
            algorithmId: "2.16.840.1.101.3.4.2.1",
            algorithmParams: new asn1js.Null(),
          }),
          hashedMessage: new asn1js.OctetString({
            valueHex: imprint.buffer.slice(imprint.byteOffset, imprint.byteOffset + imprint.byteLength),
          }),
        }),
        nonce: new asn1js.Integer({ valueHex: nonceBytes.buffer }),
        certReq: true,
      });

      const tsqPath = join(workDir, "req.tsq");
      const tsrPath = join(workDir, "resp.tsr");
      writeFileSync(tsqPath, Buffer.from(tsReq.toSchema().toBER(false)));

      // Generate RFC 3161 TimeStampResp using OpenSSL ts -reply
      const replyRes = spawnSync(
        "nix-shell",
        [
          "-p",
          "openssl",
          "--run",
          `openssl ts -reply -config ${workDir}/openssl.cnf -queryfile ${tsqPath} -out ${tsrPath}`,
        ],
        { encoding: "utf8" }
      );
      expect(replyRes.status).toBe(0);

      // Independent OpenSSL ts -verify check
      const verifyOssl = spawnSync(
        "nix-shell",
        [
          "-p",
          "openssl",
          "--run",
          `openssl ts -verify -in ${tsrPath} -queryfile ${tsqPath} -CAfile ${workDir}/cacert.pem`,
        ],
        { encoding: "utf8" }
      );
      expect(verifyOssl.status).toBe(0);
      expect(verifyOssl.stdout).toContain("Verification: OK");

      // Offline TS verifier check
      const tsrDer = new Uint8Array(readFileSync(tsrPath));
      const rootPem = readFileSync(join(workDir, "cacert.pem"), "utf8");
      const ok = await verifyTimestampResponseOffline({
        tsrDer,
        commitmentPreimage,
        expectedMessageImprint: imprint,
        expectedNonceHex: nonceHex,
        trustedRootPem: rootPem,
      });
      expect(ok.valid).toBe(true);
      expect(ok.genTime).toBeInstanceOf(Date);
      expect(ok.policyOid).toBe("1.2.3.4.1");

      // Negative: wrong messageImprint
      const badImprint = new Uint8Array(imprint);
      badImprint[0] = (badImprint[0] ?? 0) ^ 1;
      const badImprintRes = await verifyTimestampResponseOffline({
        tsrDer,
        commitmentPreimage,
        expectedMessageImprint: badImprint,
        expectedNonceHex: nonceHex,
        trustedRootPem: rootPem,
      });
      expect(badImprintRes.valid).toBe(false);
      expect(badImprintRes.reason).toBe("MESSAGE_IMPRINT_MISMATCH");

      // Negative: wrong nonce
      const badNonceRes = await verifyTimestampResponseOffline({
        tsrDer,
        commitmentPreimage,
        expectedMessageImprint: imprint,
        expectedNonceHex: "0102030405060708",
        trustedRootPem: rootPem,
      });
      expect(badNonceRes.valid).toBe(false);
      expect(badNonceRes.reason).toBe("NONCE_MISMATCH");

      // Negative: untrusted CA (FreeTSA root vs test TSA)
      const wrongCaPem = readFileSync(
        join(import.meta.dir, "trust-anchors/freetsa-cacert-2016.pem"),
        "utf8"
      );
      const wrongCaRes = await verifyTimestampResponseOffline({
        tsrDer,
        commitmentPreimage,
        expectedMessageImprint: imprint,
        expectedNonceHex: nonceHex,
        trustedRootPem: wrongCaPem,
      });
      expect(wrongCaRes.valid).toBe(false);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });
});
