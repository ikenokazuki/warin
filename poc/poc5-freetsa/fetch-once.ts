import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import * as crypto from "node:crypto";
import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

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

const OUT_DIR = join(process.cwd(), ".poc-tmp/poc5");
mkdirSync(OUT_DIR, { recursive: true });

// Salted Evidence Core Commitment (no PII or document body sent)
const salt = crypto.randomBytes(32);
const coreCommitmentPreimage = Buffer.concat([
  Buffer.from("jp-contract-core-commitment-v1:", "utf8"),
  salt,
  crypto.createHash("sha256").update("sample-signed-pdf-bytes").digest(),
]);
const messageImprint = crypto.createHash("sha256").update(coreCommitmentPreimage).digest();

// Positive 64-bit nonce (ASN.1 INTEGER unsigned)
const nonceBytes = crypto.randomBytes(8);
nonceBytes[0] = nonceBytes[0]! & 0x7f; // ensure positive
if (nonceBytes[0] === 0) nonceBytes[0] = 1;
const nonceHex = nonceBytes.toString("hex");

const tsReq = new pkijs.TimeStampReq({
  version: 1,
  messageImprint: new pkijs.MessageImprint({
    hashAlgorithm: new pkijs.AlgorithmIdentifier({
      algorithmId: "2.16.840.1.101.3.4.2.1", // SHA-256
      algorithmParams: new asn1js.Null(),
    }),
    hashedMessage: new asn1js.OctetString({ valueHex: messageImprint.buffer.slice(messageImprint.byteOffset, messageImprint.byteOffset + messageImprint.byteLength) }),
  }),
  nonce: new asn1js.Integer({ valueHex: nonceBytes.buffer }),
  certReq: true,
});

const tsqDer = Buffer.from(tsReq.toSchema().toBER(false));
writeFileSync(join(OUT_DIR, "request.tsq"), tsqDer);
writeFileSync(
  join(OUT_DIR, "request-meta.json"),
  JSON.stringify(
    {
      saltHex: salt.toString("hex"),
      messageImprintHex: messageImprint.toString("hex"),
      nonceHex,
    },
    null,
    2
  )
);

console.log("Sending 1 RFC 3161 TimeStampReq to https://freetsa.org/tsr ...");
const resp = await fetch("https://freetsa.org/tsr", {
  method: "POST",
  headers: {
    "Content-Type": "application/timestamp-query",
  },
  body: tsqDer,
  signal: AbortSignal.timeout(15_000),
});

if (!resp.ok) {
  throw new Error(`FreeTSA HTTP error: ${resp.status} ${resp.statusText}`);
}

const tsrDer = Buffer.from(await resp.arrayBuffer());
writeFileSync(join(OUT_DIR, "response.tsr"), tsrDer);
console.log(`Saved response.tsr (${tsrDer.length} bytes), nonceHex=${nonceHex}`);
