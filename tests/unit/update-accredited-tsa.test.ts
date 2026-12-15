import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { zipSync } from "fflate";
import { extractCertificatesFromZip, parseMicTimestampPage, unverifiableIssuers } from "../../src/update-accredited-tsa.ts";
import { createTestTsa } from "../helpers/test-tsa.ts";

describe("update-accredited-tsa", () => {
  test("parses the ministry page", () => {
    const html = readFileSync(join(import.meta.dir, "../fixtures/mic/timestamp-page.html"), "utf8");
    const rows = parseMicTimestampPage(html);
    expect(rows).toEqual([
      {
        name: "試験タイムスタンプサービス",
        provider: "試験株式会社",
        zipUrl: "https://www.soumu.go.jp/files/test-service-a.zip",
      },
      {
        name: "別の試験サービス",
        provider: "別の試験株式会社",
        zipUrl: "https://example.invalid/files/test-service-b.zip",
      },
    ]);
  });

  test("extracts DER and PEM certificates from a zip", async () => {
    const a = await createTestTsa({ subjectCn: "Signer A" });
    const b = await createTestTsa({ subjectCn: "Signer B" });
    const zip = zipSync({
      "a.cer": a.signerCertDer,
      "dir/b.pem": new TextEncoder().encode(
        `-----BEGIN CERTIFICATE-----\n${Buffer.from(b.signerCertDer).toString("base64")}\n-----END CERTIFICATE-----\n`
      ),
      "readme.txt": new TextEncoder().encode("not a certificate"),
    });
    const certs = extractCertificatesFromZip(zip);
    const sha = (d: Uint8Array) => createHash("sha256").update(d).digest("hex");
    expect(certs.map((c) => c.sha256).sort()).toEqual([sha(a.signerCertDer), sha(b.signerCertDer)].sort());
    const ca = certs.find((c) => c.sha256 === sha(a.signerCertDer))!;
    expect(ca.subject).toContain("Signer A");
    expect(ca.issuer).toContain("Test TSA Root CA");
    expect(ca.notAfter).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });
});

describe("unverifiableIssuers", () => {
  const pem = (der: Uint8Array) =>
    `-----BEGIN CERTIFICATE-----\n${Buffer.from(der).toString("base64")}\n-----END CERTIFICATE-----\n`;
  test("lists only issuers that do not chain to the given roots", async () => {
    const a = await createTestTsa({ subjectCn: "Signer A" });
    const other = await createTestTsa();
    expect(await unverifiableIssuers([a.signerCertDer, a.rootDer], [a.rootPem])).toEqual([]);
    expect(await unverifiableIssuers([a.signerCertDer], [pem(other.rootDer)])).toEqual(["CN=Test TSA Root CA"]);
  });
});
