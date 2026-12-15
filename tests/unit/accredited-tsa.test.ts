import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  accreditationLabel,
  classifyAccreditation,
  loadAccreditedTsaList,
  loadBundledAccreditedTsaList,
  mergeAccreditedList,
  type AccreditedTsaList,
} from "../../src/evidence/accredited-tsa.ts";
import { createHash } from "node:crypto";
import { createTestTsa } from "../helpers/test-tsa.ts";

function listFor(der: Uint8Array, firstListed: string, lastListed: string | null): AccreditedTsaList {
  return {
    listDate: "2026-12-15",
    sourceUrl: "https://example.invalid/",
    services: [
      {
        id: "test-service",
        name: "試験サービス",
        provider: "試験株式会社",
        certificates: [
          {
            sha256: createHash("sha256").update(der).digest("hex"),
            subject: "CN=Test TSA Signer",
            notAfter: "2030-01-01",
            firstListed,
            lastListed,
          },
        ],
      },
    ],
  };
}

describe("classifyAccreditation", () => {
  test("classifies a listed certificate", async () => {
    const { signerCertDer, rootDer } = await createTestTsa();
    const list = listFor(signerCertDer, "2026-01-01", null);
    expect(classifyAccreditation(list, signerCertDer, new Date("2026-12-15T00:00:00Z"))?.serviceName).toBe("試験サービス");
    expect(classifyAccreditation(list, rootDer, new Date("2026-12-15T00:00:00Z"))).toBeNull();
    const ended = listFor(signerCertDer, "2026-01-01", "2026-06-30");
    expect(classifyAccreditation(ended, signerCertDer, new Date("2026-07-01T00:00:00Z"))).toBeNull();
    expect(classifyAccreditation(ended, signerCertDer, new Date("2026-06-30T23:59:59Z"))).not.toBeNull();
    expect(classifyAccreditation(list, signerCertDer, new Date("2025-12-31T23:59:59Z"))).toBeNull();
    expect(classifyAccreditation(list, signerCertDer, new Date("2026-01-01T00:00:00Z"))).not.toBeNull();
  });
});

describe("mergeAccreditedList", () => {
  test("keeps removed certificates", () => {
    const cert = (sha256: string) => ({ sha256, subject: "CN=x", notAfter: "2030-01-01" });
    const prev: AccreditedTsaList = {
      listDate: "2026-06-01",
      sourceUrl: "u",
      services: [
        {
          id: "s",
          name: "S",
          provider: "P",
          certificates: [
            { ...cert("a"), firstListed: "2025-01-01", lastListed: null },
            { ...cert("b"), firstListed: "2025-01-01", lastListed: null },
          ],
        },
      ],
    };
    const merged = mergeAccreditedList(prev, {
      listDate: "2026-12-15",
      sourceUrl: "u",
      services: [{ id: "s", name: "S", provider: "P", certificates: [cert("a"), cert("c")] }],
    });
    const certs = merged.services[0]!.certificates;
    expect(certs.find((c) => c.sha256 === "a")).toMatchObject({ firstListed: "2025-01-01", lastListed: null });
    expect(certs.find((c) => c.sha256 === "b")).toMatchObject({ firstListed: "2025-01-01", lastListed: "2026-06-01" });
    expect(certs.find((c) => c.sha256 === "c")).toMatchObject({ firstListed: "2026-12-15", lastListed: null });
    expect(merged.listDate).toBe("2026-12-15");
  });
});

describe("loadAccreditedTsaList", () => {
  test("uses the newer list", () => {
    const dir = mkdtempSync(join(tmpdir(), "accr-"));
    try {
      const bundledDate = loadBundledAccreditedTsaList().listDate;
      expect(loadAccreditedTsaList(dir).listDate).toBe(bundledDate);
      const file = join(dir, "accredited-tsa.json");
      writeFileSync(file, JSON.stringify({ listDate: "9999-12-31", sourceUrl: "u", services: [] }));
      expect(loadAccreditedTsaList(dir).listDate).toBe("9999-12-31");
      writeFileSync(file, "{ broken");
      expect(loadAccreditedTsaList(dir).listDate).toBe(bundledDate);
      writeFileSync(file, JSON.stringify({ listDate: "9999-12-31", services: "x" }));
      expect(loadAccreditedTsaList(dir).listDate).toBe(bundledDate);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("accreditationLabel", () => {
  test("labels", () => {
    expect(accreditationLabel({ serviceId: "s", serviceName: "試験サービス", listDate: "2026-12-15" })).toBe(
      "総務大臣の認定を受けた時刻認証業務（試験サービス）によるタイムスタンプ"
    );
    expect(accreditationLabel(null)).toBe("認定でない TSA");
  });
});
