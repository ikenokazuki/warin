import { readFileSync, statSync } from "node:fs";
import { SHA256_HEX, verifyEvidencePackageOffline, type VerifierTrustBundle } from "../src/evidence/verifier.ts";

function parseArgs(argv: string[]): {
  packagePath: string;
  trustBundlePath?: string;
  signerFingerprints: string[];
  packageSha256?: string;
  json: boolean;
} {
  let packagePath = "";
  let packageSha256: string | undefined;
  let trustBundlePath: string | undefined;
  const signerFingerprints: string[] = [];
  let json = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--package" && argv[i + 1]) {
      packagePath = argv[++i]!;
    } else if (arg === "--trust-bundle" && argv[i + 1]) {
      trustBundlePath = argv[++i]!;
    } else if (arg === "--signer-fingerprint" && argv[i + 1]) {
      signerFingerprints.push(argv[++i]!);
    } else if (arg === "--package-sha256" && argv[i + 1]) {
      packageSha256 = argv[++i]!;
    } else if (arg === "--json") {
      json = true;
    }
  }
  if (!packagePath) {
    console.error(
      "Usage: bun run cli/verify.ts --package <evidence.zip|dir> [--package-sha256 <sha256 from the completion notice>] [--trust-bundle <trust.json>] [--signer-fingerprint <signer-key-fingerprint>]... [--json]"
    );
    process.exit(2);
  }
  return {
    packagePath,
    ...(trustBundlePath ? { trustBundlePath } : {}),
    signerFingerprints,
    ...(packageSha256 ? { packageSha256 } : {}),
    json,
  };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  let trustBundle: VerifierTrustBundle = {};
  if (args.trustBundlePath) {
    trustBundle = JSON.parse(readFileSync(args.trustBundlePath, "utf8")) as VerifierTrustBundle;
  }
  if (args.signerFingerprints.length > 0) {
    trustBundle.trustedSignerKeyFingerprints = [
      ...(trustBundle.trustedSignerKeyFingerprints ?? []),
      ...args.signerFingerprints,
    ];
  }
  if (args.packageSha256) trustBundle.packageSha256 = args.packageSha256;
  const malformed = [
    ...(trustBundle.trustedSignerKeyFingerprints ?? []),
    ...(trustBundle.packageSha256 !== undefined ? [trustBundle.packageSha256] : []),
  ].filter((fp) => !SHA256_HEX.test(fp));
  if (malformed.length > 0) {
    console.error(`Fingerprints and the package SHA-256 must be 64 hex characters: ${malformed.join(", ")}`);
    process.exit(2);
  }

  const st = statSync(args.packagePath);
  const report = await verifyEvidencePackageOffline(
    st.isDirectory()
      ? { dirPath: args.packagePath }
      : { zipBytes: new Uint8Array(readFileSync(args.packagePath)) },
    trustBundle
  );

  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`Overall Status: ${report.overallStatus.toUpperCase()}`);
    console.log(`Verified At:    ${report.verifiedAt}`);
    console.log(`- Package:      ${report.checks.packageStructure.status} (${report.checks.packageStructure.detail})`);
    console.log(`- Document:     ${report.checks.documentHash.status} (${report.checks.documentHash.detail})`);
    console.log(
      `- Final PDF:    ${report.checks.finalPdfRendering.status} (${report.checks.finalPdfRendering.detail})`
    );
    console.log(`- Certificate:  ${report.checks.completionCertificate.status}`);
    console.log(
      `- Audit Chain:  ${report.checks.auditChain.status} (events=${report.checks.auditChain.eventCount})`
    );
    console.log(`- TSA Token:    ${report.checks.tsaTimestamp.status} (${report.checks.tsaTimestamp.detail})`);
    for (const c of report.checks.signerConsents) {
      console.log(
        `- Consent #${c.sequence}: ${c.status} (${c.detail}) key=${c.signerKeyFingerprint}`
      );
    }
    console.log(`- Anchor:       ${report.checks.externalAnchor.status} (${report.checks.externalAnchor.detail})`);
    if (report.packageSha256) console.log(`Package SHA-256: ${report.packageSha256}`);
    if (report.unverifiedItems.length > 0) {
      console.log("Unverified / Notes:");
      for (const u of report.unverifiedItems) console.log(`  * ${u}`);
    }
  }

  process.exit(report.overallStatus === "invalid" ? 1 : 0);
}

main().catch((err) => {
  console.error("Verifier fatal error:", err instanceof Error ? err.message : String(err));
  process.exit(2);
});
