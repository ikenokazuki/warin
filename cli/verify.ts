import { readFileSync, statSync } from "node:fs";
import { SHA256_HEX, verifyEvidencePackageOffline, type VerifierTrustBundle } from "../src/evidence/verifier.ts";

function parseArgs(argv: string[]): {
  packagePath: string;
  trustBundlePath?: string;
  signerFingerprints: string[];
  json: boolean;
} {
  let packagePath = "";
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
    } else if (arg === "--json") {
      json = true;
    }
  }
  if (!packagePath) {
    console.error(
      "Usage: bun run cli/verify.ts --package <evidence.zip|dir> [--trust-bundle <trust.json>] [--signer-fingerprint <sha256-hex>]... [--json]"
    );
    process.exit(2);
  }
  return {
    packagePath,
    ...(trustBundlePath ? { trustBundlePath } : {}),
    signerFingerprints,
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
    trustBundle.trustedSignerCredentialFingerprints = [
      ...(trustBundle.trustedSignerCredentialFingerprints ?? []),
      ...args.signerFingerprints,
    ];
  }
  const malformed = [
    ...(trustBundle.trustedPqcFingerprints ?? []),
    ...(trustBundle.trustedSignerCredentialFingerprints ?? []),
  ].filter((fp) => !SHA256_HEX.test(fp));
  if (malformed.length > 0) {
    console.error(`Fingerprints must be the full SHA-256 (64 hex characters): ${malformed.join(", ")}`);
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
      `- PAdES:        ${report.checks.padesSignatures.status} (sigs=${report.checks.padesSignatures.signatureCount}, trust=[${report.checks.padesSignatures.certificateTrustStatuses.join(",")}])`
    );
    console.log(
      `- Stages:       ${report.checks.stageAttestations.status} (count=${report.checks.stageAttestations.verifiedCount})`
    );
    console.log(`- Certificate:  ${report.checks.completionCertificate.status}`);
    console.log(
      `- PQC Manifest: ${report.checks.pqcManifest.status} (fp=${report.checks.pqcManifest.publicKeyFingerprint})`
    );
    console.log(
      `- Audit Chain:  ${report.checks.auditChain.status} (events=${report.checks.auditChain.eventCount})`
    );
    console.log(`- TSA Token:    ${report.checks.tsaTimestamp.status} (${report.checks.tsaTimestamp.detail})`);
    for (const c of report.checks.signerConsents) {
      console.log(
        `- Consent #${c.sequence}: ${c.status} (${c.detail}) fp=${c.credentialPublicKeyFingerprint}`
      );
    }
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
