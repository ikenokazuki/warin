import { readFileSync, statSync } from "node:fs";
import { bitcoinHeightsForLookup } from "../src/evidence/bitcoin/anchor-check.ts";
import { accreditationLabel, loadBundledAccreditedTsaList } from "../src/evidence/accredited-tsa.ts";
import { formatJapanTime } from "../src/contracts/messages.ts";
import { sha256Hex } from "../src/crypto/hashing.ts";
import { DEFAULT_BITCOIN_EXPLORERS, type BitcoinExplorer } from "../src/evidence/bitcoin/explorers.ts";
import { fetchHeaderAnswers } from "../src/evidence/bitcoin/network.ts";
import { createSystemDkimResolver } from "../src/email/dns.ts";
import { markDkimKeysNotChecked, matchDkimKeysWithDns } from "../src/evidence/email-check.ts";
import {
  SHA256_HEX,
  trustedTsaRootPemsOf,
  verifyEvidencePackageOffline,
  type BitcoinVerifyInput,
  type LongTermVerifyInput,
  type VerifierTrustBundle,
} from "../src/evidence/verifier.ts";

function parseArgs(argv: string[]): {
  packagePath: string;
  trustBundlePath?: string;
  signerFingerprints: string[];
  packageSha256?: string;
  json: boolean;
  otsPath?: string;
  explorers: BitcoinExplorer[];
  ersPath?: string;
  pdfPath?: string;
  offline: boolean;
} {
  let packagePath = "";
  let packageSha256: string | undefined;
  let trustBundlePath: string | undefined;
  const signerFingerprints: string[] = [];
  let json = false;
  let otsPath: string | undefined;
  let bitcoinCheck = false;
  const esploras: string[] = [];
  let ersPath: string | undefined;
  let pdfPath: string | undefined;
  let offline = false;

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
    } else if (arg === "--ots" && argv[i + 1]) {
      otsPath = argv[++i]!;
    } else if (arg === "--bitcoin-check") {
      bitcoinCheck = true;
    } else if (arg === "--bitcoin-esplora" && argv[i + 1]) {
      esploras.push(argv[++i]!);
    } else if (arg === "--ers" && argv[i + 1]) {
      ersPath = argv[++i]!;
    } else if (arg === "--pdf" && argv[i + 1]) {
      pdfPath = argv[++i]!;
    } else if (arg === "--offline") {
      offline = true;
    }
  }
  if (!packagePath) {
    console.error(
      "Usage: bun run cli/verify.ts --package <evidence.zip|dir> [--package-sha256 <sha256 from the completion notice>] [--trust-bundle <trust.json>] [--signer-fingerprint <signer-key-fingerprint>]... [--ots <evidence.zip.ots> [--bitcoin-check] [--bitcoin-esplora <https://.../api>]...] [--ers <evidence.zip.ers>] [--pdf <final.pdf>] [--offline] [--json]"
    );
    process.exit(2);
  }
  if ((bitcoinCheck || esploras.length > 0) && !otsPath) {
    console.error("--bitcoin-check and --bitcoin-esplora need --ots <evidence.zip.ots>");
    process.exit(2);
  }
  const explorers: BitcoinExplorer[] = bitcoinCheck ? [...DEFAULT_BITCOIN_EXPLORERS] : [];
  for (const raw of esploras) {
    let url: URL | null = null;
    try {
      url = new URL(raw);
    } catch {
      url = null;
    }
    if (!url || (url.protocol !== "http:" && url.protocol !== "https:")) {
      console.error(`--bitcoin-esplora must be an http:// or https:// URL: ${raw}`);
      process.exit(2);
    }
    explorers.push({ id: url.host, name: url.host, apiBase: raw });
  }
  return {
    packagePath,
    ...(trustBundlePath ? { trustBundlePath } : {}),
    signerFingerprints,
    ...(packageSha256 ? { packageSha256 } : {}),
    json,
    ...(otsPath ? { otsPath } : {}),
    explorers,
    ...(ersPath ? { ersPath } : {}),
    ...(pdfPath ? { pdfPath } : {}),
    offline,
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
  trustBundle.accreditedList ??= loadBundledAccreditedTsaList();
  if (args.packageSha256) trustBundle.packageSha256 = args.packageSha256;
  const malformed = [
    ...(trustBundle.trustedSignerKeyFingerprints ?? []),
    ...(trustBundle.packageSha256 !== undefined ? [trustBundle.packageSha256] : []),
  ].filter((fp) => !SHA256_HEX.test(fp));
  if (malformed.length > 0) {
    console.error(`Fingerprints and the package SHA-256 must be 64 hex characters: ${malformed.join(", ")}`);
    process.exit(2);
  }
  try {
    trustedTsaRootPemsOf(trustBundle);
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(2);
  }

  const st = statSync(args.packagePath);
  const zipBytes = st.isDirectory() ? null : new Uint8Array(readFileSync(args.packagePath));

  const bitcoin: BitcoinVerifyInput = {};
  if (args.otsPath) {
    bitcoin.otsProof = new Uint8Array(readFileSync(args.otsPath));
    if (args.explorers.length > 0) {
      // Only block heights are sent, and only to the explorers named on the command line.
      const heights = bitcoinHeightsForLookup(bitcoin.otsProof, zipBytes ? sha256Hex(zipBytes) : null, 10);
      bitcoin.headerAnswers = await fetchHeaderAnswers(heights, args.explorers, { timeoutMs: 10_000 });
    }
  }

  const longTerm: LongTermVerifyInput = {
    ...(args.ersPath ? { evidenceRecord: new Uint8Array(readFileSync(args.ersPath)) } : {}),
    ...(args.pdfPath ? { pdf: new Uint8Array(readFileSync(args.pdfPath)) } : {}),
  };

  const offlineReport = await verifyEvidencePackageOffline(
    zipBytes ? { zipBytes } : { dirPath: args.packagePath },
    trustBundle,
    bitcoin,
    longTerm
  );
  // Only the DKIM key names of the confirmation mails go out, to the system's DNS resolver.
  const report = args.offline
    ? markDkimKeysNotChecked(offlineReport, "DNS を引いていません（--offline）。")
    : await matchDkimKeysWithDns(offlineReport, createSystemDkimResolver());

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
    const tsaCheck = report.checks.tsaTimestamp;
    if (tsaCheck.status === "valid") {
      // The seal-time claim comes from the manifest: the report has it only when the ZIP SHA-256 anchors a valid result.
      if (tsaCheck.accreditedAtSeal !== undefined) {
        console.log(`  TSA at seal:  ${accreditationLabel(tsaCheck.accreditedAtSeal)}`);
        if (tsaCheck.accreditationMismatch) {
          console.log(`  TSA now:      ${accreditationLabel(tsaCheck.accreditedNow ?? null)} (differs from the judgement at seal time)`);
        }
      } else if (tsaCheck.accreditedNow !== undefined) {
        console.log(`  TSA now:      ${accreditationLabel(tsaCheck.accreditedNow)}`);
      }
    }
    for (const c of report.checks.signerConsents) {
      console.log(
        `- Consent #${c.sequence}: ${c.status} (${c.detail}) key=${c.signerKeyFingerprint}`
      );
    }
    for (const c of report.checks.emailConfirmations) {
      console.log(`- Email #${c.sequence}:     ${c.status} (${[c.state, c.dkimDomain, c.nameClass].filter(Boolean).join(", ")}) ${c.detail}`);
    }
    console.log(`- Anchor:       ${report.checks.externalAnchor.status} (${report.checks.externalAnchor.detail})`);
    const btc = report.checks.bitcoinAnchor;
    console.log(`- Bitcoin:      ${btc.status} (${btc.detail})`);
    // A proof for another ZIP (or an unreadable one) says nothing about this ZIP: no block, values or steps.
    const aboutThisZip = btc.detail !== "ZIP_SHA256_MISMATCH" && !btc.detail.startsWith("OTS_");
    for (const n of btc.notes) console.log(`    Note: ${n}`);
    if (args.otsPath && btc.detail !== "NOT_PROVIDED" && aboutThisZip) {
      if (btc.matched) {
        console.log(
          `    Block #${btc.matched.height} at ${btc.matched.blockTime} (checked with ${btc.checkedWith.join(", ")})`
        );
      } else if (btc.lowestHeight !== null) {
        console.log(`    Block #${btc.lowestHeight} (not checked against a block header)`);
      }
      for (const l of [...btc.links.block, ...btc.links.tx]) console.log(`    ${l.name}: ${l.url}`);
      if (btc.transaction) console.log(`    Value in the transaction (OP_RETURN): ${btc.transaction.opReturnHex}`);
      const height = btc.matched?.height ?? btc.lowestHeight;
      // The .ots proves the ZIP file: a folder package has no file to hand to `ots verify -f`.
      if (!st.isDirectory() || height !== null) console.log("    To check it yourself:");
      if (!st.isDirectory()) {
        console.log(`      ots verify -f ${args.packagePath} ${args.otsPath}   (official OpenTimestamps client; needs your own Bitcoin node)`);
      }
      if (height !== null) {
        console.log(`      bitcoin-cli getblockhash ${height}`);
        console.log(`      bitcoin-cli getblockheader ${btc.matched?.blockHash ?? "<hash from getblockhash>"}`);
      }
    }
    const ers = report.checks.evidenceRecord;
    console.log(`- Evidence Rec: ${ers.status} (${ers.detail})`);
    const last = ers.chain[ers.chain.length - 1];
    if (ers.status === "valid" && last) {
      console.log(`  取り直しの記録: 有効（${ers.chain.length} 回、最後は ${formatJapanTime(last.genTime)}、${accreditationLabel(last.accredited)}）`);
    }
    const prefix = report.checks.pdfPrefix;
    console.log(`- PDF Prefix:   ${prefix.status} (${prefix.detail})`);
    if (prefix.status === "valid") console.log("  PDF: 締結時の完成 PDF の後ろに追記したもの（先頭が一致）");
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
