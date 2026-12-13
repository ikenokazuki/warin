import { unzipSync } from "fflate";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { APP_PROTOCOL_CONSTANTS } from "../config/env.ts";
import { decodeStrictCbor } from "../crypto/canonicalization.ts";
import { sha256Hex, sha384Hex, timingSafeEqualHex } from "../crypto/hashing.ts";
import {
  PQC_CONTEXTS,
  publicKeyFingerprintSha256,
  verifyWithTrustBundle,
  type TrustBundleVerifyStatus,
} from "../crypto/pqc/mldsa.ts";
import { renderFinalPdf } from "../pdf/final-pdf.ts";
import type { StampFieldRecord } from "../pdf/render.ts";
import { verifyAuditChain, type StoredAuditEvent } from "./audit-chain.ts";
import type { EvidenceManifest } from "./package.ts";
import { SIGNER_CONSENT_FILE_NAMES, verifySignerConsentOffline, type SignerConsentFiles } from "./signer-consent.ts";
import { verifyStageAttestationOffline } from "./stage-attestation.ts";
import {
  buildSaltedCoreCommitment,
  loadDefaultTsaRootPem,
  verifyTimestampResponseOffline,
  type CoreCommitmentInput,
} from "./tsa.ts";

/** Fingerprints in a trust bundle are full SHA-256 hex; a prefix would only ever match nothing. */
export const SHA256_HEX = /^[0-9a-fA-F]{64}$/;

export interface VerifierTrustBundle {
  trustedPqcFingerprints?: string[];
  trustedTsaRootPem?: string;
  /** Signer key fingerprints (passkey + ML-DSA-65 key), obtained outside the operator's server. */
  trustedSignerKeyFingerprints?: string[];
}

export interface SignerConsentCheck {
  signerId: string;
  sequence: number;
  status: TrustBundleVerifyStatus;
  detail: string;
  signerKeyFingerprint: string;
}

export interface VerificationItemResult {
  status: TrustBundleVerifyStatus;
  detail: string;
}

export interface EvidenceVerificationReport {
  overallStatus: TrustBundleVerifyStatus;
  verifiedAt: string;
  verifierVersion: string;
  checks: {
    packageStructure: VerificationItemResult;
    documentHash: VerificationItemResult;
    finalPdfRendering: VerificationItemResult;
    stageAttestations: VerificationItemResult & { verifiedCount: number };
    completionCertificate: VerificationItemResult;
    pqcManifest: VerificationItemResult & { publicKeyFingerprint: string };
    auditChain: VerificationItemResult & { eventCount: number; rootHash: string };
    tsaTimestamp: VerificationItemResult & { genTime?: string };
    signerConsents: SignerConsentCheck[];
  };
  unverifiedItems: string[];
}

function readPackageEntriesFromDir(dirPath: string): Record<string, Uint8Array> {
  const entries: Record<string, Uint8Array> = {};
  const walk = (cur: string) => {
    for (const name of readdirSync(cur)) {
      const full = join(cur, name);
      const st = statSync(full);
      if (st.isDirectory()) {
        walk(full);
      } else {
        const rel = relative(dirPath, full).replace(/\\/g, "/");
        entries[rel] = new Uint8Array(readFileSync(full));
      }
    }
  };
  walk(dirPath);
  return entries;
}

/**
 * Fully independent, DB-free and network-free verifier for exported Evidence Packages.
 */
export async function verifyEvidencePackageOffline(
  input: { zipBytes: Uint8Array } | { dirPath: string },
  trustBundle: VerifierTrustBundle = {}
): Promise<EvidenceVerificationReport> {
  const verifiedAt = new Date().toISOString();
  const unverifiedItems: string[] = [];

  let files: Record<string, Uint8Array>;
  try {
    files =
      "zipBytes" in input ? unzipSync(input.zipBytes) : readPackageEntriesFromDir(input.dirPath);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "ARCHIVE_READ_FAILED";
    return buildFatalReport(verifiedAt, `ARCHIVE_UNREADABLE: ${msg}`);
  }

  const requiredFiles = [
    "document.pdf",
    "document-frozen.pdf",
    "completion-certificate.pdf",
    "completion-certificate.json",
    "evidence.cbor",
    "evidence.mldsa.sig",
    "evidence-public-key.bin",
    "audit-events.jsonl",
  ];
  const missing = requiredFiles.filter((f) => !files[f]);
  if (missing.length > 0) {
    return buildFatalReport(verifiedAt, `MISSING_REQUIRED_FILES: ${missing.join(", ")}`);
  }

  let manifest: EvidenceManifest;
  try {
    manifest = decodeStrictCbor<EvidenceManifest>(files["evidence.cbor"]!);
    if (manifest.protocol_version !== APP_PROTOCOL_CONSTANTS.EVIDENCE_MANIFEST_PROTOCOL_VERSION) {
      return buildFatalReport(verifiedAt, `UNSUPPORTED_PROTOCOL_VERSION: ${manifest.protocol_version}`);
    }
  } catch (err) {
    return buildFatalReport(
      verifiedAt,
      `INVALID_MANIFEST_CBOR: ${err instanceof Error ? err.message : "decode error"}`
    );
  }

  const packageStructure: VerificationItemResult = {
    status: "valid",
    detail: `Protocol ${manifest.protocol_version} (${manifest.canonicalization})`,
  };

  // 1. Document hash check
  const pdfBytes = files["document.pdf"]!;
  const pdfSha256 = sha256Hex(pdfBytes);
  const pdfSha384 = sha384Hex(pdfBytes);
  const frozenPdfBytes = files["document-frozen.pdf"]!;
  const frozenPdfSha256 = sha256Hex(frozenPdfBytes);
  const docHashOk =
    timingSafeEqualHex(pdfSha256, manifest.final_pdf.sha256) &&
    timingSafeEqualHex(pdfSha384, manifest.final_pdf.sha384) &&
    pdfBytes.length === manifest.final_pdf.size_bytes &&
    timingSafeEqualHex(frozenPdfSha256, manifest.frozen_pdf.sha256) &&
    frozenPdfBytes.length === manifest.frozen_pdf.size_bytes;

  const documentHash: VerificationItemResult = docHashOk
    ? { status: "valid", detail: `Final and frozen PDF hashes match (${pdfBytes.length} bytes final)` }
    : { status: "invalid", detail: "Final or frozen PDF hash/size mismatch against Evidence Manifest" };

  // 2. The final PDF must be exactly the frozen PDF plus the stamps each signer consented to
  const finalPdfRendering = await checkFinalPdfRendering(files, manifest, frozenPdfBytes, pdfSha256);

  // 3. PQC Manifest signature + Trust Bundle check
  const pqcPubKey = files["evidence-public-key.bin"]!;
  const pqcSig = files["evidence.mldsa.sig"]!;
  const pqcFp = publicKeyFingerprintSha256(pqcPubKey);
  const trustedFpSet = new Set(
    (trustBundle.trustedPqcFingerprints ?? []).map((s) => s.toLowerCase())
  );

  let pqcManifestRes = verifyWithTrustBundle({
    signature: pqcSig,
    message: files["evidence.cbor"]!,
    publicKey: pqcPubKey,
    context: PQC_CONTEXTS.EVIDENCE_MANIFEST,
    ...(trustedFpSet.size > 0 ? { trustedFingerprintsHex: trustedFpSet } : {}),
  });

  if (
    pqcManifestRes.status !== "invalid" &&
    !timingSafeEqualHex(pqcFp, manifest.signing_keys.pqc_public_key_fingerprint)
  ) {
    pqcManifestRes = {
      status: "invalid",
      publicKeyFingerprint: pqcFp,
      reason: "MANIFEST_PQC_FINGERPRINT_MISMATCH",
    };
  }
  if (trustedFpSet.size === 0) {
    unverifiedItems.push("ML-DSA公開鍵の外部Trust Bundle未指定（計算整合性のみ検証・indeterminate）");
  }

  // 4. Stage Attestations verification
  let stageStatus: TrustBundleVerifyStatus = "valid";
  let stageDetail = `Verified ${manifest.stage_attestations.length} stage attestations`;
  let verifiedStageCount = 0;

  for (const expectedAtt of manifest.stage_attestations) {
    const prefix = `stage-attestations/${String(expectedAtt.sequence).padStart(6, "0")}-${expectedAtt.event_id}`;
    const cborBytes = files[`${prefix}.cbor`];
    const sigBytes = files[`${prefix}.sig`];
    if (!cborBytes || !sigBytes) {
      stageStatus = "invalid";
      stageDetail = `Missing stage attestation files for event ${expectedAtt.event_id}`;
      break;
    }
    const res = verifyStageAttestationOffline({
      cborBytes,
      signatureB64: Buffer.from(sigBytes).toString("base64"),
      expectedPayloadSha256: expectedAtt.payload_sha256,
      publicKey: pqcPubKey,
      ...(trustedFpSet.size > 0 ? { trustedFingerprintsHex: trustedFpSet } : {}),
    });
    if (res.status === "invalid") {
      stageStatus = "invalid";
      stageDetail = `Stage attestation ${expectedAtt.event_id} invalid: ${res.reason}`;
      break;
    }
    if (res.status === "indeterminate" && stageStatus === "valid") {
      stageStatus = "indeterminate";
    }
    verifiedStageCount++;
  }

  // 5. Completion Certificate JSON & PDF verification
  const certJsonSha = sha256Hex(files["completion-certificate.json"]!);
  const certPdfSha = sha256Hex(files["completion-certificate.pdf"]!);
  const certOk =
    timingSafeEqualHex(certJsonSha, manifest.completion_certificate.json_sha256) &&
    timingSafeEqualHex(certPdfSha, manifest.completion_certificate.pdf_sha256);

  const completionCertificate: VerificationItemResult = certOk
    ? { status: "valid", detail: "Completion certificate JSON & PDF hashes match manifest" }
    : { status: "invalid", detail: "Completion certificate hash mismatch" };

  // 6. Audit Chain verification
  const auditRaw = Buffer.from(files["audit-events.jsonl"]!).toString("utf8").trim();
  const parsedAuditEvents: StoredAuditEvent[] = auditRaw
    ? auditRaw.split("\n").map((line) => {
        const obj = JSON.parse(line) as Omit<StoredAuditEvent, "event_cbor"> & {
          event_cbor_b64: string;
        };
        return {
          ...obj,
          event_cbor: new Uint8Array(Buffer.from(obj.event_cbor_b64, "base64")),
        };
      })
    : [];
  const auditRes = verifyAuditChain(parsedAuditEvents);
  const auditMatchesManifest =
    auditRes.valid &&
    auditRes.checkedCount === manifest.audit_chain.event_count &&
    timingSafeEqualHex(auditRes.rootHash, manifest.audit_chain.root_hash);

  const auditChain: EvidenceVerificationReport["checks"]["auditChain"] = {
    status: auditMatchesManifest ? "valid" : "invalid",
    detail: auditMatchesManifest
      ? `Verified ${auditRes.checkedCount} chained events`
      : auditRes.error ?? "Audit root hash or count mismatch against manifest",
    eventCount: auditRes.checkedCount,
    rootHash: auditRes.rootHash,
  };

  // 7. RFC 3161 TSA verification (optional / non-blocking)
  let tsaTimestamp: EvidenceVerificationReport["checks"]["tsaTimestamp"];
  if (files["tsa/response.tsr"] && files["tsa/meta.json"]) {
    const meta = JSON.parse(Buffer.from(files["tsa/meta.json"]).toString("utf8")) as {
      commitmentSaltB64: string;
      messageImprint: string;
      nonce: string | null;
      coreInput: CoreCommitmentInput;
    };
    const commitment = buildSaltedCoreCommitment(
      meta.coreInput,
      new Uint8Array(Buffer.from(meta.commitmentSaltB64, "base64"))
    );
    const tsaVerify = await verifyTimestampResponseOffline({
      tsrDer: files["tsa/response.tsr"]!,
      commitmentPreimage: commitment.preimageBytes,
      expectedMessageImprint: new Uint8Array(Buffer.from(meta.messageImprint, "hex")),
      expectedNonceHex: meta.nonce,
      trustedRootPem: trustBundle.trustedTsaRootPem ?? loadDefaultTsaRootPem(),
    });
    tsaTimestamp = {
      status: tsaVerify.status,
      detail: tsaVerify.reason,
      ...(tsaVerify.genTimeIso ? { genTime: tsaVerify.genTimeIso } : {}),
    };
  } else {
    tsaTimestamp = {
      status: "indeterminate",
      detail: `No attached RFC 3161 timestamp (${manifest.tsa.status})`,
    };
    unverifiedItems.push("第三者RFC 3161タイムスタンプ未添付");
  }

  // 8. Passkey consent per signer: invalid fails the package, indeterminate is only noted
  const trustedSignerKeyFingerprints = new Set(
    (trustBundle.trustedSignerKeyFingerprints ?? []).map((s) => s.toLowerCase())
  );
  const signerConsents: SignerConsentCheck[] = [];
  for (const signer of manifest.signers) {
    const dir = `signer-consents/${String(signer.sequence).padStart(6, "0")}-${signer.signer_id}/`;
    const picked = Object.fromEntries(
      Object.entries(SIGNER_CONSENT_FILE_NAMES).map(([key, name]) => [key, files[dir + name]])
    ) as Partial<SignerConsentFiles>;
    const missingConsent = Object.entries(picked).filter(([, v]) => !v).map(([k]) => k);
    if (!signer.consent || missingConsent.length > 0) {
      signerConsents.push({
        signerId: signer.signer_id,
        sequence: signer.sequence,
        status: "invalid",
        detail: `SIGNER_CONSENT_EVIDENCE_MISSING: ${signer.consent ? missingConsent.join(", ") : "manifest consent"}`,
        signerKeyFingerprint: "",
      });
      continue;
    }
    const res = await verifySignerConsentOffline({
      files: picked as SignerConsentFiles,
      manifest: signer.consent,
      signerId: signer.signer_id,
      sequence: signer.sequence,
      frozenPdfSha256,
      contractId: manifest.contract_id,
      documentVersion: manifest.document_version,
      trustedSignerKeyFingerprints,
    });
    signerConsents.push({
      signerId: signer.signer_id,
      sequence: signer.sequence,
      status: res.status,
      detail: res.reason,
      signerKeyFingerprint: res.signerKeyFingerprint,
    });
    if (res.status === "indeterminate") {
      unverifiedItems.push(`署名者 #${signer.sequence} の鍵の指紋を外部で確かめていない（indeterminate）`);
    }
  }

  // Overall status rollup
  const statuses: TrustBundleVerifyStatus[] = [
    packageStructure.status,
    documentHash.status,
    finalPdfRendering.status,
    stageStatus,
    completionCertificate.status,
    pqcManifestRes.status,
    auditChain.status,
    ...(tsaTimestamp.status === "invalid" ? (["invalid"] as const) : []),
    ...(signerConsents.some((c) => c.status === "invalid") ? (["invalid"] as const) : []),
  ];

  let overallStatus: TrustBundleVerifyStatus = "valid";
  if (statuses.includes("invalid")) {
    overallStatus = "invalid";
  } else if (statuses.includes("indeterminate")) {
    overallStatus = "indeterminate";
  }

  return {
    overallStatus,
    verifiedAt,
    verifierVersion: "0.2.1",
    checks: {
      packageStructure,
      documentHash,
      finalPdfRendering,
      stageAttestations: {
        status: stageStatus,
        detail: stageDetail,
        verifiedCount: verifiedStageCount,
      },
      completionCertificate,
      pqcManifest: {
        status: pqcManifestRes.status,
        detail: pqcManifestRes.reason,
        publicKeyFingerprint: pqcManifestRes.publicKeyFingerprint,
      },
      auditChain,
      tsaTimestamp,
      signerConsents,
    },
    unverifiedItems,
  };
}

async function checkFinalPdfRendering(
  files: Record<string, Uint8Array>,
  manifest: EvidenceManifest,
  frozenPdfBytes: Uint8Array,
  pdfSha256: string
): Promise<VerificationItemResult> {
  try {
    const signers = manifest.signers.map((signer) => {
      const dir = `signer-consents/${String(signer.sequence).padStart(6, "0")}-${signer.signer_id}/`;
      const stampsJson = files[dir + SIGNER_CONSENT_FILE_NAMES.stampsConfigJson];
      if (!stampsJson) throw new Error(`STAMPS_CONFIG_MISSING: ${signer.signer_id}`);
      const fields = (JSON.parse(Buffer.from(stampsJson).toString("utf8")) as StampFieldRecord[]).filter(
        (f) => f.signerId === signer.signer_id
      );
      return { signerId: signer.signer_id, sequence: signer.sequence, stampFields: fields };
    });
    const rendered = await renderFinalPdf(frozenPdfBytes, signers);
    return timingSafeEqualHex(sha256Hex(rendered), pdfSha256)
      ? { status: "valid", detail: "document.pdf equals the frozen PDF with the consented stamps drawn" }
      : { status: "invalid", detail: "FINAL_PDF_RENDERING_MISMATCH" };
  } catch (err) {
    return {
      status: "invalid",
      detail: `FINAL_PDF_RENDERING_FAILED: ${err instanceof Error ? err.message : "render error"}`,
    };
  }
}

function buildFatalReport(verifiedAt: string, reason: string): EvidenceVerificationReport {
  const fail: VerificationItemResult = { status: "invalid", detail: reason };
  return {
    overallStatus: "invalid",
    verifiedAt,
    verifierVersion: "0.2.1",
    checks: {
      packageStructure: fail,
      documentHash: { status: "indeterminate", detail: "Skipped due to structure error" },
      finalPdfRendering: { status: "indeterminate", detail: "Skipped due to structure error" },
      stageAttestations: {
        status: "indeterminate",
        detail: "Skipped due to structure error",
        verifiedCount: 0,
      },
      completionCertificate: { status: "indeterminate", detail: "Skipped due to structure error" },
      pqcManifest: {
        status: "indeterminate",
        detail: "Skipped due to structure error",
        publicKeyFingerprint: "",
      },
      auditChain: {
        status: "indeterminate",
        detail: "Skipped due to structure error",
        eventCount: 0,
        rootHash: "",
      },
      tsaTimestamp: { status: "indeterminate", detail: "Skipped due to structure error" },
      signerConsents: [],
    },
    unverifiedItems: [reason],
  };
}
