# Evidence Package Public Format Specification (`jp-contract-evidence-v1`)

## 1. Archive Layout (ZIP)

```text
evidence-contract-<id>.zip
├── document.pdf                         # Final PAdES-B-B signed PDF
├── completion-certificate.pdf           # Human-readable Agreement Completion Certificate
├── completion-certificate.json          # RFC 8785 JCS canonical JSON certificate
├── evidence.cbor                        # RFC 8949 Core Deterministic CBOR Evidence Manifest
├── evidence.mldsa.sig                   # Raw FIPS 204 ML-DSA-65 signature over evidence.cbor
├── evidence-public-key.bin              # Raw 1952-byte ML-DSA-65 public key
├── stage-attestations/
│   ├── 000001-<event_id>.cbor           # Deterministic CBOR Stage Attestation
│   └── 000001-<event_id>.sig            # Raw ML-DSA-65 signature (context: jp-contract-stage-attestation-v1)
├── signer-certificates/
│   ├── ca.pem                           # Organization Local CA certificate
│   └── signer.pem                       # PAdES Witness Signer certificate
├── tsa/                                 # Present only when TSA was requested
│   ├── request.tsq                      # DER RFC 3161 TimeStampReq
│   ├── response.tsr                     # DER RFC 3161 TimeStampResp (if attached)
│   └── meta.json                        # Salt, commitment version, coreInput, status
├── audit-events.jsonl                   # Ordered append-only audit chain (CBOR base64 + hashes)
└── verification-report.json             # Snapshot at sealing time
```

## 2. Canonicalization & Cryptographic Rules

- **Evidence Manifest (`evidence.cbor`)**: Encoded with RFC 8949 Core Deterministic CBOR (bytewise sorted map keys, definite lengths, integer-only monetary amounts). Signed with FIPS 204 `ML-DSA-65` using context `jp-contract-evidence-manifest-v1`.
- **Stage Attestations**: Encoded with RFC 8949 Core Deterministic CBOR and signed with `ML-DSA-65` using context `jp-contract-stage-attestation-v1`.
- **Completion Certificate (`completion-certificate.json`)**: Encoded with RFC 8785 JCS. Intentionally omits the final `evidence.cbor` hash to avoid circular dependencies.
- **Salted TSA Commitment**: `SHA-256("jp-contract-evidence-core-commitment-v1:" || salt_32bytes || cbor(core_commitment))`. Never transmits PDF contents or PII to TSA.

## 3. Trust Anchor & 3-State Verification Semantics

The standalone verifier (`cli/verify.ts`) evaluates each check independently as:
- `valid`: Cryptographically verified AND matched against an externally supplied Trust Bundle (`trustedPqcFingerprints` SHA-256 hex / CA PEMs / pinned TSA Root CA).
- `invalid`: Hash mismatch, ByteRange gap, broken audit chain, or failed cryptographic signature.
- `indeterminate`: Mathematically consistent, but external Trust Bundle / revocation status / TSA token is absent or untrusted. Never reports `valid` when trust anchors are missing.
