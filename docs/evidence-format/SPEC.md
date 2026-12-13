# Evidence Package Public Format Specification (`jp-contract-evidence-v2`)

## 1. Archive Layout (ZIP)

```text
evidence-contract-<id>.zip
├── document.pdf                         # Final PAdES-B-B signed PDF
├── document-frozen.pdf                  # Frozen PDF every signer's intent points at (before any signature)
├── completion-certificate.pdf           # Human-readable Agreement Completion Certificate
├── completion-certificate.json          # RFC 8785 JCS canonical JSON certificate
├── evidence.cbor                        # RFC 8949 Core Deterministic CBOR Evidence Manifest
├── evidence.mldsa.sig                   # Raw FIPS 204 ML-DSA-65 signature over evidence.cbor
├── evidence-public-key.bin              # Raw 1952-byte ML-DSA-65 public key
├── signer-consents/
│   └── 000001-<signer_id>/              # One directory per signer (sequence zero-padded to 6 digits)
│       ├── intent.json                  # Signing intent v2, RFC 8785 JCS bytes exactly as signed
│       ├── stamps-config.json           # JCS of every stamp field at intent time (incl. rendered PNGs)
│       ├── webauthn-client-data.json    # clientDataJSON bytes returned by the authenticator
│       ├── webauthn-authenticator-data.bin
│       ├── webauthn-signature.bin
│       ├── webauthn-credential-public-key.cose
│       └── webauthn-credential.json     # credentialId, AAGUID, backup flags, registration contract/time (hash in the manifest)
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
- **Signing intent (`intent.json`)**: RFC 8785 JCS of the object below. The WebAuthn challenge the signer's passkey answered is the 32 raw bytes of `SHA-256(intent.json)`, so the passkey signature covers the whole intent. Re-serializing the file (whitespace, key order) breaks verification by design.

```json
{
  "protocol": "contract-sign-intent-v2",
  "envelopeId": "<contract id>",
  "contractTitle": "<title>",
  "documentVersion": 1,
  "documentSha256": "<SHA-256 of document-frozen.pdf>",
  "stampsConfigSha256": "<SHA-256 of stamps-config.json>",
  "issuer": { "organizationName": "...", "userDisplayName": "...", "email": "...", "chat": { "service": "...", "id": "..." } },
  "signer": { "signerId": "...", "sequence": 2, "displayName": "...", "organizationName": "...", "email": "...", "chat": null },
  "otherSigners": [{ "sequence": 1, "displayName": "...", "organizationName": "...", "email": "...", "chat": null }],
  "counterpartyName": "...",
  "action": "APPROVE_AND_SIGN",
  "rpId": "<WebAuthn RP ID>",
  "nonce": "<random>",
  "expiresAt": "<ISO 8601>"
}
```

`chat` is `null` when no chat contact was entered.

## 3. Manifest Fields Added in v2

- `frozen_pdf`: `{ size_bytes, sha256 }` of `document-frozen.pdf`.
- `signers[].consent` (one per signer):

| Field | Meaning |
| --- | --- |
| `intent_id` | Signing intent the signature consumed |
| `intent_sha256` | `SHA-256(intent.json)` |
| `stamps_config_sha256` | `SHA-256(stamps-config.json)` |
| `credential_id` | WebAuthn credential ID (base64url) |
| `credential_public_key_sha256` | `SHA-256` of the COSE public key bytes (the credential fingerprint) |
| `credential_record_sha256` | `SHA-256(webauthn-credential.json)` |
| `rp_id`, `origin` | RP ID and origin the challenge was issued for |
| `confirmed_at` | Server UTC time the intent was confirmed |
| `registered_in_contract_id`, `registered_at` | Contract and time the passkey was registered |
| `registered_after_reset` | A passkey of the same email was revoked by the issuer before this one was registered |

A counterparty reuses one passkey per email within an organization, so the same `credential_public_key_sha256` appears in every package that person signed. Comparing packages shows that the same key signed each of them.

## 4. Passkey Consent Verification

For every signer listed in the manifest, the verifier checks the files under `signer-consents/<seq6>-<signer_id>/`. Any failure makes that signer `invalid`:

1. `SHA-256(intent.json)` equals `intent_sha256`, `SHA-256(webauthn-credential-public-key.cose)` equals `credential_public_key_sha256`, and `SHA-256(webauthn-credential.json)` equals `credential_record_sha256`.
2. `clientDataJSON.type` is `webauthn.get`, its `challenge` (base64url-decoded) equals `SHA-256(intent.json)`, and its `origin` equals the manifest `origin`.
3. The first 32 bytes of `authenticatorData` equal `SHA-256(rp_id)`, and the User Present and User Verified flags are set.
4. The signature over `authenticatorData || SHA-256(clientDataJSON)` verifies with the COSE public key (ES256, RS256 or EdDSA).
5. `intent.json` is byte-for-byte the RFC 8785 JCS form of its own content (no whitespace, no `\u` escapes JCS would not write, no duplicate keys), so every parser reads the same values. It has `protocol` `contract-sign-intent-v2`, `envelopeId` equal to the manifest `contract_id`, `documentVersion` equal to the manifest `document_version`, `rpId` equal to the manifest `rp_id`, `documentSha256` equal to `SHA-256(document-frozen.pdf)`, and `stampsConfigSha256` equal to `SHA-256(stamps-config.json)` and to the manifest value.
6. `intent.json` `signer.signerId` and `signer.sequence` match the manifest signer, and every signer has a complete set of consent files.

When all checks pass, the signer is `valid` only if `credential_public_key_sha256` is in the caller's trust bundle (`trustedSignerCredentialFingerprints`). Otherwise it is `indeterminate`: the passkey signature is mathematically correct, but the link between the public key and the person has not been confirmed outside the operator's registration records.

`document-frozen.pdf` must also match `frozen_pdf` in the manifest; a mismatch makes the document check `invalid`.

## 5. Trust Anchor & 3-State Verification Semantics

The standalone verifier (`cli/verify.ts`) evaluates each check independently as:
- `valid`: Cryptographically verified AND matched against an externally supplied Trust Bundle (`trustedPqcFingerprints` SHA-256 hex / CA PEMs / pinned TSA Root CA / `trustedSignerCredentialFingerprints`).
- `invalid`: Hash mismatch, ByteRange gap, broken audit chain, failed cryptographic signature, or a passkey consent check above failing.
- `indeterminate`: Mathematically consistent, but external Trust Bundle / revocation status / TSA token / credential fingerprint is absent or untrusted. Never reports `valid` when trust anchors are missing.

The overall status takes `invalid` from the TSA timestamp and from passkey consents, but not their `indeterminate`; those are listed under unverified items instead. The in-app verification never places the operator's own stored passkey keys in the trust bundle.

Signer credential fingerprints can be passed in the trust bundle JSON or with `--signer-fingerprint <sha256-hex>` (repeatable). Every fingerprint must be the full 64-hex SHA-256; the CLI exits with status 2 on anything else instead of silently matching nothing. The web verifier and `POST /api/v1/verify/package` take the same values as `trustedSignerCredentialFingerprints` (and reject malformed ones with 400). The completion notice and the completion certificate show the full fingerprint. Packages with any other `protocol_version` are rejected with `UNSUPPORTED_PROTOCOL_VERSION`.
