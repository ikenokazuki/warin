# Evidence Package Public Format Specification (`jp-contract-evidence-v4`)

Every signature in a v4 package is made by a signer's own device: a passkey (WebAuthn) and an ML-DSA-65 key derived in the signer's browser from the passkey's PRF output. The package carries no operator signature, no operator public key and no certificate. Packages with any other `protocol_version` are rejected with `UNSUPPORTED_PROTOCOL_VERSION`; verify v2 and v3 packages with the release that sealed them. The audit log in a v4 package discloses only the contract's own records; records of other contracts in the same organization appear redacted (sequence and hashes only).

## 1. Archive Layout (ZIP)

```text
evidence-contract-<id>.zip
├── document.pdf                         # Final PDF: document-frozen.pdf + one incremental update drawing every consented stamp
├── document-frozen.pdf                  # Frozen PDF every signer's intent points at
├── completion-certificate.pdf           # Human-readable Agreement Completion Certificate
├── completion-certificate.json          # RFC 8785 JCS canonical JSON certificate
├── evidence.cbor                        # RFC 8949 Core Deterministic CBOR Evidence Manifest (not signed)
├── signer-consents/
│   └── 000001-<signer_id>/              # One directory per signer (sequence zero-padded to 6 digits)
│       ├── intent.json                  # Signing intent v3, RFC 8785 JCS bytes exactly as signed
│       ├── stamps-config.json           # JCS of every stamp field at intent time (incl. rendered PNGs)
│       ├── webauthn-client-data.json    # clientDataJSON bytes returned by the authenticator
│       ├── webauthn-authenticator-data.bin
│       ├── webauthn-signature.bin
│       ├── webauthn-credential-public-key.cose
│       ├── webauthn-credential.json     # credentialId, AAGUID, backup flags, registration contract/time
│       ├── mldsa65-public-key.bin       # Raw 1952-byte ML-DSA-65 public key derived from the passkey PRF
│       └── mldsa65-signature.bin        # Raw 3309-byte FIPS 204 ML-DSA-65 signature over SHA-256(intent.json)
├── tsa/                                 # Present only when TSA was requested
│   ├── request.tsq                      # DER RFC 3161 TimeStampReq
│   ├── response.tsr                     # DER RFC 3161 TimeStampResp (if attached)
│   └── meta.json                        # Salt, commitment version, coreInput, status
├── audit-events.jsonl                   # Ordered audit chain: this contract's records in full (CBOR base64 + hashes); others as {sequence, previous_hash, event_hash, redacted}
└── verification-report.json             # Snapshot at sealing time
```

## 2. Signer Keys

- **PRF input (salt)**: the constant `SHA-256("warin/pq-consent-key/v1")` (32 bytes), added by the browser; the server never sees it in its options and never receives the PRF output.
- **Seed**: HKDF-SHA-256 with ikm = the 32-byte PRF output, empty salt, info `"warin ml-dsa-65 seed v1"`, length 32.
- **Key pair**: `ml_dsa65.keygen(seed)` (`@noble/post-quantum`). A synced passkey yields the same key on every device.
- **Signer key fingerprint**: `SHA-256(JCS({"mldsa65PublicKey": base64url(ML-DSA-65 public key), "passkeyPublicKey": base64url(COSE public key)}))`, lowercase hex. It pins both keys at once.
- **ML-DSA-65 contexts**: `warin-signer-consent-v1` for consents, `warin-pq-enroll-v1` for the proof of possession at enrollment.

## 3. Canonicalization & Cryptographic Rules

- **Evidence Manifest (`evidence.cbor`)**: RFC 8949 Core Deterministic CBOR (bytewise sorted map keys, definite lengths, integer-only monetary amounts). It is not signed: its integrity comes from the ZIP SHA-256 kept outside the package and from the signers' own signatures.
- **Completion Certificate (`completion-certificate.json`)**: RFC 8785 JCS. Intentionally omits the final `evidence.cbor` hash to avoid circular dependencies.
- **Salted TSA Commitment**: `SHA-256("jp-contract-evidence-core-commitment-v1:" || salt_32bytes || cbor(core_commitment))`, where `core_commitment` is `{ commitment_version: 2, contract_id, document_version, final_pdf_sha256, frozen_pdf_sha256, signer_intent_sha256: [intent_sha256 of each signer, in signer order], audit_chain_root }`. Never transmits PDF contents or PII to the TSA.
- **Signing intent (`intent.json`)**: RFC 8785 JCS of the object below. The WebAuthn challenge is the 32 raw bytes of `SHA-256(intent.json)`, and the ML-DSA-65 signature is over the same 32 bytes, so both signatures cover the whole intent. Re-serializing the file (whitespace, key order) breaks verification by design.

```json
{
  "protocol": "contract-sign-intent-v3",
  "envelopeId": "<contract id>",
  "contractTitle": "<title>",
  "documentVersion": 1,
  "documentSha256": "<SHA-256 of document-frozen.pdf>",
  "stampsConfigSha256": "<SHA-256 of stamps-config.json>",
  "issuer": { "organizationName": "...", "userDisplayName": "...", "email": "...", "chat": { "service": "...", "id": "..." } },
  "signer": { "signerId": "...", "sequence": 2, "displayName": "...", "organizationName": "...", "email": "...", "chat": null, "keyFingerprint": "<signer key fingerprint>" },
  "otherSigners": [{ "sequence": 1, "displayName": "...", "organizationName": "...", "email": "...", "chat": null }],
  "counterpartyName": "...",
  "action": "APPROVE_AND_SIGN",
  "rpId": "<WebAuthn RP ID>",
  "nonce": "<random>",
  "expiresAt": "<ISO 8601>"
}
```

`chat` is `null` when no chat contact was entered.

## 4. Manifest Fields

- `final_pdf`: `{ filename, size_bytes, sha256, sha384 }` of `document.pdf`.
- `frozen_pdf`: `{ size_bytes, sha256 }` of `document-frozen.pdf`.
- `audit_chain`: `{ root_hash, event_count, disclosed_event_count }` (root and count cover the full chain; records not belonging to this contract are exported redacted).
- `tsa`: `{ attached, provider_id, status, gen_time, token_sha256, commitment_version, commitment_salt_b64, message_imprint }`.
- `signers[].consent` (one per signer):

| Field | Meaning |
| --- | --- |
| `intent_id` | Signing intent the signature consumed |
| `intent_sha256` | `SHA-256(intent.json)` |
| `stamps_config_sha256` | `SHA-256(stamps-config.json)` |
| `credential_id` | WebAuthn credential ID (base64url) |
| `credential_public_key_sha256` | `SHA-256` of the COSE public key bytes |
| `mldsa65_public_key_sha256` | `SHA-256(mldsa65-public-key.bin)` |
| `signer_key_fingerprint` | Signer key fingerprint of both public keys (section 2) |
| `credential_record_sha256` | `SHA-256(webauthn-credential.json)` |
| `rp_id`, `origin` | RP ID and origin the challenge was issued for |
| `confirmed_at` | Server UTC time the intent was confirmed |
| `registered_in_contract_id`, `registered_at` | Contract and time the passkey was registered |
| `registered_after_reset` | A passkey of the same email was revoked by the issuer before this one was registered |

A counterparty reuses one passkey per email within an organization, so the same `signer_key_fingerprint` appears in every package that person signed.

## 5. Per-Signer Consent Verification

For every signer listed in the manifest, the verifier checks the files under `signer-consents/<seq6>-<signer_id>/`. Any failure makes that signer `invalid`; when every check passes, the signer is `valid`:

1. `SHA-256(intent.json)` equals `intent_sha256`; the COSE key, the ML-DSA-65 public key and `webauthn-credential.json` hash to `credential_public_key_sha256`, `mldsa65_public_key_sha256` and `credential_record_sha256`; the fingerprint computed from the two public keys equals `signer_key_fingerprint`.
2. `clientDataJSON.type` is `webauthn.get`, its `challenge` (base64url-decoded) equals `SHA-256(intent.json)`, and its `origin` equals the manifest `origin`.
3. The first 32 bytes of `authenticatorData` equal `SHA-256(rp_id)`, and the User Present and User Verified flags are set.
4. The passkey signature over `authenticatorData || SHA-256(clientDataJSON)` verifies with the COSE public key (ES256, RS256 or EdDSA).
5. The ML-DSA-65 signature over `SHA-256(intent.json)` verifies with the ML-DSA-65 public key under context `warin-signer-consent-v1`. A consent without it is `invalid`.
6. `intent.json` is byte-for-byte the RFC 8785 JCS form of its own content. It has `protocol` `contract-sign-intent-v3`, `envelopeId` equal to the manifest `contract_id`, `documentVersion` equal to the manifest `document_version`, `rpId` equal to the manifest `rp_id`, `documentSha256` equal to `SHA-256(document-frozen.pdf)`, `stampsConfigSha256` equal to `SHA-256(stamps-config.json)` and to the manifest value, and `signer.keyFingerprint` equal to the computed fingerprint.
7. `signer.signerId` and `signer.sequence` match the manifest signer, and every signer has a complete set of consent files.

## 6. Whole-Package Checks

- **Document hash**: `document.pdf` matches `final_pdf` and `document-frozen.pdf` matches `frozen_pdf`.
- **Final PDF rendering**: the verifier renders `document-frozen.pdf` again with each signer's own stamp fields from that signer's `stamps-config.json` (signers in sequence order, fields in `fieldId` order, one incremental update) and requires the result to equal `document.pdf` byte for byte. Rendering is deterministic for the same input: stamp images are decoded to RGB (plus an alpha mask when any pixel is not opaque) and compressed with fflate's `zlibSync` at its default level, never with the runtime's zlib, so the bytes do not depend on the Bun or Node build. Use the verifier from the same release tag that produced the package. Each stamp image is at most 1024 px on a side, and one PDF holds at most 1000 stamps and 16 Mi pixels in total; a package beyond these limits is invalid.
- **Completion certificate**: the JSON and PDF match the manifest hashes.
- **Audit chain**: every event links to the previous one and the last hash equals `audit_chain.root_hash`. Disclosed records are recomputed in full; redacted records are checked only for sequence, linkage and a 64-hex `event_hash`. The number of disclosed records equals `disclosed_event_count`.
- **TSA timestamp (optional)**: the token matches the salted commitment and chains to the pinned root (`DigiCert Trusted Root G4` bundled, or `trustedTsaRootPem`). It proves time, not who signed, so it is not a trust anchor.

## 7. External Anchor & 3-State Semantics

Each check is reported as `valid`, `invalid` or `indeterminate`. The overall status is `valid` only when the external anchor is `valid`:

- **External anchor `valid`**: the caller gave the ZIP SHA-256 from the completion notice and it equals the SHA-256 of the ZIP being verified, or every signer's key fingerprint is in `trustedSignerKeyFingerprints`.
- **External anchor `invalid`**: the given ZIP SHA-256 differs from the ZIP.
- **External anchor `indeterminate`**: neither was given (or the input is a directory, which has no ZIP hash). The other checks are still reported item by item.

Any `invalid` item makes the overall status `invalid`; otherwise an `indeterminate` external anchor makes it `indeterminate`. A TSA timestamp and a Bitcoin record (section 8) count only when they are `invalid`. The in-app verification never trusts values stored in the operator's database.

Inputs: the CLI takes `--package-sha256 <64 hex>` and `--signer-fingerprint <64 hex>` (repeatable), or the same values in a trust bundle JSON (`packageSha256`, `trustedSignerKeyFingerprints`, `trustedTsaRootPem`). Every value must be the full 64-hex SHA-256; the CLI exits with status 2 on anything else. The CLI exits with status 1 when the overall status is `invalid`, otherwise 0. The web verifier and `POST /api/v1/verify/package` take `packageSha256` and `trustedSignerKeyFingerprints` and reject malformed values with 400. The completion notice shows the full ZIP SHA-256 and every signer key fingerprint; the completion certificate shows the fingerprints.

## 8. OpenTimestamps Proof (optional, beside the ZIP)

When an administrator has turned Bitcoin anchoring on, the server records the sealed package in Bitcoin through OpenTimestamps. The proof is a separate file and is not inside the ZIP, so the ZIP and its SHA-256 stay exactly as sealed.

- **What is recorded**: `SHA-256` of the ZIP bytes (the same value as the completion notice). Nothing else leaves the server.
- **File name**: `<ZIP file name>.ots`, e.g. `evidence-contract-<id>.zip.ots` (download `GET /api/v1/contracts/:id/evidence.ots`; the bulk export puts it beside each ZIP and lists its SHA-256 in `manifest.json`).
- **Format**: the standard OpenTimestamps detached proof, readable by the official client (`ots info`, `ots verify`, `ots upgrade`). Warin accepts only SHA-256 as the file hash. Limits: 65,536 bytes per proof, tree depth 256, 10,000 nodes, 4,096 bytes per operation argument or result.

Verification steps:

1. Parse the proof. The file hash must equal `SHA-256` of the ZIP; otherwise `invalid` with detail `ZIP_SHA256_MISMATCH`. An unreadable proof is `invalid` with an `OTS_*` detail.
2. Collect every Bitcoin attestation (height `h`, value `m` reached by applying the operations from the digest).
3. For each height, ask explorers for the block hash and the 80-byte header (`GET <api>/block-height/<h>` and `GET <api>/block/<hash>/header`, Esplora format). A header matches when the reversed double SHA-256 of the header equals the block hash and header bytes 36–68 equal `m` (internal byte order). The block time is header bytes 68–72 (unsigned 32-bit little-endian UNIX seconds). An answer whose header does not hash to the block hash that the same explorer gave is counted as that explorer's error (detail `HEADER_HASH_MISMATCH`), not as a mismatch.
4. An attestation is `match` when every answering explorer matches, `mismatch` when every one mismatches, `conflict` when they disagree, `unchecked` when none answered.

`checks.bitcoinAnchor.status` and `detail`:

- `valid` / `MATCHED`: at least one attestation matched; `matched` names the lowest matching height, its block hash and block time.
- `invalid` / `OTS_*`, `ZIP_SHA256_MISMATCH`, or `ALL_MISMATCH` (at least one attestation was checked, every checked one mismatched, none is left unchecked).
- `indeterminate` / `NOT_PROVIDED` (no proof given), `PENDING_ONLY` (no Bitcoin attestation yet), `NOT_CHECKED` (no header answers), `PARTIALLY_CHECKED` (some mismatched, some unchecked), `CONFLICT` (explorers disagree), `ZIP_SHA256_UNKNOWN` (a directory was verified).

The result also carries `lowestHeight`, `attestations` (per height and per explorer), `pendingCalendars`, `transaction` (the txid and the `OP_RETURN` value when the proof shows the Bitcoin transaction; the transaction leading to the matched height, or to the lowest height when none matched), `checkedWith`, `links` (explorer pages) and `notes`. Only `invalid` affects the overall status; a missing or unchecked proof never makes a package `invalid` or keeps it from `valid`.

Inputs: the CLI takes `--ots <file>` (no network) and, to fetch headers, `--bitcoin-check` (mempool.space and Blockstream) or `--bitcoin-esplora <http(s) URL>` (repeatable); either without `--ots`, or a non-http(s) URL, exits with status 2. The CLI looks up at most 10 heights. `POST /api/v1/verify/package` takes `otsProofBase64` (413 `OTS_PROOF_TOO_LARGE` above 65,536 bytes) and `bitcoinLookup: true`; the server then asks its fixed explorers about at most 3 heights, and only when Bitcoin anchoring is turned on there (otherwise the note `BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER`).
