# Evidence Package Public Format Specification (`jp-contract-evidence-v5`)

Every signature in a v5 package is made by a signer's own device: a passkey (WebAuthn) and an ML-DSA-65 key derived in the signer's browser from the passkey's PRF output. The package carries no operator signature, no operator public key and no certificate. A package in a format an earlier release sealed (`jp-contract-evidence-v1`, `-v2`, `-v3`) is unchecked, not bad: `packageStructure` and the overall status are `indeterminate` (`OLDER_EVIDENCE_FORMAT`, naming the last release whose CLI checks it: v1 v0.1.0, v2 v0.2.1, v3 v0.5.0), and the backup restore check does not count it as invalid. A `jp-contract-evidence-v4` package (sealed by v0.6.x) is still verified as before: it is a v5 package without confirmation mails, its intents are `contract-sign-intent-v3`, and each signer's email confirmation is reported as not applicable. Any other `protocol_version` is `invalid` (`UNSUPPORTED_PROTOCOL_VERSION`). A v5 package adds, per signer, what the signed intent says about the confirmation mail and, when it was confirmed, the minimized mail and the DKIM key record it verified with (section 10). The audit log in a v4 or v5 package discloses only the contract's own records; records of other contracts in the same organization and organization-wide records (settings, logins, TSA consent) are withheld, each run of them collapsed into one range line (sequence numbers and the hashes going in and out), so the package does not grow with the organization's history. When a TSA is enabled, the final PDF also carries a PAdES document timestamp and a DSS (section 4 and 6), and an RFC 4998 evidence record kept beside the ZIP renews the package's time proof without changing the ZIP (section 9).

## 1. Archive Layout (ZIP)

```text
evidence-contract-<id>.zip
├── document.pdf                         # Final PDF: the frozen PDF + one incremental update drawing every consented stamp (+ a document timestamp and a DSS when a TSA was enabled)
├── completion-certificate.pdf           # Human-readable Agreement Completion Certificate
├── completion-certificate.json          # RFC 8785 JCS canonical JSON certificate
├── evidence.cbor                        # RFC 8949 Core Deterministic CBOR Evidence Manifest (not signed)
├── signer-consents/
│   └── 000001-<signer_id>/              # One directory per signer (sequence zero-padded to 6 digits)
│       ├── intent.json                  # Signing intent v4 (v3 in a v4 package, or for a signer who consented before the upgrade), RFC 8785 JCS bytes exactly as signed
│       ├── stamps-config.json           # JCS of every stamp field at intent time (incl. rendered PNGs)
│       ├── webauthn-client-data.json    # clientDataJSON bytes returned by the authenticator
│       ├── webauthn-authenticator-data.bin
│       ├── webauthn-signature.bin
│       ├── webauthn-credential-public-key.cose
│       ├── webauthn-credential.json     # credentialId, AAGUID, backup flags, registration contract/time
│       ├── mldsa65-public-key.bin       # Raw 1952-byte ML-DSA-65 public key derived from the passkey PRF
│       ├── mldsa65-signature.bin        # Raw 3309-byte FIPS 204 ML-DSA-65 signature over SHA-256(intent.json)
│       ├── email-confirmation.eml       # Only when the intent says "confirmed": the minimized confirmation mail (section 10)
│       └── email-dkim-key.txt           # Only when the intent says "confirmed": the DKIM key TXT record, as received from DNS
├── tsa/                                 # Present only when TSA was requested
│   ├── request.tsq                      # DER RFC 3161 TimeStampReq
│   ├── response.tsr                     # DER RFC 3161 TimeStampResp (if attached)
│   └── meta.json                        # Salt, commitment version, coreInput, status
├── audit-events.jsonl                   # Ordered audit chain: this contract's records in full (CBOR base64 + hashes); each run of other records as one range line (section 6)
└── verification-report.json             # Snapshot at sealing time
```

The frozen PDF, the one every signer's intent points at, is not stored on its own: every later step is an incremental update that leaves the bytes before it untouched, so it is the first `frozen_pdf.size_bytes` bytes of `document.pdf`.

## 2. Signer Keys

- **PRF input (salt)**: the constant `SHA-256("warin/pq-consent-key/v1")` (32 bytes), added by the browser; the server never sees it in its options and never receives the PRF output.
- **Seed**: HKDF-SHA-256 with ikm = the 32-byte PRF output, empty salt, info `"warin ml-dsa-65 seed v1"`, length 32.
- **Key pair**: `ml_dsa65.keygen(seed)` (`@noble/post-quantum`). A synced passkey yields the same key on every device.
- **Signer key fingerprint**: `SHA-256(JCS({"mldsa65PublicKey": base64url(ML-DSA-65 public key), "passkeyPublicKey": base64url(COSE public key)}))`, lowercase hex. It pins both keys at once.
- **ML-DSA-65 contexts**: `warin-signer-consent-v1` for consents, `warin-pq-enroll-v1` for the proof of possession at enrollment.
- **Confirmation number**: the first 128 bits of the signer key fingerprint, as 32 lowercase hex digits in eight groups of four joined by `-` (`0123-4567-89ab-cdef-0123-4567-89ab-cdef`). The confirmation mail carries it (section 10), so the mail names one passkey and its ML-DSA-65 key; making another key with the same number is computationally infeasible.

## 3. Canonicalization & Cryptographic Rules

- **Evidence Manifest (`evidence.cbor`)**: RFC 8949 Core Deterministic CBOR (bytewise sorted map keys, definite lengths, integer-only monetary amounts). It is not signed: its integrity comes from the ZIP SHA-256 kept outside the package and from the signers' own signatures.
- **Completion Certificate (`completion-certificate.json`)**: RFC 8785 JCS. Intentionally omits the final `evidence.cbor` hash to avoid circular dependencies.
- **Salted TSA Commitment**: `SHA-256("jp-contract-evidence-core-commitment-v1:" || salt_32bytes || cbor(core_commitment))`, where `core_commitment` is `{ commitment_version: 2, contract_id, document_version, final_pdf_sha256, frozen_pdf_sha256, signer_intent_sha256: [intent_sha256 of each signer, in signer order], audit_chain_root }`. Never transmits PDF contents or PII to the TSA.
- **Signing intent (`intent.json`)**: RFC 8785 JCS of the object below. The WebAuthn challenge is the 32 raw bytes of `SHA-256(intent.json)`, and the ML-DSA-65 signature is over the same 32 bytes, so both signatures cover the whole intent. Re-serializing the file (whitespace, key order) breaks verification by design.

```json
{
  "protocol": "contract-sign-intent-v4",
  "envelopeId": "<contract id>",
  "contractTitle": "<title>",
  "documentVersion": 1,
  "documentSha256": "<SHA-256 of the frozen PDF>",
  "stampsConfigSha256": "<SHA-256 of stamps-config.json>",
  "issuer": { "organizationName": "...", "userDisplayName": "...", "email": "...", "chat": { "service": "...", "id": "..." } },
  "signer": { "signerId": "...", "sequence": 2, "displayName": "...", "organizationName": "...", "email": "...", "chat": null, "keyFingerprint": "<signer key fingerprint>" },
  "otherSigners": [{ "sequence": 1, "displayName": "...", "organizationName": "...", "email": "...", "chat": null }],
  "counterpartyName": "...",
  "action": "APPROVE_AND_SIGN",
  "rpId": "<WebAuthn RP ID>",
  "nonce": "<random>",
  "expiresAt": "<ISO 8601>",
  "emailConfirmation": { "status": "confirmed", "nameClass": "domain", "dkimDomain": "example.co.jp", "dkimSelector": "s1", "mailSha256": "<SHA-256 of email-confirmation.eml>", "receivedAt": "<ISO 8601>" }
}
```

`chat` is `null` when no chat contact was entered. `emailConfirmation` is one of:

- `{ "status": "confirmed", "nameClass", "dkimDomain", "dkimSelector", "mailSha256", "receivedAt" }`: the signer's mail for this address and this passkey was confirmed. `nameClass` is `domain` or `workspace` (section 10), `dkimDomain` and `dkimSelector` are the d= and s= of the DKIM signature used, `mailSha256` is the SHA-256 of `email-confirmation.eml`, and `receivedAt` the server UTC time the mail arrived.
- `{ "status": "skipped", "reason": "signer_cannot_send" }`: the signer chose "メールを送れない場合" and went on without the mail.
- `{ "status": "not_applicable" }`: the feature was off on the server.

Both signatures cover the whole intent, this field included. The TSA commitment covers each intent through `signerIntentSha256`, so `commitment_version` stays 2. A `contract-sign-intent-v3` intent is the same object without `emailConfirmation`.

## 4. Manifest Fields

- `final_pdf`: `{ filename, size_bytes, sha256, sha384, doc_timestamp_status, doc_timestamp_failure_code, doc_timestamp }` of `document.pdf` (the hashes cover the PDF with its document timestamp).
  - `doc_timestamp_status`: `attached` (the PDF carries one document timestamp), `failed` (a TSA was enabled but no token that verifies came back; the PDF has none) or `not_requested` (no TSA was enabled).
  - `doc_timestamp_failure_code`: the failure code when `failed` (the TSA's error or the verify reason), else `null`.
  - `doc_timestamp`: `{ gen_time, accredited, revocation_status }` when `attached`, else `null`. `accredited` is `{ service_id, service_name, list_date }` when the token's signer certificate was on the accredited list at sealing time, else `null`. `revocation_status` is `included` (revocation data, an OCSP response or a readable CRL, was put into the DSS) or `missing` (only the certificates were); it records what was included, not a judgement that the certificates are good.
- `frozen_pdf`: `{ size_bytes, sha256 }` of the frozen PDF, which is the first `size_bytes` bytes of `document.pdf`.
- `audit_chain`: `{ root_hash, event_count, disclosed_event_count }` (root and count cover the full chain; records not belonging to this contract are exported as range lines).
- `tsa`: `{ attached, provider_id, status, gen_time, token_sha256, kind, display_name, cert_not_after, accredited, commitment_version, commitment_salt_b64, message_imprint }`. `kind` is the administrator's setting (`accredited`, `custom` or `digicert`) and `display_name` its name; `cert_not_after` is the TSA certificate's expiry; `accredited` is the sealing-time judgement, as in `doc_timestamp`. `kind` `accredited` with `accredited` `null` means the configured service's certificate was not on the list.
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

- `signers[].email_confirmation` (v5 only; absent for a signer whose intent is `contract-sign-intent-v3`): a copy of the intent's `emailConfirmation`, in snake case. `skipped` and `not_applicable` are the intent's object as it is. `confirmed` is `{ status, name_class, dkim_domain, dkim_selector, mail_sha256, dkim_key_record_sha256, received_at, email }`, where `dkim_key_record_sha256` is the SHA-256 of `email-dkim-key.txt` (the one value the intent does not carry) and `email` is the intent's `signer.email`. The verifier takes the intent as the source of truth and requires the manifest entry to equal it, field by field (section 10).

A counterparty reuses one passkey per email within an organization, so the same `signer_key_fingerprint` appears in every package that person signed.

## 5. Per-Signer Consent Verification

For every signer listed in the manifest, the verifier checks the files under `signer-consents/<seq6>-<signer_id>/`. Any failure makes that signer `invalid`; when every check passes, the signer is `valid`:

1. `SHA-256(intent.json)` equals `intent_sha256`; the COSE key, the ML-DSA-65 public key and `webauthn-credential.json` hash to `credential_public_key_sha256`, `mldsa65_public_key_sha256` and `credential_record_sha256`; the fingerprint computed from the two public keys equals `signer_key_fingerprint`.
2. `clientDataJSON.type` is `webauthn.get`, its `challenge` (base64url-decoded) equals `SHA-256(intent.json)`, and its `origin` equals the manifest `origin`.
3. The first 32 bytes of `authenticatorData` equal `SHA-256(rp_id)`, and the User Present and User Verified flags are set.
4. The passkey signature over `authenticatorData || SHA-256(clientDataJSON)` verifies with the COSE public key (ES256, RS256 or EdDSA).
5. The ML-DSA-65 signature over `SHA-256(intent.json)` verifies with the ML-DSA-65 public key under context `warin-signer-consent-v1`. A consent without it is `invalid`.
6. `intent.json` is byte-for-byte the RFC 8785 JCS form of its own content. It has `protocol` `contract-sign-intent-v4` when the manifest signer has `email_confirmation` (v5 only) and `contract-sign-intent-v3` otherwise, `envelopeId` equal to the manifest `contract_id`, `documentVersion` equal to the manifest `document_version`, `rpId` equal to the manifest `rp_id`, `documentSha256` equal to the SHA-256 of the frozen PDF, `stampsConfigSha256` equal to `SHA-256(stamps-config.json)` and to the manifest value, and `signer.keyFingerprint` equal to the computed fingerprint.
7. `signer.signerId` and `signer.sequence` match the manifest signer, and every signer has a complete set of consent files.

## 6. Whole-Package Checks

- **Document hash**: `document.pdf` matches `final_pdf`, and its first `frozen_pdf.size_bytes` bytes (the frozen PDF) hash to `frozen_pdf.sha256`.
- **Final PDF rendering**: the verifier renders the frozen PDF again with each signer's own stamp fields from that signer's `stamps-config.json` (signers in sequence order, fields in `fieldId` order, one incremental update) and requires the result to equal `document.pdf` byte for byte; when `frozen_pdf.size_bytes` is not a whole number from 1 to the length of `document.pdf`, or that start of `document.pdf` does not hash to `frozen_pdf.sha256`, nothing is rendered and the check is `invalid` (`FROZEN_PDF_MISMATCH`). When `document.pdf` carries a document timestamp, the verifier appends the token and the DSS found in it to the rendered PDF exactly as the server writes them and compares that instead; more than one document timestamp in `document.pdf` is invalid. The embedded token's signature is not verified on its own: the PDF's bytes are bound by the manifest hash, and the ZIP SHA-256 from outside binds the manifest. Check the token with a PDF tool such as pyHanko. Rendering is deterministic for the same input: stamp images are decoded to RGB (plus an alpha mask when any pixel is not opaque) and compressed with fflate's `zlibSync` at its default level, never with the runtime's zlib, so the bytes do not depend on the Bun or Node build. Use the verifier from the same release tag that produced the package. Each stamp image is at most 1024 px on a side, and one PDF holds at most 1000 stamps and 16 Mi pixels in total; a package beyond these limits is invalid.
- **Completion certificate**: the JSON and PDF match the manifest hashes.
- **Audit chain**: `audit-events.jsonl` holds one JSON object per line, in sequence order, of two kinds:
  - a record of this contract, in full: its columns, `event_cbor_b64` (the canonical CBOR the hash covers), `previous_hash` and `event_hash`;
  - a run of consecutive records withheld from the package: `{"redacted_range": true, "first_sequence": a, "last_sequence": b, "previous_hash": <hash of record a-1, or 64 zeros when a is 1>, "last_event_hash": <hash of record b>}` with a ≤ b.

  The verifier reads the lines in order. Each line must start at the next sequence number (a range at `first_sequence`), and its `previous_hash` must equal the previous line's last hash. A full record is recomputed (`event_hash` = SHA-256 of the previous hash and its CBOR), and each of its columns must equal the same field of its CBOR (`EVENT_COLUMN_CBOR_MISMATCH`); a range is checked only for its numbers, its linkage and a 64-hex `last_event_hash`, which then becomes the previous hash, with `last_sequence + 1` as the next number. The last hash equals `audit_chain.root_hash`, the records counted equal `event_count`, and the full records equal `disclosed_event_count`. There is at most one range per gap between full records (the number of full records + 1), plus two: a range also ends where the completion certificate's `auditChain.rootHash` points into the chain and, when `tsa/meta.json` is present, where its `coreInput.auditChainRoot` (the commitment's `audit_chain_root`) does, so each of those hashes is the last hash of a line. The verifier requires both: the line ending at record `auditChain.eventCount` must end with the certificate's `auditChain.rootHash` (`CERTIFICATE_CHAIN_POINT_NOT_A_LINE_END`), and `coreInput.auditChainRoot` must be the last hash of a line (see the TSA timestamp below).
- **TSA timestamp (optional)**: the token matches the salted commitment and chains to a pinned anchor: every certificate bundled with the verifier (`src/evidence/trust-anchors/*.pem`; today `DigiCert Trusted Root G4`, and the CAs that issue the listed accredited TSAs' certificates: `GlobalSign R45 AATL TimeStamping Root CA 2021`, `GlobalSign CA for AATL - SHA384 - G4`, `GlobalSign Partners Timestamping CA - SHA384 - G4` and `SECOM TimeStamping CA3`; an anchor need not be self-signed), or `trustedTsaRootPem` and `trustedTsaRootPems` (an array of PEM strings). The signer certificate must carry one critical extended key usage holding id-kp-timeStamping alone (RFC 3161 section 2.3), or the token is `invalid` (`MISSING_TIME_STAMPING_EKU`, `TSA_CERT_EKU_NOT_TIMESTAMPING_ONLY`, `TSA_CERT_EKU_NOT_CRITICAL`). The token covers `coreInput` in `tsa/meta.json`, so `coreInput` must be this package's: `contractId` and `documentVersion` equal the manifest's, `finalPdfSha256` is the SHA-256 of `document.pdf`, `frozenPdfSha256` equals `frozen_pdf.sha256`, `signerIntentSha256` lists each signer's `intent_sha256` in signer order, and `auditChainRoot` is the last hash of a line of `audit-events.jsonl`. The manifest's `tsa` must describe these files: `token_sha256` is the SHA-256 of `tsa/response.tsr`, `message_imprint` and `commitment_salt_b64` equal `tsa/meta.json`'s, `commitment_version` is 2, and `gen_time` and `cert_not_after`, when not `null`, equal the token's time and its signer certificate's expiry. Otherwise the timestamp is `invalid` (`TSA_NOT_OF_THIS_PACKAGE`), so another contract's `tsa/` files never pass for this package's, even when only signer key fingerprints anchor it. A token kept though it did not verify when the package was sealed (the manifest's `tsa.status` is `verification_failed`; its `gen_time` and `cert_not_after` are `null`) is `indeterminate` (`TSA_NOT_VERIFIED_AT_SEAL`) when it does not verify now either, and reads as an attached token when it does (with the caller's own roots, say); the checks above that tie it to this package still make it `invalid`. A token from the operator's own TSA (the manifest's `tsa.kind` is `custom`) that is tied to this package and passes every check before its chain, but whose chain reaches none of the given anchors, is `indeterminate` (`TSA_CUSTOM_ROOT_NOT_GIVEN`, saying to pass the operator's certificate in `--trust-bundle`). Reaching is decided by names: from the signer certificate, the issuer names followed through the token's other certificates never equal a given anchor's subject. A chain that reaches an anchor's name but fails on a certificate (a signature, a validity period at the token's time), and a token whose manifest kind is not `custom`, stay `invalid` (`TSA_CHAIN_INVALID`); a token that did not verify at sealing either stays `TSA_NOT_VERIFIED_AT_SEAL`. It proves time, not who signed, so it is not a trust anchor. For a valid token the result carries the verifier's own judgement (`accreditedNow`) when it has a list. The sealing-time accreditation (`accreditedAtSeal`, from the manifest) and `accreditationMismatch` (true when the two differ or the manifest's claim is malformed) are given only when the overall result is `valid` and the ZIP SHA-256 was given from outside, as for `docTimestamp`: nothing else covers the manifest's claim.

## 7. External Anchor & 3-State Semantics

Each check is reported as `valid`, `invalid` or `indeterminate`. The overall status is `valid` only when the external anchor is `valid`:

- **External anchor `valid`**: the caller gave the ZIP SHA-256 from the completion notice and it equals the SHA-256 of the ZIP being verified, or every signer's key fingerprint is in `trustedSignerKeyFingerprints`.
- **External anchor `invalid`**: the given ZIP SHA-256 differs from the ZIP.
- **External anchor `indeterminate`**: neither was given (or the input is a directory, which has no ZIP hash). The other checks are still reported item by item.

A line of `audit-events.jsonl` that is not a JSON object (or a full record whose `event_cbor_b64`, `previous_hash` or `event_hash` is not a string), or a manifest without the maps `final_pdf`, `frozen_pdf`, `completion_certificate`, `audit_chain` and `tsa` or without `signers` as a list of maps, makes the package `invalid` (`PACKAGE_MALFORMED`), as an unreadable ZIP does; a record whose CBOR does not decode makes the audit chain `invalid` (`EVENT_CBOR_UNDECODABLE`); a hash in the manifest that is not a string fails its comparison, so that check is `invalid`; and a `tsa/meta.json` beside a token that is not a JSON object with string `commitmentSaltB64` and `messageImprint`, a `nonce` that is a string or `null`, and a `coreInput` object (`documentVersion` an integer, `signerIntentSha256` a list of strings, the other fields strings) makes the TSA timestamp `invalid` (`TSA_META_MALFORMED`). Any other error while verifying is the verifier's own and gives no verdict: the CLI exits with status 2 and the API answers 500.

Any `invalid` item makes the overall status `invalid`; otherwise an `indeterminate` external anchor makes it `indeterminate`. A TSA timestamp, a Bitcoin record (section 8) and an email confirmation (section 10) count only when they are `invalid`. The in-app verification never trusts values stored in the operator's database.

The detail codes below decide whether a package is unchecked, bad, or gets no verdict at all:

| Detail | Check | Status | Overall status |
| --- | --- | --- | --- |
| `PACKAGE_MALFORMED` | `packageStructure` | `invalid` | `invalid` |
| `UNSUPPORTED_PROTOCOL_VERSION` (a format Warin never wrote) | `packageStructure` | `invalid` | `invalid` |
| `OLDER_EVIDENCE_FORMAT` (v1, v2, v3) | `packageStructure` | `indeterminate` | `indeterminate` |
| `TSA_META_MALFORMED` | `tsaTimestamp` | `invalid` | `invalid` |
| `TSA_NOT_OF_THIS_PACKAGE` | `tsaTimestamp` | `invalid` | `invalid` |
| `TSA_NOT_VERIFIED_AT_SEAL` | `tsaTimestamp` | `indeterminate` | not affected |
| `TSA_CUSTOM_ROOT_NOT_GIVEN` | `tsaTimestamp` | `indeterminate` | not affected |
| `TSA_CUSTOM_ROOT_NOT_GIVEN at <i>` | `evidenceRecord` | `indeterminate` | not affected |
| `ARCHIVE_TOO_LARGE` (server only: the ZIP, an entry, the audit log) | `packageStructure` | `indeterminate` | `indeterminate` |
| `ARCHIVE_TOO_LARGE` (server only: an evidence record over 512 KiB) | `evidenceRecord` | `indeterminate` | not affected |
| `VERIFY_RESOURCE_LIMIT` (server only) | `packageStructure` | `indeterminate` | `indeterminate` |
| `TRUSTED_TSA_ROOT_UNREADABLE` | none | no verdict | the CLI exits with status 2; the API answers 500 |
| `EMAIL_CONFIRMATION_*` | `emailConfirmations` | see 10.5 | `invalid` only when the item is `invalid` (10.5) |

When `packageStructure` is `indeterminate` or `invalid` this way, the other checks are skipped (`indeterminate`) and the overall status is that of `packageStructure`, whatever anchor was given.

On the server (the web verifier and `POST /api/v1/verify/package`), the verifier adds up the sizes a ZIP's entries declare before inflating it. Over 82 MiB in total (twice the upload limit for the final PDF, plus the package limit for the rest) or over 10,000 entries, nothing is inflated, and `packageStructure` and the overall status are `indeterminate` (`ARCHIVE_TOO_LARGE`, with a pointer to the CLI): the check bounds work, and such a ZIP is unchecked, not proven bad. The same holds for an entry over its parse bound, checked after inflating and before parsing: `audit-events.jsonl` is read one line at a time, up to 10,000 lines of up to 64 KiB each; the `stamps-config.json` files (they carry the stamp images) together up to 40 MiB and 1,048,576 of the bytes `,` `:` `[` `{`; each per-signer file but `intent.json`, `stamps-config.json` and `email-confirmation.eml` (up to 256 KiB, the receiving limit) up to 8 KiB; any other entry but the two PDFs up to 512 KiB; and all the entries but the two PDFs and the `stamps-config.json` files together up to 4 MiB. A package Warin makes stays within these with about 44 to 50 signers who have the longest names the app accepts, and with stamp images as large as a package within the upload limit can hold (20 signers with three stamps of 50 KB each take 31.7 MiB). On the server, each package is verified in a fresh child process, killed when its memory passes 640 MiB or after 60 s; that, and any other abnormal end of the child, gives `indeterminate` for `packageStructure` and the overall status (`VERIFY_RESOURCE_LIMIT`, with a pointer to the CLI): the package is unchecked, not proven bad. The CLI has no such cap, so every package Warin makes can be verified with it; a ZIP from an untrusted source can then use a lot of memory on that machine. The server's backup restore check verifies the packages the server sealed itself in process, without these caps or the child process.

Inputs: the CLI takes `--package-sha256 <64 hex>` and `--signer-fingerprint <64 hex>` (repeatable), or the same values in a trust bundle JSON (`packageSha256`, `trustedSignerKeyFingerprints`, `trustedTsaRootPem`, `trustedTsaRootPems`). Every value must be the full 64-hex SHA-256; the CLI exits with status 2 on anything else, and on a `trustedTsaRootPem` or `trustedTsaRootPems` entry that is not a PEM certificate (`TRUSTED_TSA_ROOT_UNREADABLE`, naming the entry): the trust bundle is the caller's input, so it never becomes the package's verdict. On the server the extra roots are the custom TSA certificates the operator registered, so one that is not a certificate is a server error (500). The CLI exits with status 1 when the overall status is `invalid`, otherwise 0. The web verifier and `POST /api/v1/verify/package` take `packageSha256` and `trustedSignerKeyFingerprints` and reject malformed values with 400. The completion notice shows the full ZIP SHA-256 and every signer key fingerprint; the completion certificate shows the fingerprints.

`POST /api/v1/verify/package` takes `multipart/form-data`, the files as they are: the ZIP in the file part `package` (required), and the text parts `packageSha256` and `trustedSignerKeyFingerprints` (one part per fingerprint). Anything else, such as JSON with base64, is refused with 415 `UNSUPPORTED_MEDIA_TYPE`. A request over 32 MiB in all is refused with 413 and a pointer to the CLI. The server verifies one package at a time: a request that arrives while another is being verified gets 503 `VERIFY_BUSY` (`Retry-After: 5`). A request takes its turn only once its whole body has arrived, so a slow upload keeps no one else waiting.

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

Inputs: the CLI takes `--ots <file>` (no network) and, to fetch headers, `--bitcoin-check` (mempool.space and Blockstream) or `--bitcoin-esplora <http(s) URL>` (repeatable); either without `--ots`, or a non-http(s) URL, exits with status 2. The CLI looks up at most 10 heights. `POST /api/v1/verify/package` takes the file part `ots` (413 `OTS_PROOF_TOO_LARGE` above 65,536 bytes) and the text part `bitcoinLookup` set to `true`; the server then asks its fixed explorers about at most 3 heights, and only when Bitcoin anchoring is turned on there (otherwise the note `BITCOIN_LOOKUP_DISABLED_ON_THIS_SERVER`). The lookup is made before the request takes its turn (section 7), so a slow explorer keeps no one else's verification waiting. The server makes one lookup at a time: a request that asks while another is looking up gets no lookup and the note `BITCOIN_LOOKUP_BUSY`, so its Bitcoin check stays unchecked and the overall status does not change.

## 9. Evidence Record (optional, beside the ZIP) and a Renewed Final PDF

When a TSA is enabled, the server renews the time proof of every completed contract before it lapses: at 9 years 11 months after the latest timestamp, or one month before that timestamp's TSA certificate expires, whichever is earlier. The ZIP is never changed.

- **File name**: `<ZIP file name>.ers`, e.g. `evidence-contract-<id>.zip.ers` (download `GET /api/v1/contracts/:id/evidence.ers`, or `GET /api/v1/signer-portal/contracts/:id/evidence.zip.ers` from the signer dashboard).
- **Format**: an RFC 4998 `EvidenceRecord`, DER: `version` 1, one digest algorithm (SHA-256, parameters absent or NULL), no `cryptoInfos` or `encryptionInfo`, exactly one `ArchiveTimeStampChain`, and each `ArchiveTimeStamp` holding only its `timeStamp` (an RFC 3161 token, no reduced hash tree). One record per ZIP.
- **Chain**: the first timestamp's message imprint is the ZIP's SHA-256. Each later one is an RFC 4998 section 5.2 timestamp renewal: its imprint is the SHA-256 of the previous `timeStamp`'s DER.

Verification steps (`checks.evidenceRecord`):

1. Parse the record; anything but the form above is `invalid` with `MALFORMED_RECORD: <reason>`.
2. For each timestamp `i`, verify the token against the expected imprint and the pinned roots. A wrong imprint is `ZIP_HASH_MISMATCH` (i = 0) or `CHAIN_HASH_MISMATCH at i`; any other failure is `TOKEN_INVALID at i`, except a token that passes every check before its chain but whose chain reaches no given anchor by name (as for the ZIP's token, with no kind, which the record does not carry): the record is then `indeterminate` (`TSA_CUSTOM_ROOT_NOT_GIVEN at i`) and the later timestamps are not checked.
3. Each `genTime` must be later than the previous one (`GEN_TIME_NOT_INCREASING at i`) and earlier than the previous timestamp's TSA certificate expiry; for the first, the expiry of the TSA token inside the ZIP (if it has one) as the verifier itself verified it (`RENEWAL_AFTER_EXPIRY at i`).
4. `valid` lists every timestamp's `genTime`, certificate expiry and accreditation. A valid record says the chain was unbroken; it does not say the last certificate is still unexpired.

No record is `indeterminate` with the detail `not provided`. On the server, a record over 512 KiB is `indeterminate` (`ARCHIVE_TOO_LARGE`, with a pointer to the CLI) without being parsed. A directory package is `indeterminate` with the detail `A directory has no ZIP SHA-256 for the evidence record; verify the ZIP itself`. Only `invalid` affects the overall status.

**Renewed final PDF** (`checks.pdfPrefix`): each renewal also appends a DSS and a new document timestamp to the latest final PDF and keeps it as a new version; the earlier versions stay. Given such a PDF, the verifier requires it to start with the ZIP's `document.pdf` byte for byte (`PDF_PREFIX_MISMATCH`), then rebuilds every appended step (a document timestamp written from the token found plus a DSS written from the data found) and requires byte equality (`PDF_APPENDED_CONTENT_NOT_TIMESTAMPS`), so an appended revision cannot change page content. More than 100 appended timestamps is `indeterminate` (`PDF_TOO_MANY_TIMESTAMPS`): the check bounds work on the public endpoint, and such a PDF is unchecked, not proven bad. The tokens of the appended steps are not verified on their own. No PDF is `indeterminate` with the detail `not provided`. Only `invalid` affects the overall status.

Inputs: the CLI takes `--ers <file>` and `--pdf <file>`; `POST /api/v1/verify/package` takes the file parts `evidenceRecord` (413 `EVIDENCE_RECORD_TOO_LARGE` above 1 MiB) and `pdf`.

## 10. Email Confirmation (v5, per signer)

When the operator has turned the feature on, a signer who has just registered a passkey sends one short mail from the invited address, and the server keeps it if the mail's DKIM signature shows that it came through the provider of that address's domain. The mail carries the confirmation number (section 2), so it ties "invited address × passkey (signer key fingerprint)". The issuer and the operator cannot make such a signature: only the domain's mail provider holds the DKIM private key. The confirmation is made once per address and fingerprint, and every later package signed with the same pair carries the same mail again, so each package can be checked on its own.

### 10.1 The mail

- **To**: `<one-time token>@<receive domain>` (for example `k7f3q9xm…@confirm.contract.example.jp`). The token only links the mail to the waiting request; it expires after 7 days, and mail to any other address is refused.
- **Subject**: exactly `メールアドレスの確認`. A reply or a forward (with `Re:`, `Fwd:` and the like) does not pass: otherwise an issuer could have the signer reply, with the quoted text, to a mail carrying the issuer's own confirmation number.
- **Body**: `<service host> で、このアドレスのパスキーを登録しました。確認番号: <confirmation number>`. Only the number is looked for, in the body only; a company signature appended to the body does not matter.

### 10.2 What the server accepts

A received mail (at most 256 KiB) goes through these steps, whichever entrance it came by:

1. The mail parses, with at most one of each top-level `MIME-Version`, `Content-Type` and `Content-Transfer-Encoding`. Otherwise `MAIL_UNPARSABLE`.
2. It has exactly one From address, equal to the invited address (normalized). Otherwise `FROM_MISMATCH`.
3. It has exactly one Subject which, with its RFC 2047 encoded words decoded and the outer whitespace removed, equals the subject above. Otherwise `SUBJECT_MISMATCH`.
4. The text of the body (`text/plain` and `text/html` parts, quoted-printable or base64, in UTF-8, US-ASCII, ISO-2022-JP, Shift_JIS, EUC-JP or ISO-8859-1; any other charset is read as Latin-1, which still finds the ASCII number) contains the confirmation number, ignoring case, whitespace and hyphens or dashes. Otherwise `NUMBER_NOT_FOUND`.
5. Among the first five `DKIM-Signature` headers, a signature is a candidate when it is `v=1` with `a=rsa-sha256` or `a=ed25519-sha256`, its h= covers both From and Subject, it has no l= (a body length would leave the number outside what is signed), it has not expired (x=), and its s= and d= make a sane DNS name. Its d= is classed against the From domain (10.3); only `domain` and `workspace` candidates are tried, `domain` first, at most three. For each, the server fetches the TXT records of `<s>._domainkey.<d>` and takes the first record that is a key of the signature's algorithm (`t=y`, an empty `p=`, and a record whose `h=` leaves out SHA-256 or whose `s=` leaves out email do not count). The first candidate whose signature verifies with that key (RFC 6376, `simple` or `relaxed` canonicalization, the whole body hashed; Ed25519 per RFC 8463; an RSA key under 1024 bits never verifies) is used. When none does, the reason is `DKIM_MICROSOFT365_TENANT` if a Microsoft 365 tenant's signature was seen, `DKIM_WORKSPACE_UNSUPPORTED_DOMAIN` if a Google Workspace signature with a matching label but an unsupported domain was seen, and `DKIM_UNVERIFIED` otherwise.
6. The server minimizes the mail (10.4) and checks the minimized mail again as the verifier does (10.5), so it never keeps a mail the verifier would refuse. It then keeps the received mail as it was (server only, encrypted like the other blobs), the minimized mail, the name class, d=, s=, the TXT record exactly as received, the time and the entrance, and records `EMAIL_CONFIRMATION_CONFIRMED` in the audit log.

### 10.3 Name classes

The class of a signature's d= decides whether it can confirm the From address. The issuer could otherwise forge the From on their own server and sign it with their own name.

| Class | When | Confirms |
| --- | --- | --- |
| `domain` | d= is the From domain itself or a parent of it (`example.co.jp` for `taro@example.co.jp`, `gmail.com` for a Gmail address), or a pair listed in `PROVIDER_DOMAIN_EQUIVALENTS` (empty in this release) | Yes. This is the main path: the mail provider of a company that signs with its own domain (its own server, a hosting service, or Google Workspace or Microsoft 365 set up to sign with the company's domain) |
| `workspace` | d= is `<label>.<8 digits>.gappssmtp.com`, the label equals the From domain with its dots replaced by hyphens, and the From domain has exactly one dot and no hyphen (`example.jp`) | Yes, as the signature of the mail service (Google Workspace without the company's own DKIM name) |
| `workspace_unsupported` | The label matches, but the From domain has more than one dot or a hyphen (`example.co.jp`, say) | No: `example.co.jp` and the different domain made by turning one of its dots into a hyphen share the label `example-co-jp`, so the owner of that look-alike could pass |
| `microsoft365` | d= ends with `.onmicrosoft.com` | No, not yet: a tenant name is chosen freely and cannot be tied to the From domain, so a mail an issuer's tenant was allowed to send under someone else's address could carry the issuer's tenant signature |
| `unknown` | Anything else | No |

### 10.4 The minimized mail (`email-confirmation.eml`)

The package carries only what the check needs, so that the signer's internal headers (`Received` and the like) do not reach the other parties of the contract: the `DKIM-Signature` header used, then the headers its h= covers (in their original order), then the top-level `MIME-Version`, `Content-Type` and `Content-Transfer-Encoding` when they are not signed (needed to read the body), each line as received and ending with CRLF, a blank line and the body as received. `email-dkim-key.txt` is the TXT record of `<s>._domainkey.<d>` as received from DNS (its strings joined), in UTF-8.

### 10.5 Verification

The verifier reports one `checks.emailConfirmations` item per manifest signer (`signerId`, `sequence`, `state` `confirmed` / `skipped` / `not_applicable`, `status`, `detail`, and for a confirmed mail `nameClass` and `dkimDomain`). The signed intent is the source of truth.

**`invalid`** (makes the overall status `invalid`):

| Detail | Meaning |
| --- | --- |
| `EMAIL_CONFIRMATION_NOT_IN_INTENT` | A v5 signer whose intent does not say `confirmed`, `skipped` or `not_applicable` (a v4 intent without it, or a v3 intent with a manifest entry) |
| `EMAIL_CONFIRMATION_FILES_MISSING` | The intent says `confirmed` but `email-confirmation.eml` or `email-dkim-key.txt` is missing |
| `EMAIL_CONFIRMATION_MANIFEST_MISMATCH` | The manifest's `email_confirmation` is not the intent's (including `dkim_key_record_sha256` against `email-dkim-key.txt`, and `email` against the intent's `signer.email`) |
| `EMAIL_CONFIRMATION_MAIL_HASH_MISMATCH` | `email-confirmation.eml` does not hash to the intent's `mailSha256` |
| `EMAIL_CONFIRMATION_MAIL_INVALID: <reason>` | The mail fails against the stored key record: `UNPARSABLE`; `SIGNATURE_NOT_FOUND` (no signature with the intent's d= and s= and without l=); `DKIM_FAILED` (the file is not exactly its own minimized form, or the signature does not verify with the stored key); `FROM_MISMATCH` (From is not the intent's `signer.email`); `SUBJECT_MISMATCH` (Subject is not signed or not exactly the subject); `NUMBER_MISMATCH` (the body lacks the number made from `signer_key_fingerprint`) |
| `EMAIL_CONFIRMATION_MALFORMED` | Anything else unreadable |

**`indeterminate`** (does not change the overall status):

- The package is `jp-contract-evidence-v4`, or the signer's intent is `contract-sign-intent-v3` with no manifest entry (signed before the upgrade): not applicable.
- `skipped` (`メールの確認なし（相手方が送れないを選択）`) and `not_applicable`.
- The mail verifies, but this verifier does not know the pair of d= and the From domain (its class is not `domain` or `workspace`; a pair added to `PROVIDER_DOMAIN_EQUIVALENTS` in a later release, say), so an older verifier never calls a newer package invalid.
- The mail verifies with the stored key, but the key has not been found in DNS now. The detail says that the key is the stored one, which a third party's record of the key or another mail signed with the same key can confirm, and then why it was not checked: `--offline`, a server where the feature is off, no record with the same key in DNS now (`今の DNS に同じ鍵がありません。`, said only when DNS answered: records without the same key, or the name not found, `ENOTFOUND` / `ENODATA`), or a lookup that failed in any other way, such as a timeout, SERVFAIL or no network (`DNS を引けませんでした（<code>）。` with the resolver's error code, or `エラー` without one).

**`valid`**: the mail verifies with the stored key, its class is `domain` or `workspace`, and a TXT record of `<s>._domainkey.<d>` in DNS now holds the same public key (the decoded p= of a usable key equals the stored record's; the other tags may differ).

A stored key alone cannot be told apart from one the operator made up, which is why the verifier looks at DNS itself. Providers rotate keys: once the old key is gone from DNS, the check stays `indeterminate`, and the result says so plainly.

**DNS lookups**: only the TXT records of `<s>._domainkey.<d>`, once per distinct name, only for mails that passed every offline check and whose class is `domain` or `workspace`, at most 16 names per verification, as a fully qualified name (with a trailing dot), with a 5-second timeout and no retry. Nothing else in the package is looked up. The CLI looks the names up through the system's resolver unless given `--offline`. The web verifier and `POST /api/v1/verify/package` look them up only when the feature is on on that server; otherwise each such item stays `indeterminate` with a note to use the CLI. The server also looks up these TXT records when a mail arrives (at most three per mail), and the MX records of the signer's domain only to choose which compose button to show.
