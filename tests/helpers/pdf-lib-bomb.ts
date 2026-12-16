import * as UPNGNamespace from "@pdf-lib/upng";
import { Zlib, zipSync } from "fflate";
import { encodeCanonicalCbor } from "../../src/crypto/canonicalization.ts";
import { sha256Hex } from "../../src/crypto/hashing.ts";
import { signerKeyFingerprint } from "../../src/crypto/pqc/mldsa.ts";

const UPNG = ((UPNGNamespace as unknown as { default?: typeof UPNGNamespace }).default ?? UPNGNamespace) as typeof UPNGNamespace;

/** zlib of `n` zero bytes, made in pieces. */
function zlibZeros(n: number): Uint8Array {
  const chunks: Uint8Array[] = [];
  const z = new Zlib({ level: 9 }, (c) => chunks.push(c));
  const piece = new Uint8Array(16 * 1024 * 1024);
  for (let done = 0; done < n; done += piece.length) z.push(piece, done + piece.length >= n);
  return Buffer.concat(chunks);
}

/**
 * A ZIP of about 17 KiB whose document.pdf is its own frozen PDF, with one object stream that inflates to 1 GiB of zeros
 * and one signer with a stamp image, so that verifying it renders the final PDF: pdf-lib reads the stream whole.
 */
export function pdfLibBombZip(): Uint8Array {
  const z = zlibZeros(1024 * 1024 * 1024);
  const doc = new Uint8Array(
    Buffer.concat([
      Buffer.from(`%PDF-1.7\n1 0 obj<</Type/ObjStm/N 1/First 4/Filter/FlateDecode/Length ${z.length}>>stream\n`, "latin1"),
      z,
      Buffer.from("\nendstream\nendobj\ntrailer<</Root 1 0 R>>\n%%EOF\n", "latin1"),
    ])
  );
  const png = Buffer.from(UPNG.encode([new Uint8Array(4 * 4 * 4).fill(200).buffer], 4, 4, 0)).toString("base64");
  const field = { fieldId: "f1", pageIndex: 0, fieldType: "custom_image", signerId: "s1", xNorm: 0.01, yNorm: 0.01, widthNorm: 0.1, heightNorm: 0.1, rotationDeg: 0, appearanceConfig: { renderedPngBase64: png } };
  const one = new Uint8Array([1]);
  const dir = "signer-consents/000001-s1/";
  const files: Record<string, Uint8Array> = {
    "document.pdf": doc,
    "completion-certificate.pdf": new Uint8Array(1),
    "completion-certificate.json": Buffer.from("{}"),
    "audit-events.jsonl": new Uint8Array(0),
    [`${dir}stamps-config.json`]: Buffer.from(JSON.stringify([field])),
    [`${dir}webauthn-client-data.json`]: Buffer.from("{}"),
  };
  for (const name of ["intent.json", "webauthn-authenticator-data.bin", "webauthn-signature.bin", "webauthn-credential-public-key.cose", "webauthn-credential.json", "mldsa65-public-key.bin", "mldsa65-signature.bin"]) {
    files[dir + name] = one;
  }
  files["evidence.cbor"] = encodeCanonicalCbor({
    protocol_version: "jp-contract-evidence-v4",
    canonicalization: "x",
    contract_id: "c",
    document_version: 1,
    final_pdf: { sha256: sha256Hex(doc), sha384: "0".repeat(96), size_bytes: doc.length },
    frozen_pdf: { sha256: sha256Hex(doc), size_bytes: doc.length },
    completion_certificate: { json_sha256: "0".repeat(64), pdf_sha256: "0".repeat(64) },
    audit_chain: { root_hash: "0".repeat(64), event_count: 0, disclosed_event_count: 0 },
    tsa: { status: "not_requested" },
    signers: [
      {
        sequence: 1,
        signer_id: "s1",
        consent: {
          credential_public_key_sha256: sha256Hex(one),
          mldsa65_public_key_sha256: sha256Hex(one),
          signer_key_fingerprint: signerKeyFingerprint(one, one),
          credential_record_sha256: sha256Hex(one),
          intent_sha256: sha256Hex(one),
        },
      },
    ],
  });
  return zipSync(files, { level: 9 });
}
