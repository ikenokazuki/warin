import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  unwrapSigningKey,
  wrapSigningKey,
  type EncryptedEnvelope,
} from "../crypto/encryption.ts";
import { sha256Hex } from "../crypto/hashing.ts";
import { generateMlDsaKeyPair, ML_DSA_65_ALGORITHM } from "../crypto/pqc/mldsa.ts";
import { generateLocalPadesAuthority, pemToDer } from "../pdf/signing/pades.ts";
import type { PublicKeyMetadata } from "../process/uds-protocol.ts";

export type KeyPurpose = "pades-signing" | "pqc-evidence-signing" | "local-ca";

export interface PadesMaterial {
  keyId: string;
  keyVersion: number;
  algorithm: "RSA-3072";
  caCertDer: Uint8Array;
  signerCertDer: Uint8Array;
  signerCertFingerprint: string;
  signerPrivateKeyPkcs8Der: Uint8Array;
}

export interface MlDsaMaterial {
  keyId: string;
  keyVersion: number;
  algorithm: "ML-DSA-65";
  publicKey: Uint8Array;
  publicKeyFingerprint: string;
  secretKey: Uint8Array;
}

export interface KeyProvider {
  ensureInitialized(organizationName?: string): Promise<void>;
  listPublicKeyMetadata(): PublicKeyMetadata[];
  getActivePadesMaterial(expectedKeyId?: string, expectedVersion?: number): PadesMaterial;
  getActiveMlDsaMaterial(expectedKeyId?: string, expectedVersion?: number): MlDsaMaterial;
  rotateKeys(organizationName?: string): Promise<PublicKeyMetadata[]>;
}

interface StoredKeyRecord {
  keyId: string;
  keyPurpose: KeyPurpose;
  algorithm: string;
  keyVersion: number;
  publicKeyB64: string;
  publicKeyFingerprint: string;
  certificatePem: string | null;
  caCertificatePem: string | null;
  wrappedSecretEnvelope: EncryptedEnvelope;
  createdAt: string;
  retiredAt: string | null;
}

interface KeyStoreFile {
  schemaVersion: 1;
  records: StoredKeyRecord[];
}

/**
 * Local SIGNING_KEK-encrypted key store living exclusively under /data/keys/signing (UID 10002).
 * Never exposes private key material across UDS or to SQLite.
 */
export class LocalEncryptedKeyProvider implements KeyProvider {
  private readonly keysDir: string;
  private readonly storePath: string;
  private readonly signingKek32: Uint8Array;
  private store: KeyStoreFile = { schemaVersion: 1, records: [] };

  constructor(keysDir: string, signingKek32: Uint8Array) {
    if (signingKek32.length !== 32) {
      throw new Error("SIGNING_KEK must be 32 bytes");
    }
    this.keysDir = keysDir;
    this.storePath = join(keysDir, "signing-keystore.json");
    this.signingKek32 = signingKek32;
    mkdirSync(this.keysDir, { recursive: true, mode: 0o700 });
    if (existsSync(this.storePath)) {
      this.store = JSON.parse(readFileSync(this.storePath, "utf8")) as KeyStoreFile;
    }
  }

  private persist(): void {
    writeFileSync(this.storePath, JSON.stringify(this.store, null, 2), { mode: 0o600 });
  }

  public async ensureInitialized(
    organizationName = "Japanese Contract Self-Hosted Authority"
  ): Promise<void> {
    const hasActivePades = this.store.records.some(
      (r) => r.keyPurpose === "pades-signing" && r.retiredAt === null
    );
    const hasActivePqc = this.store.records.some(
      (r) => r.keyPurpose === "pqc-evidence-signing" && r.retiredAt === null
    );
    if (hasActivePades && hasActivePqc) return;

    await this.createKeyGeneration(organizationName, 1);
  }

  private async createKeyGeneration(organizationName: string, version: number): Promise<void> {
    const now = new Date().toISOString();

    // 1. Generate Local CA + PAdES RSA-3072 key pair (separate keyId from ML-DSA)
    const pades = await generateLocalPadesAuthority(organizationName, "RSA-3072");
    const caKeyId = "local-ca-rsa3072";
    const padesKeyId = "pades-witness-rsa3072";
    const pqcKeyId = "evidence-mldsa65";

    const caRecord: StoredKeyRecord = {
      keyId: caKeyId,
      keyPurpose: "local-ca",
      algorithm: "RSA-3072",
      keyVersion: version,
      publicKeyB64: Buffer.from(pades.caCertDer).toString("base64"),
      publicKeyFingerprint: sha256Hex(pades.caCertDer),
      certificatePem: pades.caCertPem,
      caCertificatePem: null,
      wrappedSecretEnvelope: wrapSigningKey(pades.caPrivateKeyPkcs8Der, this.signingKek32, {
        keyId: caKeyId,
        keyPurpose: "local-ca",
        algorithm: "RSA-3072",
        keyVersion: version,
      }),
      createdAt: now,
      retiredAt: null,
    };

    const padesRecord: StoredKeyRecord = {
      keyId: padesKeyId,
      keyPurpose: "pades-signing",
      algorithm: "RSA-3072",
      keyVersion: version,
      publicKeyB64: Buffer.from(pades.signerPublicKeySpkiDer).toString("base64"),
      publicKeyFingerprint: sha256Hex(pades.signerCertDer),
      certificatePem: pades.signerCertPem,
      caCertificatePem: pades.caCertPem,
      wrappedSecretEnvelope: wrapSigningKey(pades.signerPrivateKeyPkcs8Der, this.signingKek32, {
        keyId: padesKeyId,
        keyPurpose: "pades-signing",
        algorithm: "RSA-3072",
        keyVersion: version,
      }),
      createdAt: now,
      retiredAt: null,
    };

    // 2. Generate independent ML-DSA-65 key pair
    const mldsa = generateMlDsaKeyPair();
    const mldsaRecord: StoredKeyRecord = {
      keyId: pqcKeyId,
      keyPurpose: "pqc-evidence-signing",
      algorithm: ML_DSA_65_ALGORITHM,
      keyVersion: version,
      publicKeyB64: Buffer.from(mldsa.publicKey).toString("base64"),
      publicKeyFingerprint: sha256Hex(mldsa.publicKey),
      certificatePem: null,
      caCertificatePem: null,
      wrappedSecretEnvelope: wrapSigningKey(mldsa.secretKey, this.signingKek32, {
        keyId: pqcKeyId,
        keyPurpose: "pqc-evidence-signing",
        algorithm: ML_DSA_65_ALGORITHM,
        keyVersion: version,
      }),
      createdAt: now,
      retiredAt: null,
    };

    // Zero raw secret arrays
    pades.caPrivateKeyPkcs8Der.fill(0);
    pades.signerPrivateKeyPkcs8Der.fill(0);
    mldsa.secretKey.fill(0);

    this.store.records.push(caRecord, padesRecord, mldsaRecord);
    this.persist();
  }

  public listPublicKeyMetadata(): PublicKeyMetadata[] {
    return this.store.records.map((r) => ({
      keyId: r.keyId,
      keyPurpose: r.keyPurpose,
      algorithm: r.algorithm,
      keyVersion: r.keyVersion,
      publicKeyB64: r.publicKeyB64,
      publicKeyFingerprint: r.publicKeyFingerprint,
      certificatePem: r.certificatePem,
      createdAt: r.createdAt,
      retiredAt: r.retiredAt,
    }));
  }

  public getActivePadesMaterial(expectedKeyId?: string, expectedVersion?: number): PadesMaterial {
    const rec = this.store.records.find(
      (r) =>
        r.keyPurpose === "pades-signing" &&
        r.retiredAt === null &&
        (!expectedKeyId || r.keyId === expectedKeyId) &&
        (!expectedVersion || r.keyVersion === expectedVersion)
    );
    if (!rec || !rec.certificatePem || !rec.caCertificatePem) {
      throw new Error(
        `ACTIVE_PADES_KEY_NOT_FOUND (keyId=${expectedKeyId ?? "any"}, ver=${expectedVersion ?? "any"})`
      );
    }
    const signerPrivateKeyPkcs8Der = unwrapSigningKey(
      rec.wrappedSecretEnvelope,
      this.signingKek32,
      {
        keyId: rec.keyId,
        keyPurpose: rec.keyPurpose,
        algorithm: rec.algorithm,
        keyVersion: rec.keyVersion,
      }
    );
    return {
      keyId: rec.keyId,
      keyVersion: rec.keyVersion,
      algorithm: "RSA-3072",
      caCertDer: pemToDer(rec.caCertificatePem),
      signerCertDer: pemToDer(rec.certificatePem),
      signerCertFingerprint: rec.publicKeyFingerprint,
      signerPrivateKeyPkcs8Der,
    };
  }

  public getActiveMlDsaMaterial(expectedKeyId?: string, expectedVersion?: number): MlDsaMaterial {
    const rec = this.store.records.find(
      (r) =>
        r.keyPurpose === "pqc-evidence-signing" &&
        r.retiredAt === null &&
        (!expectedKeyId || r.keyId === expectedKeyId) &&
        (!expectedVersion || r.keyVersion === expectedVersion)
    );
    if (!rec) {
      throw new Error(
        `ACTIVE_MLDSA_KEY_NOT_FOUND (keyId=${expectedKeyId ?? "any"}, ver=${expectedVersion ?? "any"})`
      );
    }
    const secretKey = unwrapSigningKey(rec.wrappedSecretEnvelope, this.signingKek32, {
      keyId: rec.keyId,
      keyPurpose: rec.keyPurpose,
      algorithm: rec.algorithm,
      keyVersion: rec.keyVersion,
    });
    return {
      keyId: rec.keyId,
      keyVersion: rec.keyVersion,
      algorithm: "ML-DSA-65",
      publicKey: new Uint8Array(Buffer.from(rec.publicKeyB64, "base64")),
      publicKeyFingerprint: rec.publicKeyFingerprint,
      secretKey,
    };
  }

  public async rotateKeys(
    organizationName = "Japanese Contract Self-Hosted Authority"
  ): Promise<PublicKeyMetadata[]> {
    const now = new Date().toISOString();
    let maxVer = 0;
    for (const r of this.store.records) {
      if (r.keyVersion > maxVer) maxVer = r.keyVersion;
      if (r.retiredAt === null) {
        r.retiredAt = now;
      }
    }
    await this.createKeyGeneration(organizationName, maxVer + 1);
    return this.listPublicKeyMetadata();
  }
}
