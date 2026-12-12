# システムアーキテクチャ説明書

## 1. 単一コンテナ・2 UID/GID 分離構成

```text
Browser (HTTPS)
   │
   ▼
Host Caddy (Let's Encrypt / Internal CA TLS)
   │ reverse_proxy -> 127.0.0.1:3000
   ▼
Single Distroless Container (gcr.io/distroless/cc-debian13)
   ├── PID 1: /usr/local/bin/launcher (C, UID 0 with SETUID/SETGID only)
   │
   ├── Application Process (UID/GID 10001, NoNewPrivs=1, Caps=0)
   │     ├── Bun + Hono (/api/v1/*) + React 19 SPA (/app/dist/public)
   │     ├── WebAuthn (@simplewebauthn/server) / TOTP (RFC 6238) / Sessions
   │     ├── SQLite (/data/db/app.sqlite, WAL + foreign_keys=ON + FULL)
   │     ├── EncryptedBlobStore (/data/blobs, DATA_MWK -> per-object DEK)
   │     ├── Audit Hash Chain + Completion Certificate + Evidence ZIP
   │     └── UDS Client (/run/ipc/signer.sock)
   │
   └── Signer Worker (UID/GID 10002, NoNewPrivs=1, Caps=0, NO SQLite)
         ├── UDS Server (SO_PEERCRED enforces peer uid == 10001)
         ├── WorkerJournal (/data/worker-journal, fsync + SHA-256 chain)
         ├── LocalEncryptedKeyProvider (/data/keys/signing, SIGNING_KEK)
         ├── PAdES-B-B CMS Builder (pkijs + asn1js + Incremental Update)
         └── ML-DSA-65 Signer (@noble/post-quantum/ml-dsa.js)
```

## 2. 鍵階層とアクセス境界

| 鍵名称 | 保管場所 / 供給方式 | アクセス可能プロセス | 用途 |
|---|---|---|---|
| `DATA_MWK` | Podman secret (`uid=10001,mode=0400`) | Application Process のみ | 文書・添付・証跡ZIP用 DEK ラップ、TOTP シークレット暗号化 |
| `SIGNING_KEK` | Podman secret (`uid=10002,mode=0400`) | Signer Worker のみ | ローカルCA鍵・PAdES鍵・ML-DSA鍵のラップ |
| `DEK` | 暗号化済み JSON メタデータ内 | Application Process のみ | 各 Blob の AES-256-GCM 暗号化（AAD でテナント・版を結合） |
| `PAdES Signing Key` | `/data/keys/signing/` (Worker専用) | Signer Worker のみ | PDF 本体への `ETSI.CAdES.detached` 署名 |
| `ML-DSA-65 Key` | `/data/keys/signing/` (Worker専用) | Signer Worker のみ | Stage Attestation、Evidence Manifest、Audit Checkpoint 署名 |
| `TLS Key` | ホスト側 Caddy 管理 | ホスト Caddy のみ | HTTPS 通信終端（電子署名鍵と完全分離） |

## 3. 循環参照回避の確定順序

詳細は [IMPLEMENTATION_REVIEW.md](IMPLEMENTATION_REVIEW.md) 第5章および [evidence-format/SPEC.md](evidence-format/SPEC.md) を参照。
`Evidence Core Commitment` → (任意TSA) → `合意締結証明書 (PDF/JCS JSON)` → `Evidence Manifest (CBOR + ML-DSA-65)` → `Evidence Package ZIP` の単方向DAGでハッシュを確定する。
