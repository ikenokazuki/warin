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
   │     ├── WebAuthn (@simplewebauthn/server) / admin-login TOTP (RFC 6238) / Sessions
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
| `DATA_MWK` | Podman secret (`uid=10001,mode=0400`) | Application Process のみ | 文書・添付・証跡ZIP用 DEK ラップ、管理者ログインの TOTP シークレット暗号化 |
| `SIGNING_KEK` | Podman secret (`uid=10002,mode=0400`) | Signer Worker のみ | ローカルCA鍵・PAdES鍵・ML-DSA鍵のラップ |
| `DEK` | 暗号化済み JSON メタデータ内 | Application Process のみ | 各 Blob の AES-256-GCM 暗号化（AAD でテナント・版を結合） |
| `PAdES Signing Key` | `/data/keys/signing/` (Worker専用) | Signer Worker のみ | PDF 本体への `ETSI.CAdES.detached` 署名 |
| `ML-DSA-65 Key` | `/data/keys/signing/` (Worker専用) | Signer Worker のみ | Stage Attestation、Evidence Manifest、Audit Checkpoint 署名 |
| `TLS Key` | ホスト側 Caddy 管理 | ホスト Caddy のみ | HTTPS 通信終端（電子署名鍵と完全分離） |

## 3. 循環参照回避の確定順序

詳細は [IMPLEMENTATION_REVIEW.md](IMPLEMENTATION_REVIEW.md) 第5章および [evidence-format/SPEC.md](evidence-format/SPEC.md) を参照。
`Evidence Core Commitment` → (任意TSA) → `合意締結証明書 (PDF/JCS JSON)` → `Evidence Manifest (CBOR + ML-DSA-65)` → `Evidence Package ZIP` の単方向DAGでハッシュを確定する。

## 4. 署名者の同意とパスキー

- 署名者の本人確認はパスキー（WebAuthn、`userVerification: "required"`）だけで行う。署名者に TOTP などの代わりの手段はない。TOTP は管理者のログインだけに使う。
- 署名意思（`signature_intents`）は、確定前の PDF の SHA-256、押印設定（`stamps_config`）の正規化 JSON の SHA-256、発行者と全署名者の名前・組織・メールアドレス（必須）・チャットの連絡先（任意）を JCS で正規化したもの。その SHA-256 の 32 バイトをそのまま WebAuthn のチャレンジにする。
- 確定時は、押印設定が署名意思を作ったときから変わっていないことを確かめ、`clientDataJSON`・`authenticatorData`・署名・`userHandle` を保存する。署名者の印影は署名意思に保存した押印設定の写しから描く。
- 同意できるのは署名者ごとに最新の署名意思だけ。新しい署名意思を作ると、同意していない古い署名意思の押印設定の写しを消し、古い方での同意は `INTENT_SUPERSEDED` で断る。
- パスキーは同じテナントの同じメールアドレス（正規化済み）の署名者で共有し、契約をまたいで使い回す。登録はメールアドレスごとに 1 つで、2 つ目の登録は `SIGNER_PASSKEY_ALREADY_REGISTERED` で断る。端末を変えるときは発行者（owner / admin）が再設定し、`SIGNER_PASSKEYS_RESET` を監査チェーンに記録する。再設定は、ほかの重要な操作と同じく直近の再認証（5 分以内）を要する。
- パスキーで同意したあと、前の署名者が未署名などの理由で締結が止まった署名者は、同じリンクを開くと同意済みの署名意思（`pendingIntentId`）で締結を再開できる。同意のあとは押印と本人の申告名義を変えられない。
- Evidence Package（`jp-contract-evidence-v2`）は `document-frozen.pdf` と、署名者ごとの `signer-consents/<連番6桁>-<署名者ID>/` に署名意思・押印設定・WebAuthn の生データ・COSE 公開鍵・登録記録（`webauthn-credential.json`）を入れ、Manifest の `signers[].consent` からハッシュで結ぶ。検証器は、署名意思が JCS の正規形そのものであること、契約 ID・文書の版・確定前の PDF・押印設定がパッケージと一致することも確かめる。形式は [evidence-format/SPEC.md](evidence-format/SPEC.md) を参照。
- 同意の項目を `valid` にするには、署名者のパスキーの指紋（COSE 公開鍵の SHA-256、64 文字）を運営者を通さずに受け取り、Verifier CLI（`--signer-fingerprint`）・検証画面・`POST /api/v1/verify/package`（`trustedSignerCredentialFingerprints`）に渡す。64 文字でない指紋は受け付けない。
- メール送信機能は持たない。招待文と完了通知（Evidence Package ZIP の SHA-256 と署名者のパスキーの指紋を全桁で記載、時刻は日本時間）を API が組み立て、発行者が画面からコピーして送る。合意締結証明書にも指紋を全桁で載せる。
- パスキーでログインすると、ログイン中のセッションは失効させ、パスキーの持ち主に新しいセッションを発行する（別の利用者のパスキーで、今の利用者の再認証を済ませることはできない）。
