# システムアーキテクチャ説明書

## 1. 単一コンテナ・非 root の 1 プロセス

```text
Browser (HTTPS)
   │  パスキー (WebAuthn, PRF 拡張) と、PRF から作る ML-DSA-65 の鍵はブラウザの中だけで使う
   ▼
Host Caddy (Let's Encrypt / Internal CA TLS)
   │ reverse_proxy -> 127.0.0.1:3000
   ▼
Single Distroless Container (gcr.io/distroless/cc-debian13)
   └── /usr/local/bin/bun run /app/src/server.ts (UID/GID 10001, no capabilities)
         ├── Bun + Hono (/api/v1/*) + React 19 SPA (/app/dist/public)
         ├── WebAuthn (@simplewebauthn/server) / Sessions
         ├── ML-DSA-65 verification only (@noble/post-quantum/ml-dsa.js)
         ├── SQLite (/data/db/app.sqlite, WAL + foreign_keys=ON + FULL)
         ├── EncryptedBlobStore (/data/blobs, DATA_MWK -> per-object DEK)
         └── Audit Hash Chain + Final PDF + Completion Certificate + Evidence ZIP
```

サーバーは署名用の鍵も電子証明書も持たない。署名するのは各署名者の端末だけである。コンテナは SIGTERM を受けると接続を閉じ、DB を閉じて終了する。

## 2. 鍵とアクセス境界

| 鍵 | 保管場所 / 供給方式 | 使う場所 | 用途 |
|---|---|---|---|
| `DATA_MWK` | Podman secret (`uid=10001,mode=0400`) | サーバー | 文書・証拠 ZIP の DEK のラップ |
| `DEK` | 暗号化済み JSON メタデータ内 | サーバー | 各 Blob の AES-256-GCM 暗号化（AAD でテナント・版を結合） |
| パスキーの秘密鍵 | 署名者の端末（認証器）の中 | 署名者の端末 | 同意の署名（WebAuthn assertion） |
| ML-DSA-65 の秘密鍵 | どこにも保存しない（署名のたびにブラウザで作り、使い終わったら 0 で埋める） | 署名者のブラウザ | 同意の耐量子署名と、鍵の登録時の所持の証明 |
| `TLS Key` | ホスト側 Caddy 管理 | ホスト Caddy | HTTPS 通信の終端 |

サーバーが保存するのは、パスキーの公開鍵（COSE）と ML-DSA-65 の公開鍵（1952 バイト）だけである。PRF の出力、ML-DSA の種、秘密鍵はサーバーに送らず、保存もログへの出力もしない。

## 3. 本人の端末の鍵による署名

### 3.1 ML-DSA-65 の鍵の作り方（ブラウザだけで行う）

1. PRF の入力（salt）は定数 `SHA-256("warin/pq-consent-key/v1")`（32 バイト）。PRF は資格情報ごと・RP ごとに違う値を返すので、定数で足りる。
2. 種 = HKDF-SHA-256（ikm = PRF の出力 32 バイト、salt = 空、info = `"warin ml-dsa-65 seed v1"`、長さ 32 バイト）。WebCrypto で計算する。
3. 鍵 = `ml_dsa65.keygen(種)`（`@noble/post-quantum` 0.8）。
4. assertion の `clientExtensionResults.prf.results` は、サーバーに送る前に消す。PRF の入力はサーバーの options に入れず、ブラウザが `overrideGetOptions` で足す。

同期するパスキーなら、別の端末でも同じ鍵になる。

### 3.2 登録（パスキーごとに 1 回）

1. パスキーの登録（create）に `extensions: { prf: {} }` を付ける。
2. 続けて登録用の get() を行う（`flow_type = enroll_pq`、サーバーが出す乱数の challenge、今作った資格情報だけを許可）。本人の操作は 2 回になる。
3. ブラウザで鍵を作り、ML-DSA の公開鍵、challenge への ML-DSA 署名（context `"warin-pq-enroll-v1"`）、パスキーの assertion を送る。
4. サーバーは両方の署名を検証し、`webauthn_credentials.mldsa65_public_key` に公開鍵を保存する。
5. PRF の結果が返らない環境では、画面に「この端末・ブラウザでは、耐量子の署名に必要なパスキーの機能（PRF）が使えません」と出し、対応する環境を案内する。作成の時点で `prf.enabled === false` が返ったパスキーは登録しない。耐量子の鍵がまだないパスキーは、画面の「パスキーを登録し直す」で置き換えられ、サーバーは新しい登録のときに前のパスキーを取り消す。古典の署名だけで締結することはない。

招待の画面の状態（`passkeyState`）は `none`（パスキー未登録）・`needs_pq_enroll`（パスキーはあるが ML-DSA の鍵が未登録）・`ready` の 3 つ。対象は招待された署名者のパスキーで、管理者のログインのパスキーは変えない。

### 3.3 同意

- 署名意思（`contract-sign-intent-v3`）は、確定 PDF の SHA-256、押印設定（`stamps_config`）の正規化 JSON の SHA-256、発行者と全署名者の名前・組織・メールアドレス（必須）・チャットの連絡先（任意）、署名者の鍵の指紋（`signer.keyFingerprint`）を JCS で正規化したもの。その SHA-256 の 32 バイトをそのまま WebAuthn のチャレンジにする。
- ブラウザは get() に PRF の入力を付け、返った PRF の出力から鍵を作り、公開鍵が登録済みのものと同じか（`pqPublicKeySha256`）を確かめてから、同じ 32 バイトに ML-DSA-65 で署名する（context `"warin-signer-consent-v1"`）。
- サーバーは assertion と ML-DSA 署名の両方を検証し、同意を記録する。この記録がその署名者の署名の完了になる（署名者は `SIGNED`、招待は使用済み）。
- 署名の順番は強制しない。署名者の並び（甲・乙）は表示用に残す。
- 同意できるのは署名者ごとに最新の署名意思だけ。新しい署名意思を作ると、同意していない古い署名意思の押印設定の写しを消し、古い方での同意は `INTENT_SUPERSEDED` で断る。
- 署名者の本人確認はパスキー（`userVerification: "required"`）だけで行う。管理者のログインもパスキーだけ（すべて失くしたときは運営者がアプリを止めて `src/reset-owner-passkeys.ts` で無効にし、初期設定の再開で登録し直す。docs/OPERATIONS.md）。

### 3.4 鍵の指紋

署名者の鍵の指紋 = `SHA-256(JCS({"mldsa65PublicKey": base64url(ML-DSA の公開鍵), "passkeyPublicKey": base64url(COSE の公開鍵)}))`（小文字の 16 進 64 文字）。2 つの鍵を 1 つの値で固定するので、片方だけを差し替えることはできない。署名意思、完了通知、合意締結証明書、証拠パッケージ、検証の設定（`trustedSignerKeyFingerprints`）で使う。

### 3.5 パスキーの使い回しと再設定

パスキーは同じテナントの同じメールアドレス（正規化済み）の署名者で共有し、契約をまたいで使い回す。登録はメールアドレスごとに 1 つで、2 つ目の登録は `SIGNER_PASSKEY_ALREADY_REGISTERED` で断る。端末を変えるときは発行者（owner / admin）が再設定し（直近の再認証が要る）、`SIGNER_PASSKEYS_RESET` を監査チェーンに記録する。新しいパスキーと一緒に ML-DSA の鍵も新しくなる。

## 4. 締結と最終 PDF

1. 全署名者の同意がそろうと、`finalizeContractIfAllSigned` が確定 PDF に各署名者が同意した印影（各署名意思に保存した押印設定の写しのうち、その署名者の欄だけ）を 1 回の追記（Incremental Update）で描き、最終 PDF を作る。描く順番は署名者の並び順、欄の順は `fieldId` の順。同じ入力からは同じバイト列になる。
2. 同じトランザクションで最終 PDF のハッシュを保存し、契約を `SIGNED` にして `ALL_PARTIES_COMPLETED` を記録する。
3. 証拠パッケージを封印する（同じ契約で 2 回目以降は、既にあるパッケージを返す）。
4. 途中で失敗したときは、発行者（owner / admin）が契約の詳細画面の「締結の処理をやり直す」（`POST /api/v1/contracts/:id/finalize`）でやり直せる。全員が署名済みで、契約が `SIGNED` でないか、`SIGNED` でも証拠パッケージが無いときに表示する。

## 5. 証拠パッケージの確定順序

`Evidence Core Commitment`（最終 PDF・確定 PDF・各署名者の署名意思の SHA-256・監査チェーンの値）→（任意の TSA）→ `合意締結証明書 (PDF/JCS JSON)` → `Evidence Manifest (CBOR、封印なし)` → `Evidence Package ZIP` の順にハッシュを確定する。形式は [evidence-format/SPEC.md](evidence-format/SPEC.md) を参照。

ZIP の `audit-events.jsonl` は、その契約の監査記録（`/stages` と同じ範囲）だけを全文で入れ、同じ組織の他の契約の記録は番号とハッシュだけの伏せ字にする。鎖の根と件数は全件で計算するので、伏せ字のままでも鎖を確かめられる。

## 6. 検証と外部の信頼起点

- 検証器（CLI・`/verify` の画面・`POST /api/v1/verify/package`）は、署名者ごとにパスキーと ML-DSA-65 の両方の署名、鍵の指紋、署名意思と確定 PDF・押印設定の一致を確かめ、最終 PDF を描き直して一致を見る。
- 全体を `valid` にできるのは、次のどちらかを外から渡したときだけ。
  - 完了通知に載った ZIP の SHA-256（CLI は `--package-sha256`、画面は入力欄、API は `packageSha256`）が、検証する ZIP と一致する。
  - 全署名者の鍵の指紋が `trustedSignerKeyFingerprints`（CLI は `--signer-fingerprint`）に入っている。
- どちらも無ければ、中身の確認が全部通っても全体は `indeterminate`。項目ごとの結果は表示する。渡した ZIP の SHA-256 が違えば `invalid`。アプリ内の検証も DB の値を信頼に使わない。
- メール送信機能は持たない。招待文と完了通知（最終 PDF・確定 PDF・ZIP の SHA-256 と署名者の鍵の指紋を全桁で記載、時刻は日本時間）を API が組み立て、発行者が画面からコピーして送る。
- パスキーでログインすると、ログイン中のセッションは失効させ、パスキーの持ち主に新しいセッションを発行する。
