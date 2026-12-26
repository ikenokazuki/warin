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
         ├── Audit Hash Chain + Final PDF + Completion Certificate + Evidence ZIP
         └── Timers: Bitcoin anchoring (60 s) / timestamp renewal (60 s after start, then 6 h)
                └── outbound only when an administrator consented: the configured TSA and the
                    OCSP/CRL URLs in its certificates (TSA secrets read from /run/secrets)
```

サーバーは署名用の鍵も電子証明書も持たない。署名するのは各署名者の端末だけである。コンテナは SIGTERM を受けると接続を閉じ、DB を閉じて終了する。動くのはサーバーの 1 プロセスだけで、検証画面の証拠パッケージは利用者のブラウザの中で確かめる（6 章）。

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

- 署名意思（`contract-sign-intent-v4`）は、確定 PDF の SHA-256、押印設定（`stamps_config`）の正規化 JSON の SHA-256、発行者と全署名者の名前・組織・メールアドレス（必須）・チャットの連絡先（任意）、署名者の鍵の指紋（`signer.keyFingerprint`）、メールアドレスの確認の状態（`emailConfirmation`、[evidence-format/SPEC.md](evidence-format/SPEC.md) の 10 章）を JCS で正規化したもの。その SHA-256 の 32 バイトをそのまま WebAuthn のチャレンジにする。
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
2. 有効な TSA があれば、最終 PDF に文書タイムスタンプと DSS を追記する（9 章）。取れなければ、文書タイムスタンプなしで先へ進む。
3. 同じトランザクションで最終 PDF（タイムスタンプ入りならそれ）のハッシュを保存し、契約を `SIGNED` にして `ALL_PARTIES_COMPLETED` と、文書タイムスタンプの結果（`TSA_DOC_TIMESTAMP_ATTACHED`・`TSA_DOC_TIMESTAMP_FAILED`）を記録する。
4. 証拠パッケージを封印する（同じ契約で 2 回目以降は、既にあるパッケージを返す）。
5. 途中で失敗したときは、発行者（owner / admin）が契約の詳細画面の「締結の処理をやり直す」（`POST /api/v1/contracts/:id/finalize`）でやり直せる。全員が署名済みで、契約が `SIGNED` でないか、`SIGNED` でも証拠パッケージが無いときに表示する。

## 5. 証拠パッケージの確定順序

`Evidence Core Commitment`（最終 PDF・確定 PDF・各署名者の署名意思の SHA-256・監査チェーンの値）→（任意の TSA）→ `合意締結証明書 (PDF/JCS JSON)` → `Evidence Manifest (CBOR、封印なし)` → `Evidence Package ZIP` の順にハッシュを確定する。形式は [evidence-format/SPEC.md](evidence-format/SPEC.md) を参照。

完成 PDF のハッシュ（`final_pdf_sha256`）は文書タイムスタンプを入れたあとの PDF のもので、締結時の TSA への問い合わせは、有効なら 2 回（文書タイムスタンプと Core Commitment）になる。形式の版は `jp-contract-evidence-v4`。

ZIP の `audit-events.jsonl` は、その契約の監査記録（`/stages` と同じ範囲に、招待とその契約で登録したパスキーの記録を足したもの）だけを全文で入れる。同じ組織の他の契約の記録と組織全体の記録（設定の変更・ログイン・TSA の同意など）は、続いている分を 1 行の範囲（最初と最後の番号、直前の記録のハッシュ、最後の記録のハッシュ）にまとめる。鎖の根と件数は全件で計算するので、範囲のままでも鎖を確かめられ、ZIP は組織の記録の件数では大きくならない。合意締結証明書が指す鎖の地点と、TSA を使ったときは TSA に送る値（`audit_chain_root`）の地点では範囲を切るので、それらの値は、ある行の最後のハッシュとして ZIP の中に現れる。

締結・監査ログの画面（`GET /api/v1/audit/events`）・バックアップの復元の確認は、監査記録を 1 件ずつ読んで鎖を確かめ、組織の記録を全件メモリに載せない。監査ログの画面は新しい順に 200 件ずつ出し、「さらに読み込む」で続きを読む（`limit` は既定 200・最大 1000、続きは `beforeSequence`、応答の `hasMore` が続きの有無）。

## 6. 検証と外部の信頼起点

- 検証器（CLI と `/verify` の画面で同じもの）は、署名者ごとにパスキーと ML-DSA-65 の両方の署名、鍵の指紋、署名意思と確定 PDF・押印設定の一致を確かめ、最終 PDF を描き直して一致を見る。
- 全体を `valid` にできるのは、次のどちらかを外から渡したときだけ。
  - 完了通知に載った ZIP の SHA-256（CLI は `--package-sha256`、画面は入力欄）が、検証する ZIP と一致する。
  - 全署名者の鍵の指紋が `trustedSignerKeyFingerprints`（CLI は `--signer-fingerprint`）に入っている。
- どちらも無ければ、中身の確認が全部通っても全体は `indeterminate`。項目ごとの結果は表示する。渡した ZIP の SHA-256 が違えば `invalid`。アプリ内の検証も DB の値を信頼に使わない。
- 招待文と完了通知（最終 PDF・確定 PDF・ZIP の SHA-256 と署名者の鍵の指紋を全桁で記載、時刻は日本時間）は、メッセージの組み立て関数（`src/contracts/messages.ts`）が作る。送信を有効にしていないサーバーでは、メールを送らず、発行者が画面からコピーして送る。
- メールの送信（任意・既定は無効、`docs/OPERATIONS.md` の 10 章）を有効にすると、同じ組み立て関数の文面を、設定した中継先の SMTP（TLS 必須）へ渡す。Warin は渡す前に自分の DKIM の鍵（RSA 2048、relaxed/relaxed）で署名する。送信は署名・締結の DB の処理が終わったあとに行い、結果は表と監査記録（`MAIL_SENT`・`MAIL_SEND_FAILED`）に残る。失敗は署名・締結の結果に影響しない。
- 招待の届け方（`signature_invites.delivery_channel`）は 3 つ。`email`（Warin がメールで送った）・`link`（発行者が画面で取り出した）・`in_person`（手元押印）。署名者 1 人に使える招待は 1 本で、新しく出すと、同じ署名者の未使用の招待を取り消す。DB にはトークンのハッシュしか無いので、送ったリンクをあとから画面に出すことはできない。メールで送った招待を取り出したリンクに替える（またはその逆）と、前のリンクは使えなくなる。
- 自動送信の相手は「次の人」ではなく、まだ一度も招待していない未署名者の全員（署名の順番は強制しないため）。招待は、届け方を問わず、期限切れ・取り消し済みも含めて 1 本でもあれば「招待した」と数える。誰かの同意が記録されたあとと、発行者が「まだ招待していない人にメールで送る」を押したときに送る。招待が期限切れの人には自動では送らず、発行者が「もう一度送る」を押す。
- 締結完了のお知らせは、締結の確定（最終 PDF・証明書・ZIP の作成）が成功したときに、全署名者と今の担当者（停止中なら入れない。作った人は、担当者でなければ入れない）と閲覧だけの受取人へ 1 回だけ送る（確定のやり直しや同時の呼び出しでも重ねて送らない）。添付は別の同意があるときだけ付ける。そのときは 2 通になり、締結完了のお知らせに最終 PDF と合意締結証明書を、続く【証拠パッケージ】のメールに ZIP を付ける。各メールは符号化のあとで 10,000,000 バイトまでで、収まらないものは本文でポータルからの保存を案内する。
- パスキーでログインすると、ログイン中のセッションは失効させ、パスキーの持ち主に新しいセッションを発行する。
- 長期の時刻証明の検証（任意）: `.ers` を渡すと、その最初のタイムスタンプが ZIP の SHA-256 を包むこと・各タイムスタンプのチェーン・時刻の並びを確かめる。取り直した完成 PDF を渡すと、先頭が ZIP の中の `document.pdf` と同じで、後ろが文書タイムスタンプと DSS の段だけであることを、段を作り直して確かめる（100 段まで）。どちらも `invalid` のときだけ全体を `invalid` にする。PDF に埋め込んだ文書タイムスタンプのトークンの署名は、検証器はそれだけでは確かめない（PDF のバイト列は封印したマニフェストで固定される）。
- 検証画面（`/verify`、ログインが要る）は、CLI と同じ検証器を Web Worker（`/assets/verify-worker.js`、検証を実行したときだけ読み込む）で動かす。ZIP・PDF・`.ots`・`.ers` と入力した値はサーバーに送らない。`src/build-verify-worker.ts` が検証器をブラウザ向けにまとめ、`node:crypto` などは `web/src/verify/node-builtins.ts`、ブラウザの Buffer との差は `web/src/verify/node-platform.ts` で埋める。差し替えの前後で報告が変わらないことは `tests/integration/verify-worker.test.ts` で確かめる。
- ブラウザだけでは分からないものは、サーバーに尋ねる（どれもログインが要る）。`GET /api/v1/verify/settings` は同梱と登録済みの TSA の証明書と総務省の一覧、`POST /api/v1/verify/bitcoin-headers` はブロックの番号（3 つまで）からブロックヘッダ、`POST /api/v1/verify/dkim-keys` は `<セレクタ>._domainkey.<名義>` の形の名前（16 まで）から TXT レコードを返す。`/api/v1/verify/*` は送信元ごとに 1 分 10 回まで。照会に失敗したときは、その項目を確かめていない扱いにし、全体の判定は変えない。
- 画面の検証は、解析の上限を効かせる（`capInflatedSize`）。ZIP は展開する前に申告の大きさの合計と数を、展開した中身は解析する前に大きさを確かめ、監査記録は 1 行ずつ読む。超えれば展開・解析せずに `indeterminate`（`ARCHIVE_TOO_LARGE`）。値は [evidence-format/SPEC.md](evidence-format/SPEC.md) の 7 章。1 分を超えれば Worker を止める。メモリ不足は `VERIFY_RESOURCE_LIMIT`、Ed25519 の無いブラウザは `VERIFY_BROWSER_UNSUPPORTED` で、どれも `invalid` にはせず CLI を案内する。CLI とバックアップの復元の確認には上限が無い。
- 署名の画面は、取得した PDF のバイト列の SHA-256 をブラウザで計算してから、同じバイト列を表示する。署名対象の `documentSha256` と違えば先へ進めない。署名の直前にも、サーバーから届いた署名意思の `documentSha256` が表示した PDF と同じで、画面に出す内容の JCS の SHA-256 がパスキーの challenge と同じことを確かめる（`web/src/lib/signing-check.ts`）。

## 7. 署名者のセッションとダッシュボード

- 招待 URL（`/sign/:token`）は、署名の前は今までどおり（期限 7 日・使い切り）。署名のあとに開くと、認証なしの状態のページ（契約名・その署名者の署名の時刻・署名した人数と全体の人数・締結したか・締結の時刻）を返す。見るだけなら期限を外す。取り消し・辞退・期限切れの未署名はエラーのまま。
- ダッシュボードへの入口は 2 つ。状態のページの「パスキーでダッシュボードへ」（その署名者の署名者グループのパスキーだけを `allowCredentials` に入れる）と、`/signer` の名前なしのログイン（`allowCredentials` を空にし、返ったパスキーから署名者を決める。メールアドレスは入れない）。どちらも `userVerification: "required"`。
- 署名者のセッションは表 `signer_sessions`（トークンのハッシュ・CSRF の秘密・最終操作・期限・取り消し）とクッキー `jc_signer_session` で、管理者の `jc_session` と別。無操作 30 分・最長 12 時間で切れる。呼べるのは `/api/v1/signer-portal/*` だけで、管理用の API は署名者のクッキーを受け付けない。発行者が署名者のパスキーを再設定すると、その署名者のセッションを終える。
- ダッシュボードの一覧は、署名者グループ（同じ組織で同じメールアドレス）が招待された契約。締結済みの契約は完成 PDF（取り直し後は最新の版）・ZIP・`.ots`・`.ers` を取得でき、締結前の契約は状態だけ。ログインと取得は監査記録に残る（`objectType` は `signer_identity` と契約）。

## 8. TSA の設定と「認定」

- 接続先は 1 つ（表 `tsa_settings`）: 種類（`accredited`・`custom`・`digicert`）、認定のサービスの ID、表示名、接続先 URL、認証方式（`none`・`basic`・`client_cert`）、独自の TSA のルート証明書（PEM）、有効か、管理者の同意の時刻。秘密は DB に置かず、`TSA_SECRETS_DIR`（既定は `/run/secrets`）の `tsa-basic-auth`・`tsa-client-cert`・`tsa-client-key` を要求のたびに読む。認証を使う接続先は https に限る。
- 信頼する起点: `custom` は登録した証明書だけ。`accredited` と `digicert` は `src/evidence/trust-anchors/` の `*.pem` の全部（`bundledTsaRootPems`。DigiCert のルートと、一覧の全サービスの TSA の証明書を出す CA。自己署名でなくてよい）。ルートを足すのはビルドの作業で、ソースのそこに PEM を置いて新しいイメージを作る（コードの変更は要らない。配布のイメージは `src` を焼き込んだ読み取り専用の rootfs）。登録した証明書は表 `tsa_custom_roots`（追記だけ。`tsa_settings` の証明書が変わるたびにトリガーで足す）にも残し、封印済みのものの検証（画面の検証・受領記録の再検証・バックアップの復元の確認）では種類にかかわらず全部を `trustedTsaRootPems` として足す。新しいトークンと接続の試験は、いまの設定の起点だけで確かめる。CLI では `--trust-bundle` で渡されたときだけ足す。トークンの検証は、署名者の証明書を CMS の照合で特定し、ESS の signing-certificate・message imprint（SHA-256）・時刻スタンプの EKU（critical で id-kp-timeStamping だけ。RFC 3161 2.3）・`genTime` での有効期間・起点までの鎖（`genTime` の時点）を確かめる。
- 「認定」の判定（`classifyAccreditation`）: 署名者の証明書の DER の SHA-256 が、一覧（`trust-anchors/accredited-tsa.json` と `/data/accredited-tsa.json` のうち日付の新しい方）の証明書にあり、`genTime` がその証明書の載っていた期間に入れば、そのサービスの名前を返す。トークンが有効なときだけ判定し、設定の種類は見ない。締結時の判定（サービスの ID・名前・一覧の日付）を受領の記録・マニフェスト・合意締結証明書に封印し、検証のときは検証する側の一覧で判定し直す。
- 一覧は `src/update-accredited-tsa.ts` で作り直す（総務省のページの表と証明書の zip を読み、消さずに積み上げる）。CI と試験では動かさない。

## 9. 文書タイムスタンプと取り直し

- 文書タイムスタンプ（`src/pdf/doc-timestamp.ts`）: 完成 PDF の後ろに、`/Type /DocTimeStamp`・`/SubFilter /ETSI.RFC3161` の署名辞書（`/Contents` は 16 KiB を予約）と、それを指す見えない欄を追記し、`/ByteRange` の範囲の SHA-256 のタイムスタンプを入れる。続けて DSS（`/Certs`・`/OCSPs`・`/CRLs`）を追記する。前の trailer の `/Info`・`/ID` は引き継ぐ。取ったトークンは確かめてから入れ、確かめられないものは入れない（`stampPdf`）。
- 失効の情報（`src/evidence/revocation.ts`）: 検証した経路の証明書に書かれた OCSP（先に試す）と CRL の URL だけを、内部のアドレスを断る取得口（`createGuardedFetcher`）で取る。取れなければ `revocation_status: missing`。
- 取り直し（`src/evidence/renewal-job.ts`）: 締結済み（`SIGNED`・`SUPERSEDED`）の契約ごとに、PDF と ZIP の最新のタイムスタンプから期日（`genTime` + 9 年 11 か月と、証明書の期限 − 1 か月の早い方）を出し、期日が来たら両方を取り直す。PDF は最新の版の後ろに DSS と新しい文書タイムスタンプを足した版を暗号化 Blob にして `final_pdf_versions` に、そのタイムスタンプの記録を `pdf_timestamps` に保存する（前の版は残す）。ZIP は変えず、RFC 4998 の Evidence Record（`src/evidence/ers.ts`、SHA-256、ZIP ごとに 1 つ）を作るか、新しい Archive Timestamp を足して `evidence_records` に保存する。状態は `timestamp_renewals`（失敗の回数・最後の理由・止まった時刻）。1 回目は起動の約 60 秒後、その後 6 時間ごと、1 回に 20 件まで。失敗は 24 時間後にやり直し、6 回で止める。TSA を有効にして保存し直すと、止まった取り直しを戻す。前の証明書が切れていれば延ばさず（`PREVIOUS_TIMESTAMP_EXPIRED`）、新しい証明書の残りが 1 か月以下なら取ったものは残して失敗として出す（`NEW_TIMESTAMP_EXPIRES_TOO_SOON`）。

## 10. 役割・担当者・受取人

- 役割は DB の 4 つ（`owner`・`admin`・`operator`・`auditor`。画面では所有者・管理者・担当者・監査）。所有者は何人でもよく、「所有者」を付けられるのは所有者だけ。役割と状態（`active`・`disabled`）は、要求のたびに DB から読むので、変更と停止はすぐに効く。できることの一覧は `docs/OPERATIONS.md` の 11.1。
- 契約には `created_by_user_id`（作った人）と `assignee_user_id`（担当者）がある。作った人は変えず、証拠パッケージの `creator` と署名意思（`contract-sign-intent-v4`）の発行者に使い続ける（形式を変えない）。担当者は、署名のお願いの差出人の名前・返信先と、締結完了のお知らせの宛先に使い、所有者・管理者が付け替える（`CONTRACT_ASSIGNEE_CHANGED`）。担当者が停止中のときは、宛先にも返信先にも使わない。
- 見える範囲の判定は `src/contracts/access.ts` の 1 か所にあり、契約ごとのデータを返す経路が通る。所有者・管理者・監査は全部の契約、担当者は `assignee_user_id` が自分の契約だけ。担当でない契約と、ほかの組織の契約は、存在しない契約と同じ 404（`CONTRACT_NOT_FOUND`）。監査の役割が操作の経路を呼ぶと 403（`FORBIDDEN`）。
- 招待（表 `user_invites`）は、トークンの SHA-256 だけを保存し、期限 7 日・1 回だけ使える。出し直すと前の招待は取り消す。受け取るときに、招いた人がまだ有効で、その役割を付けられる立場かを確かめる。パスキーの作り直しは、対象のユーザーの有効なパスキーとセッションを無効にしてから、そのユーザー宛ての招待を出す。ユーザー管理の操作は `requireRecentReauth`（5 分）を通す。
- 受取人（表 `contract_viewers`）は、契約ごとに最大 10 人で、締結の前の状態（`DRAFT`・`READY_FOR_SIGNATURE`・`SIGNER_REVIEWED`）だけ変えられる。署名者・担当者と同じアドレスは足せない。やり直しの新しい契約へ写す。締結完了のお知らせの宛先に入るが、署名意思・合意締結証明書・マニフェストには入らない。足す・外すは、その契約の監査記録に残るので、証拠パッケージの `audit-events.jsonl` に入る。
- DB の移行は `011_users_and_viewers.sql`（`user_invites`・`contract_viewers`・`contracts.assignee_user_id`・`mail_deliveries.kind` の `user_invite`）。移行のとき、今の契約の担当者に作った人を入れる。
