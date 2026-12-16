# 運用ガイド (Operations Guide)

## 1. バックアップと復元

- **対象分離原則**:
  - **データバックアップ**（管理画面「整合性バックアップ」または `POST /api/v1/backup/create`）には `VACUUM INTO` による SQLite スナップショットと暗号化済み `/data/blobs` が含まれますが、**`DATA_MWK` は含まれません。**
  - **マスター鍵バックアップ**（`contract-data-mwk` の元ファイル）は、データバックアップとは別の安全なオフライン媒体等に暗号化保管してください。サーバーは署名用の鍵を持たないため、ほかに保管する鍵はありません。
- **定期復元訓練**:
  - 管理画面「バックアップZIPを検証復元テスト」または `validateAndRestoreBackup` により、ファイル SHA-256・SQLite `PRAGMA integrity_check`・監査ハッシュチェーン・保存済み Evidence Package の再検証を定期実施してください。監査ハッシュチェーンは 1 件ずつ読んで確かめます。保存済みの Evidence Package はサーバー自身が封印したものなので、検証画面の上限と子プロセス（5 章）を使わずに、サーバーのプロセスの中で確かめます。

## 2. 署名者の鍵

- 署名の鍵は各署名者の端末にあり、サーバーには署名鍵のローテーションはありません。
- 署名者が端末を変えるとき（同期しないパスキーの場合）は、発行者（owner / admin）が契約の詳細画面の「パスキーを再設定」で登録を取り消し、署名者が新しいパスキーを登録します。新しいパスキーと一緒に ML-DSA-65 の鍵も新しくなり、鍵の指紋が変わります。
- 署名には PRF 拡張が使えるパスキーが要ります（例: Chrome・Edge、iPhone・iPad の Safari など）。使えない環境では、パスキーの登録か耐量子の鍵の登録の段階で止まります。対応する端末・ブラウザで同じリンクを開くよう案内してください。耐量子の鍵がまだないパスキーは、その画面の「パスキーを登録し直す」で置き換えられます（前のパスキーは取り消され、発行者の再設定は要りません）。

## 3. 管理者のパスキーを失くしたとき

管理者のログインはパスキーだけです。同期するパスキー（iCloud キーチェーン、Google パスワードマネージャーなど）を使うか、管理画面の「パスキーを追加」で別の端末にもパスキーを作っておくと、端末を失くしても別のパスキーでログインできます（追加できるのはログインから 5 分以内）。すべてのパスキーを失くしたときは、運営者が次の手順で登録し直させます。

1. アプリを止める（例: `podman stop warin`、Quadlet なら `systemctl --user stop japanese-contract`）。動かしたままだと、処理中のログインやパスキーの登録がコマンドのあとに通ってしまうことがあります。
2. 同じイメージに同じデータディレクトリを付けてコマンドを 1 回動かし、管理者のパスキーとログイン中のセッションを無効にする（署名者のパスキーには触れません。`DATA_MWK` は要りません）。

   ```sh
   podman run --rm --network none -v "$HOME/contract-data:/data:Z" \
     --entrypoint /usr/local/bin/bun <同じイメージ> \
     run /app/src/reset-owner-passkeys.ts
   ```

   `<同じイメージ>` には、アプリを動かしているイメージ（例: `ghcr.io/ikenokazuki/warin:v0.7.0`）を入れます。データディレクトリも、アプリを動かしているときと同じものにしてください。
3. アプリを起動する（例: `podman start warin`、Quadlet なら `systemctl --user start japanese-contract`）。
4. 起動ログの「setup token」の行のトークンをサイトの初期設定の画面に入れ、新しいパスキーを登録する（初期設定の再開と同じ手順です。4. の 5 を参照）。

無効にしたことは監査記録に `USER_PASSKEYS_RESET` として、再開は `SETUP_RESUMED` として残ります。コマンドを動かせるのも、起動ログを読めるのも運営者だけなので、外からこの手順を始めることはできません。トークンを入れると管理者のセッションになるので、起動ログを読める人は運営者だけにしておいてください。

## 4. v0.2.x からの更新（DB の作り直し）

v0.3.0 は DB のスキーマと証拠パッケージの形式（`jp-contract-evidence-v3`）が変わり、旧版の DB は引き継げません（起動時に旧版の DB を断ります）。

1. 進行中の契約（署名待ち）を締結するか取り消しておく。
2. コンテナを止め、旧版のデータディレクトリと旧版のイメージを残しておく（旧版の証拠パッケージは、旧版のタグの検証プログラムで検証する）。
3. 新しいデータディレクトリを `./scripts/podman-init-data.sh <新しいデータディレクトリ> <secrets ディレクトリ>` で作る（`DATA_MWK` は旧版のものを使い続けてもよい）。
4. Podman secret `contract-signing-kek` は使わなくなるので消す（`podman secret rm contract-signing-kek`）。Quadlet などの起動設定から、signing-kek の secret、`/run/ipc` の tmpfs、`SETUID` / `SETGID` の capability を外す。
5. 新しいイメージで起動し、初期設定から始める。初期設定には、起動ログに出る使い捨てのトークン（「setup token」の行。例: `podman logs warin`、Quadlet なら `journalctl --user -u japanese-contract`）が要る。トークンは起動のたびに変わる。管理者のパスキーを登録する前に中断したときは、サイトを開くと初期設定の画面に案内される。ログに出ているトークン（起動し直したときは新しいトークン）を入れると、パスキーの登録から再開できる（再開は監査記録に `SETUP_RESUMED` として残る）。有効な管理者のパスキーがあるあいだの起動ではトークンは出ない。

## 5. HTTPS・Caddy・閉域網運用

- 本番構成ではホスト OS 上の Caddy（[deploy/Caddyfile.example](../deploy/Caddyfile.example)）が Let's Encrypt 証明書を自動取得・更新し、`127.0.0.1:3000` へプロキシします。
- コンテナには 1 GiB のメモリを割り当てます（README の 3.3 の `--memory=1g`、Quadlet なら `Memory=1g`）。検証画面と `POST /api/v1/verify/package` は、送られた ZIP を要求ごとに子プロセスで確かめ、子は 640 MiB・60 秒まで使います。Quadlet では `[Service]` に `OOMPolicy=continue` も置きます（[deploy/japanese-contract.container](../deploy/japanese-contract.container) のとおり）。systemd の既定（`DefaultOOMPolicy=`、多くは `stop`）のままだと、カーネルの OOM killer が子を止めたときにユニットごと止まることがあります。
- 閉域網・ポート80到達不能環境では、組織内 CA で発行したサーバー証明書を Caddy の `tls` ディレクティブへ設定してください。
- NTP による時刻同期をホスト OS で維持してください（ただし NTP 同期は第三者 TSA 時刻証明の代替にはなりません）。
- アプリは `TRUSTED_PROXY_IPS`（既定は `127.0.0.1,::1`）から来た接続に限り、`X-Forwarded-For` の利用者のアドレスを信じます。rootless Podman の pasta では、ホストの Caddy からの接続の送信元がループバックではなくホストのアドレス（公開アドレスなど）に見えることがあります。その場合はそのアドレスを `TRUSTED_PROXY_IPS` に足してください（例: `TRUSTED_PROXY_IPS=127.0.0.1,::1,<ホストのアドレス>`）。足さないと、全員が 1 つのアドレスとして回数の制限に数えられます。
- アプリは、バイトが 10 秒届かない接続を閉じます（Bun の `idleTimeout`、`src/server.ts`）。送り続けているアップロードは切らないので、検証画面の 32 MiB までの要求も届きます（5 Mbit/s で 53 秒を確かめました）。要求 1 件の全体の時間の上限は無いため、少しずつ送り続ける接続は残ります。Caddy で要求の時間を絞る（`servers` の `timeouts`）場合は、遅い回線の利用者の検証が途中で切れない長さにしてください。

## 6. 電子帳簿保存法向け運用規程ひな形（要点）

> 本記載は参考ひな形であり、適用すれば法令要件を自動充足することを保証しません。税理士・法務担当者の確認のもと自社の規程を作成してください。

1. **保存範囲と検索項目**: 取引年月日・取引金額・取引先名を契約作成時に必須／正確に入力し、検索要件を維持する。
2. **訂正・削除の禁止**: 締結済み契約は上書き・削除せず、訂正が必要な場合は新契約（`supersedes_contract_id` 関連付け）または取消イベントで管理する。
3. **権限管理と定期検査**: `owner`/`admin`/`operator`/`auditor` の最小権限を設定し、月次で監査ログチェーン検証およびバックアップ復元試験を実施する。

## 7. Bitcoin への記録（任意）

締結が完了した証拠パッケージ（ZIP）の SHA-256 を、OpenTimestamps で Bitcoin に記録する機能です。既定は無効で、無効の間は外に何も送りません。仕組みと確かめ方は [BITCOIN_TIMESTAMP.md](BITCOIN_TIMESTAMP.md) にあります。

### 7.1 有効にする

1. owner か admin で管理画面（設定）を開き、「Bitcoin への記録（OpenTimestamps）」の同意の要点を読む。
2. 「同意して有効にする」を押す（直前の再認証が要る）。監査記録に `BITCOIN_ANCHOR_CONSENT_UPDATED` が残る。
3. 有効にしたあとに締結が完了した契約から記録の対象になる。有効にする前に完了した契約はさかのぼって記録しない。

### 7.2 外への通信の先

ファイアウォールで外への通信を絞っている場合は、次のホストへの HTTPS（443）を通す。

- calendar（ZIP の SHA-256 を送る・完成した証明を受け取る）: `alice.btc.calendar.opentimestamps.org`、`bob.btc.calendar.opentimestamps.org`、`finney.calendar.eternitywall.com`
- explorer（ブロックの番号とハッシュを送り、ヘッダを受け取る）: `mempool.space`、`blockstream.info`

送り先は固定で、設定画面からは変えられない。証明の中に別の URL が書かれていても、そこには通信しない。リダイレクトも追わない。

### 7.3 状態の見方

定期処理（60 秒ごと）が状態を進める。契約の詳細画面の「Bitcoin への記録」欄と監査記録（`BITCOIN_ANCHOR_*`）で見られる。

- **記録の依頼を準備しています（queued）**: 次の定期処理で calendar に送る。calendar に届かないときは 1 分・5 分・15 分・以後 60 分ごとに再送し、完了から 24 時間で「記録できませんでした」（`SUBMIT_DEADLINE`）になる。続くときは 7.2 の通信を確かめる。
- **Bitcoin への記録を待っています（pending）**: calendar が受け付けた。ブロックに入るまで数時間かかるのが普通。30 分後から間隔を倍にしながら（最大 6 時間）問い合わせ、完了から 30 日たってもブロックに入らなければ「記録できませんでした」（`NO_BITCOIN_ATTESTATION`）になる。
- **記録されました（照合を待っています）（anchored）**: ブロックに入った。explorer の答えが得られるまで、15 分から間隔を倍にしながら（最大 6 時間）照合し、記録されてから 7 日答えが得られなければ「照合できませんでした」になる。証明は完成しているので、検証画面や OpenTimestamps の道具（`ots verify`）で確かめられる。
- **照合しました（verified）**: 照合した explorer の答えと証明が一致した。
- **照合の結果が食い違いました（conflict）**・**照合で一致しませんでした（mismatch）**: 証明の中にまだ答えていない calendar があれば、その答えを待ちながら照合を続け（記録されてから 7 日、完了から 30 日まで）、合うブロックが見つかれば「照合しました」になる。見つからないまま期限が来たとき、または待つ calendar が無いときに決まり、決まったあとは再試行しない。証明ファイルをダウンロードし、[BITCOIN_TIMESTAMP.md](BITCOIN_TIMESTAMP.md) の 6 章（OpenTimestamps の道具・自分のノード）で確かめる。explorer の一時的な不具合のこともある。

### 7.4 無効にしたとき

- 無効にすると、まだ送っていない依頼の再送・待ちの証明の問い合わせ・explorer への照合をすべて止める。
- 待ちの証明（`.ots`）はそのまま詳細画面からダウンロードできる。誰でも OpenTimestamps の道具で完成させられる（calendar が続きを持っている）。

```bash
ots upgrade evidence-contract-<id>.zip.ots
```

- 再び有効にすると定期処理を再開する。ただし 24 時間・30 日の期限は完了の時刻から数えたままなので、期限を過ぎたものは通信せずに「記録できませんでした」になる。

### 7.5 バックアップ

証明（`.ots`）は DB（`bitcoin_anchors` の表）に入っているため、データバックアップに含まれる。一括エクスポートの ZIP にも、各証拠パッケージの横に `.ots` が入る。

## 8. タイムスタンプ（TSA）と取り直し

既定は無効で、無効の間は TSA にも失効の情報のサーバーにも何も送りません。有効にすると、締結時に証拠パッケージ（ZIP）の中の TSA のトークンと完成 PDF の文書タイムスタンプを取り、その後は定期処理が時刻証明を取り直します。

### 8.1 設定する

1. owner か admin で管理画面（設定）の「タイムスタンプ（TSA）」を開く。
2. 種類を選ぶ。
   - **認定 TSA**: 総務省の一覧のサービスから選ぶ。表示名はサービス名になる。信頼するルートは同梱のものだけ（8.3）。
   - **独自の TSA**: 表示名とルート証明書（PEM）を入れる。信頼するのは入れた証明書だけ（中間の証明書でもよい。8.3）。入れるのは CERTIFICATE の PEM を 1 つだけで、秘密鍵などほかの PEM が混ざると断る（`TSA_ROOT_NOT_CERTIFICATE`）。保存するのは、その証明書から作り直した PEM。
   - **DigiCert**: 接続先は `http://timestamp.digicert.com`。信頼するルートは同梱のもの。
3. 接続先の URL と認証方式（なし・Basic 認証・クライアント証明書）を入れる。認定 TSA の接続先と認証方式は事業者との契約で決まる（公開されていない）。Warin が対応するのは RFC 3161 over HTTP(S) と、この 3 つの認証方式だけ。認証を使うときは https の URL にする。
4. 同意（送るのはハッシュだけ・送る先は TSA と、その証明書が示す失効の情報のサーバー）にチェックし、「有効にする」にチェックして保存する（直前の再認証が要る）。監査記録に `TSA_CONSENT_UPDATED` が残る。
5. 「接続を試す」で、ダミーのハッシュのタイムスタンプを 1 回取る。検証の結果、TSA の証明書の主体と期限、「総務大臣の認定を受けた時刻認証業務（サービス名）によるタイムスタンプ」か「認定でない TSA」かが出る。種類が認定 TSA なのに一覧に無い証明書が返ったときは「一覧が古い可能性があります」と出る（8.4 で一覧を取り込む）。

「認定」の表示は、トークンの署名者の証明書の SHA-256 が総務省の一覧にあり、起点までの検証も通ったときだけ付く。設定の種類・名前・URL では決めない。そのため、独自の TSA として認定のサービスにつないだときも、証明書が一覧にあれば「認定」と出る。表示の意味と限りは [LEGAL_SCOPE.md](LEGAL_SCOPE.md) の 2.2 にある。

### 8.2 シークレット（Basic 認証・クライアント証明書）

パスワードとクライアント証明書は DB にも管理画面にも置かず、ファイルで渡す。アプリは `TSA_SECRETS_DIR`（既定は `/run/secrets`）の次のファイルを読む。管理画面には「見つかったか」だけが出る。DB の控え（データバックアップ）にも入らない。

- `tsa-basic-auth`: 1 行で `ユーザー名:パスワード`
- `tsa-client-cert`: クライアント証明書（PEM）
- `tsa-client-key`: クライアント証明書の秘密鍵（PEM）

```sh
podman secret create tsa-basic-auth ./tsa-basic-auth
podman secret create tsa-client-cert ./tsa-client-cert.pem
podman secret create tsa-client-key ./tsa-client-key.pem
```

起動の設定に、使うものだけを足す（例: `podman run` なら次の行、Quadlet なら `Secret=` の行）。

```sh
--secret tsa-basic-auth,type=mount,target=/run/secrets/tsa-basic-auth,uid=10001,gid=10001,mode=0400
--secret tsa-client-cert,type=mount,target=/run/secrets/tsa-client-cert,uid=10001,gid=10001,mode=0400
--secret tsa-client-key,type=mount,target=/run/secrets/tsa-client-key,uid=10001,gid=10001,mode=0400
```

ファイルは要求のたびに読むので、差し替えたあとの起動し直しは要らない（Podman secret を作り直したときは、コンテナを作り直して付け直す）。

### 8.3 同梱の起点と、TSA の証明書の条件

種類が認定 TSA と DigiCert のとき、TSA のトークンを確かめる起点は、イメージに同梱した証明書（`src/evidence/trust-anchors/` の `*.pem` の全部）だけ。認定のサービスについては、自己署名のルートではなく、TSA の証明書を出す CA（中間 CA）そのものを起点にしている。起点を必要な分より広げないためで、トークンにその CA の証明書が入っていなくても確かめられる。今の同梱の起点は次の 5 つ。

- `DigiCert Trusted Root G4`（自己署名のルート）: DigiCert の TSA。
- `GlobalSign R45 AATL TimeStamping Root CA 2021`（GlobalSign の公開の配布元 `secure.globalsign.com/cacert/` から）: セイコータイムスタンプサービス・タイムスタンプサービス DiaStamp・認定タイムスタンプ byGMO・タイムスタンプサービス iScign・ウイングアークタイムスタンプサービスの、2023 年 9 月以降に出た証明書（62 枚）。上の自己署名のルートは `GlobalSign Timestamping Root R45`。
- `GlobalSign CA for AATL - SHA384 - G4`（同じ配布元から）: セイコー（15 枚）と DiaStamp（6 枚）の、2022 年 4 月〜2024 年 7 月に出た証明書。上の自己署名のルートは `GlobalSign Root CA - R6`。この CA は時刻認証の専用ではなく、AATL の文書署名などの証明書も出す。そうした証明書で署名したトークンは、下の EKU の条件で断る。
- `GlobalSign Partners Timestamping CA - SHA384 - G4`（同じ配布元から）: セイコーの、2022 年 9 月〜2024 年 6 月に出た証明書（15 枚）。上の自己署名のルートは `GlobalSign Root CA - R6`。
- `SECOM TimeStamping CA3`（セコムトラストシステムズの公開の配布元 `repo1.secomtrust.net/spcpp/ts/` から）: アマノタイムスタンプサービス3161 の証明書（33 枚）。上の自己署名のルートは `Security Communication RootCA3`。

2026-12-15 に取り込んだ総務省の一覧（6 サービス・証明書 131 枚）は、全部この 5 つのどれかで確かめられる（発行者の名前・鍵の識別子・署名を 1 枚ずつ確かめた。8.4 のコマンドも `issuer not verifiable` を出さない）。

Warin の検証（pkijs）は、自己署名でない起点をそのまま受け入れる。pyHanko や Acrobat などほかの道具では、上に書いたそれぞれの自己署名のルートが要ることがある。これらのルートは、起点を広げないために同梱しない。

**TSA の証明書の条件**: どの種類でも（独自の TSA も）、トークンに署名した TSA の証明書は、RFC 3161 のとおり、critical な拡張鍵用途（EKU）を 1 つ持ち、その中身が id-kp-timeStamping だけでなければならない。そうでない証明書のトークンは断る（`MISSING_TIME_STAMPING_EKU`・`TSA_CERT_EKU_NOT_TIMESTAMPING_ONLY`・`TSA_CERT_EKU_NOT_CRITICAL`）。一覧の 131 枚と、2026-12-15 に確かめた DigiCert の TSA の証明書は、この形になっている。起点の CA が時刻認証のほかの証明書を出していても、それらでトークンを作れないのはこの条件による。

**独自の TSA**: 信頼するのは、登録した証明書だけ。ルートでなく、TSA の証明書を出す中間の証明書でもよい。中間証明書を URL から取りに行くこと（AIA）はしないので、トークンに中間の証明書が入っていなければ、その上のルートを登録しても確かめられない（そのときは中間の証明書そのものを登録する）。検証には次の影響がある。

- アプリの中の検証（画面の検証・`POST /api/v1/verify/package`・受領記録の再検証・バックアップの復元の確認）は、これまでに登録した証明書を全部足す。登録は消さずに残す（表 `tsa_custom_roots`、追記だけ）ので、ほかの種類に変えても、証明書を入れ替えても、前の証明書のときに付けたタイムスタンプはアプリの中では確かめられる。新しいトークンを確かめるのは、いまの設定の起点だけ（接続の試験も同じ）。
- 登録した証明書を外せる画面は無い（誤って登録した・鍵が漏れたときも、アプリの中では信頼し続ける）。外すときは、運営者が次の手順で DB から消す。
  1. 管理画面の TSA の設定で、その証明書を使うのをやめる（ほかの種類にするか、別の証明書を登録する）。いまの設定に残っていると、設定を保存するたびに表に戻る。
  2. アプリを止める（例: `podman stop warin`、Quadlet なら `systemctl --user stop japanese-contract`）。
  3. 同じイメージに同じデータディレクトリを付けて登録の一覧を出し、外す行の番号（先頭の数）を確かめる。番号・登録の時刻・証明書の名前・SHA-256 の指紋が出る。

     ```sh
     podman run --rm --network none -v <データ>:/data:Z \
       --entrypoint /usr/local/bin/bun <同じイメージ> \
       -e 'import { Database } from "bun:sqlite"; import { X509Certificate } from "node:crypto"; for (const r of new Database("/data/db/app.sqlite").query("SELECT id, registered_at, pem FROM tsa_custom_roots ORDER BY id").all()) { const c = new X509Certificate(r.pem); console.log(r.id, r.registered_at, c.subject, c.fingerprint256); }'
     ```

  4. 次の SQL をファイル（例: `retire-tsa-root.sql`）に書き、`<番号>` を 3. の番号に置き換えて流す。表は追記だけに守ってあるので、消すあいだだけその守り（トリガー）を外し、同じ形で戻す。

     ```sql
     BEGIN;
     DROP TRIGGER trg_tsa_custom_roots_no_delete;
     DELETE FROM tsa_custom_roots WHERE id = <番号>;
     CREATE TRIGGER trg_tsa_custom_roots_no_delete BEFORE DELETE ON tsa_custom_roots
     BEGIN SELECT RAISE(ABORT, 'tsa_custom_roots is append-only: DELETE forbidden'); END;
     COMMIT;
     ```

     ```sh
     podman run --rm -i --network none -v <データ>:/data:Z \
       --entrypoint /usr/local/bin/bun <同じイメージ> \
       -e 'import { Database } from "bun:sqlite"; new Database("/data/db/app.sqlite").exec(await Bun.stdin.text())' < retire-tsa-root.sql
     ```

     `DB_PATH` を変えているときは、`/data/db/app.sqlite` をそのパスにする。
  5. アプリを起動する（例: `podman start warin`）。

  外したあと、その証明書の下で付けたタイムスタンプは、画面の検証と `POST /api/v1/verify/package` で、ZIP の中のトークンが `TSA_CUSTOM_ROOT_NOT_GIVEN`、`.ers` が `TSA_CUSTOM_ROOT_NOT_GIVEN at <i>` の `indeterminate`（確かめていない）になり、受領記録の再検証では `TSA_CHAIN_INVALID` になる。TSA の判定不能は全体の判定に入らないので、証拠パッケージの全体の判定と、バックアップの復元の確認は、ほかの検証の結果のまま変わらない。ただし、同じ名前の証明書（同じ名前で鍵を作り直した CA など）がほかに登録されていると、トークンの鎖がその名前につながるので、これまでどおり `TSA_CHAIN_INVALID` で全体が `invalid` になり、バックアップの復元の確認も `EVIDENCE_PACKAGE_INVALID` として通さない。外す前に取ったバックアップを復元すると、証明書は戻る。この操作は監査記録に残らないので、外した日・証明書の指紋・理由を運営の記録に残す。検証プログラム（CLI）は `--trust-bundle` で渡されたものだけを信頼するので、この操作の影響を受けない。
- 検証プログラム（CLI）が信頼するのは、同梱の起点と `--trust-bundle` で渡されたものだけ（`trustedTsaRootPem` に 1 つ、`trustedTsaRootPems` に配列で複数。証明書を入れ替えたあとは、前のものと今のものを両方渡す）。登録した証明書を検証する人に渡し、次の形で渡してもらう（README の 4 章）。渡さないと、ZIP の中の TSA のトークンは `TSA_CUSTOM_ROOT_NOT_GIVEN`、`.ers` は `TSA_CUSTOM_ROOT_NOT_GIVEN at <i>` の `indeterminate` になり、タイムスタンプは確かめられない（全体の判定には影響しない）。

  ```sh
  # trust.json: {"trustedTsaRootPem": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n"}
  bun run cli/verify.ts --package ./evidence-contract.zip --package-sha256 <64 桁> --trust-bundle ./trust.json --ers ./evidence-contract.zip.ers
  ```

同梱の起点を足すのは、開発・ビルドの作業になる。配布のイメージは rootfs が読み取り専用で `src` を焼き込んであるので、動いているコンテナには置けない。ソースの `src/evidence/trust-anchors/` に PEM を置き、この節の一覧に 1 行足して、新しいイメージを作る（コードの変更は要らない。アプリ・検証プログラム・8.4 のコマンドは、そのフォルダの `*.pem` を全部読む）。イメージを作り直さずに 1 つの TSA を使うときは、種類「独自の TSA」で証明書を登録する（CLI には上のとおり渡してもらう）。

### 8.4 総務省の一覧を取り込む

「認定」の判定に使う一覧（サービス名・事業者名・TSA の証明書の SHA-256）は、イメージに同梱している（`src/evidence/trust-anchors/accredited-tsa.json`）。リリースを待たずに新しくするときは、同じイメージで次のコマンドを 1 回動かす。総務省のページと、そこに載っている証明書のファイル（zip）を取りに行くので、ネットワークが要る（`--network none` を付けない）。

```sh
podman run --rm -v <データ>:/data:Z \
  --entrypoint /usr/local/bin/bun <同じイメージ> \
  run /app/src/update-accredited-tsa.ts
```

- `/data/accredited-tsa.json` に書く。アプリは同梱の一覧と `/data` の一覧のうち、日付の新しい方を使う。起動し直しは要らない。管理画面の TSA の設定に、使っている一覧の日付が出る。
- 一覧は消さずに積み上げる。各証明書に「一覧に最初に載った日」と「最後に載っていた日」を持たせ、一覧から消えた証明書でも、載っていた間の時刻のタイムスタンプは「認定」のまま。
- 「一覧に最初に載った日」は、その証明書を初めて取り込んだ日になる。同梱の一覧は 2026-12-15 に初めて取り込んだので、全部の証明書がこの日から載っていた扱いになる。それより前に第三者が取ったタイムスタンプは、一覧にある証明書のものでも「認定」と出ない。Warin がこれから取るタイムスタンプには関係ない。
- 出力の最後に `issuer not verifiable with the bundled roots: …` が出たら、その発行元の CA は同梱の起点（8.3）に無い。認定のサービスが、TSA の証明書を新しい CA から出し始めたということ。その CA を同梱したリリースが出るまで、そのサービスのタイムスタンプは `TSA_CHAIN_INVALID` になり、監査記録（`TSA_TIMESTAMP_FAILED`・`TSA_DOC_TIMESTAMP_FAILED`・`TIMESTAMP_RENEWAL_FAILED`）とダッシュボードの「取り直しに失敗している契約」に出る。それまでのつなぎは、種類「独自の TSA」でそのサービスにつなぎ、運営者が入手した新しい CA の証明書を登録すること（8.3 の独自の TSA の影響がそのまま当てはまる）。

### 8.5 文書タイムスタンプと取り直しの見方

- **締結時**: 完成 PDF に文書タイムスタンプと検証の情報（DSS）を入れる。取れたかどうかは契約の詳細画面と監査記録（`TSA_DOC_TIMESTAMP_ATTACHED`・`TSA_DOC_TIMESTAMP_FAILED`）で見られる。失敗しても締結は止めず、定期処理が後から付ける。
- **定期処理**: 起動から約 60 秒後に 1 回目、その後 6 時間ごとに動く。1 回に、期日の早い順に 20 件まで。期日は、その契約の最新のタイムスタンプの時刻から 9 年 11 か月か、そのタイムスタンプの TSA の証明書が切れる 1 か月前の早い方。PDF（最新の版の後ろに DSS と新しい文書タイムスタンプを足した新しい版）と ZIP（横の `.ers` に新しいタイムスタンプを足す）を同じときに取り直す。締結時のタイムスタンプが無い PDF・ZIP（v0.5.x の契約や、締結時に取れなかったもの）には、期日を待たずに付ける。ZIP にトークンがある契約の `.ers` は、最初の期日に作る。
- **結果**: 監査記録に `TIMESTAMP_RENEWED`（取れた）と `TIMESTAMP_RENEWAL_FAILED`（失敗、`failureCode` つき）が残る。管理画面のダッシュボードに「取り直しに失敗している契約」（失敗の回数と最後の理由）と「120 日以内に取り直しが要るのに TSA が無効な契約」が出る。同じ内容は `GET /api/v1/timestamps/renewal-status` でも取れる。
- **失敗したとき**: 24 時間たってから、その契約の期日が来ているものだけをやり直す。続けて 6 回失敗すると、その契約の自動の取り直しを止める（ダッシュボードに「自動の取り直しは止まっています」と出る）。
- **`PREVIOUS_TIMESTAMP_EXPIRED`**: 前のタイムスタンプの証明書がすでに切れている。切れた時刻証明は延ばせないので、その契約は取り直さず、失敗として出し続ける（保存し直しても直らない）。
- **`NEW_TIMESTAMP_EXPIRES_TOO_SOON`**: 新しく取ったタイムスタンプの証明書の残りが 1 か月以下だった。取ったタイムスタンプは残すが、失敗として出し、24 時間ごとにやり直す（TSA が証明書を新しくするまで、または 6 回で止まるまで）。
- **取得**: 発行者は、契約の詳細画面の「PDFを表示 / ダウンロード」で最新の版の完成 PDF を、`GET /api/v1/contracts/:id/evidence.ers` で `.ers` を取れる（最初の `.ers` ができるまでは 404 `EVIDENCE_RECORD_NOT_FOUND`。詳細画面には `.ers` のリンクがまだ無い）。署名者はダッシュボードから両方を取れる。前の版はそのまま残る。一括エクスポートの ZIP には `.ers` と取り直した版の PDF はまだ入らない。

### 8.6 止まったときの戻し方

1. ダッシュボードの理由（`failureCode`）を見て、TSA の側を直す（接続先・認証・シークレット・ルート・TSA の証明書の更新など）。種類や接続先を変えてもよい。
2. 管理画面の「タイムスタンプ（TSA）」で「有効にする」にチェックしたまま保存する。保存すると、止まっていた取り直しの失敗の回数を 0 に戻し、次の定期処理から再開する。
3. 「接続を試す」で取れることを確かめる。次の定期処理（6 時間ごと）を待たずに確かめたいときは、アプリを起動し直すと約 60 秒後に 1 回目が動く。

### 8.7 外への通信の先

- 設定した TSA の接続先（管理者が決める。守りの対象外で、管理者を信頼する。[THREAT_MODEL.md](THREAT_MODEL.md)）。
- TSA の証明書のチェーンに書かれた OCSP・CRL の URL だけ（失効の情報）。`http` だけを使い（`https` の URL は断る）、名前を引いた先が内部のアドレス（ループバック・プライベート・リンクローカルなど）なら接続しない。リダイレクトを追わず、応答は 1 MiB・10 秒まで。取れなければ証明書だけを DSS に入れて進め、「失効の情報なし」（`revocation_status: missing`）を記録する。
- 中間証明書を URL から取りに行くこと（AIA）はしない。

## 9. メールアドレスの確認（任意）

相手方（自社の署名者も）が、パスキーを登録した直後に、招待されたアドレスから短いメールを 1 通、受け取り用のドメインの使い捨てのアドレスへ送ります。Warin は届いたメールの DKIM 署名を確かめ、「招待されたアドレス × パスキー（署名者の鍵の指紋）」を結んだ記録として、そのメールと DKIM の公開鍵を証拠パッケージに入れます。確かめ方と検証は [evidence-format/SPEC.md](evidence-format/SPEC.md) の 10 章、防げることと防げないことは [THREAT_MODEL.md](THREAT_MODEL.md) にあります。

既定は無効です。受け口（SMTP と HTTPS）は、9.2 の設定（`MAIL_SMTP_PORT` か、合言葉のファイル）をしたときだけ動きます。設定しなければ、この機能のための受け口も外への通信も増えません。

### 9.1 有効にする

1. 受け口を用意する（9.3 のつなぎ方のどれか 1 つ）。
2. owner か admin で管理画面（設定）の「メールアドレスの確認」を開き、受け取り用のドメイン（例: `confirm.example.jp`）を入れて「保存」する（直前の再認証が要る）。ドメインを変えると、機能は無効に戻り、テストもやり直しになる。
3. 「入れる DNS の値」の MX を DNS に入れる。SMTP の受け口を設定しているときは `confirm.example.jp. MX 10 contract.example.jp.`（`EXPECTED_ORIGIN` のホスト名）のように出る。既存のメールサーバーから回すとき（9.3 の (2)）は、そのメールサーバーを指す MX にする。Cloudflare Email Routing では Cloudflare が MX を入れる。
4. 「入口の状態」で、使う入口が「使えます」になっているかを確かめる（SMTP はポートと STARTTLS の有無も出る）。
5. 「テスト用のアドレスを出す」を押し、出た宛先・件名・本文のメールを自分のメールから送る。件名は変えず、返信や転送ではなく新しいメールで送る。画面が 3 秒ごとに確かめ、「届きました（<名義> の署名）」か「届きましたが確認できません: <理由>」と出る。テストでは差出人のアドレスは問わないが、DKIM の確かめ方は相手方のときと同じ（会社で自社名義の署名を設定していない Microsoft 365 からのメールなどは通らない）。テスト用のアドレスは 7 日で使えなくなる。
6. テストが通ったら「有効にする」を押す（直前の再認証が要る）。テストが通るまでは有効にできない。設定の変更は監査記録に `EMAIL_CONFIRMATION_SETTINGS_CHANGED` として残る。

有効にしたあとは、まだ署名していない署名者に、パスキーの登録のあと「メールアドレスの確認（初回だけ）」の手順が出ます。同じアドレスとパスキーで確認済みなら、次の契約からは「確認済み」と出るだけです。相手方は「メールを送れない場合」から確認なしで押印に進めます（証拠・合意締結証明書・契約の詳細画面に「メールの確認なし（相手方が送れないを選択）」と残ります）。無効にすると、確認済みでない署名者には手順が出なくなり、証拠には「対象外（機能が無効）」と残ります。確認済みのアドレスとパスキーは、無効にしたあとも確認済みのままです。

### 9.2 受け口の設定（環境変数とシークレット）

| 名前 | 既定 | 意味 |
| :--- | :--- | :--- |
| `MAIL_SMTP_PORT` | なし（SMTP の受け口を起動しない） | SMTP の受け口のポート（コンテナの中）。コンテナは capability なしで動くので、1024 より上にする |
| `MAIL_SMTP_HOST` | `HOST` と同じ（イメージでは `0.0.0.0`） | SMTP の受け口が待ち受けるアドレス |
| `MAIL_TLS_CERT_FILE` | `/run/secrets/mail-tls-cert` | STARTTLS の証明書（PEM） |
| `MAIL_TLS_KEY_FILE` | `/run/secrets/mail-tls-key` | STARTTLS の秘密鍵（PEM） |
| `MAIL_INBOUND_SECRET_FILE` | `/run/secrets/mail-inbound-secret` | HTTPS の入口の合言葉（32 文字以上）。このファイルがあるときだけ入口 `/inbound/mail` が開く（無ければ 404） |

- STARTTLS は、証明書と秘密鍵の両方があるときだけ出す（片方だけだと起動を断る）。STARTTLS には Bun 1.4.0 以降が要る（配布のイメージは満たす。それより古いと、起動ログに出して TLS なしで受ける）。証明書・秘密鍵・合言葉は起動時に読むので、差し替えたら起動し直す（Podman secret を作り直したときは、コンテナを作り直して付け直す）。
- 機能が無効のあいだは、受け口を設定していても、受け付ける宛先は管理画面のテスト用のアドレスだけ（SMTP・HTTPS とも。署名者の確認のアドレスは有効にしてから受け付ける）。
- SMTP の受け口は受信専用で、AUTH も中継もしない。受け付ける宛先は、確認待ちの使い捨てのアドレスだけ（ほかは RCPT の段階で 550 で断り、保存もしない）。1 通 256 KiB まで、同時の接続 50 まで、宛先は 5 つまで、無操作 120 秒で切る。
- TLS なしで受けたメールも、DKIM の確かめには影響しない（経路の途中で中身を読まれうるだけ）。

```sh
podman secret create mail-tls-cert ./mail-tls-cert.pem
podman secret create mail-tls-key ./mail-tls-key.pem
# README の 3.3 の podman run に足す
  --secret mail-tls-cert,type=mount,target=/run/secrets/mail-tls-cert,uid=10001,gid=10001,mode=0400 \
  --secret mail-tls-key,type=mount,target=/run/secrets/mail-tls-key,uid=10001,gid=10001,mode=0400 \
```

### 9.3 つなぎ方

#### (1) 25 番を直接 Warin に渡す

ほかにメールサーバーが無いホストで、受け取り用のドメインの MX をこのホストに向けるとき。rootless Podman では、ホストの 1024 未満のポートを開けません。コンテナは高いポート（例: 2525）で受け、ホストで 25 番をそのポートに回します。

```sh
# README の 3.3 の podman run に足す（9.2 の証明書と秘密鍵のシークレットも）
  -p 2525:2525 \
  -e MAIL_SMTP_PORT=2525 \
```

ホストの 25 番を 2525 番に回す例（nftables、root で設定する）:

```
table inet warin_mail {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport 25 redirect to :2525
  }
}
```

ファイアウォールで 25 番の受信を通してください。STARTTLS の証明書は、MX のホスト名（例: `contract.example.jp`）のものを使えます。証明書を更新したら、シークレットを作り直して起動し直します。

#### (2) 既存のメールサーバーから回す

すでにメールサーバーがあるときは、受け取り用のサブドメイン宛てだけを Warin の SMTP の受け口に回し、ほかのメールは今までどおりにします。受け取り用のドメインの MX は、そのメールサーバーに向けます。Warin の受け口はホストの中だけに開きます（例: `-p 127.0.0.1:2525:2525 -e MAIL_SMTP_PORT=2525`）。

Postfix の例（`transport_maps`）:

```
# /etc/postfix/main.cf（relay_domains に値があれば、その後ろに足す）
relay_domains = confirm.example.jp
transport_maps = hash:/etc/postfix/transport

# /etc/postfix/transport
confirm.example.jp  smtp:[127.0.0.1]:2525
```

`postmap /etc/postfix/transport` のあと `postfix reload` で反映します。Stalwart では、配送の振り分け（routing）の規則で、受け取り用のサブドメイン宛てを Warin のポートを中継先にした経路に回し、そのドメインを中継してよい宛先に入れます（設定の名前は版で変わるので、使っている版の文書で確かめてください）。

- このサブドメイン宛てのメールの件名と本文を、メールサーバーで書き換えないでください（迷惑メールの印を件名に付ける、免責文を本文に足すなど）。DKIM の署名が合わなくなるか、件名が一致しなくなります。`Received` などのヘッダを足すのは構いません。
- Warin は知らない宛先を 550 で断ります。メールサーバーが先に受け取っていると、送り主に不達の通知を返すことがあります。

#### (3) Cloudflare Email Routing と Worker（25 番を開けない）

受け取り用のドメインの DNS が Cloudflare にあるときは、25 番を開けずに受けられます。メールは Cloudflare の Worker から、HTTPS の入口 `/inbound/mail` に届きます。

1. 合言葉を作り、シークレットにして渡す。起動し直すと、「入口の状態」の HTTPS が「使えます」になる。

   ```sh
   openssl rand -hex 32 > mail-inbound-secret
   podman secret create mail-inbound-secret ./mail-inbound-secret
   # README の 3.3 の podman run に足す
     --secret mail-inbound-secret,type=mount,target=/run/secrets/mail-inbound-secret,uid=10001,gid=10001,mode=0400 \
   ```

2. `examples/cloudflare-email-worker/` の `wrangler.toml.example` を `wrangler.toml` に写し、`WARIN_INBOUND_URL` を `https://contract.example.jp/inbound/mail` にする。`wrangler secret put WARIN_INBOUND_SECRET` で同じ合言葉を入れ、`wrangler deploy` で置く。
3. Cloudflare の Email Routing で受け取り用のドメインを有効にし（Cloudflare が MX を入れる）、そのドメインの全部の宛先（catch-all）をこの Worker に送る。

入口は `POST /inbound/mail` で、`Authorization: Bearer <合言葉>`、`X-Envelope-To: <封筒の宛先>`、本文にメールの原文（RFC 5322 のまま、256 KiB まで）を受けます。合言葉が違えば 401、知らない宛先は 404、256 KiB を超えると 413、送信元ごとに 1 分 60 回までです。Worker は 404 と 413 のときだけそのメールを断ります。Warin に届かないときや、ほかのエラー（401・429・5xx など）のときは一時的なエラーを返すので、送り主のメールサーバーが送り直します。前に置いた Caddy の設定は今のままで構いません（`/inbound/mail` もアプリに渡ります）。

#### 実物でまだ確かめていないこと

試験は、手元で DKIM 署名を付けたメールで行っています。Cloudflare の Worker から原文を DKIM が壊れない形で送れるか、Stalwart でサブドメインだけを回せるか、各提供元（Yahoo!メール・キャリアメール・iCloud など）の署名の名義、会社のメールの仕組みが本文を書き換えるときに通るかは、まだ確かめていません（[ROADMAP.md](../ROADMAP.md)）。

### 9.4 外への通信の先

- 受け取り用のドメインを入れていない間は、この機能のための外への通信はありません。検証画面と `POST /api/v1/verify/package` も、機能が無効のサーバーでは DNS を引きません（証拠の確認メールの項目は `indeterminate` のままで、CLI で確かめるよう案内します）。
- テストのメールと、有効にしたあとの確認のメールが届いたとき: そのメールの DKIM 署名の鍵の TXT レコード（`<セレクタ>._domainkey.<名義>`）を、コンテナの DNS のリゾルバに問い合わせます（1 通に 3 つまで、5 秒で時間切れ）。
- 有効のとき、署名者がメールアドレスの確認の手順を始めたとき: 招待されたアドレスのドメインの MX を問い合わせます（作成画面のボタンを選ぶためだけ。gmail.com・outlook.com などの決まったドメインは問い合わせません。3 秒で時間切れ）。
- 有効のとき、検証画面と `POST /api/v1/verify/package`: 証拠に入った確認メールの鍵の TXT レコードを問い合わせます（1 回の検証で 16 の名前まで）。
- メールの受信は、送り主のメールサーバー（(2) では既存のメールサーバー、(3) では Cloudflare）からだけです。Warin からメールは送りません。
- 検証プログラム（CLI）は、既定で確認メールの鍵の TXT レコードを問い合わせます。`--offline` を付けると問い合わせません（README の 4 章）。
