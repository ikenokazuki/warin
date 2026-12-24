# Warin（割印）— Japanese Self-Hosted Electronic Contract Infrastructure

企業が契約データ、印影、証跡、運用方法を自ら所有・運用できる、日本向けのオープンソース（Apache License 2.0）自己ホスト型電子契約インフラです。署名は各署名者の端末の鍵だけで行い、サーバーは署名用の鍵も電子証明書も持ちません。

> **English Overview**: **Warin（割印）** is an Apache-2.0, self-hosted, single-container electronic contract infrastructure tailored for Japanese business practices. Every signer signs the same consent twice with keys that never leave their own device: a WebAuthn passkey and a post-quantum `ML-DSA-65` key derived in the browser from the passkey's PRF output. The server holds no signing keys and no certificates and runs as a single non-root process. It adds counterparty interactive self-stamping, a deterministic final PDF that verifiers re-render, one opt-in RFC 3161 TSA (a service accredited by Japan's Minister for Internal Affairs and Communications, a custom TSA or DigiCert) with a PAdES document timestamp in the final PDF, automatic timestamp renewal and an RFC 4998 evidence record beside the package, a passkey-only dashboard for signers, an optional email confirmation that ties the invited address to the signer's passkey through the DKIM signature of a short mail the signer sends from that address, Electronic Bookkeeping Act search/export helpers, and an independent offline Verifier CLI that only reports `valid` against the ZIP hash from the completion notice or the signers' key fingerprints — with zero mandatory external SaaS/DB/cloud dependencies.

---

## 1. この OSS が解決する課題

- 契約書・監査証跡を外部 SaaS へ預けず、自社サーバー／ローカル環境で保全・検証できること。
- 運営者（自社）の鍵に頼らず、各署名者が自分の端末の鍵で署名すること。自社が当事者を兼ねる使い方でも、相手方の同意の署名を自社だけでは作れない。
- 将来の量子計算機による公開鍵暗号への脅威に備え、パスキーの署名に加えて、パスキーの PRF からブラウザで作る `ML-DSA-65`（NIST FIPS 204）の鍵でも同じ同意に署名すること。
- 電子証明書を当事者・運営者・サーバーのどこでも使わないこと（利用者に証明書の費用がかからない）。
- 外部サービスを停止・解約しても、エクスポート済みの Evidence Package と独立オフライン Verifier CLI だけで契約証跡を検証できること。

---

## 2. 主な機能とアーキテクチャ

- **CloudSign 型 4 ステップ進行管理 & 当事者主導の押印体験**:
  - 送信者は押印エディタ上で **押印枠の位置と種別のみ** を指定して確定します。
  - 各署名者（自社・相手方）は署名画面（`/sign/:token`）上で自分の押印枠の文字・日付等をリアルタイムに編集し、実際に **自分で押印操作** を行ってから、署名する内容（文書の SHA-256・押印設定・全当事者の連絡先）を画面で確かめ、パスキー（WebAuthn）で同意します。
  - 署名の順番は強制しません（甲・乙の並びは表示用）。全署名者の同意がそろった時点で、確定 PDF に各署名者が同意した印影を 1 回の **PDF Incremental Update**（`/SMask` 透過マスク付き `/Subtype /Stamp` 注釈）で描き、最終 PDF を作ります。同じ入力からは同じバイト列になり、検証プログラムが描き直して照合します。途中で失敗したときは、発行者が詳細画面の「締結の処理をやり直す」でやり直せます。
- **署名者の入り直しとダッシュボード**: 署名した人が招待 URL を開き直すと、契約名と進み具合（自分の署名の時刻・署名した人数と全体の人数・締結したか・締結の時刻）だけを表示します。完成 PDF・証拠パッケージ・`.ots`・`.ers` は、署名者のダッシュボードからだけ取得できます。ダッシュボードには、招待 URL の画面から、または `/signer` からパスキーで入ります（`/signer` はメールアドレスを入れない名前なしのログインです）。一覧に出るのは、同じ組織で同じメールアドレスの署名者として招待された契約だけで、締結前の契約は状態だけです。
- **パスキーだけの署名・取引先アカウントレス署名**: 取引先はアカウント登録不要で招待 URL からパスキー登録／署名意思確認に参加します。署名の本人確認はパスキー（WebAuthn、User Verification 必須）だけで、TOTP などの代わりの手段はありません。
  - **対応する環境**: 署名には PRF 拡張が使えるパスキーが必要です（例: Chrome・Edge、iPhone・iPad の Safari など）。使えない端末・ブラウザでは登録の段階で断り、対応する環境を案内します。古典の署名だけで締結することはありません。
  - **連絡先の必須化**: 発行者と全署名者のメールアドレスは必須、チャットの連絡先（サービス名と ID）は任意です。どちらも署名意思（intent）に入り、パスキーの署名の対象になります。
  - **パスキーの使い回し**: 同じテナントの同じメールアドレスの署名者は、別の契約でも登録済みのパスキーで署名できます。登録できるパスキーはメールアドレスごとに 1 つで、端末を変えるときは発行者（owner / admin）が再設定します（監査イベント `SIGNER_PASSKEYS_RESET`）。新しいパスキーと一緒に ML-DSA-65 の鍵も新しくなります。
- **本人の端末の鍵による署名**: 署名意思（確定 PDF の SHA-256・押印設定の SHA-256・全当事者の連絡先・署名者の鍵の指紋）を JCS で正規化した SHA-256 に、パスキーと `ML-DSA-65` の鍵の両方で署名します。`ML-DSA-65` の鍵はパスキーの PRF の出力から HKDF で種を作ってブラウザの中で生成し、どこにも保存しません。PRF の出力・種・秘密鍵はサーバーに送りません。2 つの署名の生データと公開鍵を Evidence Package に入れ、オフライン Verifier CLI がサーバーなしで検算します。
- **連絡文のコピー**: メールの送信を有効にしていないサーバーでは、Warin はメールを送りません（受け取るのは、下のメールアドレスの確認のメールだけです）。招待文と完了通知（Evidence Package ZIP の SHA-256 と署名者の鍵の指紋（パスキーと耐量子の鍵の 2 つの公開鍵の SHA-256）を全桁で記載、時刻は日本時間、最終 PDF・合意締結証明書・証拠パッケージ（ZIP）を添付するよう求める文面）を画面からコピーし、発行者が自分のメール・チャットで送ります。
- **メールアドレスの確認（任意・既定は無効）**: 署名者がパスキーを登録した直後に、招待されたアドレスから短いメールを 1 通、受け取り用のドメインの使い捨てのアドレスへ送ってもらいます（宛先・件名・本文は入力済みで、送信を押すだけ）。届いたメールの DKIM 署名をその場で確かめ、そのアドレスのドメインのメールの提供元を通ったメールであることと、本文の確認番号（署名者の鍵の指紋から作る）でそのパスキーに結び付くことを記録します。発行者も運営者も、その提供元の DKIM 署名は作れません（発行者が相手方のメールのドメインそのものを管理している場合を除く）。確認はアドレスとパスキーの組ごとに 1 回で、署名の対象のヘッダと本文だけに絞った確認メールと DKIM の公開鍵を毎回 Evidence Package に入れ、検証プログラムが確かめます。
  - 主な道は、送り主のドメインそのもの（またはその親）の名義の署名です（自社のメールサーバー・ホスティング、自社名義を設定した Google Workspace・Microsoft 365、Gmail など）。自社名義を設定していない Google Workspace の名義は、点が 1 つでハイフンの無いドメイン（`example.jp` など）のときだけ受け付けます。Microsoft 365 のテナントの名義（`onmicrosoft.com`）は、送り主のドメインと結び付けられないため、まだ受け付けません。
  - 確かめられるのは「そのアドレスの持ち主」までです。メールを送れない人は確認なしで押印に進め、その旨が証拠・合意締結証明書・詳細画面に残ります。受け口は SMTP か HTTPS（Cloudflare Email Routing など）で、設定は [docs/OPERATIONS.md](docs/OPERATIONS.md) の 9 章です。
- **メールの送信（任意・既定は無効）**: 管理者が、メールの中継先（SMTP）と DKIM の鍵を設定し、テストに合格して、中継先に渡る情報への同意をしたときだけ、Warin が署名のお願いと締結完了のお知らせをメールで送ります。
  - 署名のお願いは、発行者が契約の画面から送ります。署名者の誰かの同意が記録されたあとは、まだ一度も招待していない未署名者の全員に自動で送ります。締結が完了したら、全署名者と契約の今の担当者に締結完了のお知らせを送ります。
  - 有効にしたサーバーでは、発行者の画面に署名用のリンクを出しません。リンクが要るときは、発行者が「リンクを表示」を押して取り出します（取り出したことは監査記録に残り、署名者 1 人に使える招待は常に 1 本なので、前に送ったリンクは使えなくなります）。
  - 添付は、別のスイッチで管理者が同意したときだけ付けます（既定は添付しない）。同意があると、締結完了のお知らせに最終 PDF と合意締結証明書を付け、証拠 ZIP は別の【証拠パッケージ】のメールで送ります。1 通ごとに符号化のあとで 10,000,000 バイトまでで、収まらないものは本文でポータルからの保存を案内します。
  - 送れなかったとき・送れたか分からないときは、契約の画面から送り直せます。中継先が受け付けたあとの不達（届かなかった・迷惑メールに入った）は検知しません。
  - 外への通信は、設定した中継先の SMTP と、メール用のドメインの DNS の問い合わせ（管理画面の「DNS を確かめる」を押したときと、「送信を有効にする」を押したときの DKIM の TXT）だけです。送信と添付は、管理者の同意で有効になります。無効のあいだは、SMTP の通信も DNS の問い合わせも増えません。
  - 設定は [docs/OPERATIONS.md](docs/OPERATIONS.md) の 10 章です。
- **ユーザー管理と役割**: 所有者が、管理者・担当者・監査を招待します（所有者は何人でも置けます）。役割は所有者・管理者・担当者・監査の 4 つです。担当者は、自分が担当する契約だけを見て操作でき、ほかの人の契約は存在も分かりません（404）。監査は全部の契約・監査記録を見て書き出せますが、操作はできません。契約には、作った人とは別に担当者があり、所有者・管理者が付け替えられます。招待は 1 回だけ使える URL（7 日、メールで送ることも選べます）で、役割の変更・停止と再開・パスキーの作り直しは、所有者・管理者が画面から行い、直近の再認証（5 分）を求めます。招待しなければ、これまでどおり所有者 1 人で動きます。手順は [docs/OPERATIONS.md](docs/OPERATIONS.md) の 11 章です。
- **閲覧だけの受取人**: 契約ごとに最大 10 人まで、締結の完了のお知らせだけを受け取る人（社内の関係者など）を、締結の前に足せます。受取人は当事者ではなく、アカウントも契約を見る権限も付きません。署名意思・合意締結証明書・証拠パッケージのマニフェストには入りませんが、足したことと外したことは、その契約の監査記録として証拠パッケージの監査ログに入ります（当事者は、誰が受取人だったかを見られます）。メールの送信を有効にしていないサーバーでは、契約の画面に受取人へ送る文面が出ます。
- **単一コンテナ・非 root の 1 プロセス**: Bun + Hono + React SPA、WebAuthn（ログインも署名もパスキー）、SQLite (`/data/db`)、暗号化 Blob (`/data/blobs`, `DATA_MWK`)、監査チェーンを UID/GID 10001 の 1 プロセスで動かします（capability なし・read-only rootfs）。検証画面に送られた ZIP だけは、要求ごとに同じ UID の使い捨ての子プロセスで確かめます（4 章）。サーバーは署名用の鍵も電子証明書も持ちません。
- **第三者 RFC 3161 TSA 連携（オプトイン制・接続先は 1 つ）**:
  - 管理者が明示して同意し有効にしたときだけ、設定した 1 つの TSA にハッシュだけを送ります（PDF 本文や個人情報は送りません）。種類は「認定 TSA（総務省の一覧の 6 サービスから選ぶ）」「独自の TSA」「DigiCert」の 3 つで、認証方式は「なし」「Basic 認証」「クライアント証明書」です。パスワードとクライアント証明書の秘密鍵はファイル（コンテナのシークレット）でだけ渡し、DB と管理画面には置きません（3.4）。
  - タイムスタンプの署名者の証明書の SHA-256 が総務省の一覧（同梱のものか、運営者が取り込んだ新しいもの）と一致し、起点までの検証も通ったときだけ「総務大臣の認定を受けた時刻認証業務（サービス名）によるタイムスタンプ」と表示します。それ以外は「認定でない TSA」です。この表示は一覧との一致という事実だけで、法的な効果を示すものではありません（[docs/LEGAL_SCOPE.md](docs/LEGAL_SCOPE.md)）。
  - 締結時に、完成 PDF に文書タイムスタンプ（PAdES の DocTimeStamp、`/SubFilter /ETSI.RFC3161`）と検証の情報（DSS: TSA の証明書のチェーンと、取れた失効の情報（OCSP の応答か CRL））を追記で入れ、証拠パッケージ（ZIP）の中にも TSA のトークンを入れます。取得・検証に失敗しても締結は止めず、失敗を監査記録とマニフェストに残します。
  - 自動の取り直し: 締結済みの全部の契約について、最新のタイムスタンプから 9 年 11 か月か、その TSA の証明書が切れる 1 か月前の早い方で、定期処理が PDF と ZIP の両方の時刻証明を取り直します。PDF は前の版の後ろに DSS と新しい文書タイムスタンプを足した新しい版にし（前の版のバイト列はそのまま先頭に残ります）、ZIP は変えずに横に RFC 4998 の記録（`evidence-contract-<id>.zip.ers`）を置きます。締結時にタイムスタンプが取れなかった契約にも後から付けます。失敗や、120 日以内に期日が来るのに TSA が無効な契約は、管理画面のダッシュボードに出ます（[docs/OPERATIONS.md](docs/OPERATIONS.md) の 8 章）。
  - 開発時に、DigiCert の文書タイムスタンプ（締結時と取り直しの 2 つ）を入れた PDF を pyHanko で検証し、2 つとも有効と確かめました。**Acrobat での表示は未確認**です。**認定 TSA への実際の接続は未確認**です（接続先と認証は各事業者との契約で決まります）。
- **Bitcoin への記録（OpenTimestamps、任意・オプトイン）**:
  - 管理者が同意して有効にしたときだけ、締結の完了時に証拠パッケージ（ZIP）の SHA-256 を OpenTimestamps の公開の calendar（3 か所）に送り、Bitcoin のブロックチェーンに記録します。送るのはハッシュだけで、契約の情報は送りません。サーバーはウォレットも鍵も持ちません。
  - 完成した証明（標準の `.ots`）は ZIP の横に保管し、詳細画面からダウンロードできます。記録されたブロックは 2 つの explorer（mempool.space・Blockstream）から取り寄せたヘッダで照合し、確認のリンクを表示します。OpenTimestamps の道具（`ots verify`）や自分の Bitcoin のノードでも、Warin なしで確かめられます。
  - 詳しい説明（ブロックチェーンと OpenTimestamps の仕組み・確かめ方）: [docs/BITCOIN_TIMESTAMP.md](docs/BITCOIN_TIMESTAMP.md)
- **合意締結証明書・Evidence Package**: 全当事者完了後に、同梱日本語フォント（`BIZUDGothic-Regular.ttf` 全グリフ埋込）を用いた人向け PDF と機械可読 JCS JSON の「合意締結証明書」、および ZIP 形式の Evidence Package（`jp-contract-evidence-v5`）を作ります。監査記録はその契約の分だけを全文で入れ、同じ組織の他の契約の記録と組織全体の記録（設定の変更・ログインなど）は番号とハッシュだけに伏せます。運営者の署名による封印はなく、完全性の起点は完了通知の ZIP の SHA-256 と署名者の鍵の指紋です。
- **電子帳簿保存法考慮**: 取引日・取引金額・取引先の範囲/複合検索（AND/OR）、原本上書き・物理削除の禁止、訂正契約関連付け、CSV・ZIP 一括エクスポート。

---

## 3. Podman での起動方法（標準手順）

> Docker Compose や外部 DB・S3・Vault/OpenBao は標準構成に不要です。

### 3.1 コンテナイメージの取得（GHCR 配布版 / ソースビルド）

GitHub Container Registry (GHCR) から配布済みイメージを取得できます（ソースからローカルビルドすることも可能です）。

```bash
# 配布イメージを取得（バージョン指定推奨）
podman pull ghcr.io/ikenokazuki/warin:v0.9.2
# または最新安定版:
podman pull ghcr.io/ikenokazuki/warin:latest

# （任意）ソースからビルドする場合
podman build -t localhost/warin:local -f Containerfile .
```

### 3.2 データディレクトリと Podman secret の初期化

```bash
./scripts/podman-init-data.sh "$HOME/contract-data" "$HOME/contract-secrets"
```

### 3.3 コンテナ起動（非 root の 1 プロセス・read-only rootfs・capability なし）

```bash
podman run -d --name warin \
  -p 127.0.0.1:3000:3000 \
  --read-only \
  --cap-drop=ALL \
  --security-opt no-new-privileges \
  --pids-limit=128 \
  --memory=1g \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --secret contract-data-mwk,type=mount,target=/run/secrets/data-mwk,uid=10001,gid=10001,mode=0400 \
  -v "$HOME/contract-data:/data:Z" \
  -e EXPECTED_ORIGIN=https://contract.example.jp \
  -e RP_ID=contract.example.jp \
  ghcr.io/ikenokazuki/warin:v0.9.2
```

> **補足**: コンテナは UID/GID 10001 の 1 プロセスで動き、capability を持ちません。データディレクトリは `scripts/podman-init-data.sh` が UID 10001 の持ち物にします。ホスト側 Caddy 構成例は [deploy/Caddyfile.example](deploy/Caddyfile.example) を参照してください。

> **初期設定**: 起動後の画面で行う初期設定（組織と最初の管理者の登録）には、サーバーの起動ログに出る使い捨てのトークンが要ります（「setup token」の行。例: `podman logs warin`、Quadlet で動かしているときは `journalctl --user -u japanese-contract`）。トークンはメモリにだけあり、起動のたびに変わります。管理者のパスキーを登録する前に中断したとき（別のブラウザで開いた・時間切れなど）は、サイトを開くと初期設定の画面に案内されます。ログに出ているトークン（起動し直したときは新しいトークン）を入れると、パスキーの登録から再開できます。有効な管理者のパスキーがあるあいだの起動では出ません。管理者がパスキーをすべて失くしたときの手順は [docs/OPERATIONS.md](docs/OPERATIONS.md) の「管理者のパスキーを失くしたとき」にあります。

### 3.4 TSA のシークレット（Basic 認証・クライアント証明書を使うときだけ）

TSA の接続の秘密は、`DATA_MWK` と同じく Podman secret のファイルで渡します。アプリは `TSA_SECRETS_DIR`（既定は `/run/secrets`）の次のファイルを読みます。管理画面には「見つかったか」だけを出し、中身は出しません。

| ファイル名 | 中身 |
| :--- | :--- |
| `tsa-basic-auth` | 1 行で `ユーザー名:パスワード`（Basic 認証） |
| `tsa-client-cert` | クライアント証明書（PEM） |
| `tsa-client-key` | クライアント証明書の秘密鍵（PEM） |

```bash
podman secret create tsa-basic-auth ./tsa-basic-auth
# 3.3 の podman run に足す
  --secret tsa-basic-auth,type=mount,target=/run/secrets/tsa-basic-auth,uid=10001,gid=10001,mode=0400 \
```

クライアント証明書のときは `tsa-client-cert` と `tsa-client-key` を同じように作って渡します。認証を使う TSA の接続先は https の URL にしてください（http では保存できません）。設定の手順は [docs/OPERATIONS.md](docs/OPERATIONS.md) の 8 章にあります。

### 3.5 v0.9.1 からの更新

イメージを新しい版に入れ替えて起動し直すだけです（DB の変更はありません）。契約の詳細画面と監査ログの画面で、監査記録のイベントに日本語名が付きます。

### 3.6 v0.9.0 からの更新

イメージを新しい版に入れ替えて起動し直すだけです（DB の変更はありません）。管理画面の「メールの送信」の不具合と分かりにくさを直しました。前の版で中継先のポートを直しても元に戻るときは、保存されていません。ログインから 5 分以内に「保存」を押してください。

### 3.7 v0.8.0 からの更新

イメージを新しい版に入れ替えて起動し直します。起動時に DB へユーザーの招待と受取人の表が足され、今ある契約の担当者には、その契約を作った人が入ります（`011_users_and_viewers.sql`）。証拠パッケージの形式は変わりません。誰も招待しなければ、所有者 1 人でこれまでどおり使えます。

- 社員を招待するには、[docs/OPERATIONS.md](docs/OPERATIONS.md) の 11 章のとおり、管理画面の「ユーザー」でメールアドレス・表示名・役割を入れます。
- 担当者の役割の人には、自分が担当する契約だけが見えます。契約の画面の「担当を変える」で付け替えられます。
- 締結完了のお知らせは、契約を作った人ではなく、今の担当者に届きます。更新前からある契約は、作った人が担当者です。
- メニューの「TSA・バックアップ」は「管理」に変わりました。
- API で差し替えの契約を作るとき、元の契約が見つからないときのエラーは `CONTRACT_NOT_FOUND`（404）になりました（今までは `SUPERSEDED_CONTRACT_NOT_FOUND`）。

### 3.8 v0.7.2 からの更新

イメージを新しい版に入れ替えて起動し直します。起動時に DB へメールの送信の表が足されます（`010_mail_sending.sql`。機能は無効のままで、SMTP の通信も DNS の問い合わせも増えません）。証拠パッケージの形式は変わりません。

- Warin からメールを送るには、[docs/OPERATIONS.md](docs/OPERATIONS.md) の 10 章のとおり、管理画面の「メールの送信」で中継先と DKIM の鍵を設定し、DNS に値を入れ、テストに合格してから有効にします。
- 送信を有効にすると、発行者の画面に署名用のリンクを出さなくなります。リンクが要るときは「リンクを表示」を押します（監査記録に残り、前に出したリンクは使えなくなります）。
- API で招待を作るとき（`POST /api/v1/contracts/:id/invites`）、`deliveryChannel` は `link`・`in_person`・`email` だけを受け付けます。ほかの値は 400（`VALIDATION_ERROR`）になります。`email` を指定すると Warin がメールで送り、送信が無効なら 409（`MAIL_SENDING_DISABLED`）になります。

### 3.9 v0.7.1 からの更新

イメージを新しい版に入れ替えて起動し直すだけです（DB の変更はありません）。

- 署名者のダッシュボードと契約の詳細画面で、PDF を別のタブで開かず、画面の中で読めるようにしました。署名者は、締結前の文書もダッシュボードから読めます。保存は「PDF を保存」から行います。
- 押印配置エディタで置けるハンコは丸印だけになりました（手書きサイン・テキスト・日付入力・チェックボックスはそのままです）。前に置いた会社代表者印風・角印・日付印・役職印は、今までどおり表示・描画します。
- 確認メールの差出人は、gmail.com のアドレスに限り、`@` の前の点の有無が違っても招待のアドレスと同じとみなします。点の違う gmail.com の確認メールを含む証拠パッケージは、v0.7.1 以前の検証プログラムでは `invalid`（`EMAIL_CONFIRMATION_MAIL_INVALID: FROM_MISMATCH`）になります。v0.7.2 以降の検証プログラムで確かめてください。

### 3.10 v0.7.0 からの更新

イメージを新しい版に入れ替えて起動し直すだけです（DB の変更はありません）。v0.7.0 では、DKIM の鍵が DNS で複数の文字列に分けて載っているとき（2048 ビットの RSA の鍵はほぼこの形です）、確認メールの署名を確かめられませんでした。

### 3.11 v0.6.x からの更新

イメージを新しい版に入れ替えて起動し直します。起動時に DB へメールアドレスの確認の表が足されます（機能は無効のままで、受け口は起動せず、外への通信も増えません。受け口を設定しても、有効にするまで受け付けるのは管理画面のテスト用のアドレスだけです）。

- 証拠パッケージの形式が `jp-contract-evidence-v5`、署名意思が `contract-sign-intent-v4`、合意締結証明書の形式の版が 3 になりました（署名者ごとのメールアドレスの確認の状態）。v0.6.x で封印した証拠パッケージ（`jp-contract-evidence-v4`）は、これまでどおり検証できます（確認メールの項目は「対象外」）。更新の前に同意した署名者は、更新の後に締結した契約の v5 のパッケージでも署名意思が v3 のままで、確認メールの項目は「対象外」です。
- v0.7.0 からの証拠パッケージ（`jp-contract-evidence-v5`）は、v0.7.0 以降の検証プログラムで確かめてください。v0.6.x の検証プログラムでは `invalid`（`UNSUPPORTED_PROTOCOL_VERSION`）になります。
- 検証プログラム（CLI）は、証拠に確認メールがあるとき、既定でその DKIM の鍵の TXT レコードを DNS に問い合わせます。問い合わせないときは `--offline` を付けます（4 章）。
- メールアドレスの確認を使うときは、[docs/OPERATIONS.md](docs/OPERATIONS.md) の 9 章のとおり受け口を用意し、管理画面でテストしてから有効にします。

### 3.12 v0.5.x からの更新

イメージを新しい版に入れ替えて起動し直します。起動時に DB へ署名者のセッション・TSA の設定・独自の TSA で登録した証明書・文書タイムスタンプ・取り直しの表が足されます（v0.6.0 から v0.6.1 へは、イメージを入れ替えるだけで DB の変更はありません）。

- **コンテナのメモリを 1 GiB にしてください**（3.3 の `--memory=1g`、Quadlet なら `Memory=1g`）。検証画面に送られた ZIP を要求ごとに子プロセスで確かめるようになり、子は 640 MiB まで使います。Quadlet では `[Service]` に `OOMPolicy=continue` も足してください（[deploy/japanese-contract.container](deploy/japanese-contract.container) のとおり）。足さないと、カーネルの OOM killer が子を止めたときに、systemd がコンテナごと止めることがあります。
- **TSA は無効になります**。v0.5.x で DigiCert を有効にしていた場合も、管理画面の「タイムスタンプ（TSA）」で種類を選び、同意して有効にし直してください。有効にすると、v0.5.x で締結した契約の完成 PDF には文書タイムスタンプを、ZIP には `.ers` を、定期処理が期日を待たずに付けます（1 回の処理で 20 件まで。v0.5.x は ZIP の中の TSA のトークンの証明書の期限を記録していないので、トークンがある ZIP にも付けます）。
- TSA の手での再試行（`POST /api/v1/timestamps/:id/retry`）は無くなり、自動の取り直しに置き換わりました。
- `POST /api/v1/verify/package` は `multipart/form-data` だけを受けます（4 章）。v0.5.x の base64 の JSON（`packageZipBase64`・`otsProofBase64`）は 415（`UNSUPPORTED_MEDIA_TYPE`）になります。`GET /api/v1/audit/events` は、全件ではなく新しい順に 1 ページ（既定 200 件、`limit` は最大 1000）ずつ返します。続きは `beforeSequence` に前のページの最後の番号を入れて取り、応答の `hasMore` が続きの有無です。
- 証拠パッケージの形式が `jp-contract-evidence-v4` になりました（監査記録の伏せ字・文書タイムスタンプの欄）。v0.5.x で封印した証拠パッケージ（`jp-contract-evidence-v3`）は、v0.6.1 からの検証プログラムと検証画面では `indeterminate`（`OLDER_EVIDENCE_FORMAT`、確かめていない扱いで `invalid` にはしない）になり、バックアップの復元の確かめでも無効と数えません。v0.5.0 のタグの検証プログラムで確かめてください（v0.6.0 では `invalid`（`UNSUPPORTED_PROTOCOL_VERSION`）になり、復元の確かめも失敗していました）。
- Basic 認証・クライアント証明書で TSA につなぐときは、3.4 のシークレットを作って起動の設定に足します。

### 3.13 v0.4.x からの更新

イメージを新しい版に入れ替えて起動し直すだけです。起動時に DB から使わなくなった TOTP の表が消されます（v0.5.0 から管理者のログインはパスキーだけで、TOTP と復旧コードは廃止しました）。管理画面の「パスキーを追加」で、別の端末にもパスキーを作っておくことを勧めます。

### 3.14 v0.3.x からの更新

イメージを新しい版に入れ替えて起動し直すだけです。起動時に DB へ Bitcoin への記録の表が足されます（機能は無効のままで、外への通信は増えません）。

### 3.15 v0.2.x からの更新

v0.3.0 は DB と証拠パッケージの形式が変わり、旧版の DB は引き継げません（起動時に断ります）。進行中の契約を締結か取り消しで終え、旧版のデータディレクトリとイメージを残したうえで、新しいデータディレクトリで起動し直してください。signing-kek の secret は不要になります。手順は [docs/OPERATIONS.md](docs/OPERATIONS.md) を参照してください。旧版の証拠パッケージは旧版のタグの検証プログラムで検証します。

---

## 4. オフライン検証 CLI

```bash
# 完了通知に載っている ZIP の SHA-256 を渡す
bun run cli/verify.ts --package ./evidence-contract.zip --package-sha256 <完了通知の 64 桁>
# または、全署名者の鍵の指紋を運営者を通さずに受け取っている場合（複数指定可）
bun run cli/verify.ts --package ./evidence-contract.zip --signer-fingerprint <64 桁> --signer-fingerprint <64 桁>
# Bitcoin への記録の証明（.ots）も確かめる（--bitcoin-check を付けると mempool.space と Blockstream にブロックの番号を問い合わせて照合）
bun run cli/verify.ts --package ./evidence-contract.zip --package-sha256 <64 桁> --ots ./evidence-contract.zip.ots --bitcoin-check
# 取り直しの記録（.ers）と、取り直しでタイムスタンプを足した完成 PDF も確かめる
bun run cli/verify.ts --package ./evidence-contract.zip --package-sha256 <64 桁> --ers ./evidence-contract.zip.ers --pdf ./contract.pdf
# 運営者が種類「独自の TSA」で登録した証明書を、TSA の起点に足す（trust.json の形は下）
bun run cli/verify.ts --package ./evidence-contract.zip --package-sha256 <64 桁> --trust-bundle ./trust.json
# メールアドレスの確認の DKIM の鍵を DNS に問い合わせない
bun run cli/verify.ts --package ./evidence-contract.zip --package-sha256 <64 桁> --offline
```

DB に接続せず（ネットワークを使うのは、下の確認メールの鍵の問い合わせと、Bitcoin のブロックの照会を頼んだときだけです）、署名者ごとのパスキーと `ML-DSA-65` の署名・鍵の指紋・署名意思と確定 PDF の一致、最終 PDF の描き直しの一致、合意締結証明書、監査ハッシュチェーン、RFC 3161 TSA トークン（同梱の起点と TSA の証明書の条件は [docs/OPERATIONS.md](docs/OPERATIONS.md) の 8.3）と「認定」の判定（検証する側の一覧での判定と、締結時の判定。締結時の判定はマニフェストの記録なので、完了通知の ZIP の SHA-256 を渡して全体が `valid` のときだけ出し、食い違えば両方を出す）を検証し、`valid` / `invalid` / `indeterminate` を出力します。全体を `valid` にできるのは、完了通知の ZIP の SHA-256 が検証する ZIP と一致するか、全署名者の鍵の指紋を渡したときだけです。どちらも無ければ、中身の確認が全部通っても全体は `indeterminate` になります（項目ごとの結果は表示します）。違う SHA-256 を渡すと `invalid` です。値は SHA-256 の 64 文字で渡し、形式の違うものは受け付けません。画面の検証と `POST /api/v1/verify/package`（`packageSha256`・`trustedSignerKeyFingerprints`）でも同じように渡せます。終了コードは `invalid` のとき 1、`valid` と `indeterminate` のとき 0 です。引数の誤りや検証プログラム自身のエラーで判定できないときは、判定を出さずに 2 で止まります。

この検証プログラムには、ZIP を展開した大きさや中のファイルの数の上限がありません。画面の検証と `POST /api/v1/verify/package` は、展開すると合計 82 MiB を超えるか中のファイルが 10,000 を超える ZIP を展開せずに `indeterminate`（`ARCHIVE_TOO_LARGE`）とし、中のファイルが解析の上限（監査記録は 10,000 行・1 行 64 KiB、`stamps-config.json` は全部で 40 MiB・値の区切り 1,048,576 個、署名者ごとのほかのファイルは 8 KiB、PDF 以外のほかのファイルは 512 KiB、PDF と `stamps-config.json` を除いた合計は 4 MiB など。最も長い名前なら署名者 44〜50 人ほどの本物まで収まります）を超える ZIP も同じく `indeterminate` とし、取り直しの記録（`.ers`）は 512 KiB を超えればその項目だけ `indeterminate` とし、要求の大きさが 32 MiB を超えるものは受け付けません。また、同時に確かめるのは 1 件だけで、要求を受け取り終えたときにほかの検証を処理中なら 503（`VERIFY_BUSY`）で断ります（少し待ってから送り直してください）。そうした ZIP はこの検証プログラムで確かめてください。上限が無いので、出どころの分からない ZIP は、自分の機械のメモリを多く使うことがあります。

画面の検証と `POST /api/v1/verify/package` は、ZIP を要求ごとに使い捨ての子プロセスで確かめます。子のメモリが 640 MiB を超えるか 60 秒を超えると止めて `indeterminate`（`VERIFY_RESOURCE_LIMIT`）とし、この検証プログラムで確かめるよう案内します。子には環境変数を渡さず、子は DB もシークレットのファイルも自分では開きません。ただし OS では隔てていません（サーバーと同じ uid・同じマウントで動きます）。この検証プログラムと、バックアップの復元の確認は、子プロセスを使わずにその場で確かめます。3.3 の `--memory=1g` のコンテナで、署名者 20 人の大きい本物の ZIP は、子が 390 MiB ほど、コンテナ全体で 570 MiB ほどでした（測った値は [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) の「公開の検証 API への重い入力」）。

`POST /api/v1/verify/package` は `multipart/form-data` でファイルをそのまま受けます。ZIP はファイルの部分 `package`（必須）、`.ots` は `ots`、`.ers` は `evidenceRecord`、取り直した PDF は `pdf` に入れ、`packageSha256`・`trustedSignerKeyFingerprints`（指紋ごとに 1 つ）・`bitcoinLookup`（`true`）は文字の部分で渡します。base64 の JSON は 415（`UNSUPPORTED_MEDIA_TYPE`）で断ります。

`--ers` を付けると、取り直しの記録の最初のタイムスタンプがその ZIP の SHA-256 を包むこと、各タイムスタンプのチェーン、時刻の並び（前の時刻証明の証明書が切れる前に次が取られているか）を確かめます（`checks.evidenceRecord`）。`--pdf` を付けると、渡した PDF が ZIP の中の完成 PDF の後ろに文書タイムスタンプと検証の情報だけを足したものかを、足した部分を作り直して確かめます（`checks.pdfPrefix`）。どちらも `invalid` のときだけ全体を `invalid` にします。PDF の中の文書タイムスタンプの署名そのものは、この検証プログラムでは確かめません（pyHanko などの PDF の検証の道具で確かめます）。

TSA のトークン（ZIP の中と `.ers`）を確かめる起点は、同梱の証明書（DigiCert のルートと、総務省の一覧の全サービスの TSA の証明書を出す CA）と、`--trust-bundle` の JSON の `trustedTsaRootPem`（PEM の文字列 1 つ。改行は `\n` で書く）と `trustedTsaRootPems`（PEM の文字列の配列。運営者が証明書を入れ替えていて、前のものと今のものを両方受け取ったときなど）だけです。PEM の証明書として読めない項目があると、検証プログラムは判定せずに、その項目（`trustedTsaRootPems[1]` など）を示して終了コード 2 で止まります。中間証明書を URL から取りに行くことはしません。

```json
{ "trustedTsaRootPem": "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n" }
```

```json
{ "trustedTsaRootPems": ["-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----\n"] }
```

運営者が種類「独自の TSA」で同梱の起点につながらない TSA を使っていたときは、運営者が登録した証明書（ルートとは限らず、中間の証明書のこともあります）を受け取って、こうして渡します。渡さないと、トークンの証明書が渡された起点のどれにもつながらないので、ZIP の中のトークンは `TSA_CUSTOM_ROOT_NOT_GIVEN`、`.ers` は `TSA_CUSTOM_ROOT_NOT_GIVEN at <i>` の `indeterminate` になります。全体の判定には影響しませんが、タイムスタンプは確かめていないことになります（[docs/OPERATIONS.md](docs/OPERATIONS.md) の 8.3）。起点につながるのに途中の証明書が正しくない（署名や、トークンの時刻での期限）ときは、これまでどおり `TSA_CHAIN_INVALID`（`.ers` は `TOKEN_INVALID at <i>`）で `invalid` です。画面の検証と `POST /api/v1/verify/package` は、運営者がこれまでに登録した証明書を全部足します（TSA の種類を変えたり証明書を入れ替えたりした後も、前に付けたタイムスタンプを確かめられます）。

メールアドレスの確認を使った契約では、署名者ごとに確認メールの項目（`checks.emailConfirmations`）も出します。確認メールの SHA-256 が署名意思と合わない・保存した DKIM の鍵で検証できない・From が署名者のアドレスと違う・確認番号が鍵の指紋と合わないときは `invalid` で、全体も `invalid` になります。保存した鍵で検証できても、同じ鍵が今の DNS（`<セレクタ>._domainkey.<名義>` の TXT）にあるときだけ `valid` で、無いとき（提供元が鍵を入れ替えた後など）や問い合わせなかったときは `indeterminate` です（全体の判定には入りません。保存した鍵は、第三者の鍵の記録や、同じ鍵で署名された別のメールで確かめられます）。この検証プログラムが問い合わせるのはその TXT だけで、`--offline` を付けると問い合わせません。画面の検証と `POST /api/v1/verify/package` は、この機能が有効なサーバーだけ問い合わせます。「メールの確認なし」と「対象外」はそのまま出し、全体の判定には入りません。詳しくは [docs/evidence-format/SPEC.md](docs/evidence-format/SPEC.md) の 10 章にあります。

`--ots` を付けると、Bitcoin への記録の証明がその ZIP のものかを確かめます（`checks.bitcoinAnchor`）。別の ZIP の証明や壊れた証明、照合したブロックがどれも証明と合わないとき（`ALL_MISMATCH`）は全体を `invalid` にしますが、証明が無くても・照合できなくても全体の判定は変わりません。`--ots` だけならネットワークに接続しません。`--bitcoin-check`（既定の 2 つの explorer）か `--bitcoin-esplora <URL>`（自分で選んだ Esplora 形式の API、何度でも）を付けたときだけ、ブロックの番号を問い合わせてヘッダと照合します。

---

## 5. 既知の課題・未実装事項（Roadmap / Known Limitations）

現在把握しているものの、まだ実装・対応に着手できていない項目は以下のとおりです。

1. **PRF に対応しない環境では署名できない**
   - 署名には PRF 拡張が使えるパスキーが必要です。古い端末・ブラウザや一部のパスワード管理ソフトでは登録の段階で断ります。
2. **JavaScript を配る運営者は ML-DSA の鍵を抜き取れる**
   - `ML-DSA-65` の鍵は署名者のブラウザで作るため、改変した JavaScript を配れる運営者（またはサーバーを掌握した者）は鍵を抜き取れます。パスキーの署名は端末の中の鍵でしか作れないため、それだけでは同意を偽造できませんが、将来パスキーの署名方式が量子計算機で破られた場合は、抜き取った鍵と合わせて偽造できるおそれがあります。
3. **PDF リーダーでの表示と認定 TSA への接続は未確認・時刻証明は耐量子でない**
   - PDF に当事者の電子署名は埋め込みません（署名者の署名は証拠パッケージに入れ、検証プログラムと検証画面で確かめます）。TSA を有効にしたときに入る文書タイムスタンプは pyHanko で確かめましたが、Acrobat での表示は未確認です。
   - 認定 TSA への実際の接続は未確認です。総務省の一覧（2026-12-15）の証明書 131 枚は、同梱の起点で全部確かめられることを確認しています（[docs/OPERATIONS.md](docs/OPERATIONS.md) の 8.3）。サービスが新しい CA から証明書を出し始めると、その CA を同梱したリリースまでは確かめられません（8.4）。
   - 時刻証明（RFC 3161）の署名は耐量子ではありません。ML-DSA で署名する公開の TSA が無いため、対応を見送っています。ハッシュだけでできた時刻の証明としては、Bitcoin への記録（OpenTimestamps）があります。
4. **メールアドレスの確認で確かめられない相手方がいる・実物のメールでの確認はこれから**
   - Microsoft 365 のテナントの名義（`onmicrosoft.com`）と、点が 2 つ以上かハイフンのあるドメインの Google Workspace の名義は受け付けず、DKIM 署名を付けない提供元のアドレスも確認できません（「メールを送れない」で確認なしに進みます）。発行者が相手方のメールのドメインそのものを管理しているときは、発行者にもそのドメインの名義の署名を付けられます。
   - 各提供元の実物のメール・Cloudflare の Worker・Stalwart での受け取りは、まだ確かめていません（[ROADMAP.md](ROADMAP.md)）。
5. **メール配信連携（SMTP の中継先が要る）**
   - メールの送信は任意で、既定は無効です。送るには、管理者が SMTP で送れる中継先（Amazon SES・Resend などの送信専用のメールサービスか、自社のメールサーバー）を設定します。Warin は相手方のメールサーバーへ直接は配送せず、中継先は TLS で接続できるもの（587 番の STARTTLS か 465 番の TLS）に限ります。トランザクションメール用の HTTP の API には対応していません。
   - 中継先が受け付けたあとの不達（届かなかった・迷惑メールに入った）は検知しません。実物の中継先・受け取り側での確認はこれからです（[ROADMAP.md](ROADMAP.md)）。
   - 送信を有効にしていないサーバーでは、招待文・完了通知を画面からコピーするか `mailto:` リンクで、発行者が自分のメール・チャットから送ります。
6. **多ノード冗長化（HA）および外部 DB / オブジェクトストレージ対応**
   - 単一コンテナ・SQLite・ローカル暗号化 Blob 前提の構成であり、複数レプリカ構成はサポートしていません。

---

## 6. ブランチ設計と CI/CD（GitLab-flow）

本リポジトリは GitLab-flow をベースとしたブランチ戦略を採用しています。

| ブランチ名 | 説明 | マージ先 | 利用後削除 |
| :--- | :--- | :--- | :--- |
| **`production`** | リリース済みのソース格納・本番イメージ配布用（初期作成時は `main` から作成） | なし | しない |
| **`pre-production`** | リリース前の検証・ステージング環境デプロイ用（初期作成時は `main` から作成） | `production` | しない |
| **`main`** | 開発・デフォルトブランチ（PR 統合先） | `pre-production` | しない |
| **`feature/*`** | 機能改修・通常バグ修正時に `main` から分岐 | `main` | する（マージ後） |
| **`hotfix/*`** | 緊急修正時に `main` から分岐 | `main` | する（マージ後） |

### GitHub Actions CI/CD とサプライチェーン防御

- **CI ([.github/workflows/ci.yml](.github/workflows/ci.yml))**: `main` / `pre-production` / `production` への push・PR および週次スケジュールで実行されます。
  - **Takumi Guard (`flatt-security/setup-takumi-guard-npm@v1`)**: `https://npm.flatt.tech/` レジストリプロキシ経由で既知の悪性パッケージをブロックし、`--ignore-scripts` と併用してインストール時スクリプト実行を遮断します。
  - **`npm audit --audit-level=high`**: High / Critical 以上の既知脆弱性を検出した場合はビルドを停止します。
  - **ライセンス検査・型チェック・Web ビルド・全自動テスト・Containerfile ビルド検証**: `check:licenses`, `typecheck`, `build:web`, `bun test`, `Containerfile` ビルドを実行します。
  - **画面の通し試験**: ビルドしたコンテナを起動し、Playwright で初期設定から署名・締結・検証画面・管理画面までを実際のブラウザで操作します（試験のコンテナは名前の解決ができない状態で起動し、外へ通信しません）。
- **CD ([.github/workflows/cd.yml](.github/workflows/cd.yml))**: `pre-production` / `production` ブランチまたは SemVer タグ（`v*.*.*`）の push 時に `Takumi Guard` + `npm audit` ゲートを通過した上で `ghcr.io/ikenokazuki/warin` へコンテナイメージを自動公開し、タグ push 時は CycloneDX SBOM（[docs/sbom.cdx.json](docs/sbom.cdx.json)）添付の GitHub Release を作成します。

---

## 7. 法的要件への対応状況（概要）と制約（必読）

本 OSS が現時点で電子署名法・電子帳簿保存法・長期署名要件に対して**技術的に取り組んでいる範囲**と**未対応・導入側で補完が必要な範囲**の概要です。詳細な観点別の対照表は [docs/LEGAL_SCOPE.md](docs/LEGAL_SCOPE.md) を参照してください。

| 法令・規格領域 | 本 OSS の現在のアプローチ（実装済み） | 未実装・導入組織側での対応が必要な点 |
| :--- | :--- | :--- |
| **電子署名法 第2条・第3条** | ・署名者ごとのパスキー（WebAuthn）認証（TOTP による代替なし）＋ 毎回 1 回限りの JCS 署名意思紐付け<br>・本人の端末の鍵による署名: 確定 PDF・押印設定・全当事者の連絡先を含む署名意思に、パスキーと `ML-DSA-65`（パスキーの PRF からブラウザで作る鍵）の両方で署名し、生データを Evidence Package に保存してオフラインで検算<br>・運営者の鍵・電子証明書は使わない<br>・招待者確認根拠と本人申告名義の分離記録・当事者自身による押印操作 | ・**法的推定効の成立は保証しない**（本人確認実務を含め裁判所の個別判断に依存）<br>・WebAuthn は実名・代表権を単独証明しないため KYC / 運用規程の併用が必須<br>・公開鍵と本人の結び付けは運営側の登録記録による（完了通知の ZIP の SHA-256 か鍵の指紋を別の経路で控えて照合する運用が必要）<br>・運営者は配る JavaScript を改変して ML-DSA の鍵を抜き取れる |
| **電子帳簿保存法**<br>（電子取引データ保存） | ・取引年月日・金額・取引先の範囲／複合（AND/OR）検索<br>・確定原本の上書き/物理削除禁止（DB トリガー＆API）＋訂正契約の関連付け<br>・合意締結証明書・CSV/ZIP 出力・独立オフライン検証 CLI | ・認定 TSA（総務大臣の認定を受けた時刻認証業務）を接続先に設定できるが、実際の接続は未確認。「認定」の表示は総務省の一覧との一致という事実だけで、要件を満たすかの判断はしない<br>・認定 TSA を使うかどうかにかかわらず、要件を満たすかは導入組織が専門家と確かめる（**「訂正削除の防止に関する事務処理規程」** の整備・運用など）<br>・法定保存期間（7〜10 年等）のライフサイクル管理は組織運用責務 |
| **時刻証明・耐量子**<br>（RFC 3161 / FIPS 204） | ・オプトインの RFC 3161 時刻証明（接続先は認定 TSA・独自の TSA・DigiCert のどれか 1 つ、ハッシュのみ送信）<br>・完成 PDF の文書タイムスタンプと DSS、自動の取り直し（PDF は追記、ZIP は RFC 4998 の記録）<br>・署名者ごとの `ML-DSA-65` 署名<br>・最終 PDF は検証器が描き直して照合 | ・時刻証明の耐量子化は見送り（ML-DSA で署名する公開の TSA が無い）<br>・Acrobat での表示と認定 TSA への接続は未確認 |

### 重要な前提・制約
- **電子署名法第 3 条・電帳法について**: 本 OSS は要件配慮を目指して設計していますが、**法的な推定効の成立や税務上の適法性を単独で保証するものではありません**。導入前に弁護士・税理士等の専門家によるレビューを受けてください。
- **印影と電子署名の区別**: 印影（丸印・角印・代表者印風等）は PDF 上の視覚表現であり、実印・届出印の真正性や単独での電子署名効力を意味しません。
- **WebAuthn の限界**: WebAuthn 認証は認証器の所持・ユーザー検証を示すものであり、単独で自然人の実名や法人代表権を証明しません。招待時に登録される確認根拠と区別して記録されます。
- **同意の署名の限界**: Evidence Package の 2 つの署名は、登録された公開鍵で同意の内容に署名されたことを数学的に示しますが、その公開鍵が本人のものであることは運営側の登録記録に基づきます。サーバー管理者による差し替えへの備えとして、完了通知の ZIP の SHA-256 や署名者の鍵の指紋を当事者側で保存する運用を勧めます。これらで法的効力が保証されるわけではありません。
- **メールアドレスの確認の限界**: 確認メールの DKIM 署名が示すのは、そのメールがそのアドレスのドメインのメールの提供元を通って送られたことと、本文の確認番号でそのパスキーに結び付くことです。アドレスの持ち主が誰か（実名・権限）は示しません。発行者が相手方のメールのドメインを管理しているときは、発行者にも作れます。これで法的効力が保証されるわけではありません。
- **証拠としての考え方**: どの記録が何をどの強さで示すと本プロジェクトが考えているか、その限界と、併せて残しておくべき外の証拠を [docs/LEGAL_SCOPE.md](docs/LEGAL_SCOPE.md) の 2.4 にまとめています（法的な助言ではありません）。
- **TSA と時刻表記**: TSA を有効にしていないときは第三者時刻証明を行いません。署名者の証明書が総務省の一覧に無いタイムスタンプ（DigiCert など）は「認定でない TSA」と表示します。「総務大臣の認定を受けた時刻認証業務（サービス名）によるタイムスタンプ」の表示は、署名者の証明書が総務省の一覧と一致したという事実だけを示します。証明書上の時刻は「当事者が同意したサーバー記録時刻」と「TSA `genTime`」を明確に区別します。
- **鍵バックアップと単一ホスト管理者の限界**: `DATA_MWK` を紛失するとデータを復号できなくなります。サーバーは署名用の鍵を持ちません。詳細は [THREAT_MODEL.md](docs/THREAT_MODEL.md) を参照してください。

---

## 8. ドキュメント一覧（Documentation）

### 設計・運用・セキュリティ
- アーキテクチャ概要: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Evidence Package 仕様: [docs/evidence-format/SPEC.md](docs/evidence-format/SPEC.md)
- 脅威モデル（鍵管理・境界前提）: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- 運用手順（バックアップ・復元・署名者の鍵・管理者のパスキーを失くしたとき・v0.2.x からの更新・Bitcoin への記録・TSA と取り直し・メールアドレスの確認の受け口・メールの送信・ユーザー管理と受取人）: [docs/OPERATIONS.md](docs/OPERATIONS.md)
- Bitcoin への記録（OpenTimestamps）の説明書（ブロックチェーンに詳しくない方向け）: [docs/BITCOIN_TIMESTAMP.md](docs/BITCOIN_TIMESTAMP.md)
- 法的スコープと要件対照表: [docs/LEGAL_SCOPE.md](docs/LEGAL_SCOPE.md)
- 電子契約の締結等に関する説明書（導入組織が名前・設定を書き入れて、裁判所・取引先などに仕組みを説明するひな形）: [docs/CONTRACT_EXPLANATION_TEMPLATE.md](docs/CONTRACT_EXPLANATION_TEMPLATE.md)
- ロードマップ: [ROADMAP.md](ROADMAP.md)
- v0.1.0 時点の実装完了報告・技術評価（履歴。2 つの UID の分離・PAdES 署名・運営者の鍵は v0.3.0 で撤去）: [docs/IMPLEMENTATION_REPORT.md](docs/IMPLEMENTATION_REPORT.md) / [docs/IMPLEMENTATION_REVIEW.md](docs/IMPLEMENTATION_REVIEW.md)

### 設計判断記録 (ADR)
- [ADR-0001: Distroless 単一コンテナと 2 UID/GID プロセス分離](docs/decisions/ADR-0001-container-distroless-and-two-uid-isolation.md)（v0.3.0 で撤去・履歴）
- [ADR-0002: UDS SO_PEERCRED と Worker ハッシュチェーンジャーナル](docs/decisions/ADR-0002-uds-peercred-and-worker-journal.md)（v0.3.0 で撤去・履歴）
- [ADR-0003: PAdES-B-B 増分署名と複数署名設計](docs/decisions/ADR-0003-pdf-signing-pades-and-multi-signature.md)（v0.3.0 で撤去・履歴）
- [ADR-0004: フロントエンド構成とルーター選定](docs/decisions/ADR-0004-frontend-bundler-and-router.md)
- [ADR-0005: ML-DSA-65・JCS 正規化と外部 TSA 連携方針](docs/decisions/ADR-0005-pqc-canonicalization-and-freetsa.md)（v0.3.0 で撤去・履歴）

### ガバナンス・ライセンス・セキュリティ報告
- 本体ライセンス: [Apache License 2.0](LICENSE)（依存ライブラリ・SBOM: [NOTICE](NOTICE), [docs/sbom.cdx.json](docs/sbom.cdx.json)）
- 脆弱性報告・開発参加・規範: [SECURITY.md](SECURITY.md) / [CONTRIBUTING.md](CONTRIBUTING.md) / [GOVERNANCE.md](GOVERNANCE.md) / [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) / [ADOPTERS.md](ADOPTERS.md)
