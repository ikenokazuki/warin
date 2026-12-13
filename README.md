# Warin（割印）— Japanese Self-Hosted Electronic Contract Infrastructure

企業が契約データ、印影、暗号鍵、署名証跡、運用方法を自ら所有・運用できる、日本向けのオープンソース（Apache License 2.0）自己ホスト型電子契約インフラです。

> **English Overview**: **Warin（割印）** is an Apache-2.0, self-hosted, single-container electronic contract infrastructure tailored for Japanese business practices. It combines WebAuthn passkeys, counterparty interactive self-stamping, PAdES-B-B (`ETSI.CAdES.detached`) PDF signatures (with incremental visual stamp updates), post-quantum `ML-DSA-65` Evidence Manifest signatures, two-UID process/key isolation (`Application Process` vs `Signer Worker`), opt-in DigiCert RFC 3161 TSA commitments, Electronic Bookkeeping Act search/export helpers, and an independent offline Verifier CLI — with zero mandatory external SaaS/DB/cloud dependencies.

---

## 1. この OSS が解決する課題

- 契約書・監査証跡・署名鍵を外部 SaaS へ預けず、自社サーバー／ローカル環境で保全・検証できること。
- 将来の量子計算機による公開鍵暗号への脅威（HNDL 等）に備え、従来 PDF 署名（`PAdES-B-B`）を維持したまま独立レイヤーで `ML-DSA-65`（NIST FIPS 204）証跡署名を付与し、暗号アジリティを確保すること。
- 外部サービスを停止・解約しても、エクスポート済みの Evidence Package と独立オフライン Verifier CLI だけで契約証跡を検証できること。

---

## 2. 主な機能とアーキテクチャ

- **CloudSign 型 4 ステップ進行管理 & 当事者主導の押印体験**:
  - 送信者は押印エディタ上で **押印枠の位置と種別のみ** を指定して確定します。
  - 各署名者（自社・相手方）は署名画面（`/sign/:token`）上で自分の押印枠の文字・日付等をリアルタイムに編集し、実際に **自分で押印操作** を行ってから、署名する内容（文書の SHA-256・押印設定・全当事者の連絡先）を画面で確かめ、パスキー（WebAuthn）で同意します。
  - 署名実行時に第 1 署名者の印影を PDF へ描画して `Signature1` を付与し、第 2 署名者以降は既存署名の `ByteRange` を破壊しない **PDF Incremental Update**（`/SMask` 透過マスク付き `/Subtype /Stamp` 注釈）で印影を追記してから後続署名を付与します。
- **パスキーだけの署名・取引先アカウントレス署名**: 取引先はアカウント登録不要で招待 URL からパスキー登録／署名意思確認に参加します。署名の本人確認はパスキー（WebAuthn、User Verification 必須）だけで、TOTP などの代わりの手段はありません。
  - **連絡先の必須化**: 発行者と全署名者のメールアドレスは必須、チャットの連絡先（サービス名と ID）は任意です。どちらも署名意思（intent）に入り、パスキーの署名の対象になります。
  - **パスキーの使い回し**: 同じテナントの同じメールアドレスの署名者は、別の契約でも登録済みのパスキーで署名できます。登録できるパスキーはメールアドレスごとに 1 つで、端末を変えるときは発行者（owner / admin）が再設定します（監査イベント `SIGNER_PASSKEYS_RESET`）。
- **パスキーによる同意の証拠**: 署名意思の JCS 正規化の SHA-256 をそのまま WebAuthn のチャレンジにし、確定前の PDF の SHA-256・押印設定の SHA-256・全当事者の連絡先に対するパスキーの署名の生データ（`clientDataJSON`・`authenticatorData`・署名・COSE 公開鍵）を Evidence Package に入れます。オフライン Verifier CLI はサーバーなしでこの署名を検算します。
- **連絡文のコピー**: メール送信機能（SMTP）は持ちません。招待文と完了通知（Evidence Package ZIP の SHA-256 と署名者のパスキーの指紋を全桁で記載、時刻は日本時間、ZIP は添付しない）を画面からコピーし、発行者が自分のメール・チャットで送ります。
- **単一コンテナ内の 2 UID/GID プロセス分離**:
  - `Application Process` (`UID/GID 10001`): Bun + Hono + React SPA、WebAuthn・管理者ログインの TOTP、SQLite (`/data/db`)、暗号化 Blob (`/data/blobs`, `DATA_MWK` 専用)、監査チェーン生成。PAdES / ML-DSA 秘密鍵・`SIGNING_KEK` への読み取り権限なし。
  - `Signer Worker` (`UID/GID 10002`): PAdES-B-B 署名、ML-DSA-65 署名、Stage Attestation 署名、Worker 専用 `fsync` ハッシュチェーンジャーナル。SQLite・Web API・`DATA_MWK` へのアクセス権限なし。
  - `UDS (SO_PEERCRED)` + `shutdown-pipe`: PID 1 `launcher`（C 製）が両プロセスの権限降格と `SO_PEERCRED` による接続元検証を実施。
- **第三者 RFC 3161 TSA 連携（DigiCert / オプトイン制）**:
  - 従来の FreeTSA（サーバー不安定・HTTP 500 発生のため廃止）に代わり、管理者の明示同意時のみ **DigiCert Timestamp Authority** (`http://timestamp.digicert.com`) へ salt 付きハッシュコミットメントのみを送信します（PDF 本文や個人情報は外部送信しません）。
  - 取得失敗・検証失敗時は契約締結をブロックせず失敗レコード（`failed` / `verification_failed` + エラーコード）を保持し、合意締結証明書および詳細画面から再試行できます。
- **段階的証跡・合意締結証明書**: 主要段階イベントごとに `Stage Attestation` を `ML-DSA-65` で署名し、全当事者完了後に同梱日本語フォント（`BIZUDGothic-Regular.ttf` 全グリフ埋込）を用いた人向け PDF と機械可読 JCS JSON の「合意締結証明書」、および ZIP 形式の Evidence Package を生成。
- **電子帳簿保存法考慮**: 取引日・取引金額・取引先の範囲/複合検索（AND/OR）、原本上書き・物理削除の禁止、訂正契約関連付け、CSV・ZIP 一括エクスポート。

---

## 3. Podman での起動方法（標準手順）

> Docker Compose や外部 DB・S3・Vault/OpenBao は標準構成に不要です。

### 3.1 コンテナイメージの取得（GHCR 配布版 / ソースビルド）

GitHub Container Registry (GHCR) から配布済みイメージを取得できます（ソースからローカルビルドすることも可能です）。

```bash
# 配布イメージを取得（バージョン指定推奨）
podman pull ghcr.io/ikenokazuki/warin:v0.2.1
# または最新安定版:
podman pull ghcr.io/ikenokazuki/warin:latest

# （任意）ソースからビルドする場合
podman build -t localhost/warin:local -f Containerfile .
```

### 3.2 データディレクトリと Podman secret の初期化

```bash
./scripts/podman-init-data.sh "$HOME/contract-data" "$HOME/contract-secrets"
```

### 3.3 コンテナ起動（non-root 2 UID 分離・read-only rootfs・capability 最小化）

```bash
podman run -d --name warin \
  -p 127.0.0.1:3000:3000 \
  --read-only \
  --cap-drop=ALL \
  --cap-add=SETUID \
  --cap-add=SETGID \
  --security-opt no-new-privileges \
  --pids-limit=128 \
  --memory=512m \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --tmpfs /run/ipc:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
  --secret contract-data-mwk,type=mount,target=/run/secrets/data-mwk,uid=10001,gid=10001,mode=0400 \
  --secret contract-signing-kek,type=mount,target=/run/secrets/signing-kek,uid=10002,gid=10002,mode=0400 \
  -v "$HOME/contract-data:/data:Z" \
  -e EXPECTED_ORIGIN=https://contract.example.jp \
  -e RP_ID=contract.example.jp \
  ghcr.io/ikenokazuki/warin:v0.2.1
```

> **補足**: `SETUID` / `SETGID` は PID 1 `launcher` が `Application Process (10001)` と `Signer Worker (10002)` へ権限降格するためだけに使用し、両子プロセスは `PR_SET_NO_NEW_PRIVS=1` と `capset(0)` により全 capability を剥奪して動作します。ホスト側 Caddy 構成例は [deploy/Caddyfile.example](deploy/Caddyfile.example) を参照してください。

---

## 4. オフライン検証 CLI

```bash
bun run cli/verify.ts --package ./evidence-contract.zip --trust-bundle ./trust-bundle.json
# 署名者のパスキーの指紋（COSE 公開鍵の SHA-256）を別の経路で受け取っている場合は照合できます（複数指定可）
bun run cli/verify.ts --package ./evidence-contract.zip --trust-bundle ./trust-bundle.json --signer-fingerprint <sha256-hex>
```

DB やネットワークに接続せず、文書ハッシュ・PAdES 署名・Stage Attestation・合意締結証明書・ML-DSA-65 署名・監査ハッシュチェーン・RFC 3161 TSA トークン（`DigiCert Trusted Root G4` 同梱）・署名者ごとのパスキーによる同意の署名を検証し、`valid` / `invalid` / `indeterminate` を出力します。パスキーの署名が数学的に正しくても、公開鍵と本人の結び付けは運営側の登録記録によるため、指紋を `--signer-fingerprint` か Trust Bundle の `trustedSignerCredentialFingerprints` で渡して照合しない限り、同意の項目は `indeterminate`（未確認の項目）として表示されます。指紋は SHA-256 の 64 文字（完了通知・合意締結証明書に全桁を記載）で渡し、形式の違うものは受け付けません。画面の検証と `POST /api/v1/verify/package`（`trustedSignerCredentialFingerprints`）でも同じように渡せます。

---

## 5. 既知の課題・未実装事項（Roadmap / Known Limitations）

現在把握しているものの、まだ実装・対応に着手できていない項目は以下のとおりです。

1. **PAdES 長期署名レベル（B-T / B-LT / B-LTA）および保全更新キュー**
   - 現行実装は **PAdES-B-B (`ETSI.CAdES.detached`)** のみに対応しています。
   - CMS unsigned attribute への署名タイムスタンプ埋込（`PAdES-B-T`）、PDF DSS（Document Security Store）への証明書チェーン・OCSP/CRL 失効情報埋込（`PAdES-B-LT`）、`ETSI.RFC3161` 文書タイムスタンプの連続追加と定期保全キュー（`PAdES-B-LTA`）は未実装です。
   - ※ 現時点の RFC 3161 タイムスタンプ（DigiCert）は Evidence Package 内の salted Core Commitment に対する外部証跡として機能しており、PDF 構造自体は PAdES-B-T/LT/LTA ではありません。
2. **日本の総務大臣認定時刻認証業務（認定 TSA）との連携**
   - 現行の DigiCert TSA は国際的な一般 RFC 3161 プロバイダであり、日本の総務大臣認定タイムスタンプではありません。認定 TSA の選択・契約資格情報連携・認定状態メタデータ管理は未実装です。
3. **Adobe AATL / 公的認証局発行の PDF 署名証明書・外部 HSM / KMS**
   - 現行の PAdES 署名鍵は組織ローカル生成 CA 証明書を使用しているため、Adobe Acrobat Reader 等で自動的に「信頼済み署名」として表示されません（ローカル CA 証明書のインポートまたはオフライン Verifier CLI での検証が必要です）。AATL 証明書や外部 HSM / KMS 連携は未実装です。
4. **メール配信連携（SMTP / トランザクションメール API）**
   - 自動メール送信機能はありません。招待文・完了通知を画面からコピーするか `mailto:` リンクで、発行者が自分のメール・チャットから送ります。
5. **Acrobat Reader 等を含む体系的 PDF 相互運用テストマトリクス**
   - `pdfsig`（Poppler）・PDF.js・独自 Verifier CLI での自動検証は実施済みですが、Adobe Acrobat Reader 各バージョンを含む公式の相互運用検証レポート・フィクスチャ整備は今後の課題です。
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
- **CD ([.github/workflows/cd.yml](.github/workflows/cd.yml))**: `pre-production` / `production` ブランチまたは SemVer タグ（`v*.*.*`）の push 時に `Takumi Guard` + `npm audit` ゲートを通過した上で `ghcr.io/ikenokazuki/warin` へコンテナイメージを自動公開し、タグ push 時は CycloneDX SBOM（[docs/sbom.cdx.json](docs/sbom.cdx.json)）添付の GitHub Release を作成します。

---

## 7. 法的要件への対応状況（概要）と制約（必読）

本 OSS が現時点で電子署名法・電子帳簿保存法・長期署名要件に対して**技術的に取り組んでいる範囲**と**未対応・導入側で補完が必要な範囲**の概要です。詳細な観点別の対照表は [docs/LEGAL_SCOPE.md](docs/LEGAL_SCOPE.md) を参照してください。

| 法令・規格領域 | 本 OSS の現在のアプローチ（実装済み） | 未実装・導入組織側での対応が必要な点 |
| :--- | :--- | :--- |
| **電子署名法 第3条**<br>（立会人型 Q&A 考慮） | ・署名者ごとのパスキー（WebAuthn）認証（TOTP による代替なし）＋ 毎回 1 回限りの JCS 署名意思紐付け<br>・確定前の PDF・押印設定・全当事者の連絡先に対するパスキーの署名の生データを Evidence Package に保存し、オフラインで検算<br>・招待者確認根拠と本人申告名義の分離記録・当事者自身による押印操作<br>・2 UID 分離（`10001` vs `10002`）＋ `SIGNING_KEK` 隔離 ＋ `WorkerJournal` / `Stage Attestation` / `PAdES-B-B` / `ML-DSA-65` | ・**法的推定効の成立は保証しない**（本人確認実務を含め裁判所の個別判断に依存）<br>・外部 AATL / 認定 CA 証明書や外部 HSM 連携は未実装（ローカル生成 CA のみ）<br>・WebAuthn は実名・代表権を単独証明しないため KYC / 運用規程の併用が必須<br>・パスキーの公開鍵と本人の結び付けは運営側の登録記録による（指紋を別の経路で控えて照合する運用が必要） |
| **電子帳簿保存法**<br>（電子取引データ保存） | ・取引年月日・金額・取引先の範囲／複合（AND/OR）検索<br>・確定原本の上書き/物理削除禁止（DB トリガー＆API）＋訂正契約の関連付け<br>・合意締結証明書・CSV/ZIP 出力・独立オフライン検証 CLI | ・**総務大臣認定タイムスタンプ付与が未実装**（現 DigiCert TSA は国際一般 RFC 3161 TSA）<br>・そのため現状は導入組織側で **「訂正削除の防止に関する事務処理規程」** の整備・運用と組み合わせる必要あり<br>・法定保存期間（7〜10 年等）のライフサイクル管理は組織運用責務 |
| **長期検証・時刻証明**<br>（ETSI PAdES / RFC 3161） | ・`PAdES-B-B` 複数署名（Incremental Update で視覚印影・後続署名を保持）<br>・オプトインの DigiCert RFC 3161 補助時刻証明（ハッシュのみ送信）<br>・独立レイヤー `ML-DSA-65` 証跡 | ・`PAdES-B-T` / `B-LT`（DSS + OCSP/CRL 埋込） / `B-LTA`（文書タイムスタンプ連続更新）は未実装<br>・独自の認定 TSA 証明書／資格情報登録 UI は未実装 |

### 重要な前提・制約
- **電子署名法第 3 条・電帳法について**: 本 OSS は要件配慮を目指して設計していますが、**法的な推定効の成立や税務上の適法性を単独で保証するものではありません**。導入前に弁護士・税理士等の専門家によるレビューを受けてください。
- **印影と電子署名の区別**: 印影（丸印・角印・代表者印風等）は PDF 上の視覚表現であり、実印・届出印の真正性や単独での電子署名効力を意味しません。
- **WebAuthn の限界**: WebAuthn 認証は認証器の所持・ユーザー検証を示すものであり、単独で自然人の実名や法人代表権を証明しません。招待時に登録される確認根拠と区別して記録されます。
- **パスキーによる同意の証拠の限界**: Evidence Package のパスキーの署名は、登録された公開鍵で同意の内容に署名されたことを数学的に示しますが、その公開鍵が本人のものであることは運営側の登録記録に基づきます。サーバー管理者による差し替えへの備えとして、完了通知の ZIP の SHA-256 や署名者のパスキーの指紋を当事者側で保存する運用を勧めます。これらで法的効力が保証されるわけではありません。
- **DigiCert TSA と時刻表記**: TSA 未有効時は第三者時刻証明を行いません。DigiCert TSA（利用同意時のみ有効）は補助的な国際 RFC 3161 TSA であり、**日本の総務大臣認定タイムスタンプではありません**。証明書上の時刻は「サーバー記録時刻」「署名処理時刻」「TSA `genTime`」を明確に区別します。
- **鍵バックアップと単一ホスト管理者の限界**: `DATA_MWK` / `SIGNING_KEK` を紛失するとデータ復号・署名継続が不可能になります。詳細は [THREAT_MODEL.md](docs/THREAT_MODEL.md) を参照してください。

---

## 8. ドキュメント一覧（Documentation）

### 設計・運用・セキュリティ
- アーキテクチャ概要: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Evidence Package 仕様: [docs/evidence-format/SPEC.md](docs/evidence-format/SPEC.md)
- 脅威モデル（鍵管理・境界前提）: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- 運用手順（バックアップ・復元・鍵ローテーション）: [docs/OPERATIONS.md](docs/OPERATIONS.md)
- 法的スコープと要件対照表: [docs/LEGAL_SCOPE.md](docs/LEGAL_SCOPE.md)
- 電子契約の締結等に関する説明書（導入組織が名前・設定を書き入れて、裁判所・取引先などに仕組みを説明するひな形）: [docs/CONTRACT_EXPLANATION_TEMPLATE.md](docs/CONTRACT_EXPLANATION_TEMPLATE.md)
- ロードマップ: [ROADMAP.md](ROADMAP.md)
- 実装完了報告・技術評価: [docs/IMPLEMENTATION_REPORT.md](docs/IMPLEMENTATION_REPORT.md) / [docs/IMPLEMENTATION_REVIEW.md](docs/IMPLEMENTATION_REVIEW.md)

### 設計判断記録 (ADR)
- [ADR-0001: Distroless 単一コンテナと 2 UID/GID プロセス分離](docs/decisions/ADR-0001-container-distroless-and-two-uid-isolation.md)
- [ADR-0002: UDS SO_PEERCRED と Worker ハッシュチェーンジャーナル](docs/decisions/ADR-0002-uds-peercred-and-worker-journal.md)
- [ADR-0003: PAdES-B-B 増分署名と複数署名設計](docs/decisions/ADR-0003-pdf-signing-pades-and-multi-signature.md)
- [ADR-0004: フロントエンド構成とルーター選定](docs/decisions/ADR-0004-frontend-bundler-and-router.md)
- [ADR-0005: ML-DSA-65・JCS 正規化と外部 TSA 連携方針](docs/decisions/ADR-0005-pqc-canonicalization-and-freetsa.md)

### ガバナンス・ライセンス・セキュリティ報告
- 本体ライセンス: [Apache License 2.0](LICENSE)（依存ライブラリ・SBOM: [NOTICE](NOTICE), [docs/sbom.cdx.json](docs/sbom.cdx.json)）
- 脆弱性報告・開発参加・規範: [SECURITY.md](SECURITY.md) / [CONTRIBUTING.md](CONTRIBUTING.md) / [GOVERNANCE.md](GOVERNANCE.md) / [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) / [ADOPTERS.md](ADOPTERS.md)
