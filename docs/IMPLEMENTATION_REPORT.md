# 実装完了報告書 (IMPLEMENTATION_REPORT)

> v0.1.0 時点（2026-12-12）の記録。ここに書いた 2 つの UID の分離（Signer Worker・UDS・C の起動プログラム・`SIGNING_KEK`）、PAdES 署名とローカル CA、運営者の `ML-DSA-65` の鍵（段階の証明・マニフェストの封印）、署名者の TOTP は、v0.2.0〜v0.3.0 で撤去した。管理者のログインの TOTP と復旧コードは v0.5.0 で撤去した（ログインはパスキーだけ）。今のサーバーは非 root の 1 プロセス（UID 10001、capability なし）で動き、署名用の鍵も電子証明書も持たない。現在の仕組みは [ARCHITECTURE.md](ARCHITECTURE.md)、変更の経緯と理由は [ROADMAP.md](../ROADMAP.md)。以下は履歴として残す。

- 基準日: 2026-12-12
- 対象仕様: Warin 基本設計仕様（自己ホスト型電子契約インフラ要件）
- 対象リポジトリ: `warin`

---

## 1. 実装できた機能

1. **単一 Distroless コンテナ・2 UID/GID 分離と鍵階層**:
   - `Containerfile`: 3ステージビルド（`rust:1.99.1-bookworm` + `oven/bun:1-slim@sha256:4c3ac64f...` + `gcr.io/distroless/cc-debian13@sha256:6b56bab0...`、サイズ **285 MB**、シェル非同梱）。
   - `native/launcher.c`: UID `10001:10001` (Application Process) と UID `10002:10002` (Signer Worker) へ `setgroups(0, NULL)` → `setgid` → `setuid` → `PR_SET_NO_NEW_PRIVS=1` → `capset(0)` で起動。
   - `native/uds_peercred.c`: `SO_PEERCRED` により接続元が `UID 10001` であることをカーネルレベルで強制。
   - `src/signer/`: SQLite 依存ゼロ、`SIGNING_KEK` 専用鍵ストア、fsync ハッシュチェーン型 `WorkerJournal`、限定 UDS プロトコル（任意パス署名・秘密鍵エクスポート不可）。
   - `src/storage/encrypted-blob-store.ts`: `DATA_MWK` による DEK ラップ + AES-256-GCM ファイル暗号化（AAD・パストラバーサル防御）。

2. **データベース・監査ハッシュチェーン・契約ワークフロー**:
   - `src/db/migrations/001_initial_v7.sql`: v7 全テーブル、`audit_events` 更新/削除禁止トリガー、電帳法検索インデックス、`freetsa` 既定候補（初期無効）。
   - `src/contracts/state-machine.ts` & `workflow.ts`: 厳密状態遷移、一回限り署名意思チャレンジ（JCS 正規化）、二重署名防止冪等性、確定後の原本編集拒否、訂正契約関連付け、電帳法範囲/複合検索・CSV/ZIP 一括出力。

3. **認証・日本式ハンコ・PAdES-B-B 複数署名**:
   - `src/auth/`: セッション管理（ローテーション・アイドル/絶対期限・高リスク操作再認証）、WebAuthn (`@simplewebauthn/server`, `userVerification: "required"`)、RFC 6238 TOTP（管理者ログイン用）＋1回限り復旧コード、256bit 招待トークン。
   - `src/pdf/`: 6種印影 SVG 生成、`sanitizeSvg` 厳格ホワイトリスト、Rotation 0/90/180/270・CropBox・zoom 対応座標変換、`pdf-lib` (`useObjectStreams: false`) 準備保存＋`pkijs` PAdES-B-B (`ETSI.CAdES.detached` + `id-aa-signingCertificateV2`) ＋ Incremental Update 複数署名＋オフライン検証。

4. **段階的証跡・合意締結証明書・PQC Evidence Package・独立 Verifier**:
   - `src/evidence/stage-attestation.ts`: 段階イベント単位の CBOR + `ML-DSA-65` 署名。
   - `src/evidence/completion-certificate.ts`: 人向け PDF + 機械可読 RFC 8785 JCS JSON 生成（循環参照回避・時刻3種分離・非上書き再発行履歴）。
   - `src/evidence/package.ts`, `verifier.ts`, `cli/verify.ts`: RFC 8949 Deterministic CBOR Manifest + `ML-DSA-65` + 外部 Trust Bundle 照合による 3値判定（`valid` / `invalid` / `indeterminate`）。
   - `src/evidence/tsa.ts`: 管理者明示同意ゲート付きの非同期 FreeTSA RFC 3161 クライアント（2016/2026 証明書ピン留め同梱）＋完全オフライン検証。

5. **Web API・React SPA・バックアップ復元**:
   - `src/api/`: Hono 5 全 `/api/v1/*` エンドポイント、セキュリティヘッダー、CSP、Origin + CSRF トークン検証、Rate Limit、API 404 非フォールバック境界。
   - `web/`: React 19 + React Router 8.5.4 Data Mode 全 14 画面（外部 CDN ゼロ、`Bun.build` でビルド）、CloudSign 型ドラッグ＆ドロップ押印エディタ (`PdfStampEditor.tsx`)。
   - `src/backup/backup-service.ts`: `VACUUM INTO` オンラインスナップショット + Blob 一括 ZIP バックアップ、復元時ハッシュ・SQLite・監査チェーン・Evidence Package 再検証。

---

## 2. テストした機能と実測結果

| テスト種別 | 実行コマンド | 実測結果 |
|---|---|---|
| **TypeScript 型チェック** | `bun run typecheck` (`tsc --noEmit`) | PASS (エラー 0) |
| **フロントエンドビルド** | `bun run build:web` | PASS (`dist/public/assets/app.js` 1.1 MB + `pdf.worker.min.mjs` 1.3 MB + `app.css` + `index.html`) |
| **依存ライセンス監査 & SBOM** | `bun run check:licenses` / `bun run sbom` | PASS (106 パッケージすべて Apache-2.0 互換、CycloneDX 1.5 67 コンポーネント生成) |
| **単体・統合テスト (`tests/`)** | `bun run test` | PASS (9 ファイル 17/17 テスト, 217 expects) |
| **Step 0 PoC テスト (`poc/`)** | `bun run test:poc` | PASS (6 ファイル 20/20 テスト, 94 expects) |
| **独立ツール検証** | `pdfsig 25.10.0`, `openssl 3.6.2` | PASS (`pdfsig`: 2署名とも `Signature is Valid.`, `openssl cms -verify -binary`: `EXIT=0`, `openssl pkeyutl` ML-DSA-65 双方向検証成功, `openssl ts -verify`: `Verification: OK`) |
| **実機 rootless Podman スモークテスト** | `./scripts/podman-smoke-test.sh` | PASS (`localhost/japanese-contract:local` 285 MB、`--read-only` / `--cap-drop=ALL --cap-add=SETUID --cap-add=SETGID` / `--security-opt no-new-privileges` / secret 2本分離 / `podman unshare chown` 済み `/data` で初期化→WebAuthn署名→PAdES/ML-DSA→CLI検証 `valid`→バックアップ復元 `valid`→**コンテナ削除・再作成後のデータ永続性**まで実測確認) |
| **2 UID / `SO_PEERCRED` 隔離検証 (PoC-6)** | `poc/poc6-container-isolation/run-podman-poc.sh` | PASS (App `10001` / Worker `10002` の `NoNewPrivs=1`・`CapEff=0`・相互 `EACCES`・UID `10003` の UDS 接続 `SO_PEERCRED` 拒否・Worker クラッシュ再起動後冪等性確認) |

---

## 3. 実ブラウザ / 独立ビューア確認・未検証事項（正直な報告）

1. **FreeTSA ライブトークン発行（未検証）**:
   - 2026-12-12 09:47Z 時点で `https://freetsa.org/tsr` が FreeTSA 公式手順 (`openssl ts -query -no_nonce -sha512 -cert`) を含むリクエストに対し外部サーバー側 `HTTP/2 500` を返却したため、実 FreeTSA サーバーからのライブトークン発行は未検証。現行証明書（2016 Root CA / 2026 TSA cert）の取得・ピン留めと、OpenSSL `ts -reply` トークンを用いたオフライン検証・HTTP 500 時の非ブロッキング失敗記録は検証済み。
2. **実ブラウザ / ホスト Caddy + Let's Encrypt staging（未検証）**:
   - サンドボックス内に `caddy` およびヘッドレスブラウザ（Playwright E2E）環境がないため、実ブラウザ UI 操作および Caddy ACME staging 証明書自動取得は未検証（HTTP API・WebAuthn サーバー検証はソフトウェア仮想認証器で検証済み）。
3. **Adobe Acrobat Reader 実機表示（未検証）**:
   - Linux 環境上の Poppler `pdfsig 25.10.0` および `OpenSSL 3.6.2` で検証済み。Windows/macOS 版 Adobe Acrobat Reader での表示確認は未実施（自己署名/ローカルCAのため信頼警告が出る前提）。
4. **日本語 TTF フォントの PDF 埋め込み描画（未検証・任意配置設計）**:
   - 再配布可能日本語フォント（IPAex / Noto Sans JP 等）のコンテナ同梱前であるため、フォント未配置時は WinAnsi 非対応文字のクラッシュを防ぐ安全フォールバックで動作する。`JP_FONT_PATH` または `assets/fonts/` への配置経路（`@pdf-lib/fontkit`）は実装済み。

---

## 4. 第3条・電帳法に関して法務レビューが必要な論点

- 電子署名法第3条推定効に関する利用規約・同意文言・本人性確認根拠の運用手順書（[docs/LEGAL_SCOPE.md](LEGAL_SCOPE.md)）。
- 取引先アカウントレス署名時の個人情報取り扱いと保持・廃棄ポリシー。
- 電子帳簿保存法「電子取引」保存区分に応じた事務処理規程（[docs/OPERATIONS.md](OPERATIONS.md)）の妥当性。

---

## 5. 外部サービスなしで動作する範囲 と 6. TSA・CA・HSM なしでは得られない保証

- **外部サービスなしで動作する範囲**: 契約作成、押印配置、WebAuthn/TOTP 認証、PAdES-B-B 署名、Stage Attestation、合意締結証明書生成、ML-DSA-65 Evidence Package 封印、独立 CLI オフライン検証、電帳法検索・CSV/ZIP 出力、オンラインバックアップ・復元。
- **外部 TSA / 認定 CA / HSM なしで得られない保証**: 第三者による客観的な存在時刻証明（TSA）、外部PDFビューアでの自動信頼済み表示（AATL等）、同一ホストの root 侵害者に対するハードウェアレベルの鍵隔離（HSM / TPM）。

---

## 7. 鍵バックアップ・root 管理者・時刻証明の限界

- `DATA_MWK` / `SIGNING_KEK` 紛失時は、SQLite や `/data/blobs` のバックアップがあってもデータ復号・署名継続は不能。
- 単一コンテナ内の 2 UID 分離はアプリ層脆弱性への多層防御であり、コンテナ root / ホスト root に対する防御ではない。
- サーバー記録時刻・NTP 同期は第三者タイムスタンプ証明ではない。

---

## 8. 次に実装すべき優先課題

1. ライセンス明記した日本語オープンフォント（例：IPAex ゴシック / Noto Sans JP OFL）を `assets/fonts/` と `Containerfile` へ同梱し、PDF 印影・合意締結証明書の日本語文字描画テストを追加する。
2. 実ホスト環境での Caddy + Let's Encrypt staging + 実ブラウザ（Playwright WebAuthn + Safari/Chrome モバイル）E2E 検証を実施する。
3. FreeTSA 復旧時のライブ結合確認および、必要に応じて外部 PKCS#11 / HSM 用 `KeyProvider` アダプターを追加する。
