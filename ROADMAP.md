# Roadmap

## v0.1.0（初期リリース済み基盤）
- 単一 distroless コンテナ + 2 UID/GID 分離（Application Process `10001` / Signer Worker `10002`）+ UDS `SO_PEERCRED` + `shutdown-pipe`
- Bun + Hono + `bun:sqlite` + React 19 + React Router + CloudSign 型 4 ステップ進捗 UI・押印エディタ
- 送信者側位置配置 → 署名者側リアルタイム文字/日付編集・自分で押印する UI + 第 2 署名者以降の PDF Incremental Update 視覚押印（`/SMask` 付き `/Stamp`）
- 同梱日本語オープンフォント（`BIZUDGothic-Regular.ttf`, OFL 1.1）非サブセット埋込による日本語スタンプ・合意締結証明書 PDF 生成
- WebAuthn パスキー + JCS 正規化署名意思紐付け
- PAdES-B-B (`ETSI.CAdES.detached`) 複数署名 + Stage Attestation + 合意締結証明書 (PDF/JSON)
- `ML-DSA-65` Evidence Manifest + 独立オフライン Verifier CLI + 電帳法検索・CSV/ZIP 出力 + オンライン整合バックアップ復元
- DigiCert RFC 3161 TSA 補助連携（オプトイン・`DigiCert Trusted Root G4` 同梱検証・失敗詳細表示＆再取得 UI）
- GitLab-flow ブランチ構成 + GitHub Actions CI/CD（Takumi Guard + `npm audit` + ライセンス検査 + 自動テスト + コンテナ検証/公開）

## v0.2.0（パスキーによる同意の証拠）
- 署名はパスキーだけにし、署名者の TOTP による代わりの手段を廃止（管理者ログインの TOTP は残す）
- 発行者と全署名者のメールアドレスを必須に、チャットの連絡先を任意で追加し、どちらも署名意思に含める
- 確定前の PDF の SHA-256・押印設定の SHA-256・全当事者の連絡先を含む署名意思にパスキーで署名し、生データを Evidence Package（`jp-contract-evidence-v2`）に保存、オフライン Verifier CLI で検算（`--signer-fingerprint` で指紋を照合）
- 同じテナントの同じメールアドレスではパスキーを契約をまたいで使い回し、発行者が再設定できる
- 招待文と完了通知（Evidence Package ZIP の SHA-256 を記載）を画面からコピーして発行者が送る（SMTP は持たない）

## v0.2.1（不具合の修正）
- ログイン中に別の利用者のパスキーで認証すると、元の利用者のセッションが更新され直近の再認証として扱われていたのを、パスキーの持ち主の新しいセッションを発行するように修正
- ログイン中に `/login` からパスキーでログインし直すと `CSRF_TOKEN_INVALID` になっていたのを修正
- 作成画面の取引年月日と相手方の日付印の既定値を、UTC ではなくブラウザの現地の日付に修正
- favicon（SVG）を追加

## 証拠の検証の強化と整理（実装済み・未リリース）
- `webauthn-credential.json` のハッシュを Manifest（`credential_record_sha256`）に入れて検証する。v0.2.0・v0.2.1 で封印した Evidence Package は互換性がなく、`invalid` になる
- 署名意思の `envelopeId`・`documentVersion` が Manifest と一致すること、`intent.json` が JCS の正規形そのものであることを検証する
- 完了通知・合意締結証明書・Verifier CLI の出力に、署名者のパスキーの指紋を全 64 桁で載せる。CLI・検証 API は 64 桁でない指紋を断り、検証画面と `POST /api/v1/verify/package` でも指紋を渡せる
- 招待文・完了通知の時刻を日本時間で書く
- 同意していない古い署名意思の押印設定の写しを消し、古い署名意思での同意は `INTENT_SUPERSEDED` で断る
- 前の署名者を待つ案内をエラー表示から通常の案内に変える
- v0.2.0 より前の環境のための発行者のメールアドレスの登録画面（`PUT /api/v1/auth/me/email`）と、署名者の TOTP の残りのコードを削除
- 導入組織が裁判所・取引先などに締結の仕組みを説明するための「電子契約の締結等に関する説明書」のひな形（`docs/CONTRACT_EXPLANATION_TEMPLATE.md`）を追加

## 次期優先項目（未着手・計画中）
1. **PAdES 長期署名拡張 (`PAdES-B-T` / `PAdES-B-LT` / `PAdES-B-LTA`)**:
   - CMS unsigned attribute への署名タイムスタンプ埋込（`B-T`）
   - DSS（Document Security Store）への証明書チェーン・OCSP/CRL 失効情報埋込（`B-LT`）
   - `ETSI.RFC3161` 文書タイムスタンプ連続追加および SQLite 保全更新キュー（`B-LTA`）
2. **日本の総務大臣認定 TSA・独自 TSA 設定機能**:
   - 認定 TSA プロバイダアダプタ、API 認証（API Key / mTLS）、任意 TSA ルート証明書 PEM 登録・認定区分メタデータ管理 UI
3. **外部 CA / AATL 証明書インポート・HSM/KMS 連携**:
   - `KeyProvider` アダプター追加による外部 CA 発行証明書（PEM / PKCS#12 / CSR）や PKCS#11 HSM / KMS 対応
4. **PDF 相互運用マトリクス整備**:
   - Adobe Acrobat Reader 各環境・PDF.js・複数 PAdES 検証ツールでの実機検証レポートとフィクスチャ拡充
5. **運用機能**:
   - 実ブラウザ E2E テスト（Playwright）。メールの自動送信は持たず、招待文・完了通知のコピーで代える方針
6. **Composite ML-DSA (RFC 10073 / RFC 10082) 評価 PoC**
