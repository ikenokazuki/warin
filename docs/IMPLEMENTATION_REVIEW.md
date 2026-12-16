# 実装レビュー・技術評価書（Step 0）

> v0.1.0 時点（2026-12-12）の記録。ここに書いた 2 つの UID の分離（Signer Worker・UDS・C の起動プログラム・`SIGNING_KEK`）、PAdES 署名とローカル CA、運営者の `ML-DSA-65` の鍵（段階の証明・マニフェストの封印）、署名者の TOTP は、v0.2.0〜v0.3.0 で撤去した。管理者のログインの TOTP と復旧コードは v0.5.0 で撤去した（ログインはパスキーだけ）。今のサーバーは非 root の 1 プロセス（UID 10001、capability なし）で動き、署名用の鍵も電子証明書も持たない。現在の仕組みは [ARCHITECTURE.md](ARCHITECTURE.md)、変更の経緯と理由は [ROADMAP.md](../ROADMAP.md)。以下は履歴として残す。

- 作成日: 2026-12-12
- 対象仕様: Warin 基本設計仕様（特に基本アーキテクチャ優先）
- プロジェクト仮称: Japanese Self-Hosted Contract Infrastructure
- ライセンス方針: Apache License 2.0

---

## 1. 現状評価

### 1.1 リポジトリ・環境状況
- `warin` リポジトリとして新規初期化済み（既存実装からの段階的構築）。
- ホスト検証環境:
  - OS: NixOS (Linux 6.12.87 x86_64)
  - Host Bun: `1.3.3` / Container `oven/bun:1-slim` 実行環境: `1.4.x`（本番 `Containerfile` ではパッチバージョンおよび OCI ダイジェストを固定する）
  - Podman: `5.7.0`（rootless モード、`crun 1.24`、`krun` 利用可能、`subuid`/`subgid` 割り当てあり）
  - 独立検証ツール: OpenSSL `3.6.2`（CMS、RFC 3161 `ts`、FIPS 204 `ML-DSA-65` 対応）、Poppler `pdfsig 25.10.0`

### 1.2 依存関係とライセンス監査
`bun run poc/check-licenses.ts` によりインストール済み 107 パッケージ（推移的依存含む）を走査し、Apache-2.0 非互換ライセンス（AGPL / GPL 単独 / SSPL / BUSL 等）は **0 件** であることを確認した。

- 主要構成: `hono@5.0.1` (MIT), `@hono/bun@1.0.1` (MIT), `react@19.3.1` (MIT), `react-dom@19.3.1` (MIT), `react-router@8.5.4` (MIT), `@simplewebauthn/server@14.2.0` (MIT), `@simplewebauthn/browser@14.2.0` (MIT), `@noble/post-quantum@0.8.0` (MIT), `pdf-lib@1.17.1` (MIT), `pdfjs-dist@6.5.438` (Apache-2.0), `cborg@7.0.0` (Apache-2.0), `zod@4.6.7` (MIT), `pkijs@4.0.1` (BSD-3-Clause), `asn1js@4.1.0` (BSD-3-Clause), `pvutils@2.0.0` (MIT).
- **整理対象**: PoC-2 で検証した結果、`@signpdf/signer-p12`（RSA専用・PKCS#7のみで `id-aa-signingCertificateV2` 非付与）および `node-forge`（`BSD-3-Clause OR GPL-2.0` デュアルライセンス）は本実装で不要と判明した。Step 1 でアンインストールし、`pkijs` + `asn1js` + WebCrypto/Node crypto 構成へ一本化する。

---

## 2. 競合 OSS 比較と差別化方針

| 項目 | DocuSeal / Documenso 等（汎用 OSS） | 本プロジェクト（v7 設計） |
|---|---|---|
| 運用モード | SaaS/汎用ワークフロー中心 | 単一の高保証ワークフローのみ（モード切替なし） |
| 日本の商習慣 | 西洋式サイン中心 | 丸印・角印・日付印・役職印・手書きサイン、朱色標準、回転・サイズ調整 |
| 認証・署名意思 | メールリンク中心の構成が多い | WebAuthn（`userVerification: "required"`）＋正規化署名意思ハッシュ＋一回限り challenge |
| 鍵分離（同一ホスト内） | 単一アプリプロセスが鍵・DB双方を扱う構成が多い | Application Process (UID 10001) と Signer Worker (UID 10002) を分離し `DATA_MWK` / `SIGNING_KEK` を隔離 |
| 暗号構成 | 従来電子署名（CMS/PKCS#7 等）のみ | PAdES-B-B (`ETSI.CAdES.detached`) ＋ 独立 `ML-DSA-65` Evidence Manifest 二重署名 |
| 第三者検証性 | Web UI 依存が多い | DB/ネットワーク非依存の独立 Verifier CLI（`valid` / `invalid` / `indeterminate` を厳密区別） |
| 電帳法考慮 | 検索・訂正履歴は限定的 | 取引年月日・金額・取引先の範囲/複合検索、原本上書き禁止、訂正履歴、一括 ZIP/CSV エクスポート |

---

## 3. 採用するアーキテクチャ（確定方針）

1. **単一コンテナ・2プロセス UID/GID 分離（[ADR-0001](decisions/ADR-0001-container-distroless-and-two-uid-isolation.md)）**:
   - ベースイメージに `gcr.io/distroless/cc-debian13`（シェル・パッケージマネージャ非同梱）を採用し、最小 C 製 PID 1 `launcher` が `Application Process (UID/GID 10001:10001)` と `Signer Worker (UID/GID 10002:10002)` をそれぞれ `setgroups(0, NULL)` → `setgid` → `setuid` → `PR_SET_NO_NEW_PRIVS=1` → `capset(0)` で権限剥奪起動する。
   - Podman secret `data-mwk` は `uid=10001,mode=0400`、`signing-kek` は `uid=10002,mode=0400` として分離マウントし、`/data` サブディレクトリも `podman unshare chown` により分離する。
   - TLS 終端はホスト側 Caddy（Let's Encrypt 自動更新、閉域網では利用者提供証明書）に委譲し、コンテナ内アプリはホスト loopback にのみ公開する。
2. **UDS `SO_PEERCRED` と Worker 専用ジャーナル（[ADR-0002](decisions/ADR-0002-uds-peercred-and-worker-journal.md)）**:
   - `libuds_peercred.so` (`bun:ffi`) を介し、`SO_PEERCRED` により接続元が UID `10001` であることをカーネルレベルで検証する。
   - Worker は SQLite を開かず、fsync + ハッシュチェーン付きの Worker 専用 append-only ジャーナルで `operation_id` 冪等性・`request_nonce` リプレイ防止・クラッシュ不整合検出を担う。
3. **PDF 生成・PAdES 署名（[ADR-0003](decisions/ADR-0003-pdf-signing-pades-and-multi-signature.md)）**:
   - 文書確定（`DOCUMENT_FROZEN`）時に `pdf-lib` で印影合成と `{ useObjectStreams: false }` 保存を完了し、以降の PAdES 署名は既存バイト列を 1 byte も変更しない **PDF Incremental Update** で付与する。
   - `pkijs` + `asn1js` で `id-aa-signingCertificateV2` (OID `1.2.840.113549.1.9.16.2.47`) を含む `ETSI.CAdES.detached`（PAdES-B-B）を生成する。RSA-3072 + SHA-256 を既定とし、ECDSA P-256 も検証済み。
4. **Web API・フロントエンド（[ADR-0004](decisions/ADR-0004-frontend-bundler-and-router.md)）**:
   - Hono 5.0.1 + `@hono/bun` 1.0.1 + `Bun.serve` を採用。API 404 が SPA へフォールバックしない境界制御を徹底する。
   - フロントエンドは **React 19 + React Router 8.5.4 Data Mode + `Bun.build`** を採用し、Vite は導入しない。
5. **PQC・正規化・FreeTSA（[ADR-0005](decisions/ADR-0005-pqc-canonicalization-and-freetsa.md)）**:
   - `@noble/post-quantum/ml-dsa.js` (`ml_dsa65`) を採用し、`context` 文字列でドメイン分離を行う。公開鍵の信頼起点は Evidence Package 外の Trust Bundle（SHA-256 フィンガープリント照合）で担保する。
   - 機械可読ペイロードの正規化には `cborg` (`rfc8949EncodeOptions`) および RFC 8785 JCS を使用する。

---

## 4. Step 0 PoC 実測結果

| PoC | 検証内容 | 実測結果 | 補足・注意点 |
|---|---|---|---|
| **PoC-1** (`poc/poc1-web-db/poc1.test.ts`) | Hono 5 + `@hono/bun` + `bun:sqlite` (WAL/FK/FULL/`VACUUM INTO`) + React Router Data Mode + `Bun.build` | **PASS (9/9, 25 expects)** | `Bun.build` 出力サイズ `526 KB`。実行環境に `HTTP_PROXY` がある場合はローカル検証時に `NO_PROXY=127.0.0.1,localhost` が必要。 |
| **PoC-2** (`poc/poc2-pdf-signing/poc2.test.ts`) | PAdES `ETSI.CAdES.detached` + incremental update 複数署名 (RSA-3072 + ECDSA-P256) + 改ざん検知 | **PASS (3/3, 16 expects)** | `openssl cms -verify -binary` (`EXIT=0`) および Poppler `pdfsig 25.10.0` (`Signature is Valid.` × 2) で独立検証成功。1byte 改ざん・末尾付加の検出を確認。 |
| **PoC-3** (`poc/poc3-webauthn/poc3.test.ts`) | `@simplewebauthn/server` 14.2.0 + 仮想認証器 (登録・意思バインド認証・6種 negative test) | **PASS (1/1, 10 expects)** | `UV=0`、origin不一致、rpID不一致、期限切れ、リプレイ、文書ハッシュ変更後の旧 challenge をすべて拒否。 |
| **PoC-4** (`poc/poc4-pqc-cbor/poc4.test.ts`) | `ml_dsa65` + **OpenSSL 3.6.2 双方向相互運用** + RFC 8949 CBOR + JCS + Trust Bundle | **PASS (4/4, 22 expects)** | OpenSSL→Noble / Noble→OpenSSL の両方向で `context-string` 付き検証成功。 |
| **PoC-5** (`poc/poc5-freetsa/poc5.test.ts`) | FreeTSA 現行証明書検証 + `pkijs` RFC 3161 クライアント + `openssl ts` オフライン検証 | **部分 PASS (2/2, 15 expects) / ライブ TSA 発行は未検証** | `cacert.pem` (2016–2041, `A637...`) と `tsa.crt` (2026-02-15〜2040, `32E8...`, critical EKU `Time Stamping`) を取得確認。**2026-12-12 09:47Z 時点で `https://freetsa.org/tsr` は FreeTSA 公式手順 (`sha512 -no_nonce -cert`) でも `HTTP/2 500` を返却**したため、ライブ発行は未検証。OpenSSL `ts -reply` 生成トークンを用いたオフライン検証・改ざん検出は全 PASS。 |
| **PoC-6** (`poc/poc6-container-isolation/`) | `distroless/cc-debian13` (302 MB) + rootless Podman 5.7.0 2 UID/GID 分離 + Secret Mount + `SO_PEERCRED` + ジャーナル復旧 | **PASS (単体 1/1 + 実コンテナ検証 PASS)** | App (`10001`) / Worker (`10002`) ともに `NoNewPrivs=1`・`CapEff=0`・相互 `EACCES`・`bun:sqlite` WAL・Intruder (`10003`) の `SO_PEERCRED` 拒否 (`rejectedPeersObserved=1`)・Worker クラッシュ再起動後冪等リトライを実コンテナで実証。`--runtime krun` は起動と Bun 実行を確認（詳細ボリュームテストは未実施）。 |

### 未検証事項（Step 0 時点で未確認のもの）
1. **FreeTSA ライブトークン発行**: 外部 `freetsa.org/tsr` が HTTP 500 を返したため、実際の FreeTSA 応答に対する検証は未確認。
2. **ホスト Caddy + Let's Encrypt staging + 実ブラウザ WebAuthn / Adobe Acrobat Reader 相互運用**: Step 1〜3 のアプリ統合後に検証する。
3. **日本語フォント埋め込み（印影・合意締結証明書 PDF）**: 再配布可能ライセンス（IPAex / Noto Sans JP 等 Apache-2.0 / OFL）の選定と `pdf-lib` + `fontkit` 等での日本語サブセット埋め込み検証は Step 2 で実施する。

---

## 5. 段階的証跡・合意締結証明書・Evidence Package 整合性モデル

循環参照を完全に排除するため、ブリーフ 27.9 に従い以下の単方向ハッシュ確定順序を厳守する。

```text
1. 文書確定 (DOCUMENT_FROZEN): 最終PDF + 印影座標ハッシュ固定
2. 当事者ごとの認証・同意 (SIGNER_AUTHENTICATED -> SIGNING_INTENT_CONFIRMED)
3. PAdES 署名 (SERVER_SIGNATURE_CREATED): 署名済み PDF の sha256 確定
4. 各重要境界の Stage Attestation: Worker が ML-DSA-65 で個別署名
5. Evidence Core Commitment 計算:
     final_pdf_sha256 + stage_attestations + pades_info + audit_chain_root
     └─► (TSA 有効かつ同意済みの場合) salt 付き commitment で RFC 3161 取得
6. 合意締結証明書生成 (COMPLETION_CERTIFICATE_ISSUED):
     - PDF版 + RFC 8785 JCS JSON版 を生成し、双方の sha256 を確定
     - ※ 最終 Evidence Manifest のハッシュはここには含めない
     - ※ サーバー記録時刻・署名処理時刻・TSA genTime を別項目で明記
7. Evidence Manifest 確定 & ML-DSA-65 署名 (EVIDENCE_PACKAGE_SEALED):
     - final_pdf_sha256, stage_attestation_hashes, audit_root,
       completion_certificate_pdf_sha256, completion_certificate_json_sha256,
       tsa_token_hash/status を RFC 8949 Deterministic CBOR でエンコードし署名
8. Evidence Package 出力: 独立 Verifier CLI が Trust Bundle 照合を含め検証
```

---

## 6. 重大リスク・法的限界・未確定事項

1. **電子署名法第3条・電帳法の法的保証不可**: 本システムは第3条推定効および電帳法要件を技術的に支援する設計だが、法的評価は個別事情・運用規程・弁護士レビューに依存する。UI・README・証明書上で「準拠保証」「推定効成立」と表示しない。
2. **単一ホスト管理者（root）の限界**: 同一コンテナ内の 2 UID 分離はアプリケーション層の侵害に対する多層防御であり、コンテナ root・ホスト root からの隔離ではない。強固な鍵保護が必要な環境は外部 HSM/PKCS#11 等の拡張ポイント（`KeyProvider` 境界）で対応する。
3. **PDF 外部アップロード文書の Object Stream**: 第三者が作成した PDF が `/ObjStm` / `/Type /XRef` を含む場合、そのままではクラシック xref ベースの incremental update が困難。**対策**: `DOCUMENT_FROZEN`（署名開始前）時に `pdf-lib` で印影合成・正規化保存（`useObjectStreams: false`）を行うことで、署名対象 PDF を統一形式に確定する（原本のアップロード直後ハッシュも別途監査イベントに保存）。
4. **FreeTSA の可用性・認定外**: `freetsa.org/tsr` はベストエフォートであり本検証時も HTTP 500 が観測された。日本の総務大臣認定タイムスタンプではなく、失敗時も契約締結をブロックせず `pending/failed` 状態で保持し、後から取得した `genTime` を当初締結時刻と区別表示する。
5. **Bun バージョン差**: ホスト (`1.3.3`) とコンテナ (`oven/bun:1-slim` 1.4.x) の差異を避けるため、Step 1 で `Containerfile` のベースイメージを明確なタグ＋ダイジェストで固定し、CI/開発環境の推奨バージョンを明示する。

---

## 7. Step 1〜6 実装順序

1. **Step 1（基盤・2プロセス分離）**: 本番 `Containerfile`、`src/process/launcher.c`、`src/signer/`（UDS サーバー、Worker ジャーナル、`SIGNING_KEK` 鍵ストア）、`src/db/`（SQLite マイグレーション全テーブル、監査ハッシュチェーン）、`src/api/`（Hono ルータ、セッション・CSRF・セットアップウィザード）、`web/` 骨格。
2. **Step 2（契約管理・ハンコ UI・招待）**: 日本語フォント選定・埋め込み PoC、印影 SVG 生成・サニタイザ、CloudSign 型ドラッグ＆ドロップ押印エディタ（正規化座標・PDF.js 変換テスト）、契約作成・署名者設定・招待トークン発行。
3. **Step 3（高保証署名ワークフロー）**: WebAuthn 登録/認証＋TOTP 回復、署名意思 JCS チャレンジ、状態遷移マシン、Worker 経由 PAdES-B-B 署名、バージョン化段階イベント＋Stage Attestation、FreeTSA 同意設定・非同期キュー。
4. **Step 4（PQC 証跡・合意締結証明書・Verifier CLI）**: 合意締結証明書（PDF/JCS JSON）生成・再発行履歴、Evidence Manifest (RFC 8949 CBOR + ML-DSA-65)、Evidence Package 出力、`cli/verify.ts` オフライン検証器、tamper テスト。
5. **Step 5（電帳法検索・バックアップ・復元）**: 取引日・金額・取引先複合検索、訂正/新バージョン関連付け、ZIP/CSV 一括エクスポート、SQLite オンラインバックアップ＋鍵分離バックアップ/復元検証。
6. **Step 6（OSS 公開整備・総合検証）**: `ARCHITECTURE.md` / `THREAT_MODEL.md` / `OPERATIONS.md` / `LEGAL_SCOPE.md` / `CONTRIBUTING.md` / `SECURITY.md` / `GOVERNANCE.md` / SBOM、全テスト・型チェック・Podman 起動・バックアップ復元試験、最終 `IMPLEMENTATION_REPORT.md` 作成。
