# ADR-0004: HTTP API 境界（Hono 5）とフロントエンド構成（React Router Data Mode + Bun.build）

- ステータス: Accepted（Step 0 PoC-1 で実証済み）
- 日付: 2026-12-12

## コンテキスト
ブリーフ 1.5 および 3.1 は、HTTP ルーティングに Hono、`Bun.serve({ fetch: app.fetch })` を採用し、フロントエンドは Bun bundler を第一候補、React Router Data Mode を PoC で評価して不要な複雑化（Vite、Framework Mode、SSR、別サーバー）を避けるよう指示している。

## 決定
1. **HTTP サーバー・ルーティング**:
   - **`hono@5.0.1`** および **`@hono/bun@1.0.1`** を採用する（Hono 5 では Bun 向け `serveStatic` が `@hono/bun` に分離されていることを PoC-1 で確認）。
   - Request ID、ボディサイズ上限（413 返却）、状態変更 API の `Origin` 検証、共通 JSON エラーハンドリング、セキュリティヘッダーを Hono ミドルウェアに配置し、業務ロジック・認可本体の重複検証はサービス層で行う。
   - `/api/*` の未定義ルートは必ず JSON 404 を返し、SPA `index.html` へのフォールバックは `Accept: text/html` を含む非 API ナビゲーションリクエストのみに限定する。
2. **フロントエンドバンドラとルーター**:
   - **`Bun.build`（`target: "browser"`）** と **React 19 + React Router 8.5.4 Data Mode (`createBrowserRouter`)** を採用する。
   - PoC-1 でネストレイアウト、`loader` / `action`、`ErrorBoundary` を含む SPA を `Bun.build` で単一アセット（約 `526 KB`）へ問題なくバンドル・配信できることを確認したため、Vite および Framework Mode / SSR は導入しない。
3. **データベース接続**:
   - ORM を導入せず `bun:sqlite` を直接使用する。起動時に `journal_mode=WAL`、`foreign_keys=ON`、`synchronous=FULL`、`busy_timeout=5000` を強制し、オンラインバックアップには `VACUUM INTO` を採用する（PoC-1 で整合性確認済み）。

## 結果
- ビルドツールチェーンが Bun 単一となり、コンテナイメージ・CI 構成・依存ライセンス管理が大幅に簡素化される。
- 将来 `pdfjs-dist` の Web Worker や CSS パイプライン統合で `Bun.build` に回避不能な制約が出た場合のみ、別 ADR で Vite 導入を再評価する。
