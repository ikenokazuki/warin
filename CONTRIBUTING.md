# Contributing

Japanese Self-Hosted Contract Infrastructure への貢献を歓迎します（Apache License 2.0）。

## 歓迎する貢献領域

- 日本語UI・アクセシビリティの改善、英訳ドキュメント
- Podman / Linux / ブラウザ（Safari / Chrome / Firefox / モバイル）でのインストール・相互運用テスト
- 法制度解説・事務処理規程ひな形の改善（非法的助言の境界維持）
- PRF 拡張に対応するパスキー（端末・ブラウザ・パスワード管理ソフト）での相互運用テスト、ML-DSA-65 の検証の相互運用テスト、脅威モデルレビュー
- バグ修正・機能改善

## 開発・テスト手順

```bash
bun install --frozen-lockfile
bun run typecheck
bun run build:web
bun run test
bun run check:licenses
```

### 画面の通し試験（Playwright）

ビルドしたコンテナを起動し、実際のブラウザで初期設定から署名・締結・検証画面・管理画面までを操作します。CI でも毎回流れます。

```bash
docker build -f Containerfile -t warin:e2e .   # podman build でも同じ
bun run test:e2e
```

- podman を使うときは `E2E_CONTAINER_CLI=podman` を付けます。
- ブラウザは手元の Chrome を使います。Chrome 以外の Chromium を使うときは `CHROME_PATH=<Chromium の実行ファイル>` を付けます。`playwright install` でブラウザを取得する必要はありません。
- 試験のコンテナは名前の解決ができない状態で起動し、外へ通信しません（OpenTimestamps の calendar・explorer・TSA にも送りません）。
- 失敗したときは `test-results/`（スクリーンショット・トレース・コンテナのログ）と `playwright-report/` を見てください。

## コミット規約・PR ガイドライン

- コミットメッセージは [Conventional Commits](https://www.conventionalcommits.org/) に従ってください。
- 新機能・バグ修正には必ず `tests/` へのテスト追加を含めてください。
- **セキュリティ脆弱性や鍵管理に関する問題は公開 Issue に投稿せず、[SECURITY.md](SECURITY.md) に従って非公開で報告してください。**
