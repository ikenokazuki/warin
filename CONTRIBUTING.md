# Contributing

Japanese Self-Hosted Contract Infrastructure への貢献を歓迎します（Apache License 2.0）。

## 歓迎する貢献領域

- 日本語UI・アクセシビリティの改善、英訳ドキュメント
- Podman / Linux / ブラウザ（Safari / Chrome / Firefox / モバイル）でのインストール・相互運用テスト
- 法制度解説・事務処理規程ひな形の改善（非法的助言の境界維持）
- 暗号・PAdES・ML-DSA 相互運用テストおよび脅威モデルレビュー
- バグ修正・機能改善

## 開発・テスト手順

```bash
bun install --frozen-lockfile
bun run typecheck
bun run build:web
bun run test
bun run check:licenses
```

## コミット規約・PR ガイドライン

- コミットメッセージは [Conventional Commits](https://www.conventionalcommits.org/) に従ってください。
- 新機能・バグ修正には必ず `tests/` へのテスト追加を含めてください。
- **セキュリティ脆弱性や鍵管理に関する問題は公開 Issue に投稿せず、[SECURITY.md](SECURITY.md) に従って非公開で報告してください。**
