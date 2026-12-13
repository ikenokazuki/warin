# Security Policy

## 脆弱性の非公開報告方法

セキュリティ上の脆弱性（認証回避、WebAuthn/CSRF不備、PRF の出力や ML-DSA の鍵がブラウザの外に出る不備、同意の署名・最終 PDF・外部の信頼起点の検証不備等）を発見した場合は、**公開 GitHub Issue や Pull Request を作成しないでください。**

以下の手順でメンテナーへ非公開連絡してください：

1. GitHub Security Advisories（Private Vulnerability Reporting）またはリポジトリ管理者の連絡窓口へ報告する。
2. 再現手順、影響範囲、対象バージョン、可能であれば最小 PoC を記載する。
3. 修正リリースおよびアドバイザリ公開まで情報の非公開にご協力ください。

## サポート対象バージョン

- 最新リリースブランチおよび `master` ブランチの最新コミット。

## 既知の設計境界

単一ホスト上のコンテナであるため、ホスト root 権限を持つ攻撃者からの隔離は対象外です。署名者の ML-DSA の鍵はブラウザで作るため、ブラウザに配る JavaScript を改変できる運営者は鍵を抜き取れます（パスキーの署名は端末の外では作れません）。詳細は [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) を参照してください。
