# 脅威モデル (Threat Model)

## 1. 守備範囲と前提

本システムは、単一ホスト・単一コンテナ上でセルフホストされる電子契約インフラを対象とする。
**明確な境界**: 同一コンテナ内の 2 UID/GID 分離は多層防御（Defense-in-Depth）であり、**コンテナ root、ホスト root、またはホストOSカーネルを掌握した攻撃者に対する隔離境界ではない。**

## 2. 脅威と対策マトリクス

| 脅威 | 影響 | 実装済み対策 | 残存リスク / 運用対策 |
|---|---|---|---|
| Web/API プロセスの RCE・ファイル読み取り脆弱性 | PAdES/ML-DSA 秘密鍵・`SIGNING_KEK` 漏えい | Application Process (`10001`) と Signer Worker (`10002`) の UID 分離、Podman secret `mode=0400`、Worker 側 `SO_PEERCRED` 強制、任意パス指定APIの排除 | 侵害された App Process が正当に見える偽の署名要求を UDS 経由で送るリスク → `operation_id` 冪等化・文書ハッシュ照合・段階的署名意思履歴で被害範囲と痕跡を限定 |
| 署名未完了・改ざん済み文書へのサーバー署名 | 意思なき締結・すり替え | DB トランザクション内状態遷移、一回限り `signature_intents` 消費、WebAuthn `userVerification: "required"`＋JCS意思ハッシュ紐付け、Worker 側ペイロード SHA-256 再計算 | App 層・DB 双方が侵害された場合は外部証跡照合が必要 |
| 署名済み PDF の改変・二重署名 | 契約内容改ざん・第1署名破壊 | `pdf-lib` で確定保存後は再保存せず、Incremental Update のみで増分署名。オフライン Verifier で ByteRange 隙間・CMS・`signingCertificateV2` を検証 | 自己署名/ローカルCAの場合、第三者ビューアで信頼警告が出る |
| PQC 公開鍵の差し替え攻撃 | 偽マニフェストの有効偽装 | Evidence Package 同梱公開鍵を単独信頼せず、別管理 Trust Bundle（SHA-256 フィンガープリント）照合を必須化（未照合時は `indeterminate`） | Trust Bundle 自体の配布経路保護は導入組織の責務 |
| 監査ログの削除・順序入替・改ざん | 履歴隠蔽 | SQLite `BEFORE UPDATE` / `BEFORE DELETE` 中止トリガー + SHA-256 ハッシュチェーン + ML-DSA 署名チェックポイント | ホスト root が DB ファイルと署名鍵の双方を掌握した場合は再作成可能（追記専用アプリ設計・改ざん検知可能と位置付け） |
| 招待URL漏えい・総当たり・なりすまし | 第三者による不正署名 | 256bit CSPRNG トークン（DBはSHA-256のみ）、期限・1回利用・失効、Rate Limit、WebAuthn UV必須、本人確認根拠と申告名義の分離記録 | 取引先の本人性・権限確認は導入組織の運用統制が必要 |
| XSS / SVG スクリプト注入 / CSRF | セッション乗っ取り・不正操作 | 厳格 CSP（外部スクリプト/CDN禁止）、`HttpOnly`/`SameSite` Cookie、`Origin` + `X-CSRF-Token` 検証、厳格ホワイトリスト `sanitizeSvg` | ブラウザ拡張機能等の端末侵害は対象外 |
| 同一ホスト root による物理メモリ・ディスク奪取 | 全鍵・DB侵害 | LUKS ボリューム暗号化推奨、Blob の AES-256-GCM 暗号化、オフラインバックアップと鍵分離保管 | 強い管理者不正対策が必要な組織は `KeyProvider` 経由で外部 HSM / PKCS#11 へ拡張する |
