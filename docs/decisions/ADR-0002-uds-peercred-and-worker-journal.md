# ADR-0002: UDS `SO_PEERCRED` 検証と Worker 専用 fsync ジャーナル

> v0.3.0 で撤去した（運営者の鍵・署名専用プロセスを外したため、UDS と Worker のジャーナルも無くなった）。現在の仕組みは [docs/ARCHITECTURE.md](../ARCHITECTURE.md)。以下は履歴として残す。

- ステータス: 撤去（v0.3.0）。採用時は Accepted（Step 0 PoC-6 で実証済み）
- 日付: 2026-12-12

## コンテキスト
Application Process と Signer Worker を別 UID に分離したうえで、Worker が受け付ける署名要求の送信元が確実に Application Process であることを検証し、かつ Worker に SQLite を開かせることなくリプレイ防止とクラッシュ時の二重署名防止を成立させる必要がある。

## 決定
1. **Linux `SO_PEERCRED` による接続元検証（`libuds_peercred.so` + `bun:ffi`）**:
   - Bun 標準の高水準ソケット API だけでは OS の `SO_PEERCRED` (`struct ucred`) を直接参照できないため、約 120 行の最小 C 共有ライブラリ `libuds_peercred.so` を作成し、`bun:ffi` 経由で利用する。
   - `uds_accept_verified` は `accept()` 直後に `getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &len)` を実行し、`cred.uid === 10001` 以外の接続をデータ受信前に即座に切断（`-EACCES`）する。
   - PoC-6 において、同一コンテナ内の第 3 の UID (`10003`) からの接続が `SO_PEERCRED` により拒否されることを実測確認した。
2. **限定された UDS プロトコル**:
   - UDS 要求はバージョン・`operation_id`・`request_nonce`・`document_sha256` 等を含む固定長フレーミングメッセージ（最大サイズ制限付き）に限定し、任意ファイルパス指定や秘密鍵エクスポート・DB クエリ機能は一切設けない。
   - Worker は受信ペイロードを自ら SHA-256 計算し、要求ヘッダの `document_sha256` と不一致の場合は署名を拒否する。
3. **Worker 専用 fsync ハッシュチェーンジャーナル**:
   - Worker は `/data/worker-journal/`（UID `10002` 専用）に append-only + `fsyncSync` のハッシュチェーンジャーナルを保持する。
   - 署名開始前に `IN_PROGRESS`、完了後に `COMPLETED` を書き込む。起動時復旧で末尾の不完全書き込みを検出し切り詰めるとともに、`IN_PROGRESS` のまま中断された `operation_id` は fail-closed として自動再署名せず、`COMPLETED` 済みの同一 `operation_id` 再送のみ決定的なキャッシュ結果を返す。異なるハッシュの衝突や既使用 `request_nonce` は拒否する。

## 結果
- SQLite への依存を Signer Worker から完全に排除しつつ、クラッシュ・再起動を挟んだ二重署名防止とリプレイ防止が成立する。
- Linux 固有の `SO_PEERCRED` に依存するため、ターゲット実行環境を Linux コンテナ（Podman）に明確化する（macOS 等での開発時はコンテナ実行または抽象インターフェースのモックでテストする）。
