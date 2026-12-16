# ADR-0005: ML-DSA-65・決定的エンコード・FreeTSA 時刻証明設計

> 運営者の ML-DSA-65 の鍵による署名は v0.3.0 で撤去した（運営者の鍵・署名専用プロセスを外したため。ML-DSA-65 は署名者がパスキーの PRF から作る鍵として使う。時刻証明は FreeTSA から DigiCert に替え、v0.6.0 からは認定 TSA・独自の TSA・DigiCert から 1 つを選ぶ。docs/OPERATIONS.md の 8 章）。現在の仕組みは [docs/ARCHITECTURE.md](../ARCHITECTURE.md)。以下は履歴として残す。

- ステータス: 一部撤去（運営者の `ML-DSA-65` の鍵による署名は v0.3.0 で撤去、FreeTSA は DigiCert に置き換え）。採用時は Accepted（FreeTSA ライブ発行のみ外部障害により未検証・非同期設計確定）
- 日付: 2026-12-12

## コンテキスト
長期保存される契約証跡の耐量子計算機脅威（HNDL 等）への備えとして NIST FIPS 204 ML-DSA-65 による Evidence Manifest 署名と、任意同意に基づく RFC 3161 時刻証明（FreeTSA 既定候補）の方式を確定する必要がある。

## 決定
1. **PQC 署名（`@noble/post-quantum/ml-dsa.js`）**:
   - **`ml_dsa65`** を採用し、ドメイン分離用の固定コンテキスト（例：`jp-contract-evidence-v1`）を必須とする。
   - PoC-4 で、**OpenSSL 3.6.2 (`ML-DSA-65`) との双方向相互運用**（OpenSSL 署名→Noble 検証、および Noble 署名→OpenSSL `pkeyutl -verify -rawin -pkeyopt context-string:...` 検証）が成立することを実証した。
   - 本ライブラリは FIPS 204 アルゴリズムの純粋 JS/TS 実装であり、FIPS 140-3 認証済み暗号モジュールとは表現しない。また、ML-KEM を署名や秘密鍵保存暗号化に使用しない。
2. **決定的エンコード（RFC 8949 / RFC 8785）と Trust Bundle**:
   - Evidence Manifest は `cborg` 7.0.0 の `rfc8949EncodeOptions`（RFC 8949 Core Deterministic CBOR）でエンコードする。署名意思データおよび機械可読な合意締結証明書には RFC 8785 JCS 準拠正規化を用いる。金額等の数値は浮動小数点を禁止し整数（最小通貨単位）または文字列のみ許可する。
   - Evidence Package 同梱の公開鍵のみでの検証は攻撃者の公開鍵差し替えを防げないため、別配布の **Trust Bundle（公開鍵 SHA-256 フィンガープリント集合）** との照合を必須とし、`valid` / `invalid` / `indeterminate` の 3 状態を厳密に返す。
3. **FreeTSA 連携と信頼起点ピン留め**:
   - 2026-12-12 時点の FreeTSA 証明書を取得・確認し、Root CA (`cacert.pem`, Serial `C1E986160DA8E980`, SHA-256 `A6:37:9E:...`, 2041 年まで有効) および現行 TSA 証明書 (`tsa.crt`, Serial `C2E986160DA8E9CD`, NotBefore `2026-02-15`, SHA-256 `32:E8:41:...`, critical EKU `Time Stamping`) をリリース同梱の信頼起点としてピン留めする。
   - PoC-5 実施時（2026-12-12 09:47Z）、`https://freetsa.org/tsr` が外部サーバー側の `HTTP/2 500` を返却した（公式手順の `openssl ts -query -no_nonce -sha512 -cert` でも同一）。この実測により、**FreeTSA の応答が得られない場合でも契約締結・ローカル証跡確定を一切ブロックせず、salt 付き Evidence Core Commitment に対する TSA 要求を `pending / failed` として非同期キューに保持する設計**が不可欠であることを確認した。
   - `pkijs` + `asn1js` による RFC 3161 クライアント生成と完全オフライン検証、および OpenSSL `ts -verify` クロスチェックは PoC-5 で実証済みである。FreeTSA を日本の認定タイムスタンプと同等に扱わず、サーバー記録時刻と TSA `genTime` を明確に分離表示する。
