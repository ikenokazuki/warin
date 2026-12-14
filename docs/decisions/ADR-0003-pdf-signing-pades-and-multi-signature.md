# ADR-0003: PAdES-B-B (`ETSI.CAdES.detached`) 署名と Incremental Update 複数署名

> v0.3.0 で撤去した（運営者の鍵・署名専用プロセスを外したため、PDF への電子署名をやめ、最終 PDF は印影の 1 回の追記で作る）。現在の仕組みは [docs/ARCHITECTURE.md](../ARCHITECTURE.md)。以下は履歴として残す。

- ステータス: 撤去（v0.3.0）。採用時は Accepted（Step 0 PoC-2 で実証済み）
- 日付: 2026-12-12

## コンテキスト
ブリーフ 3.3 および 6.5 に基づき、PDF 署名には (1) `ETSI.CAdES.detached` 準拠の CMS SignedData、`ByteRange` の隙間ない網羅、(2) 署名済み PDF を `pdf-lib` で再保存しないこと、(3) 複数署名時に既存署名を壊さない incremental update の可否、(4) `pdfsig` や `openssl` 等の独立ツールでの検証成功が求められる。

## 決定
1. **CMS `SignedData` ビルダーに `pkijs` + `asn1js` + WebCrypto を採用**:
   - PoC 調査により、`@signpdf/signer-p12` は `node-forge` ベースで RSA 専用かつ PKCS#7 属性のみを生成し、CAdES 必須属性 `id-aa-signingCertificateV2` (OID `1.2.840.113549.1.9.16.2.47`) を付与しないことが判明した。また `node-forge` は `BSD-3-Clause OR GPL-2.0` デュアルライセンスである。
   - そのため、`@signpdf/signer-p12` および `node-forge` は本実装（Step 1）で依存から削除し、`pkijs` (BSD-3-Clause) + `asn1js` (BSD-3-Clause) で `contentType`, `messageDigest`, `id-aa-signingCertificateV2` (`ESSCertIDv2`, SHA-256) を含む `ETSI.CAdES.detached` CMS `SignedData` を構築する。
2. **PDF 準備と複数署名 Incremental Update 方式**:
   - 文書確定（`DOCUMENT_FROZEN`）時に `pdf-lib` で印影合成を行い、**`{ useObjectStreams: false }`** で保存してクラシック xref 構造に確定する（第1署名プレースホルダは `@signpdf/placeholder-pdf-lib` を利用）。
   - 第2署名以降は、署名済み PDF バイト列を一切書き換えず末尾に新規オブジェクト・更新 `Page`/`AcroForm`・`/Prev` 付き `xref`・`trailer` を追記する **Incremental Update**（PoC-2 `pdf-incremental.ts` で実証）で署名プレースホルダを追加・署名する。
   - PoC-2 において、1署名（RSA-3072）および 2署名（第1署名 RSA-3072 ＋ 第2署名 ECDSA P-256）の双方が OpenSSL `cms -verify -binary` および Poppler `pdfsig 25.10.0` で `Signature is Valid.` となること、および 1 byte 改ざん・末尾ゴミ付加の検出を確認した。
3. **署名アルゴリズムと表示レベルの規律**:
   - 従来 PAdES の既定アルゴリズムは RSA-3072 + SHA-256 とし、ECDSA P-256 も検証済み選択肢として維持する。
   - TSA/DSS 失効情報を含まない本署名は **PAdES-B-B (`ETSI.CAdES.detached`)** として正確に表記し、PAdES-B-T / LT / LTA と称さない。
   - 自己署名・ローカル CA 証明書を用いた場合、暗号学的検証の正しさと証明書信頼チェーンの状態（`trusted` / `untrusted` / `indeterminate`）を厳密に区別表示する。

## 今後の留意点
- Step 2〜3 で、外部からアップロードされた多様な第三者 PDF（暗号化 PDF、圧縮 Object Stream PDF 等）に対する `DOCUMENT_FROZEN` 時の正規化保存の互換性テストを追加する。
