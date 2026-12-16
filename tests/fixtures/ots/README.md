# OpenTimestamps の試験用データ

- `zip-stand-in.bin`: 64 バイトの乱数。証拠パッケージの ZIP の代わりに使う。SHA-256 は `07934be151aae8792cc7089b663cfd3042f651f9caee9e20f096093d620e71c9`。
- `calendar-alice.bin`・`calendar-bob.bin`・`calendar-finney.bin`: 2026-12-13 にこの SHA-256 を OpenTimestamps の公開の calendar 3 つに送ったときの `POST /digest` の応答そのまま。
- `pending.ots`: 3 つの応答を 1 つにまとめた待ちの証明（OpenTimestamps の道具 `ots` で作成）。`complete.ots`: 同じ道具の `ots upgrade` で完成させた証明（Bitcoin のブロック 979994 に記録）。
- `block-979994.json`: 公開の explorer（mempool.space と Blockstream で同じ値）から取ったブロック 979994 のハッシュと 80 バイトのヘッダ。
- 乱数とそのハッシュだけで、個人のデータや契約の情報は含まない。
