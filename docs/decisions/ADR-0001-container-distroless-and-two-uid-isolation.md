# ADR-0001: Distroless 単一コンテナと 2 UID/GID プロセス分離

> v0.3.0 で撤去した（運営者の鍵・署名専用プロセスを外したため、コンテナは非 root の 1 プロセスになった）。2 つの UID の分離は署名鍵を守るための仕組みで、サーバーが署名鍵を持たなくなったので守る対象が無くなった。鍵を外した理由は [ROADMAP.md](../../ROADMAP.md) の v0.3.0 の節。現在の仕組みは [docs/ARCHITECTURE.md](../ARCHITECTURE.md)。以下は履歴として残す。

- ステータス: 撤去（v0.3.0）。採用時は Accepted（Step 0 PoC-6 で実証済み）
- 日付: 2026-12-12

## コンテキスト
本プロジェクトの基本設計要件では、単一コンテナ・単一ホスト運用の簡潔さを維持しつつ、Web/API を担当する Application Process と署名秘密鍵を扱う Signer Worker を別 UID/GID に分離し、`DATA_MWK` と `SIGNING_KEK` へのアクセス境界を設けることを要求している。また OSS 配布物としての攻撃対象面（シェル・パッケージマネージャ・不要ツール）の最小化が望ましい。

## 決定
1. 本番ランタイムステージには **`gcr.io/distroless/cc-debian13`**（シェルなし）を採用し、ピン留めした `oven/bun:<pinned>-slim` から `/usr/local/bin/bun` と検証済み依存のみをコピーする。
   - PoC-6 で `ldd /usr/local/bin/bun` が `libc.so.6`, `ld-linux-x86-64.so.2`, `libpthread.so.0`, `libdl.so.2`, `libm.so.6` のみに依存すること、および `bun:sqlite` / FFI / WebCrypto が `distroless/cc-debian13` 上で正常動作することを実測確認した（イメージサイズ 302 MB）。
2. コンテナ PID 1 として最小の C 製 `launcher` を配置し、以下を実行する：
   - Application Process: `UID=10001 / GID=10001`
   - Signer Worker: `UID=10002 / GID=10002`
   - 両子プロセスに対して `setgroups(0, NULL)` → `setgid` → `setuid` → `prctl(PR_SET_NO_NEW_PRIVS, 1)` → `capset` による全 capability クリア（`0000000000000000`）を実行してから `execv("/usr/local/bin/bun", ...)` する。
3. Podman 起動オプションを以下に固定する：
   - `--read-only`、`--security-opt no-new-privileges`、`--pids-limit`、`--memory`
   - `--cap-drop=ALL --cap-add=SETUID --cap-add=SETGID`（`launcher` の UID/GID 切替に最小限必要な capability のみ付与。子プロセスでは全 capability が 0 になることを `/proc/self/status` で確認済み）
   - `--tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m`
   - `--tmpfs /run/ipc:rw,noexec,nosuid,nodev,size=16m,mode=1777`（注: rootless Podman 5.7.0 では `--tmpfs` への `uid=`/`gid=` 指定が拒否されるため `mode=1777` 粘着ビットを使用し、ソケット接続権限は [ADR-0002](ADR-0002-uds-peercred-and-worker-journal.md) の `SO_PEERCRED` で強制する）
   - 2つの分離された Podman secret mount（`data-mwk` は `uid=10001,gid=10001,mode=0400`、`signing-kek` は `uid=10002,gid=10002,mode=0400`）
   - `/data` 配下を `podman unshare chown` により `db/`・`blobs/` (`10001:10001`, `0700`) と `keys/signing/`・`worker-journal/` (`10002:10002`, `0700`) へ分離。
4. 標準ランタイムは rootless Podman（デフォルト `crun`）とする。`--runtime krun` でもコンテナ起動と Bun 実行は確認できたが、OSS 標準手順の互換性・ドキュメント簡潔性を優先し、`krun` はホスト側の任意選択事項として扱う。

## 結果と限界
- **利点**: Application Process からの `SIGNING_KEK`、暗号化済み署名鍵、Worker ジャーナルへのアクセスが OS 権限で `EACCES` 拒否され、逆も同様に `DATA_MWK`・SQLite DB が `EACCES` 拒否される。コンテナ内にシェルが存在しないため RCE 後の探索コストも上がる。
- **限界**: この分離は同一コンテナ内の多層防御であり、コンテナ root またはホスト root 権限を持つ侵害者に対する強固な隔離ではない。より強い隔離には独立ホストまたは HSM/PKCS#11 等の外部境界が必要である。
