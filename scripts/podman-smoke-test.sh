#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TMP_DIR="$ROOT_DIR/.poc-tmp/smoke"
DATA_DIR="$TMP_DIR/data"
SEC_DIR="$TMP_DIR/secrets"
CNAME="jc-prod-smoke"
IMAGE="${IMAGE:-localhost/japanese-contract:local}"

cleanup() {
  if [ "${SMOKE_OK:-0}" != "1" ]; then
    echo "--- Container logs on failure ---" >&2
    podman logs "$CNAME" 2>&1 || true
  fi
  podman rm -f "$CNAME" >/dev/null 2>&1 || true
  podman secret rm jc-smoke-data-mwk >/dev/null 2>&1 || true
  podman unshare rm -rf "$DATA_DIR" >/dev/null 2>&1 || rm -rf "$DATA_DIR" >/dev/null 2>&1 || true
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

cleanup
mkdir -p "$SEC_DIR" "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups"
chmod 700 "$SEC_DIR"

bun -e '
const fs = require("node:fs"), crypto = require("node:crypto");
fs.writeFileSync(process.argv[1], crypto.randomBytes(32).toString("hex"));
' "$SEC_DIR/data-mwk"
chmod 600 "$SEC_DIR/data-mwk"

podman secret create jc-smoke-data-mwk "$SEC_DIR/data-mwk" >/dev/null

podman unshare chown 10001:10001 "$DATA_DIR" "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups"
podman unshare chmod 0700 "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups"

start_container() {
  podman run -d --name "$CNAME" \
    -p 127.0.0.1:13000:3000 \
    --read-only \
    --cap-drop=ALL \
    --security-opt no-new-privileges \
    --pids-limit=128 \
    --memory=512m \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
    --secret jc-smoke-data-mwk,type=mount,target=/run/secrets/data-mwk,uid=10001,gid=10001,mode=0400 \
    -v "$DATA_DIR:/data" \
    -e EXPECTED_ORIGIN=http://127.0.0.1:13000 \
    -e RP_ID=127.0.0.1 \
    -e SECURE_COOKIES=false \
    "$IMAGE" >/dev/null
}

echo "=== 1. Starting production distroless container ==="
start_container
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost bun run "$ROOT_DIR/scripts/smoke-client.ts" --phase full --out-dir "$TMP_DIR"

echo "=== 2. Stopping, deleting, and recreating container with same /data + secrets ==="
podman rm -f "$CNAME" >/dev/null
start_container
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost bun run "$ROOT_DIR/scripts/smoke-client.ts" --phase after-restart --out-dir "$TMP_DIR"

SMOKE_OK=1
echo "=== Production Podman Smoke Test PASSED ==="
