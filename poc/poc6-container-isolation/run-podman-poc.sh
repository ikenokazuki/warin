#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
TMP_DIR="$ROOT_DIR/.poc-tmp/poc6"
DATA_DIR="$TMP_DIR/data"
SEC_DIR="$TMP_DIR/secrets"

cleanup() {
  podman secret rm poc-data-mwk >/dev/null 2>&1 || true
  podman secret rm poc-signing-kek >/dev/null 2>&1 || true
  podman unshare rm -rf "$DATA_DIR" >/dev/null 2>&1 || rm -rf "$DATA_DIR" >/dev/null 2>&1 || true
  rm -rf "$SEC_DIR"
}
trap cleanup EXIT

cleanup
mkdir -p "$SEC_DIR" "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/keys/signing" "$DATA_DIR/worker-journal"
chmod 700 "$SEC_DIR"

bun -e '
const fs = require("node:fs");
const crypto = require("node:crypto");
fs.writeFileSync(process.argv[1], crypto.randomBytes(32).toString("hex"));
fs.writeFileSync(process.argv[2], crypto.randomBytes(32).toString("hex"));
' "$SEC_DIR/data-mwk" "$SEC_DIR/signing-kek"
chmod 600 "$SEC_DIR/data-mwk" "$SEC_DIR/signing-kek"

podman secret create poc-data-mwk "$SEC_DIR/data-mwk" >/dev/null
podman secret create poc-signing-kek "$SEC_DIR/signing-kek" >/dev/null

# Map subdirectory ownership inside rootless user namespace
podman unshare chown 10001:10001 "$DATA_DIR/db" "$DATA_DIR/blobs"
podman unshare chmod 0700 "$DATA_DIR/db" "$DATA_DIR/blobs"
podman unshare chown 10002:10002 "$DATA_DIR/keys/signing" "$DATA_DIR/worker-journal"
podman unshare chmod 0700 "$DATA_DIR/keys/signing" "$DATA_DIR/worker-journal"

echo "=== Running distroless 2-UID container under rootless Podman (crun) ==="
podman run --rm \
  --read-only \
  --cap-drop=ALL \
  --cap-add=SETUID \
  --cap-add=SETGID \
  --security-opt no-new-privileges \
  --pids-limit=128 \
  --memory=512m \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --tmpfs /run/ipc:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
  --secret poc-data-mwk,type=mount,target=/run/secrets/data-mwk,uid=10001,gid=10001,mode=0400 \
  --secret poc-signing-kek,type=mount,target=/run/secrets/signing-kek,uid=10002,gid=10002,mode=0400 \
  -v "$DATA_DIR:/data" \
  -e POC_RUN_INTRUDER=1 \
  localhost/jp-contract-poc6:test

echo "=== PoC-6 crun verification PASSED ==="
