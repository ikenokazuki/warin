#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${1:-$HOME/contract-data}"
SECRETS_DIR="${2:-$HOME/contract-secrets}"

echo "Initializing data directory at: $DATA_DIR"
mkdir -p "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups"

# The server runs as UID 10001 inside the rootless Podman user namespace.
podman unshare chown 10001:10001 "$DATA_DIR" "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups"
podman unshare chmod 0700 "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups"

install -d -m 700 "$SECRETS_DIR"
if [ ! -f "$SECRETS_DIR/data-mwk" ]; then
  bun -e 'const c=require("node:crypto"),f=require("node:fs");f.writeFileSync(process.argv[1],c.randomBytes(32).toString("hex"));' "$SECRETS_DIR/data-mwk"
  chmod 600 "$SECRETS_DIR/data-mwk"
  echo "Generated $SECRETS_DIR/data-mwk (back this up separately!)"
fi

if ! podman secret exists contract-data-mwk 2>/dev/null; then
  podman secret create contract-data-mwk "$SECRETS_DIR/data-mwk"
fi

echo "Done. Secret contract-data-mwk is ready."
