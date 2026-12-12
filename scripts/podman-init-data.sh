#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${1:-$HOME/contract-data}"
SECRETS_DIR="${2:-$HOME/contract-secrets}"

echo "Initializing data directory at: $DATA_DIR"
mkdir -p "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups" \
         "$DATA_DIR/keys/signing" "$DATA_DIR/worker-journal"

# Split directory ownership inside rootless Podman user namespace:
#   UID 10001 (Application Process): db, blobs, evidence, backups
#   UID 10002 (Signer Worker): keys/signing, worker-journal
podman unshare chown 10001:10001 "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups"
podman unshare chmod 0700 "$DATA_DIR/db" "$DATA_DIR/blobs" "$DATA_DIR/evidence" "$DATA_DIR/backups"
podman unshare chown 10002:10002 "$DATA_DIR/keys/signing" "$DATA_DIR/worker-journal"
podman unshare chmod 0700 "$DATA_DIR/keys/signing" "$DATA_DIR/worker-journal"

install -d -m 700 "$SECRETS_DIR"
if [ ! -f "$SECRETS_DIR/data-mwk" ]; then
  bun -e 'const c=require("node:crypto"),f=require("node:fs");f.writeFileSync(process.argv[1],c.randomBytes(32).toString("hex"));' "$SECRETS_DIR/data-mwk"
  chmod 600 "$SECRETS_DIR/data-mwk"
  echo "Generated $SECRETS_DIR/data-mwk (back this up separately!)"
fi
if [ ! -f "$SECRETS_DIR/signing-kek" ]; then
  bun -e 'const c=require("node:crypto"),f=require("node:fs");f.writeFileSync(process.argv[1],c.randomBytes(32).toString("hex"));' "$SECRETS_DIR/signing-kek"
  chmod 600 "$SECRETS_DIR/signing-kek"
  echo "Generated $SECRETS_DIR/signing-kek (back this up separately!)"
fi

if ! podman secret exists contract-data-mwk 2>/dev/null; then
  podman secret create contract-data-mwk "$SECRETS_DIR/data-mwk"
fi
if ! podman secret exists contract-signing-kek 2>/dev/null; then
  podman secret create contract-signing-kek "$SECRETS_DIR/signing-kek"
fi

echo "Done. Secrets contract-data-mwk and contract-signing-kek are ready."
