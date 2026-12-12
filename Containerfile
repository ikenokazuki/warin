# Stage 1: Build minimal C PID 1 launcher and Linux SO_PEERCRED UDS helper
FROM docker.io/library/rust:1.99.1-bookworm AS c-builder
WORKDIR /build
COPY native/launcher.c /build/launcher.c
COPY native/uds_peercred.c /build/uds_peercred.c
RUN gcc -O2 -Wall -Wextra -Werror -o /build/launcher /build/launcher.c && \
    gcc -O2 -Wall -Wextra -Werror -shared -fPIC -o /build/libuds_peercred.so /build/uds_peercred.c

# Stage 2: Build frontend SPA and install production-only dependencies
FROM docker.io/oven/bun:1-slim@sha256:4c3ac64f41e0a47e28403789a63ecdca7987f322fa811bf5b3cb0f25f18443cc AS bun-builder
ARG SSL_CERT_FILE
WORKDIR /build
COPY package.json bun.lock tsconfig.json /build/
RUN bun install --frozen-lockfile
COPY src/ /build/src/
COPY web/ /build/web/
RUN bun run build:web

WORKDIR /prod
COPY package.json bun.lock /prod/
RUN bun install --frozen-lockfile --production

# Stage 3: Distroless runtime (no shell, no package manager, 2 isolated non-root UIDs via launcher)
FROM gcr.io/distroless/cc-debian13@sha256:6b56bab0e15e097d4483952af1192be10c81e71b6e0acf3d3fce609f170afe53
WORKDIR /app

COPY --from=bun-builder /usr/local/bin/bun /usr/local/bin/bun
COPY --from=c-builder /build/launcher /usr/local/bin/launcher
COPY --from=c-builder /build/libuds_peercred.so /usr/local/lib/libuds_peercred.so
COPY --from=bun-builder /prod/node_modules /app/node_modules
COPY --from=bun-builder /build/dist/public /app/dist/public
COPY package.json /app/package.json
COPY assets/ /app/assets/
COPY src/ /app/src/
COPY cli/ /app/cli/

ENV HOST=0.0.0.0 \
    PORT=3000 \
    STATIC_DIR=/app/dist/public \
    DATA_DIR=/data \
    UDS_SOCKET_PATH=/run/ipc/signer.sock \
    DATA_MWK_FILE=/run/secrets/data-mwk \
    SIGNING_KEK_FILE=/run/secrets/signing-kek \
    APP_ENTRYPOINT=/app/src/server.ts \
    WORKER_ENTRYPOINT=/app/src/signer-worker.ts

EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/launcher"]
