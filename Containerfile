# Stage 1: Build frontend SPA and install production-only dependencies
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

# Stage 2: Distroless runtime (no shell, no package manager, one non-root process)
FROM gcr.io/distroless/cc-debian13@sha256:6b56bab0e15e097d4483952af1192be10c81e71b6e0acf3d3fce609f170afe53
WORKDIR /app

COPY --from=bun-builder /usr/local/bin/bun /usr/local/bin/bun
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
    DATA_MWK_FILE=/run/secrets/data-mwk

USER 10001:10001
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/bun", "run", "/app/src/server.ts"]
