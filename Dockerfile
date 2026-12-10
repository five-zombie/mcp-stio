# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /build

ENV RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo" \
    CFLAGS="-ffile-prefix-map=/usr/local/cargo=/cargo -ffile-prefix-map=/build=/src"

COPY Cargo.toml Cargo.lock rust-toolchain.toml logo.svg ./
COPY crates ./crates

RUN cargo build --release --locked --bin mcp-studio

FROM debian:bookworm-slim AS runtime

ARG APP_VERSION=0.1.0
ARG VCS_REF=dev

LABEL org.opencontainers.image.title="MCP Studio" \
      org.opencontainers.image.description="Single-binary Rust multi-agent MCP orchestration control plane" \
      org.opencontainers.image.source="https://github.com/five-zombie/mcp-stio" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 mcpstudio \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/mcp-studio --shell /usr/sbin/nologin --create-home mcpstudio \
    && mkdir -p /var/lib/mcp-studio /projects \
    && chown -R 10001:10001 /var/lib/mcp-studio /projects \
    && chmod 0700 /var/lib/mcp-studio

COPY --from=builder /build/target/release/mcp-studio /usr/local/bin/mcp-studio

ENV MCP_STUDIO_CONTROL_PLANE_HOST=0.0.0.0 \
    MCP_STUDIO_CONTROL_PLANE_PORT=8787 \
    MCP_STUDIO_DATA_DIR=/var/lib/mcp-studio \
    MCP_STUDIO_TRUSTED_DIRS=/projects \
    MCP_STUDIO_LOG_LEVEL=info \
    MALLOC_ARENA_MAX=2 \
    MALLOC_TRIM_THRESHOLD_=131072

USER 10001:10001
WORKDIR /var/lib/mcp-studio

EXPOSE 8787
VOLUME ["/var/lib/mcp-studio", "/projects"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD sh -c 'scheme=http; [ "${MCP_STUDIO_TLS_MODE:-off}" = "file" ] && scheme=https; curl -fsSk "${scheme}://127.0.0.1:${MCP_STUDIO_CONTROL_PLANE_PORT:-8787}/readyz" >/dev/null || exit 1'

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/mcp-studio"]
