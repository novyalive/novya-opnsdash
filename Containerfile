# Single binary with the embedded web interface (ADR 0003). Works with Docker and Podman:
#   docker build -t opnsdash -f Containerfile .

FROM --platform=$BUILDPLATFORM docker.io/library/node:24-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json web/.npmrc ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM docker.io/library/rust:1-bookworm AS bin
WORKDIR /src
COPY Cargo.toml Cargo.lock build.rs ./
COPY src src
COPY migrations migrations
# Embedded in the binary: the guided registration serves them.
COPY acl/install-acl.sh acl/register-tunnel.sh acl/
COPY --from=web /web/build web/build
RUN cargo build --release --locked && mkdir -p /data

FROM gcr.io/distroless/cc-debian12:nonroot
LABEL org.opencontainers.image.title="novya-opnsdash" \
      org.opencontainers.image.description="Read-only dashboard for a fleet of OPNsense firewalls" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"
COPY --from=bin /src/target/release/opnsdash /usr/local/bin/opnsdash
COPY --from=bin --chown=65532:65532 /data /data
COPY LICENSE /LICENSE
# 8081 (registration links) and 51820/udp are used only when the Tunnel is on (ADR 0005).
ENV OPNSDASH_LISTEN=0.0.0.0:8080 \
    OPNSDASH_TUNNEL_LINK_LISTEN=0.0.0.0:8081 \
    OPNSDASH_DB=/data/opnsdash.db
VOLUME /data
EXPOSE 8080 8081 51820/udp
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/opnsdash"]
