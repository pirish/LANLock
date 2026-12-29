# Multi-stage, multi-target Dockerfile for LAN Lock services:
#   docker build --target lanlock-server   -t lanlock-server .
#   docker build --target lanlock-beacon   -t lanlock-beacon .
#   docker build --target lanlock-watchdog -t lanlock-watchdog .

FROM rust:1.86-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
COPY crates ./crates

RUN cargo build --release \
      -p lanlock-server \
      -p lanlock-tui \
      -p lanlock-beacon \
      -p lanlock-watchdog

# -------------------- Minimal Runtime Base --------------------
FROM debian:bookworm-slim AS runtime-base

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 lanlock \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin --no-create-home lanlock

# -------------------- lanlock-server (+ lanlock-tui for exec admin) --------------------
FROM runtime-base AS lanlock-server

LABEL org.opencontainers.image.title="lanlock-server" \
      org.opencontainers.image.description="LAN Lock local split-secret unlock server, Web UI & TUI" \
      org.opencontainers.image.source="https://github.com/pirish/LANLock" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=builder /src/target/release/lanlock-server /usr/local/bin/lanlock-server
COPY --from=builder /src/target/release/lanlock-tui /usr/local/bin/lanlock-tui
RUN install -d -o 10001 -g 10001 -m 0700 /var/lib/lanlock-server

USER 10001:10001
VOLUME ["/var/lib/lanlock-server"]
EXPOSE 7443 8443

ENTRYPOINT ["/usr/local/bin/lanlock-server"]
CMD ["run", "--data-dir", "/var/lib/lanlock-server", "--bind", "0.0.0.0:7443", "--webui-bind", "0.0.0.0:8443"]

# -------------------- lanlock-beacon --------------------
FROM runtime-base AS lanlock-beacon

LABEL org.opencontainers.image.title="lanlock-beacon" \
      org.opencontainers.image.description="LAN Lock off-site split-secret interactive beacon" \
      org.opencontainers.image.source="https://github.com/pirish/LANLock" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=builder /src/target/release/lanlock-beacon /usr/local/bin/lanlock-beacon
RUN install -d -o 10001 -g 10001 -m 0700 /var/lib/lanlock-beacon

USER 10001:10001
VOLUME ["/var/lib/lanlock-beacon"]
EXPOSE 8443

ENTRYPOINT ["/usr/local/bin/lanlock-beacon"]
CMD ["--bind", "0.0.0.0:8443", "--db-path", "/var/lib/lanlock-beacon/lanlock-beacon.db", "--audit-path", "/var/lib/lanlock-beacon/audit.jsonl"]

# -------------------- lanlock-watchdog --------------------
FROM runtime-base AS lanlock-watchdog

LABEL org.opencontainers.image.title="lanlock-watchdog" \
      org.opencontainers.image.description="LAN Lock standalone verification watchdog & automated dead-man switch" \
      org.opencontainers.image.source="https://github.com/pirish/LANLock" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=builder /src/target/release/lanlock-watchdog /usr/local/bin/lanlock-watchdog
RUN install -d -o 10001 -g 10001 -m 0700 /var/lib/lanlock-watchdog

USER 10001:10001
VOLUME ["/var/lib/lanlock-watchdog"]
EXPOSE 8553

ENTRYPOINT ["/usr/local/bin/lanlock-watchdog"]
CMD ["run", "--data-dir", "/var/lib/lanlock-watchdog", "--bind", "0.0.0.0:8553"]
