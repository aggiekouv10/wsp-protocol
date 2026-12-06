# syntax=docker/dockerfile:1
# Multi-stage production container for WSP-TP (`wsp serve`, `wsp tunnel`, `wsp ai-gateway`, `wsp doctor`).
# Final image contains only the stripped static-linked Rust binary + shared C-ABI library (~20 MB).

FROM rust:1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    cmake \
    clang \
    nasm \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src
COPY sdk/c/wsp.h ./sdk/c/wsp.h

RUN cargo build --release --bins --lib

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin wsp

COPY --from=builder /src/target/release/wsp /usr/local/bin/wsp
COPY --from=builder /src/target/release/libwsp.so /usr/local/lib/libwsp.so
COPY --from=builder /src/sdk/c/wsp.h /usr/local/include/wsp.h

RUN ldconfig

USER wsp
EXPOSE 4430/udp 4431/tcp 8080/tcp 11434/tcp

ENTRYPOINT ["/usr/local/bin/wsp"]
CMD ["doctor"]
