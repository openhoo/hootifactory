# syntax=docker/dockerfile:1
# Multi-stage build for the Hootifactory binaries (single image).
# The same image runs the API (default), the scan worker, the mail worker, or
# the one-shot migration runner — selected by overriding the container command.
#
# Layer caching follows the cargo-chef pattern: `prepare` captures a recipe of
# the workspace dependency graph, `cook` builds all dependencies in their own
# cacheable layer, and only then are the workspace sources compiled.
# cargo-chef is installed from crates.io at a pinned version (`--locked`)
# instead of pulled as a prebuilt image.

FROM rust:1.95-bookworm@sha256:4c2fd73ef19c5ef9d54bee03b06b2839a392604fbfcd578ed948b71b37c1d7fb AS chef
RUN cargo install cargo-chef --version 0.1.78 --locked

FROM rust:1.95-bookworm@sha256:4c2fd73ef19c5ef9d54bee03b06b2839a392604fbfcd578ed948b71b37c1d7fb AS planner
COPY --from=chef /usr/local/cargo/bin/cargo-chef /usr/local/cargo/bin/cargo-chef
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

FROM rust:1.95-bookworm@sha256:4c2fd73ef19c5ef9d54bee03b06b2839a392604fbfcd578ed948b71b37c1d7fb AS deps
COPY --from=chef /usr/local/cargo/bin/cargo-chef /usr/local/cargo/bin/cargo-chef
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json

FROM rust:1.95-bookworm@sha256:4c2fd73ef19c5ef9d54bee03b06b2839a392604fbfcd578ed948b71b37c1d7fb AS builder
COPY --from=chef /usr/local/cargo/bin/cargo-chef /usr/local/cargo/bin/cargo-chef
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# The dependency layer above is reused unless the recipe changes; this step
# compiles only the workspace crates themselves.
COPY --from=deps /app/target /app/target
RUN cargo build --release \
    --bin hooti-api \
    --bin hooti-scan-worker \
    --bin hooti-mail-worker \
    --bin hooti-migrate

FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171 AS runtime
# bookworm-slim ships neither curl nor wget; curl is required for the
# HEALTHCHECK below (and ca-certificates for outbound TLS).
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder \
     /app/target/release/hooti-api \
     /app/target/release/hooti-scan-worker \
     /app/target/release/hooti-mail-worker \
     /app/target/release/hooti-migrate \
     /usr/local/bin/
RUN groupadd --gid 10001 nonroot \
 && useradd --uid 10001 --gid nonroot --no-create-home --home-dir /nonexistent nonroot
ENV API_HOST=0.0.0.0 \
    API_PORT=3000
USER nonroot
EXPOSE 3000
# Readiness endpoint verifies DB connectivity.
HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD curl -fsS "http://127.0.0.1:${API_PORT:-3000}/readyz" || exit 1
CMD ["hooti-api"]
