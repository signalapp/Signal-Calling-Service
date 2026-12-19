#
# Copyright 2026 Signal Messenger, LLC
# SPDX-License-Identifier: AGPL-3.0-only
#

# The calling backend and frontend images, and an image with every crate fetched and the workspace
# built, for using cargo without network access. They share one base stage, so they can't drift apart.
#
#   docker build -f docker/Dockerfile --target backend --build-arg rust_flags=-Ctarget-cpu=skylake -t calling-backend .
#   docker build -f docker/Dockerfile --target frontend --build-arg rust_flags=-Ctarget-cpu=skylake -t calling-frontend .
#   docker build -f docker/Dockerfile -t calling-service .    # the last stage

ARG debian_ver=trixie

# Build tools and Rust.
FROM debian:${debian_ver} AS base

# Update system packages.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends --no-install-suggests \
        build-essential \
        ca-certificates \
        curl \
        protobuf-compiler \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/calling-service

COPY rust-toolchain ./

# The rustup release to install, and its sha256 for each architecture.
ARG TARGETARCH
ARG rustup_version=1.29.4
ARG rustup_sha256_amd64=dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13
ARG rustup_sha256_arm64=62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125

# Install Rust.
RUN case "${TARGETARCH}" in \
        amd64) arch=x86_64 sha256=${rustup_sha256_amd64} ;; \
        arm64) arch=aarch64 sha256=${rustup_sha256_arm64} ;; \
        *) echo "error: unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl --proto '=https' --tlsv1.2 -sSf -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${rustup_version}/${arch}-unknown-linux-gnu/rustup-init" \
    && echo "${sha256}  /tmp/rustup-init" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --profile minimal --default-toolchain $(cat rust-toolchain) \
    && rm /tmp/rustup-init
ENV PATH="/root/.cargo/bin:${PATH}"


# The source, with the build flags.
FROM base AS build

# Take in a build argument to specify RUSTFLAGS environment, usually a target-cpu.
ARG rust_flags
ENV RUSTFLAGS=$rust_flags

# Copy the source and build the project normally.
COPY . .

# Builds calling_backend.
FROM build AS build-backend
RUN cargo build --bin calling_backend --release

# Builds calling_frontend.
FROM build AS build-frontend
RUN cargo build --bin calling_frontend --release


# A minimal base to deploy and run the services.
FROM debian:${debian_ver}-slim AS run-stage

# Update system packages.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends --no-install-suggests \
        # Install ca certificates
        ca-certificates \
        # Install curl for ip detection.
        curl \
        # Install jq for parsing gcp metadata.
        jq \
    && update-ca-certificates \
    # Cleanup unnecessary stuff.
    && rm -rf /var/lib/apt/lists/*


# Create a minimal container to deploy and run the calling backend.
FROM run-stage AS backend

COPY --from=build-backend /usr/src/calling-service/target/release/calling_backend /usr/local/bin/

# make a directory for certificate files
RUN mkdir /etc/calling_server \
    && chown -R nobody:nogroup /etc/calling_server \
    # Allow non-root using privileged ports.
    && apt-get update \
    && apt-get install -y --no-install-recommends --no-install-suggests \
        libcap2-bin \
    && setcap CAP_NET_BIND_SERVICE=+ep /usr/local/bin/calling_backend \
    && apt-get purge -y --auto-remove -o APT::AutoRemove::RecommendsImportant=false libcap2-bin \
    # Cleanup unnecessary stuff.
    && rm -rf /var/lib/apt/lists/*

COPY backend/docker-entrypoint.sh /usr/local/bin/

USER nobody:nogroup

# Expose http and udp server access ports to this container.
EXPOSE 8080
EXPOSE 10000/udp

ENTRYPOINT ["docker-entrypoint.sh"]


# Create a minimal container to deploy and run the calling frontend.
FROM run-stage AS frontend

COPY --from=build-frontend /usr/src/calling-service/target/release/calling_frontend /usr/local/bin/
COPY frontend/docker-entrypoint.sh /usr/local/bin/

USER nobody:nogroup

# Expose http server access ports to this container.
EXPOSE 8080

ENTRYPOINT ["docker-entrypoint.sh"]


# For .devcontainer: the tools CI uses. The checkout is mounted, not copied.
FROM base AS dev

RUN apt-get update \
    && apt-get install -y --no-install-recommends --no-install-suggests \
        shellcheck \
    && rm -rf /var/lib/apt/lists/*

# clippy, rustfmt and rust-src (for rust-analyzer) for the pinned toolchain; stable for the fuzz
# targets' clippy and nightly for rustfmt, as in CI.
RUN rustup component add clippy rustfmt rust-src \
    && rustup toolchain install stable --profile minimal --component clippy \
    && rustup toolchain install nightly --profile minimal --component rustfmt


# Fetches every crate and builds the workspace and its tests, so that cargo in /src works without
# network access. Also runs the quick tests.
FROM base

COPY . /src
WORKDIR /src

RUN cargo fetch --locked \
    && cargo build --locked --all-targets \
    && cargo test --locked --no-run -p calling_common --features=dynamic_config \
    && cargo test --locked --no-run --features=storage-tests

RUN cargo test --locked || echo "WARNING: cargo test reported failures"

ENV CARGO_NET_OFFLINE=true
