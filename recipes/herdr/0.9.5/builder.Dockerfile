# Builder for herdr 0.9.5 on Linux (musl, static), matching the upstream
# release workflow: Rust 1.96.1 + Zig 0.16.0. One Dockerfile for both
# architectures: docker --platform linux/amd64 or linux/arm64 selects the
# base image from the pinned multi-arch index and sets TARGETARCH.
# Network is used only while this image is built and in scripts/fetch.sh;
# scripts/build.sh runs with --network none.
FROM rust:1.96.1-bookworm@sha256:a339861ae23e9abb272cea45dfafde21760d2ce6577a70f8a926153677902663
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools xz-utils \
 && rm -rf /var/lib/apt/lists/*
# Zig 0.16.0, checksums from https://ziglang.org/download/index.json (2026-04-13 release)
ADD --checksum=sha256:70e49664a74374b48b51e6f3fdfbf437f6395d42509050588bd49abe52ba3d00 \
    https://ziglang.org/download/0.16.0/zig-x86_64-linux-0.16.0.tar.xz /tmp/zig-amd64.tar.xz
ADD --checksum=sha256:ea4b09bfb22ec6f6c6ceac57ab63efb6b46e17ab08d21f69f3a48b38e1534f17 \
    https://ziglang.org/download/0.16.0/zig-aarch64-linux-0.16.0.tar.xz /tmp/zig-arm64.tar.xz
RUN set -e; case "$TARGETARCH" in \
      amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) echo "unsupported $TARGETARCH" >&2; exit 1 ;; esac; \
    rustup target add "$arch-unknown-linux-musl"; \
    rustup component add clippy rustfmt; \
    tar -C /opt -xJf "/tmp/zig-$TARGETARCH.tar.xz"; rm -f /tmp/zig-*.tar.xz; \
    ln -s "/opt/zig-$arch-linux-0.16.0/zig" /usr/local/bin/zig; \
    chmod -R a+rX /usr/local/rustup /usr/local/cargo
# The build runs as uid 1000. Tools such as ssh (used by upstream unit tests
# of remote attach, which never connect anywhere) need a passwd entry.
RUN useradd --uid 1000 --no-create-home --home-dir /tmp/home --shell /bin/sh builder
RUN { dpkg-query -W -f='${Package} ${Version}\n'; } > /opt/og-packages.txt \
 && { rustc -Vv; cargo -V; echo "zig $(zig version)"; } > /opt/og-toolchain.txt
