# Builder for herdr 0.9.5 (linux/aarch64, musl), matching the upstream
# release workflow: Rust 1.96.1 + Zig 0.16.0, target aarch64-unknown-linux-musl.
# Network is used only while this image is built and in scripts/fetch.sh;
# scripts/build.sh runs with --network none.
FROM rust:1.96.1-bookworm@sha256:a339861ae23e9abb272cea45dfafde21760d2ce6577a70f8a926153677902663
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools xz-utils \
 && rm -rf /var/lib/apt/lists/*
RUN rustup target add aarch64-unknown-linux-musl \
 && rustup component add clippy rustfmt
# Zig 0.16.0, checksum from https://ziglang.org/download/index.json (2026-04-13 release)
ADD --checksum=sha256:ea4b09bfb22ec6f6c6ceac57ab63efb6b46e17ab08d21f69f3a48b38e1534f17 \
    https://ziglang.org/download/0.16.0/zig-aarch64-linux-0.16.0.tar.xz /tmp/zig.tar.xz
RUN tar -C /opt -xJf /tmp/zig.tar.xz && rm /tmp/zig.tar.xz \
 && ln -s /opt/zig-aarch64-linux-0.16.0/zig /usr/local/bin/zig \
 && chmod -R a+rX /usr/local/rustup /usr/local/cargo
# The build runs as uid 1000. Tools such as ssh (used by upstream unit tests
# of remote attach, which never connect anywhere) need a passwd entry.
RUN useradd --uid 1000 --no-create-home --home-dir /tmp/home --shell /bin/sh builder
RUN { dpkg-query -W -f='${Package} ${Version}\n'; } > /opt/og-packages.txt \
 && { rustc -Vv; cargo -V; echo "zig $(zig version)"; } > /opt/og-toolchain.txt
