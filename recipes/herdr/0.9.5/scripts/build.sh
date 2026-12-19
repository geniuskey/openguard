#!/bin/bash
# Build stage, Linux (network DISABLED, builder image for the target arch).
#   /og/src    read-write copy of the (patched) source
#   /og/cache  read-only output of fetch.sh
#   /og/target scratch volume for cargo's target dir
#   /og/out    build outputs
#   OG_TRIPLE  rust target triple (x86_64-unknown-linux-musl, aarch64-unknown-linux-musl)
set -euo pipefail
TRIPLE=${OG_TRIPLE:?}
export RUSTUP_TOOLCHAIN=1.96.1
# Writable, empty HOME on the tmpfs (the root filesystem is read-only).
export HOME=/tmp/home
mkdir -p "$HOME"
export CARGO_HOME=/tmp/cargo-home CARGO_TARGET_DIR=/og/target
export ZIG_GLOBAL_CACHE_DIR=/tmp/zig-cache ZIG_LOCAL_CACHE_DIR=/tmp/zig-local
export LIBGHOSTTY_VT_OPTIMIZE=ReleaseFast LIBGHOSTTY_VT_SIMD=true
linker_var="CARGO_TARGET_$(echo "$TRIPLE" | tr 'a-z-' 'A-Z_')_LINKER"
export "$linker_var=cc"
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:?}
export RUSTFLAGS="--remap-path-prefix=/og/src=/build/herdr --remap-path-prefix=/tmp/cargo-home=/cargo --remap-path-prefix=/og/cache/vendor=/cargo/vendor"
mkdir -p "$CARGO_HOME" "$ZIG_GLOBAL_CACHE_DIR"
# cargo: use the vendored crates only
printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "/og/cache/vendor"\n\n[net]\noffline = true\n' > "$CARGO_HOME/config.toml"
# zig writes into its global cache while building: work on a copy
cp -a /og/cache/zig/. "$ZIG_GLOBAL_CACHE_DIR/"
cd /og/src
rm -rf .zig-cache vendor/libghostty-vt/.zig-cache vendor/libghostty-vt/zig-out vendor/libghostty-vt/zig-pkg
cp -r /og/cache/zig-pkg vendor/libghostty-vt/zig-pkg
{ cat /opt/og-toolchain.txt; echo "target $TRIPLE"; echo "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"; echo "RUSTFLAGS=$RUSTFLAGS"; } > /og/out/toolchain.txt
cp /opt/og-packages.txt /og/out/builder-packages.txt
cargo build --release --locked --offline --target "$TRIPLE" -j "${OG_JOBS:-6}"
cp "$CARGO_TARGET_DIR/$TRIPLE/release/herdr" /og/out/herdr
if [ "${OG_RUN_TESTS:-0}" = "1" ]; then
  # Upstream unit tests for the modules the offline patches touch.
  set +e
  cargo test --release --locked --offline --target "$TRIPLE" -j "${OG_JOBS:-6}" -- \
    --test-threads 4 update:: detect::manifest_update remote:: cli::plugin app::tests build_info \
    > /og/out/unit-tests.txt 2>&1
  echo $? > /og/out/unit-tests.rc
fi
# Readable by the host user, whatever its uid.
find /og/out -mindepth 1 -user "$(id -u)" -exec chmod a+rX {} +
