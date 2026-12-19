#!/bin/bash
# Fetch stage (network ENABLED, builder image). Downloads only; never runs
# project code: `cargo vendor` verifies every crate against Cargo.lock
# checksums, and `zig fetch` hashes each archive, which is compared with the
# hash pinned in vendor/libghostty-vt/build.zig.zon.
#   /og/src    read-only pristine upstream checkout
#   /og/cache  output: cargo vendor dir + zig package cache
set -euo pipefail
export RUSTUP_TOOLCHAIN=1.96.1 CARGO_HOME=/tmp/cargo-home ZIG_GLOBAL_CACHE_DIR=/og/cache/zig
mkdir -p "$CARGO_HOME" /og/cache/zig
cd /og/src
cargo vendor --locked --versioned-dirs /og/cache/vendor > /og/cache/cargo-vendor-config.toml
# Zig packages needed by `zig build -Demit-lib-vt` for this target. Lazy
# packages that the lib-vt build never requests are deliberately not fetched.
# zig 0.16 stores fetched packages in <project>/zig-pkg; fetch inside a scratch
# copy of the project manifest so the read-only source tree stays untouched.
mkdir -p /tmp/zproj && cp /og/src/vendor/libghostty-vt/build.zig /og/src/vendor/libghostty-vt/build.zig.zon /tmp/zproj/
cd /tmp/zproj
while read -r name url hash; do
  [ -z "$name" ] && continue
  got=$(zig fetch "$url")
  if [ "$got" != "$hash" ]; then echo "zig package $name hash mismatch: got $got want $hash" >&2; exit 1; fi
  echo "$name $hash ok"
done < /og/recipe/zig-packages.txt
rm -rf /og/cache/zig-pkg && cp -r /tmp/zproj/zig-pkg /og/cache/zig-pkg
# The engine reads and hashes the cache as the host user, which on a Linux
# host is not necessarily uid 1000: make everything world-readable (some
# crate archives carry 0600 files).
find /og/cache -mindepth 1 -user "$(id -u)" -exec chmod a+rX {} +
