#!/bin/sh
# Compila linder-proot para el teléfono (desde WSL). Salida: out/libproot-rs.so
set -e
. ~/.cargo/env
cd "$(dirname "$0")"
chmod +x ndk-cc.sh
export CARGO_TARGET_DIR=$HOME/linder-proot-target
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$PWD/ndk-cc.sh
cargo build --release --target aarch64-linux-android "$@"
mkdir -p out
cp $CARGO_TARGET_DIR/aarch64-linux-android/release/linder-proot out/libproot-rs.so
ls -l out/libproot-rs.so
