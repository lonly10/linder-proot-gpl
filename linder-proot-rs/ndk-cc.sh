#!/bin/sh
# Enlazador para aarch64-linux-android: clang de WSL + sysroot del NDK de Windows + ld.lld de Rust.
N=${ANDROID_NDK_TOOLCHAIN:?Define ANDROID_NDK_TOOLCHAIN (ruta a toolchains/llvm/prebuilt/<host> del NDK 27)}
LLD=$(ls -d ~/.rustup/toolchains/*/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld | head -1)
exec clang --target=aarch64-linux-android24 --sysroot=$N/sysroot -resource-dir=$N/lib/clang/18 \
  -B"$LLD" -fuse-ld=lld -L$N/lib/clang/18/lib/linux/aarch64 "$@"
