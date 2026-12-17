#!/bin/sh
set -e
if [ -z "$ANDROID_NDK_HOME" ]; then
    echo "ANDROID_NDK_HOME is not set" >&2
    exit 1
fi
TOOLCHAIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$TOOLCHAIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN/aarch64-linux-android21-clang"
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=${HOME}=/build ${RUSTFLAGS:-}"
cargo build --release --target aarch64-linux-android
cp target/aarch64-linux-android/release/libseltran.so ../../src/main/jniLibs/arm64-v8a/libseltran.so
if [ -x "$TOOLCHAIN/llvm-strip" ]; then
    "$TOOLCHAIN/llvm-strip" --strip-unneeded ../../src/main/jniLibs/arm64-v8a/libseltran.so
fi
