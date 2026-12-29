#!/bin/sh
# build_rust_ukp.sh — 构建「C 主程序 + Rust 模块」混合 CLI。
#
# 同一份 C 源码用 -DUK_WITH_RUST_UKP 条件编译接入 Rust 侧的 UKP 解析/校验、
# AVC 决策、查询类切片、ukl 汇编器与 AArch64 编码内核 (阶段 1 第一~四步 /
# 阶段 2 第一步), 头由真 cbindgen 生成。既有纯 C 的 build/ukernel 行为不变,
# 回归项数随环境而变, 以 run_tests.sh 实际输出为准;对纯 C 参照与混合 CLI 都是全绿。
#
# 产物:
#   build/ukernel-rs                     宿主混合 CLI (开发期对拍)
#   build/arm64-v8a/ukernel-rs          NDK 静态 ELF64 AArch64 (目标 ABI arm64-v8a)
#   build/jni/libukernel_jni.so         宿主混合 JNI 共享库 (阶段 3 第一步)
#   build/jni/jni_harness               宿主混合 JNI 探针 (mock JNIEnv)
set -e
cd "$(dirname "$0")/.."
ROOT=$(pwd)
P="$ROOT/build/rust-toolchain"
CB="$P/bin/cbindgen"
CARGO="$P/bin/cargo"
[ -x "$CB" ] && [ -x "$CARGO" ] || { echo "先跑 sh tools/deploy_rust.sh" >&2; exit 1; }
export PATH="$P/bin:$PATH"

echo "==> cbindgen 生成头"
"$CB" --config "$ROOT/rust/cbindgen.toml" \
      --output "$ROOT/rust/include/ukernel_rust_poc.h" "$ROOT/rust/src/lib.rs"

echo "==> cargo build (宿主 + aarch64-linux-android)"
"$CARGO" build --release --manifest-path "$ROOT/rust/Cargo.toml"
"$CARGO" build --release --manifest-path "$ROOT/rust/Cargo.toml" \
        --target aarch64-linux-android

COMMON="-std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -DUK_WITH_RUST_UKP"
# 宿主 gcc 对既有 C 代码的单行多语句风格会报 -Wmisleading-indentation /
# -Wformat-truncation (NDK clang 目标构建零 warning); 仅屏蔽这两类历史噪声,
# 不影响目标 ABI 产物, 其余 warning 仍会中断不了但会显示。
GCC_NOISE="-Wno-misleading-indentation -Wno-format-truncation"
INC="-Isrc -Irust/include"
SRC="src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c"

echo "==> 宿主混合 CLI"
gcc $COMMON $GCC_NOISE $INC -o "$ROOT/build/ukernel-rs" $SRC \
    "$ROOT/rust/target/release/libukernel_rust_poc.a" -lm -lpthread -ldl
file -b "$ROOT/build/ukernel-rs" | cut -c1-70

NDK="${UK_NDK:-${ANDROID_NDK_HOME:-$ROOT/build/android-ndk-r25c}}"
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
Q="$ROOT/build/qemu-tools/bin/qemu-aarch64-static"
if [ -x "$CC" ] && [ -x "$Q" ]; then
    echo "==> NDK AArch64 静态混合 CLI"
    "$CC" $COMMON $INC -static -o "$ROOT/build/arm64-v8a/ukernel-rs" $SRC \
        "$ROOT/rust/target/aarch64-linux-android/release/libukernel_rust_poc.a" \
        "$ROOT/tools/arm64_tls_align.s" -lm
    file -b "$ROOT/build/arm64-v8a/ukernel-rs" | cut -c1-70
    RE="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
    "$RE" -l "$ROOT/build/arm64-v8a/ukernel-rs" | grep '^  TLS' | head -1
    echo "==> QEMU 实跑 --ukp-rs-check"
    "$Q" "$ROOT/build/arm64-v8a/ukernel-rs" --ukp-rs-check build/policies/android37.ukp
else
    echo "SKIP NDK/QEMU 缺失: 仅产出宿主混合 CLI"
fi
echo "==> 阶段 1 混合 CLI 构建完成"

echo "==> 阶段 3 第一步: 宿主混合 JNI 库 + harness (JSON 构建层走 Rust)"
mkdir -p "$ROOT/build/jni"
JNI_INC="-Isrc -Irust/include -Itools/jni_stubs"
JNI_RS="$ROOT/rust/target/release/libukernel_rust_poc.a"
gcc $COMMON $GCC_NOISE $JNI_INC -fPIC -shared -Dmain=ukernel_cli_main \
    -o "$ROOT/build/jni/libukernel_jni.so" \
    jni/ukernel_jni.c src/uk_arm64.c src/uk_arm64_asm.c "$JNI_RS" -lm
gcc $COMMON $GCC_NOISE $JNI_INC -Dmain=ukernel_cli_main \
    -c -o "$ROOT/build/jni/ukj.o" jni/ukernel_jni.c
gcc -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L $JNI_INC \
    -c -o "$ROOT/build/jni/jh.o" tools/jni_harness.c
gcc $COMMON $GCC_NOISE $JNI_INC -o "$ROOT/build/jni/jni_harness" \
    "$ROOT/build/jni/jh.o" "$ROOT/build/jni/ukj.o" \
    src/uk_arm64.c src/uk_arm64_asm.c "$JNI_RS" -lm
echo "==> 宿主混合 JNI: $(file -b "$ROOT/build/jni/libukernel_jni.so" | cut -c1-70)"
"$ROOT/build/jni/jni_harness" profiles | head -c 100; echo
