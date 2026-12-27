#!/usr/bin/env bash
# 构建 Rust 原生 PTY 库 → app/src/main/jniLibs/arm64-v8a/
#
#   libpty.so           ← rust/crates/pty         （App 进程内终端，JNI com.seltran.data.Pty）
#   libseltran_pty.so   ← rust/crates/seltran-pty（shell 服务端，纯 C ABI + JNI PtyNative）
#   libseltran_js.so    ← rust/crates/seltran-js （脚本匣/工作流 JS 引擎，无 GC arena，JNI JsEngine）
#
# 工具链：Rust stable（2026-12 实测 rustc 1.101.0）+ edition 2024 + jni 0.22.5 + libc 0.2.192
# 目标  ：aarch64-linux-android，API 26（minSdk 26；forkpty / execvpe 均在 API 26 libc 中）
#
# Windows 宿主说明：
#   本机 MSVC Build Tools 缺 Windows SDK（kernel32.lib 等），宿主 proc-macro/build script
#   没法用 msvc 宿主链接；改用同一版本号的 stable-x86_64-pc-windows-gnu 工具链，
#   宿主链接器用 rustup 自带的 rust-lld + rust-mingw 自包含库（不需要装 MinGW）。
#   Android 目标仍由 NDK clang 链接（clang --target=aarch64-linux-android26）。
#
# 用法：bash scripts/build-rust-native.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUST_DIR="$ROOT/rust"
OUT_DIR="$ROOT/app/src/main/jniLibs/arm64-v8a"
TARGET="aarch64-linux-android"
API=26
HOST_OS="$(uname -s)"

to_posix() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -u "$1"; else printf '%s\n' "$1"; fi
}
to_mixed() {
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s\n' "$1"; fi
}

# ── 1) 找 NDK（ANDROID_NDK_HOME 优先，否则从 SDK 下选最新版本）────────────────
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -n "$NDK" ]; then NDK="$(to_posix "$NDK")"; fi
if [ -z "$NDK" ] || [ ! -d "$NDK/toolchains/llvm/prebuilt" ]; then
    NDK=""
    SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
    if [ -n "$SDK" ]; then SDK="$(to_posix "$SDK")"; fi
    for cand in "$SDK" "/d/Android/Sdk" "$HOME/Android/Sdk" "$HOME/AppData/Local/Android/Sdk" "/c/Android/Sdk"; do
        [ -n "$cand" ] || continue
        if [ -d "$cand/ndk" ]; then
            ver="$(ls -1 "$cand/ndk" | sort -V | tail -1)"
            if [ -n "$ver" ] && [ -d "$cand/ndk/$ver/toolchains/llvm/prebuilt" ]; then
                NDK="$cand/ndk/$ver"
                break
            fi
        fi
    done
fi
[ -n "$NDK" ] || { echo "✘ 找不到 Android NDK；请设 ANDROID_NDK_HOME" >&2; exit 1; }

case "$HOST_OS" in
    MINGW*|MSYS*|CYGWIN*) HOST_TAG="windows-x86_64" ;;
    Linux)                HOST_TAG="linux-x86_64" ;;
    Darwin)               HOST_TAG="darwin-x86_64" ;;
    *) echo "✘ 不支持的宿主系统: $HOST_OS" >&2; exit 1 ;;
esac

CLANG="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin/clang"
[ -x "$CLANG" ] || CLANG="${CLANG}.exe"
[ -x "$CLANG" ] || { echo "✘ 找不到 NDK clang: $CLANG" >&2; exit 1; }
CLANG_CFG="$(to_mixed "$CLANG")"

# ── 2) 选 Rust 工具链 ────────────────────────────────────────────────────────
export PATH="$HOME/.cargo/bin:$PATH"
if [ "$HOST_TAG" = "windows-x86_64" ]; then
    RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-stable-x86_64-pc-windows-gnu}"
    command -v rustup >/dev/null 2>&1 || { echo "✘ 找不到 rustup" >&2; exit 1; }
    # GNU 宿主：用 Rust 自带 rust-lld + rust-mingw 自包含 import 库
    export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C linker=rust-lld"
else
    RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-stable}"
fi

# NDK clang 作为 Android 目标链接器：--target 决定 sysroot/API 级
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG_CFG"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=--target=${TARGET}${API}"

# ── 3) 编译 ─────────────────────────────────────────────────────────────────
cd "$RUST_DIR"
RUSTC_VER="$(rustup run "$RUST_TOOLCHAIN" rustc --version)"
echo "▶ $RUSTC_VER"
echo "▶ NDK: $NDK"
echo "▶ linker: $CLANG_CFG (--target=${TARGET}${API})"
# seltranbox-runtime 是 PC/服务端宿主（reqwest native-tls → openssl-sys），不进 Android 目标；
# 其余 workspace crate（pty / seltran-pty / seltran-js / …）全量编给 aarch64-linux-android。
rustup run "$RUST_TOOLCHAIN" cargo build --release --locked --target "$TARGET" \
    --workspace --exclude seltranbox-runtime

# ── 4) 落到 jniLibs（AGP 以 lib/arm64-v8a/*.so 打进 APK）──────────────────────
mkdir -p "$OUT_DIR"
for name in libpty.so libseltran_pty.so libseltran_js.so; do
    src="$RUST_DIR/target/$TARGET/release/$name"
    [ -f "$src" ] || { echo "✘ 缺少产物: $src" >&2; exit 1; }
    cp -f "$src" "$OUT_DIR/$name"
    echo "✔ $OUT_DIR/$name  $(stat -c %s "$OUT_DIR/$name") B  $(sha256sum "$OUT_DIR/$name" | cut -d' ' -f1)"
done
echo "✔ Rust native 构建完成"
