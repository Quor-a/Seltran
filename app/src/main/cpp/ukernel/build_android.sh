#!/bin/sh
# build_android.sh — 用 Android NDK 交叉编译出「安卓层可直接执行」的静态可执行文件
# 需要: ANDROID_NDK_HOME 或 ANDROID_NDK_ROOT 指向 NDK r23+
set -e
cd "$(dirname "$0")"
NDK="${ANDROID_NDK_HOME:-$ANDROID_NDK_ROOT}"
if [ -z "$NDK" ]; then
  echo "请设置 ANDROID_NDK_HOME (Android NDK r23+)" >&2; exit 1
fi
# HOST 是 NDK 预编译工具链的「宿主」目录名 (NDK 固定为 linux-x86_64),
# 与目标 ABI 无关; 本项目唯一目标由下方 ABI=arm64-v8a / aarch64-linux-android 决定。
HOST=$(uname -s | tr 'A-Z' 'a-z')-x86_64
BIN="$NDK/toolchains/llvm/prebuilt/$HOST/bin"
API="${UK_API:-26}"
OUT=build/android
mkdir -p "$OUT"
python3 tools/gen_profiles.py profiles.json src/uk_profiles.h
python3 tools/ukp_pack.py --all policies/android_base.cil -o "$OUT/policies"

for ABI in arm64-v8a; do
  case "$ABI" in
    arm64-v8a) TGT=aarch64-linux-android ;;
    *) echo "本项目只支持 arm64-v8a" >&2; exit 1 ;;
  esac
  CC="$BIN/${TGT}${API}-clang"
  [ -x "$CC" ] || { echo "缺少 $CC，构建失败（不假装成功）" >&2; exit 1; }
  echo "==> $ABI ($TGT$API)"
  # arm64-v8a 静态可执行文件需 PT_TLS p_align>=64 (AArch64 Bionic 约束);
  # arm64_tls_align.s 只提供 64 字节对齐的 .tdata 节, 不引入任何代码。
  "$CC" -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -Isrc \
        -DUK_WITH_X86 -static -o "$OUT/ukernel-$ABI" src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c src/uk_x86.c src/uk_macho.c \
        tools/arm64_tls_align.s -lm || { echo "警告: 静态链接失败，回退为 PIE 动态可执行文件（产物性质已改变）" >&2; \
  "$CC" -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -Isrc \
        -DUK_WITH_X86 -pie -fPIE -o "$OUT/ukernel-$ABI" src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c src/uk_x86.c src/uk_macho.c -lm; }
done
[ -x "$OUT/ukernel-arm64-v8a" ] || { echo "产物缺失，构建失败" >&2; exit 1; }
echo "产物: $OUT/ukernel-arm64-v8a 与 $OUT/policies/android*.ukp (唯一目标: arm64-v8a)"
echo "推送示例: adb push $OUT/ukernel-arm64-v8a /data/local/tmp/ukernel"
echo "          adb shell /data/local/tmp/ukernel --api 37 --policy <x.ukp> <program.ukl>"
