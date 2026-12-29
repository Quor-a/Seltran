#!/bin/sh
# forge/build-native.sh —— 在真机 arm64-v8a + 真 Linux 内核（Alpine/proot）上原生编译 ukernel
#
# 与 NDK 交叉编译不同：这里直接用真机原生 gcc/clang 编译真 AArch64 代码，
# 编译产物跑在真 Linux 内核上，用于 AI 自主开发、补齐与修复 ukernel 本身。
#
# 用法（在终端 /workspace/ukernel-src 下）：
#   sh forge/build-native.sh [输出路径]
# 默认输出 /workspace/ukernel-out/ukernel.new
set -e
SRC="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-/workspace/ukernel-out/ukernel.new}"
mkdir -p "$(dirname "$OUT")"

echo "== forge build-native: arm64-v8a 原生编译 =="
uname -sm
python3 "$SRC/tools/gen_profiles.py" "$SRC/profiles.json" "$SRC/src/uk_profiles.h"

CC=""
for c in gcc clang cc; do command -v "$c" >/dev/null 2>&1 && CC="$c" && break; done
[ -n "$CC" ] || { echo "✘ 未找到原生编译器；终端先装：apk add --no-cache gcc musl-dev python3 binutils"; exit 127; }
echo "compiler: $CC ($($CC --version | head -n1))"

CFLAGS="-std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -DUK_WITH_X86 -I$SRC/src"
# 与 scripts/build-ukernel-android.sh 同源：主线 40 src 中真机编译需 4 个 C 单元 + TLS 对齐汇编
SRCS="$SRC/src/ukernel.c $SRC/src/uk_arm64.c $SRC/src/uk_arm64_asm.c $SRC/src/uk_x86.c $SRC/tools/arm64_tls_align.s"

# 优先静态（-static 免动态链接器依赖；也可被 ukernel 自身 ELF64 加载器自举装载）
if $CC $CFLAGS -static -pthread -o "$OUT" $SRCS -lm -pthread 2>/dev/null; then
  echo "link: static ET_EXEC"
elif $CC $CFLAGS -static -o "$OUT" $SRCS -lm 2>/dev/null; then
  echo "link: static ET_EXEC (no -pthread)"
else
  echo "(-static 失败，缺 libc.a；装 musl-dev 后重试；当前降级动态链接)"
  $CC $CFLAGS -o "$OUT" $SRCS -lm -pthread
fi

# ELF 头核验：必须 ELF64 AArch64 (machine 0xb7)
python3 - "$OUT" <<'PY'
import os, sys
d = open(sys.argv[1], 'rb').read(64)
assert d[:4] == b'\x7fELF', 'not ELF'
assert d[4] == 2, 'not ELF64'
assert int.from_bytes(d[18:20], 'little') == 0xb7, 'not AArch64 (0xb7)'
et = int.from_bytes(d[16:18], 'little')
print('ELF64 AArch64 ok: e_type=%d size=%d B' % (et, os.path.getsize(sys.argv[1])))
PY

echo "== 内建自检 =="
(cd "$SRC" && "$OUT" --selftest)
echo "✔ build-native 完成：$OUT"
