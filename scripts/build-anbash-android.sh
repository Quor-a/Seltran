#!/usr/bin/env bash
# Anbash → Android arm64 可执行文件（落 jniLibs，随 APK 安装到 nativeLibraryDir）
#
# 为什么放进 jniLibs：安卓的 filesDir 是 noexec，只有 nativeLibraryDir
# （/data/app/.../lib/arm64）给可执行权限。命名 libX.so 只是让它被 AGP 当
# native 资产打包+解压，实际是 ET_DYN/PIE 可执行文件——本仓库的 libbash.so、
# libbusybox.so 就是同一套路（e_type=2），沿用不另创。
#
# 🔴 目标 API 必须 28+：bionic 的 glob(3) 是 __INTRODUCED_IN(28)。
#    用 android-26/27 编译会报 'glob' undeclared；本工程 minSdk=26，
#    因此运行时按 Build.VERSION.SDK_INT >= 28 才放行 anbash（见 AnbashRunner）。
#
# 用法：bash scripts/build-anbash-android.sh [android-28]
set -euo pipefail

API="${1:-android-28}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/app/src/main/cpp/anbash"
OUT="$ROOT/app/src/main/jniLibs/arm64-v8a/libanbash.so"

NDK="${ANDROID_NDK_HOME:-}"
if [ -z "$NDK" ]; then
  for c in "D:/Android/Sdk/ndk/27.0.12077973" \
           "$HOME/AppData/Local/Android/Sdk/ndk/27.0.12077973"; do
    [ -d "$c" ] && NDK="$c" && break
  done
fi
[ -n "$NDK" ] || { echo "✘ 找不到 NDK，请设 ANDROID_NDK_HOME"; exit 1; }

CC="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android${API#android-}-clang"
[ -x "$CC" ] || CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android${API#android-}-clang"
[ -x "$CC" ] || { echo "✘ 找不到 clang: $CC"; exit 1; }

cd "$SRC"
# 🔴 源文件清单在这里是第四份（另三份：Makefile / CMakeLists.txt / Android.bp）。
#    新增 .c 必须四处同改，漏一处就是「编译过了但 undefined symbol」。
# -fPIE/-pie：安卓 5.0+ 要求可执行文件是 PIE
# -D_GNU_SOURCE：让 glob/fnmatch 等 BSD 扩展在严格 _POSIX_C_SOURCE 下可见
"$CC" -std=c11 -O2 -fPIE -pie \
      -Wall -Wextra -Wno-unused-parameter \
      -D_POSIX_C_SOURCE=200809L -D_GNU_SOURCE \
      -Iinclude \
      src/util.c src/lexer.c src/parser.c src/exec.c src/builtin.c \
      src/lineedit.c src/android.c src/selapi.c src/rga.c src/bridge.c src/main.c \
      -o "$OUT"

python - "$OUT" <<'PY'
import os, sys
p = sys.argv[1]
d = open(p, 'rb').read(64)
etype = int.from_bytes(d[16:18], 'little')
mach = int.from_bytes(d[18:20], 'little')
print('✔ %s' % p)
print('  size   %d B' % os.path.getsize(p))
print('  e_type %d (%s)  machine 0x%x (%s)' % (
    etype, {2: 'EXEC', 3: 'PIE(DYN)'}.get(etype, '?'),
    mach, {0xb7: 'AARCH64'}.get(mach, '?')))
assert mach == 0xb7, '不是 aarch64'
assert etype in (2, 3), '不是可执行文件'
PY
echo "✔ 完成：$OUT"
