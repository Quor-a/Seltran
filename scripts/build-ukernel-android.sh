#!/usr/bin/env bash
# ukernel -> Android arm64 static executable (app/src/main/jniLibs/arm64-v8a/libukernel.so)
#
# Output: static ET_EXEC aarch64 (no dynamic linker, no bionic/musl dependency):
#   - SeltranShell command `ukernel` (CmdsUkernel -> UkernelRunner) execs it directly;
#   - terminal guest gets a copy via UkernelRunner.installIntoGuest
#     (/usr/local/share/ukernel/bin/ukernel + wrapper /usr/local/bin/ukernel).
# Named libukernel.so only so AGP packages it as a native asset (same trick as libanbash.so);
# it is NOT loaded by System.loadLibrary.
#
# Also syncs cpp/ukernel/policies/*.ukp and examples/* into assets/ukernel/.
# Usage: bash scripts/build-ukernel-android.sh [android-26]
set -euo pipefail

API="${1:-android-26}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/app/src/main/cpp/ukernel"
OUT="$ROOT/app/src/main/jniLibs/arm64-v8a/libukernel.so"
ASSETS="$ROOT/app/src/main/assets/ukernel"

NDK="${ANDROID_NDK_HOME:-}"
if [ -z "$NDK" ]; then
  for c in "D:/Android/Sdk/ndk/27.0.12077973" \
           "$HOME/AppData/Local/Android/Sdk/ndk/27.0.12077973"; do
    [ -d "$c" ] && NDK="$c" && break
  done
fi
[ -n "$NDK" ] || { echo "ERR: NDK not found, set ANDROID_NDK_HOME"; exit 1; }

CC="$NDK/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android${API#android-}-clang"
[ -x "$CC" ] || CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android${API#android-}-clang"
[ -x "$CC" ] || { echo "ERR: clang not found: $CC"; exit 1; }

PY=""
if command -v python3 >/dev/null 2>&1; then PY="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then PY="$(command -v python)"; fi

# Regenerate profile header from profiles.json (repo already ships the generated file).
if [ -n "$PY" ]; then
  "$PY" "$SRC/tools/gen_profiles.py" "$SRC/profiles.json" "$SRC/src/uk_profiles.h"
fi

cd "$SRC"
# -static preferred (runs both in terminal guest and from SeltranShell); fallback PIE.
# arm64_tls_align.s only adds a 64-byte aligned .tdata section (AArch64 PT_TLS constraint).
"$CC" -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -Isrc \
      -static -o "$OUT.tmp" src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c tools/arm64_tls_align.s || \
"$CC" -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -Isrc \
      -pie -fPIE -o "$OUT.tmp" src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c
mv "$OUT.tmp" "$OUT"

# Sync policies and examples into assets (shared by terminal + SeltranShell).
mkdir -p "$ASSETS/policies" "$ASSETS/examples"
cp "$SRC"/policies/*.ukp "$ASSETS/policies/"
cp "$SRC"/examples/* "$ASSETS/examples/"

if [ -n "$PY" ]; then
"$PY" - "$OUT" <<'PY'
import os, sys
p = sys.argv[1]
d = open(p, 'rb').read(64)
etype = int.from_bytes(d[16:18], 'little')
mach = int.from_bytes(d[18:20], 'little')
print('ok %s' % p)
print('  size   %d B' % os.path.getsize(p))
print('  e_type %d  machine 0x%x' % (etype, mach))
assert mach == 0xb7, 'not aarch64'
assert etype in (2, 3), 'not executable'
PY
fi
