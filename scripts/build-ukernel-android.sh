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
# Also syncs cpp/ukernel/policies/*.ukp into assets/ukernel/.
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
# v49: link above 4GiB (--image-base=0x100000000). ukernel's in-place native identity
# window mmaps [0x10000, 0x100000000) MAP_FIXED_NOREPLACE; a default 0x200000 non-PIE
# image would collide with that window and silently force mem_ident=0 (no native path).
"$CC" -std=c99 -O2 -Wall -Wextra -D_GNU_SOURCE -Wno-error=incompatible-pointer-types -Wno-error=implicit-function-declaration -Wno-error=int-conversion -D_POSIX_C_SOURCE=200809L -DUK_WITH_X86 -Isrc \
      -static -s -Wl,--image-base=0x100000000 -o "$OUT.tmp" src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c src/uk_x86.c src/uk_pe.c src/uk_macho.c src/uk_pe_arm64.c src/uk_pe_nt_bridge.c tools/arm64_tls_align.s -lm || \
"$CC" -std=c99 -O2 -Wall -Wextra -D_GNU_SOURCE -Wno-error=incompatible-pointer-types -Wno-error=implicit-function-declaration -Wno-error=int-conversion -D_POSIX_C_SOURCE=200809L -DUK_WITH_X86 -Isrc \
      -pie -fPIE -s -o "$OUT.tmp" src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c src/uk_x86.c src/uk_pe.c src/uk_macho.c src/uk_pe_arm64.c src/uk_pe_nt_bridge.c -lm
mv "$OUT.tmp" "$OUT"

# Sync policies into assets (shared by terminal + SeltranShell).
# No examples/ samples: verification uses built-in --selftest / --dump-ksp /
# --ksp-selftest / --real-seccomp-selftest and real workloads, never sample scripts.
mkdir -p "$ASSETS/policies"
cp "$SRC"/policies/* "$ASSETS/policies/"

# Sync full ukernel source tree -> assets/ukernel-src (used by `ukernel forge` on-device
# self-development). Single source of truth = cpp/ukernel; exclude build artifacts, keep
# Seltran-specific forge/ scripts. Keeps forge's source tree in lockstep with libukernel.so.
SRC_ASSETS="$ROOT/app/src/main/assets/ukernel-src"
if [ -n "$PY" ]; then
"$PY" - "$SRC" "$SRC_ASSETS" "$ROOT" <<'PY'
import os, shutil, sys
src, dst, root = sys.argv[1], sys.argv[2], sys.argv[3]
forge = os.path.join(dst, 'forge')
backup = {}
if os.path.isdir(forge):
    for f in os.listdir(forge):
        p = os.path.join(forge, f)
        if os.path.isfile(p):
            backup[f] = (open(p, 'rb').read(), os.access(p, os.X_OK))
if os.path.isdir(dst):
    shutil.rmtree(dst)
os.makedirs(dst)
for dp, dn, fn in os.walk(src):
    rel = os.path.relpath(dp, src)
    if rel == '.':
        dn[:] = [d for d in dn if d not in ('build', '.gitignore')]
    else:
        dn[:] = [d for d in dn if d not in ('build', '.git')]
    out = dst if rel == '.' else os.path.join(dst, rel)
    os.makedirs(out, exist_ok=True)
    for f in fn:
        shutil.copy2(os.path.join(dp, f), os.path.join(out, f))
if backup:
    os.makedirs(forge, exist_ok=True)
    for name, (data, exe) in backup.items():
        p = os.path.join(forge, name)
        with open(p, 'wb') as o:
            o.write(data)
        os.chmod(p, 0o755 if exe else 0o644)
# 许可文件单一事实源 = 仓库根目录（发版核对补入的 AOSP 协议全文等）；
# 同步 cpp/ukernel 后以根目录权威副本覆盖 assets/ukernel-src，防止 rmtree 丢协议全文。
lic_dst = os.path.join(dst, 'LICENSES')
os.makedirs(lic_dst, exist_ok=True)
for f in os.listdir(os.path.join(root, 'LICENSES')):
    rp = os.path.join(root, 'LICENSES', f)
    if os.path.isfile(rp):
        shutil.copy2(rp, os.path.join(lic_dst, f))
for f in ('LICENSE-SCOPE.md', 'THIRD-PARTY-NOTICES.md', 'LICENSE'):
    rp = os.path.join(root, f)
    if os.path.isfile(rp):
        shutil.copy2(rp, os.path.join(dst, f))
PY
fi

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
