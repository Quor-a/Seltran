#!/bin/bash
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
NDK=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to NDK r23c}
TC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
CC=$TC/aarch64-linux-android27-clang
STRIP=$TC/llvm-strip
OUT=$ROOT/rootftvm/src/main/jniLibs/arm64-v8a
$CC -shared -fPIC -O2 -fno-ident -Wl,-soname,libselshim.so -o "$OUT/libselshim.so" "$HERE/shim.c"
$CC -fPIE -pie -O2 -fno-ident -Wl,-soname,libselwrap.so -o "$OUT/libselwrap.so" "$HERE/selwrap.c"
$CC -fPIE -pie -O2 -fno-ident -Wl,-soname,libloader.so -o "$OUT/libloader.so" "$HERE/loader.c"
"$STRIP" --strip-unneeded "$OUT/libselshim.so" "$OUT/libselwrap.so"
# keep loader source symbol table (historic), just remove compiler .comment section
"$TC/llvm-objcopy" --remove-section=.comment "$OUT/libloader.so" 2>/dev/null || true
ls -l "$OUT/libselshim.so" "$OUT/libselwrap.so" "$OUT/libloader.so"
