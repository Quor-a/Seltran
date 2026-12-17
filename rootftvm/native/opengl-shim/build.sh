#!/bin/bash
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
NDK=${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to NDK r23c}
TC=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
CXX=$TC/aarch64-linux-android27-clang++
STRIP=$TC/llvm-strip
OUT=$ROOT/rootftvm/src/main/jniLibs/arm64-v8a/libOpenglRender.so
RAW=$(mktemp /tmp/libOpenglRender.XXXXXX.so)
$CXX -shared -fPIC -O2 -std=gnu++17 -static-libstdc++ \
  -I"$HERE/src" -I"$HERE/include" \
  $(find "$HERE/src" -name '*.cpp' | sort) \
  -Wl,--version-script="$HERE/build/exports.map" -Wl,--no-undefined \
  -Wl,-soname,libOpenglRender.so \
  -lEGL -lGLESv2 -lGLESv1_CM -landroid -llog -ldl -lm \
  -o "$RAW"
$STRIP --strip-unneeded "$RAW" -o "$OUT"
rm -f "$RAW"
ls -l "$OUT"
