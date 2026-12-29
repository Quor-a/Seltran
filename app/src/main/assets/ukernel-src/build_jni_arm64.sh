#!/bin/sh
# build_jni_arm64.sh — 用 NDK 产出 arm64-v8a 的 libukernel_jni.so 最终交付产物。
# 需要: ANDROID_NDK_HOME/ANDROID_NDK_ROOT (ndk-build)。
set -e
cd "$(dirname "$0")"
NDK="${ANDROID_NDK_HOME:-$ANDROID_NDK_ROOT}"
if [ -z "$NDK" ] || [ ! -x "$NDK/ndk-build" ]; then
  echo "请设置 ANDROID_NDK_HOME 指向含 ndk-build 的 NDK" >&2; exit 1
fi
python3 tools/gen_profiles.py profiles.json src/uk_profiles.h
"$NDK/ndk-build" NDK_PROJECT_PATH=. NDK_APPLICATION_MK=jni/Application.mk \
    APP_BUILD_SCRIPT=jni/Android.mk ukernel_jni ukernel_cli
# ndk-build 的事实产物在 obj/local/<abi>/ (libs/ 不是默认输出目录)
for abi in arm64-v8a; do
  src="obj/local/$abi/libukernel_jni.so"
  [ -f "$src" ] || { echo "缺少 $src" >&2; exit 1; }
  file -b "$src" | grep -q 'ARM aarch64' || { echo "$src 不是 AArch64" >&2; exit 1; }
  mkdir -p "build/arm64-v8a"
  cp "$src" "build/arm64-v8a/libukernel_jni.so"
  echo "==> build/arm64-v8a/libukernel_jni.so ($(file -b "$src" | cut -c1-60))"
done
echo "JNI 库就绪 (唯一目标 ABI arm64-v8a)。"
