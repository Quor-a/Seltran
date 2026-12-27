#!/bin/sh
# deploy_ndk_arm64.sh — 自行部署 Android NDK 并产出/实跑真正的 arm64-v8a 产物
#
# 不依赖用户预装任何 SDK/NDK; 从腾讯云 AndroidSDK 镜像取 NDK r25c (506 MB),
# Python zipfile 解包 (含符号链接恢复, 沙盒不允许 utime), 然后用 NDK 自带的
# aarch64-linux-android26-clang 静态编译, 再由 qemu-aarch64-static 真实执行。
#
# 用法: sh tools/deploy_ndk_arm64.sh
# 产物: /data/workspace/android-ndk-r25c (工具链)
#       build/android/ukernel-arm64-v8a (ELF64 AArch64)
#       build/qemu-tools/bin/qemu-aarch64-static (由 setup_qemu_aarch64.sh 备好)
set -e
cd "$(dirname "$0")/.."
ROOT=$(pwd)
WS=/data/workspace
NDK="$WS/android-ndk-r25c"
ZIP="$WS/ndk-dl/android-ndk-r25c-linux.zip"
MIRROR="${UK_NDK_MIRROR:-https://mirrors.cloud.tencent.com/AndroidSDK/android-ndk-r25c-linux.zip}"

[ -x "$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang" ] || {
  mkdir -p "$WS/ndk-dl"
  [ -s "$ZIP" ] || curl -fL --retry 3 -o "$ZIP" "$MIRROR"
  python3 - "$ZIP" "$WS" <<'PYEOF'
import zipfile, os, sys, stat
z, out = sys.argv[1:3]
with zipfile.ZipFile(z) as f:
    entries = f.infolist()
    keep = [n for n in entries if n.filename.startswith(
        'android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/') or
        n.filename.startswith('android-ndk-r25c/build/') or
        n.filename.startswith('android-ndk-r25c/ndk-build') or
        n.filename == 'android-ndk-r25c/source.properties']
    # 普通文件
    for n in keep:
        if n.filename.endswith('/') or stat.S_ISLNK((n.external_attr >> 16) & 0xFFFF):
            continue
        dst = os.path.join(out, n.filename)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with f.open(n) as src, open(dst, 'wb') as o:
            o.write(src.read())
        if '/bin/' in n.filename:
            os.chmod(dst, 0o755)
    # 符号链接 (clang -> clang-14 等, 写成文本会报 command not found)
    for n in keep:
        if not stat.S_ISLNK((n.external_attr >> 16) & 0xFFFF):
            continue
        dst = os.path.join(out, n.filename)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.lexists(dst): os.remove(dst)
        os.symlink(f.read(n).decode().strip(), dst)
print('NDK 解包完成')
PYEOF
}

# 交叉 binutils + qemu-aarch64-static 若缺则自行准备
sh tools/setup_qemu_aarch64.sh >/dev/null

export ANDROID_NDK_HOME="$NDK"
sh build_android.sh > build/ndk_build.log 2>&1
! grep -q 'warning:' build/ndk_build.log || { cat build/ndk_build.log; exit 1; }
echo "==> CLI: $(file -b build/android/ukernel-arm64-v8a | cut -c1-70)"
# JNI 侧真 NDK 产物: ndk-build -> obj/local/arm64-v8a -> build/arm64-v8a/
sh build_jni_arm64.sh > build/ndk_jni_build.log 2>&1
echo "==> JNI: $(file -b build/arm64-v8a/libukernel_jni.so | cut -c1-70)"
# arm64-v8a 上的 JNI 桥接实跑探针 (mock JNIEnv, 静态链接 QEMU 可执行)
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"
mkdir -p build/arm64-v8a
# 阶段 3 第一步: JNI JSON 构建层走 Rust, 链入 aarch64-linux-android staticlib
JFLAGS="-std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -DUK_WITH_RUST_UKP -Itools/jni_stubs -Isrc -Irust/include"
RUST_A=rust/target/aarch64-linux-android/release/libukernel_rust_poc.a
"$CC" $JFLAGS -Dmain=ukernel_cli_main -c -o build/arm64-v8a/ukj.o jni/ukernel_jni.c
"$CC" -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L \
      -Itools/jni_stubs -Isrc -c -o build/arm64-v8a/jh.o tools/jni_harness.c
"$CC" $JFLAGS -static -o build/arm64-v8a/jni_probe \
      build/arm64-v8a/jh.o build/arm64-v8a/ukj.o \
      src/uk_arm64.c src/uk_arm64_asm.c tools/arm64_tls_align.s "$RUST_A" -lm
echo "==> JNI probe: $(file -b build/arm64-v8a/jni_probe | cut -c1-70)"
Q=build/qemu-tools/bin/qemu-aarch64-static
B=build/android/ukernel-arm64-v8a
"$Q" "$B" --selftest | tail -1
"$Q" "$B" --api 37 --arm64 examples/arm64_alu.s | tail -1
"$Q" "$B" --api 37 --arm64 examples/arm64_atomics.s | tail -1
"$Q" "$B" --api 37 --arm64 examples/arm64_crypto.s | tail -1
"$Q" "$B" --api 37 --policy build/android/policies/android37.ukp examples/hello.ukl | tail -1
# 5 个 native 方法在 AArch64 上真实调用 (JSON 原样输出)
P=build/arm64-v8a/jni_probe
"$Q" "$P" profiles | head -c 120; echo
"$Q" "$P" assemble examples/arm64_alu.s | head -c 120; echo
"$Q" "$P" run examples/arm64_alu.s 37 | head -c 120; echo
"$Q" "$P" ukl examples/hello.ukl 37 | head -c 120; echo
"$Q" "$P" bytes tests/arm64_elf_pie.elf 0 elf 37 | head -c 140; echo
echo "arm64-v8a 部署+实跑完成"
