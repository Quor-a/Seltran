#!/bin/sh
# build_apk.sh — 第六阶段 C: 无 Gradle 手工链真构建 APK。
# 链: NDK clang 重建 libukernel_jni.so (arm64-v8a) -> javac -> d8 ->
#     aapt2 link (manifest+assets) -> zip 注入 classes.dex + stored .so ->
#     zipalign -P 16 (16KB 页对齐) -> apksigner (debug 签名 v2/v3) -> 校验。
# 产物: build/apk/ukernel-terminal-debug.apk (debug 签名, 非发布签名;
#       未真机验证, 不宣称真机直调成功)。
#
# 工具缺失时从官方源下载并核哈希 (fail-closed, 哈希不符拒绝解包):
#   JDK   Temurin 17.0.21.1+2 (Adoptium GitHub)        SHA256 钉版
#   NDK   r28c (dl.google.com)                          SHA1 钉版 (官方仓库 XML)
#   BT    build-tools 37.0.0 (dl.google.com)            SHA1 钉版 (官方仓库 XML)
#   平台  android-37.0 r02 (dl.google.com)              SHA1 钉版 (官方仓库 XML)
# 缓存目录 UK_TOOL_CACHE (默认 ~/workspace/tools); 可用 UK_JAVA_HOME /
# ANDROID_NDK_HOME / UK_BUILD_TOOLS / UK_ANDROID_JAR 显式覆盖。
set -eu
cd "$(dirname "$0")/.."
ROOT=$(pwd)
CACHE="${UK_TOOL_CACHE:-$HOME/workspace/tools}"
DL="$CACHE/downloads"
WORK="$ROOT/build/apk/work"
OUT="$ROOT/build/apk/ukernel-terminal-debug.apk"
mkdir -p "$DL" "$WORK" "$ROOT/build/apk"

fetch() { # url file algo hash size(optional)
  url=$1; file=$2; algo=$3; hash=$4; size=${5:-}
  if [ ! -s "$file" ]; then
    echo "下载 $url"
    curl -fL --retry 3 -o "$file.part" "$url"
    mv "$file.part" "$file"
  fi
  python3 - "$file" "$algo" "$hash" "$size" <<'PYEOF'
import hashlib, os, sys
path, algo, want, size = sys.argv[1:5]
if size and os.path.getsize(path) != int(size):
    sys.exit("大小不符 %s: %d != %s, 拒绝" % (path, os.path.getsize(path), size))
h = hashlib.new(algo)
with open(path, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
if h.hexdigest() != want:
    sys.exit("哈希不符 %s: %s != %s, 拒绝解包" % (path, h.hexdigest(), want))
print("校验通过 %s (%s)" % (os.path.basename(path), algo))
PYEOF
}

# ---- JDK ----
JAVA_HOME="${UK_JAVA_HOME:-$CACHE/jdk-17.0.21.1+2}"
if [ ! -x "$JAVA_HOME/bin/javac" ]; then
  fetch "https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz" \
    "$DL/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz" sha256 \
    0b0ac5eab6db6abaec68c9913bcddb31321e5da411c45073d520d9c125e6f7b4 193630735
  tar -xzf "$DL/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz" -C "$CACHE"
fi
export JAVA_HOME
PATH="$JAVA_HOME/bin:$PATH"; export PATH
"$JAVA_HOME/bin/java" -version 2>&1 | head -1

# ---- NDK ----
NDK="${ANDROID_NDK_HOME:-$CACHE/android-ndk-r28c}"
if [ ! -x "$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang" ]; then
  fetch "https://dl.google.com/android/repository/android-ndk-r28c-linux.zip" \
    "$DL/android-ndk-r28c-linux.zip" sha1 \
    a7b54a5de87fecd125a17d54f73c446199e72a64 722261334
  unzip -q -o "$DL/android-ndk-r28c-linux.zip" -d "$CACHE"
fi
NDKBIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
echo "NDK: $(grep Pkg.ReleaseName "$NDK/source.properties" 2>/dev/null || echo "$NDK")"

# ---- build-tools 37.0.0 + platform android-37.0 (同解到 sdk/android-37.0) ----
BT="${UK_BUILD_TOOLS:-$CACHE/sdk/android-37.0}"
ANDROID_JAR="${UK_ANDROID_JAR:-$BT/android.jar}"
if [ ! -x "$BT/aapt2" ] || [ ! -f "$ANDROID_JAR" ]; then
  fetch "https://dl.google.com/android/repository/build-tools_r37_linux.zip" \
    "$DL/build-tools_r37_linux.zip" sha1 \
    70954e99f4c3d9d46ee70fa32624672fe7cd6ebe 66135704
  fetch "https://dl.google.com/android/repository/platform-37.0_r02.zip" \
    "$DL/platform-37.0_r02.zip" sha1 \
    ed8ebf7f8822a4de5686d427f237d2fa30ff7410 67281901
  mkdir -p "$CACHE/sdk"
  unzip -q -o "$DL/build-tools_r37_linux.zip" -d "$CACHE/sdk"
  unzip -q -o "$DL/platform-37.0_r02.zip" -d "$CACHE/sdk"
fi
"$BT/aapt2" version

# ---- guest rootfs + 策略资产 ----
if [ ! -f build/guest/rootfs/bin/uksh ]; then
  sh tools/build_guest_userland.sh
fi
if [ ! -f build/policies/android37.ukp ]; then
  mkdir -p build/policies
  python3 tools/ukp_pack.py --all policies/android_base.cil -o build/policies
fi
RUST_A=rust/target/aarch64-linux-android/release/libukernel_rust_poc.a
[ -f "$RUST_A" ] || { echo "缺 $RUST_A (先 sh tools/build_rust_ukp.sh)" >&2; exit 1; }

rm -rf "$WORK"; mkdir -p "$WORK/classes" "$WORK/dex" "$WORK/assets" "$WORK/lib/arm64-v8a"

# ---- 1) JNI .so (arm64-v8a, 镜像 jni/Android.mk 旗标) ----
CC="$NDKBIN/aarch64-linux-android26-clang"
SO="$WORK/lib/arm64-v8a/libukernel_jni.so"
"$CC" -std=c99 -O2 -Wall -Wextra -D_POSIX_C_SOURCE=200809L -fPIC -fvisibility=hidden \
  -Dmain=ukernel_cli_main -DUK_WITH_RUST_UKP -DUK_WITH_X86 -Isrc -Irust/include \
  -shared -Wl,-soname,libukernel_jni.so -Wl,-z,max-page-size=16384 \
  -Wl,--version-script=jni/exports.map -Wl,--exclude-libs,ALL \
  -o "$SO" jni/ukernel_jni.c src/uk_arm64.c src/uk_arm64_asm.c src/uk_x86.c "$RUST_A" -lm
"$NDKBIN/llvm-strip" --strip-unneeded "$SO"
file -b "$SO"

# ---- 2) javac + d8 ----
"$JAVA_HOME/bin/javac" -encoding UTF-8 -source 8 -target 8 -bootclasspath "$ANDROID_JAR" \
  -d "$WORK/classes" android-app/src/org/ukernel/UkBridge.java \
  android-app/src/org/ukernel/TerminalActivity.java
# shellcheck disable=SC2046
"$BT/d8" --release --min-api 26 --lib "$ANDROID_JAR" --output "$WORK/dex" \
  $(find "$WORK/classes" -name '*.class' | sort)
ls -l "$WORK/dex/classes.dex"

# ---- 3) assets staging (rootfs 解引用符号链接: AssetManager 不解析 symlink) ----
python3 - build/guest/rootfs "$WORK/assets/rootfs" <<'PYEOF'
import os, shutil, sys
src, dst = sys.argv[1:3]
# 解引用符号链接 (AssetManager 不解析 symlink); 坏链/自环跳过并警告
# (已知: guest rootfs usr/bin/uksh -> ../bin/uksh 为自环, /bin/uksh 正常)。
for base, dirs, files in os.walk(src):
    rel = os.path.relpath(base, src)
    os.makedirs(os.path.join(dst, rel), exist_ok=True)
    for name in files:
        s = os.path.join(base, name)
        d = os.path.join(dst, rel, name)
        try:
            real = os.path.realpath(s)
            if not os.path.isfile(real):
                print("警告: 跳过坏链 %s -> %s" % (s, os.readlink(s)
                      if os.path.islink(s) else "?"))
                continue
            shutil.copyfile(real, d)
        except OSError as e:
            print("警告: 跳过 %s (%s)" % (s, e))
PYEOF
mkdir -p "$WORK/assets/policies"
cp build/policies/android*.ukp "$WORK/assets/policies/"
echo "assets: rootfs $(find "$WORK/assets/rootfs" -type f | wc -l) 文件, policies $(ls "$WORK/assets/policies" | wc -l) 个"

# ---- 4) aapt2 link + 注入 dex/.so (stored) ----
"$BT/aapt2" link -o "$WORK/unsigned.apk" -I "$ANDROID_JAR" \
  --manifest android-app/AndroidManifest.xml -A "$WORK/assets"
python3 - "$WORK/unsigned.apk" "$WORK/dex/classes.dex" "$SO" <<'PYEOF'
import sys, zipfile
apk, dex, so = sys.argv[1:4]
with zipfile.ZipFile(apk, "a") as z:
    for arc, path, comp in (("classes.dex", dex, zipfile.ZIP_DEFLATED),
                            ("lib/arm64-v8a/libukernel_jni.so", so,
                             zipfile.ZIP_STORED)):
        info = zipfile.ZipInfo(arc, date_time=(2026, 12, 28, 0, 0, 0))
        info.compress_type = comp
        info.external_attr = 0o644 << 16
        with open(path, "rb") as f:
            z.writestr(info, f.read())
print("注入 classes.dex + lib/arm64-v8a/libukernel_jni.so (stored)")
PYEOF

# ---- 5) zipalign 16KB 页对齐 + debug 签名 ----
"$BT/zipalign" -P 16 -f 4 "$WORK/unsigned.apk" "$WORK/aligned.apk"
KS="$ROOT/build/apk/debug.keystore"
if [ ! -f "$KS" ]; then
  "$JAVA_HOME/bin/keytool" -genkeypair -keystore "$KS" -storepass android \
    -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 \
    -validity 10000 -dname "CN=Android Debug,O=ukernel,C=US" >/dev/null 2>&1
  echo "已生成 debug keystore (非发布签名): $KS"
fi
"$BT/apksigner" sign --ks "$KS" --ks-pass pass:android --key-pass pass:android \
  --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
  --out "$OUT" "$WORK/aligned.apk"

# ---- 6) 校验 ----
"$BT/apksigner" verify --verbose "$OUT"
"$BT/zipalign" -c -P 16 4 "$OUT" && echo "zipalign -c -P 16 OK"
"$BT/aapt2" dump badging "$OUT" | head -6
ls -l "$OUT"
sha256sum "$OUT"
echo "APK 构建完成 (debug 签名, 未真机验证): $OUT"
