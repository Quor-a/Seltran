#!/bin/sh
# deploy_ndk_arm64.sh — 自行部署 Android NDK 并产出/实跑真正的 arm64-v8a 产物
#
# 不依赖用户预装任何 SDK/NDK; 从腾讯云 AndroidSDK 镜像取 NDK r25c (506 MB),
# Python zipfile 解包 (含符号链接恢复, 沙盒不允许 utime), 然后用 NDK 自带的
# aarch64-linux-android26-clang 静态编译, 再由 qemu-aarch64-static 真实执行。
#
# 用法: sh tools/deploy_ndk_arm64.sh
# 产物: build/android-ndk-r25c (工具链, 可用 UK_NDK_WS 覆盖)
#       build/android/ukernel-arm64-v8a (ELF64 AArch64)
#       build/qemu-tools/bin/qemu-aarch64-static (由 setup_qemu_aarch64.sh 备好)
set -e
cd "$(dirname "$0")/.."
ROOT=$(pwd)
WS="${UK_NDK_WS:-$ROOT/build}"
NDK="$WS/android-ndk-r25c"
ZIP="$WS/ndk-dl/android-ndk-r25c-linux.zip"
MIRROR="${UK_NDK_MIRROR:-https://mirrors.cloud.tencent.com/AndroidSDK/android-ndk-r25c-linux.zip}"
# 官方校验: NDK r25c Linux zip 的 SHA1 与字节数, 来源 Android NDK 官方
# Unsupported Downloads 页 https://github.com/android/ndk/wiki/Unsupported-Downloads
# (r25c 节: 531118193 bytes, SHA1 53af80a1...); 镜像只供下载, 不供哈希。
# UK_NDK_SHA1/UK_NDK_SIZE 仅供操作者换版本时显式覆盖; UK_NDK_SHA256 若设
# 则额外做 SHA-256 校验。校验不过一律拒绝解包 (fail-closed)。
NDK_SHA1="${UK_NDK_SHA1:-53af80a1cce9144025b81c78c8cd556bff42bd0e}"
NDK_SIZE="${UK_NDK_SIZE:-531118193}"

verify_ndk_zip() {
  python3 - "$1" "$NDK_SHA1" "$NDK_SIZE" "${UK_NDK_SHA256:-}" <<'PYEOF'
import hashlib, os, re, sys
path, sha1, size, sha256 = sys.argv[1:5]
if not re.fullmatch(r'[0-9a-fA-F]{40}', sha1):
    sys.exit('UK_NDK_SHA1 不是 40 位十六进制, 拒绝')
if sha256 and not re.fullmatch(r'[0-9a-fA-F]{64}', sha256):
    sys.exit('UK_NDK_SHA256 不是 64 位十六进制, 拒绝')
if size and os.path.getsize(path) != int(size):
    sys.exit('NDK zip 大小不符: %d != %s, 拒绝解包' % (os.path.getsize(path), size))
h1, h256 = hashlib.sha1(), hashlib.sha256()
with open(path, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        h1.update(chunk); h256.update(chunk)
if h1.hexdigest() != sha1.lower():
    sys.exit('NDK zip SHA1 不符 (官方值 %s), 拒绝解包' % sha1)
if sha256 and h256.hexdigest() != sha256.lower():
    sys.exit('NDK zip SHA256 不符, 拒绝解包')
print('NDK zip 校验通过 (SHA1 官方值)')
PYEOF
}

[ -x "$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang" ] || {
  mkdir -p "$WS/ndk-dl"
  if [ -s "$ZIP" ] && ! verify_ndk_zip "$ZIP"; then
    echo "缓存的 NDK zip 校验失败, 删除后重新下载" >&2
    rm -f "$ZIP"
  fi
  if [ ! -s "$ZIP" ]; then
    # 只允许 https (file:// 仅供离线测试且须显式 UK_ALLOW_FILE_URL=1)
    case "$MIRROR" in
      https://*) ;;
      file://*) [ "${UK_ALLOW_FILE_URL:-}" = 1 ] || {
        echo "拒绝非 https 下载源: $MIRROR" >&2; exit 1; } ;;
      *) echo "拒绝非 https 下载源: $MIRROR" >&2; exit 1 ;;
    esac
    curl -fL --retry 3 -o "$ZIP.part" "$MIRROR"
    verify_ndk_zip "$ZIP.part" || { rm -f "$ZIP.part"; exit 1; }
    mv "$ZIP.part" "$ZIP"
  fi
  python3 - "$ZIP" "$WS" <<'PYEOF'
import zipfile, os, sys, stat, shutil
z, out = sys.argv[1:3]
root = os.path.realpath(out)
MAX_MEMBERS, MAX_TOTAL = 200000, 4 << 30

def safe_dst(name):
    # 规范化并拒绝绝对路径 / .. / 反斜杠 / NUL, 结果必须落在 root 内
    if not name or name.startswith('/') or '\\' in name or '\0' in name:
        raise SystemExit('zip 非法路径: %r' % name)
    parts = [p for p in name.split('/') if p not in ('', '.')]
    if any(p == '..' for p in parts):
        raise SystemExit('zip 路径逃逸: ' + name)
    dst = os.path.join(root, *parts)
    if os.path.commonpath([root, dst]) != root:
        raise SystemExit('zip 路径逃逸: ' + name)
    return dst

def ensure_parent(dst):
    # 逐级建目录; 任一已存在祖先是符号链接即拒绝 (防先建 symlink 再穿越写)
    parent = os.path.dirname(dst)
    rel = os.path.relpath(parent, root)
    cur = root
    if rel != '.':
        for part in rel.split(os.sep):
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                raise SystemExit('zip 解包祖先是符号链接: ' + cur)
            os.makedirs(cur, exist_ok=True)
    return parent

with zipfile.ZipFile(z) as f:
    entries = f.infolist()
    if len(entries) > MAX_MEMBERS:
        raise SystemExit('zip 成员过多: %d' % len(entries))
    keep = [n for n in entries if n.filename.startswith(
        'android-ndk-r25c/toolchains/llvm/prebuilt/linux-x86_64/') or
        n.filename.startswith('android-ndk-r25c/build/') or
        n.filename.startswith('android-ndk-r25c/ndk-build') or
        n.filename == 'android-ndk-r25c/source.properties']
    seen, total = set(), 0
    for n in keep:
        if n.filename in seen:
            raise SystemExit('zip 重复成员: ' + n.filename)
        seen.add(n.filename)
        total += n.file_size
        if total > MAX_TOTAL:
            raise SystemExit('zip 解包总量超上限 (zip bomb 防护)')
        mode = (n.external_attr >> 16) & 0xFFFF
        if mode and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)
                         or stat.S_ISLNK(mode)):
            raise SystemExit('zip 特殊文件类型拒绝: ' + n.filename)
    # 普通文件先行 (此时树内无归档带来的符号链接)
    for n in keep:
        mode = (n.external_attr >> 16) & 0xFFFF
        if n.filename.endswith('/') or stat.S_ISLNK(mode):
            continue
        dst = safe_dst(n.filename)
        ensure_parent(dst)
        if os.path.islink(dst):
            os.remove(dst)
        elif os.path.lexists(dst) and not os.path.isfile(dst):
            raise SystemExit('zip 目标已存在且非普通文件: ' + dst)
        with f.open(n) as src, open(dst, 'wb') as o:
            shutil.copyfileobj(src, o, 1 << 20)
        os.chmod(dst, 0o755 if '/bin/' in n.filename else 0o644)
    # 符号链接 (clang -> clang-14 等); 目标解析后必须仍在 root 内
    for n in keep:
        mode = (n.external_attr >> 16) & 0xFFFF
        if not stat.S_ISLNK(mode):
            continue
        dst = safe_dst(n.filename)
        ensure_parent(dst)
        target = f.read(n).decode('utf-8', 'strict').strip()
        if not target or '\0' in target:
            raise SystemExit('zip 符号链接目标非法: ' + n.filename)
        resolved = os.path.normpath(os.path.join(os.path.dirname(dst), target)) \
            if not os.path.isabs(target) else os.path.normpath(target)
        if os.path.commonpath([root, resolved]) != root:
            raise SystemExit('zip 符号链接逃逸: %s -> %s' % (n.filename, target))
        if os.path.lexists(dst):
            if os.path.isdir(dst) and not os.path.islink(dst):
                raise SystemExit('zip 符号链接目标位置是目录: ' + dst)
            os.remove(dst)
        os.symlink(target, dst)
print('NDK 解包完成')
PYEOF
  [ -x "$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang" ] || {
    echo "NDK 解包后缺少 aarch64-linux-android26-clang" >&2; exit 1; }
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
