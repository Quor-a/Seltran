#!/bin/sh
# setup_qemu_aarch64.sh — 可复现地准备 QEMU AArch64 用户态仿真 + 交叉 binutils。
#
# 用于把 upstream/A64-QEMU-DIFF.md 的「QEMU 侧独立实现」在任意 Ubuntu 环境复跑:
#   ./tools/setup_qemu_aarch64.sh
#   python3 tools/a64_semantic_diff.py --qemu --require-qemu
#
# 默认产物目录: build/qemu-tools/{bin,lib} (可用 UK_QEMU_TOOLS 覆盖)。
# 只从 Ubuntu jammy 官方包取静态 qemu-aarch64-static 与 aarch64-linux-gnu-as/ld,
# 不安装到系统、不需要 root; 沙盒文件系统不允许 utime, 故用 Python tarfile
# 解包 (忽略时间戳) 而非 dpkg-deb -x。
# 镜像: mirrors.tencent.com/ubuntu (可经 UK_UBUNTU_MIRROR 覆盖)。
# 口径: 这里解包的 deb 与 libopcodes/libbfd 都是 amd64 「宿主工具链」, 仅用于
# 在 x86 开发机上产出/运行 AArch64 ELF; 目标 ABI 始终是 arm64-v8a, 见 README。
set -e
cd "$(dirname "$0")/.."
DIR="${UK_QEMU_TOOLS:-$(pwd)/build/qemu-tools}"
MIRROR="${UK_UBUNTU_MIRROR:-https://mirrors.tencent.com/ubuntu}"
BIN="$DIR/bin"; LIB="$DIR/lib"; CACHE="$DIR/cache"
mkdir -p "$BIN" "$LIB" "$CACHE"

if [ -x "$BIN/qemu-aarch64-static" ] && [ -x "$BIN/aarch64-linux-gnu-as" ] && \
   [ -x "$BIN/aarch64-linux-gnu-ld" ] && [ -f "$LIB/libopcodes-2.38-arm64.so" ]; then
  echo "已就绪: $DIR"
  echo "  UK_QEMU=$BIN/qemu-aarch64-static"
  echo "  UK_AARCH64_AS=$BIN/aarch64-linux-gnu-as"
  echo "  UK_AARCH64_LD=$BIN/aarch64-linux-gnu-ld"
  echo "  UK_AARCH64_LIBDIR=$LIB"
  exit 0
fi

QEMU_DEB=qemu-user-static_6.2+dfsg-2ubuntu6_amd64.deb
BINU_DEB=binutils-aarch64-linux-gnu_2.38-3ubuntu1_amd64.deb
[ -s "$CACHE/$QEMU_DEB" ] || curl -fsSL -o "$CACHE/$QEMU_DEB" \
  "$MIRROR/pool/universe/q/qemu/$QEMU_DEB"
[ -s "$CACHE/$BINU_DEB" ] || curl -fsSL -o "$CACHE/$BINU_DEB" \
  "$MIRROR/pool/main/b/binutils/$BINU_DEB"

python3 - "$CACHE/$QEMU_DEB" "$CACHE/$BINU_DEB" "$DIR" <<'PYEOF'
import sys, subprocess, tarfile, os, shutil
qemu, binu, root = sys.argv[1:4]
want_q = ('./usr/bin/qemu-aarch64-static',)
want_b_bin = ('aarch64-linux-gnu-as', 'aarch64-linux-gnu-ld', 'aarch64-linux-gnu-ld.bfd')
def unpack(deb, names, dst_bin, dst_lib):
    data = subprocess.check_output(['dpkg-deb', '--fsys-tarfile', deb])
    import io
    t = tarfile.open(fileobj=io.BytesIO(data))
    for m in t:
        if m.isdir(): continue
        base = os.path.basename(m.name)
        if m.name in names or base in names or \
           (dst_lib and m.name.startswith('./usr/lib/x86_64-linux-gnu/') and
            base.startswith(('libopcodes', 'libbfd', 'libctf'))):
            out = os.path.join(dst_lib if dst_lib and m.name.startswith('./usr/lib/x86_64-linux-gnu/')
                               else dst_bin, base)
            os.makedirs(os.path.dirname(out), exist_ok=True)
            if m.issym():
                if not os.path.lexists(out): os.symlink(m.linkname, out)
                continue
            f = t.extractfile(m)
            if f:
                with open(out, 'wb') as o: o.write(f.read())
                os.chmod(out, 0o755 if dst_bin else 0o644)
unpack(qemu, want_q, os.path.join(root, 'bin'), None)
unpack(binu, want_b_bin, os.path.join(root, 'bin'), os.path.join(root, 'lib'))
PYEOF
[ -x "$BIN/aarch64-linux-gnu-as" ] || { echo "解包失败: 缺 $BIN/aarch64-linux-gnu-as" >&2; exit 1; }
echo "已就绪: $DIR"
echo "  UK_QEMU=$BIN/qemu-aarch64-static"
echo "  UK_AARCH64_AS=$BIN/aarch64-linux-gnu-as"
echo "  UK_AARCH64_LD=$BIN/aarch64-linux-gnu-ld"
echo "  UK_AARCH64_LIBDIR=$LIB"
