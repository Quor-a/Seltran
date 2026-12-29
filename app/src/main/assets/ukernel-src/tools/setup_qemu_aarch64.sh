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

QEMU_DEB=qemu-user-static_6.2+dfsg-2ubuntu6_amd64.deb
BINU_DEB=binutils-aarch64-linux-gnu_2.38-3ubuntu1_amd64.deb

# ---- 官方哈希校验 (fail-closed) ----
# deb 从镜像下载, 期望 SHA-256 来自 Ubuntu 官方 jammy 包索引:
#   https://archive.ubuntu.com/ubuntu/dists/jammy/{universe,main}/binary-amd64/Packages.gz
# 中对应 Filename 条目的 SHA256/Size 字段。操作者也可经
# UK_QEMU_DEB_SHA256 / UK_BINUTILS_DEB_SHA256 显式提供 (须从官方索引查得);
# 两者皆无/索引不可达则拒绝下载。注意: 索引本身经 https 取得, 未做
# Release.gpg 签名校验 (见报告剩余项)。
HASHES="$CACHE/.expected-hashes"
resolve_hashes() {
  python3 - "$QEMU_DEB" "$BINU_DEB" "$HASHES" <<'PYEOF'
import gzip, os, re, subprocess, sys, tempfile
qemu_deb, binu_deb, out = sys.argv[1:4]
want = [(qemu_deb, 'universe', 'UK_QEMU_DEB_SHA256'),
        (binu_deb, 'main', 'UK_BINUTILS_DEB_SHA256')]
got = {}
for deb, comp, env in want:
    v = os.environ.get(env, '').strip().lower()
    if v:
        if not re.fullmatch(r'[0-9a-f]{64}', v):
            sys.exit('%s 不是 64 位十六进制 SHA-256, 拒绝' % env)
        got[deb] = (v, '')
for deb, comp, env in want:
    if deb in got:
        continue
    official = os.environ.get(
        'UK_UBUNTU_OFFICIAL', 'https://archive.ubuntu.com/ubuntu').rstrip('/')
    if not official.startswith('https://'):
        sys.exit('UK_UBUNTU_OFFICIAL 必须是 https, 拒绝')
    url = '%s/dists/jammy/%s/binary-amd64/Packages.gz' % (official, comp)
    with tempfile.TemporaryDirectory() as td:
        dst = os.path.join(td, 'Packages.gz')
        r = subprocess.run(['curl', '-fsSL', '--retry', '3', '-o', dst, url])
        if r.returncode != 0:
            sys.exit('无法取得 Ubuntu 官方包索引 %s; 请从该索引查得 %s 的 '
                     'SHA256 后经 %s 提供, 否则拒绝下载 (fail-closed)'
                     % (url, deb, env))
        text = gzip.open(dst, 'rt', encoding='utf-8', errors='replace').read()
    found = None
    for stanza in text.split('\n\n'):
        fields = {}
        for line in stanza.splitlines():
            if ': ' in line and not line.startswith(' '):
                k, v = line.split(': ', 1)
                fields[k] = v.strip()
        if os.path.basename(fields.get('Filename', '')) == deb:
            found = fields
            break
    if not found or not re.fullmatch(r'[0-9a-f]{64}',
                                     found.get('SHA256', '').lower()):
        sys.exit('官方索引中无 %s 的 SHA256 条目, 拒绝' % deb)
    got[deb] = (found['SHA256'].lower(), found.get('Size', ''))
with open(out, 'w') as f:
    for deb, _, _ in want:
        f.write('%s %s %s\n' % (deb, got[deb][0], got[deb][1]))
print('Ubuntu deb 期望哈希已确定 (官方索引/环境变量)')
PYEOF
}
verify_deb() {
  # $1=deb 文件名 (在 CACHE 下)
  python3 - "$CACHE/$1" "$HASHES" "$1" <<'PYEOF'
import hashlib, os, sys
path, hashes, deb = sys.argv[1:4]
expect = size = None
for line in open(hashes):
    parts = line.split()
    if parts and parts[0] == deb:
        expect = parts[1]
        size = parts[2] if len(parts) > 2 else ''
if not expect:
    sys.exit('缺 %s 的期望哈希, 拒绝' % deb)
if size and os.path.getsize(path) != int(size):
    sys.exit('%s 大小不符: %d != %s, 拒绝解包' % (deb, os.path.getsize(path), size))
h = hashlib.sha256()
with open(path, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        h.update(chunk)
if h.hexdigest() != expect:
    sys.exit('%s SHA-256 不符 (期望 %s), 拒绝解包' % (deb, expect))
PYEOF
}
fetch_deb() {
  # $1=deb 文件名 $2=镜像相对路径
  if [ -s "$CACHE/$1" ] && ! verify_deb "$1"; then
    echo "缓存的 $1 校验失败, 删除后重新下载" >&2
    rm -f "$CACHE/$1"
  fi
  if [ ! -s "$CACHE/$1" ]; then
    case "$MIRROR" in
      https://*) ;;
      file://*) [ "${UK_ALLOW_FILE_URL:-}" = 1 ] || {
        echo "拒绝非 https 下载源: $MIRROR" >&2; exit 1; } ;;
      *) echo "拒绝非 https 下载源: $MIRROR" >&2; exit 1 ;;
    esac
    curl -fsSL -o "$CACHE/$1.part" "$MIRROR/$2"
    # verify_deb 读 CACHE/$1; 先临时改名校验再落位
    mv "$CACHE/$1.part" "$CACHE/$1"
    verify_deb "$1" || { rm -f "$CACHE/$1"; exit 1; }
  fi
}

if [ -x "$BIN/qemu-aarch64-static" ] && [ -x "$BIN/aarch64-linux-gnu-as" ] && \
   [ -x "$BIN/aarch64-linux-gnu-ld" ] && [ -f "$LIB/libopcodes-2.38-arm64.so" ]; then
  if [ -s "$CACHE/$QEMU_DEB" ] || [ -s "$CACHE/$BINU_DEB" ]; then
    # 已就绪不下载: 索引不可达时只警告跳过复核; 哈希不符仍硬失败
    if resolve_hashes; then
      [ ! -s "$CACHE/$QEMU_DEB" ] || verify_deb "$QEMU_DEB"
      [ ! -s "$CACHE/$BINU_DEB" ] || verify_deb "$BINU_DEB"
    else
      echo "警告: 官方索引不可达, 跳过缓存 deb 复核 (未下载新文件)" >&2
    fi
  else
    echo "警告: 已有工具二进制但无缓存 deb 可复核哈希 (既有安装, 未重新验证)" >&2
  fi
  echo "已就绪: $DIR"
  echo "  UK_QEMU=$BIN/qemu-aarch64-static"
  echo "  UK_AARCH64_AS=$BIN/aarch64-linux-gnu-as"
  echo "  UK_AARCH64_LD=$BIN/aarch64-linux-gnu-ld"
  echo "  UK_AARCH64_LIBDIR=$LIB"
  exit 0
fi

resolve_hashes
fetch_deb "$QEMU_DEB" "pool/universe/q/qemu/$QEMU_DEB"
fetch_deb "$BINU_DEB" "pool/main/b/binutils/$BINU_DEB"

python3 - "$CACHE/$QEMU_DEB" "$CACHE/$BINU_DEB" "$DIR" <<'PYEOF'
import sys, subprocess, tarfile, os, re, shutil
qemu, binu, root = sys.argv[1:4]
root = os.path.realpath(root)
BIN_RE = re.compile(r'^\./usr/bin/(qemu-aarch64-static|'
                    r'aarch64-linux-gnu-(?:as|ld|ld\.bfd))$')
LIB_RE = re.compile(r'^\./usr/lib/x86_64-linux-gnu/'
                    r'(lib(?:opcodes|bfd|ctf)[^/]*)$')
MAX_MEMBERS, MAX_TOTAL = 100000, 256 << 20

def unpack(deb):
    # 流式读 dpkg-deb 输出, 只取白名单路径; 文件先行、符号链接后行,
    # 链接目标解析后必须仍在 root 内; 硬链接/设备等拒绝。
    proc = subprocess.Popen(['dpkg-deb', '--fsys-tarfile', deb],
                            stdout=subprocess.PIPE)
    files, links, seen, total, count = [], [], set(), 0, 0
    try:
        with tarfile.open(fileobj=proc.stdout, mode='r|') as t:
            for m in t:
                count += 1
                if count > MAX_MEMBERS:
                    raise SystemExit('deb 成员过多: %s' % deb)
                mb, ml = BIN_RE.match(m.name), LIB_RE.match(m.name)
                if not mb and not ml:
                    continue
                sub = 'bin' if mb else 'lib'
                base = (mb or ml).group(1)
                if base in ('.', '..') or '/' in base or '\\' in base:
                    raise SystemExit('deb 非法文件名: ' + m.name)
                key = sub + '/' + base
                if key in seen:
                    raise SystemExit('deb 重复成员: ' + m.name)
                seen.add(key)
                out = os.path.join(root, sub, base)
                if os.path.commonpath([root, out]) != root:
                    raise SystemExit('deb 路径逃逸: ' + m.name)
                parent = os.path.join(root, sub)
                if os.path.islink(parent):
                    raise SystemExit('deb 解包目录是符号链接: ' + parent)
                os.makedirs(parent, exist_ok=True)
                if m.issym():
                    links.append((m, out))
                elif m.isreg():
                    total += m.size
                    if total > MAX_TOTAL:
                        raise SystemExit('deb 解包总量超上限')
                    src = t.extractfile(m)
                    if src is None:
                        raise SystemExit('deb 成员不可读: ' + m.name)
                    if os.path.islink(out):
                        os.remove(out)
                    elif os.path.lexists(out) and not os.path.isfile(out):
                        raise SystemExit('deb 目标已存在且非普通文件: ' + out)
                    with src, open(out, 'wb') as o:
                        shutil.copyfileobj(src, o, 1 << 20)
                    os.chmod(out, 0o755 if sub == 'bin' else 0o644)
                else:
                    raise SystemExit('deb 特殊成员类型拒绝: ' + m.name)
    finally:
        if proc.stdout:
            proc.stdout.close()
        if proc.wait() != 0:
            raise SystemExit('dpkg-deb 读取失败: %s' % deb)
    for m, out in links:
        target = m.linkname
        if not target or '\0' in target:
            raise SystemExit('deb 符号链接目标非法: ' + m.name)
        resolved = os.path.normpath(os.path.join(os.path.dirname(out), target)) \
            if not os.path.isabs(target) else os.path.normpath(target)
        if os.path.commonpath([root, resolved]) != root:
            raise SystemExit('deb 符号链接逃逸: %s -> %s' % (m.name, target))
        if os.path.lexists(out):
            if os.path.isdir(out) and not os.path.islink(out):
                raise SystemExit('deb 符号链接目标位置是目录: ' + out)
            os.remove(out)
        os.symlink(target, out)

unpack(qemu)
unpack(binu)
PYEOF
[ -x "$BIN/aarch64-linux-gnu-as" ] || { echo "解包失败: 缺 $BIN/aarch64-linux-gnu-as" >&2; exit 1; }
[ -x "$BIN/qemu-aarch64-static" ] || { echo "解包失败: 缺 $BIN/qemu-aarch64-static" >&2; exit 1; }
echo "已就绪: $DIR"
echo "  UK_QEMU=$BIN/qemu-aarch64-static"
echo "  UK_AARCH64_AS=$BIN/aarch64-linux-gnu-as"
echo "  UK_AARCH64_LD=$BIN/aarch64-linux-gnu-ld"
echo "  UK_AARCH64_LIBDIR=$LIB"
