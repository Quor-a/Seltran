#!/bin/sh
# deploy_rust.sh — 自行部署 Rust 工具链并实跑阶段 0 PoC 的全部动态验证。
#
# 背景: 沙盒出口对 static.rust-lang.org / crates.io / rsproxy / tuna 均 403,
#   腾讯云 rustup 镜像 (mirrors.cloud.tencent.com/rustup/dist) 可用;
#   绑定挂载不允许 utime, tar 解包会报 "Cannot utime" 但内容完整, 故用
#   Python tarfile 解包 (不设 mtime), 再走各组件自带 install.sh 装到统一 prefix。
#
# 产物: build/rust-toolchain (rustc/cargo + 宿主 std + aarch64-linux-android std + cbindgen)
# 幂等: 包与解包目录缓存于 build/rust-dl, prefix 已装则跳过安装。
set -e
cd "$(dirname "$0")/.."
ROOT=$(pwd)
MIRROR="${UK_RUST_MIRROR:-https://mirrors.cloud.tencent.com/rustup/dist}"
D=2026-11-27
VER=1.100.1
P="$ROOT/build/rust-toolchain"
DL="$ROOT/build/rust-dl"
mkdir -p "$DL" "$P"

COMPONENTS="cargo-$VER-x86_64-unknown-linux-gnu
rustc-$VER-x86_64-unknown-linux-gnu
rust-std-$VER-x86_64-unknown-linux-gnu
rust-std-$VER-aarch64-linux-android"

# ---- 官方哈希校验 (fail-closed) ----
# 组件包从镜像下载, 但期望 SHA-256 只来自官方渠道清单:
#   https://static.rust-lang.org/dist/channel-rust-$VER.toml (+ 同名 .sha256)
# 清单格式见 Rust Forge https://forge.rust-lang.org/infra/channel-layout.html
# (pkg.<name>.target.<triple>.xz_hash)。先校验清单自身与其 .sha256 一致,
# 再逐组件校验 xz_hash。官方站不可达时, 操作者可从上述官方清单查得哈希后
# 经 UK_RUST_CARGO_SHA256 / UK_RUST_RUSTC_SHA256 / UK_RUST_STD_HOST_SHA256 /
# UK_RUST_STD_ANDROID_SHA256 提供; 两者皆无则拒绝下载, 绝不无校验安装。
HASHES="$DL/.expected-hashes-$VER"
python3 - "$VER" "$HASHES" <<'PYEOF'
import hashlib, os, re, subprocess, sys, tempfile
ver, out = sys.argv[1:3]
want = [
    ('cargo-%s-x86_64-unknown-linux-gnu' % ver, 'cargo',
     'x86_64-unknown-linux-gnu', 'UK_RUST_CARGO_SHA256'),
    ('rustc-%s-x86_64-unknown-linux-gnu' % ver, 'rustc',
     'x86_64-unknown-linux-gnu', 'UK_RUST_RUSTC_SHA256'),
    ('rust-std-%s-x86_64-unknown-linux-gnu' % ver, 'rust-std',
     'x86_64-unknown-linux-gnu', 'UK_RUST_STD_HOST_SHA256'),
    ('rust-std-%s-aarch64-linux-android' % ver, 'rust-std',
     'aarch64-linux-android', 'UK_RUST_STD_ANDROID_SHA256'),
]
got = {}
for comp, pkg, triple, env in want:
    v = os.environ.get(env, '').strip().lower()
    if v:
        if not re.fullmatch(r'[0-9a-f]{64}', v):
            sys.exit('%s 不是 64 位十六进制 SHA-256, 拒绝' % env)
        got[comp] = v
if len(got) < len(want):
    official = os.environ.get(
        'UK_RUST_OFFICIAL_DIST', 'https://static.rust-lang.org/dist').rstrip('/')
    if not official.startswith('https://'):
        sys.exit('UK_RUST_OFFICIAL_DIST 必须是 https, 拒绝')
    manifest_url = '%s/channel-rust-%s.toml' % (official, ver)
    with tempfile.TemporaryDirectory() as td:
        mp, sp = os.path.join(td, 'm.toml'), os.path.join(td, 'm.sha256')
        for url, dst in ((manifest_url, mp), (manifest_url + '.sha256', sp)):
            r = subprocess.run(['curl', '-fsSL', '--retry', '3',
                                '-o', dst, url])
            if r.returncode != 0:
                sys.exit('无法取得官方 Rust 清单 %s; 请从该官方 URL 查得各组件 '
                         'xz_hash 后经 UK_RUST_*_SHA256 环境变量提供, '
                         '否则拒绝下载 (fail-closed)' % manifest_url)
        expect = open(sp).read().split()[0].lower()
        actual = hashlib.sha256(open(mp, 'rb').read()).hexdigest()
        if actual != expect:
            sys.exit('官方清单与其 .sha256 不一致, 拒绝')
        try:
            import tomllib
        except ImportError:
            sys.exit('需要 Python 3.11+ tomllib 解析官方清单, 或经 '
                     'UK_RUST_*_SHA256 提供哈希; 拒绝无校验下载')
        manifest = tomllib.load(open(mp, 'rb'))
    for comp, pkg, triple, env in want:
        if comp in got:
            continue
        try:
            entry = manifest['pkg'][pkg]['target'][triple]
            xz_hash = entry['xz_hash'].lower()
            xz_url = entry.get('xz_url', '')
        except Exception:
            sys.exit('官方清单缺 %s/%s 的 xz_hash, 拒绝' % (pkg, triple))
        if xz_url and os.path.basename(xz_url) != comp + '.tar.xz':
            sys.exit('官方清单 xz_url 与期望组件不符: %s' % xz_url)
        if not re.fullmatch(r'[0-9a-f]{64}', xz_hash):
            sys.exit('官方清单 xz_hash 格式非法: %s' % comp)
        got[comp] = xz_hash
with open(out, 'w') as f:
    for comp, _, _, _ in want:
        f.write('%s %s\n' % (comp, got[comp]))
print('Rust 组件期望哈希已确定 (官方清单/环境变量)')
PYEOF

expected_hash() {
  awk -v c="$1" '$1 == c { print $2 }' "$HASHES"
}
verify_component() {
  # $1=文件 $2=期望 sha256
  python3 - "$1" "$2" <<'PYEOF'
import hashlib, sys
path, expect = sys.argv[1:3]
h = hashlib.sha256()
with open(path, 'rb') as f:
    for chunk in iter(lambda: f.read(1 << 20), b''):
        h.update(chunk)
if h.hexdigest() != expect:
    sys.exit('SHA-256 不符: %s (期望 %s), 拒绝解包/安装' % (path, expect))
PYEOF
}

for f in $COMPONENTS; do
    EXP=$(expected_hash "$f")
    [ -n "$EXP" ] || { echo "缺 $f 的期望哈希, 拒绝" >&2; exit 1; }
    if [ -f "$DL/$f.tar.xz" ] && ! verify_component "$DL/$f.tar.xz" "$EXP"; then
        echo "缓存的 $f.tar.xz 校验失败, 删除后重新下载" >&2
        rm -f "$DL/$f.tar.xz"
    fi
    if [ ! -f "$DL/$f.tar.xz" ]; then
        echo "==> 下载 $f"
        case "$MIRROR" in
          https://*) ;;
          file://*) [ "${UK_ALLOW_FILE_URL:-}" = 1 ] || {
            echo "拒绝非 https 下载源: $MIRROR" >&2; exit 1; } ;;
          *) echo "拒绝非 https 下载源: $MIRROR" >&2; exit 1 ;;
        esac
        curl -fsSL --retry 3 -o "$DL/$f.tar.xz.part" "$MIRROR/$D/$f.tar.xz"
        verify_component "$DL/$f.tar.xz.part" "$EXP" || {
            rm -f "$DL/$f.tar.xz.part"; exit 1; }
        mv "$DL/$f.tar.xz.part" "$DL/$f.tar.xz"
    fi
    [ -f "$DL/$f/install.sh" ] || {
        echo "==> 解包 $f (Python tarfile, 避开 utime 限制)"
        mkdir -p "$DL/$f"
        python3 - "$DL/$f.tar.xz" "$DL/$f" "$f" <<'PYEOF'
import sys, tarfile, os, shutil
arc, dst, top = sys.argv[1:4]
root = os.path.realpath(dst)
MAX_MEMBERS, MAX_TOTAL = 100000, 2 << 30

def safe_dst(rel):
    if not rel or rel.startswith('/') or '\\' in rel or '\0' in rel:
        raise SystemExit('tar 非法路径: %r' % rel)
    parts = [p for p in rel.split('/') if p not in ('', '.')]
    if any(p == '..' for p in parts):
        raise SystemExit('tar 路径逃逸: ' + rel)
    out = os.path.join(root, *parts) if parts else root
    if os.path.commonpath([root, out]) != root:
        raise SystemExit('tar 路径逃逸: ' + rel)
    return out

def ensure_parent(out):
    rel = os.path.relpath(os.path.dirname(out), root)
    cur = root
    if rel != '.':
        for part in rel.split(os.sep):
            cur = os.path.join(cur, part)
            if os.path.islink(cur):
                raise SystemExit('tar 解包祖先是符号链接: ' + cur)
            os.makedirs(cur, exist_ok=True)

with tarfile.open(arc, 'r:xz') as t:
    members = t.getmembers()
    if len(members) > MAX_MEMBERS:
        raise SystemExit('tar 成员过多: %d' % len(members))
    seen, total, files, links = set(), 0, [], []
    for m in members:
        name = m.name.rstrip('/')
        if name != top and not name.startswith(top + '/'):
            raise SystemExit('tar 成员不在期望顶层目录 %s 下: %s' % (top, m.name))
        rel = name[len(top):].lstrip('/')
        if not rel:
            continue
        if rel in seen:
            raise SystemExit('tar 重复成员: ' + m.name)
        seen.add(rel)
        if m.isdir():
            continue
        if m.issym():
            links.append((m, rel))
        elif m.isreg():
            total += m.size
            if total > MAX_TOTAL:
                raise SystemExit('tar 解包总量超上限 (tar bomb 防护)')
            files.append((m, rel))
        else:
            # 硬链接/设备/fifo 等一律拒绝
            raise SystemExit('tar 特殊成员类型拒绝: %s' % m.name)
    for m, rel in files:
        out = safe_dst(rel)
        ensure_parent(out)
        if os.path.islink(out):
            os.remove(out)
        elif os.path.lexists(out) and not os.path.isfile(out):
            raise SystemExit('tar 目标已存在且非普通文件: ' + out)
        src = t.extractfile(m)
        if src is None:
            raise SystemExit('tar 成员不可读: ' + m.name)
        with src, open(out, 'wb') as o:
            shutil.copyfileobj(src, o, 1 << 20)
        # 去掉 setuid/setgid/sticky, 只保留可执行位语义
        os.chmod(out, 0o755 if m.mode & 0o111 else 0o644)
    for m, rel in links:
        out = safe_dst(rel)
        ensure_parent(out)
        target = m.linkname
        if not target or '\0' in target:
            raise SystemExit('tar 符号链接目标非法: ' + m.name)
        resolved = os.path.normpath(os.path.join(os.path.dirname(out), target)) \
            if not os.path.isabs(target) else os.path.normpath(target)
        if os.path.commonpath([root, resolved]) != root:
            raise SystemExit('tar 符号链接逃逸: %s -> %s' % (m.name, target))
        if os.path.lexists(out):
            if os.path.isdir(out) and not os.path.islink(out):
                raise SystemExit('tar 符号链接目标位置是目录: ' + out)
            os.remove(out)
        os.symlink(target, out)
PYEOF
    }
    [ -x "$P/bin/rustc" ] && [ -x "$P/bin/cargo" ] && \
      [ -d "$P/lib/rustlib/aarch64-linux-android" ] || {
        echo "==> 安装 $f -> $P"
        [ -f "$DL/$f/install.sh" ] && [ ! -L "$DL/$f/install.sh" ] || {
            echo "install.sh 缺失或为符号链接, 拒绝执行" >&2; exit 1; }
        (cd "$DL/$f" && sh install.sh --prefix="$P" --disable-ldconfig) >/dev/null
    }
done

echo "==> 工具链: $("$P/bin/rustc" --version) / $("$P/bin/cargo" --version)"
"$P/bin/rustc" --print target-list | grep -qx aarch64-linux-android || {
    echo "缺少 aarch64-linux-android 目标" >&2; exit 1; }
echo "==> aarch64-linux-android rust-std: $(ls "$P/lib/rustlib/aarch64-linux-android/lib" | wc -l) 个库文件"

export PATH="$P/bin:$PATH"

# ---- cbindgen: 稀疏索引镜像偶发 403, 用本地带重试代理承接 ----
CB="$P/bin/cbindgen"
if [ ! -x "$CB" ]; then
    PORT=18743
    echo "==> 启动 crates 稀疏索引重试代理 (127.0.0.1:$PORT)"
    nohup python3 tools/crates_mirror_proxy.py --port "$PORT" \
        --cache "$ROOT/build/crates-proxy-cache" > "$ROOT/build/crates-proxy.log" 2>&1 &
    PROXY_PID=$!
    trap 'kill "$PROXY_PID" 2>/dev/null || true' EXIT INT TERM
    sleep 1
    cat > "$ROOT/build/cargo-crates-proxy.toml" <<EOF
[source.crates-io]
replace-with = "proxy"
[source.proxy]
registry = "sparse+http://127.0.0.1:$PORT/"
[net]
retry = 10
EOF
    # 绑定挂载不允许 utime, crate 解包须在 tmpfs 上做 CARGO_HOME
    CH="${UK_CARGO_HOME:-/dev/shm/cargo-home}"
    case "$CH" in /*) ;; *) echo "UK_CARGO_HOME 必须是绝对路径" >&2; exit 1 ;; esac
    mkdir -p "$(dirname "$CH")" 2>/dev/null || true
    [ -w "$(dirname "$CH")" ] || { echo "CARGO_HOME 父目录不可写: $CH (可用 UK_CARGO_HOME 覆盖)" >&2; exit 1; }
    mkdir -p "$CH"
    echo "==> cargo install cbindgen 0.29.0 (走本地重试代理)"
    CARGO_HOME="$CH" cargo install cbindgen --version 0.29.0 \
        --root "$P" --config "$ROOT/build/cargo-crates-proxy.toml"
    kill "$PROXY_PID" 2>/dev/null || true
    trap - EXIT INT TERM
fi
[ -x "$CB" ] || { echo "cbindgen 部署失败" >&2; exit 1; }
echo "==> cbindgen: $("$CB" --version)"
echo "==> 用真 cbindgen 重新生成 rust/include/ukernel_rust_poc.h"
"$CB" --config "$ROOT/rust/cbindgen.toml" \
      --output "$ROOT/rust/include/ukernel_rust_poc.h" "$ROOT/rust/src/lib.rs"

echo "==> PoC 契约 + 动态实跑 (python3 tools/rust_poc_check.py)"
python3 tools/rust_poc_check.py

echo "==> Rust 工具链 / cbindgen 部署与 PoC 动态验证完成 (唯一目标 ABI 仍为 arm64-v8a)"
