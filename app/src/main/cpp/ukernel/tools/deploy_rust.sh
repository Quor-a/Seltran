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
MIRROR=https://mirrors.cloud.tencent.com/rustup/dist
D=2026-11-27
VER=1.100.1
P="$ROOT/build/rust-toolchain"
DL="$ROOT/build/rust-dl"
mkdir -p "$DL" "$P"

COMPONENTS="cargo-$VER-x86_64-unknown-linux-gnu
rustc-$VER-x86_64-unknown-linux-gnu
rust-std-$VER-x86_64-unknown-linux-gnu
rust-std-$VER-aarch64-linux-android"

for f in $COMPONENTS; do
    [ -f "$DL/$f.tar.xz" ] || {
        echo "==> 下载 $f"
        curl -fsSL --retry 3 -o "$DL/$f.tar.xz" "$MIRROR/$D/$f.tar.xz"
    }
    [ -f "$DL/$f/install.sh" ] || {
        echo "==> 解包 $f (Python tarfile, 避开 utime 限制)"
        mkdir -p "$DL/$f"
        python3 - "$DL/$f.tar.xz" "$DL/$f" <<'PYEOF'
import sys, tarfile, os
arc, dst = sys.argv[1], sys.argv[2]
with tarfile.open(arc, 'r:xz') as t:
    for m in t.getmembers():
        name = m.name.split('/', 1)[1] if '/' in m.name else m.name
        if not name: continue
        out = os.path.join(dst, name)
        os.makedirs(os.path.dirname(out) or dst, exist_ok=True)
        if m.isdir():
            os.makedirs(out, exist_ok=True); continue
        if m.issym() or m.islnk():
            try: os.symlink(m.linkname, out)
            except FileExistsError: pass
            continue
        with open(out, 'wb') as o: o.write(t.extractfile(m).read())
        if m.isreg() and m.mode & 0o111: os.chmod(out, m.mode | 0o500)
PYEOF
    }
    [ -x "$P/bin/rustc" ] && [ -x "$P/bin/cargo" ] && \
      [ -d "$P/lib/rustlib/aarch64-linux-android" ] || {
        echo "==> 安装 $f -> $P"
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
    CH=/dev/shm/cargo-home
    [ -w /dev/shm ] || { echo "需要可写的 /dev/shm 作为 CARGO_HOME" >&2; exit 1; }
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
