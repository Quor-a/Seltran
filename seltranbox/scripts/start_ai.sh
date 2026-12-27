#!/usr/bin/env bash
# SeltranBox v2.0 AI 工具层一键启动（Rust 无 GC 运行时）
#   ./scripts/start_ai.sh             等同于 stdio
#   ./scripts/start_ai.sh stdio       MCP over stdio（挂 Claude / Cursor）
#   ./scripts/start_ai.sh http        HTTP 工具服务器 127.0.0.1:8765
#   ./scripts/start_ai.sh http 9000   自定义端口
#   ./scripts/start_ai.sh tools       打印 55 个工具的 MCP 清单
#   ./scripts/start_ai.sh schemas     打印 OpenAI function calling 定义
#   ./scripts/start_ai.sh test        跑 cargo test -p seltranbox-runtime
#
# 二进制查找顺序（可用 SELTRANBOX_BIN 直接指定）：
#   rust/target/release/seltranbox[.exe] → rust/target/debug/seltranbox[.exe] → 自动 cargo build --release
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
RUST_DIR="$REPO/rust"

find_bin() {
    local c
    for c in \
        "$RUST_DIR/target/release/seltranbox.exe" \
        "$RUST_DIR/target/release/seltranbox" \
        "$RUST_DIR/target/debug/seltranbox.exe" \
        "$RUST_DIR/target/debug/seltranbox"; do
        if [ -x "$c" ]; then
            printf '%s\n' "$c"
            return 0
        fi
    done
    return 1
}

BIN="${SELTRANBOX_BIN:-}"
if [ -z "$BIN" ]; then
    if ! BIN="$(find_bin)"; then
        echo "[start_ai] 未找到 seltranbox 二进制，执行 cargo build --release -p seltranbox-runtime …" >&2
        (cd "$RUST_DIR" && cargo build --release -p seltranbox-runtime)
        BIN="$(find_bin)" || {
            echo "[start_ai] 构建后仍找不到 seltranbox 二进制" >&2
            exit 1
        }
    fi
fi

MODE="${1:-stdio}"
case "$MODE" in
    stdio)
        exec "$BIN" ai serve
        ;;
    http)
        PORT="${2:-8765}"
        exec "$BIN" ai serve-http --bind "127.0.0.1:$PORT"
        ;;
    tools)
        exec "$BIN" ai tools
        ;;
    schemas)
        exec "$BIN" ai schemas
        ;;
    info)
        exec "$BIN" ai info
        ;;
    test)
        cd "$RUST_DIR"
        exec cargo test -p seltranbox-runtime "${@:2}"
        ;;
    *)
        echo "用法: $0 [stdio|http [port]|tools|schemas|info|test]" >&2
        exit 2
        ;;
esac
