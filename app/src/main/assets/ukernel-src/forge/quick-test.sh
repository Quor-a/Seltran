#!/bin/sh
# forge/quick-test.sh —— 对 AI 新编译的 ukernel 二进制做精简回归（真机原生 / 自举均可）
# 本版已移除所有示例样本；验证一律走内建自检与真实程序，不依赖任何样本脚本。
# 用法: sh forge/quick-test.sh <ukernel 二进制路径>
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UK="${1:-/workspace/ukernel-out/ukernel.new}"
[ -x "$UK" ] || { echo "✘ 二进制不可执行：$UK"; exit 127; }
cd "$ROOT"
p=0; f=0
chk() { # chk <label> <子串> <命令...>
  label="$1"; want="$2"; shift 2
  out="$("$@" 2>&1)" || { echo "FAIL $label (exit)"; f=$((f+1)); return; }
  case "$out" in *"$want"*) echo "PASS $label"; p=$((p+1)) ;; *) echo "FAIL $label"; f=$((f+1)) ;; esac
}
run() { # run <label> <命令...> 期望退出码 0
  label="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "PASS $label"; p=$((p+1)); else echo "FAIL $label"; f=$((f+1)); fi
}

chk "selftest" "SELFTEST OK" "$UK" --selftest
[ "$("$UK" --dump | tail -n +2 | wc -l)" -eq 12 ] && { echo "PASS 12 代画像"; p=$((p+1)); } || { echo "FAIL 12 代画像"; f=$((f+1)); }
[ "$("$UK" --dump-ksp | tail -n +2 | wc -l)" -eq 12 ] && { echo "PASS --dump-ksp 12 代"; p=$((p+1)); } || { echo "FAIL --dump-ksp"; f=$((f+1)); }
[ "$("$UK" --dump-distros | tail -n +2 | wc -l)" -eq 3 ] && { echo "PASS --dump-distros 3 套"; p=$((p+1)); } || { echo "FAIL --dump-distros"; f=$((f+1)); }
[ "$("$UK" --ksp-selftest | wc -l)" -eq 792 ] && { echo "PASS --ksp-selftest 792 行"; p=$((p+1)); } || { echo "FAIL --ksp-selftest"; f=$((f+1)); }
[ "$("$UK" --real-seccomp-selftest | wc -l)" -eq 1188 ] && { echo "PASS --real-seccomp-selftest 1188 行"; p=$((p+1)); } || { echo "FAIL --real-seccomp-selftest"; f=$((f+1)); }
run "--kernel-hash-selftest" "$UK" --kernel-hash-selftest
run "--channel-arb-selftest" "$UK" --channel-arb-selftest
run "--identity-attestation-selftest" "$UK" --identity-attestation-selftest
run "--cap-info" "$UK" --cap-info

echo "---- quick-test: $p passed, $f failed ----"
[ "$f" -eq 0 ]
