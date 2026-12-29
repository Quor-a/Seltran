#!/bin/sh
# forge/quick-test.sh —— 对 AI 新编译的 ukernel 二进制做精简回归（真机原生 / 自举均可）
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
chk "hello.ukl" "hello from Android-layer interpreter" "$UK" --api 34 examples/hello.ukl
chk "cross_version" "api=37 policyvers=33" "$UK" --api 37 --policy policies/android37.ukp examples/cross_version.ukl
chk "selinux AVC 1400" "type=1400 audit(uk)" "$UK" --api 37 --policy policies/android37.ukp --allow-control examples/selinux_demo.ukl
chk "条件布尔" "SETBOOL(uk_debug,1)" "$UK" --api 37 --policy policies/android37.ukp --allow-control examples/selinux_demo.ukl
chk "hooks 安卓专属" "UK_SET_PROP(system_prop)" "$UK" --api 37 --policy policies/android37.ukp --allow-control examples/hooks_demo.ukl
chk "aosp_hooks" "KEYSTORE2_LOOKUP" "$UK" --api 37 examples/aosp_hooks.ukl
chk "cross_version 类" "memfd_file_class=9" "$UK" --api 37 --policy policies/android37.ukp examples/cross_version.ukl
chk "linux_distro" "distro=alpine" "$UK" --distro alpine examples/linux_distro.ukl
chk "real_seccomp" "cbpf(app,capset)=196608" "$UK" examples/real_seccomp.ukl
chk "root_direct" "caps=2097350" "$UK" --api 37 examples/root_direct.ukl
chk "root_direct 三层" "why=SECCOMP(capset,cls=0)=TRAP" "$UK" --api 37 examples/root_direct.ukl
[ "$("$UK" --dump-ksp | tail -n +2 | wc -l)" -eq 12 ] && { echo "PASS --dump-ksp 12 代"; p=$((p+1)); } || { echo "FAIL --dump-ksp"; f=$((f+1)); }
[ "$("$UK" --ksp-selftest | wc -l)" -eq 792 ] && { echo "PASS --ksp-selftest 792 行"; p=$((p+1)); } || { echo "FAIL --ksp-selftest"; f=$((f+1)); }
[ "$("$UK" --real-seccomp-selftest | wc -l)" -eq 1188 ] && { echo "PASS --real-seccomp-selftest 1188 行"; p=$((p+1)); } || { echo "FAIL --real-seccomp-selftest"; f=$((f+1)); }
run "arm64_hello.s" "$UK" --api 37 --policy policies/android37.ukp --arm64 examples/arm64_hello.s
run "arm64_alu.s"   "$UK" --api 37 --policy policies/android37.ukp --arm64 examples/arm64_alu.s
run "arm64_atomics.s" "$UK" --api 37 --policy policies/android37.ukp --arm64 examples/arm64_atomics.s

echo "---- quick-test: $p passed, $f failed ----"
[ "$f" -eq 0 ]
