#!/usr/bin/env bash
# C 与 Java 两端 selapi 的逐字节对照测试
#
# 为什么要这个：同一个索引被两端各实现一次——C（anbash 内建，跑在 shell 进程）
# 与 Java（App 进程，CmdsApi）。进程隔离决定了没法共用一份实现，那就用测试
# 把「同一事实写两遍会漂移」压住：谁改了格式或语义，这里立刻红。
#
# 依赖：一个 C 编译器（zig / gcc / clang 任一）+ JDK（javac）。
# 缺依赖时明确报「跳过」并返回 0，但会打印缺什么——不假装通过。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IDX="$ROOT/app/src/main/assets/seltranshell"
WORK="$ROOT/.wb-tmp/selapi-parity"
JSRC="$ROOT/app/src/main/java/com/seltran/shell/kit/engine/SelapiIndex.java"
CSRC="$ROOT/app/src/main/cpp/anbash/src/selapi.c"

mkdir -p "$WORK"

# ── 找 C 编译器 ──
CC=""
if command -v zig >/dev/null 2>&1; then CC="zig cc"
elif [ -x "D:/zigpkg/x/ziglang/zig.exe" ]; then CC="D:/zigpkg/x/ziglang/zig.exe cc"
elif command -v gcc >/dev/null 2>&1; then CC="gcc"
elif command -v clang >/dev/null 2>&1; then CC="clang"
fi

# ── 找 JDK ──
JAVAC=""
if command -v javac >/dev/null 2>&1; then JAVAC="javac"; fi

if [ -z "$CC" ] || [ -z "$JAVAC" ]; then
  echo "… 跳过：$([ -z "$CC" ] && echo '没有 C 编译器 ')$([ -z "$JAVAC" ] && echo '没有 javac ')"
  echo "  （这不是通过，是没有验证手段；装上任一 C 编译器 + JDK 后重跑）"
  exit 0
fi

set -e
printf '#include <stdio.h>\nint selapi_run(int, char **, FILE *);\nint main(int c, char **v){return selapi_run(c,v,stdout);}\n' > "$WORK/cmain.c"
# selapi.c 与 rga.c 共用 include/anbash.h 里的 nb_icontains，编译要带头文件路径
$CC -std=c11 -O2 -w -I"$ROOT/app/src/main/cpp/anbash/include" \
    "$WORK/cmain.c" "$CSRC" "$ROOT/app/src/main/cpp/anbash/src/util.c" \
    -o "$WORK/selapi-c"
"$JAVAC" -encoding UTF-8 -d "$WORK/jcls" "$JSRC"
set +e

CASES="stats;class KeyguardManager;class Activity --layer public --limit 5;\
sig requestDismissKeyguard;sig onCreate --api 36 --limit 5;check requestDismissKeyguard;\
check getTorchMode;check glob;check setFullScreenIntent;limits;limits CAMERA;\
limits --tier T1;tiers;bash;bash selapi"
bad=0
n=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  n=$((n + 1))
  # shellcheck disable=SC2086
  SELAPI_ROOT="$IDX" "$WORK/selapi-c" $line > "$WORK/c.out" 2>&1
  rc_c=$?
  # shellcheck disable=SC2086
  java -Dfile.encoding=UTF-8 -cp "$WORK/jcls" \
       com.seltran.shell.kit.engine.SelapiIndex "$IDX" $line > "$WORK/j.out" 2>&1
  rc_j=$?
  # Windows 上 C 的 stdout 是文本模式会写 CRLF、Java 只写 LF；安卓上都是 LF。
  # 归一化行尾，避免把平台差异当成实现不一致。
  sed -i 's/\r$//' "$WORK/c.out" "$WORK/j.out"
  if ! diff -q "$WORK/c.out" "$WORK/j.out" >/dev/null || [ "$rc_c" != "$rc_j" ]; then
    bad=$((bad + 1))
    echo "✘ $line  (exit C=$rc_c J=$rc_j)"
    diff "$WORK/c.out" "$WORK/j.out" | head -6
  fi
done <<< "$(echo "$CASES" | tr ';' '\n')"

echo
if [ "$bad" -eq 0 ]; then
  echo "✔ selapi 两端对照：$n 项全一致（C 与 Java 逐字节相等于同一份索引）"
  exit 0
fi
echo "✘ selapi 两端对照：$n 项中 $bad 项不一致 —— 两端必须同时改"
exit 1
