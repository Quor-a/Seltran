#!/bin/sh
# cross_validate_libsepol.sh — 与官方 libsepol 做 policydb 双向交叉验证（可选、需外部工具）
#
# 用法:
#   sh tools/cross_validate_libsepol.sh <libsepol_validate> [secilc] [minimum.cil]
#
# 依赖的「官方侧」工具如何准备（本工程不附带第三方二进制）:
#   gcc -O2 -o build/libsepol_validate tools/libsepol_validate.c -lsepol
#   # secilc 来自 SELinuxProject/selinux, 需与系统 libsepol 版本匹配
#   secilc -c 33 -o /tmp/official.bin secilc/test/minimum.cil
#
# 验证闭环:
#   (A) 官方 secilc 产出的 kernel policy  -> 本工程 PolicyDB 主体完整消费
#   (B) 本工程 v30~v33 夹具             -> 官方 libsepol sepol_policydb_from_image 接受
#   (C) 官方 libsepol 重新写出的二进制    -> 本工程 PolicyDB 主体完整消费
# 系统 libsepol 的 kern_vers 上限决定 (B)(C) 覆盖的版本范围; 更高版本只能靠
# 官方源码逐字段对照（见 policydb.py 顶部「格式依据」）。
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
V=$1
SECILC=${2:-}
MINCIL=${3:-}
TMP=${TMPDIR:-/tmp}/ukp_cross_$$
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT INT TERM
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "PASS $1"; }
bad() { FAIL=$((FAIL+1)); echo "FAIL $1"; }

echo "== (A) 官方 secilc 产物 -> 本工程解析 =="
if [ -n "$SECILC" ] && [ -n "$MINCIL" ]; then
  "$SECILC" -c 33 -o "$TMP/official.bin" -f "$TMP/official.fc" "$MINCIL"
  "$V" "$TMP/official.bin" > "$TMP/a.txt"
  grep -q "libsepol: ACCEPT" "$TMP/a.txt" && ok "官方 secilc v33 策略被官方 libsepol 接受" || bad "官方策略未被官方 libsepol 接受"
  python3 "$ROOT/tools/sepolicy_probe.py" --body "$TMP/official.bin" > "$TMP/a_probe.txt"
  grep -q "消费.*完整" "$TMP/a_probe.txt" && ok "官方 secilc v33 策略被本工程主体完整消费" || bad "官方策略本工程解析不完整"
else
  echo "SKIP (未提供 secilc / minimum.cil)"
fi

echo "== (B)(C) 本工程夹具 -> 官方 libsepol -> 本工程 =="
python3 "$ROOT/tools/make_sepolicy_fixture.py" --all "$TMP/fixtures" > /dev/null
for v in 30 31 32 33 34 35; do
  F="$TMP/fixtures/sepolicy_v$v.bin"
  if "$V" "$F" -o "$TMP/rt$v.bin" > "$TMP/o$v.txt" 2>&1; then
    grep -q "libsepol: ACCEPT" "$TMP/o$v.txt" && ok "v$v 夹具被官方 libsepol 接受" || bad "v$v 官方校验结果异常"
    python3 "$ROOT/tools/sepolicy_probe.py" --body "$TMP/rt$v.bin" > "$TMP/p$v.txt"
    grep -q "消费.*完整" "$TMP/p$v.txt" && ok "v$v 官方往返二进制被本工程主体完整消费" || bad "v$v 官方往返解析不完整"
  else
    # 官方 libsepol 的 POLICYDB_VERSION_MAX 低于该 policyvers 时会明确拒绝, 属预期边界
    RANGE=$(grep -o "version range [0-9]*-[0-9]*" "$TMP/o$v.txt" | head -1)
    if [ -n "$RANGE" ] && grep -q "does not match my $RANGE" "$TMP/o$v.txt"; then
      echo "SKIP v$v (官方 libsepol $RANGE, 超出其版本上限; 该版本靠官方源码逐字段对照)"
    else
      bad "v$v 官方校验异常退出"
      cat "$TMP/o$v.txt"
    fi
  fi
done

echo "---- 交叉验证: $PASS passed, $FAIL failed ----"
[ "$FAIL" -eq 0 ]
