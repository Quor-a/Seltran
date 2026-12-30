#!/usr/bin/env bash
# verify.sh —— 校验资产包完整性与代际覆盖
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/assets-out}"
INDEX="$HERE/index.tsv"
FAIL=0

echo "== 1. SHA-256 复验 =="
if [[ -f "$OUT/checksums.sha256" ]]; then
  ( cd "$OUT" && sha256sum -c checksums.sha256 2>/dev/null || shasum -a 256 -c checksums.sha256 2>/dev/null ) \
    | tail -n 3
  ( cd "$OUT" && sha256sum -c checksums.sha256 >/dev/null 2>&1 ) || FAIL=1
else
  echo "✘ 未找到 checksums.sha256（先跑 fetch-assets.sh）"; FAIL=1
fi

echo "== 2. 代际覆盖（API 31-37）=="
for a in 31 32 33 34 35 36 37; do
  n=$(awk -F'\t' -v a="$a" '$1==a && $1!~/^#/ {c++} END{print c+0}' "$INDEX")
  printf '  API%s: %s 条组件\n' "$a" "$n"
  [[ "$n" -eq 0 ]] && FAIL=1
done

echo "== 3. secpatch 五方向覆盖 =="
for d in AArch64 SELinux策略 seccomp boot链 root提权; do
  n=$(awk -F'\t' -v d="$d" '$1!~/^#/ && $14 ~ d {c++} END{print c+0}' "$INDEX")
  printf '  %s: %s 条\n' "$d" "$n"
  [[ "$n" -eq 0 ]] && FAIL=1
done

echo "== 4. 组件面 =="
awk -F'\t' '$1!~/^#/ && NF>=15 {print $9}' "$INDEX" | sort | uniq -c | sort -k2

echo "== 5. 缺项 =="
if [[ -s "$OUT/missing.tsv" ]]; then
  echo "  ⚠ 以下路径在对应分支/标签下不存在（如实登记，不算失败）:"
  sed 's/^/    /' "$OUT/missing.tsv" | head -30
else
  echo "  无"
fi

[[ $FAIL -eq 0 ]] && echo "✔ 校验通过" || echo "✘ 校验有缺口"
exit $FAIL
