#!/usr/bin/env bash
# verify-official.sh —— 校验官方 66 格矩阵、角落清单、代际范围、契约列与 SHA-256
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
FACES="$HERE/official-faces.tsv"
HIDDEN="$HERE/official-hidden.tsv"
ALIAS="$HERE/official-alias.tsv"
ATOM="$HERE/official-atom.tsv"
UNIQ="$HERE/official-atom-unique.tsv"
CROSS="$HERE/official-cross.tsv"
EVI="$HERE/official-evidence.tsv"
EXTRA="$HERE/official-adb-extra.tsv"
TOK="$HERE/official-identity-token.tsv"
TREQ="$HERE/official-token-request.tsv"
SURF="$HERE/official-opensource-surface.tsv"
VERD="$HERE/official-requested-verdict.tsv"
BND="$HERE/official-closed-boundary.tsv"
OUT="${1:-$HERE/official-out}"
FACES_11=(分区 引导 加载 构建 身份证明 请求 执行 读 写 删 API)
COMPS=("AVB与模块签名" "AIDL_Binder" "Bootloader" "init_boot" "SELinux可执行机制" "ADB_shell")
# cross 关系层允许引用 open-surface 子系统与 shape（不改 faces 66 格的 COMPS/FACES_11）
CROSS_COMPS=("${COMPS[@]}" "ART运行时" "hiddenapi非SDK名单" "APEX与Mainline" "AIDL_HIDL冻结面" "VINTF兼容性矩阵" "加密与密钥包装" "KeyMint_Gatekeeper_Weaver" "测试与CTS" "Bionic_libcore_SDK" "内核开源面" "多媒体与图形开源面" "系统服务与资源开源面" "构建系统Soong" "虚拟化AVF_pKVM" "可观测性logd_statsd_Perfetto" "CDD与GSI设备目标" "Rust化与AIDL后端" "RRO资源叠加面" "OTA更新引擎与虚拟AB" "Zygote与system_server启动链" "Connectivity与eBPF网络栈" "蓝牙Fluoride与Mainline" "WiFi与Supplicant_Hostapd" "电源与热管理HAL" "boot镜像与profile官方面")
CROSS_FACES=("${FACES_11[@]}" 证明 执行端口 授权 调试 执行跃迁 源码树 预编译产物 配置契约 旗标名单 加密包装 测试矩阵 注解隐藏 冻结快照 APEX容器 签名验签 证书链 二进制策略)
EXTRA_FACES=(执行端口 授权 调试 执行跃迁)
FAIL=0
TMP_ATOM="$(mktemp "${TMPDIR:-/tmp}/seltran-atom.XXXXXX")"; TMP_UNIQ="$(mktemp "${TMPDIR:-/tmp}/seltran-uniq.XXXXXX")"; TMP_TREQ="$(mktemp "${TMPDIR:-/tmp}/seltran-treq.XXXXXX")"; trap 'rm -f "$TMP_ATOM" "$TMP_UNIQ" "$TMP_TREQ"' EXIT

echo "== 1. 官方 6×11 矩阵 =="
n=$(grep -vc '^#' "$FACES")
echo "  official-faces.tsv: $n 行（应为 66）"
[[ "$n" -ne 66 ]] && FAIL=1
for c in "${COMPS[@]}"; do
  for f in "${FACES_11[@]}"; do
    awk -F'\t' -v c="$c" -v f="$f" '$1==c && $2==f {ok=1} END{exit !ok}' "$FACES" \
      || { echo "  ✘ 缺格 $c / $f"; FAIL=1; }
  done
done
echo "  66 格齐备；hidden 另允许「证明」及 ADB 专属三面"
echo "  列数分布:"; awk -F'\t' '$1!~/^#/ && NF {print NF}' "$FACES" | sort | uniq -c

echo "== 2. 角落/隐藏清单 =="
h=$(grep -vc '^#' "$HIDDEN")
echo "  official-hidden.tsv: $h 行"
awk -F'\t' '$1!~/^#/ && NF {print NF}' "$HIDDEN" | sort | uniq -c
awk -F'\t' '$1!~/^#/ && NF {print $1}' "$HIDDEN" | sort | uniq -c
for f in "${FACES_11[@]}"; do
  awk -F'\t' -v f="$f" '$2==f {ok=1} END{exit !ok}' "$HIDDEN" \
    || { echo "  ✘ 隐藏清单缺面 $f"; FAIL=1; }
done

echo "== 2.5 别名表（裸名→官方精确路径）=="
a=$(grep -vc '^#' "$ALIAS")
echo "  official-alias.tsv: $a 行"
awk -F'\t' '$1!~/^#/ && NF {print NF}' "$ALIAS" | sort | uniq -c
awk -F'\t' '$1!~/^#/ && NF && ($2=="" || $2!~/=/ || $3=="") {print "  ✘ 无候选或空 kind: "$1; bad=1} END{exit bad}' "$ALIAS" || FAIL=1

echo "== 2.6 全量原子化（公开的全部拆出来）=="
if [[ -f "$ATOM" ]]; then
  t=$(grep -vc '^#' "$ATOM")
  echo "  official-atom.tsv: $t 行"
  awk -F'\t' '$1!~/^#/ && NF {print NF}' "$ATOM" | sort | uniq -c
  echo "  kind 分布:"; awk -F'\t' '$1!~/^#/ && NF {print $4}' "$ATOM" | sort | uniq -c | sort -rn | head -20
  awk -F'\t' '$1!~/^#/ && NF && ($4=="" || $5=="") {print "  ✘ 空 kind/value"; bad=1} END{exit bad}' "$ATOM" || FAIL=1
  for c in "${COMPS[@]}"; do
    awk -F'\t' -v c="$c" '$1==c {ok=1} END{exit !ok}' "$ATOM" || { echo "  ✘ 原子表缺组件 $c"; FAIL=1; }
  done
  for f in "${FACES_11[@]}"; do
    awk -F'\t' -v f="$f" '$2==f {ok=1} END{exit !ok}' "$ATOM" || { echo "  ✘ 原子表缺面 $f"; FAIL=1; }
  done
  # 原子表须能由 expand-official.sh 重跑复现
  ./expand-official.sh "$TMP_ATOM" "$TMP_UNIQ" >/dev/null 2>&1 || { echo "  ✘ expand-official.sh 不可重跑"; FAIL=1; }
  if [[ -f "$TMP_ATOM" ]]; then
    diff -q <(grep -v '^#' "$ATOM") <(grep -v '^#' "$TMP_ATOM") >/dev/null \
      && echo "  ✔ 可重跑复现" || { echo "  ✘ 原子表与重跑结果不一致（需重跑 expand-official.sh）"; FAIL=1; }
  fi
  if [[ -f "$UNIQ" ]]; then
    u=$(grep -vc '^#' "$UNIQ")
    echo "  official-atom-unique.tsv: $u 个唯一资产名"
    awk -F'\t' '$1!~/^#/ && NF {print NF}' "$UNIQ" | sort | uniq -c
    awk -F'\t' '$1!~/^#/ && NF && ($2=="" || $3=="") {print "  ✘ 空 count/kinds"; bad=1} END{exit bad}' "$UNIQ" || FAIL=1
    diff -q <(grep -v '^#' "$UNIQ") <(grep -v '^#' "$TMP_UNIQ") >/dev/null \
      && echo "  ✔ 唯一清单可重跑复现" || { echo "  ✘ 唯一清单与重跑结果不一致"; FAIL=1; }
    # 唯一数不应超过原子行数，且必须远小于（存在大量重复）
    [[ "$u" -le "$t" ]] || { echo "  ✘ 唯一数大于原子行数"; FAIL=1; }
  else
    echo "  ⚠ 尚未生成唯一清单（先跑 ./expand-official.sh）"; FAIL=1
  fi
else
  echo "  ⚠ 尚未生成（先跑 ./expand-official.sh）"; FAIL=1
fi

echo "== 2.7 跨组件交叉点（6 类官方接缝）=="
c=$(grep -vc '^#' "$CROSS")
echo "  official-cross.tsv: $c 行"
awk -F'\t' '$1!~/^#/ && NF {print NF}' "$CROSS" | sort | uniq -c
awk -F'\t' '$1!~/^#/ && NF && ($1=="" || $3=="" || $5=="" || $6=="" || $7=="" || $8=="") {print "  ✘ 空列: "$1"/"$3; bad=1} END{exit bad}' "$CROSS" || FAIL=1
for comp in "${COMPS[@]}"; do
  awk -F'\t' -v c="$comp" '($1==c || $3==c) {ok=1} END{exit !ok}' "$CROSS" \
    || { echo "  ✘ 交叉表缺组件 $comp"; FAIL=1; }
done
awk -F'\t' -v c="${CROSS_COMPS[*]}" 'BEGIN{n=split(c,a," "); for(i=1;i<=n;i++)ok[a[i]]=0} $1!~/^#/ && NF {if(!($1 in ok)){print "  ✘ 未知组件 "$1; bad=1}; if(!($3 in ok)){print "  ✘ 未知组件 "$3; bad=1}} END{exit bad}' "$CROSS" || FAIL=1
awk -F'\t' -v f="${CROSS_FACES[*]}" 'BEGIN{n=split(f,a," "); for(i=1;i<=n;i++)ok[a[i]]=1} $1!~/^#/ && NF {if(!($2 in ok)){print "  ✘ 未知面 "$2; bad=1}; if(!($4 in ok)){print "  ✘ 未知面 "$4; bad=1}} END{exit bad}' "$CROSS" || FAIL=1
echo "  完成"

echo "== 2.8 官方证据源（目录页/文档/提交 URL）=="
e=$(grep -vc '^#' "$EVI")
echo "  official-evidence.tsv: $e 行"
awk -F'\t' '$1!~/^#/ && NF {print NF}' "$EVI" | sort | uniq -c
awk -F'\t' '$1!~/^#/ && NF && $4!~/^https?:\/\// {print "  ✘ 非 http URL: "$4; bad=1} END{exit bad}' "$EVI" || FAIL=1
awk -F'\t' '$1!~/^#/ && NF && ($1=="" || $2=="" || $3=="" || $5=="" || $6=="") {print "  ✘ 空列: "$1"/"$2; bad=1} END{exit bad}' "$EVI" || FAIL=1
awk -F'\t' -v c="${COMPS[*]}" 'BEGIN{n=split(c,a," "); for(i=1;i<=n;i++)ok[a[i]]=1} $1!~/^#/ && NF && !($1 in ok) {print "  ✘ 未知组件 "$1; bad=1} END{exit bad}' "$EVI" || FAIL=1
echo "  evidence_type:"; awk -F'\t' '$1!~/^#/ && NF {print "    " $3}' "$EVI" | sort | uniq -c
echo "  完成"

echo "== 2.9 ADB_shell 专属操作面（执行端口/授权/调试/执行跃迁） =="
x=0
if [[ -f "$EXTRA" ]]; then
  x=$(grep -vc '^#' "$EXTRA")
  echo "  official-adb-extra.tsv: $x 行（应为 4）"
  [[ "$x" -ne 4 ]] && FAIL=1
  awk -F'\t' '$1!~/^#/ && NF {print NF}' "$EXTRA" | sort | uniq -c
  awk -F'\t' '$1!~/^#/ && NF && ($1!="ADB_shell" || $10=="") {print "  ✘ 组件错或 authority 空: "$1"/"$2; bad=1} END{exit bad}' "$EXTRA" || FAIL=1
  for f in "${EXTRA_FACES[@]}"; do
    awk -F'\t' -v f="$f" '$2==f {ok=1} END{exit !ok}' "$EXTRA" || { echo "  ✘ 专属面缺 $f"; FAIL=1; }
    awk -F'\t' -v f="$f" '$3=="adb_extra" && $2==f {ok=1} END{exit !ok}' "$ATOM" 2>/dev/null || { echo "  ✘ 原子表缺 adb_extra 面 $f"; FAIL=1; }
  done
  echo "  完成"
else
  echo "  ✘ 缺 official-adb-extra.tsv"; FAIL=1
fi

echo "== 2.10 身份请求令牌契约（14 类 × 7 代 = 98） =="
tk=0
if [[ -f "$TOK" ]]; then
  tk=$(grep -vc '^#' "$TOK")
  echo "  official-identity-token.tsv: $tk 行（应为 98）"
  [[ "$tk" -ne 98 ]] && FAIL=1
  awk -F'\t' '$1!~/^#/ && NF {print NF}' "$TOK" | sort | uniq -c
  awk -F'\t' '$1!~/^#/ && NF && ($1=="" || $2=="" || $3=="" || $4=="" || $5=="" || $6=="" || $10=="") {print "  ✘ 空列: "$1; bad=1} END{exit bad}' "$TOK" || FAIL=1
  awk -F'\t' '$1!~/^#/ && NF && $3<31 {print "  ✘ api<31: "$1; bad=1} $1!~/^#/ && NF && $3>37 {print "  ✘ api>37: "$1; bad=1} END{exit bad}' "$TOK" || FAIL=1
  awk -F'\t' '$1!~/^#/ && NF {print $3}' "$TOK" | sort -u | tr '\n' ' '; echo " (代际)"
  awk -F'\t' '$1!~/^#/ && NF {print $2}' "$TOK" | sort -u | wc -l | xargs echo "  kind 数:"
  awk -F'\t' '$1!~/^#/ && NF {print $1}' "$TOK" | sort | uniq -d | head -5 | while read d; do echo "  ✘ token_id 重复: $d"; done
  awk -F'\t' '$1!~/^#/ && NF {print $1}' "$TOK" | sort | uniq -d | grep -q . && FAIL=1
  ./tokenize-identity.sh "$TMP_TREQ" >/dev/null 2>&1 || { echo "  ✘ tokenize-identity.sh 不可重跑"; FAIL=1; }
  if [[ -f "$TREQ" ]]; then
    tr=$(grep -vc '^#' "$TREQ")
    echo "  official-token-request.tsv: $tr 行（应为 98）"
    [[ "$tr" -ne 98 ]] && FAIL=1
    diff -q <(grep -v '^#' "$TREQ") <(grep -v '^#' "$TMP_TREQ") >/dev/null \
      && echo "  ✔ 令牌表可重跑复现" || { echo "  ✘ 令牌表与重跑结果不一致"; FAIL=1; }
  else
    echo "  ✘ 缺 official-token-request.tsv"; FAIL=1
  fi
  echo "  完成"
else
  echo "  ✘ 缺 official-identity-token.tsv"; FAIL=1
fi

echo "== 2.11 开源面全图（25 子系统 × 6 面 = 150 行）与闭源边界 =="
SHAPES=(源码树 注解隐藏 旗标名单 冻结快照 APEX容器 预编译产物 二进制策略 签名验签 加密包装 证书链 配置契约 测试矩阵)
VIS=(public hidden wrapped frozen prebuilt signed encrypted)
sf=0
if [[ -f "$SURF" ]]; then
  sf=$(grep -vc '^#' "$SURF")
  echo "  official-opensource-surface.tsv: $sf 行（应为 150）"
  [[ "$sf" -ne 150 ]] && FAIL=1
  awk -F'\t' '$1!~/^#/ && NF {print NF}' "$SURF" | sort | uniq -c
  awk -F'\t' '$1!~/^#/ && NF && ($1=="" || $2=="" || $3=="" || $4=="" || $5=="" || $6=="" || $7=="" || $8=="" || $9=="" || $10=="") {print "  ✘ 空列: "$1; bad=1} END{exit bad}' "$SURF" || FAIL=1
  for sh in "${SHAPES[@]}"; do
    awk -F'\t' -v x="$sh" '$3==x {ok=1} END{exit !ok}' "$SURF" || { echo "  ✘ 缺 shape $sh"; FAIL=1; }
  done
  for v in "${VIS[@]}"; do
    awk -F'\t' -v x="$v" '$4==x {ok=1} END{exit !ok}' "$SURF" || { echo "  ✘ 缺 visibility $v"; FAIL=1; }
  done
  awk -F'\t' '$1!~/^#/ && NF {print $1}' "$SURF" | sort | uniq -d | grep -q . && { echo "  ✘ surface_id 重复"; FAIL=1; }
  sn=$(awk -F'\t' '$1!~/^#/ && NF {print $2}' "$SURF" | sort -u | wc -l); echo "  子系统数: $sn"; [[ "$sn" -ne 25 ]] && FAIL=1
  awk -F'\t' '$3=="surface" {ok=1} END{exit !ok}' "$ATOM" 2>/dev/null || { echo "  ✘ 原子表缺 surface"; FAIL=1; }
  echo "  完成"
else
  echo "  ✘ 缺 official-opensource-surface.tsv"; FAIL=1
fi
if [[ -f "$BND" ]]; then
  bd=$(grep -vc '^#' "$BND")
  echo "  official-closed-boundary.tsv: $bd 行（应为 34）"
  [[ "$bd" -ne 34 ]] && FAIL=1
  awk -F'\t' '$1!~/^#/ && NF {print NF}' "$BND" | sort | uniq -c
  awk -F'\t' '$1!~/^#/ && NF && ($1=="" || $2=="" || $3=="" || $4=="" || $5=="" || $6=="") {print "  ✘ 边界表空列: "$1; bad=1} END{exit bad}' "$BND" || FAIL=1
  awk -F'\t' '$3=="boundary" {ok=1} END{exit !ok}' "$ATOM" 2>/dev/null || { echo "  ✘ 原子表缺 boundary 说明"; FAIL=1; }
  echo "  完成（闭源边界不生成拉取 URL、不进唯一资产清单）"
else
  echo "  ✘ 缺 official-closed-boundary.tsv"; FAIL=1
fi

echo "== 2.12 用户点名项归属裁决（只拉安卓官方的） =="
if [[ -f "$VERD" ]]; then
  vd=$(grep -vc '^#' "$VERD")
  echo "  official-requested-verdict.tsv: $vd 行（应为 14）"
  [[ "$vd" -ne 14 ]] && FAIL=1
  awk -F'\t' '$1!~/^#/ && NF {print NF}' "$VERD" | sort | uniq -c
  awk -F'\t' '$1!~/^#/ && NF && ($1=="" || $2=="" || $3=="" || $4=="" || $5=="" || $6=="") {print "  ✘ 裁决表空列: "$1; bad=1} END{exit bad}' "$VERD" || FAIL=1
  p2=$(awk -F'\t' '$2=="PULL"' "$VERD" | wc -l); e2=$(awk -F'\t' '$2=="EXCLUDE"' "$VERD" | wc -l)
  echo "  PULL: $p2  EXCLUDE: $e2（应为 2 / 12）"
  [[ "$p2" -ne 2 || "$e2" -ne 12 ]] && FAIL=1
  awk -F'\t' '$3=="verdict" {ok=1} END{exit !ok}' "$ATOM" 2>/dev/null || { echo "  ✘ 原子表缺 verdict 说明"; FAIL=1; }
  awk -F'\t' '$2=="EXCLUDE" {print $1}' "$VERD" | while read -r it; do
    grep -Fq "$it" "$BND" || { echo "  ✘ EXCLUDE 项未登记闭源边界: $it"; exit 1; }
  done || FAIL=1
  echo "  完成（EXCLUDE 12 项全部与闭源边界表对齐；裁决表不生成拉取 URL）"
else
  echo "  ✘ 缺 official-requested-verdict.tsv"; FAIL=1
fi

echo "== 3. 代际范围 =="
awk -F'\t' '$1!~/^#/ && NF>=4 {print $3}' "$FACES" | sort | uniq -c

echo "== 4. 官方契约列非空（faces 第 11 列 / hidden 第 10 列 authority）=="
awk -F'\t' '$1!~/^#/ && NF && ($11=="" || $12=="") {print "  ✘ 空契约列: "$1"/"$2; bad=1} END{exit bad}' "$FACES" || FAIL=1
awk -F'\t' '$1!~/^#/ && NF && $10=="" {print "  ✘ 空 authority: "$1"/"$2; bad=1} END{exit bad}' "$HIDDEN" || FAIL=1
echo "  完成"

echo "== 5. 是否混入 Seltran 侧字段（应为 0）=="
bad=$(grep -ciE 'seltranshell|tool_dispatch|seltran_|网关|runForAi' "$FACES" "$HIDDEN" "$ALIAS" "$ATOM" "$UNIQ" "$CROSS" "$EVI" "$EXTRA" "$TOK" "$TREQ" "$SURF" "$BND" "$VERD" | awk -F: '{s+=$2} END{print s+0}')
echo "  命中 $bad 行"; [[ "$bad" -ne 0 ]] && FAIL=1

echo "== 6. 资产 SHA-256 复验 =="
if [[ -f "$OUT/checksums.sha256" ]]; then
  ( cd "$OUT" && sha256sum -c checksums.sha256 >/dev/null 2>&1 || shasum -a 256 -c checksums.sha256 >/dev/null 2>&1 ) \
    && echo "  ✔ 通过" || { echo "  ✘ 有不一致"; FAIL=1; }
else
  echo "  ⚠ 尚未拉取（先跑 fetch-official.sh）"
fi

echo "== 7. 缺项（如实登记，不算失败）=="
if [[ -s "$OUT/missing.tsv" ]]; then head -20 "$OUT/missing.tsv"; else echo "  无"; fi

[[ $FAIL -eq 0 ]] && echo "✔ 校验通过" || echo "✘ 校验有缺口"
exit $FAIL
