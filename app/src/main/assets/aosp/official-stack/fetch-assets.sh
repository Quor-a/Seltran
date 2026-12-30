#!/usr/bin/env bash
# fetch-assets.sh —— 按 index.tsv 拉取 Android 12-17 (API 31-37) 启动栈资产切片
#
# 只读拉取 + 切片 + 生成 SHA-256 清单。不签名、不打包 boot.img、不刷入、不提权。
# 用于 Seltran 项目里当「可查询/可仿真/可验证」的随包资产测试。
#
# 用法:
#   ./fetch-assets.sh --api 33 --out ./assets-out
#   ./fetch-assets.sh --api all --component 'ACK内核源码切片' --out ./assets-out
#   ./fetch-assets.sh --api all --out ./assets-out --dry-run
#
# 依赖: git, curl, python3, sha256sum (或 shasum -a 256)

set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
INDEX="$HERE/index.tsv"
API="all"
COMP="all"
OUT="$HERE/assets-out"
DRY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --api) API="$2"; shift 2 ;;
    --component) COMP="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

[[ -f "$INDEX" ]] || { echo "✘ 缺 index.tsv" >&2; exit 1; }
mkdir -p "$OUT"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/seltran-fetch.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

run() { if [[ $DRY -eq 1 ]]; then echo "  [dry] $*"; else "$@"; fi; }

if command -v sha256sum >/dev/null 2>&1; then SHA_BIN="sha256sum"
else SHA_BIN="shasum -a 256"; fi

# 单文件取回：googlesource 的 ?format=TEXT 返回 base64
fetch_file() {
  local repo="$1" ref="$2" path="$3" dst="$4"
  local url="https://android.googlesource.com/${repo}/+/${ref}/${path}?format=TEXT"
  mkdir -p "$(dirname "$dst")"
  if [[ $DRY -eq 1 ]]; then echo "  [dry] curl $url -> $dst"; return 0; fi
  if curl -fsSL --max-time 60 "$url" | base64 -d > "$dst.tmp" 2>/dev/null && [[ -s "$dst.tmp" ]]; then
    mv "$dst.tmp" "$dst"; return 0
  fi
  rm -f "$dst.tmp"; return 1
}

# 稀疏克隆内核分支
do_sparse() {
  local repo="$1" branch="$2" paths="$3" dst="$4"
  local url="https://android.googlesource.com/${repo}"
  if [[ $DRY -eq 1 ]]; then
    echo "  [dry] git clone --depth 1 --filter=blob:none --sparse -b $branch $url"; return 0
  fi
  local d="$TMP/sparse_$(echo "$repo-$branch" | tr '/.' '__')"
  if [[ ! -d "$d/.git" ]]; then
    git clone --depth 1 --filter=blob:none --sparse -b "$branch" "$url" "$d" \
      >>"$OUT/fetch.log" 2>&1 || { echo "✘ clone 失败 $repo $branch" >>"$OUT/missing.tsv"; return 1; }
  fi
  local IFS=';'; local -a ps=(); read -ra ps <<< "$paths"
  ( cd "$d" && git sparse-checkout set "${ps[@]}" ) >>"$OUT/fetch.log" 2>&1 || true
  mkdir -p "$dst"
  for p in "${ps[@]}"; do
    if [[ -e "$d/$p" ]]; then cp -a "$d/$p" "$dst/" 2>/dev/null || true
    else echo "$branch	$p	不存在于该分支" >>"$OUT/missing.tsv"; fi
  done
}

# 浅克隆 AOSP 平台仓后按路径切片
do_repo() {
  local repo="$1" tag="$2" paths="$3" dst="$4"
  local url="https://android.googlesource.com/${repo}"
  if [[ $DRY -eq 1 ]]; then
    echo "  [dry] git clone --depth 1 -b $tag $url (切片: $paths)"; return 0
  fi
  local d="$TMP/repo_$(echo "$repo-$tag" | tr '/.' '__')"
  if [[ ! -d "$d/.git" ]]; then
    git clone --depth 1 --filter=blob:none -b "$tag" "$url" "$d" \
      >>"$OUT/fetch.log" 2>&1 || { echo "✘ clone 失败 $repo $tag" >>"$OUT/missing.tsv"; return 1; }
  fi
  mkdir -p "$dst"
  if [[ "$paths" == "." ]]; then
    ( cd "$d" && tar --exclude=.git -cf - . ) | ( cd "$dst" && tar -xf - ) 2>>"$OUT/fetch.log" || true
    return 0
  fi
  local IFS=';'; local -a ps=(); read -ra ps <<< "$paths"
  for p in "${ps[@]}"; do
    if [[ -e "$d/$p" ]]; then
      mkdir -p "$dst/$(dirname "$p")"; cp -a "$d/$p" "$dst/$p" 2>/dev/null || true
    else
      echo "$tag	$repo/$p	标签下不存在" >>"$OUT/missing.tsv"
    fi
  done
}

: > "$OUT/missing.tsv"; : > "$OUT/fetch.log"
COUNT=0

while IFS=$'\t' read -r api rel aosp_tag kbranch gki sepolicy policyvers comp repo upath branch lic method sdir asset; do
  [[ "$api" == \#* || -z "$api" ]] && continue
  [[ "$API" != "all" && "$api" != "$API" ]] && continue
  [[ "$COMP" != "all" && "$comp" != "$COMP" ]] && continue
  dst="$OUT/${asset%/}"
  echo "→ API$api $rel | $comp | $method | $branch"
  case "$method" in
    sparse) do_sparse "$repo" "$branch" "$upath" "$dst" ;;
    repo)   do_repo   "$repo" "$aosp_tag" "$upath" "$dst" ;;
    *) echo "未知 fetch_method: $method" >>"$OUT/missing.tsv" ;;
  esac
  COUNT=$((COUNT+1))
done < <(grep -v '^#' "$INDEX")

if [[ $DRY -eq 1 ]]; then
  echo "== dry-run 结束，共 $COUNT 条计划 =="; exit 0
fi

# 生成 checksums.sha256（对齐 secpatch 的 checksums.sha256 范式）
( cd "$OUT" && find . -type f ! -name 'checksums.sha256' ! -name 'missing.tsv' ! -name 'fetch.log' \
    -print0 | sort -z | xargs -0 $SHA_BIN ) > "$OUT/checksums.sha256" 2>/dev/null || true

N=$(find "$OUT" -type f ! -name 'checksums.sha256' ! -name 'missing.tsv' ! -name 'fetch.log' | wc -l | tr -d ' ')
echo "== 完成: $COUNT 条计划, $N 个文件, $(wc -l < "$OUT/checksums.sha256" | tr -d ' ') 条 SHA-256 =="
echo "   缺项见 $OUT/missing.tsv；日志 $OUT/fetch.log"
