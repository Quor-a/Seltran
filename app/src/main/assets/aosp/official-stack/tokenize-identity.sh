#!/usr/bin/env bash
# tokenize-identity.sh —— 把「官方身份命牌」规范化成可复用的身份请求令牌
#
# 输入: official-identity-token.tsv（14 类 × 7 代 = 98 个令牌契约）
# 输出: official-token-request.tsv（一行一个令牌的请求面 + 校验面 + 官方依据）
#
# 纯文本展开，不联网、不猜路径、不生成任何私钥 / 证书 / nonce 值。
# 令牌只描述「该向哪个官方面请求、以哪个官方点校验」，不携带身份材料本身。

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$HERE/official-identity-token.tsv"
OUT="${1:-$HERE/official-token-request.tsv}"
KIND="all"; API="all"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --kind) KIND="$2"; shift 2 ;;
    --api) API="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) shift ;;
  esac
done

[[ -f "$SRC" ]] || { echo "✘ 缺 official-identity-token.tsv" >&2; exit 1; }
python3 - "$SRC" "$OUT" "$KIND" "$API" <<'PY'
import sys
src, out, kind, api = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
hdr=['token_id','token_kind','api','request_channel','verify_point','upstream_repo','ref','official_artifact','authority']
rows=[]
with open(src,encoding='utf-8') as f:
    for l in f:
        if l.startswith('#') or not l.strip(): continue
        r=l.rstrip('\n').split('\t')
        if len(r)<10: continue
        tid,k,ap,cred,req,ver,repo,ref,art,auth=r[:10]
        if kind!='all' and k!=kind: continue
        if api!='all' and ap!=api: continue
        rows.append([tid,k,ap,req,ver,repo,ref,art,auth])
with open(out,'w',encoding='utf-8') as f:
    f.write('# official-token-request.tsv —— 身份请求令牌（由 tokenize-identity.sh 生成，可重跑）\n')
    f.write('# 列: '+'\t'.join(hdr)+'\n')
    for r in rows:
        f.write('\t'.join(x.replace('\t',' ').replace('\n',' ') for x in r)+'\n')
print('official-token-request.tsv: %d 个令牌' % len(rows))
from collections import Counter
print('按 kind:', dict(Counter(r[1] for r in rows)))
print('按 api :', dict(Counter(r[2] for r in rows)))
PY
