#!/usr/bin/env bash
# expand-official.sh —— 把官方三张表「全部拆出来」：每个分号分隔的资产名展开成独立一行
#
# 输入: official-faces.tsv / official-hidden.tsv / official-adb-extra.tsv / official-identity-token.tsv / official-opensource-surface.tsv / official-closed-boundary.tsv / official-requested-verdict.tsv / official-alias.tsv / official-cross.tsv / official-evidence.tsv
# 输出: official-atom.tsv（一行一个官方公开资产名，可 grep / diff / 导入）
#       official-atom-unique.tsv（去重后的唯一资产名 + 出现次数 + 来源/组件/面聚合）
#
# 列: component	face	source	kind	value	api_range	upstream_repo	ref	license	authority
# kind: path | symbol | artifact | contract | authority | license | ref | repo | api_range
#       | fetch_method | why_hidden | alias | alias_candidate | alias_ref_kind
#
# 只做文本展开，不联网、不猜路径、不补任何 Seltran 侧字段。

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/official-atom.tsv}"
UNIQ="${2:-$HERE/official-atom-unique.tsv}"

python3 - "$HERE" "$OUT" "$UNIQ" <<'PY'
import sys, os
here, out, uniq = sys.argv[1], sys.argv[2], sys.argv[3]

def rows(p):
    with open(p, encoding='utf-8') as f:
        return [l.rstrip('\n').split('\t') for l in f if not l.startswith('#') and l.strip()]

def split(v):
    # ref 的范围 "a..b" 不拆，仓/路径/符号等按 ';' 拆
    return [x.strip() for x in v.split(';') if x.strip()]

recs = []
def add(comp, face, source, kind, value, api='-', repo='-', ref='-', lic='-', auth='-'):
    v = value.strip()
    if not v:
        return
    recs.append((comp, face, source, kind, v, api, repo, ref, lic, auth))

# --- faces: 12 列 ---
for r in rows(os.path.join(here, 'official-faces.tsv')):
    if len(r) < 12: continue
    comp, face, api, repos, refs, paths, syms, arts, lic, method, contract, auth = r[:12]
    for x in split(repos): add(comp, face, 'faces', 'repo', x, api, '-', refs, lic, auth)
    for x in split(refs):  add(comp, face, 'faces', 'ref', x, api, repos, '-', lic, auth)
    for x in split(paths): add(comp, face, 'faces', 'path', x, api, repos, refs, lic, auth)
    for x in split(syms):  add(comp, face, 'faces', 'symbol', x, api, repos, refs, lic, auth)
    for x in split(arts):  add(comp, face, 'faces', 'artifact', x, api, repos, refs, lic, auth)
    for x in split(lic):   add(comp, face, 'faces', 'license', x, api, repos, refs, '-', auth)
    for x in split(method):add(comp, face, 'faces', 'fetch_method', x, api, repos, refs, lic, auth)
    for x in split(contract): add(comp, face, 'faces', 'contract', x, api, repos, refs, lic, auth)
    for x in split(auth):  add(comp, face, 'faces', 'authority', x, api, repos, refs, lic, '-')
    add(comp, face, 'faces', 'api_range', api, api, repos, refs, lic, auth)

# --- hidden: 10 列 ---
for r in rows(os.path.join(here, 'official-hidden.tsv')):
    if len(r) < 10: continue
    comp, face, repos, refs, paths, syms, arts, lic, why, auth = r[:10]
    for x in split(repos): add(comp, face, 'hidden', 'repo', x, '-', '-', refs, lic, auth)
    for x in split(refs):  add(comp, face, 'hidden', 'ref', x, '-', repos, '-', lic, auth)
    for x in split(paths): add(comp, face, 'hidden', 'path', x, '-', repos, refs, lic, auth)
    for x in split(syms):  add(comp, face, 'hidden', 'symbol', x, '-', repos, refs, lic, auth)
    for x in split(arts):  add(comp, face, 'hidden', 'artifact', x, '-', repos, refs, lic, auth)
    for x in split(lic):   add(comp, face, 'hidden', 'license', x, '-', repos, refs, '-', auth)
    for x in split(why):   add(comp, face, 'hidden', 'why_hidden', x, '-', repos, refs, lic, auth)
    for x in split(auth):  add(comp, face, 'hidden', 'authority', x, '-', repos, refs, lic, '-')

# --- adb-extra: 10 列（ADB_shell 专属面；第 9 列为面说明，不进唯一清单） ---
xp = os.path.join(here, 'official-adb-extra.tsv')
if os.path.isfile(xp):
    for r in rows(xp):
        if len(r) < 10: continue
        comp, face, repos, refs, paths, syms, arts, lic, why, auth = r[:10]
        for x in split(repos): add(comp, face, 'adb_extra', 'repo', x, '-', '-', refs, lic, auth)
        for x in split(refs):  add(comp, face, 'adb_extra', 'ref', x, '-', repos, '-', lic, auth)
        for x in split(paths): add(comp, face, 'adb_extra', 'path', x, '-', repos, refs, lic, auth)
        for x in split(syms):  add(comp, face, 'adb_extra', 'symbol', x, '-', repos, refs, lic, auth)
        for x in split(arts):  add(comp, face, 'adb_extra', 'artifact', x, '-', repos, refs, lic, auth)
        for x in split(lic):   add(comp, face, 'adb_extra', 'license', x, '-', repos, refs, '-', auth)
        for x in split(why):   add(comp, face, 'adb_extra', 'why_hidden', x, '-', repos, refs, lic, auth)
        for x in split(auth):  add(comp, face, 'adb_extra', 'authority', x, '-', repos, refs, lic, '-')

# --- identity-token: 10 列（身份命牌 → 请求令牌契约；token_id 为本包规范化 ID，不进唯一清单） ---
xp = os.path.join(here, 'official-identity-token.tsv')
if os.path.isfile(xp):
    for r in rows(xp):
        if len(r) < 10: continue
        tid, kind, api, cred, req, ver, repos, refs, arts, auth = r[:10]
        for x in split(cred): add(kind, api, 'identity_token', 'symbol', x, api, repos, refs, '-', auth)
        for x in split(req):  add(kind, api, 'identity_token', 'contract', x, api, repos, refs, '-', auth)
        for x in split(ver):  add(kind, api, 'identity_token', 'why_hidden', x, api, repos, refs, '-', auth)
        for x in split(repos):add(kind, api, 'identity_token', 'repo', x, api, '-', refs, '-', auth)
        for x in split(refs): add(kind, api, 'identity_token', 'ref', x, api, repos, '-', '-', auth)
        for x in split(arts): add(kind, api, 'identity_token', 'artifact', x, api, repos, refs, '-', auth)
        for x in split(auth): add(kind, api, 'identity_token', 'authority', x, api, repos, refs, '-', '-')

# --- opensource-surface: 10 列（开源面全图；surface_id 为本包规范化 ID，不进唯一清单） ---
xp = os.path.join(here, 'official-opensource-surface.tsv')
if os.path.isfile(xp):
    for r in rows(xp):
        if len(r) < 10: continue
        sid, subs, shape, vis, repos, refs, paths, syms, arts, auth = r[:10]
        for x in split(repos): add(subs, shape, 'surface', 'repo', x, '-', '-', refs, '-', auth)
        for x in split(refs):  add(subs, shape, 'surface', 'ref', x, '-', repos, '-', '-', auth)
        for x in split(paths): add(subs, shape, 'surface', 'path', x, '-', repos, refs, '-', auth)
        for x in split(syms):  add(subs, shape, 'surface', 'symbol', x, '-', repos, refs, '-', auth)
        for x in split(arts):  add(subs, shape, 'surface', 'artifact', x, '-', repos, refs, '-', auth)
        for x in split(auth):  add(subs, shape, 'surface', 'authority', x, '-', repos, refs, '-', '-')
        add(subs, shape, 'surface', 'why_hidden', 'shape='+shape+' visibility='+vis, '-', repos, refs, '-', auth)

# --- closed-boundary: 6 列（闭源边界登记；只作说明文本，不生成资产名/不进唯一清单） ---
xp = os.path.join(here, 'official-closed-boundary.tsv')
if os.path.isfile(xp):
    for r in rows(xp):
        if len(r) < 6: continue
        item, owner, why, evi, cav, auth = r[:6]
        for x in split(why)+split(evi)+split(cav)+split(auth):
            add('闭源边界', '边界', 'boundary', 'why_hidden', x, '-', '-', '-', '-', auth)

# --- requested-verdict: 6 列（用户点名项归属裁决；只作说明文本，不进唯一清单） ---
xp = os.path.join(here, 'official-requested-verdict.tsv')
if os.path.isfile(xp):
    for r in rows(xp):
        if len(r) < 6: continue
        item, verdict, owner, otp, evi, cav = r[:6]
        add('点名项裁决', verdict, 'verdict', 'why_hidden',
            item + ' | ' + owner + ' | ' + otp + ' | ' + evi + ' | ' + cav,
            '-', '-', '-', '-', evi)

# --- alias: 4 列 ---
for r in rows(os.path.join(here, 'official-alias.tsv')):
    if len(r) < 4: continue
    a, cands, kind, note = r[:4]
    add('-', '-', 'alias', 'alias', a, '-', '-', '-', '-', '-')
    for x in split(cands): add('-', '-', 'alias', 'alias_candidate', x, '-', '-', '-', '-', '-')
    add('-', '-', 'alias', 'alias_ref_kind', kind, '-', '-', '-', '-', '-')

# --- cross: 8 列（5 类之间的官方接缝；joint 为说明文本，不进唯一清单） ---
for r in rows(os.path.join(here, 'official-cross.tsv')):
    if len(r) < 8: continue
    fc, ff, tc, tf, joint, syms, repos, auth = r[:8]
    add(fc, ff, 'cross', 'cross_component', tc, '-', repos, '-', '-', auth)
    add(fc, ff, 'cross', 'cross_face', tf, '-', repos, '-', '-', auth)
    for x in split(repos): add(fc, ff, 'cross', 'repo', x, '-', '-', '-', '-', auth)
    for x in split(syms):  add(fc, ff, 'cross', 'symbol', x, '-', repos, '-', '-', auth)
    for x in split(auth):  add(fc, ff, 'cross', 'authority', x, '-', repos, '-', '-', '-')
    for x in split(joint): add(fc, ff, 'cross', 'joint', x, '-', repos, '-', '-', auth)

# --- evidence: 6 列（官方目录页/文档/提交 URL；caveat 为说明文本，不进唯一清单） ---
for r in rows(os.path.join(here, 'official-evidence.tsv')):
    if len(r) < 6: continue
    comp, face, etype, url, proves, caveat = r[:6]
    add(comp, face, 'evidence', 'evidence_url', url, '-', '-', '-', '-', '-')
    add(comp, face, 'evidence', 'evidence_type', etype, '-', '-', '-', '-', '-')
    for x in split(proves): add(comp, face, 'evidence', 'contract', x, '-', '-', '-', '-', '-')
    add(comp, face, 'evidence', 'evidence_caveat', caveat, '-', '-', '-', '-', '-')

hdr = ['component','face','source','kind','value','api_range','upstream_repo','ref','license','authority']
with open(out, 'w', encoding='utf-8') as f:
    f.write('# official-atom.tsv —— 官方公开资产全量原子化（由 expand-official.sh 生成，可重跑）\n')
    f.write('# 列: ' + '\t'.join(hdr) + '\n')
    for r in recs:
        f.write('\t'.join(x.replace('\t',' ').replace('\n',' ') for x in r) + '\n')

from collections import Counter, defaultdict
print('official-atom.tsv: %d 行' % len(recs))
print('按 source:', dict(Counter(r[2] for r in recs)))
print('按 kind  :', dict(Counter(r[3] for r in recs)))
print('按组件  :', dict(Counter(r[0] for r in recs)))
print('按面    :', dict(Counter(r[1] for r in recs)))

# --- 唯一资产名清单：去掉重复出现，保留聚合上下文 ---
# 只统计「资产名」类 kind；why_hidden / alias_ref_kind 属说明文本，不混入清单
asset_kinds = {'path','symbol','artifact','repo','ref','license','contract','authority',
               'alias','alias_candidate','api_range','fetch_method','evidence_url','evidence_type'}
g = defaultdict(list)
for r in recs:
    if r[3] in asset_kinds:
        g[r[4]].append(r)
uhdr = ['value','count','kinds','sources','components','faces','sample_api_range','sample_upstream_repo','sample_ref','sample_license']
with open(uniq, 'w', encoding='utf-8') as f:
    f.write('# official-atom-unique.tsv —— 官方公开资产名去重清单（由 expand-official.sh 生成，可重跑）\n')
    f.write('# 列: ' + '\t'.join(uhdr) + '\n')
    for v in sorted(g, key=lambda s: (s.lower(), s)):
        rs = g[v]
        def join(i): return ';'.join(sorted({r[i] for r in rs if r[i] not in ('-','')}))
        first = rs[0]
        row = [v, str(len(rs)), join(3), join(2), join(0), join(1),
               first[5], first[6], first[7], first[8]]
        f.write('\t'.join(x.replace('\t',' ').replace('\n',' ') for x in row) + '\n')
print('official-atom-unique.tsv: %d 个唯一资产名' % len(g))
print('  出现 >=5 次:', sum(1 for v in g if len(g[v]) >= 5))
print('  仅出现 1 次:', sum(1 for v in g if len(g[v]) == 1))
PY
