#!/usr/bin/env python3
r"""Seltranshell 设备侧索引生成器（唯一生成器，可重跑）。

输入：Seltranshell.zip 解出来的目录（含 data/ 与 extra/）
输出：app/src/main/assets/seltranshell/
        api.idx     前缀压缩的 API 面（C 与 Java 共用同一份，不写两遍）
        api.meta    计数与来源锚点（key<TAB>value）
        limits.tsv  45 个权限面的归因（来自 FACES_EVIDENCE.csv）
        tiers.tsv   6 层归因定义（来自 LIMIT_TIERS.json）
        bash.tsv    anbash 的 69 条源码面（来自 BRIDGE.json）

为什么要前缀压缩：132,572 行唯一 API 的纯文本是 18 MB，安卓 assets 解到
filesDir 就是实打实占空间；按整行排序后共享前缀能压到 ~7 MB，而 C 端和
Kotlin 端都只需「顺序解码」，不需要随机访问，不需要 zlib 依赖。

为什么要自建索引而不用现成的 members.csv.gz：安卓运行时没有 python3，
query.py 跑不起来。索引格式必须让「C 内建」和「Kotlin 命令」都能直接读，
否则同一件事要写两遍。

用法：
  python scripts/build-seltranshell-index.py <Seltranshell 解压目录>
"""

import csv
import gzip
import json
import os
import sys

OUT_REL = 'app/src/main/assets/seltranshell'


def die(msg):
    print('✘ ' + msg, file=sys.stderr)
    sys.exit(1)


def clean(s):
    """字段里不能有 TAB / 换行——它们是行格式的分隔符。"""
    return (s or '').replace('\t', ' ').replace('\r', ' ').replace('\n', ' ').strip()


def apis_range(apis):
    """'24|25|26|...|36' -> '24-36'；不连续的保留原样；空的 -> '-'。

    '空 apis' 有确切含义：该条只出现在 main 分支快照（api=0），
    不冒充任何已发布 API level —— 所以用 '-' 单独标记，不能和 24 混。
    """
    if not apis:
        return '-'
    parts = [p for p in apis.split('|') if p]
    nums = []
    for p in parts:
        try:
            nums.append(int(p))
        except ValueError:
            return clean(apis)
    nums = sorted(set(nums))
    if len(nums) == 1:
        return str(nums[0])
    if nums == list(range(nums[0], nums[-1] + 1)):
        return '%d-%d' % (nums[0], nums[-1])
    # 把连续段压成 a-b，其余单列
    out = []
    i = 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        out.append(str(nums[i]) if i == j else '%d-%d' % (nums[i], nums[j]))
        i = j + 1
    return ','.join(out)


def main(argv):
    if len(argv) < 2:
        die('用法: build-seltranshell-index.py <Seltranshell 解压目录>')
    root = os.path.abspath(argv[1])
    merged = os.path.join(root, 'extra/merge/MERGED_API.csv.gz')
    if not os.path.exists(merged):
        die('缺 %s' % merged)
    outdir = OUT_REL
    os.makedirs(outdir, exist_ok=True)

    # ── 1) api.idx：整行 `fqcn \t kind \t layers \t apis \t removed_in \t sig`
    rows = []
    with gzip.open(merged, 'rt', encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f):
            rows.append('%s\t%s\t%s\t%s\t%s\t%s' % (
                clean(r['fqcn']), clean(r['kind']), clean(r['layers']),
                apis_range(r['apis']), clean(r.get('removed_in')),
                clean(r['signature'])))
    rows.sort()
    if len(rows) != len(set(rows)):
        die('排序后出现完全相同的行——合并视图本身去重失效，先查源')
    out = []
    prev = ''
    for line in rows:
        p = 0
        m = min(len(prev), len(line))
        while p < m and prev[p] == line[p]:
            p += 1
        out.append('%d\t%s' % (p, line[p:]))
        prev = line
    p_idx = os.path.join(outdir, 'api.idx')
    with open(p_idx, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(out) + '\n')

    # ── 2) 计数（从真实产物派生，不抄源文件里的数字）
    ncls = len({l.split('\t')[0] for l in rows})
    layer_cnt = {}
    for line in rows:
        for L in line.split('\t')[2].split('|'):
            if L:
                layer_cnt[L] = layer_cnt.get(L, 0) + 1
    api_empty = sum(1 for l in rows if l.split('\t')[3] == '-')

    p_meta = os.path.join(outdir, 'api.meta')
    with open(p_meta, 'w', encoding='utf-8', newline='\n') as f:
        f.write('rows\t%d\n' % len(rows))
        f.write('classes\t%d\n' % ncls)
        f.write('main_snapshot_only\t%d\n' % api_empty)
        f.write('api_levels\t24-36\n')
        f.write('layers\t%s\n' % ','.join(
            '%s=%d' % (k, v) for k, v in sorted(layer_cnt.items(),
                                                key=lambda x: -x[1])))
        f.write('source\tSeltranshell extra/merge/MERGED_API.csv.gz\n')
        f.write('generator\tscripts/build-seltranshell-index.py\n')
        f.write('bytes\t%d\n' % os.path.getsize(p_idx))

    # ── 3) limits.tsv：45 面归因
    fe = os.path.join(root, 'extra/limits/FACES_EVIDENCE.csv')
    n_lim = 0
    if os.path.exists(fe):
        with open(fe, encoding='utf-8', newline='') as f, \
                open(os.path.join(outdir, 'limits.tsv'), 'w',
                     encoding='utf-8', newline='\n') as o:
            for r in csv.DictReader(f):
                o.write('%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' % (
                    clean(r['face']), clean(r['perm']), clean(r['tiers']),
                    clean(r['primary']), clean(r['public_classes']),
                    clean(r['other_layer_classes']), clean(r['aosp_class']),
                    clean(r['note'])))
                n_lim += 1

    # ── 4) tiers.tsv：6 层归因定义
    lt = os.path.join(root, 'extra/limits/LIMIT_TIERS.json')
    n_tier = 0
    if os.path.exists(lt):
        d = json.load(open(lt, encoding='utf-8'))
        with open(os.path.join(outdir, 'tiers.tsv'), 'w',
                  encoding='utf-8', newline='\n') as o:
            for t in d['tiers']:
                o.write('%s\t%s\t%d\t%s\n' % (t['id'], t['name'],
                                              t['face_count'], clean(t['desc'])))
                n_tier += 1

    # ── 5) bash.tsv：anbash 源码面
    #
    # 行号必须对着**本仓那份源码**算（app/src/main/cpp/anbash），不能抄上游：
    # 本仓把 selapi 内建从「exec python3」改成「进程内直读索引」，
    # builtin.c 行号随之漂移；抄上游的 bash.tsv 会让「源码面」指向错行。
    # 因此 builtin 表从本仓副本重新抽；parser.c / lexer.c 未改动，
    # 语法/展开面继续用上游 BRIDGE 的抽取结果（同一份文件，行号仍成立）。
    bp = os.path.join(root, 'extra/anbash/BRIDGE.json')
    app_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       'app/src/main/cpp/anbash')
    n_bash = 0
    bash_rows = []
    if os.path.exists(bp):
        d = json.load(open(bp, encoding='utf-8'))
        local_builtin = []
        src_builtin = os.path.join(app_dir, 'src/builtin.c')
        if os.path.exists(src_builtin):
            import re as _re
            for i, ln in enumerate(open(src_builtin, encoding='utf-8').read().splitlines(), 1):
                m = _re.match(r'\s*\{"([^"]+)",\s*(bi_\w+),\s*"([^"]+)"\}', ln)
                if m:
                    local_builtin.append((m.group(1), m.group(2), m.group(3), i))
        use_builtin = bool(local_builtin)
        for e in d['entries']:
            kind = e['kind']
            if kind == 'builtin':
                continue          # 下面用本仓副本重抽
            if kind == 'wire':
                continue          # 上游的 wire 说的是 python CLI，本仓已不存在
            bash_rows.append((clean(kind), clean(e['name']), clean(e['file']),
                              '' if e.get('line') is None else e['line'],
                              clean(e['help'])))
        for name, fn, help_, ln in local_builtin:
            bash_rows.append(('builtin', clean(name), 'anbash/src/builtin.c',
                              ln, clean(help_)))
        # 本仓真实接线点（两条：C 端实现与 App 端同一份索引的实现）
        wire_line = 0
        if os.path.exists(src_builtin):
            import re as _re
            for i, ln in enumerate(open(src_builtin, encoding='utf-8').read().splitlines(), 1):
                if ln.startswith('static int bi_selapi('):
                    wire_line = i
                    break
        bash_rows.append(('wire', 'selapi 内建实现', 'anbash/src/builtin.c', wire_line,
                          '进程内直读前缀压缩索引（不 fork、不需要 python3）'))
        bash_rows.append(('wire', 'App 侧同一份索引', 'app/.../engine/SelapiIndex.java', '',
                          '纯 Java 查询核心，与 C 端逐字节一致（scripts/check-selapi-parity.sh）'))
        with open(os.path.join(outdir, 'bash.tsv'), 'w',
                  encoding='utf-8', newline='\n') as o:
            for row in bash_rows:
                o.write('%s\t%s\t%s\t%s\t%s\n' % row)
        n_bash = len(bash_rows)
        kinds = {}
        for row in bash_rows:
            kinds[row[0]] = kinds.get(row[0], 0) + 1
        with open(p_meta, 'a', encoding='utf-8', newline='\n') as f:
            f.write('bash_faces\t%d\n' % n_bash)
            f.write('bash_counts\t%s\n' % ','.join(
                '%s=%d' % (k, v) for k, v in sorted(kinds.items(), key=lambda x: -x[1])))
            f.write('bash_src\t%s\n' % ('app/src/main/cpp/anbash（builtin 表从本仓副本重抽）'
                                        if use_builtin else 'upstream BRIDGE.json'))

    print('✔ api.idx      %d 行 / %d 类 / %.2f MB' %
          (len(rows), ncls, os.path.getsize(p_idx) / 1048576))
    print('✔ api.meta     含计数与来源锚点')
    print('✔ limits.tsv   %d 面' % n_lim)
    print('✔ tiers.tsv    %d 层' % n_tier)
    print('✔ bash.tsv     %d 条源码面' % n_bash)
    if n_lim != 45:
        print('  ⚠ 面数不是 45，核对源 FACES_EVIDENCE.csv', file=sys.stderr)
    print('')
    print('下一步：重新出包。设备侧解压戳含每个资产的字节数，')
    print('        索引一变就会自动重解，不需要手改 SelapiAssets.STAMP。')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
