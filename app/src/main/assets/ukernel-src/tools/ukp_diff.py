#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukp_diff.py — 对比两代 UKP 策略差异，或输出 12 代演进矩阵。

用法:
  python3 tools/ukp_diff.py policies/android26.ukp policies/android37.ukp
  python3 tools/ukp_diff.py --matrix policies/
"""
import sys, argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ukp_format import Policy

def snapshot(p):
    return dict(
        types=set(p.types), attrs=set(p.attrs), classes={nm: set(p.perms[x] for x in ps) for nm, ps in p.classes},
        perms=set(p.perms), bools={n for n, _ in p.bools},
        ctxs={n for n, _ in p.ctxs}, paths={pat for pat, _, _ in p.paths},
        rules={p.rule_str(q) for q in p.rules},
        policyvers=p.policyvers)

def line(tag, label, items):
    if items: print('  %s %-12s %s' % (tag, label, ', '.join(sorted(items)) if len(items) < 40 else '%d 项' % len(items)))

def diff(a, b):
    x, y = snapshot(a), snapshot(b)
    print('DIFF %s -> %s' % (os.path.basename(a.path), os.path.basename(b.path)))
    if x['policyvers'] != y['policyvers']:
        print('  ~  policyvers   %d -> %d' % (x['policyvers'], y['policyvers']))
    for k in ('types','attrs','perms','bools','ctxs','paths','rules'):
        line('+', k, y[k] - x[k]); line('-', k, x[k] - y[k])
    for nm in sorted(set(x['classes']) | set(y['classes'])):
        px, py = x['classes'].get(nm, set()), y['classes'].get(nm, set())
        if nm not in x['classes']: print('  +  class        %s (%s)' % (nm, ' '.join(sorted(py))))
        elif nm not in y['classes']: print('  -  class        %s' % nm)
        elif px != py:
            line('+', nm+'.perms', py - px); line('-', nm+'.perms', px - py)

def matrix(d):
    ps = []
    for api in range(26, 38):
        f = os.path.join(d, 'android%d.ukp' % api)
        if os.path.exists(f): ps.append((api, Policy(f)))
    if not ps: print('no policies found'); return
    print('API  vers  classes  perms  rules  conds  bools  ctxs  新增 class / 新增布尔')
    prev = None
    for api, p in ps:
        s = snapshot(p)
        newc = sorted(set(nm for nm, _ in p.classes) - set(nm for nm, _ in prev.classes)) if prev else []
        newb = sorted(s['bools'] - set(n for n, _ in prev.bools)) if prev else []
        print('%-4d %-5d %-8d %-6d %-6d %-6d %-6d %-6d %s%s' %
              (api, p.policyvers, p.nclass, p.nperm, p.nrule, p.ncond, p.nbool, p.nctx,
               ','.join(newc) or '-', (' [bool: ' + ','.join(newb) + ']') if newb else ''))
        prev = p

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('files', nargs='*')
    ap.add_argument('--matrix', metavar='DIR')
    a = ap.parse_args()
    if a.matrix: matrix(a.matrix)
    elif len(a.files) == 2: diff(Policy(a.files[0]), Policy(a.files[1]))
    else: ap.error('需要两个 .ukp 文件，或 --matrix DIR')

if __name__ == '__main__':
    try:
        main()
    except (ValueError, IndexError, KeyError, OSError) as e:
        # 坏输入干净报错, 不抛 traceback (模糊测试发现)
        print('error: %s' % e, file=sys.stderr)
        sys.exit(2)
