#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ukp_dump.py — 把 UKP v1 二进制策略反汇编回 AOSP 风格 CIL/te 文本。

用法:
  python3 tools/ukp_dump.py policies/android37.ukp            # 完整 CIL
  python3 tools/ukp_dump.py --summary policies/android37.ukp  # 摘要
  python3 tools/ukp_dump.py --check policies/android37.ukp    # 完整性校验
生成的 CIL 可再交给 ukp_pack.py 编译，形成 编译→反编译→再编译 闭环。
"""
import sys, argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ukp_format import Policy, UK_NOCOND, UK_ATTR_BIT, UKP_FLAG_XPERM, UKP_FLAG_PROPCTX, UKP_FLAG_KS2CTX, UKP_FLAG_NAMETRANS, UKP_FLAG_RBAC, UKP_FLAG_REGISTRY

def dump_cil(p):
    o = []
    o.append('; 由 ukp_dump.py 从 %s 反汇编 (policyvers=%d, fmt=%d)' % (os.path.basename(p.path), p.policyvers, p.fmt))
    o.append('; class/perm 名取自 AOSP access_vectors; 条件规则还原为 (if B ...)')
    o.append('(policyvers %d)' % p.policyvers)
    o.append('(flags %d)' % p.flags)
    o.append('')
    o.append('; ---- types / attributes ----')
    for t in p.types: o.append('(type %s)' % t)
    for a in p.attrs: o.append('(attribute %s)' % a)
    o.append('')
    for ai, a in enumerate(p.attrs):
        ts = [p.types[ti] for ti, al in enumerate(p.attrmap) if ai in al]
        if ts: o.append('(typeattributeset %s (%s))' % (a, ' '.join(ts)))
    o.append('')
    o.append('; ---- object classes ----')
    for nm, ps in p.classes:
        o.append('(class %s (%s))' % (nm, ' '.join(p.perms[x] for x in ps)))
    o.append('')
    o.append('; ---- booleans ----')
    for nm, v in p.bools: o.append('(boolean %s %s)' % (nm, 'true' if v else 'false'))
    o.append('')
    o.append('; ---- contexts ----')
    for nm, ty in p.ctxs: o.append('(context "%s" %s)' % (nm, p.types[ty] if ty < p.ntype else 'unlabeled'))
    o.append('')
    o.append('; ---- file_contexts ----')
    for pat, cx, mode in p.paths:
        pp = (pat + '*') if mode == 1 else (('*' + pat) if mode == 2 else pat)
        # CIL tokenizer 把 \x 还原成 x, 路径表里的 ERE 转义需加倍写回
        q = lambda t: t.replace('\\', '\\\\').replace('"', '\\"')
        o.append('(filecon "%s" "%s")' % (q(pp), q(p.ctxname(cx))))
    o.append('')
    o.append('; ---- TE 规则 ----')
    for q in p.rules:
        s = p.rule_str(q)
        if q['cond'] != UK_NOCOND:
            cn = p.cond_name(q['cond'])
            if cn:
                nm, expect, negate = cn
                tag = 'if' if (expect ^ negate) else 'ifnot'
                s = '(%s %s %s)' % (tag, nm, s)
            else: s = '; 条件规则（无法还原） ' + s
        o.append(s)
    if p.propcons:
        o.append('')
        o.append('; ---- property_contexts (AOSP exact/prefix/catchall) ----')
        for c in p.propcons: o.append(p.propcon_str(c))
    if p.keystore2cons:
        o.append('')
        o.append('; ---- keystore2_key_contexts (AOSP namespace -> label) ----')
        for c in p.keystore2cons: o.append(p.ks2con_str(c))
    if p.nametrans:
        o.append('')
        o.append('; ---- filename_trans (libsepol kernel_to_cil typetransition) ----')
        for t in p.nametrans: o.append(p.nametrans_str(t))
    if p.roles or p.users: o.extend(p.rbac_strs())
    if p.registry: o.extend(p.registry_strs())
    if p.xperms:
        o.append('')
        o.append('; ---- 扩展权限 (allowxperm / ioctl / nlmsg) ----')
        for x in p.xperms:
            s = p.xperm_str(x)
            if x['cond'] != UK_NOCOND:
                cn = p.cond_name(x['cond'])
                if cn:
                    nm, expect, negate = cn
                    s = '(%s %s %s)' % ('if' if (expect ^ negate) else 'ifnot', nm, s)
                else: s = '; 条件扩展规则（无法还原） ' + s
            o.append(s)
    return '\n'.join(o) + '\n'

def summary(p):
    kinds = {}
    for q in p.rules: kinds[q['kind']] = kinds.get(q['kind'], 0) + 1
    print('%s: %d bytes, policyvers=%d, flags=%d' % (p.path, len(p.d), p.policyvers, p.flags))
    print('  types=%d attrs=%d classes=%d perms=%d bools=%d' % (p.ntype, p.nattr, p.nclass, p.nperm, p.nbool))
    print('  rules=%d (allow=%d neverallow=%d dontaudit=%d auditallow=%d) conds=%d' %
          (p.nrule, kinds.get(1,0), kinds.get(4,0), kinds.get(3,0), kinds.get(2,0), p.ncond))
    print('  contexts=%d filecons=%d xperm_rules=%d propcons=%d ks2cons=%d nametrans=%d (flags=%d%s%s%s%s%s)' %
          (p.nctx, p.npath, len(p.xperms), len(p.propcons), len(p.keystore2cons),
           len(p.nametrans), p.flags,
           ' XPERM' if p.flags & UKP_FLAG_XPERM else '',
           ' PROPCTX' if p.flags & UKP_FLAG_PROPCTX else '',
           ' KS2CTX' if p.flags & UKP_FLAG_KS2CTX else '',
           ' NAMETRANS' if p.flags & UKP_FLAG_NAMETRANS else '',
           (' RBAC' if p.flags & UKP_FLAG_RBAC else '') +
           (' REGISTRY' if p.flags & UKP_FLAG_REGISTRY else '')))
    print('  classes: %s' % ', '.join(nm for nm, _ in p.classes))
    print('  booleans: %s' % ', '.join('%s=%s' % (n, 'true' if v else 'false') for n, v in p.bools))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('file')
    ap.add_argument('--summary', action='store_true')
    ap.add_argument('--check', action='store_true')
    a = ap.parse_args()
    p = Policy(a.file)
    if a.check:
        e = p.check()
        if e:
            for x in e: print('ERROR', x)
            sys.exit(1)
        print('OK %s: %d bytes, %d rules, %d xperm rules, %d property_contexts, %d keystore2 namespaces, %d filename_trans, all references valid' % (a.file, len(p.d), p.nrule, len(p.xperms), len(p.propcons), len(p.keystore2cons), len(p.nametrans)))
    elif a.summary:
        summary(p)
    else:
        sys.stdout.write(dump_cil(p))

if __name__ == '__main__':
    try:
        main()
    except (ValueError, IndexError, KeyError, OSError) as e:
        # 坏输入干净报错, 不抛 traceback (模糊测试发现)
        print('error: %s' % e, file=sys.stderr)
        sys.exit(2)
