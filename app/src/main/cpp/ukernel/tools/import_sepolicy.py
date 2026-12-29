#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""import_sepolicy.py — 把 libsepol kernel binary policy 转成本工程的 CIL / UKP。

链路: sepolicy(policydb) --policydb.py--> 结构化策略 --> CIL --> ukp_pack.py --> UKP v1
      UKP 又可被 ukp_dump.py 反汇编、被 ukernel --policy 加载执行。

用法:
  python3 tools/import_sepolicy.py --to-cil imported.cil build/sepolicy_fixture.bin
  python3 tools/import_sepolicy.py --api 30 --to-ukp imported.ukp build/sepolicy_fixture.bin
  python3 tools/import_sepolicy.py --print-cil build/sepolicy_fixture.bin
  python3 tools/import_sepolicy.py --api 30 --file-contexts-bin policies/file_contexts.bin \
      --to-ukp imported_fc.ukp build/sepolicy_fixture.bin

限制: 只处理 POLICY_KERN 非 MLS；MLS、constraints、range_trans、
      ocontext 的 port/node 类不导入（sepolicy_probe.py 会显式报告）。
      RBAC (role/user/roletype/userrole/typebounds/role_allow) 与 common/
      classcommon 还原为登记尾段, 只登记不拒绝 (phase20);
      role_trans vers>=26 还原 tclass, 更早以 '-' 登记不冒充 (phase21 对拍)。
      filename_trans 按 libsepol kernel_to_cil 格式还原成 typetransition；
      AVTAB_XPERMS 的 datum 按 libsepol avtab.h 解析并还原成 CIL allowxperm。
      --file-contexts-bin 附加独立文件 file_contexts.bin 的路径标签（不在 policydb 内）。
"""
import argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from policydb import (PolicyDB, PolDBError, AVTAB_ALLOWED, AVTAB_AUDITALLOW,
                      AVTAB_AUDITDENY, SPEC_NAMES, SYM_NAMES, XPERM_KIND,
                      AVTAB_XPERMS_IOCTLDRIVER, AVTAB_XPERMS_NLMSG,
                      TYPEDATUM_PROPERTY_ATTRIBUTE,
                      constraint_expr_str, constraint_tree_str)
import ukp_pack, extract_av, file_contexts_bin

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

KIND_CIL = {AVTAB_ALLOWED: 'allow', AVTAB_AUDITALLOW: 'auditallow',
            AVTAB_AUDITDENY: 'dontaudit'}
COND_BOOL, COND_NOT = 1, 2

def by_value(entries):
    return sorted(entries, key=lambda e: e['value'])

def class_perm_map(db):
    """class value -> {bit index -> perm name}；SELinux avtab datum 位 i 对应
    class 内权限 value = i+1（class_datum.permissions 的 s.value）。
    phase24: 合并 comkey 指向的 common 继承权限 (class 自有同位覆盖),
    供 rule 还原与 constraints perms 结构化展开共用同一张表。"""
    commons = {cm['name']: cm for cm in db.syms.get('commons', [])}
    out = {}
    for c in db.syms['classes']:
        m = {}
        cm = commons.get(c.get('comkey'))
        if cm:
            for p in cm['perms']: m[p['value'] - 1] = p['name']
        for p in c['perms']: m[p['value'] - 1] = p['name']
        out[c['value']] = m
    return out

def rule_to_cil(it, db, cpm, typenames, classnames):
    kind = it['kind']
    if kind not in KIND_CIL: return None
    cn = classnames.get(it['cls'])
    if cn is None: return None
    pm = cpm.get(it['cls'], {})
    names = [pm[b] for b in range(32) if it['datum'] & (1 << b) and b in pm]
    if not names: return None
    src = typenames.get(it['src'], 'T%d' % it['src'])
    tgt = typenames.get(it['tgt'], 'T%d' % it['tgt'])
    return '(%s %s %s (%s (%s)))' % (KIND_CIL[kind], src, tgt, cn, ' '.join(names))

def xperm_to_cil(it, typenames, classnames):
    """libsepol avtab_extended_perms datum -> CIL allowxperm。
    perms 是 u32[8] 共 256 位, 位 i 对应 ioctl 值 (driver<<8)|i。"""
    kind = XPERM_KIND.get(it['kind'])
    if kind is None or 'xperms' not in it: return None
    cn = classnames.get(it['cls']); x = it['xperms']
    if cn is None: return None
    xtype = 'nlmsg' if x['specified'] == AVTAB_XPERMS_NLMSG else 'ioctl'
    vals = []
    if x['specified'] == AVTAB_XPERMS_IOCTLDRIVER:
        # 位 d 表示整个 driver d; 展开成 0xXX00-0xXXff 让打包器折叠回 IOCTLDRIVER
        for i, word in enumerate(x['perms']):
            for b in range(32):
                if word & (1 << b):
                    d = i * 32 + b
                    vals.extend(range(d << 8, (d << 8) + 256))
    else:
        for i, word in enumerate(x['perms']):
            for b in range(32):
                if word & (1 << b): vals.append((x['driver'] << 8) | (i * 32 + b))
    if not vals: return None
    vals = sorted(vals)
    toks = []
    i = 0
    while i < len(vals):
        j = i
        while j + 1 < len(vals) and vals[j+1] == vals[j] + 1: j += 1
        toks.append('0x%04x-0x%04x' % (vals[i], vals[j]) if j > i else '0x%04x' % vals[i])
        i = j + 1
    src = typenames.get(it['src'], 'T%d' % it['src'])
    tgt = typenames.get(it['tgt'], 'T%d' % it['tgt'])
    cm = ' ; AVTAB_XPERMS_IOCTLDRIVER' if x['specified'] == AVTAB_XPERMS_IOCTLDRIVER else ''
    return '(%s %s %s (%s (%s (%s))))%s' % (
        kind, src, tgt, cn, xtype, ' '.join(toks), cm)

def cond_bool_name(expr, boolnames):
    """逆波兰表达式只支持单 bool 或 bool+NOT；返回 (名字, 是否取反)。"""
    if len(expr) == 1 and expr[0][0] == COND_BOOL:
        return boolnames.get(expr[0][1], 'B%d' % expr[0][1]), False
    if len(expr) == 2 and expr[0][0] == COND_BOOL and expr[1][0] == COND_NOT:
        return boolnames.get(expr[0][1], 'B%d' % expr[0][1]), True
    return None, False

import re as _re
_IDENT = _re.compile(r'^[A-Za-z_][A-Za-z0-9_.-]*$')
def _ident(name):
    # 恶意 policydb 中的名字不得注入额外 CIL 规则
    if not isinstance(name, str) or not _IDENT.match(name):
        raise ValueError('非法 SELinux 标识符: %r' % (name,))
    return name
def _q(text):
    return str(text).replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ').replace('\r', ' ')

def to_cil(db, api, fcon_bin=None):
    types = by_value(db.syms['types'])
    typenames = {t['value']: t['name'] for t in types}
    attrs = [t['name'] for t in types if t.get('properties', 0) & TYPEDATUM_PROPERTY_ATTRIBUTE]
    realtypes = [t['name'] for t in types
                 if not (t.get('properties', 0) & TYPEDATUM_PROPERTY_ATTRIBUTE)]
    classes = by_value(db.syms['classes'])
    classnames = {c['value']: c['name'] for c in classes}
    boolnames = {b['value']: b['name'] for b in db.syms['bools']}
    cpm = class_perm_map(db)
    members = db.attr_members()
    L = ['; 由 tools/import_sepolicy.py 从 libsepol kernel policydb 转换',
         '; policyvers=%d sym_num=%d ocon_num=%d mls=%d' %
         (db.policyvers, db.sym_num, db.ocon_num, db.mls),
         '(policyvers %d)' % api, '(flags 1)', '']
    L.append('; ---- types / attributes ----')
    for t in realtypes: L.append('(type %s)' % _ident(t))
    for a in attrs: L.append('(attribute %s)' % _ident(a))
    # 属性->类型集合在 kernel policy 的 type_attr_map 里；本解析器不深读该表，
    # 因此不生成 typeattributeset（明确不做猜测）。
    L.append('')
    L.append('; ---- object classes ----')
    for c in classes:
        ps = [_ident(p['name']) for p in sorted(c['perms'], key=lambda p: p['value'])]
        if not ps: continue
        L.append('(class %s (%s))' % (_ident(c['name']), ' '.join(ps)))
    L.append('')
    L.append('; ---- booleans ----')
    for b in db.syms['bools']:
        L.append('(boolean %s %s)' % (_ident(b['name']), 'true' if b['state'] else 'false'))
    L.append('')
    L.append('; ---- 上下文串 (由类型名启发式生成, UKP 需要完整上下文串) ----')
    for t in realtypes:
        L.append('(context u:object_r:%s:s0 %s)' % (t, t))
    # AOSP 进程域用 u:r:<domain>:s0; domain 属性成员由 type_attr_map 给出
    dom = [typenames.get(v) for v in members.get(3, []) if typenames.get(v)]
    for t in sorted(set(dom)):
        if t in realtypes: L.append('(context u:r:%s:s0 %s)' % (t, t))
    L.append('')
    L.append('; ---- type_attr_map -> typeattributeset ----')
    nattrset = 0
    for av, tvs in sorted(members.items()):
        aname = typenames.get(av)
        names = [typenames.get(tv) for tv in sorted(tvs) if typenames.get(tv)]
        if aname and names:
            L.append('(typeattributeset %s (%s))' % (aname, ' '.join(names)))
            nattrset += 1
    L.append('')
    L.append('; ---- ocontext/genfs -> filecon (只导入文件路径类标签) ----')
    nfilecon = 0
    for pat, tval, src in db.path_labels():
        if src.startswith('ocon:isid') or src.startswith('ocon:netif'):
            continue
        tname = typenames.get(tval)
        if not tname or tname in attrs: continue
        L.append('(filecon "%s" u:object_r:%s:s0)' % (_q(pat), _ident(tname)))
        nfilecon += 1
    nfcon_bin, nfcon_skip, nfcon_regex, nfcon_trans = 0, 0, 0, 0
    if fcon_bin is not None:
        L.append('')
        L.append('; ---- file_contexts.bin -> filecon (libselinux sefcontext_compile 二进制格式) ----')
        lines, skipped, nregex, ntrans = fcon_bin.to_cil()
        for line in lines: L.append(line)
        nfcon_bin = len(lines); nfcon_skip = len(skipped); nfcon_regex = nregex; nfcon_trans = ntrans
        nfilecon += nfcon_bin
    L.append('')
    L.append('; ---- filename_trans -> typetransition (libsepol kernel_to_cil 格式) ----')
    nnt = 0
    for st, tt, cl, name, ot in db.filename_trans_rules():
        sn, tn, cn, on = (typenames.get(st), typenames.get(tt),
                          classnames.get(cl), typenames.get(ot))
        if None in (sn, tn, cn, on): continue
        L.append('(typetransition %s %s %s "%s" %s)' % (_ident(sn), _ident(tn), _ident(cn), _q(name), _ident(on)))
        nnt += 1
    L.append('')
    L.append('; ---- common / classcommon (尾段 6 登记, phase20) ----')
    ncommon = 0
    for cm in db.syms.get('commons', []):
        ps = [_ident(p['name']) for p in sorted(cm['perms'], key=lambda p: p['value'])]
        L.append('(common %s (%s))' % (_ident(cm['name']), ' '.join(ps)))
        ncommon += 1
    for c in classes:
        if c.get('comkey'):
            L.append('(classcommon %s %s)' % (_ident(c['name']), _ident(c['comkey'])))
            ncommon += 1
    L.append('')
    L.append('; ---- RBAC (尾段 5/6 登记, 只登记不拒绝, phase20) ----')
    rolenames = {r['value']: r['name'] for r in db.syms.get('roles', [])}
    usernames = {u['value']: u['name'] for u in db.syms.get('users', [])}
    # phase25: constraints NAMES 按 attr 命名空间展开 (位 i -> value i+1)
    cons_name_maps = {'t1': typenames, 'xtarget': typenames,
                      'r1': rolenames, 'u1': usernames}
    nrbac = 0
    for r in by_value(db.syms.get('roles', [])):
        L.append('(role %s)' % _ident(r['name'])); nrbac += 1
    for u in by_value(db.syms.get('users', [])):
        L.append('(user %s)' % _ident(u['name'])); nrbac += 1
    for r in by_value(db.syms.get('roles', [])):
        for bit in sorted(r.get('types', {}).get('bits', [])):
            tn = typenames.get(bit + 1)   # ebitmap 位 i 对应 type value=i+1
            if tn and tn in realtypes:
                L.append('(roletype %s %s)' % (_ident(r['name']), _ident(tn))); nrbac += 1
    for u in by_value(db.syms.get('users', [])):
        for bit in sorted(u.get('roles', {}).get('bits', [])):
            rn = rolenames.get(bit + 1)   # ebitmap 位 i 对应 role value=i+1
            if rn:
                L.append('(userrole %s %s)' % (_ident(u['name']), _ident(rn))); nrbac += 1
    for t in types:
        if t.get('bounds') and t['name'] in realtypes:
            pn = typenames.get(t['bounds'])
            if pn and pn in realtypes and pn != t['name']:
                L.append('(typebounds %s %s)' % (_ident(t['name']), _ident(pn))); nrbac += 1
    for a, b in getattr(db, 'role_allow', []):
        if a in rolenames and b in rolenames:
            L.append('(roleallow %s %s)' % (_ident(rolenames[a]), _ident(rolenames[b]))); nrbac += 1
    for rt in getattr(db, 'role_trans', []):
        a, t, tc, nr = rt if len(rt) == 4 else (rt[0], rt[1], 0, rt[2])
        tn = typenames.get(t)
        if a in rolenames and nr in rolenames and tn in realtypes:
            # vers>=26 tclass 已还原为类名; 更早/未知以 '-' 登记不冒充
            cn = classnames.get(tc, '-') if tc else '-'
            L.append('(roletransition %s %s %s %s)' % (_ident(rolenames[a]), _ident(tn), _ident(cn) if cn != '-' else '-', _ident(rolenames[nr]))); nrbac += 1
    L.append('')
    L.append('; ---- MLS constraints/validatetrans 登记 (phase23 进 UKP'
             ' registry kind 9/10, phase24 perms 按权限名展开, phase33'
             ' 树形 expr_tree 进记录 c 槽, 只登记不拒绝) ----')
    ncons = 0
    def _esc(x):
        return x.replace('\\', '\\\\').replace('"', '\\"')
    for c in classes:
        pm = cpm.get(c['value'], {})
        for kind, key in (('constraint', 'constraints'),
                          ('validatetrans', 'validatetrans')):
            for con in c.get(key, []):
                reg = _esc(constraint_expr_str(con, pm, cons_name_maps,
                                           values=True))
                # phase33 清单 6: 树形登记由 phase27 注释行升入
                # registry c 槽 (第三引号参); 结构非法在此大声
                # 失败不产出半成品。打包期 ukp_pack 校验树与
                # b 槽 RPN 一致, 防两面漂移。
                tree = _esc(constraint_tree_str(con, cons_name_maps))
                L.append('(%s %s "%s" "%s")' % (kind, _ident(c['name']),
                                                reg, tree))
                ncons += 1
    L.append('')
    L.append('; ---- te_avtab ----')
    nr = 0
    ncx = 0
    for it in db.te_rules:
        s = rule_to_cil(it, db, cpm, typenames, classnames)
        if s: L.append(s); nr += 1
    nx = 0
    if db.xperm_rules:
        L.append('')
        L.append('; ---- AVTAB_XPERMS -> allowxperm (libsepol avtab_extended_perms) ----')
        for it in db.xperm_rules:
            s = xperm_to_cil(it, typenames, classnames)
            if s: L.append(s); nx += 1
    L.append('')
    L.append('; ---- conditional rules (if) ----')
    nc = 0
    for c in db.conds:
        name, neg = cond_bool_name(c['expr'], boolnames)
        if name is None: continue
        lines = []
        for it in c['true_list']:
            x = rule_to_cil(it, db, cpm, typenames, classnames) or xperm_to_cil(it, typenames, classnames)
            if x: lines.append(x)
            if 'xperms' in it and x: ncx += 1
        if lines:
            L.append('(%s %s' % ('ifnot' if neg else 'if', name))
            L += ['  ' + x for x in lines]
            L.append(')')
            nc += len(lines)
    L.append('')
    return '\n'.join(L) + '\n', dict(types=len(realtypes), attrs=len(attrs),
                                     classes=len(classes), bools=len(db.syms['bools']),
                                     rules=nr, cond_rules=nc, xperm_rules=nx, cond_xperm_rules=ncx,
                                     attrsets=nattrset, filecons=nfilecon, nametrans=nnt,
                                     fcon_bin=nfcon_bin, fcon_skip=nfcon_skip, fcon_regex=nfcon_regex, fcon_trans=nfcon_trans,
                                     rbac=nrbac, commons=ncommon, constraints=ncons)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('path')
    ap.add_argument('--api', type=int, default=37, help='注入画像的 API (默认 37)')
    ap.add_argument('--to-cil')
    ap.add_argument('--to-ukp')
    ap.add_argument('--file-contexts-bin', help='附加 AOSP file_contexts.bin 的路径标签')
    ap.add_argument('--print-cil', action='store_true', help='打印转换后的 CIL 全文')
    ap.add_argument('--vendor-sepolicy',
                    help='vendor sepolicy 版本 (如 34.0); 给定时按 batch-71 '
                         '映射三元组/compat 窗口门禁校验, 未钉版或窗口外拒绝导入')
    a = ap.parse_args()
    if a.vendor_sepolicy:
        # batch-71 §2.3/§2.4: 映射须 (平台 tag, vendor 版本, sha256) 三元组
        # 钉版且在 compat 窗口内, 否则拒绝, 不静默无映射加载。
        import sepolicy_manifest
        try:
            sepolicy_manifest.check_mapping(
                sepolicy_manifest.load(), a.api, a.vendor_sepolicy)
        except sepolicy_manifest.SepolicyError as e:
            print('sepolicy 映射门禁拒绝: %s' % e, file=sys.stderr); return 3
    try:
        db = PolicyDB(open(a.path, 'rb').read(), body=True)
    except PolDBError as e:
        print('policydb 解析失败: %s' % e, file=sys.stderr); return 2
    if not db.body:
        print('主体仅部分解析，未导入: %s' % (', '.join(db.unsupported) or '未知'), file=sys.stderr)
        return 2
    fcon_bin = None
    if a.file_contexts_bin:
        try:
            fcon_bin = file_contexts_bin.FCtxBin(open(a.file_contexts_bin, 'rb').read())
        except file_contexts_bin.FCtxError as e:
            print('file_contexts.bin 解析失败: %s' % e, file=sys.stderr); return 2
        errs = fcon_bin.check()
        if errs:
            for x in errs: print('file_contexts.bin ERROR:', x, file=sys.stderr)
            return 2
    cil, stats = to_cil(db, a.api, fcon_bin)
    print('import: policyvers=%d body=%s types=%d attrs=%d classes=%d bools=%d rules=%d cond_rules=%d xperms=%d cond_xperms=%d nametrans=%d attrsets=%d filecons=%d fcon_bin=%d fcon_regex=%d fcon_trans=%d' %
          (db.policyvers, 'complete' if db.body else 'partial',
           stats['types'], stats['attrs'], stats['classes'],
           stats['bools'], stats['rules'], stats['cond_rules'], stats['xperm_rules'],
           stats['cond_xperm_rules'], stats['nametrans'], stats['attrsets'], stats['filecons'],
           stats['fcon_bin'], stats['fcon_regex'], stats['fcon_trans']))
    print('  rbac=%d commons=%d (登记尾段, 只登记不拒绝)' % (stats['rbac'], stats['commons']))
    if db.unsupported:
        print('  note: 未导入/仅统计的结构: %s' % '; '.join(db.unsupported))
    if fcon_bin:
        print('  note: file_contexts.bin: %s; %d 条真实正则, %d 条降级翻译, %d 条无等价构造跳过' %
              (fcon_bin.summary(), stats['fcon_regex'], stats['fcon_trans'], stats['fcon_skip']))
    if a.to_cil:
        open(a.to_cil, 'w', encoding='utf-8').write(cil)
        print('  -> CIL %s' % a.to_cil)
    if a.to_ukp:
        cfg = __import__('json').load(open(os.path.join(ROOT, 'profiles.json'), encoding='utf-8'))
        prof = next((p for p in cfg['profiles'] if p['api'] == a.api), None)
        if not prof: print('unknown api %d' % a.api, file=sys.stderr); return 2
        av = extract_av.load_json()
        # 导入的 CIL 权限名来自 policydb，未必在 AOSP 快照内；给出明确诊断
        errs, warns = extract_av.check_text(cil, av)
        if errs:
            print('  跳过上游定义校验: 导入策略含本工程快照未覆盖的 class/权限 (%d 项)' % len(errs),
                  file=sys.stderr)
        B = ukp_pack.build_from_text(cil, cfg)
        ukp_pack.inject_version(B, prof, av)
        n = ukp_pack.pack(B, a.to_ukp)
        print('  -> UKP %s (%d bytes, %d rules)' % (a.to_ukp, n, len(B.rules)))
        if B.policyvers != db.policyvers:
            print('  note: UKP policyvers=%d 由 --api %d 画像覆盖（原始 policydb=%d）' %
                  (B.policyvers, a.api, db.policyvers))
    if a.print_cil:
        print(cil)
    return 0

if __name__ == '__main__':
    sys.exit(main())
