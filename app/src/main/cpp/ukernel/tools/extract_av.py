#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""extract_av.py — 解析 upstream/access_vectors.snapshot（AOSP 官方语法子集），
展开 common/inherits，生成 upstream/access_vectors.json；并可校验工程 CIL 中的
class 与权限名是否真实存在于上游定义。

用法:
  python3 tools/extract_av.py                    # 生成 JSON
  python3 tools/extract_av.py --summary          # 打印摘要
  python3 tools/extract_av.py --check            # 校验 policies/android_base.cil
  python3 tools/extract_av.py --check FILE.cil   # 校验任意 CIL
"""
import json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AV = os.path.join(ROOT, 'upstream', 'access_vectors.snapshot')
SC = os.path.join(ROOT, 'upstream', 'security_classes.snapshot')
OUT = os.path.join(ROOT, 'upstream', 'access_vectors.json')

def strip_comments(text):
    out = []
    for line in text.splitlines():
        # 去掉 ';' 行注释（官方 access_vectors 语法），保留 '#' 元标记
        line = line.split(';', 1)[0]
        out.append(line)
    return '\n'.join(out)

def tokenize(text):
    text = re.sub(r'starting_at_board_api\([^)]*\)', ' ', text)
    return re.findall(r'[{}]|[A-Za-z_][A-Za-z0-9_]*|#[A-Za-z_\- ]*', text)

def parse_av(text):
    toks = tokenize(strip_comments(text))
    commons, classes, inferred = {}, {}, {}
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in ('common', 'class'):
            kind = t
            if i + 1 >= len(toks): break
            name = toks[i + 1]; i += 2
            inherits = None
            if i < len(toks) and toks[i] == 'inherits':
                inherits = toks[i + 1]; i += 2
            perms, tag = [], None
            if i < len(toks) and toks[i] == '{':
                i += 1
                while i < len(toks) and toks[i] != '}':
                    if toks[i].startswith('#'): tag = toks[i][1:].strip()
                    else: perms.append(toks[i])
                    i += 1
                i += 1
            # 行尾元标记 (如 "# inferred")，位于 '}' 之后
            if i < len(toks) and toks[i].startswith('#'):
                tag = toks[i][1:].strip(); i += 1
            if kind == 'common': commons[name] = perms
            else:
                classes[name] = dict(inherits=inherits, own=perms, tag=tag)
                if tag and 'inferred' in tag: inferred[name] = tag
        else:
            i += 1   # 包括 '#' 元标记 token
    # 展开 inherits
    expanded = {}
    for name, d in classes.items():
        base = commons.get(d['inherits'], []) if d['inherits'] else []
        seen, ps = set(), []
        for x in base + d['own']:
            if x not in seen: seen.add(x); ps.append(x)
        expanded[name] = dict(perms=ps, inherits=d['inherits'],
                              inferred=name in inferred, tag=d['tag'])
    return commons, expanded, inferred

def parse_security_classes(text):
    names, tags = [], {}
    for line in text.splitlines():
        line = line.split(';', 1)[0].strip()
        if not line.startswith('class '): continue
        parts = line.split()
        if len(parts) < 2: continue
        n = parts[1]
        names.append(n)
        if '#' in line: tags[n] = line.split('#', 1)[1].strip()
    return names, tags

def build():
    commons, classes, inferred = parse_av(open(AV, encoding='utf-8').read())
    scnames, sctags = parse_security_classes(open(SC, encoding='utf-8').read())
    obj = dict(schema='aosp-av-snapshot/1',
               source='AOSP platform/system/sepolicy/private/access_vectors + security_classes (片段快照)',
               retrieved='2026-12-18',
               note='非全量仓库副本；inferred 类由 TE 规则与内核 secclass_map 推定',
               commons=commons, classes=classes, security_classes=scnames,
               security_class_tags=sctags, inferred=sorted(inferred))
    # 一致性: class 应出现在 security_classes 名单中
    missing = [c for c in classes if c not in scnames]
    obj['class_not_in_security_classes'] = missing
    return obj

def load_json():
    if not os.path.exists(OUT): build_json()
    return json.load(open(OUT, encoding='utf-8'))

def build_json():
    o = build()
    json.dump(o, open(OUT, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    return o

# ---------------- CIL 校验 ----------------
def check_text(text, av=None):
    av = av or load_json()
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from ukp_pack import SExpr, sym
    forms = SExpr(text).all()
    errors, warns = [], []
    scset = set(av['security_classes'])
    classes = av['classes']
    def check_class_perm(cls, perm, where):
        if cls not in scset:
            errors.append('%s: 未知 class %s（不在 security_classes 快照）' % (where, cls)); return
        d = classes.get(cls)
        if not d:
            warns.append('%s: class %s 无权限定义快照，跳过权限校验' % (where, cls)); return
        if perm not in d['perms']:
            msg = '%s: class %s 无权限 %s（上游定义: %s）' % (where, cls, perm, ' '.join(d['perms'][:12]))
            (warns if d['inferred'] else errors).append(msg)
    for f in forms:
        if not isinstance(f, list) or not f: continue
        h = sym(f[0])
        if h == 'class':
            cls = sym(f[1])
            for p in f[2]: check_class_perm(cls, sym(p), '(class %s)' % cls)
        elif h in ('allow', 'auditallow', 'dontaudit', 'neverallow'):
            blk = f[3] if len(f) > 3 else None
            if not isinstance(blk, list) or len(blk) < 2: continue
            cls = sym(blk[0])
            for p in blk[1]: check_class_perm(cls, sym(p), '(%s ... %s)' % (h, cls))
        elif h in ('allowxperm', 'auditallowxperm', 'dontauditxperm'):
            # 扩展权限的值是 ioctl/nlmsg 数值, 不是 class 权限; 只校验 class 名合法
            blk = f[3] if len(f) > 3 else None
            if not isinstance(blk, list) or len(blk) < 2: continue
            cls = sym(blk[0])
            if cls not in scset:
                errors.append('(%s ...): 未知 class %s（不在 security_classes 快照）' % (h, cls))
            inner = blk[1]
            if isinstance(inner, list) and inner:
                xt = sym(inner[0])
                if xt not in ('ioctl', 'nlmsg'):
                    errors.append('(%s ...): 未知扩展权限类型 %s' % (h, xt))
    return errors, warns

def check_cil(path, av=None):
    return check_text(open(path, encoding='utf-8').read(), av)

def main():
    args = sys.argv[1:]
    o = build_json()
    if '--summary' in args:
        print('commons=%d classes=%d security_classes=%d inferred=%d' %
              (len(o['commons']), len(o['classes']), len(o['security_classes']), len(o['inferred'])))
        print('inferred: %s' % ', '.join(o['inferred']))
        for c in ('file','dir','process','fd','property_service','binder','keystore2_key','memfd_file'):
            d = o['classes'].get(c)
            if d: print('  %-18s %2d perms%s: %s' % (c, len(d['perms']),
                        ' (inferred)' if d['inferred'] else '', ' '.join(d['perms'][:14]) + (' ...' if len(d['perms'])>14 else '')))
        if o['class_not_in_security_classes']:
            print('WARN class 未在 security_classes 名单:', ', '.join(o['class_not_in_security_classes']))
    if '--check' in args:
        idx = args.index('--check')
        path = args[idx+1] if idx+1 < len(args) and not args[idx+1].startswith('--') else os.path.join(ROOT,'policies','android_base.cil')
        e, w = check_cil(path, o)
        for x in w: print('WARN', x)
        for x in e: print('ERROR', x)
        print('%s: %d errors, %d warnings' % (os.path.basename(path), len(e), len(w)))
        sys.exit(1 if e else 0)
    if not args or ('--summary' in args and len(args) == 1):
        if not args: print('generated %s: %d classes, %d commons, %d inferred' %
                           (OUT, len(o['classes']), len(o['commons']), len(o['inferred'])))

if __name__ == '__main__':
    main()
