#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""property_contexts.py — AOSP `property_contexts` 官方格式解析、查找与类型校验语义。

依据 AOSP《添加系统属性》(source.android.com/docs/security/features/selinux)：
    [property_name]      u:object_r:[context]:s0 exact  [type]
    [property_name_pref] u:object_r:[context]:s0 prefix [type]
  - 类型可选: bool int uint double enum [取值列表...] string
  - 「尽可能确保每个条目都具有指定的类型，因为在设置 property 时会强制执行 type」
  - exact 条目与 prefix 条目冲突时「优先考虑确切条目」
  - 未标记的内容由「全部匹配」条目 `*` 兜底 (default_prop)
  - libselinux label_backends_android.c 的 property_lookup 对前缀做 longest match

用法:
  python3 tools/property_contexts.py --selftest
  python3 tools/property_contexts.py --check policies/property_contexts
  python3 tools/property_contexts.py --lookup ro.audio.status.foo policies/property_contexts
  python3 tools/property_contexts.py --to-cil out.cil policies/property_contexts
"""
import sys
import argparse, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT = os.path.join(ROOT, 'policies', 'property_contexts')

EXACT, PREFIX, CATCHALL = 0, 1, 2
KINDNAME = {'exact': EXACT, 'prefix': PREFIX, 'catchall': CATCHALL}
KINDSTR = {v: k for k, v in KINDNAME.items()}
# UKP 尾段 2 的 ptype 编码 (0=未指定类型)
PTYPES = ('none', 'bool', 'int', 'uint', 'double', 'string', 'enum')
PTYPE_CODE = {n: i for i, n in enumerate(PTYPES)}
PROP_TYPES = PTYPES[1:]

# AOSP 文档: bool/int/uint/double/enum/string；bool 的取值按 Android 常见
# ParseBool 约定 (大小写不敏感)，数值按 64 位有符号/无符号、double 按 strtod 全串。
BOOL_TRUE = ('1', 'true', 'y', 'yes', 'on')
BOOL_FALSE = ('0', 'false', 'n', 'no', 'off')


class Entry:
    def __init__(self, key, ctx, kind, ptype=None, vals=None, lineno=0):
        self.key, self.ctx, self.kind, self.ptype, self.lineno = key, ctx, kind, ptype, lineno
        self.vals = vals or []
    def __repr__(self):
        return 'Entry(%r,%r,%s%s)' % (self.key, self.ctx, KINDSTR[self.kind],
                                      ','+self.ptype if self.ptype else '')


def parse_text(text):
    """解析 AOSP property_contexts 文本，返回 (entries, errors)。"""
    entries, errors = [], []
    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line: continue
        f = line.split()
        if len(f) < 2:
            errors.append('line %d: 少于 2 个字段: %s' % (ln, line)); continue
        key, ctx = f[0], f[1]
        rest = f[2:]
        # 第 3 个字段: exact/prefix；旧格式省略时按 prefix (libselinux longest match)
        if rest and rest[0] in KINDNAME:
            kind = KINDNAME[rest[0]]; rest = rest[1:]
        elif key == '*':
            kind = CATCHALL
        else:
            kind = PREFIX
        if key == '*': kind = CATCHALL
        elif kind == CATCHALL:
            errors.append('line %d: catchall 只能用于 key `*`' % ln); continue
        if not ctx.startswith('u:object_r:'):
            errors.append('line %d: 上下文 %s 不是 u:object_r:<type>:s0 形式' % (ln, ctx)); continue
        ptype, vals = None, []
        if rest:
            if rest[0] not in PROP_TYPES:
                errors.append('line %d: 未知属性类型 %s' % (ln, rest[0]))
            else:
                ptype = rest[0]
                if ptype == 'enum':
                    vals = rest[1:]
                    if not vals: errors.append('line %d: enum 缺少取值列表' % ln)
                elif len(rest) > 1:
                    errors.append('line %d: %s 类型不接受额外取值' % (ln, ptype))
        if kind == EXACT and key.endswith('.'):
            errors.append('line %d: exact 条目 key 不应以 . 结尾' % ln)
        entries.append(Entry(key, ctx, kind, ptype, vals, ln))
    return entries, errors


def lookup(entries, name):
    """官方查找语义: exact 优先 -> 最长 prefix -> catchall `*`；返回 Entry 或 None。"""
    for e in entries:
        if e.kind == EXACT and e.key == name: return e
    best, bestlen = None, -1
    for e in entries:
        if e.kind == EXACT: continue
        if e.kind == CATCHALL:
            if bestlen < 0: best, bestlen = e, 0
            continue
        if name.startswith(e.key) and len(e.key) > bestlen:
            best, bestlen = e, len(e.key)
    return best


def check_value(e, value):
    """AOSP「设置 property 时会强制执行 type」的校验；返回 (ok, 说明)。
    无类型的条目不校验（官方允许省略 [type]）。"""
    if e is None: return False, 'no matching property_contexts entry'
    if not e.ptype: return True, 'untyped'
    t, v = e.ptype, value
    if t == 'string': return True, 'string'
    if t == 'bool':
        return (True, 'bool') if v.lower() in BOOL_TRUE + BOOL_FALSE else (False, 'not a bool')
    if t in ('int', 'uint'):
        try: n = int(v, 10)
        except ValueError: return False, 'not an integer'
        if t == 'uint' and n < 0: return False, 'uint must be >= 0'
        lim = (1 << 63) - 1 if t == 'int' else (1 << 64) - 1
        lo = -(1 << 63) if t == 'int' else 0
        if not lo <= n <= lim: return False, '%s out of range' % t
        return True, t
    if t == 'double':
        try: float(v)
        except ValueError: return False, 'not a double'
        return True, 'double'
    if t == 'enum':
        return (True, 'enum') if v in e.vals else (False, 'not in enum %s' % ' '.join(e.vals))
    return False, 'unknown type'


def to_cil(entries):
    o = ['; 由 tools/property_contexts.py 从 AOSP property_contexts 转换']
    for e in entries:
        tail = ' %s' % e.ptype if e.ptype else ''
        if e.ptype == 'enum' and e.vals: tail += ' ' + ' '.join(e.vals)
        o.append('(propertycon "%s" "%s" %s%s)' % (e.key, e.ctx, KINDSTR[e.kind], tail))
    return '\n'.join(o) + '\n'


def selftest():
    text = '''# AOSP 官方示例
ro.audio.status.enabled u:object_r:audio_foo_prop:s0 exact bool
vold.decrypt.status u:object_r:vold_foo_prop:s0 exact enum on off unknown
ro.audio.status. u:object_r:audio_bar_prop:s0 prefix
ro.audio. u:object_r:audio_prop:s0 prefix
* u:object_r:default_prop:s0
'''
    es, errs = parse_text(text)
    assert not errs, errs
    assert len(es) == 5
    cases = {
        'ro.audio.status.enabled': 'audio_foo_prop',   # exact 胜过 prefix
        'ro.audio.status.foo':     'audio_bar_prop',   # 最长 prefix
        'ro.audio.status.bar.baz': 'audio_bar_prop',
        'ro.audio.volume':         'audio_prop',
        'vendor.foo.bar':          'default_prop',      # catchall
    }
    for name, want in cases.items():
        e = lookup(es, name)
        got = e.ctx.split(':')[2] if e else None
        assert got == want, (name, got, want)
    print('property_contexts selftest: %d entries, %d lookups OK' % (len(es), len(cases)))
    for name, want in cases.items():
        print('  %-28s -> %s' % (name, lookup(es, name).ctx))
    # 官方「设置 property 时会强制执行 type」的类型/枚举校验
    b = es[0]; en = es[1]; untyped = es[2]
    vc = [(b, 'true', True), (b, 'YES', True), (b, '0', True), (b, 'maybe', False),
          (en, 'on', True), (en, 'unknown', True), (en, 'maybe', False),
          (untyped, 'anything', True)]
    typed = '''# 类型校验
sys.foo.count u:object_r:system_prop:s0 exact int
sys.foo.ratio u:object_r:system_prop:s0 exact double
sys.foo.mode u:object_r:system_prop:s0 exact enum a b c
sys.foo.uid u:object_r:system_prop:s0 exact uint
sys.foo.name u:object_r:system_prop:s0 exact string
'''
    ts, te = parse_text(typed)
    assert not te, te
    ti = {e.ptype: e for e in ts}
    vc += [(ti['int'], '-42', True), (ti['int'], 'x', False),
           (ti['uint'], '7', True), (ti['uint'], '-1', False),
           (ti['double'], '3.14', True), (ti['double'], 'nan', True), (ti['double'], 'q', False),
           (ti['enum'], 'b', True), (ti['enum'], 'd', False),
           (ti['string'], 'a,b,c', True)]
    for e, v, want in vc:
        ok, why = check_value(e, v)
        assert ok == want, (e.ptype, v, ok, why)
    print('  type/enum enforcement: %d cases OK' % len(vc))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('files', nargs='*', default=[DEFAULT])
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--lookup')
    ap.add_argument('--to-cil')
    a = ap.parse_args()
    if a.selftest: return selftest()
    text = '\n'.join(open(f, encoding='utf-8').read() for f in a.files)
    entries, errors = parse_text(text)
    for x in errors: print('ERROR', x, file=sys.stderr)
    if errors: return 1
    if a.check:
        print('%s: %d entries (exact=%d prefix=%d catchall=%d), 0 errors' %
              (', '.join(a.files), len(entries),
               sum(e.kind == EXACT for e in entries),
               sum(e.kind == PREFIX for e in entries),
               sum(e.kind == CATCHALL for e in entries)))
    if a.lookup:
        e = lookup(entries, a.lookup)
        print('%s -> %s' % (a.lookup, e.ctx if e else '(no match)'))
    if a.to_cil:
        open(a.to_cil, 'w', encoding='utf-8').write(to_cil(entries))
        print('-> CIL %s' % a.to_cil)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (ValueError, IndexError, KeyError, OSError, RecursionError) as e:
        print('error: %s' % e, file=sys.stderr)
        sys.exit(2)
