#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""keystore2_contexts.py — AOSP `keystore2_key_contexts` 官方格式解析与命名空间查找。

依据 AOSP system/sepolicy/private/keystore2_key_contexts (main):
    # Keystore 2.0 key contexts.
    # This file defines Keystore 2.0 namespaces and maps them to labels.
    # Format:
    #   <namespace> <context>
    # <namespace> must be an integer in the interval [0 ... 2^31)
    0   u:object_r:su_key:s0
    1   u:object_r:shell_key:s0
    100 u:object_r:vold_key:s0
    ...
《实施 SELinux》: keystore2_key_contexts 将标签分配给 Keystore 2.0 命名空间，
由 keystore2 守护进程强制执行；Keystore 始终提供基于 UID/AID 的命名空间。
keystore2_engine.cpp 的 KS2_NAMESPACE_WIFI=102 注明需与本文件保持同步，
getNamespaceforCurrentUid(): AID_WIFI -> 102, 其余 -> 0。
system/security/keystore2/src/permission.rs 的 check_key_permission 决定目标上下文:
    Domain::APP     -> nspace 被无条件改写成 caller_uid, 目标 u:r:keystore:s0,
                       且 caller_uid != key.nspace 时报 perm (所有权检查)
    Domain::SELINUX -> lookup_keystore2_key_context(key.nspace)
    Domain::BLOB    -> 同 SELINUX, 但额外检查 manage_blob
    Domain::GRANT   -> 不用 selinux::check_access, 改用 access_vector
    Domain::KEY_ID  -> 先解析成 APP/SELINUX 再走上述分支

用法:
  python3 tools/keystore2_contexts.py --selftest
  python3 tools/keystore2_contexts.py --check policies/keystore2_key_contexts
  python3 tools/keystore2_contexts.py --lookup 102 policies/keystore2_key_contexts
  python3 tools/keystore2_contexts.py --to-cil out.cil policies/keystore2_key_contexts
"""
import sys
import argparse, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT = os.path.join(ROOT, 'policies', 'keystore2_key_contexts')
NS_MAX = 1 << 31            # [0 ... 2^31)

# private/android_filesystem_config.h (AOSP 官方 AID 定义)
AID_ROOT, AID_SYSTEM, AID_WIFI, AID_SHELL, AID_APP = 0, 1000, 1010, 2000, 10000
KS2_NAMESPACE_WIFI = 102     # keystore2_engine.cpp / keystore2_key_contexts

# keystore2/src/permission.rs 的 Domain；本工程用小写字符串做教学编码，不宣称 AIDL 整数值
DOMAINS = ('app', 'selinux', 'grant', 'key_id', 'blob')


def aid_namespace(uid):
    """keystore2_engine.cpp getNamespaceforCurrentUid() 的 UID/AID 派生。"""
    return KS2_NAMESPACE_WIFI if uid == AID_WIFI else 0


def derive_namespace(domain, uid, nspace=0):
    """按 check_key_permission 之前的 domain 归一化派生 nspace。
    APP 无条件改写成 caller_uid (忽略调用方传入值); SELINUX/BLOB 原样;
    GRANT/KEY_ID 不参与 keystore2_key_contexts 查表, 返回 None。"""
    if domain not in DOMAINS: raise ValueError('unknown keystore2 domain %s' % domain)
    if domain == 'app': return uid
    if domain in ('selinux', 'blob'): return nspace
    return None


def target_context(domain, uid, nspace, entries):
    """返回 (目标上下文串, 附加权限) 或抛 ValueError 表示权限拒绝/无效域。
    对应 permission.rs check_key_permission 的 target_context 选择。"""
    if domain not in DOMAINS: raise ValueError('unknown keystore2 domain %s' % domain)
    ns = derive_namespace(domain, uid, nspace)
    if domain == 'app':
        if uid != nspace: raise ValueError('perm: Trying to access key without ownership')
        return 'u:r:keystore:s0', None
    if ns is None: raise ValueError('%s: 不走 selinux::check_access (GRANT 用 access_vector)' % domain)
    e = lookup(entries, ns)
    if not e: raise ValueError('ENOENT: namespace %d 未定义' % ns)
    return e.ctx, ('manage_blob' if domain == 'blob' else None)


class Entry:
    def __init__(self, ns, ctx, lineno=0):
        self.ns, self.ctx, self.lineno = ns, ctx, lineno
    def __repr__(self):
        return 'Entry(%d,%r)' % (self.ns, self.ctx)


def parse_text(text):
    """解析 AOSP keystore2_key_contexts 文本，返回 (entries, errors)。"""
    entries, errors = [], []
    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line: continue
        f = line.split()
        if len(f) != 2:
            errors.append('line %d: 应为 2 个字段 <namespace> <context>: %s' % (ln, line)); continue
        ns, ctx = f
        try: n = int(ns, 10)
        except ValueError:
            errors.append('line %d: namespace %s 不是整数' % (ln, ns)); continue
        if not 0 <= n < NS_MAX:
            errors.append('line %d: namespace %d 越界 (应在 [0, 2^31))' % (ln, n)); continue
        if not ctx.startswith('u:object_r:') or not ctx.endswith(':s0'):
            errors.append('line %d: 上下文 %s 不是 u:object_r:<type>:s0' % (ln, ctx)); continue
        if any(e.ns == n for e in entries):
            errors.append('line %d: namespace %d 重复定义' % (ln, n)); continue
        entries.append(Entry(n, ctx, ln))
    return entries, errors


def lookup(entries, ns):
    """官方语义: 按整数 namespace 精确查标签；返回 Entry 或 None（无前缀/兜底）。"""
    for e in entries:
        if e.ns == ns: return e
    return None


def to_cil(entries):
    o = ['; 由 tools/keystore2_contexts.py 从 AOSP keystore2_key_contexts 转换']
    for e in sorted(entries, key=lambda x: x.ns):
        o.append('(keystore2keycon %d "%s")' % (e.ns, e.ctx))
    return '\n'.join(o) + '\n'


def selftest():
    es, errs = parse_text(open(DEFAULT, encoding='utf-8').read())
    assert not errs, errs
    assert len(es) == 7, len(es)
    want = {0: 'su_key', 1: 'shell_key', 100: 'vold_key', 101: 'odsign_key',
            102: 'wifi_key', 103: 'locksettings_key', 120: 'resume_on_reboot_key'}
    for ns, ty in want.items():
        e = lookup(es, ns)
        assert e and e.ctx == 'u:object_r:%s:s0' % ty, (ns, e)
    assert lookup(es, 999) is None
    print('keystore2_key_contexts selftest: %d namespaces, %d lookups + 1 miss OK' %
          (len(es), len(want)))
    for ns in sorted(want): print('  %3d -> %s' % (ns, lookup(es, ns).ctx))
    # 负例
    bad = ['2147483648 u:object_r:x:s0', '-1 u:object_r:x:s0', 'abc u:object_r:x:s0',
           '1 not_a_context', '0 u:object_r:a:s0\n0 u:object_r:b:s0', '1']
    for b in bad:
        _, e = parse_text(b)
        assert e, b
    print('  %d 个非法输入均被拒绝' % len(bad))
    # ---- UID/AID 命名空间派生 (permission.rs / keystore2_engine.cpp) ----
    assert aid_namespace(AID_WIFI) == KS2_NAMESPACE_WIFI == 102
    assert aid_namespace(AID_SYSTEM) == 0 and aid_namespace(AID_APP + 42) == 0
    assert derive_namespace('app', AID_APP + 42, 999) == AID_APP + 42
    assert derive_namespace('selinux', AID_SYSTEM, 102) == 102
    assert derive_namespace('blob', AID_SYSTEM, 1) == 1
    assert derive_namespace('grant', AID_SYSTEM, 1) is None
    assert derive_namespace('key_id', AID_SYSTEM, 1) is None
    dc = [('app', AID_APP + 42, AID_APP + 42, 'u:r:keystore:s0', None),
          ('selinux', AID_WIFI, 102, 'u:object_r:wifi_key:s0', None),
          ('blob', AID_SYSTEM, 1, 'u:object_r:shell_key:s0', 'manage_blob')]
    for dom, uid, ns, want, extra in dc:
        got, perm = target_context(dom, uid, ns, es)
        assert (got, perm) == (want, extra), (dom, got, perm)
    for dom, uid, ns in [('app', AID_APP + 42, AID_APP + 43),
                         ('selinux', AID_SYSTEM, 999), ('grant', AID_SYSTEM, 1),
                         ('key_id', AID_SYSTEM, 1), ('bogus', 0, 0)]:
        try: target_context(dom, uid, ns, es); raise AssertionError('未拒绝 %s' % dom)
        except ValueError: pass
    print('  UID/AID 派生: 5 项归一化 + 3 项目标上下文 + 5 个拒绝用例 OK')
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('files', nargs='*', default=[DEFAULT])
    ap.add_argument('--selftest', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--lookup', type=int)
    ap.add_argument('--to-cil')
    ap.add_argument('--derive', nargs=3, metavar=('DOMAIN', 'UID', 'NSPACE'),
                    help='按 permission.rs 语义派生目标上下文')
    a = ap.parse_args()
    if a.selftest: return selftest()
    text = '\n'.join(open(f, encoding='utf-8').read() for f in a.files)
    entries, errors = parse_text(text)
    for x in errors: print('ERROR', x, file=sys.stderr)
    if errors: return 1
    if a.check:
        print('%s: %d namespaces ([0,2^31) 整数), 0 errors' % (', '.join(a.files), len(entries)))
    if a.lookup is not None:
        e = lookup(entries, a.lookup)
        print('%d -> %s' % (a.lookup, e.ctx if e else '(no match)'))
    if a.derive:
        dom, uid, ns = a.derive[0], int(a.derive[1]), int(a.derive[2])
        d = derive_namespace(dom, uid, ns)
        print('%s uid=%d nspace=%d -> derived=%s' % (dom, uid, ns, d))
        try:
            ctx, perm = target_context(dom, uid, ns, entries)
            print('  target_context=%s%s' % (ctx, ' (额外 ' + perm + ')' if perm else ''))
        except ValueError as e:
            print('  拒绝: %s' % e)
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
