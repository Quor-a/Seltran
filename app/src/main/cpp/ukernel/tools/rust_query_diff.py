#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_query_diff.py — 阶段 1 第三步: 查询类切片三方对拍 (C / Rust / Python)。

三份无共享实现:
  - C:      src/ukernel.c 的 uk_*_c 版 (纯 C 裁判)
  - Rust:   rust/src/ukp.rs 的查询语义 + 只读 FFI (opaque handle)
  - Python: 本文件按 UKP v1 结构与 AOSP/libselinux 语义独立复算

`build/ukernel-rs --ukp-rs-query-selftest x.ukp` 输出 QCASE 行,
每行含 c 与 rs 两份结果; 本工具逐行核对两者都等于 Python 裁判值,
并要求 QUERY-DIFF 的 mismatches=0。另做防短路自检 (采样必须覆盖
命中/未命中两类结果)、扩展策略尾段覆盖 (property_contexts /
keystore2_key_contexts)、QEMU AArch64 实跑。

用法: python3 tools/rust_query_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ukp_format import Policy, UK_ATTR_BIT

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
RS = R('build', 'ukernel-rs')
ARM = R('build', 'arm64-v8a', 'ukernel-rs')
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

# ---------------- Python 独立裁判 ----------------
def bases(p):
    return (p.ntype, p.ntype + p.nattr, p.ntype + p.nattr + p.nclass,
            p.ntype + p.nattr + p.nclass + p.nperm)

def lookup(p, kind, n):
    bt, bc, bp, bb = bases(p)
    if kind == 0: return next((i for i in range(p.ntype) if p.pool[i] == n), -1)
    if kind == 1: return next((i for i in range(p.nattr) if p.pool[bt + i] == n), -1)
    if kind == 2: return next((i for i in range(p.nclass) if p.pool[bc + i] == n), -1)
    if kind == 3: return next((i for i in range(p.nperm) if p.pool[bp + i] == n), -1)
    if kind == 4: return next((i for i, x in enumerate(p.bools[:p.nbool]) if x[0] == n), -1)
    if kind == 5: return next((i for i, x in enumerate(p.ctxs[:p.nctx]) if x[0] == n), -1)
    return -1

def ctx_name(p, i):
    return p.ctxs[i][0] if i < p.nctx else 'u:object_r:unlabeled:s0'

def ctx_type(p, i):
    return p.ctxs[i][1] if i < p.nctx else 0

def class_name(p, i):
    return p.pool[bases(p)[1] + i] if i < p.nclass else 'unknown'

def ctx_of_type(p, t):
    for n, ty in p.ctxs[:p.nctx]:
        if ty == t: return n
    return None

def perms_to_str(p, mask, cap=256):
    """复刻 C 的 snprintf 截断规则: w >= cap-o 时 break 不追加。"""
    bp = bases(p)[2]
    s = ''
    for i in range(min(p.nperm, 64)):
        if not (mask & (1 << i)): continue
        n = p.pool[bp + i]
        seg = (' ' if s else '') + n
        if len(seg) >= cap - len(s):
            # C 的 snprintf 在 w >= cap-o 时已写入 cap-o-1 字节再 break
            s += seg[:cap - len(s) - 1]
            break
        s += seg
    return s

def class_permmask(p, cls, names):
    bp = bases(p)[2]
    m = 0
    if cls >= p.nclass: return 0
    for pid in p.classes[cls][1]:
        if pid < p.nperm and p.pool[bp + pid] in names: m |= 1 << pid
    return m

def path_prefix_len(pat):
    i = 0
    meta = set('.^$?*+|[({')
    while i < len(pat):
        if pat[i] == '\\': i += 2; continue
        if pat[i] in meta: break
        i += 1
    return i

def label_for_path(p, path):
    """官方策略无 mode=3 正则; 有则该行由 Rust 报 -2 回退 C, 裁判跳过等值断言。"""
    best, bestlen, found = 0, 0, False
    for pat, cx, mode in p.paths:
        l = len(pat)
        if mode == 3: return None            # 需 C 回退, 不做近似
        hit = (pat == path) if mode == 0 else \
              (path.startswith(pat) if mode == 1 else
               (len(path) >= l and path[len(path) - l:] == pat if mode == 2 else False))
        if hit and (not found or l >= bestlen): found, bestlen, best = True, l, cx
    return best if found else 0

def prop_entry(p, name):
    best, bestlen = None, 0
    for c in p.propcons:
        l = len(c['key'])
        if c['kind'] == 0:
            if c['key'] == name: return c
        elif c['kind'] == 2:
            if best is None: best, bestlen = c, 0
        elif name.startswith(c['key']) and l > bestlen:
            best, bestlen = c, l
    return best

def prop_context_for(p, name):
    e = prop_entry(p, name)
    return e['ctx'] if e else -1

def prop_check_type(p, name, v):
    e = prop_entry(p, name)
    if not e or e['ptype'] == 0: return 0
    t = e['ptype']
    if t == 5: return 0
    if t == 1:
        words = ['1','true','y','yes','on','0','false','n','no','off']
        return 0 if v.lower() in words else -22
    if t in (2,3,4): return None           # strtoll/strtod 分支, Rust 报 -2 回退 C
    if t == 6: return 0 if v in e['vals'] else -22
    return -22

def ks2_context_for(p, ns):
    return next((c['ctx'] for c in p.keystore2cons if c['ns'] == ns), -1)

def ks2_target(p, dom, uid, ns):
    if dom > 4: return (None, -22)
    if dom == 0:
        return (None, -13) if uid != ns else ('u:r:keystore:s0', 0)
    if dom in (2, 3): return (None, -22)
    cx = ks2_context_for(p, ns)
    if cx < 0: return (None, -2)
    return (ctx_name(p, cx), 0)

def attr_has(p, t, a):
    return t < p.ntype and a < p.nattr and a < len(p.attrmap[t]) and a in p.attrmap[t]

def match_type(p, spec, t):
    return attr_has(p, t, spec & ~UK_ATTR_BIT) if (spec & UK_ATTR_BIT) else spec == t

def nametrans_type(p, st, tt, cls, name):
    for t in p.nametrans:
        if t['match'] or t['cls'] != cls or t['name'] != name: continue
        if not match_type(p, t['src'], st) or not match_type(p, t['tgt'], tt): continue
        return t['otype']
    return -1

# ---------------- QCASE 逐行复算 ----------------
def verify_lines(p, out):
    """返回 (总行数, 跳过行数, 分歧列表)"""
    ok = skipped = 0
    bad = []
    for ln in out.split('\n'):
        if not ln.startswith('QCASE '): continue
        body = ln[6:]
        m = re.match(r'PERMS (\S+) "(.*)" "(.*)"$', body)
        if m:
            mask, c, rs = int(m.group(1), 16), m.group(2), m.group(3)
            exp = perms_to_str(p, mask)
            if c != exp or rs != exp: bad.append(ln)
            else: ok += 1
            continue
        m = re.match(r'KS2TARGET (\d+) (\d+) (\d+) (\S+) (-?\d+) (\S+) (-?\d+)$', body)
        if m:
            dom, uid, ns = int(m.group(1)), int(m.group(2)), int(m.group(3))
            c, ce, rs, re_ = m.group(4), int(m.group(5)), m.group(6), int(m.group(7))
            en, ee = ks2_target(p, dom, uid, ns)
            en = en or '-'
            if (c, ce, rs, re_) != (en, ee, en, ee): bad.append(ln)
            else: ok += 1
            continue
        f = body.split(' ')
        kind = f[0]
        if kind == 'LOOKUP':
            k, n, c, rs = int(f[1]), f[2], int(f[3]), int(f[4])
            exp = lookup(p, k, n)
        elif kind == 'CTXNAME':
            i, c, rs = int(f[1]), f[2], f[3]; exp = ctx_name(p, i)
        elif kind == 'CTXTYPE':
            i, c, rs = int(f[1]), int(f[2]), int(f[3]); exp = ctx_type(p, i)
        elif kind == 'CLASSNAME':
            i, c, rs = int(f[1]), f[2], f[3]; exp = class_name(p, i)
        elif kind == 'CTXOFTYPE':
            t, c, rs = int(f[1]), f[2], f[3]; exp = ctx_of_type(p, t) or '-'
        elif kind == 'PERMMASK':
            cl, n0, n1, c, rs = int(f[1]), f[2], f[3], int(f[4], 16), int(f[5], 16)
            exp = class_permmask(p, cl, [n0, n1])
        elif kind == 'LABEL':
            path, c, rs = f[1], int(f[2]), int(f[3])
            path = '' if path == '-' else path
            exp = label_for_path(p, path)
            if exp is None or rs == -2: skipped += 1; continue
        elif kind == 'PROPCTX':
            n, c, rs = f[1], int(f[2]), int(f[3]); exp = prop_context_for(p, n)
        elif kind == 'PROPCHECK':
            n, v, c, rs = f[1], f[2], int(f[3]), int(f[4])
            v = '' if v == '-' else v
            exp = prop_check_type(p, n, v)
            if exp is None or rs == -2: skipped += 1; continue
        elif kind == 'KS2':
            ns, c, rs = int(f[1]), int(f[2]), int(f[3]); exp = ks2_context_for(p, ns)
        elif kind == 'NAMETRANS':
            st, tt, cl, n, c, rs = int(f[1]), int(f[2]), int(f[3]), f[4], int(f[5]), int(f[6])
            exp = nametrans_type(p, st, tt, cl, n)
        else:
            bad.append('未知 QCASE: ' + ln); continue
        if (c, rs) != (exp, exp): bad.append(ln)
        else: ok += 1
    return ok, skipped, bad

def diff_line(out):
    m = re.search(r'^QUERY-DIFF .* cases=(\d+) mismatches=(\d+)', out, re.M)
    return (int(m.group(1)), int(m.group(2))) if m else (-1, -1)

print('查询类三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

FILES = [(R('build', 'policies', 'android%d.ukp' % a), '官方 android%d' % a)
         for a in range(26, 38)]
FILES += [(R('policies', 'android37_prop.ukp'), '扩展 property_contexts'),
          (R('policies', 'android37_full.ukp'), '扩展 prop+keystore2+filename')]
total = 0
for path, name in FILES:
    if not os.path.isfile(path):
        check(False, '缺策略 %s' % name); continue
    p = Policy(path)
    r = run([RS, '--ukp-rs-query-selftest', path])
    cases, mism = diff_line(r.stdout)
    ok, skipped, bad = verify_lines(p, r.stdout)
    good = (r.returncode == 0 and mism == 0 and cases == ok + skipped and
            cases > 100 and not bad)
    check(good, '%s: %d 个 QCASE 由 Python 裁判逐行复算一致 (跳过回退 %d, mism=%d)' %
          (name, cases, skipped, mism))
    if bad: print('   前 3 处分歧:', bad[:3])
    if good: total += cases
    # 防短路: 采样里必须同时出现命中与未命中
    vals = [int(l.split(' ')[-1]) for l in r.stdout.split('\n')
            if l.startswith('QCASE LOOKUP ')]
    check(-1 in vals and any(v >= 0 for v in vals),
          '%s: LOOKUP 采样覆盖命中/未命中 (防恒真短路)' % name)

# ---- 回退协议专项: 篡改出 mode=3 正则 / ptype 数值解析, 验证 -2 真的触发并回退 C ----
import struct, tempfile
CREF = R('build', 'ukernel-c-ref')
with tempfile.TemporaryDirectory() as td:
    src = open(R('policies', 'android37_prop.ukp'), 'rb').read()
    # 1) 第一条 filecon 的 mode 1 -> 3 (POSIX ERE 正则分支)
    d = bytearray(src)
    pat = Policy(R('policies', 'android37_prop.ukp')).paths[0][0]
    needle = struct.pack('<H', len(pat)) + pat.encode()
    i = d.find(needle) + 2 + len(pat) + 4
    assert d[i] == 1
    d[i] = 3
    f3 = os.path.join(td, 'mode3.ukp'); open(f3, 'wb').write(d)
    r = run([RS, '--ukp-rs-query-selftest', f3])
    cases, mism = diff_line(r.stdout)
    fb = [l for l in r.stdout.split('\n') if l.startswith('QCASE LABEL ') and l.endswith(' -2')]
    ok, skipped, bad = verify_lines(Policy(f3), r.stdout)
    check(r.returncode == 0 and mism == 0 and cases == ok + skipped and not bad and fb,
          'mode=3 正则: %d 个 LABEL 触发 Rust -2 回退, 三方仍 0 分歧' % len(fb))
    # 包装在业务路径上确实回退 C: 与纯 C 参照逐字一致
    if os.path.isfile(CREF):
        a = run([CREF, '--api', '37', '--policy', f3, 'examples/hello.ukl'])
        b = run([RS, '--api', '37', '--policy', f3, 'examples/hello.ukl'])
        check((a.returncode, a.stdout, a.stderr) == (b.returncode, b.stdout, b.stderr),
              'mode=3 正则: 业务示例经 Rust -2 回退后与纯 C 逐字一致')
    # 2) 某个 exact propertycon 的 ptype 0 -> 2 (int 数值解析分支)
    d = bytearray(src)
    key = 'ro.audio.status.enabled'
    needle = struct.pack('<H', len(key)) + key.encode()
    j = d.find(needle) + 2 + len(key) + 4 + 1     # kind 之后是 ptype
    assert d[j] == 0
    d[j] = 2
    f2 = os.path.join(td, 'ptype2.ukp'); open(f2, 'wb').write(d)
    r = run([RS, '--ukp-rs-query-selftest', f2])
    cases, mism = diff_line(r.stdout)
    fb = [l for l in r.stdout.split('\n') if l.startswith('QCASE PROPCHECK ') and l.endswith(' -2')]
    ok, skipped, bad = verify_lines(Policy(f2), r.stdout)
    check(r.returncode == 0 and mism == 0 and cases == ok + skipped and not bad and fb,
          'ptype=2 数值解析: %d 个 PROPCHECK 触发 Rust -2 回退, 三方仍 0 分歧' % len(fb))

# QEMU AArch64 目标实跑
if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
    f = R('build', 'policies', 'android37.ukp')
    q = run([QEMU, ARM, '--ukp-rs-query-selftest', f])
    cases, mism = diff_line(q.stdout)
    ok, skipped, bad = verify_lines(Policy(f), q.stdout)
    check(q.returncode == 0 and mism == 0 and cases == ok + skipped and not bad,
          'QEMU AArch64: %d 个 QCASE 三方一致 (mism=%d)' % (cases, mism))
    st = run([QEMU, ARM, '--selftest'])
    check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
          'QEMU AArch64 混合 CLI --selftest 全过')
else:
    print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 QCASE 逐行裁判, %d 处分歧 ----' % (total, len(F)))
sys.exit(1 if F else 0)
