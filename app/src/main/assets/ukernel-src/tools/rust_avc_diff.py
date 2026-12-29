#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_avc_diff.py — 阶段 1 第二步: AVC 决策三方对拍 (C / Rust / Python)。

三份无共享代码的 AVC 实现:
  - C:      src/ukernel.c 的 uk_avc_raw_c (uk_avc_raw 在 -DUK_WITH_RUST_UKP 下
            转发给 Rust 的 Policy 实例, 诊断分支直接调 _c 版作对照)
  - Rust:   rust/src/ukp.rs 的 Policy::avc_raw, 经 opaque handle 的 uk_rs_avc
  - Python: 本文件按 UKP v1 结构独立实现的 avc_raw (读 tools/ukp_format.py)

对 12 个官方策略:
  1. build/ukernel-rs --ukp-rs-avc-selftest x.ukp 全量遍历
     (st x tt x cls x 单权限/全权限), C 与 Rust 的返回值 + allowed/dont/
     auditallow 四个输出逐位比对, 要求 mismatches=0
  2. 诊断输出的 64 个固定公式采样组合 (AVC-CASE 行), 由 Python 裁判逐行
     独立复算 decision/allowed/dont/aa 四项
  3. neverallow 静态校验: C 版 / Rust 版 / Python 版三方一致
  4. 防短路自检: 64 行里 decision 必须同时出现 0 与 1; 把 Python 决策
     全部取反必须产生分歧 (证明裁判不是恒真)

另在 QEMU 上对 AArch64 静态混合 CLI 跑一次 (stride 放大以控制仿真耗时)。

用法: python3 tools/rust_avc_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ukp_format import Policy, UK_NOCOND, UK_ATTR_BIT

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
RS = R('build', 'ukernel-rs')
ARM = R('build', 'arm64-v8a', 'ukernel-rs')
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

# ---------------- Python 独立裁判 ----------------
def attr_has(p, t, a):
    return t < p.ntype and a < p.nattr and a < 64 and a in p.attrmap[t]

def match_type(p, spec, t):
    return attr_has(p, t, spec & ~UK_ATTR_BIT) if (spec & UK_ATTR_BIT) else spec == t

def cond_eval(p, cid):
    if cid >= len(p.conds): return False
    for bid, ex, ng in p.conds[cid]:
        v = 1 if (bid < p.nbool and p.bools[bid][1]) else 0
        m = (v == (1 if ex else 0))
        if ng: m = not m
        if not m: return False
    return True

def avc_raw(p, st, tt, cls, req):
    ok = da = 0; aa = 0
    for q in p.rules:
        if q['cls'] != cls or q['kind'] > 3: continue
        if q['cond'] != UK_NOCOND and not cond_eval(p, q['cond']): continue
        if not match_type(p, q['src'], st) or not match_type(p, q['tgt'], tt): continue
        if q['kind'] in (1, 2): ok |= q['mask'] & req
        else: da |= q['mask'] & req
        if q['kind'] == 2 and (q['mask'] & req): aa = 1
    return (1 if (req & ~ok) == 0 else 0), ok, da, aa

def spec_intersects(p, x, y):
    if x == y: return True
    if not (x & UK_ATTR_BIT) and (y & UK_ATTR_BIT): return attr_has(p, x, y & ~UK_ATTR_BIT)
    if (x & UK_ATTR_BIT) and not (y & UK_ATTR_BIT): return attr_has(p, y, x & ~UK_ATTR_BIT)
    if (x & UK_ATTR_BIT) and (y & UK_ATTR_BIT):
        for t in range(p.ntype):
            if attr_has(p, t, x & ~UK_ATTR_BIT) and attr_has(p, t, y & ~UK_ATTR_BIT): return True
    return False

def check_neverallow(p):
    for i, n in enumerate(p.rules):
        if n['kind'] != 4 or n['cond'] != UK_NOCOND: continue
        for j, a in enumerate(p.rules):
            if a['kind'] != 1 or a['cls'] != n['cls'] or not (a['mask'] & n['mask']): continue
            if a['cond'] != UK_NOCOND: continue
            if not spec_intersects(p, n['src'], a['src']) or not spec_intersects(p, n['tgt'], a['tgt']): continue
            return 1, 'neverallow violated: rule %d vs %d (class %s)' % (
                j, i, p.pool[p.ntype + p.nattr + a['cls']])
    return 0, '-'

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def parse_selftest(out):
    d = {}
    m = re.search(r'^AVC-DIFF file=(\S+) ntype=(\d+) nclass=(\d+) nperm=(\d+) stride=(\d+) checked=(\d+) mismatches=(\d+)', out, re.M)
    if m:
        d.update(file=m.group(1), ntype=int(m.group(2)), nclass=int(m.group(3)),
                 nperm=int(m.group(4)), stride=int(m.group(5)),
                 checked=int(m.group(6)), mismatches=int(m.group(7)))
    m = re.search(r'^NEVERALLOW c=(\d+) rs=(\d+) cmsg=(.*?) rmsg=(.*)$', out, re.M)
    if m: d['neverallow'] = (int(m.group(1)), int(m.group(2)), m.group(3), m.group(4))
    cases = []
    for m in re.finditer(r'^AVC-CASE (\d+) (\d+) (\d+) (\d+) (0x[0-9a-f]+) (\d+) (0x[0-9a-f]+) (0x[0-9a-f]+) (\d+)', out, re.M):
        cases.append(dict(q=int(m.group(1)), st=int(m.group(2)), tt=int(m.group(3)),
                          cls=int(m.group(4)), req=int(m.group(5), 16), dec=int(m.group(6)),
                          allowed=int(m.group(7), 16), dont=int(m.group(8), 16), aa=int(m.group(9))))
    d['cases'] = cases
    d['mismatch_lines'] = re.findall(r'^MISMATCH.*$', out, re.M)
    return d

print('AVC 决策三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

total_checked = total_cases = 0
for api in range(26, 38):
    f = R('build', 'policies', 'android%d.ukp' % api)
    if not os.path.isfile(f):
        check(False, '缺策略 android%d.ukp' % api); continue
    p = Policy(f)
    r = run([RS, '--ukp-rs-avc-selftest', f, '1'])
    d = parse_selftest(r.stdout)
    good = (r.returncode == 0 and d.get('mismatches') == 0 and
            d.get('checked', 0) > 0 and not d['mismatch_lines'])
    check(good, 'android%d: C/Rust 全量 AVC 对拍 %s 组合, mismatches=%s' %
          (api, d.get('checked'), d.get('mismatches')))
    if not good: continue
    total_checked += d['checked']
    # Python 裁判逐行复算 64 个 CASE
    bad = []
    for c in d['cases']:
        exp = avc_raw(p, c['st'], c['tt'], c['cls'], c['req'])
        got = (c['dec'], c['allowed'], c['dont'], c['aa'])
        if exp != got: bad.append((c['q'], exp, got))
    check(len(d['cases']) == 64 and not bad,
          'android%d: Python 独立裁判复算 64 个 AVC-CASE 逐位一致' % api)
    if bad: print('   前 3 处:', bad[:3])
    total_cases += len(d['cases'])
    # 防短路: 决策必须覆盖 0/1 两种; 裁判取反必须产生分歧
    decs = {c['dec'] for c in d['cases']}
    check(decs == {0, 1}, 'android%d: 采样组合同时覆盖允许/拒绝 (防恒真短路)' % api)
    flipped = sum(1 for c in d['cases']
                  if (1 - c['dec'], c['allowed'], c['dont'], c['aa']) !=
                  avc_raw(p, c['st'], c['tt'], c['cls'], c['req']))
    check(flipped > 0, 'android%d: 裁判取反自检产生 %d 处分歧 (裁判有辨别力)' % (api, flipped))
    # neverallow 三方一致
    nc, nm = check_neverallow(p)
    ne = d.get('neverallow')
    ok_na = ne is not None and ne[0] == nc and ne[1] == nc
    if ok_na and nc == 1:
        ok_na = (ne[2] == nm and ne[3] == nm)
    check(ok_na, 'android%d: neverallow C/Rust/Python 三方一致 (c=%s rs=%s py=%d)' %
          (api, ne[0] if ne else '?', ne[1] if ne else '?', nc))

# Rust 混合 CLI 的 C 业务自检 (此时 uk_avc_raw 已转发给 Rust)
st = run([RS, '--selftest'])
check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
      'AVC 转发到 Rust 后 C 业务 --selftest 仍全过')

# QEMU AArch64 目标实跑
if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
    f = R('build', 'policies', 'android37.ukp')
    q = run([QEMU, ARM, '--ukp-rs-avc-selftest', f, '3'])
    d = parse_selftest(q.stdout)
    check(q.returncode == 0 and d.get('mismatches') == 0 and d.get('checked', 0) > 0,
          'QEMU AArch64: C/Rust AVC 对拍 %s 组合, mismatches=%s' %
          (d.get('checked'), d.get('mismatches')))
    check(len(d['cases']) == 64, 'QEMU AArch64: 输出 64 个 AVC-CASE 采样行')
else:
    print('SKIP AArch64 混合 CLI / QEMU 缺失: 跳过目标 ABI AVC 实跑')

print('---- 累计 %d 组 C/Rust 对拍 + %d 个 Python 裁判 CASE, %d 处分歧 ----' %
      (total_checked, total_cases, len(F)))
sys.exit(1 if F else 0)
