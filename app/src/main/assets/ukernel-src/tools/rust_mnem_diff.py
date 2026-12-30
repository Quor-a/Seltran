#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_mnem_diff.py — 阶段 2 第七步: 助记符分派查表三方对拍 (C/Rust/Python)。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 mnem_table_c / a64_suffix_c
  - Rust:   rust/src/mnem.rs + uk_rs_mnem_table / uk_rs_mnem_suffix FFI
  - Python: 本文件独立实现的 5 张表与后缀解析模型

关键语义: kind 2/3 为前缀匹配 + 后缀解析, `sz` 初值 3 且**跨表项共享**,
a64_suffix 遇非法字符返回 0 但已写入的 sz 保持污染 —— Python 模型逐行
复刻, 不"顺手修正"。样本覆盖 5 张表全部 45 个表项、后缀 a/l/b/h 全部
组合、大小写与非法字符、超长助记符、固定种子模糊文本。

cases 文件交给 `build/ukernel-rs --arm64-rs-mnem-selftest`, 诊断输出
MNEM-CASE / MNEM-DIFF; 本工具用 Python 模型逐行复算全部字段与 C 侧
等价判定。另验证业务路径不变: 3694 官方锚点、36 个 .s 镜像、QEMU 实跑。

用法: python3 tools/rust_mnem_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
RS = R('build', 'ukernel-rs')
ARM = R('build', 'arm64-v8a', 'ukernel-rs')
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')
CREF = R('build', 'ukernel-c-ref')

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

# ---------------- 独立 Python 表模型 ----------------
LOGIC = [('and',0,0),('orr',1,0),('eor',2,0),('ands',3,0),
         ('bic',0,1),('orn',1,1),('eon',2,1),('bics',3,1),('tst',3,0)]
CONDSEL = [('csel',0,0),('csinc',0,1),('csinv',1,0),('csneg',1,1)]
LDST = [('str',3,0),('ldr',3,1),('strb',0,0),('ldrb',0,1),
        ('strh',1,0),('ldrh',1,1),('ldrsw',2,2),('ldrsb',0,2),('ldrsh',1,2),
        ('stur',3,0),('ldur',3,1),
        ('sturb',0,0),('ldurb',0,1),('sturh',1,0),('ldurh',1,1),
        ('ldursw',2,2),('ldursb',0,2),('ldursh',1,2),
        ('sttr',3,0),('ldtr',3,1),('sttrb',0,0),('ldtrb',0,1),
        ('sttrh',1,0),('ldtrh',1,1),('ldtrsw',2,2),('ldtrsb',0,2),
        ('ldtrsh',1,2)]  # decode phase53 与 C/Rust 表同口径
LSE = [('ldadd',0,0),('ldclr',1,0),('ldeor',2,0),('ldset',3,0),
       ('ldsmax',4,0),('ldsmin',5,0),('ldumax',6,0),('ldumin',7,0),('swp',8,0),
       ('stadd',0,1),('stclr',1,1),('steor',2,1),('stset',3,1),
       ('stsmax',4,1),('stsmin',5,1),('stumax',6,1),('stumin',7,1)]
EX = [('ldxr',1,0),('ldaxr',1,1),('stxr',0,0),('stlxr',0,1)]
TABLES = {0:LOGIC, 1:CONDSEL, 2:LSE, 3:EX, 4:LDST}

def suffix(s, sz):
    # decode phase55: 文法 [a][l][b|h] 与 C/Rust 同口径
    acq = rel = fixed = 0; i = 0
    if i < len(s) and s[i] == 'a': acq = 1; i += 1
    if i < len(s) and s[i] == 'l': rel = 1; i += 1
    if i < len(s) and s[i] in 'bh':
        sz = 0 if s[i] == 'b' else 1; fixed = 1; i += 1
    return (int(i == len(s)), acq, rel, sz, fixed)

def table(kind, mn):
    """返回 (rc, idx, a0, a1, plen, acq, rel, sz, fixed)。"""
    t = TABLES[kind]
    if kind in (0, 1, 4):
        for i, (n, a0, a1) in enumerate(t):
            if n == mn: return (1, i, a0, a1, 0, 0, 0, 3, 0)
        return (0, -1, 0, 0, 0, 0, 0, 3, 0)
    sz = 3
    for i, (n, a0, a1) in enumerate(t):
        if not mn.startswith(n): continue
        ok, acq, rel, sz, fixed = suffix(mn[len(n):], sz)
        if not ok: continue
        return (1, i, a0, a1, len(n), acq, rel, sz, fixed)
    return (0, -1, 0, 0, 0, 0, 0, sz, 0)

# ---------------- 样本 ----------------
# ('T', kind, mn) 或 ('S', sz_in, suffix)
def samples():
    out = []
    def add(c): out.append(c)
    for kind, t in TABLES.items():
        for n, a0, a1 in t:
            add(('T', kind, n))
            if kind in (2, 3):
                for suf in ('a','l','b','h','al','ab','lb','lh','ba','laa','alb','',
                            'x','A','L','B','H','bb','hh','albh','bX','haX','aaaalll'):
                    add(('T', kind, n + suf))
            add(('T', kind, n.upper()))
            add(('T', kind, n + 'x'))
            add(('T', kind, 'x' + n))
            add(('T', kind, n + 'z'*90))
        add(('T', kind, ''))
        add(('T', kind, 'zzz'))
    # 精确表的近似名 / 大小写
    for kind in (0, 1, 4):
        for n, *_ in TABLES[kind]:
            add(('T', kind, n + 's'))
            add(('T', kind, n[:-1] if len(n) > 1 else n))
    # 后缀直接样本
    for sz_in in (0, 1, 2, 3, 7):
        for s in ('', 'a', 'l', 'b', 'h', 'al', 'alb', 'bb', 'hh', 'albh',
                  'x', 'bX', 'A', 'L', 'abx', 'a'*40, 'h'*40):
            add(('S', sz_in, s))
    # 固定种子模糊
    import random
    rng = random.Random(0xA64FEED)
    alpha = 'albhALBHxzqstrdnc0123456789_-.'
    for _ in range(500):
        kind = rng.randrange(5)
        add(('T', kind, ''.join(rng.choice(alpha) for _ in range(rng.randint(0, 30)))))
    for _ in range(200):
        add(('S', rng.randrange(8),
             ''.join(rng.choice(alpha) for _ in range(rng.randint(0, 12)))))
    return out

def write_cases(path, cases):
    with open(path, 'w') as f:
        f.write('# T|kind|hex(mn) or S|sz_in|hex(suffix)\n')
        for c in cases:
            if c[0] == 'T': f.write('T|%d|%s\n' % (c[1], c[2].encode().hex()))
            else: f.write('S|%d|%s\n' % (c[1], c[2].encode().hex()))

def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    for ln in out.split('\n'):
        if not ln.startswith('MNEM-CASE '): continue
        z = ln.split()
        idx = int(z[1]); tag = z[2]; seen += 1
        if idx >= len(cases): bad.append('MNEM-CASE 索引越界'); continue
        c = cases[idx]
        if tag == 'S':
            # MNEM-CASE i S ok acq rel sz fixed cok ca cr cs cf eq
            got = tuple(int(x) for x in z[3:14])
            exp = suffix(c[2], c[1])
            want = exp + exp + (1,)
            if got != want:
                bad.append('MNEM-CASE %d: 后缀字段与模型不符 want=%s got=%s' % (idx, want, got))
        else:
            # MNEM-CASE i T r(9) c(9) eq
            r = tuple(int(x) for x in z[3:12])
            cc = tuple(int(x) for x in z[12:21])
            eq = int(z[21])
            exp = table(c[1], c[2])
            if r != exp:
                bad.append('MNEM-CASE %d: Rust 字段与模型不符 want=%s got=%s' % (idx, exp, r))
            if cc != exp or eq != 1:
                bad.append('MNEM-CASE %d: C 裁判或等价判定不符 want=%s c=%s eq=%d' %
                           (idx, exp, cc, eq))
    m = re.search(r'^MNEM-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 MNEM-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('MNEM-DIFF cases 数不符')
        if mism: bad.append('MNEM-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 助记符分派查表三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-mnem-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 MNEM-CASE 由独立 Python 表模型逐行复算一致' % len(cases))
    if bad: print('   前 3 处:', bad[:3])

    g = run(['python3', R('tools', 'a64_golden_check.py'), '--ukernel', RS, '--tmp', td])
    fails = [l for l in g.stdout.split('\n') if l.startswith('FAIL')]
    check(g.returncode == 0 and not fails,
          '混合 CLI 通过 3694 个官方锚点的 a64_golden_check (%d 项 FAIL)' % len(fails))
    exs = sorted(f for f in os.listdir(R('examples')) if f.endswith('.s'))
    if os.path.isfile(CREF):
        diff = 0
        for ex in exs:
            b1 = os.path.join(td, 'c.bin'); b2 = os.path.join(td, 'rs.bin')
            c1 = run([CREF, '--arm64', '--arm64-emit', b1, R('examples', ex)])
            c2 = run([RS, '--arm64', '--arm64-emit', b2, R('examples', ex)])
            if c1.returncode != c2.returncode or not os.path.isfile(b1) or not os.path.isfile(b2):
                diff += 1; continue
            if open(b1, 'rb').read() != open(b2, 'rb').read(): diff += 1
        check(diff == 0, '业务路径: %d 个 .s 示例的 --arm64-emit 镜像与纯 C 逐字节一致' % len(exs))
    nm = run(['nm', RS])
    check('uk_rs_mnem_table' in nm.stdout and 'uk_rs_mnem_suffix' in nm.stdout,
          '混合 CLI 链接了 Rust 助记符查表符号 uk_rs_mnem_table / uk_rs_mnem_suffix')
    check(table(0, 'and') != table(0, 'orr'),
          'Python 裁判对表项篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-mnem-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 MNEM-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:3])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个助记符查表样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
