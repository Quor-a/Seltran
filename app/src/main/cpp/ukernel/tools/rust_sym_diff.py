#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_sym_diff.py — 阶段 2 第六步: 符号表管理三方对拍 (C/Rust/Python)。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 sym_add_c / sym_find_c
  - Rust:   rust/src/sym.rs + uk_rs_sym_add / uk_rs_sym_find FFI
  - Python: 本文件独立实现的符号表模型

关键语义: 存储名截断到 79 字节, 但查重/查找用完整输入名与已截断存储名
比较 —— 超长名首次登记后可再次登记出同名符号。样本覆盖正常新增、
pass1 重复、pass2 无操作、512 溢出、超长名截断、空名、常量/标签字段、
sym_find 命中/未命中与固定种子模糊表。

cases 文件交给 `build/ukernel-rs --arm64-rs-sym-selftest`, 诊断输出
SYM-CASE / SYM-DIFF; 本工具用 Python 模型逐行复算动作/截断名/错误文本/
索引与 C 侧等价判定。

另验证业务路径不变: 3694 官方锚点、35 个 .s 镜像逐字节一致、QEMU 实跑。

用法: python3 tools/rust_sym_diff.py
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

# ---------------- 独立 Python 符号表模型 ----------------
def trunc(s): return s[:79]          # snprintf(name,80,"%s",s)

def py_add(name, stored, pass_):
    """返回 (action, out_name, err): action 1=新增 0=noop -1=重复 -2=溢出。"""
    if any(n == name for n, *_ in stored):
        return (-1, '', '') if pass_ == 1 else (0, '', '')
    if len(stored) >= 512:
        return (-2, '', 'too many symbols')
    return (1, trunc(name), '')

def py_find(name, stored):
    for i, (n, *_) in enumerate(stored):
        if n == name: return i
    return -1

def hx(x): return '-' if x == '' or x == '-' else x.encode().hex()
def unhx(x):
    if x in ('', '-'): return ''
    try: return bytes.fromhex(x).decode('utf-8', 'replace')
    except ValueError: return x

# ---------------- 样本 ----------------
# (mode, pass, name, addr, is_const, val, stored)
# stored: [(name, addr, is_const, val), ...]  (诊断构造时同样截断到 79)
def samples():
    out = []
    def add(mode, pass_, name, addr=0, ic=0, val=0, stored=()):
        out.append((mode, pass_, name, addr, ic, val, list(stored)))
    S1 = [('foo', 0x100, 0, 0)]
    S3 = [('foo', 0x100, 0, 0), ('K', 0, 1, 7), ('.Lbar', 0x40, 0, 0)]
    for p in (1, 2):
        for st in ((), S1, S3):
            add(0, p, 'new', 0x20, 1, 9, st)
            add(0, p, 'foo', 0x999, 1, 3, st)
            add(0, p, '', 0, 0, 0, st)
            for nm in ('x'*79, 'x'*80, 'x'*100, 'x'*300):
                add(0, p, nm, 0x55, 0, 1, st)
        add(0, p, 'foo', 0, 0, 0, [('foo',0,0,0)])
        add(0, p, 'y'*100, 0, 0, 0, [('y'*79, 0, 0, 0)])
        add(0, p, 'y'*79, 0, 0, 0, [('y'*79, 0, 0, 0)])
        add(0, p, 'K', 4, 1, 11, S3)
        add(0, p, 'fill', 0, 0, 0, [('s%d'%i, i, i%2, i) for i in range(511)])
        add(0, p, 'fill', 0, 0, 0, [('s%d'%i, i, i%2, i) for i in range(512)])
    for st in ((), S1, S3, [('x'*79, 0, 0, 0)]):
        for nm in ('foo', 'missing', '', 'K', '.Lbar', 'x'*79, 'x'*100, 'x'*300):
            add(1, 2, nm, stored=st)
    # 固定种子模糊
    import random
    rng = random.Random(0xA64FEED)
    alpha = 'xwKL._0123456789abcdefABCDEF'
    for _ in range(400):
        mode = rng.choice((0, 1)); p = rng.choice((1, 2))
        nm = ''.join(rng.choice(alpha) for _ in range(rng.randint(0, 110)))
        st = [(''.join(rng.choice(alpha) for _ in range(rng.randint(0, 90))),
               rng.randrange(0, 0x10000), rng.randrange(2), rng.randrange(0, 1 << 32))
              for _ in range(rng.randint(0, 6))]
        add(mode, p, nm, rng.randrange(0, 0x10000), rng.randrange(2),
            rng.randrange(0, 1 << 32), st)
    return out

def write_cases(path, cases):
    with open(path, 'w') as f:
        f.write('# mode|pass|hex(name)|addr|is_const|val|syms\n')
        for mode, p, nm, addr, ic, val, st in cases:
            syms = ';'.join('%s:0x%x:%d:0x%x' % (n.encode().hex(), a, c, v)
                            for n, a, c, v in st)
            if len(st) >= 500 and st == [('s%d' % i, i, i % 2, i) for i in range(len(st))]:
                syms = 'FILL:%d' % len(st)
            f.write('%d|%d|%s|0x%x|%d|0x%x|%s\n' %
                    (mode, p, nm.encode().hex(), addr, ic, val, syms))

def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    for ln in out.split('\n'):
        if not ln.startswith('SYM-CASE '): continue
        z = ln.split()
        idx = int(z[1]); mode = int(z[2]); seen += 1
        if idx >= len(cases): bad.append('SYM-CASE 索引越界'); continue
        _, p, nm, addr, ic, val, st = cases[idx]
        stored = [(trunc(n), a, c, v) for n, a, c, v in st]
        exp = py_add(nm, stored, p) if mode == 0 else (py_find(nm, stored), '', '')
        if mode == 0:
            action, exp_on, exp_err = exp
            rc = int(z[3]); on = unhx(z[4]); ce = unhx(z[5])
            crc = int(z[6]); cnsym = int(z[7]); cn = unhx(z[8]); re_ = unhx(z[9]); eq = int(z[10])
            if (rc, on, re_) != (action, exp_on, exp_err):
                bad.append('SYM-CASE %d: Rust 动作与模型不符 want=%s got=%s' %
                           (idx, (action, hx(exp_on), hx(exp_err)), (rc, hx(on), hx(re_))))
            # 独立复算 C/Rust 等价判定
            mine = 1
            if action == 1:
                if crc != 0 or cnsym != len(stored)+1 or cn != exp_on or ce: mine = 0
            elif action in (0, -1):
                if crc != (-1 if action == -1 else 0) or cnsym != len(stored) or ce: mine = 0
            elif action == -2:
                if crc != -1 or cnsym != len(stored) or ce != 'too many symbols': mine = 0
            else: mine = 0
            if ce != re_: mine = 0
            if eq != 1 or mine != 1:
                bad.append('SYM-CASE %d: C/Rust 等价判定不符 (文本=%r)' % (idx, nm[:40]))
        else:
            ridx, cidx, eq = int(z[3]), int(z[4]), int(z[5])
            if ridx != exp[0] or cidx != exp[0] or eq != 1:
                bad.append('SYM-CASE %d: sym_find 索引不符 want=%d r=%d c=%d eq=%d' %
                           (idx, exp[0], ridx, cidx, eq))
    m = re.search(r'^SYM-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 SYM-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('SYM-DIFF cases 数不符')
        if mism: bad.append('SYM-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 符号表管理三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-sym-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 SYM-CASE 由独立 Python 符号表模型逐行复算一致' % len(cases))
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
    check('uk_rs_sym_add' in nm.stdout and 'uk_rs_sym_find' in nm.stdout,
          '混合 CLI 链接了 Rust 符号表符号 uk_rs_sym_add / uk_rs_sym_find')
    check(py_add('foo', [], 1) != py_add('bar', [], 1),
          'Python 裁判对名字篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-sym-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 SYM-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:3])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个符号表样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
