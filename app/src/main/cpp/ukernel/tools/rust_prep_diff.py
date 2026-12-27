#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_prep_diff.py — 阶段 2 第五步: 操作数切分三方对拍 (C/Rust/Python)。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 prep_ops_c
  - Rust:   rust/src/prep.rs + uk_rs_asm_prep FFI
  - Python: 本文件独立实现的 strtok 切分模型

样本覆盖 []!=、前/后索引、连续逗号、空白、12 token 上限、寄存器/
立即数/lane 语法与固定种子模糊文本。cases 文件交给
`build/ukernel-rs --arm64-rs-prep-selftest`, 诊断输出 PREP-CASE /
PREP-TOKS / PREP-DIFF; 本工具用 Python 模型逐行复算 n/pre/post/tok 列表,
并要求 C/Rust 等价判定为 1。

另验证业务路径不变: 3694 官方锚点、35 个 .s 镜像逐字节一致、QEMU 实跑。

用法: python3 tools/rust_prep_diff.py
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

WS = ' \t\n\v\f\r'
def trim(s): return s.strip(WS)
def skipws(s): return s.lstrip(WS)

def py_prep(rest):
    """对齐 C 的 prep_ops: strchr(']')/strchr('!'), []!= -> 空格, strtok(',')。"""
    post = 0; pre = 0
    j = rest.find(']')
    if j >= 0 and skipws(rest[j+1:]).startswith(','): post = 1
    if '!' in rest: pre = 1
    b = ''.join(' ' if c in '[]!=' else c for c in rest)
    # strtok(b, ","): 跳过前导 ',', 上限 12
    toks = []
    i = 0
    while i < len(b) and len(toks) < 12:
        while i < len(b) and b[i] == ',': i += 1
        if i >= len(b): break
        st = i
        while i < len(b) and b[i] != ',': i += 1
        toks.append(trim(b[st:i]))
        i += 1
    return len(toks), pre, post, toks

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(t): out.append(t)
    lines = [
        '', ' ', 'x0', 'x0, x1', 'x0, [x1]', 'x0, [x1, #8]',
        '[x0, #4]!', '[x0, #4], x2', 'x0, [x1], #8', 'x0, [x1], x2',
        'x0, [x1]! , x2', 'a,,b,,,c,', ',', ',,,', 'a,', ',a',
        '  x0 ,  x1  , #0x2a  ', 'v0.16b, v1.16b, v2.16b',
        'v0.d[1], x3', '{v0.b, v1.b}[3], [x0]', 'p0, p1, z0.d',
        'ldr =label', 'x0 = 0x2a', 'a,b,c,d,e,f,g,h,i,j,k,l',
        'a,b,c,d,e,f,g,h,i,j,k,l,m,n,o', '#'*300,
        'x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12',
        '] , x1', '[x0] , ', '!!![x0]', '= = =',
        'x0\t,\tx1\n,\r#3', '"quoted, comma", x1',
        '1+2, 3-4, 0x1f', 'loop, .Lfoo, _start',
    ]
    for t in lines: add(t)
    import random
    rng = random.Random(0xA64FEED)
    alpha = ' ,[]!=#xwvpsd0123456789abcdefABCDEF_.\t+-'
    for _ in range(400):
        add(''.join(rng.choice(alpha) for _ in range(rng.randint(0, 70))))
    return out

def write_cases(path, cases):
    with open(path,'w') as f:
        f.write('# hex(rest)\n')
        for t in cases: f.write(t.encode().hex() + '\n')

def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    toks_lines = {}
    for ln in out.split('\n'):
        m = re.match(r'^PREP-TOKS (\d+) ?(.*)$', ln)
        if m: toks_lines[int(m.group(1))] = m.group(2).strip()
    for ln in out.split('\n'):
        m = re.match(r'^PREP-CASE (\d+) (\d+) (\d+) (\d+)$', ln)
        if not m: continue
        idx = int(m.group(1)); seen += 1
        if idx >= len(cases): bad.append('PREP-CASE 索引越界'); continue
        n, pre, post = int(m.group(2)), int(m.group(3)), int(m.group(4))
        exp = py_prep(cases[idx])
        if (n, pre, post) != exp[:3]:
            bad.append('PREP-CASE %d: n/pre/post 与模型不符 want=%s got=%s' %
                       (idx, exp[:3], (n,pre,post)))
        tl = toks_lines.get(idx)
        if tl is None: bad.append('PREP-TOKS %d 缺失' % idx)
        else:
            got = []
            for x in tl.split():
                try: got.append('' if x == '-' else bytes.fromhex(x).decode('utf-8','replace'))
                except ValueError: got.append(x)
            if got != exp[3]:
                bad.append('PREP-TOKS %d: tok 列表与模型不符 want=%s got=%s' % (idx, exp[3], got))
        em = re.search(r'^PREP-EQ %d (\d+) (\d+) (\d+) (\d+)$' % idx, out, re.M)
        if not em: bad.append('PREP-EQ %d 缺失' % idx)
        elif int(em.group(1)) != 1: bad.append('PREP-EQ %d: C/Rust 分歧' % idx)
        elif (int(em.group(2)),int(em.group(3)),int(em.group(4))) != (n,pre,post):
            bad.append('PREP-EQ %d: C 侧字段与 Rust 不符' % idx)
    m = re.search(r'^PREP-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 PREP-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('PREP-DIFF cases 数不符')
        if mism: bad.append('PREP-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 操作数切分三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td,'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-prep-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 PREP-CASE 由独立 Python 切分模型逐行复算一致' % len(cases))
    if bad: print('   前 3 处:', bad[:3])

    g = run(['python3', R('tools','a64_golden_check.py'), '--ukernel', RS, '--tmp', td])
    fails = [l for l in g.stdout.split('\n') if l.startswith('FAIL')]
    check(g.returncode == 0 and not fails,
          '混合 CLI 通过 3694 个官方锚点的 a64_golden_check (%d 项 FAIL)' % len(fails))
    exs = sorted(f for f in os.listdir(R('examples')) if f.endswith('.s'))
    if os.path.isfile(CREF):
        diff = 0
        for ex in exs:
            b1 = os.path.join(td,'c.bin'); b2 = os.path.join(td,'rs.bin')
            c1 = run([CREF,'--arm64','--arm64-emit',b1,R('examples',ex)])
            c2 = run([RS,'--arm64','--arm64-emit',b2,R('examples',ex)])
            if c1.returncode != c2.returncode or not os.path.isfile(b1) or not os.path.isfile(b2):
                diff += 1; continue
            if open(b1,'rb').read() != open(b2,'rb').read(): diff += 1
        check(diff == 0, '业务路径: %d 个 .s 示例的 --arm64-emit 镜像与纯 C 逐字节一致' % len(exs))
    nm = run(['nm', RS])
    check('uk_rs_asm_prep' in nm.stdout, '混合 CLI 链接了 Rust 操作数切分符号 uk_rs_asm_prep')
    check(py_prep('x0, x1') != py_prep('x0, x2'),
          'Python 裁判对操作数篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td,'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-prep-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 PREP-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:3])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个操作数样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
