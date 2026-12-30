#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_parse_diff.py — 阶段 2 第三步: 汇编前端解析三方对拍 (C/Rust/Python)。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 parse_*_c / cond_code_c / rel_off_c
  - Rust:   rust/src/parse.rs + uk_rs_asm_parse FFI
  - Python: 本文件独立实现的词法/数值解析模型

样本由本工具生成 (7 个 kind x 合法/非法/边界 + 符号表 + pass/pos 组合),
写成 cases 文件交给 `build/ukernel-rs --arm64-rs-parse-selftest`,
诊断逐行输出 PARSE-CASE / PARSE-ERR / PARSE-DIFF; 本工具用 Python 模型
逐行复算 C 与 Rust 两份 (rc / 4 个输出 / err 文本), 要求完全相等。

另验证业务路径不变: 3694 个官方锚点、36 个 .s 镜像逐字节一致、
QEMU AArch64 实跑同组样本。

用法: python3 tools/rust_parse_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
RS = R('build', 'ukernel-rs')
ARM = R('build', 'arm64-v8a', 'ukernel-rs')
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')
CREF = R('build', 'ukernel-c-ref')
M64 = (1 << 64) - 1

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

# ---------------- Python 独立解析模型 ----------------
def is_space(c): return c in ' \t\n\v\f\r'

def trim(s):
    a, z = 0, len(s)
    while a < z and is_space(s[a]): a += 1
    while z > a and is_space(s[z-1]): z -= 1
    return s[a:z]

def skipws(s):
    a = 0
    while a < len(s) and is_space(s[a]): a += 1
    return s[a:]

def parse_num(s):
    """对齐 C 的 strtoull(s,&end,0) + 前置负号处理。"""
    neg = False; inner_neg = False; i = 0
    if i < len(s) and s[i] in '-+': neg = s[i] == '-'; i += 1
    if i < len(s) and s[i] in '-+': inner_neg = s[i] == '-'; i += 1  # strtoull 内层符号
    st = i
    if i + 1 < len(s) and s[i] == '0' and s[i+1] in 'xX': radix = 16; i += 2
    elif i + 1 < len(s) and s[i] == '0' and s[i+1] in 'bB': radix = 2; i += 2  # decode phase99
    elif i < len(s) and s[i] == '0': radix = 8
    else: radix = 10
    ds = i
    while i < len(s):
        c = s[i]
        ok = (c in '0123456789abcdefABCDEF') if radix == 16 else \
             (c in '01') if radix == 2 else (c in '01234567') if radix == 8 else c.isdigit() and c.isascii()
        if not ok: break
        i += 1
    if i == ds:
        if radix == 8 and st < len(s) and s[st] == '0': return 0
        return None
    if i != len(s): return None
    v = 0
    for c in s[ds:i]:
        d = int(c, 16) if radix == 16 else int(c)
        v = v * radix + d
        if v > M64: return None  # 第二阶段: ERANGE 拒绝
    if inner_neg: v = (-v) & M64
    return (-v) & M64 if neg else v

def parse_reg(s):
    p = trim(s[:31])          # snprintf(b,32,"%s",s) 截断
    if not p: return None
    if p[0] in 'xw':
        is64 = 1 if p[0] == 'x' else 0
        q = p[1:]
        if q == 'zr': return (31, 0, is64)
        if q == 'r': return (30, 0, is64)
        if not q or not q.isascii() or not q.isdigit(): return None
        v = min(int(q), 31)
        return (v, 0, is64) if v <= 30 else None
    if p == 'sp': return (31, 1, 1)
    if p == 'lr': return (30, 0, 1)
    return None

def parse_shift(s):
    p = trim(s[:63])          # snprintf(b,64,"%s",s) 截断
    t = {'lsl':0,'lsr':1,'asr':2,'ror':3}.get(p[:3])
    if t is None: return None
    q = skipws(p[3:])
    if not q.startswith('#'): return None
    v = parse_num(q[1:])
    return None if v is None else (t, v & 0xffffffff)

def parse_extend(s):
    p = trim(s[:63])          # snprintf(b,64,"%s",s) 截断
    nm = ['uxtb','uxth','uxtw','uxtx','sxtb','sxth','sxtw','sxtx']
    for i, n in enumerate(nm):
        if p.startswith(n):
            q = skipws(p[4:])
            amt = 0
            if q.startswith('#'):
                v = parse_num(q[1:])
                if v is None: return None
                amt = v & 0xffffffff
            return (i, amt)
    return None

def cond_code(s):
    n = ['eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al','nv']
    if s in n: return n.index(s)
    if s == 'hs': return 2
    if s == 'lo': return 3
    return -1

def parse_expr(s0, syms, pass_):
    """syms: dict name -> val (已按 is_const?val:addr 合成)。"""
    s = s0[1:] if s0.startswith('#') else s0
    buf = skipws(s)[:159]
    while buf and is_space(buf[-1]): buf = buf[:-1]
    minus = None if buf.startswith('-') else buf.find('-', 1)
    if minus is not None and minus > 0:
        rhs = skipws(buf[minus+1:]); lhs = trim(buf[:minus])
        a = parse_expr(lhs, syms, pass_)
        b = parse_expr(rhs, syms, pass_)
        if a is None or b is None: return None
        return (a - b) & M64
    v = parse_num(buf)
    if v is not None: return v
    # decode phase66: 字符字面量 / "." (合成符号注入)
    if len(buf) >= 3 and buf[0] == "'" and buf[-1] == "'":
        inner = buf[1:-1]
        if len(inner) == 1:
            return ord(inner)
        if len(inner) == 2 and inner[0] == '\\':
            return {'n':10,'r':13,'t':9,'b':8,'f':12}.get(
                inner[1], ord(inner[1]))
        return None
    name = trim(buf)
    if name in syms: return syms[name]
    if pass_ == 1: return 0
    return None

def rel_off(t, syms, pass_, pos):
    v = parse_expr(t, syms, pass_)
    if v is None: return (-1, 0, "unknown label '%s'" % t)
    off = ((v - pos) & M64)
    if off >> 63: off -= (1 << 64)
    return (0, off, '')

def model(kind, text, syms, pass_, pos):
    """返回 (rc, [4 个 u64 输出], err) — 与诊断 PARSE-CASE 行字段对应。"""
    o = [0,0,0,0]
    if kind == 0:
        v = parse_num(text)
        return (1 if v is not None else 0, [v or 0,0,0,0], '')
    if kind == 1:
        r = parse_reg(text)
        return (1 if r else 0, [r[0],r[1],r[2],0] if r else o, '')
    if kind == 2:
        r = parse_shift(text)
        return (1 if r else 0, [r[0],r[1],0,0] if r else o, '')
    if kind == 3:
        r = parse_extend(text)
        return (1 if r else 0, [r[0],r[1],0,0] if r else o, '')
    if kind == 4:
        return (cond_code(text), o, '')
    if kind == 5:
        v = parse_expr(text, syms, pass_)
        return (1 if v is not None else 0, [v or 0,0,0,0], '')
    if kind == 6:
        rc, off, err = rel_off(text, syms, pass_, pos)
        return (rc, [off & M64,0,0,0], err)
    return (-99, o, '')

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(kind, text, pass_=2, pos=0, syms=None):
        out.append((kind, pass_, pos, text, syms or {}))
    nums = ['0','1','42','0x2a','0XFF','010','-3','+7','2147483648','0xffffffffffffffff',
            '18446744073709551616','12x','0x','','  ','-','--1','0b101',' 0x10 ',
            '0x7fffffff','0007','09','0xabcdefABCDEF','-0x10']
    for t in nums: add(0, t)
    regs = ['x0','x30','xzr','wzr','w0','w30','sp','lr','xr','wr','x31','w31','x3 ','  x4',
            'x','r5','X0','x03','x999999999999999999999999','x3a','']
    for t in regs: add(1, t)
    shifts = ['lsl #0','lsr #63','asr #31','ror #3','lsl #64','lsl 3','lsl #','lsr #abc',
              'LSL #1','  lsl   #7','ror #0x10','asr #-1','', 'lslx #2']
    for t in shifts: add(2, t)
    exts = ['uxtb','uxth','uxtw','uxtx','sxtb','sxth','sxtw','sxtx','uxtw #3','sxtx #4',
            'uxtw #0x10','uxtw foo','lsl #1','', ' uxtb  #2 ','uxtx #-1']
    for t in exts: add(3, t)
    conds = ['eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al','nv',
             'hs','lo','zz','', 'EQ','eq ']
    for t in conds: add(4, t)
    symtab = {'foo':0x100,'bar':0x40,'loop':0x2000,'K':7,'zero':0,
              '.':0x40}  # phase66 合成符号
    exprs = ['#42','0x2a','foo','bar','loop','K','10-3','loop-4','foo-bar','#foo',
             'missing','missing-1','-1','7 - 2','0x100','# 0x2a ','loop-K',
             'foo-bar-K',' '+('x'*200),'0x10-0x4','#-3','-7-2',
             "'a'", r"'\n'", "','", '.', '.-.']  # phase66
    for p in (1,2):
        for t in exprs: add(5, t, pass_=p, syms=symtab)
    for p in (1,2):
        for t in ['foo','loop','0x100','loop-4','missing','#42','foo-bar']:
            for pos in (0, 0x40, 0x2000, 0x100000):
                add(6, t, pass_=p, pos=pos, syms=symtab)
    # 固定缓冲截断边界 (snprintf b[32] / b[64] / buf[160])
    for t in ['x1'+' '*40+'z'*20, 'x'*100+'1', ' sp '+' '*60+'x']:
        add(1, t)
    for t in ['lsl #3'+' '*70+'x', 'lsl #'+'9'*100, 'asr #'+'3'*70]:
        add(2, t)
    for t in ['uxtw #2'+' '*70+'x', 'sxtx '+' '*60+'#4', 'uxtb'+' '*63+'#1']:
        add(3, t)
    for p in (1,2):
        add(5, 'foo'+' '*160+'x', pass_=p, syms=symtab)
        add(5, 'loop-'+' '*160+'4', pass_=p, syms=symtab)
    # 固定种子确定性模糊样本 (字符集不含 | 与换行, 格式安全)
    import random
    rng = random.Random(0xA64FEED)
    alpha = ' #-+xw0123456789abcdefABCDEF,lrsptqz[]!'
    for kind in range(7):
        for _ in range(30):
            t = ''.join(rng.choice(alpha) for _ in range(rng.randint(1, 40)))
            add(kind, t, pass_=rng.choice((1,2)),
                pos=rng.choice((0,0x40,0x2000,0x100000)), syms=symtab)
    return out

def write_cases(path, cases):
    with open(path,'w') as f:
        f.write('# kind|pass|pos|text|name:val,...\n')
        for k,p,pos,t,sy in cases:
            sym = ','.join('%s:0x%x'%(n,v) for n,v in sy.items())
            assert '|' not in t
            f.write('%d|%d|0x%x|%s|%s\n' % (k,p,pos,t,sym))

def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad=[]; seen=0; nerr=0
    for ln in out.split('\n'):
        m = re.match(r'^PARSE-CASE (\d+) (\d+) (-?\d+) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) (-?\d+) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+)$', ln)
        if not m: continue
        idx = int(m.group(1)); kind = int(m.group(2))
        crc = int(m.group(3)); co = [int(m.group(i),16) for i in range(4,8)]
        rrc = int(m.group(8)); ro = [int(m.group(i),16) for i in range(9,13)]
        seen += 1
        if idx >= len(cases): bad.append('PARSE-CASE 索引越界'); continue
        k,p,pos,t,sy = cases[idx]
        exp_rc, exp_o, exp_err = model(k, t, sy, p, pos)
        if k != kind: bad.append('PARSE-CASE %d: kind 与样本不符' % idx)
        ec = re.search(r'^PARSE-ERRC %d "(.*)"$' % idx, out, re.M)
        er = re.search(r'^PARSE-ERRR %d "(.*)"$' % idx, out, re.M)
        ee = re.search(r'^PARSE-ERR %d "(.*)"$' % idx, out, re.M)
        if ec or er: bad.append('PARSE-CASE %d: C/Rust 错误文本分歧' % idx)
        got_err = ee.group(1) if ee else ''
        if crc != exp_rc or rrc != exp_rc: bad.append('PARSE-CASE %d: rc 与模型不符 (want %d c=%d r=%d)' % (idx,exp_rc,crc,rrc))
        if co != exp_o or ro != exp_o:
            bad.append('PARSE-CASE %d: 输出与模型不符 (want %s c=%s r=%s)' %
                       (idx,[hex(x) for x in exp_o],[hex(x) for x in co],[hex(x) for x in ro]))
        if got_err != exp_err: bad.append('PARSE-CASE %d: err 文本不符 want=%r got=%r' % (idx,exp_err,got_err))
        if exp_err: nerr += 1
    m = re.search(r'^PARSE-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 PARSE-DIFF 汇总行')
    else:
        nc, mism = int(m.group(1)), int(m.group(2))
        if nc != len(cases) or nc != seen: bad.append('PARSE-DIFF cases 数不符')
        if mism != 0: bad.append('PARSE-DIFF mismatches=%d' % mism)
    return nerr, bad

print('AArch64 前端解析三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-parse-selftest', cf])
    nerr, bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 PARSE-CASE 由独立 Python 解析模型逐行复算一致 (%d 个错误文本分支)' %
          (len(cases), nerr))
    if bad: print('   前 3 处:', bad[:3])

    # 业务路径不变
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
    check('uk_rs_asm_parse' in nm.stdout, '混合 CLI 链接了 Rust 前端解析符号 uk_rs_asm_parse')

    # 防短路自检
    a = model(0,'0x2a',{},2,0); b = model(0,'0x2b',{},2,0)
    check(a != b, 'Python 裁判对数值篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td,'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-parse-selftest', qc])
        nerr2, bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 PARSE-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:3])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个解析样本 (7 个 kind), %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
