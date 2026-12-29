#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_line_diff.py — 阶段 2 第四步: 行级前端三方对拍 (C/Rust/Python)。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 asm_line_c (内部用 *_c 工具, 独立于 Rust)
  - Rust:   rust/src/line.rs + uk_rs_asm_line FFI
  - Python: 本文件独立实现的行解析模型

样本覆盖注释剥离(引号保护)、标签与 4 字节对齐、.align/.space/.equ/
.str/.ascii/.quad/.word/.byte 伪指令、转义、固定缓冲截断、pass/pos 组合
与符号表。cases 文件交给 `build/ukernel-rs --arm64-rs-line-selftest`,
诊断输出 LINE-CASE / LINE-FIELDS / LINE-DIFF; 本工具用 Python 模型逐行
复算 Rust out 的每个字段, 并要求 C 侧等价判定 eq=1。

另验证业务路径不变: 3694 官方锚点、36 个 .s 镜像逐字节一致、QEMU 实跑。

用法: python3 tools/rust_line_diff.py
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

# ---------------- 独立 Python 行解析模型 ----------------
WS = ' \t\n\v\f\r'
def trim(s): return s.strip(WS)
def skipws(s): return s.lstrip(WS)
def is_space(c): return c in WS

def parse_num(s):
    neg = inner = False; i = 0
    if i < len(s) and s[i] in '-+': neg = s[i] == '-'; i += 1
    if i < len(s) and s[i] in '-+': inner = s[i] == '-'; i += 1
    if i + 1 < len(s) and s[i] == '0' and s[i+1] in 'xX': radix = 16; i += 2
    elif i < len(s) and s[i] == '0': radix = 8
    else: radix = 10
    ds = i
    while i < len(s):
        c = s[i]
        ok = c in '0123456789abcdefABCDEF' if radix == 16 else \
             c in '01234567' if radix == 8 else (c.isdigit() and c.isascii())
        if not ok: break
        i += 1
    if i == ds:
        if radix == 8 and s.startswith('0'): return 0
        return None
    if i != len(s): return None
    v = 0
    for c in s[ds:i]:
        v = v * radix + (int(c, 16) if radix == 16 else int(c))
        if v > M64: return None  # ERANGE 拒绝
    if inner: v = (-v) & M64
    return (-v) & M64 if neg else v

def parse_expr(s0, syms, pass_):
    s = s0[1:] if s0.startswith('#') else s0
    buf = skipws(s)[:159]
    while buf and is_space(buf[-1]): buf = buf[:-1]
    minus = None if buf.startswith('-') else buf.find('-', 1)
    if minus is not None and minus > 0:
        a = parse_expr(trim(buf[:minus]), syms, pass_)
        b = parse_expr(skipws(buf[minus+1:]), syms, pass_)
        return None if a is None or b is None else (a - b) & M64
    v = parse_num(buf)
    if v is not None: return v
    n = trim(buf)
    if n in syms: return syms[n]
    if pass_ == 1: return 0
    return None

def py_line(text, pos0, pass_, syms):
    """返回 dict: rc,err,pad,labels,consts,setconst,bytes,has_instr,mn,rest"""
    o = dict(rc=0, err='', pad=0, labels=[], consts=[], setconst=[],
             bytes=b'', has_instr=0, mn='', rest='')
    def bad(e): o['rc'] = -1; o['err'] = e; return o
    b = list(text); instr = False; cut = None
    for i, c in enumerate(b):
        if c == '"': instr = not instr
        if not instr and (c == ';' or (c == '/' and i+1 < len(b) and b[i+1] == '/')):
            cut = i; break
    s = trim(''.join(b[:cut] if cut is not None else b))
    if not s: return o
    p = s; pos = pos0
    while True:
        inq = False; colon = None
        for j, c in enumerate(p):
            if c == '"': inq = not inq
            elif c == ':' and not inq: colon = j; break
        if colon is None: break
        if colon >= 80: return bad('label too long')
        name = trim(p[:colon])
        if not name or ' ' in name or '\t' in name: break
        pad = (4 - pos % 4) % 4
        pos += pad
        if pad > 0: o['pad'] = pad
        if pass_ == 1:
            if name in syms: return bad("duplicate label '%s'" % name)
            o['labels'].append((name, pos))
        p = skipws(p[colon+1:])
        if not p: return o
    buf = p[:1023]
    sp = 0
    while sp < len(buf) and not is_space(buf[sp]): sp += 1
    mn = buf[:sp]; rest = skipws(buf[sp+1:]) if sp < len(buf) else ''
    if mn == '.align':
        v = parse_expr(rest, syms, pass_)
        if v is None: return bad('bad .align')
        a = v & 0xffffffff
        if a == 0 or (a & (a-1)): return bad('.align must be power of 2')
        o['pad'] += (a - pos % a) % a   # 与标签循环 pad 累计
        return o
    if mn == '.space':
        v = parse_expr(rest, syms, pass_)
        if v is None: return bad('bad .space')
        n = v & 0xffffffff
        if n > 2048: return bad('image too large')
        o['bytes'] = b'\x00' * n
        return o
    if mn == '.equ':
        q = 0
        while q < len(rest) and not is_space(rest[q]): q += 1
        if q >= 80 or q == 0: return bad('bad .equ')
        name = trim(rest[:q]); e = skipws(rest[q:])
        if pass_ == 1: o['consts'].append((name, 0))
        else:
            v = parse_expr(e, syms, pass_)
            if v is None: return bad("bad .equ expression '%s'" % e)
            o['setconst'].append((name, v))
        return o
    DATA = ('.str', '.ascii', '.quad', '.word', '.byte')
    if mn in DATA:
        q = 0
        while q < len(rest) and not is_space(rest[q]): q += 1
        if q >= 80 or q == 0: return bad('%s: need name' % mn)
        name = trim(rest[:q]); e = skipws(rest[q:])
        if pass_ == 1:
            if name in syms: return bad('duplicate symbol')
            o['labels'].append((name, pos))
        if mn in ('.str', '.ascii'):
            tmp = bytearray(); j = 0
            if not e.startswith('"'): return bad('%s: expected "string"' % mn)
            j = 1
            while j < len(e) and e[j] != '"' and len(tmp)+1 < 1024:
                ch = ord(e[j]); j += 1
                if ch == ord('\\') and j < len(e):
                    c2 = e[j]; j += 1
                    ch = {'n':10,'t':9,'r':13,'0':0}.get(c2, ord(c2))
                tmp.append(ch & 0xff)
            tmp.append(0)
            if pass_ == 1: o['consts'].append((name+'_len', len(tmp)-1))
            o['bytes'] = bytes(tmp)
            return o
        for t in e.split(','):
            t = t.strip(WS)
            if not t: continue
            v = parse_expr(t, syms, pass_)
            if v is None: return bad("%s: bad value '%s'" % (mn, t))
            if mn == '.quad': bs = bytes((v >> (8*i)) & 0xff for i in range(8))
            elif mn == '.word': bs = bytes((v >> (8*i)) & 0xff for i in range(4))
            else: bs = bytes([v & 0xff])
            o['bytes'] += bs
        return o
    o['has_instr'] = 1; o['mn'] = mn; o['rest'] = rest
    return o

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(text, pass_=2, pos=0, syms=None): out.append((pass_, pos, text, syms or {}))
    sym = {'foo':0x100, 'K':7, 'msg_len':4}
    lines = [
        '', '   ', '; comment only', '// comment only',
        '.word 1,2,3', '.byte 0xff, 0x10', '.quad 0x1122334455667788',
        '.word foo', '.word K+1', '.word 4-3', '.word missing',
        '.byte "x"', '.align 4', '.align 8', '.align 3', '.align 0',
        '.space 5', '.space 0', '.space foo', '.space bad',
        '.equ K 9', '.equ NEW 0x20', '.equ NEW foo', '.equ NEW missing',
        '.str msg "hello"', '.ascii txt "a\\nb\\tc\\r\\0z"',
        '.str msg "a\\qb"', '.str msg bad', '.str msg ""',
        '.str q "hi" ; tail', '.ascii s "//not comment"',
        'label:', 'L1: .word 1', 'a: b: .word 2',
        'x y: .word 1', ': .word 1', '.Lfoo: .align 8',
        'loop: add x0, x0, #1', '  movz x0, #0x2a // c',
        '.word 1 ; .byte 2', '"quoted; text"',
        'a'*90 + ': .word 1', '.word ' + '9'*200,
        '.str m "' + 'z'*1100 + '"',
        '.equ ' + 'n'*90 + ' 1',
    ]
    for p in (1,2):
        for t in lines:
            for pos in (0, 1, 5, 0x40):
                add(t, pass_=p, pos=pos, syms=sym)
    # 固定种子模糊行 (字符集不含 | 与换行)
    import random
    rng = random.Random(0xA64FEED)
    alpha = ' .;:"\\,#-+xw0123456789abcdefABCDEF_lstrqwordbyequalignspace'
    for p in (1,2):
        for _ in range(120):
            t = ''.join(rng.choice(alpha) for _ in range(rng.randint(1, 60)))
            add(t, pass_=p, pos=rng.choice((0,1,5,0x40)), syms=sym)
    return out

def write_cases(path, cases):
    with open(path,'w') as f:
        f.write('# pass|pos|hex(text)|name:isconst:val,...\n')
        for p,pos,t,sy in cases:
            sym = ','.join('%s:1:0x%x'%(n,v) for n,v in sy.items())
            f.write('%d|0x%x|%s|%s\n' % (p, pos, t.encode().hex(), sym))

def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    field_lines = {}
    # LINE-CASE 先于 LINE-FIELDS 打印, 先单独收集明细
    for ln in out.split('\n'):
        m = re.match(r'^LINE-FIELDS (\d+)(.*)$', ln)
        if m: field_lines[int(m.group(1))] = m.group(2).strip()
    for ln in out.split('\n'):
        m = re.match(r'^LINE-CASE (\d+) (-?\d+) (\S+) (\d+) (\d+) (\d+) (\d+) (\d+) (-?\d+) (\d+) (-?\d+) (\d+) (\d+) (\d+)$', ln)
        if not m: continue
        idx = int(m.group(1)); seen += 1
        if idx >= len(cases): bad.append('LINE-CASE 索引越界'); continue
        p,pos,t,sy = cases[idx]
        exp = py_line(t, pos, p, sy)
        rc = int(m.group(2)); err = m.group(3)
        pad,nl,nc,ns,nb,hi,rl,crc,cerrf,cl,eq = (int(m.group(i)) for i in range(4,15))
        want = (exp['rc'], exp['pad'], len(exp['labels']), len(exp['consts']),
                len(exp['setconst']), len(exp['bytes']), exp['has_instr'])
        got = (rc, pad, nl, nc, ns, nb, hi)
        if got != want: bad.append('LINE-CASE %d: 字段与模型不符 want=%s got=%s' % (idx,want,got))
        try: got_err = '-' if err == '-' else bytes.fromhex(err).decode('utf-8','replace')
        except ValueError: got_err = err
        if got_err != (exp['err'] or '-'):
            bad.append('LINE-CASE %d: err 不符 want=%r got=%r' % (idx,exp['err'],got_err))
        if eq != 1: bad.append('LINE-CASE %d: C/Rust 等价判定 eq=%d (文本=%r)' % (idx,eq,t[:60]))
        # 明细
        fl = field_lines.get(idx)
        if fl is None: bad.append('LINE-FIELDS %d 缺失' % idx)
        else:
            want_items = (['L:%s:0x%x'%(n,a) for n,a in exp['labels']] +
                          ['C:%s:0x%x'%(n,v) for n,v in exp['consts']] +
                          ['S:%s:0x%x'%(n,v) for n,v in exp['setconst']])
            body = fl
            bm = re.search(r' B:([0-9a-f]*)$', body)
            # 实际格式末尾还有 M:/R:/E:, 用分段解析
            parts = body.split()
            got_items = [x for x in parts if x.startswith(('L:','C:','S:'))]
            gb = ''; gm = '-'; gr = '-'; ge = '-'
            for x in parts:
                if x.startswith('B:'): gb = x[2:]
                elif x.startswith('M:'): gm = x[2:]
                elif x.startswith('R:'): gr = x[2:]
                elif x.startswith('E:'): ge = x[2:]
            if got_items != want_items: bad.append('LINE-FIELDS %d: 符号明细不符 want=%s got=%s' % (idx,want_items,got_items))
            if gb != exp['bytes'].hex(): bad.append('LINE-FIELDS %d: 字节明细不符 (文本=%r)' % (idx,t[:50]))
            def hd(x):
                try: return bytes.fromhex(x).decode('utf-8', 'replace')
                except ValueError: return x
            if hd(gm) != (exp['mn'] or '-') or hd(gr) != (exp['rest'] or '-'):
                bad.append('LINE-FIELDS %d: mn/rest 不符 want=%r/%r got=%r/%r' %
                           (idx, exp['mn'], exp['rest'], hd(gm), hd(gr)))
            if hd(ge) != (exp['err'] or '-'):
                bad.append('LINE-FIELDS %d: err 明细不符' % idx)
    m = re.search(r'^LINE-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 LINE-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('LINE-DIFF cases 数不符')
        if mism: bad.append('LINE-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 行级前端三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td,'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-line-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 LINE-CASE 由独立 Python 行解析模型逐行复算一致' % len(cases))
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
    check('uk_rs_asm_line' in nm.stdout, '混合 CLI 链接了 Rust 行级前端符号 uk_rs_asm_line')
    a = py_line('.str m "hi"',0,1,{}); b = py_line('.str m "hj"',0,1,{})
    check(a != b, 'Python 裁判对字符串篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td,'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-line-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 LINE-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:3])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个行级样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
