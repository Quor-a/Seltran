#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix8_diff.py — 阶段 2 第十八步: SIMD/FP 前置组第八片三方对拍。

三份无共享实现:
  - C:      asm_intops_c / asm_ldst_replicate_c 真实发射
  - Rust:   rust/src/vparse8.rs 的 uk_rs_asm_vprefix8 (复用 enc kind 3/14/15
            与 enc2 kind 48/49/25, 并由 FFI 带走符号表供 parse_expr)
  - Python: 本文件从 C 源独立解析 bf/ext1/dp3/dp2/dp1/ldm 六张表 +
            决策/编码/parse_expr 模型

覆盖: 位域别名 (UBFX/UBFIZ/SBFX/SBFIZ/BFI/BFXIL/BFC)、扩展别名
(UXTB/UXTH/SXTB/SXTH/SXTW)、EXTR、DP3 (加宽/高半/MNEG)、DP2
(LSLV..RORV/CRC32*)、DP1 (RBIT..CLS)、ld1r..ld4r 广播形式。
输入 hex(mn)|hex(rest), 诊断 `--arm64-rs-vprefix8-selftest` 输出 VP8-CASE,
本工具逐行复算 rc/words/字节/错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix8_diff.py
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
M32 = 0xFFFFFFFF
U64 = (1 << 64) - 1
WS = ' \t\n\v\f\r'
# 诊断内固定注入的符号表 (与 src/uk_arm64_asm.c 的 VP8 dispatcher 一致)
SYMS = {"K%d" % i: v for i, v in enumerate([0, 1, 8, 16, 31, 32, 64, 255])}

def trim(b):
    a, z = 0, len(b)
    while a < z and b[a] in WS: a += 1
    while z > a and b[z-1] in WS: z -= 1
    return b[a:z]

def skipws(b):
    a = 0
    while a < len(b) and b[a] in WS: a += 1
    return b[a:]

def cbytes(s, n): return s[:n]

def parse_num(s):
    """对齐 C parse_num_c + strtoull(s,&end,0)。"""
    if not s: return None
    neg = False
    if s[0] in '+-':
        neg = s[0] == '-'; s = s[1:]
    if not s: return None
    inner_neg = False
    if s[0] in '+-':
        inner_neg = s[0] == '-'; s = s[1:]
    if len(s) >= 2 and s[0] == '0' and s[1] in 'xX': radix, st = 16, 2
    elif len(s) >= 2 and s[0] == '0' and s[1] in 'bB': radix, st = 2, 2  # decode phase99
    elif s[0] == '0': radix, st = 8, 0
    else: radix, st = 10, 0
    valid = '0123456789abcdefABCDEF' if radix == 16 else ('01' if radix == 2 else ('01234567' if radix == 8 else '0123456789'))
    i = st
    while i < len(s) and s[i] in valid: i += 1
    if i != len(s): return None
    if i == st: return 0 if radix == 8 and st == 0 else None
    v = 0
    for c in s[st:i]:
        v = v * radix + int(c, 16 if radix == 16 else radix)
        if v > U64: return None  # ERANGE 拒绝
    if inner_neg: v = (-v) & U64
    if neg: v = (-v) & U64
    return v

def parse_reg(s):
    """返回 (r, is_sp, is64), 对齐 C parse_reg (31 字节截断 + trim)。"""
    p = trim(cbytes(s, 31))
    if not p: return None
    if p[0] in 'xw':
        is64 = p[0] == 'x'; q = p[1:]
        if q == 'zr': return (31, 0, int(is64))
        if q == 'r': return (30, 0, int(is64))
        if not q or not q.isdigit() or int(q) > 30: return None
        return (int(q), 0, int(is64))
    if p == 'sp': return (31, 1, 1)
    if p == 'lr': return (30, 0, 1)
    return None

def sf_parse_reg(s):
    b = cbytes(s, 63); idx = -1
    if not b: return None
    if b[0] != 'v':
        if b[0] not in 'sdhwx': return None
        arr = b[0]
        if b[0] in 'wx' and b[1:] == 'zr': return (31, arr, idx)
        q = b[1:]
        if not q or not q.isdigit() or int(q) > 31: return None
        return (int(q), arr, idx)
    if '.' not in b: return None
    dot = b.index('.'); head = b[1:dot]
    if not head or not head.isdigit() or int(head) > 31: return None
    reg = int(head); tail = b[dot+1:]
    if '[' in tail:
        br = tail.index('[')
        if ']' not in tail[br:]: return None
        cl = br + tail[br:].index(']')
        ivs = tail[br+1:cl]
        if not ivs or not ivs.isdigit(): return None
        iv = int(ivs)
        if iv < 0 or iv > 15: return None
        idx = iv; tail = tail[:br]
    return (reg, tail[:7], idx)

def tok_list(lst, mx):
    """对齐 C strtok(list,","), 返回 (items, overflow); C 的 intops 丢弃 overflow。"""
    out = []; i = 0
    while i < len(lst) and len(out) < mx:
        while i < len(lst) and lst[i] == ',': i += 1
        if i >= len(lst): break
        st = i
        while i < len(lst) and lst[i] != ',': i += 1
        out.append(trim(lst[st:i]))
    j = i
    while j < len(lst) and lst[j] == ',': j += 1
    return out, j < len(lst)

def parse_expr(s0, syms, pass_=2):
    """对齐 C parse_expr_c / Rust parse::parse_expr。"""
    s = s0
    if s.startswith('#'): s = s[1:]
    buf = cbytes(skipws(s), 159)
    while buf and buf[-1] in WS: buf = buf[:-1]
    minus = None
    if buf and buf[0] != '-':
        k = buf.find('-', 1)
        if k >= 0: minus = k
    if minus is not None:
        a = parse_expr(trim(buf[:minus]), syms, pass_)
        b = parse_expr(skipws(buf[minus+1:]), syms, pass_)
        if a is None or b is None: return None
        return (a - b) & U64
    v = parse_num(buf)
    if v is not None: return v
    name = trim(buf)
    if name in syms: return syms[name]
    if pass_ == 1: return 0
    return None

# ---------------- 官方表 (从 C 源独立解析) ----------------
def load_tables():
    s = open(R('src','uk_arm64_asm.c'), encoding='utf-8').read()
    a = s.index('static int asm_intops_c('); e = s.index('\n}\n', a)
    blk = s[a:e]
    def tab(name, pat, fields):
        m = re.search(r'static const struct \{[^}]*\} ' + name + r'\[\] = \{(.*?)\};', blk, re.S)
        assert m, name
        return [{f: (v if f == 'n' else (int(v, 16) if v.startswith('0x') else int(v)))
                 for f, v in zip(fields, row)} for row in re.findall(pat, m.group(1))]
    bf = tab('bf', r'\{"([^"]+)",(\d+),(\d+)\}', ['n','opc','mode'])
    ext1 = tab('ext1', r'\{"([^"]+)",(\d+),(\d+)\}', ['n','opc','imms'])
    dp3 = tab('dp3', r'\{"([^"]+)",(0x[0-9A-Fa-f]+),(\d+)\}', ['n','op54','o0'])
    dp2 = tab('dp2', r'\{"([^"]+)",(\d+),(\d+)\}', ['n','opc','wide'])
    dp1 = tab('dp1', r'\{"([^"]+)",(\d+),(\d+)\}', ['n','opc','need64'])
    a = s.index('static int ldm_arrange('); b = s.index('};', a)
    ldm = [(n,int(q),int(sz)) for n,q,sz in re.findall(r'\{"([^"]+)",(\d+),(\d+)\}', s[a:b])]
    return bf, ext1, dp3, dp2, dp1, ldm
BF, EXT1, DP3, DP2, DP1, LDM = load_tables()

# ---------------- 编码公式 (与 enc.rs / enc2.rs 独立复刻) ----------------
def e_bitfield(a):
    sf,opc,rd,rn,immr,imms = a
    return ((sf<<31)|(opc<<29)|(0x26<<23)|(sf<<22)|(immr<<16)|(imms<<10)|(rn<<5)|rd) & M32
def e_dp2(a):
    sf,opcode,rm,rn,rd = a
    return ((sf<<31)|(0xd6<<21)|(rm<<16)|(opcode<<10)|(rn<<5)|rd) & M32
def e_dp3(a):
    sf,op54,o0,rm,ra,rn,rd = a
    return ((sf<<31)|(0x1b<<24)|(op54<<21)|(o0<<15)|(rm<<16)|(ra<<10)|(rn<<5)|rd) & M32
def e_dp1(a):
    sf,opcode,rn,rd = a
    return ((sf<<31)|(1<<30)|(0xD6<<21)|(opcode<<10)|(rn<<5)|rd) & M32
def e_extr(a):
    sf,rm,imms,rn,rd = a
    return ((sf<<31)|(0x27<<23)|(sf<<22)|(rm<<16)|(imms<<10)|(rn<<5)|rd) & M32
def e_ldst_lane(a):
    q,post,l,r,rm,opcode,ss,size,rn,rt = a
    return ((q<<30)|(0x0D<<24)|(post<<23)|(l<<22)|(r<<21)|(rm<<16)|
            (opcode<<13)|(ss<<12)|(size<<10)|(rn<<5)|rt) & M32

class Silent(Exception): pass
class Bad(Exception):
    def __init__(self, m): self.m = m

def decide(mn, rest, syms=SYMS, pass_=2):
    """返回 (rc, words, err); rc=-1 且 err='' 表示 C 的静默 return -1。"""
    try:
        mb = mn
        # ---- asm_ldst_replicate ----
        if len(mb) == 4 and mb[0] == 'l' and mb[1] == 'd' and mb[3] == 'r' and '1' <= mb[2] <= '4':
            selem = int(mb[2])
            work = cbytes(rest, 2047)
            lb = work.find('{'); rb = work.find('}')
            if lb < 0 or rb < 0 or rb < lb:
                raise Bad('%s: 需要 {向量寄存器列表}' % mn)
            p = skipws(work[rb+1:])
            if p and p[0] == '[' and len(p) > 1 and p[1].isdigit():
                raise Bad('%s: 广播形式不带 lane 索引' % mn)
            lst = cbytes(work[lb+1:rb], 255)
            items, overflow = tok_list(lst, 4)
            regs = []; arr = []
            for it in items:
                z = sf_parse_reg(it)
                if z is None or not it.startswith('v') or z[2] >= 0:
                    raise Bad("%s: bad vector register '%s'" % (mn, it))
                regs.append(z[0]); arr.append(z[1])
            if overflow: raise Bad('%s: 寄存器列表过长' % mn)
            if len(regs) != selem:
                raise Bad('%s: 需要恰好 %d 个连续向量寄存器' % (mn, selem))
            z = next((x for x in LDM if x[0] == arr[0]), None)
            if z is None: raise Bad("%s: 不支持的排列 '%s'" % (mn, arr[0]))
            q, size = z[1], z[2]
            for k in range(1, selem):
                if arr[k] != arr[0] or regs[k] != ((regs[0]+k) & 31):
                    raise Bad('%s: 寄存器列表必须连续且排列一致' % mn)
            rt = regs[0]
            r = (selem-1) & 1
            opcode = 6 | ((selem-1) >> 1)
            ebytes = 1 << size
            if p and p[0] == ',': p = skipws(p[1:])
            if not p or p[0] != '[': raise Bad('%s: 需要 [基址]' % mn)
            if ']' not in p: raise Bad("%s: 基址缺少 ']'" % mn)
            cl = p.index(']')
            base = trim(cbytes(p[1:cl], 31))
            z = parse_reg(base)
            if z is None: raise Bad("%s: bad base '%s'" % (mn, base))
            rn = z[0]
            rm, post = 0, 0
            p2 = skipws(p[cl+1:])
            if p2 and p2[0] == ',':
                imm = trim(p2[1:]); post = 1
                if imm and imm[0] == '#':
                    if parse_num(imm[1:]) != selem*ebytes:
                        raise Bad('%s: 立即数后索引应为 #%d (selem*ebytes, 官方 size 编码)'
                                  % (mn, selem*ebytes))
                    rm = 31
                else:
                    z = parse_reg(imm)
                    if z is None or z[0] == 31 or not z[2]:
                        raise Bad('%s: 后索引寄存器应为 x0..x30' % mn)
                    rm = z[0]
            return 0, [e_ldst_lane([q,post,1,r,rm,opcode,0,size,rn,rt])], ''

        # ---- asm_intops ----
        work = cbytes(rest, 2047)
        tok, _ = tok_list(work, 4)      # C 丢弃第 5 个及以后
        n = len(tok)
        if n >= 1 and tok[0].startswith('v') and '.' in tok[0]:
            return 1, [], ''
        def ireg(i):
            z = parse_reg(tok[i])
            if z is None: raise Bad("%s: bad register '%s'" % (mn, tok[i]))
            return z[0], z[2]
        def immat(i):
            v = parse_expr(tok[i], syms, pass_)
            if v is None: raise Bad("%s: bad immediate '%s'" % (mn, tok[i]))
            return v
        # 位域别名
        bf = next((x for x in BF if x['n'] == mn), None)
        if bf is not None or mn == 'bfc':
            isbfc = mn == 'bfc'
            need = 3 if isbfc else 4
            if n != need: raise Silent()
            rd, i0 = ireg(0)
            width = 64 if i0 else 32
            sf0 = i0
            rn = 31
            if not isbfc:
                r1, i1 = ireg(1); rn = r1
                if i1 != i0: raise Bad('%s: 源/目标寄存器宽度必须一致' % mn)
            lsb = immat(1 if isbfc else 2) & M32
            wid = immat(2 if isbfc else 3) & M32
            if wid == 0 or wid > width or (lsb + wid) & M32 > width:
                raise Bad('%s: lsb/width 越界 (width=%d)' % (mn, width))
            if isbfc or (bf and bf['mode'] == 1):
                immr, imms = ((width - lsb) & M32) & (width-1), wid-1
            else:
                immr, imms = lsb, lsb+wid-1
            opc = 1 if isbfc else bf['opc']
            return 0, [e_bitfield([sf0,opc,rd,rn,immr,imms])], ''
        # 扩展别名
        o = next((x for x in EXT1 if x['n'] == mn), None)
        if o is not None:
            if n != 2: raise Silent()
            r0, i0 = ireg(0); r1, _i1 = ireg(1)
            if o['opc'] == 0 and not i0: raise Bad('%s: 目标应为 xN' % mn)
            if o['opc'] == 2 and i0: raise Bad('%s: 目标应为 wN' % mn)
            return 0, [e_bitfield([i0,o['opc'],r0,r1,0,o['imms']])], ''
        # EXTR
        if mn == 'extr':
            if n != 4: raise Silent()
            reg = [0]*4; is64 = [0]*4
            for k in range(3): reg[k], is64[k] = ireg(k)
            if is64[1] != is64[0] or is64[2] != is64[0]:
                raise Bad('extr: 三个寄存器宽度必须一致')
            a = immat(3)
            width = 64 if is64[0] else 32
            if a >= width: raise Bad('extr: lsb 越界')
            return 0, [e_extr([is64[0],reg[2],a,reg[1],reg[0]])], ''
        # DP3
        o = next((x for x in DP3 if x['n'] == mn), None)
        if o is not None:
            mul = mn in ('smull','umull','smulh','umulh','mneg')
            need = 3 if mul else 4
            if n != need: raise Silent()
            reg = [0]*4; is64 = [0]*4
            for k in range(3): reg[k], is64[k] = ireg(k)
            rd, rn, rm = reg[0], reg[1], reg[2]
            ra = 31
            if not mul:
                ra, is64[3] = ireg(3)
            if o['op54'] in (0x1, 0x5):
                if not is64[0] or is64[1] or is64[2] or (n == 4 and not is64[3]):
                    raise Bad('%s: 加宽乘要求 wN,wM,xA,xD' % mn)
                return 0, [e_dp3([1,o['op54'],o['o0'],rm,ra,rn,rd])], ''
            if o['op54'] in (0x2, 0x6):
                if not is64[0] or not is64[1] or not is64[2]:
                    raise Bad('%s: 要求全部 xN' % mn)
                return 0, [e_dp3([1,o['op54'],0,rm,31,rn,rd])], ''
            if n != 3 or is64[1] != is64[0] or is64[2] != is64[0]:
                raise Bad('mneg: 三个寄存器宽度必须一致')
            return 0, [e_dp3([is64[0],0,1,rm,31,rn,rd])], ''
        # DP2
        o = next((x for x in DP2 if x['n'] == mn), None)
        if o is not None:
            if n != 3: raise Silent()
            reg = [0]*4; is64 = [0]*4
            for k in range(3): reg[k], is64[k] = ireg(k)
            rd, rn, rm = reg[0], reg[1], reg[2]
            crc = o['opc'] >= 16
            if crc:
                if is64[0] or is64[1] or is64[2] != o['wide']:
                    raise Bad('%s: CRC32 要求 wD,wN 与对应宽度的源寄存器' % mn)
                return 0, [e_dp2([o['wide'],o['opc'],rm,rn,rd])], ''
            if is64[1] != is64[0] or is64[2] != is64[0]:
                raise Bad('%s: 三个寄存器宽度必须一致' % mn)
            return 0, [e_dp2([is64[0],o['opc'],rm,rn,rd])], ''
        # DP1
        o = next((x for x in DP1 if x['n'] == mn), None)
        if o is not None:
            if n != 2: raise Silent()
            reg = [0]*4; is64 = [0]*4
            for k in range(2): reg[k], is64[k] = ireg(k)
            if o['need64'] and not is64[0]: raise Bad('%s: 要求 xN' % mn)
            if is64[1] != is64[0]: raise Bad('%s: 源/目标宽度不一致' % mn)
            opc = 3 if mn == 'rev' and is64[0] else o['opc']
            return 0, [e_dp1([is64[0],opc,reg[1],reg[0]])], ''
        return 1, [], ''
    except Silent:
        return -1, [], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    regs = ['x0','x1','x2','x3','x30','xzr','sp','lr','w0','w1','w2','w3','w30','wzr']
    ims = ['#0','#1','#4','#8','#16','#31','#32','#63','#64','#65','#0x8','#zz',
           'K0','K1','K2','K3','K4','K5','K6','K7','K7-K0','K6-K2','-1']
    # 位域别名 + bfc
    for o in BF:
        for d in ('x0','w0'):
            for src in ('x1','w1'):
                for i1 in ('#4','#31','#32','#0','K2','K4','K7-K0','#zz'):
                    add('%s %s, %s, %s, #8' % (o['n'], d, src, i1))
            add('%s %s, x1, #4' % (o['n'], d))         # 静默 n 不符
            add('%s %s, x1, #4, #8, #1' % (o['n'], d))  # 第 5 个 token 被丢弃
    for d in ('x0','w0'):
        for i1 in ims:
            add('bfc %s, %s, #8' % (d, i1))
        add('bfc %s, #4' % d)
        add('bfc %s, #4, #8, #1' % d)
    # 扩展别名
    for o in EXT1:
        for d in regs:
            for s in ('x1','w1','x2','wzr'):
                add('%s %s, %s' % (o['n'], d, s))
        add('%s x0' % o['n']); add('%s x0, x1, x2' % o['n'])
    # EXTR
    for d in ('x0','w0'):
        for i in ims:
            add('extr %s, %s, %s, %s' % (d, d, 'x2' if d[0]=='x' else 'w2', i))
    add('extr x0, w1, x2, #4'); add('extr x0, x1, w2, #4')
    add('extr x0, x1, x2'); add('extr x0, x1, x2, #4, #1')
    # DP3
    for o in DP3:
        mul = o['n'] in ('smull','umull','smulh','umulh','mneg')
        for combo in [('x0','w1','w2','x3'),('x0','x1','x2','x3'),
                      ('w0','w1','w2','w3'),('x0','w1','x2','x3'),
                      ('x0','x1','w2','x3'),('x0','w1','w2','w3')]:
            ops = combo[:3] if mul else combo
            add('%s %s' % (o['n'], ', '.join(ops)))
        add('%s x0, x1, x2' % o['n'])
        add('%s x0, x1, x2, x3, x4' % o['n'])
    # DP2
    for o in DP2:
        for combo in [('w0','w1','w2'),('x0','x1','x2'),('w0','w1','x2'),
                      ('x0','x1','w2'),('w0','x1','w2')]:
            add('%s %s' % (o['n'], ', '.join(combo)))
        add('%s w0, w1' % o['n']); add('%s w0, w1, w2, w3' % o['n'])
    # DP1
    for o in DP1:
        for d in ('x0','w0','x30','wzr'):
            for s in ('x1','w1','xzr','sp','zz','v0.8b'):
                add('%s %s, %s' % (o['n'], d, s))
        add('%s x0' % o['n']); add('%s x0, x1, x2' % o['n'])
    # ld1r..ld4r
    for k in range(1,5):
        mn = 'ld%dr' % k
        for arr, q, size in LDM:
            ebytes = 1 << size
            regs_k = [(j+2) & 31 for j in range(k)]
            vl = '{' + ', '.join('v%d.%s' % (r,arr) for r in regs_k) + '}'
            for post in ('', ', x3', ', #%d' % (k*ebytes), ', #0', ', #zz', ', w3'):
                add('%s %s, [x1]%s' % (mn, vl, post))
            add('%s %s, [sp]' % (mn, vl))
            add('%s %s, [zz]' % (mn, vl))
            add('%s %s, [x1' % (mn, vl))
        # 列表错误分支
        for tail in ('{v0.8b', '{v0.zz}, [x1]', '{v0.8b, v2.8b}, [x1]',
                     '{v0.8b, v2.16b}, [x1]', '{v0.8b, v1.8b, v2.8b, v3.8b, v4.8b}, [x1]',
                     '{v0.8b}[0], [x1]', 'v0.8b, [x1]', '{x0}, [x1]'):
            add('%s %s' % (mn, tail))
    # Miss / 抢占回归
    for l in ('add x0, x1, x2','zip1 v0.8b, v1.8b, v2.8b','rev64 v0.16b, v1.16b',
              'ld1 {v0.8b}, [x1]','st1r {v0.8b}, [x1]','ld5r {v0.8b}, [x1]',
              'zzz x0, x1','clz v0.8b, v1.8b','rbit v0.16b, v1.16b'):
        add(l)
    # 从 .s 示例抽真实指令行
    exdir = R('examples'); seen = set()
    for f in sorted(os.listdir(exdir)):
        if not f.endswith('.s'): continue
        for ln in open(R('examples', f), encoding='utf-8', errors='replace'):
            ln = ln.split('//')[0].strip()
            if not ln or ln.startswith('.') or ln.startswith('#'): continue
            if ':' in ln.split()[0]: ln = ln.split(':', 1)[1].strip()
            if not ln: continue
            z = ln.split(None, 1)
            key = (z[0], z[1] if len(z) > 1 else '')
            if key in seen: continue
            seen.add(key); out.append(key)
    # 固定种子模糊
    import random
    rng = random.Random(0xA640D818)
    mns = ([x['n'] for x in BF] + ['bfc'] + [x['n'] for x in EXT1] + ['extr'] +
           [x['n'] for x in DP3] + [x['n'] for x in DP2] + [x['n'] for x in DP1] +
           ['ld1r','ld2r','ld3r','ld4r','add','zip1','zzz'])
    toks = regs + ims + ['x4','w4','v0.8b','[x1]','[sp]','{v0.8b}','sp','lr','zz']
    for _ in range(900):
        mn = rng.choice(mns)
        k = rng.randrange(0, 6)
        out.append((mn, ', '.join(rng.choice(toks) for _ in range(k))))
    return out

def write_cases(path, cases):
    with open(path, 'w') as f:
        f.write('# hex(mn)|hex(rest)\n')
        for mn, rest in cases:
            f.write('%s|%s\n' % (mn.encode().hex(), rest.encode().hex()))

def hx(b): return b.hex() if b else '-'
def words_hex(ws): return hx(b''.join(w.to_bytes(4,'little') for w in ws))
def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    for ln in out.split('\n'):
        if not ln.startswith('VP8-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VP8-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VP8-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VP8-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('VP8-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VP8-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VP8-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VP8-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VP8-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VP8-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VP8-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VP8-DIFF cases 数不符')
        if mism: bad.append('VP8-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第八片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
check((len(BF),len(EXT1),len(DP3),len(DP2),len(DP1),len(LDM)) == (6,5,9,12,6,8),
      '官方 bf 6 / ext1 5 / dp3 9 / dp2 12 / dp1 6 / ldm 8 张表完整解析')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix8-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VP8-CASE 由独立 Python 表/决策/编码/parse_expr 模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('VP8-CASE '): stat[ln.split()[2]] = stat.get(ln.split()[2],0)+1
    print('   诊断统计: 命中成功=%s 命中错误=%s Miss=%s' %
          (stat.get('0',0), stat.get('-1',0), stat.get('1',0)))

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
    check('uk_rs_asm_vprefix8' in nm.stdout,
          '混合 CLI 链接了 Rust 第八片符号 uk_rs_asm_vprefix8')
    check(decide('ubfx','x0, x1, #4, #8')[1] != decide('sbfx','x0, x1, #4, #8')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix8-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VP8-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组第八片样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
