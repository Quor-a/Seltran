#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_instr_diff.py — 阶段 2 第八步: 指令分派决策层第一片三方对拍。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 asm_instruction_c 真实发射 (诊断裁判)
  - Rust:   rust/src/instr.rs 的 uk_rs_asm_instr 决策 + enc 编码
  - Python: 本文件独立实现的 prep/parse/enc/决策模型

覆盖第一片五组: 伪指令与系统、分支、ADR/ADRP、MOV 家族、ADD/SUB
家族; 其余助记符 Python 模型也返回 MISS, 由业务镜像验收兜底。

cases 文件交给 `build/ukernel-rs --arm64-rs-instr-selftest`, 诊断输出
INSTR-CASE / INSTR-DIFF; 本工具用 Python 模型逐行复算 rc/nwords/字节/
错误文本与 C 侧等价判定。另验证业务路径不变: 3694 官方锚点、
36 个 .s 镜像逐字节一致、QEMU 实跑。

用法: python3 tools/rust_instr_diff.py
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
U64 = (1 << 64) - 1
WS = ' \t\n\v\f\r'

# ---------------- 独立 Python: 操作数切分 ----------------
def char_lit_len(s, i):
    # decode phase66: 字符字面量 'x'/'\\x' 长度, 非字面量 0
    if i >= len(s) or s[i] != "'": return 0
    if i + 2 < len(s) and s[i+1] and s[i+2] == "'": return 3
    if i + 3 < len(s) and s[i+1] == '\\' and s[i+2] and s[i+3] == "'":
        return 4
    return 0

def prep(rest):
    # decode phase64: ! 只在 ] 后 (writeback) 抹掉并置 pre,
    # = 只在操作数首 (ldr x0, =foo, 且非 ==) 抹掉; 此前
    # 全抹毁表达式 ==/<=/!=/一元 ! (同 C/Rust)。
    post = 0; pre = 0
    i = 0
    while i < len(rest):   # phase66: 字面量内 ']' 不算
        l = char_lit_len(rest, i)
        if l: i += l; continue
        if rest[i] == ']':
            if rest[i+1:].lstrip(WS).startswith(','): post = 1
            break
        i += 1
    out = []; last = ''; i = 0
    while i < len(rest):
        l = char_lit_len(rest, i)   # phase66: 字面量内 []!/= 不抹
        if l:
            out.append(rest[i:i+l]); last = "'"; i += l; continue
        c = rest[i]; o = c
        if c in '[]': o = ' '
        elif c == '!' and last == ']': pre = 1; o = ' '
        elif c == '=' and rest[i+1:i+2] != '=' and last in ('', ','):
            o = ' '
        out.append(o)
        if c not in WS: last = c
        i += 1
    b = ''.join(out)
    toks = []; i = 0
    while i < len(b) and len(toks) < 12:
        while i < len(b) and b[i] == ',': i += 1
        if i >= len(b): break
        st = i
        while i < len(b) and b[i] != ',':
            i += char_lit_len(b, i) or 1   # phase66: ',' 不切分
        toks.append(b[st:i].strip(WS))
        i += 1
    return toks, pre, post

# ---------------- 独立 Python: 解析工具 ----------------
def parse_num(s):
    i = 0; neg = False
    if i < len(s) and s[i] in '+-': neg = s[i] == '-'; i += 1
    inner = False
    if i < len(s) and s[i] in '+-': inner = s[i] == '-'; i += 1
    st = i
    radix = 10
    if i+1 < len(s) and s[i] == '0' and s[i+1] in 'xX': radix = 16; i += 2
    elif i+1 < len(s) and s[i] == '0' and s[i+1] in 'bB': radix = 2; i += 2  # decode phase99
    elif i < len(s) and s[i] == '0': radix = 8
    ds = i
    valid = '0123456789abcdefABCDEF' if radix == 16 else ('01' if radix == 2 else ('01234567' if radix == 8 else '0123456789'))
    while i < len(s) and s[i] in valid and s[i] != '': i += 1
    if i == ds:
        if radix == 8 and st < len(s) and s[st] == '0': return 0
        return None
    if i != len(s): return None
    d = s[ds:i]; v = 0
    for c in d:
        x = int(c, 16) if radix == 16 else int(c, radix)
        v = v * radix + x
        if v > U64: return None  # ERANGE 拒绝
    if inner: v = (-v) & U64
    if neg: v = (-v) & U64
    return v

def parse_reg(s):
    p = s[:31].strip(WS)
    if not p: return None
    if p[0] in 'xw':
        is64 = p[0] == 'x'; q = p[1:]
        if q == 'zr': return (31, 0, int(is64))
        if q == 'r': return (30, 0, int(is64))
        if not q.isdigit(): return None
        v = min(int(q), 31)
        if v > 30: return None
        return (v, 0, int(is64))
    if p == 'sp': return (31, 1, 1)
    if p == 'lr': return (30, 0, 1)
    return None

def parse_shift(s):
    p = s[:63].strip(WS)
    t = next((i for i, n in enumerate(('lsl','lsr','asr','ror')) if p.startswith(n)), None)
    if t is None: return None
    q = p[3:].lstrip(WS)
    if not q.startswith('#'): return None
    v = parse_num(q[1:])
    return None if v is None else (t, v & U64)

def parse_extend(s):
    p = s[:63].strip(WS)
    NM = ('uxtb','uxth','uxtw','uxtx','sxtb','sxth','sxtw','sxtx')
    for i, n in enumerate(NM):
        if p.startswith(n):
            q = p[4:].lstrip(WS)
            a = 0
            if q.startswith('#'):
                v = parse_num(q[1:])
                if v is None: return None
                a = v & U64
            return (i, a)
    return None

CONDS = ('eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le','al','nv')
def cond_code(s):
    if s in CONDS: return CONDS.index(s)
    return {'hs':2,'lo':3}.get(s, -1)

def parse_expr(s, syms, pass_):
    # decode phase63/64: 完整表达式 (括号/一元 + - ~ !/二元
    # * / % << >> & ^ | + -/比较/逻辑), 此前只有 A+B/A-B
    # 链式, (foo+4)/#(2+3)*4 全误拒。优先级同 clang MC
    # (实测): 一元 > * / % << >> (同级左结合) > & ^ | (同级
    # 左结合) > + - > 比较 < <= > >= == != <> (同级左结合,
    # 有符号, 真=-1 假=0) > && > || (真=1 假=0, 无短路);
    # 与 C 不同 (1<<2+1=5, 2|1+2=5)。符号系数: 标签原子
    # 系数 1, 常量 0; + - 系数相加减, 其余二元/一元 - ~ !
    # 只许系数 0 (foo*2/-foo/foo==foo 同 clang 拒, foo-bar
    # 差为常量可再运算)。除/模有符号向零截断, 除零拒
    # (pass1 占位 0, pass2 拒); 移位量 &63, >> 逻辑。双字
    # 运算符须相邻。pass1 未知符号兜底 0/系数 1。
    if s.startswith('#'): s = s[1:]
    s = s.lstrip(WS)[:159].rstrip(WS)
    if not s:
        return 0 if pass_ == 1 else None
    st = [0]  # 位置
    def ws():
        while st[0] < len(s) and s[st[0]] in WS: st[0] += 1
    def atom(depth):
        ws()
        if st[0] >= len(s): return None
        c = s[st[0]]
        if c == '(':
            if depth >= 32: return None
            st[0] += 1
            r = or_(depth + 1)
            if r is None: return None
            ws()
            if st[0] >= len(s) or s[st[0]] != ')': return None
            st[0] += 1
            return r
        if c == "'":
            # decode phase66: 字符字面量 (同 C/clang, 系数 0)
            j = st[0] + 1
            if j >= len(s) or s[j] == "'": return None
            if s[j] == '\\':
                j += 1
                if j >= len(s): return None
                v = {'n':10,'r':13,'t':9,'b':8,'f':12}.get(s[j],
                                                           ord(s[j]))
                j += 1
            else:
                v = ord(s[j]); j += 1
            if j >= len(s) or s[j] != "'": return None
            st[0] = j + 1
            return (v, 0)
        if c == '.' and not (st[0] + 1 < len(s) and
                (s[st[0]+1].isalnum() or s[st[0]+1] in '_.$')):
            # decode phase66: "." 当前地址 (合成符号注入, 系数 1)
            st[0] += 1
            if '.' in syms: return (syms['.'] & U64, 1)
            return (0, 1) if pass_ == 1 else None
        if c.isdigit():
            # decode phase65: 数字本地标签引用 Nf/Nb (含空格形
            # "N f"/"N b", 大写拒); 引用点最近定义由调用方按
            # 源序解析成合成符号 "Nf"/"Nb" 注入 syms, 此处
            # 规范化 (前导零同号) 查表; 系数 1。
            j = st[0]; num = 0
            while j < len(s) and s[j].isdigit() and s[j].isascii():
                num = num * 10 + int(s[j]); j += 1
            cont = lambda x: x.isalnum() or x in '_.$'
            dir_ = None
            if j < len(s) and s[j] in 'fb' and \
               (j + 1 >= len(s) or not cont(s[j+1])):
                dir_ = s[j]; j += 1
            elif j < len(s) and s[j] in WS:
                k = j
                while k < len(s) and s[k] in WS: k += 1
                if k < len(s) and s[k] in 'fb' and \
                   (k + 1 >= len(s) or not cont(s[k+1])):
                    dir_ = s[k]; j = k + 1
            if dir_ is not None:
                if num > U64: return None
                st[0] = j
                name = '%d%s' % (num, dir_)
                if name in syms: return (syms[name] & U64, 1)
                return (0, 1) if pass_ == 1 else None
            j = st[0]
            while j < len(s) and (s[j].isalnum()): j += 1
            tok = s[st[0]:j]; st[0] = j
            v = parse_num(tok)
            if v is not None: return (v & U64, 0)
            if tok in syms: return (syms[tok] & U64, 1)
            return (0, 1) if pass_ == 1 else None
        if c.isalpha() or c in '_.$':
            j = st[0]
            while j < len(s) and (s[j].isalnum() or s[j] in '_.$'): j += 1
            tok = s[st[0]:j]; st[0] = j
            if tok in syms: return (syms[tok] & U64, 1)
            return (0, 1) if pass_ == 1 else None
        return None
    def unary(depth):
        ws()
        if st[0] < len(s) and s[st[0]] in '+-~!':
            op = s[st[0]]; st[0] += 1
            if depth >= 32: return None
            r = unary(depth + 1)
            if r is None: return None
            v, cf = r
            if op == '+': return r
            if cf != 0: return None
            if op == '-': return ((-v) & U64, 0)
            if op == '~': return ((~v) & U64, 0)
            return (1 if v == 0 else 0, 0)
        return atom(depth)
    def mul(depth):
        r = unary(depth)
        if r is None: return None
        while True:
            ws()
            two = s[st[0]:st[0]+2]
            if two in ('<<', '>>'):
                op = two; st[0] += 2
            elif st[0] < len(s) and s[st[0]] in '*/%':
                op = s[st[0]]; st[0] += 1
            else:
                return r
            q = unary(depth)
            if q is None or r[1] != 0 or q[1] != 0: return None
            a, b = r[0], q[0]
            if op == '*': v = a * b
            elif op == '<<': v = a << (b & 63)
            elif op == '>>': v = a >> (b & 63)
            else:
                sa, sb = s64(a), s64(b)
                if sb == 0:
                    if pass_ != 1: return None
                    v = 0
                elif op == '/':
                    v = abs(sa) // abs(sb)
                    if (sa < 0) != (sb < 0): v = -v
                else:
                    v = abs(sa) % abs(sb)
                    if sa < 0: v = -v
            r = (v & U64, 0)
    def bit(depth):
        r = mul(depth)
        if r is None: return None
        while True:
            ws()
            # && / || 属更松的逻辑层 (phase64), 位层不吞首字
            if s[st[0]:st[0]+2] in ('&&', '||'): return r
            if st[0] >= len(s) or s[st[0]] not in '&^|': return r
            op = s[st[0]]; st[0] += 1
            q = mul(depth)
            if q is None or r[1] != 0 or q[1] != 0: return None
            v = {'&': r[0] & q[0], '^': r[0] ^ q[0],
                 '|': r[0] | q[0]}[op]
            r = (v & U64, 0)
    def add(depth):
        r = bit(depth)
        if r is None: return None
        while True:
            ws()
            if st[0] >= len(s) or s[st[0]] not in '+-': return r
            op = s[st[0]]; st[0] += 1
            q = bit(depth)
            if q is None: return None
            if op == '+':
                r = ((r[0] + q[0]) & U64, r[1] + q[1])
            else:
                r = ((r[0] - q[0]) & U64, r[1] - q[1])
    def cmp_(depth):
        # decode phase64: 比较层 (同级左结合, 有符号, 真=-1
        # 假=0; <> 为 != 的 MC 形)。<< / >> 已在乘层消费。
        r = add(depth)
        if r is None: return None
        while True:
            ws()
            two = s[st[0]:st[0]+2]
            if two in ('<=', '>=', '==', '!=', '<>'):
                op = two; st[0] += 2
            elif st[0] < len(s) and s[st[0]] in '<>':
                op = s[st[0]]; st[0] += 1
            else:
                return r
            q = add(depth)
            if q is None or r[1] != 0 or q[1] != 0: return None
            a, b = s64(r[0]), s64(q[0])
            t = {'<': a < b, '<=': a <= b, '>': a > b,
                 '>=': a >= b, '==': a == b,
                 '!=': a != b, '<>': a != b}[op]
            r = (U64 if t else 0, 0)
    def and_(depth):
        r = cmp_(depth)
        if r is None: return None
        while True:
            ws()
            if s[st[0]:st[0]+2] != '&&': return r
            st[0] += 2
            # 无短路 (0&&1/0 同 clang 拒): 右侧照常求值
            q = cmp_(depth)
            if q is None or r[1] != 0 or q[1] != 0: return None
            r = (1 if r[0] and q[0] else 0, 0)
    def or_(depth):
        r = and_(depth)
        if r is None: return None
        while True:
            ws()
            if s[st[0]:st[0]+2] != '||': return r
            st[0] += 2
            q = and_(depth)
            if q is None or r[1] != 0 or q[1] != 0: return None
            r = (1 if r[0] or q[0] else 0, 0)
    r = or_(0)
    if r is None: return None
    ws()
    if st[0] != len(s): return None
    return r[0]

def parse_expr_mod(s, syms, pass_, allow_lo12, allow_abs):
    # decode phase62: 重定位修饰符同 C/Rust; 返回 (值, kind)
    # kind: 0 无 / 1 :lo12: / 2+hw :abs_g*_nc:/:abs_g3:
    p = s[1:] if s.startswith('#') else s
    p = p.lstrip(WS)
    if not p.startswith(':'):
        v = parse_expr(s, syms, pass_)
        return None if v is None else (v, 0)
    e = p.find(':', 1)
    if e < 0: return None
    name = p[1:e]
    t = parse_expr(p[e+1:], syms, pass_)
    if t is None: return None
    if name == 'lo12':
        return (t & 0xFFF, 1) if allow_lo12 else None
    hw = {'abs_g0_nc':0, 'abs_g1_nc':1, 'abs_g2_nc':2,
          'abs_g3':3}.get(name)
    if hw is None or not allow_abs: return None
    return ((t >> (16*hw)) & 0xFFFF, 2 + hw)

def rel_off(t, syms, pass_, pos):
    v = parse_expr(t, syms, pass_)
    if v is None: return None, "unknown label '%s'" % t
    return ((v - pos) & U64) if False else (s64(v) - pos), None

def s64(v): return v - (1 << 64) if v >= (1 << 63) else v
def to_u64(v): return v & U64
M32 = 0xFFFFFFFF

# ---------------- 独立 Python: 编码公式 (对齐 rust/src/enc.rs) ----------------
def ror(x, r, width):
    # 对齐 enc.rs 的 ror: width==64 真旋转 (len=6 位掩码)
    if width == 0 or width > 64: return x
    if width == 64:
        r &= 63
        return x if not r else ((x >> r) | (x << (64 - r))) & U64
    r &= (width - 1)
    if r == 0: return x
    m = (1 << width) - 1
    x &= m
    return ((x >> r) | (x << (width - r))) & m

def decode_bitmask(n, immr, imms, is64):
    t = ((n << 6) | ((~imms) & 0x3f)) & 0xFFF
    z = t >> 1; ln = 0
    while z: z >>= 1; ln += 1
    if ln < 1: return None
    levels = (1 << ln) - 1
    s_ = imms & levels; r = immr & levels
    if s_ == levels: return None
    welem = (1 << (s_ + 1)) - 1
    w = ror(welem, r, 1 << ln)
    i = 1 << ln
    while i < 64: w |= w << i; i <<= 1
    w &= U64
    if not is64: w &= M32
    return w

def encode_bitmask(imm, is64):
    # 与 enc.rs 的 encode_bitmask 一致: 枚举 N/immr/imms 反查 decode_bitmask
    x = imm if is64 else (imm & M32)
    for n in (0, 1):
        if n == 1 and not is64: continue
        for imms in range(64):
            for immr in range(64):
                w = decode_bitmask(n, immr, imms, is64)
                if w == x: return (n, immr, imms)
    return None

def enc(kind, a):
    """返回 (word, err), word=None 表示错误。"""
    if kind == 0:   # e_arith_imm(sf,op,S,Rd,Rn,imm,shift) phase57 sf 前置
        sf,op,S,rd,rn,imm,shift = a
        # decode phase61: #4096 自动移位合成同 C e_arith_imm_c
        if not shift and imm > 0xFFF and not (imm & 0xFFF) and (imm >> 12) <= 0xFFF:
            shift = 1
        v = imm >> (shift*12)
        if v > 0xFFF: return None, 'immediate 0x%x out of range for ADD/SUB' % imm
        return ((sf<<31) | (op<<30) | (S<<29) | (0x11<<24) | (shift<<22) |
                (v<<10) | (rn<<5) | rd) & M32, None
    if kind == 1:   # e_movwide(sf,opc,Rd,imm,hw) phase57
        sf,opc,rd,imm,hw = a
        if imm > 0xFFFF: return None, 'move-wide immediate 0x%x > 16 bits' % imm
        return ((sf<<31) | (opc<<29) | (0x25<<23) | (hw<<21) | (imm<<5) | rd) & M32, None
    if kind == 2:   # e_logical_imm(sf,opc,Rd,Rn,imm) phase57
        sf,opc,rd,rn,imm = a
        z = encode_bitmask(imm, bool(sf))
        if z is None: return None, '0x%x is not an AArch64 logical bitmask immediate' % imm
        n,immr,imms = z
        return ((sf<<31) | (opc<<29) | (0x24<<23) | (n<<22) |
                (immr<<16) | (imms<<10) | (rn<<5) | rd) & M32, None
    if kind == 4:   # e_adr(op,Rd,off)
        op,rd,off = a
        imm = (s64(off) >> 12) if op else s64(off)
        lo = imm & 3; hi = (imm >> 2) & 0x7FFFF
        return ((op<<31) | (lo<<29) | (0x10<<24) | (hi<<5) | rd) & M32, None
    if kind == 5:   # e_b(bl,off)
        bl,off = a
        return ((0x94000000 if bl else 0x14000000) | ((s64(off) >> 2) & 0x03FFFFFF)) & M32, None
    if kind == 6:   # e_bcond(cond,off)
        cond,off = a
        return (0x54000000 | (((s64(off) >> 2) & 0x7FFFF) << 5) | cond) & M32, None
    if kind == 7:   # e_cbz(sf,nz,Rt,off)
        sf,nz,rt,off = a
        return ((sf<<31) | (26<<25) | (nz<<24) | (((s64(off)>>2)&0x7FFFF)<<5) | rt) & M32, None
    if kind == 8:   # e_tbz(nz,bit,Rt,off)
        nz,bit,rt,off = a
        if bit > 63: return None, 'tbz bit > 63'
        return ((((bit>>5)&1)<<31) | (27<<25) | (nz<<24) | ((bit&31)<<19) |
                (((s64(off)>>2)&0x3FFF)<<5) | rt) & M32, None
    if kind == 9:   # e_br(kind,Rn)
        k,rn = a
        return (0xD6000000 | (k<<21) | (0x1F<<16) | (rn<<5)) & M32, None
    if kind == 10:  # e_logical_reg(sf,opc,N,shift,imm6,Rm,Rn,Rd) phase57
        sf,opc,n_,shift,imm6,rm,rn,rd = a
        return ((sf<<31) | (opc<<29) | (0x0A<<24) | (shift<<22) | (n_<<21) |
                (rm<<16) | (imm6<<10) | (rn<<5) | rd) & M32, None
    if kind == 11:  # e_arith_reg(sf,op,S,shift,imm6,Rm,Rn,Rd) phase57
        sf,op,s_,shift,imm6,rm,rn,rd = a
        return ((sf<<31) | (op<<30) | (s_<<29) | (0x0B<<24) | (shift<<22) |
                (rm<<16) | (imm6<<10) | (rn<<5) | rd) & M32, None
    if kind == 12:  # e_arith_ext(sf,op,S,option,imm3,Rm,Rn,Rd) phase57
        sf,op,s_,opt,imm3,rm,rn,rd = a
        return ((sf<<31) | (op<<30) | (s_<<29) | (0x0B<<24) | (1<<21) |
                (rm<<16) | (opt<<13) | (imm3<<10) | (rn<<5) | rd) & M32, None
    if kind == 3:   # e_bitfield(sf,opc,Rd,Rn,immr,imms)
        sf,opc,rd,rn,immr,imms = a
        return ((sf<<31) | (opc<<29) | (0x26<<23) | (sf<<22) |
                (immr<<16) | (imms<<10) | (rn<<5) | rd) & M32, None
    if kind == 13:  # e_csel(sf,op,op2,cond,Rm,Rn,Rd) phase57
        sf,op,op2,cond,rm,rn,rd = a
        return ((sf<<31) | (op<<30) | (0xD4<<21) | (rm<<16) |
                (cond<<12) | (op2<<10) | (rn<<5) | rd) & M32, None
    if kind == 14:  # e_dp2(sf,opcode,Rm,Rn,Rd)
        sf,opcode,rm,rn,rd = a
        return ((sf<<31) | (0xD6<<21) | (rm<<16) | (opcode<<10) | (rn<<5) | rd) & M32, None
    if kind == 15:  # e_dp3(sf,op54,o0,Rm,Ra,Rn,Rd)
        sf,op54,o0,rm,ra,rn,rd = a
        return ((sf<<31) | (0x1B<<24) | (op54<<21) | (o0<<15) |
                (rm<<16) | (ra<<10) | (rn<<5) | rd) & M32, None
    if kind == 16:  # e_ldst(size,opc,Rt,Rn,off,sub)
        size,opc,rt,rn,off,sub = a
        off = s64(off)
        base = (size<<30) | (0x38<<24) | (opc<<22)
        if sub == 4:
            v = (off & U64) >> size
            if off < 0 or (off & ((1<<size)-1)) or v > 0xFFF: return None, 'unsigned offset %d out of range' % off  # decode phase53 对齐
            return ((size<<30) | (0x39<<24) | (opc<<22) | (v<<10) | (rn<<5) | rt) & M32, None
        if sub == 5: return None, 'internal: use e_ldst_reg'
        if off < -256 or off > 255: return None, 'ldst immediate %d out of range' % off
        return (base | (((off & U64) & 0x1FF)<<12) | (sub<<10) | (rn<<5) | rt) & M32, None
    if kind == 17:  # e_ldst_reg(size,opc,Rt,Rn,Rm,option,Sbit)
        size,opc,rt,rn,rm,opt,sb = a
        return ((size<<30) | (0x38<<24) | (opc<<22) | (1<<21) | (rm<<16) | (opt<<13) |  # decode phase53 bit21
                (sb<<12) | (2<<10) | (rn<<5) | rt) & M32, None
    if kind == 18:  # e_literal(lc,Rt,off)
        lc,rt,off = a
        if s64(off) & 3: return None, 'literal target not aligned'
        if not (-(1 << 20) <= s64(off) < (1 << 20)):
            return None, 'literal offset %d out of range' % s64(off)
        return ((lc<<30) | (0x18<<24) | ((((s64(off)>>2)&0x7FFFF)<<5)) | rt) & M32, None
    if kind == 19:  # e_pair(popc,mode,L,off,Rt2,Rn,Rt)
        popc,mode,l,off,rt2,rn,rt = a
        off = s64(off)
        scale = 8 if popc == 2 else 4
        imm7 = abs(off) // scale * (1 if off >= 0 else -1)   # 向零截断
        if off % scale != 0 or imm7 < -64 or imm7 > 63:
            return None, 'pair offset %d out of range' % off
        return ((popc<<30) | (0x28<<24) | (mode<<23) | (l<<22) |
                ((imm7 & 0x7F)<<15) | (rt2<<10) | (rn<<5) | rt) & M32, None
    if kind == 20:  # e_lse_atomic(size,Acq,Rel,Rs,opc,Rn,Rt)
        size,acq,rel,rs,opc,rn,rt = a
        return ((size<<30) | (0x38<<24) | (acq<<23) | (rel<<22) | (1<<21) |
                (rs<<16) | (opc<<12) | (rn<<5) | rt) & M32, None
    if kind == 21:  # e_excl(size,L,o0,Rs,Rn,Rt)
        size,l,o0,rs,rn,rt = a
        return ((size<<30) | (0x08<<24) | (l<<22) | (rs<<16) | (o0<<15) |
                (31<<10) | (rn<<5) | rt) & M32, None
    if kind == 22:  # e_cas(size,Acq,Rel,Rs,Rn,Rt)
        size,acq,rel,rs,rn,rt = a
        return ((size<<30) | (0x08<<24) | (1<<23) | (acq<<22) | (1<<21) |
                (rs<<16) | (rel<<15) | (31<<10) | (rn<<5) | rt) & M32, None
    return None, 'unknown kind' 

# ---------------- 独立 Python: 助记符表模型 (对齐 rust/src/mnem.rs) ----------------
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
MTABLES = {0:LOGIC, 1:CONDSEL, 2:LSE, 3:EX, 4:LDST}

def suffix(s, sz):
    # decode phase55: 文法 [a][l][b|h] 与 C/Rust 同口径
    acq = rel = fixed = 0; i = 0
    if i < len(s) and s[i] == 'a': acq = 1; i += 1
    if i < len(s) and s[i] == 'l': rel = 1; i += 1
    if i < len(s) and s[i] in 'bh':
        sz = 0 if s[i] == 'b' else 1; fixed = 1; i += 1
    return (int(i == len(s)), acq, rel, sz, fixed)

def mnem_lookup(kind, mn):
    """返回 [rc, idx, a0, a1, plen, acq, rel, sz, fixed]。"""
    t = MTABLES[kind]
    if kind in (0,1,4):
        for i,(n,a0,a1) in enumerate(t):
            if n == mn: return [1,i,a0,a1,0,0,0,3,0]
        return [0,-1,0,0,0,0,0,3,0]
    sz = 3
    for i,(n,a0,a1) in enumerate(t):
        if not mn.startswith(n): continue
        ok,acq,rel,sz,fixed = suffix(mn[len(n):], sz)
        if not ok: continue
        return [1,i,a0,a1,len(n),acq,rel,sz,fixed]
    return [0,-1,0,0,0,0,0,sz,0]

# ---------------- 独立 Python: 决策模型 ----------------
class Bad(Exception):
    def __init__(self, msg): self.msg = msg

def decide(mn, rest, pass_, pos, syms):
    """返回 (rc, words, err): rc 0=命中成功 1=MISS -1=命中错误。"""
    tok, pre, post = prep(rest)
    n = len(tok)
    def t(i): return tok[i] if i < n else ''
    def need(k):
        if n < k: raise Bad('%s: too few operands' % mn)
    def reg(i):
        z = parse_reg(t(i))
        if z is None: raise Bad("bad register '%s'" % t(i))
        return z
    def imm(i):
        v = parse_expr(t(i), syms, pass_)
        if v is None: raise Bad("%s: bad immediate '%s'" % (mn, t(i)))
        return v
    def rel(i):
        v, e = rel_off(t(i), syms, pass_, pos)
        if v is None: raise Bad(e)
        return v
    def one(kind, a):
        w, e = enc(kind, [x & U64 if isinstance(x,int) else x for x in a])
        if w is None: raise Bad(e)
        return [w]
    try:
        # decode phase58: 系统面与 C 同步 (ssbb/pssbb 旧编码、
        # 裸 clrex CRm、hint/barrier/dfb/clrex #imm/msr PSTATE/
        # sysreg 全表/dc-ic 分表; 精确操作数)
        HINTS = {'nop':0xD503201F,'yield':0xD503203F,'wfe':0xD503205F,
                 'wfi':0xD503207F,'sev':0xD503209F,'sevl':0xD50320BF,
                 'esb':0xD503221F,'csdb':0xD503229F,
                 'cfinv':0xD500401F,'xaflag':0xD500403F,'axflag':0xD500405F,
                 'ssbb':0xD503309F,'pssbb':0xD503349F,'sb':0xD50330FF,
                 'dgh':0xD50320DF,'xpaclri':0xD50320FF,'clrbhb':0xD50322DF,
                 'pacia1716':0xD503211F,'autia1716':0xD503219F,
                 'pacib1716':0xD503215F,'autib1716':0xD50321DF,
                 'paciasp':0xD503233F,'pacibsp':0xD503237F,
                 'autiasp':0xD50323BF,'autibsp':0xD50323FF,
                 'paciaz':0xD503231F,'pacibz':0xD503235F,
                 'autiaz':0xD503239F,'autibz':0xD50323DF,
                 'stcph':0xD503269F,'pacm':0xD50324FF,
                 'pacia171615':0xDAC18BFE,'pacib171615':0xDAC18FFE,
                 'autia171615':0xDAC1BBFE,'autib171615':0xDAC1BFFE,
                 'paciasppc':0xDAC1A3FE,'pacibsppc':0xDAC1A7FE,
                 'pacnbiasppc':0xDAC183FE,'pacnbibsppc':0xDAC187FE,
                 'retaa':0xD65F0BFF,'retab':0xD65F0FFF,
                 'eret':0xD69F03E0,'drps':0xD6BF03E0}
        if mn in HINTS:
            if n != 0: raise Bad('%s: no operands' % mn)
            return 0, [HINTS[mn]], ''
        if mn == 'stshh':
            if n == 1 and t(0) == 'keep': return 0, [0xD503261F], ''
            if n == 1 and t(0) == 'strm': return 0, [0xD503263F], ''
            raise Bad('stshh: bad operand')
        if mn == 'shuh':
            if n == 0: return 0, [0xD503265F], ''
            if n == 1 and t(0) == 'ph': return 0, [0xD503267F], ''
            raise Bad('shuh: bad operand')
        if mn == 'hint':
            if n != 1: raise Bad('hint: bad imm')
            v = parse_expr(t(0), syms, pass_)
            if v is None or v > 127: raise Bad('hint: bad imm')
            return 0, [0xD503201F | (v << 5)], ''
        if mn == 'bti':
            bti = {'':0xD503241F,'c':0xD503245F,'j':0xD503249F,'jc':0xD50324DF}
            if n == 0: return 0, [bti['']], ''
            if n == 1 and t(0) in bti and t(0): return 0, [bti[t(0)]], ''
            raise Bad("bti: bad operand '%s'" % t(0))
        SH = {'psb':('csync',0xD503223F),'tsb':('csync',0xD503225F),
              'gcsb':('dsync',0xD503227F),'chkfeat':('x16',0xD503251F)}
        if mn in SH:
            op, w = SH[mn]
            if n != 1 or t(0) != op: raise Bad('%s: want %s' % (mn, op))
            return 0, [w], ''
        WF = {'wfet':(0xD5031000,0),'wfit':(0xD5031020,0),
              'cfp':(0xD50B7380,1),'dvp':(0xD50B73A0,1),
              'cosp':(0xD50B73C0,1),'cpp':(0xD50B73E0,1)}
        if mn in WF:
            w, rctx = WF[mn]
            if rctx:
                if n != 2 or t(0) != 'rctx':
                    raise Bad('%s: want rctx, xN' % mn)
                ri = 1
            else:
                if n != 1: raise Bad('%s: want xN' % mn)
                ri = 0
            r1, sp1, i64_1 = reg(ri)
            if sp1 or not i64_1: raise Bad('%s: want x register' % mn)
            return 0, [w | r1], ''
        # decode phase60: PAC/AUT/XPAC 寄存器形/PACGA/
        # AUTIA/BSPPCR/label 形/BRAA 家族同步 C (此前整面
        # Miss; Rd/Xn x/xzr, modifier x/sp, 精确个数)
        PACR = {'pacia':(0xDAC10000,2),'pacib':(0xDAC10400,2),
                'autia':(0xDAC11000,2),'autib':(0xDAC11400,2),
                'pacda':(0xDAC10800,2),'pacdb':(0xDAC10C00,2),
                'autda':(0xDAC11800,2),'autdb':(0xDAC11C00,2),
                'paciza':(0xDAC123E0,1),'pacizb':(0xDAC127E0,1),
                'autiza':(0xDAC133E0,1),'autizb':(0xDAC137E0,1),
                'pacdza':(0xDAC12BE0,1),'pacdzb':(0xDAC12FE0,1),
                'autdza':(0xDAC13BE0,1),'autdzb':(0xDAC13FE0,1),
                'xpaci':(0xDAC143E0,1),'xpacd':(0xDAC147E0,1)}
        if mn in PACR:
            w, nops = PACR[mn]
            if n != nops: raise Bad('%s: bad operand count' % mn)
            r1, sp1, i64_1 = reg(0)
            if sp1 or not i64_1: raise Bad('%s: want x register' % mn)
            if nops == 2:
                r2, sp2, i64_2 = reg(1)
                if not i64_2 or (r2 == 31 and not sp2):
                    raise Bad('%s: modifier want xN|sp' % mn)
                return 0, [w | (r2 << 5) | r1], ''
            return 0, [w | r1], ''
        if mn in ('autiasppcr','autibsppcr'):
            if n != 1: raise Bad('%s: want xN' % mn)
            r1, sp1, i64_1 = reg(0)
            if sp1 or not i64_1: raise Bad('%s: want x register' % mn)
            return 0, [(0xDAC1941E if mn == 'autibsppcr'
                        else 0xDAC1901E) | (r1 << 5)], ''
        if mn in ('autiasppc','autibsppc','retaasppc','retabsppc'):
            if n != 1: raise Bad('%s: want label|imm' % mn)
            base = {'autiasppc':0xF380001F,'autibsppc':0xF3A0001F,
                    'retaasppc':0x5500001F,'retabsppc':0x5520001F}[mn]
            if t(0)[:1] in ('-','#') or t(0)[:1].isdigit():
                o = imm(0)
                if o >= (1 << 63): o -= (1 << 64)
            else:
                o = rel(0)
            if o > 0 or o < -262140 or o & 3:
                raise Bad('%s: label offset out of range' % mn)
            return 0, [base | ((-o // 4) << 5)], ''
        if mn == 'pacga':
            if n != 3: raise Bad('pacga: want xN, xN, xN|sp')
            r1, sp1, i64_1 = reg(0); r2, sp2, i64_2 = reg(1)
            rm, sp3, i64_3 = reg(2)
            if sp1 or not i64_1 or sp2 or not i64_2 or not i64_3 \
               or (rm == 31 and not sp3):
                raise Bad('pacga: want xN, xN, xN|sp')
            return 0, [0x9AC03000 | (rm << 16) | (r2 << 5) | r1], ''
        AB = {'braa':(0xD71F0800,2),'blraa':(0xD73F0800,2),
              'brab':(0xD71F0C00,2),'blrab':(0xD73F0C00,2),
              'braaz':(0xD61F081F,1),'blraaz':(0xD63F081F,1),
              'brabz':(0xD61F0C1F,1),'blrabz':(0xD63F0C1F,1)}
        if mn in AB:
            w, nops = AB[mn]
            if n != nops: raise Bad('%s: bad operand count' % mn)
            r1, sp1, i64_1 = reg(0)
            if sp1 or not i64_1: raise Bad('%s: want x register' % mn)
            if nops == 2:
                r2, sp2, i64_2 = reg(1)
                if not i64_2 or (r2 == 31 and not sp2):
                    raise Bad('%s: modifier want xN|sp' % mn)
                return 0, [w | (r1 << 5) | r2], ''
            return 0, [w | (r1 << 5)], ''
        if mn == 'dfb':
            if n != 0: raise Bad('dfb: no operands')
            return 0, [0xD5033C9F], ''
        if mn == 'clrex':
            if n == 0: crm = 15
            elif n == 1:
                v = parse_expr(t(0), syms, pass_)
                if v is None or v > 15: raise Bad('clrex: bad imm')
                crm = v
            else: raise Bad('clrex: bad operand')
            return 0, [0xD503305F | (crm << 8)], ''
        if mn in ('dmb','dsb','isb'):
            opts = {'sy':15,'st':14,'ld':13,'ish':11,'ishst':10,'ishld':9,
                    'nsh':7,'nshst':6,'nshld':5,'osh':3,'oshst':2,'oshld':1}
            if n > 1: raise Bad('%s: bad barrier option' % mn)
            if mn == 'dsb' and n == 1:
                nxs = {'synxs':14,'ishnxs':10,'nshnxs':6,'oshnxs':2}
                if t(0) in nxs: return 0, [0xD503303F | (nxs[t(0)] << 8)], ''
            crm, found = 15, n == 0
            if n == 1 and t(0).startswith('#'):
                v = parse_expr(t(0), syms, pass_)
                if v is None: raise Bad('%s: bad barrier imm' % mn)
                if mn == 'dsb' and 16 <= v <= 28 and v & 3 == 0:
                    return 0, [0xD503303F | ((v - 14) << 8)], ''
                if v > 15: raise Bad('%s: bad barrier imm' % mn)
                crm, found = v, True
            if n == 1 and not found and t(0) in opts:
                crm, found = opts[t(0)], True
            if not found: raise Bad('%s: bad barrier option' % mn)
            if mn == 'isb': return 0, [0xD50330DF | (crm << 8)], ''
            return 0, [(0xD503309F if mn=='dsb' else 0xD50330BF) | (crm << 8)], ''
        if mn == 'msr' and n >= 2 and t(1).startswith('#'):
            if n != 2: raise Bad('msr: bad operand count')
            pf = {'ssbs':0xD503403F,'dit':0xD503405F,'tco':0xD503409F,
                  'daifset':0xD50340DF,'daifclr':0xD50340FF,
                  'uao':0xD500407F,'pan':0xD500409F,'spsel':0xD50040BF}
            if t(0) not in pf:
                raise Bad("msr: unsupported PSTATE field '%s'" % t(0))
            v = parse_expr(t(1), syms, pass_)
            if v is None or v > 15: raise Bad('msr %s: bad imm' % t(0))
            return 0, [pf[t(0)] | (v << 8)], ''
        if mn in ('mrs','msr'):
            sr = {'nzcv':(0xD53B4200,0xD51B4200),'daif':(0xD53B4220,0xD51B4220),
                  'fpcr':(0xD53B4400,0xD51B4400),'fpsr':(0xD53B4420,0xD51B4420),
                  'fpmr':(0xD53B4440,0xD51B4440),
                  'currentel':(0xD5384240,0),'ctr_el0':(0xD53B0020,0),
                  'dczid_el0':(0xD53B00E0,0),'cntfrq_el0':(0xD53BE000,0),
                  'cntvct_el0':(0xD53BE040,0),
                  'id_aa64pfr0_el1':(0xD5380400,0),'id_aa64zfr0_el1':(0xD5380480,0),
                  'id_aa64pfr1_el1':(0xD5380420,0),'id_aa64smfr0_el1':(0xD53804A0,0),
                  'zcr_el1':(0xD5381200,0xD5181200),
                  'smcr_el1':(0xD53812C0,0xD51812C0),
                  'svcr':(0xD53B4240,0xD51B4240),
                  'tpidr_el0':(0xD53BD040,0xD51BD040),
                  'tpidrro_el0':(0xD53BD060,0),
                  'midr_el1':(0xD5380000,0),'mpidr_el1':(0xD53800A0,0),
                  'clidr_el1':(0xD5390020,0),'ccsidr_el1':(0xD5390000,0),
                  'ccsidr2_el1':(0xD5390040,0),
                  'csselr_el1':(0xD53A0000,0xD51A0000),
                  'revidr_el1':(0xD53800C0,0),
                  'id_aa64dfr0_el1':(0xD5380500,0),
                  'id_aa64afr0_el1':(0xD5380580,0),
                  'id_aa64isar0_el1':(0xD5380600,0),
                  'id_aa64isar1_el1':(0xD5380620,0),
                  'id_aa64isar2_el1':(0xD5380640,0),
                  'id_aa64mmfr0_el1':(0xD5380700,0),
                  'id_aa64mmfr1_el1':(0xD5380720,0),
                  'id_aa64mmfr2_el1':(0xD5380740,0)}
            is_mrs = mn == 'mrs'
            if n != 2: raise Bad('%s: bad operand count' % mn)
            nm = t(1) if is_mrs else t(0)
            if nm not in sr: raise Bad("%s: unsupported sysreg '%s'" % (mn, nm))
            rd, wr = sr[nm]
            if not is_mrs and not wr: raise Bad('msr: %s read-only here' % nm)
            r1, sp1, i64_1 = reg(0 if is_mrs else 1)
            if sp1 or not i64_1: raise Bad('%s: want x register' % mn)
            return 0, [(rd if is_mrs else wr) | r1], ''
        if mn in ('dc','ic'):
            ops = {'zva':(0xD50B7420,0),'gva':(0xD50B7460,0),
                   'gzva':(0xD50B7480,0),'cvau':(0xD50B7B20,0),
                   'cvac':(0xD50B7A20,0),'civac':(0xD50B7E20,0),
                   'cvap':(0xD50B7C20,0),'cvadp':(0xD50B7D20,0),
                   'ivac':(0xD5087620,0),'isw':(0xD5087640,0),
                   'csw':(0xD5087A40,0),'cisw':(0xD5087E40,0),
                   'ivau':(0xD50B7520,1),'iallu':(0xD508751F,1),
                   'ialluis':(0xD508711F,1),
                   'igvac':(0xD5087660,0),'igsw':(0xD5087680,0),
                   'igdvac':(0xD50876A0,0),'igdsw':(0xD50876C0,0),
                   'cgsw':(0xD5087A80,0),'cgdsw':(0xD5087AC0,0),
                   'cigsw':(0xD5087E80,0),'cigdsw':(0xD5087EC0,0),
                   'civaps':(0xD5087F20,0),'cigdvaps':(0xD5087FA0,0),
                   'zgbva':(0xD50B74A0,0),'gbva':(0xD50B74E0,0),
                   'cgvac':(0xD50B7A60,0),'cgdvac':(0xD50B7AA0,0),
                   'cvaoc':(0xD50B7B00,0),'cgdvaoc':(0xD50B7BE0,0),
                   'cgvap':(0xD50B7C60,0),'cgdvap':(0xD50B7CA0,0),
                   'cgvadp':(0xD50B7D60,0),'cgdvadp':(0xD50B7DA0,0),
                   'cigvac':(0xD50B7E60,0),'cigdvac':(0xD50B7EA0,0),
                   'civaoc':(0xD50B7F00,0),'cigdvaoc':(0xD50B7FE0,0),
                   'cipae':(0xD50C7E00,0),'cigdpae':(0xD50C7EE0,0),
                   'cipapa':(0xD50E7E20,0),'cigdpapa':(0xD50E7EA0,0)}
            is_ic = 1 if mn == 'ic' else 0
            need(1)
            if t(0) not in ops or ops[t(0)][1] != is_ic:
                raise Bad("%s: unsupported op '%s'" % (mn, t(0)))
            w = ops[t(0)][0]
            if w & 31 == 31:
                if n != 1: raise Bad('%s %s: no register' % (mn, t(0)))
                return 0, [w], ''
            if n != 2: raise Bad('%s: bad operand count' % mn)
            r1, sp1, i64_1 = reg(1)
            if not i64_1: raise Bad('%s: want x register' % mn)
            return 0, [w | r1], ''
        # decode phase59: SYS/SYSL 通用形与 AT/TLBI/PLBI/GIC/GICR/
        # APAS/GCS/TRCIT 命名形同步 C (phase41/42 此前只落 C,
        # Rust/Python 整面 Miss); 执行 EL0 UNDEF 不冒充可执行;
        # at/tlbi 寄存器形精确 2 操作数 (C 同轮修静默吞)
        if mn in ('sys','sysl'):
            is_l = mn == 'sysl'; base = 1 if is_l else 0
            if n not in (base + 4, base + 5):
                raise Bad('%s: bad operands' % mn)
            rt = 31
            if is_l:
                if n != 5: raise Bad('sysl: bad operands')
                rt, sp1, i64_1 = reg(0)
                if sp1 or not i64_1: raise Bad('sysl: want x register')
            v = [0, 0, 0, 0]
            for i in range(4):
                tt = t(base + i)
                if i in (1, 2):
                    if not tt.startswith('c'):
                        raise Bad("%s: bad c register '%s'" % (mn, tt))
                    v[i] = parse_expr(tt[1:], syms, pass_)
                    if v[i] is None or v[i] > 15:
                        raise Bad("%s: bad c register '%s'" % (mn, tt))
                else:
                    v[i] = parse_expr(tt, syms, pass_)
                    if v[i] is None or v[i] > 7:
                        raise Bad("%s: bad imm '%s'" % (mn, tt))
            if not is_l and n == 5:
                rt, sp1, i64_1 = reg(4)
                if sp1 or not i64_1: raise Bad('sys: want x register')
            return 0, [0xD5080000 | (0x00200000 if is_l else 0) |
                       (v[0] << 16) | (v[1] << 12) | (v[2] << 8) |
                       (v[3] << 5) | rt], ''
        if mn in ('at','tlbi'):
            AT_OPS = {
                   's1e1r':0xD5087800,'s1e1w':0xD5087820,'s1e0r':0xD5087840,
                   's1e0w':0xD5087860,'s1e1rp':0xD5087900,'s1e1wp':0xD5087920,
                   's12e1r':0xD50C7880,'s12e1w':0xD50C78A0,'s12e0r':0xD50C78C0,
                   's12e0w':0xD50C78E0,'s1e2r':0xD50C7800,'s1e2w':0xD50C7820,
                   's1e3r':0xD50E7800,'s1e3w':0xD50E7820,'s1e1a':0xD5087940,
                   's1e2a':0xD50C7940,'s1e3a':0xD50E7940}
            TLBI_OPS = {
                   'vmalle1is':(0xD508831F,0),'vmalle1':(0xD508871F,0),'alle2is':(0xD50C831F,0),
                   'alle2':(0xD50C871F,0),'alle3is':(0xD50E831F,0),'alle3':(0xD50E871F,0),
                   'alle1is':(0xD50C839F,0),'alle1':(0xD50C879F,0),'vmalls12e1is':(0xD50C83DF,0),
                   'vmalls12e1':(0xD50C87DF,0),'vae1is':(0xD5088320,1),'vae1':(0xD5088720,1),
                   'vae2is':(0xD50C8320,1),'vae2':(0xD50C8720,1),'vae3is':(0xD50E8320,1),
                   'vae3':(0xD50E8720,1),'rvae1is':(0xD5088220,1),'rvae1':(0xD5088620,1),
                   'rvale1is':(0xD50882A0,1),'rvale1':(0xD50886A0,1),'aside1is':(0xD5088340,1),
                   'aside1':(0xD5088740,1),'vaae1is':(0xD5088360,1),'vaae1':(0xD5088760,1),
                   'ipas2e1is':(0xD50C8020,1),'ipas2e1':(0xD50C8420,1),'ipas2le1is':(0xD50C80A0,1),
                   'ipas2le1':(0xD50C84A0,1),'ripas2e1is':(0xD50C8040,1),'ripas2e1':(0xD50C8440,1),
                   'vale1is':(0xD50883A0,1),'vale1':(0xD50887A0,1),'vale2is':(0xD50C83A0,1),
                   'vale2':(0xD50C87A0,1),'vale3is':(0xD50E83A0,1),'vale3':(0xD50E87A0,1),
                   'vmalle1os':(0xD508811F,0),'vae1os':(0xD5088120,1),'aside1os':(0xD5088140,1),
                   'vaae1os':(0xD5088160,1),'vale1os':(0xD50881A0,1),'vaale1os':(0xD50881E0,1),
                   'rvaae1is':(0xD5088260,1),'rvaale1is':(0xD50882E0,1),'vaale1is':(0xD50883E0,1),
                   'rvae1os':(0xD5088520,1),'rvaae1os':(0xD5088560,1),'rvale1os':(0xD50885A0,1),
                   'rvaale1os':(0xD50885E0,1),'rvaae1':(0xD5088660,1),'rvaale1':(0xD50886E0,1),
                   'vaale1':(0xD50887E0,1),'vmalle1osnxs':(0xD508911F,0),'vae1osnxs':(0xD5089120,1),
                   'aside1osnxs':(0xD5089140,1),'vaae1osnxs':(0xD5089160,1),'vale1osnxs':(0xD50891A0,1),
                   'vaale1osnxs':(0xD50891E0,1),'rvae1isnxs':(0xD5089220,1),'rvaae1isnxs':(0xD5089260,1),
                   'rvale1isnxs':(0xD50892A0,1),'rvaale1isnxs':(0xD50892E0,1),'vmalle1isnxs':(0xD508931F,0),
                   'vae1isnxs':(0xD5089320,1),'aside1isnxs':(0xD5089340,1),'vaae1isnxs':(0xD5089360,1),
                   'vale1isnxs':(0xD50893A0,1),'vaale1isnxs':(0xD50893E0,1),'rvae1osnxs':(0xD5089520,1),
                   'rvaae1osnxs':(0xD5089560,1),'rvale1osnxs':(0xD50895A0,1),'rvaale1osnxs':(0xD50895E0,1),
                   'rvae1nxs':(0xD5089620,1),'rvaae1nxs':(0xD5089660,1),'rvale1nxs':(0xD50896A0,1),
                   'rvaale1nxs':(0xD50896E0,1),'vae1nxs':(0xD5089720,1),'aside1nxs':(0xD5089740,1),
                   'vaae1nxs':(0xD5089760,1),'vale1nxs':(0xD50897A0,1),'vaale1nxs':(0xD50897E0,1),
                   'ripas2le1is':(0xD50C80C0,1),'alle2os':(0xD50C811F,0),'vae2os':(0xD50C8120,1),
                   'alle1os':(0xD50C819F,0),'vale2os':(0xD50C81A0,1),'vmalls12e1os':(0xD50C81DF,0),
                   'rvae2is':(0xD50C8220,1),'vmallws2e1is':(0xD50C825F,0),'rvale2is':(0xD50C82A0,1),
                   'ipas2e1os':(0xD50C8400,1),'ripas2e1os':(0xD50C8460,1),'ipas2le1os':(0xD50C8480,1),
                   'ripas2le1':(0xD50C84C0,1),'ripas2le1os':(0xD50C84E0,1),'rvae2os':(0xD50C8520,1),
                   'vmallws2e1os':(0xD50C855F,0),'rvale2os':(0xD50C85A0,1),'rvae2':(0xD50C8620,1),
                   'rvale2':(0xD50C86A0,1),'ipas2e1isnxs':(0xD50C9020,1),'ripas2e1isnxs':(0xD50C9040,1),
                   'ipas2le1isnxs':(0xD50C90A0,1),'ripas2le1isnxs':(0xD50C90C0,1),'alle2osnxs':(0xD50C911F,0),
                   'vae2osnxs':(0xD50C9120,1),'alle1osnxs':(0xD50C919F,0),'vale2osnxs':(0xD50C91A0,1),
                   'vmalls12e1osnxs':(0xD50C91DF,0),'rvae2isnxs':(0xD50C9220,1),'vmallws2e1isnxs':(0xD50C925F,0),
                   'rvale2isnxs':(0xD50C92A0,1),'alle2isnxs':(0xD50C931F,0),'vae2isnxs':(0xD50C9320,1),
                   'alle1isnxs':(0xD50C939F,0),'vale2isnxs':(0xD50C93A0,1),'vmalls12e1isnxs':(0xD50C93DF,0),
                   'ipas2e1osnxs':(0xD50C9400,1),'ipas2e1nxs':(0xD50C9420,1),'ripas2e1nxs':(0xD50C9440,1),
                   'ripas2e1osnxs':(0xD50C9460,1),'ipas2le1osnxs':(0xD50C9480,1),'ipas2le1nxs':(0xD50C94A0,1),
                   'ripas2le1nxs':(0xD50C94C0,1),'ripas2le1osnxs':(0xD50C94E0,1),'rvae2osnxs':(0xD50C9520,1),
                   'vmallws2e1osnxs':(0xD50C955F,0),'rvale2osnxs':(0xD50C95A0,1),'rvae2nxs':(0xD50C9620,1),
                   'rvale2nxs':(0xD50C96A0,1),'vae2nxs':(0xD50C9720,1),'vale2nxs':(0xD50C97A0,1),
                   'alle3os':(0xD50E811F,0),'vae3os':(0xD50E8120,1),'vale3os':(0xD50E81A0,1),
                   'rvae3is':(0xD50E8220,1),'rvale3is':(0xD50E82A0,1),'rpaos':(0xD50E8460,1),
                   'rpalos':(0xD50E84E0,1),'rvae3os':(0xD50E8520,1),'rvale3os':(0xD50E85A0,1),
                   'rvae3':(0xD50E8620,1),'rvale3':(0xD50E86A0,1),'alle3osnxs':(0xD50E911F,0),
                   'vae3osnxs':(0xD50E9120,1),'vale3osnxs':(0xD50E91A0,1),'rvae3isnxs':(0xD50E9220,1),
                   'rvale3isnxs':(0xD50E92A0,1),'alle3isnxs':(0xD50E931F,0),'vae3isnxs':(0xD50E9320,1),
                   'vale3isnxs':(0xD50E93A0,1),'rvae3osnxs':(0xD50E9520,1),'rvale3osnxs':(0xD50E95A0,1),
                   'rvae3nxs':(0xD50E9620,1),'rvale3nxs':(0xD50E96A0,1),'vae3nxs':(0xD50E9720,1),
                   'vale3nxs':(0xD50E97A0,1)}
            need(1)
            if mn == 'at':
                if t(0) not in AT_OPS:
                    raise Bad("at: unsupported op '%s'" % t(0))
                w, has_reg = AT_OPS[t(0)], 1
            else:
                if t(0) not in TLBI_OPS:
                    raise Bad("tlbi: unsupported op '%s'" % t(0))
                w, has_reg = TLBI_OPS[t(0)]
            if not has_reg:
                if n != 1: raise Bad('%s %s: no register' % (mn, t(0)))
                return 0, [w], ''
            if n != 2: raise Bad('%s: bad operand count' % mn)
            r1, sp1, i64_1 = reg(1)
            if sp1 or not i64_1: raise Bad('%s: want x register' % mn)
            return 0, [(w & ~31) | r1], ''
        if mn in ('plbi','gic','gicr','trcit','gcspushm','gcsss1',
                  'apas','gcspopm','gcsss2'):
            # kind: 0=op,Xt 1=op 无寄存器 2=Xt 单操作数 3=Xt,op
            NAMED = {
                   ('plbi','vmalle1os'):(0xD508A11F,1),('plbi','perme1os'):(0xD508A120,0),
                   ('plbi','aside1os'):(0xD508A140,0),('plbi','permae1os'):(0xD508A160,0),
                   ('plbi','vmalle1is'):(0xD508A31F,1),('plbi','perme1is'):(0xD508A320,0),
                   ('plbi','aside1is'):(0xD508A340,0),('plbi','permae1is'):(0xD508A360,0),
                   ('plbi','perme1'):(0xD508A720,0),('plbi','aside1'):(0xD508A740,0),
                   ('plbi','permae1'):(0xD508A760,0),('plbi','vmalle1osnxs'):(0xD508A91F,1),
                   ('plbi','perme1osnxs'):(0xD508A920,0),('plbi','aside1osnxs'):(0xD508A940,0),
                   ('plbi','permae1osnxs'):(0xD508A960,0),('plbi','vmalle1isnxs'):(0xD508AB1F,1),
                   ('plbi','perme1isnxs'):(0xD508AB20,0),('plbi','aside1isnxs'):(0xD508AB40,0),
                   ('plbi','permae1isnxs'):(0xD508AB60,0),('plbi','perme1nxs'):(0xD508AF20,0),
                   ('plbi','aside1nxs'):(0xD508AF40,0),('plbi','permae1nxs'):(0xD508AF60,0),
                   ('gic','cddis'):(0xD508C100,0),('gic','cden'):(0xD508C120,0),
                   ('gic','cdpri'):(0xD508C140,0),('gic','cdaff'):(0xD508C160,0),
                   ('gic','cdpend'):(0xD508C180,0),('gic','cdrcfg'):(0xD508C1A0,0),
                   ('gic','cddi'):(0xD508C200,0),('gic','cdhm'):(0xD508C220,0),
                   ('trcit',''):(0xD50B72E0,2),('gcspushm',''):(0xD50B7700,2),
                   ('gcsss1',''):(0xD50B7740,2),('plbi','alle2os'):(0xD50CA11F,1),
                   ('plbi','perme2os'):(0xD50CA120,0),('plbi','alle1os'):(0xD50CA19F,1),
                   ('plbi','alle2is'):(0xD50CA31F,1),('plbi','perme2is'):(0xD50CA320,0),
                   ('plbi','alle1is'):(0xD50CA39F,1),('plbi','perme2'):(0xD50CA720,0),
                   ('plbi','alle2osnxs'):(0xD50CA91F,1),('plbi','perme2osnxs'):(0xD50CA920,0),
                   ('plbi','alle1osnxs'):(0xD50CA99F,1),('plbi','alle2isnxs'):(0xD50CAB1F,1),
                   ('plbi','perme2isnxs'):(0xD50CAB20,0),('plbi','alle1isnxs'):(0xD50CAB9F,1),
                   ('plbi','perme2nxs'):(0xD50CAF20,0),('gic','vddis'):(0xD50CC100,0),
                   ('gic','vden'):(0xD50CC120,0),('gic','vdpri'):(0xD50CC140,0),
                   ('gic','vdaff'):(0xD50CC160,0),('gic','vdpend'):(0xD50CC180,0),
                   ('gic','vdrcfg'):(0xD50CC1A0,0),('gic','vddi'):(0xD50CC200,0),
                   ('gic','vdhm'):(0xD50CC220,0),('apas',''):(0xD50E7000,2),
                   ('plbi','perme3os'):(0xD50EA120,0),('plbi','perme3is'):(0xD50EA320,0),
                   ('plbi','perme3'):(0xD50EA720,0),('plbi','perme3osnxs'):(0xD50EA920,0),
                   ('plbi','perme3isnxs'):(0xD50EAB20,0),('plbi','perme3nxs'):(0xD50EAF20,0),
                   ('gic','lddis'):(0xD50EC100,0),('gic','lden'):(0xD50EC120,0),
                   ('gic','ldpri'):(0xD50EC140,0),('gic','ldaff'):(0xD50EC160,0),
                   ('gic','ldpend'):(0xD50EC180,0),('gic','ldrcfg'):(0xD50EC1A0,0),
                   ('gic','lddi'):(0xD50EC200,0),('gic','ldhm'):(0xD50EC220,0),
                   ('gicr','cdia'):(0xD528C300,3),('gicr','cdnmia'):(0xD528C320,3),
                   ('gcspopm',''):(0xD52B7720,2),('gcsss2',''):(0xD52B7760,2)}
            for (m2, op), (w, kind) in NAMED.items():
                if mn != m2: continue
                if kind == 2:
                    if n != 1: raise Bad('%s: bad operand count' % mn)
                    r1, sp1, i64_1 = reg(0)
                    if sp1 or not i64_1:
                        raise Bad('%s: want x register' % mn)
                    return 0, [w | r1], ''
                if kind == 3:
                    if n != 2 or t(1) != op: continue
                    r1, sp1, i64_1 = reg(0)
                    if sp1 or not i64_1:
                        raise Bad('%s: want x register' % mn)
                    return 0, [w | r1], ''
                if n < 1 or t(0) != op: continue
                if kind == 1:
                    if n != 1:
                        raise Bad('%s %s: no register' % (mn, op))
                    return 0, [w], ''
                if n != 2: raise Bad('%s: bad operand count' % mn)
                r1, sp1, i64_1 = reg(1)
                if sp1 or not i64_1: raise Bad('%s: want x register' % mn)
                return 0, [w | r1], ''
            raise Bad('%s: unsupported op' % mn)
        # decode phase52: prfm literal/寄存器偏移/rprfm 同 C
        if mn == 'rprfm':
            rprf = {'pldkeep':0,'pstkeep':1,'pldstrm':4,'pststrm':5}
            if n != 3 or pre or post or '[' not in rest:
                raise Bad('rprfm: want #imm6, xm, [xn]')
            if t(0).startswith('#'):
                v = parse_expr(t(0), syms, pass_)
                if v is None or v > 63: raise Bad('rprfm: bad imm6')
            elif t(0) in rprf: v = rprf[t(0)]
            else: raise Bad("rprfm: bad prfop '%s'" % t(0))
            xm, sp1, i64_1 = reg(1); rn, sp2, i64_2 = reg(2)
            if sp1 or not i64_1 or not i64_2 or (not sp2 and rn == 31):
                raise Bad('rprfm: bad register')
            opt = 2 | ((v >> 5) << 2) | ((v >> 4) & 1); sbit = (v >> 3) & 1
            return 0, [0xF8A00000 | (xm << 16) | (opt << 13) | (sbit << 12) |
                       (2 << 10) | (rn << 5) | (24 | (v & 7))], ''
        if mn in ('prfm','prfum'):
            prf = {'pldl1keep':0,'pldl1strm':1,'pldl2keep':2,'pldl2strm':3,
                   'pldl3keep':4,'pldl3strm':5,'pldslckeep':6,'pldslcstrm':7,
                   'plil1keep':8,'plil1strm':9,'plil2keep':10,'plil2strm':11,
                   'plil3keep':12,'plil3strm':13,'plislckeep':14,'plislcstrm':15,
                   'pstl1keep':16,'pstl1strm':17,'pstl2keep':18,'pstl2strm':19,
                   'pstl3keep':20,'pstl3strm':21,'pstslckeep':22,'pstslcstrm':23,
                   'ir':24}
            need(2)
            if t(0).startswith('#'):
                v = parse_expr(t(0), syms, pass_)
                if v is None or v > 31: raise Bad('prfm: bad prfop')
                op = v
            elif t(0) in prf: op = prf[t(0)]
            else: raise Bad("prfm: bad prfop '%s'" % t(0))
            if '[' not in rest:
                if mn != 'prfm' or n != 2:
                    raise Bad('%s: no literal form' % mn)
                v = parse_expr(t(1), syms, pass_)
                if v is None:
                    raise Bad("prfm: unknown literal label '%s'" % t(1))
                return 0, one(18, [3, op, to_u64(s64(v) - pos)]), ''
            if pre or post or n > 4: raise Bad('%s: bad operands' % mn)
            rn, sp2, i64_2 = reg(1)
            if not i64_2 or (not sp2 and rn == 31):
                raise Bad('%s: base must be x register or sp' % mn)
            if n >= 3 and not t(2).startswith('#') and parse_reg(t(2)) is not None:
                if mn != 'prfm': raise Bad('prfum: no register-offset form')
                rm, sp3, i64_3 = reg(2)
                if sp3: raise Bad('prfm: bad offset register')
                if n >= 4:
                    z = parse_extend(t(3))
                    if z: opt, amt = z
                    else:
                        z = parse_shift(t(3))
                        if not z or z[0] != 0:
                            raise Bad('prfm: bad register-offset suffix')
                        opt, amt = 3, z[1]
                    if opt not in (2, 3, 6, 7):
                        raise Bad('prfm: extend not valid')
                    if ((opt in (2, 6)) == bool(i64_3)) or amt not in (0, 3):
                        raise Bad('prfm: register-offset mismatch')
                    sbit = 1 if amt else 0
                else:
                    if not i64_3: raise Bad('prfm: w offset needs uxtw/sxtw')
                    opt, sbit = 3, 0
                return 0, [0xF8A00000 | (rm << 16) | (opt << 13) |
                           (sbit << 12) | (2 << 10) | (rn << 5) | op], ''
            o = 0
            if n >= 4: raise Bad('%s: bad operands' % mn)
            if n >= 3:
                # decode phase62: prfm :lo12: (prfum/未对齐拒)
                z = parse_expr_mod(t(2), syms, pass_, mn == 'prfm', False)
                if z is None: raise Bad('prfm: bad offset')
                v, mod_kind = z
                o = v if v < (1 << 63) else v - (1 << 64)
                if mod_kind and o & 7: raise Bad('prfm: :lo12: unaligned')
            if mn == 'prfum' or o < 0 or o & 7:
                if o < -256 or o > 255: raise Bad('prfum: offset range')
                return 0, [0xF8800000 | ((o & 0x1FF) << 12) | (rn << 5) | op], ''
            if o > 32760: raise Bad('prfm: offset range')
            return 0, [0xF9800000 | ((o >> 3) << 10) | (rn << 5) | op], ''
        if mn in ('adc','adcs','sbc','sbcs','ngc','ngcs'):
            is_ngc = mn.startswith('ngc')
            op = 1 if mn.startswith('s') or is_ngc else 0
            sbit = 1 if mn.endswith('s') else 0
            if is_ngc:
                need(2); rd,_,i64_1 = reg(0); rm = reg(1)[0]; rn = 31
            else:
                need(3); rd,_,i64_1 = reg(0); rn = reg(1)[0]; rm = reg(2)[0]
            return 0, [(i64_1 << 31) | (op << 30) | (sbit << 29) | 0x1A000000 |
                       (rm << 16) | (rn << 5) | rd], ''
        if mn in ('neg','negs','mvn'):
            need(2); rd,_,i64_1 = reg(0); rm = reg(1)[0]
            shift = amt = 0
            if n >= 3:
                z = parse_shift(t(2))
                if z: shift, amt = z
            if mn == 'mvn':
                return 0, [(i64_1 << 31) | 0x2A200000 | (shift << 22) |
                           (rm << 16) | (amt << 10) | (31 << 5) | rd], ''
            return 0, [(i64_1 << 31) | (1 << 30) |
                       ((1 << 29) if mn == 'negs' else 0) | 0x0B000000 |
                       (shift << 22) | (rm << 16) | (amt << 10) | (31 << 5) | rd], ''
        if mn in ('ccmp','ccmn'):
            need(4); rn,_,i64_1 = reg(0)
            cc = cond_code(t(3))
            if cc < 0: raise Bad('ccmp: bad condition')
            v = parse_expr(t(2), syms, pass_)
            if v is None or v > 15: raise Bad('ccmp: bad nzcv')
            nzcv = v
            if t(1).startswith('#'):
                v = parse_expr(t(1), syms, pass_)
                if v is None or v > 31: raise Bad('ccmp: bad imm5')
                return 0, [(i64_1 << 31) |
                           (0x7A400800 if mn=='ccmp' else 0x3A400800) |
                           (v << 16) | (cc << 12) | (rn << 5) | nzcv], ''
            rm = reg(1)[0]
            return 0, [(i64_1 << 31) |
                       (0x7A400000 if mn=='ccmp' else 0x3A400000) |
                       (rm << 16) | (cc << 12) | (rn << 5) | nzcv], ''
        if mn == 'mov' and '[' in rest:
            parts = [x.strip() for x in rest.split(',')]
            if len(parts) != 2: raise Bad('mov: bad operand')
            import re as _re
            def lane(s2):
                m = _re.fullmatch(r'v(\d+)\.([bhsd])\[(\d+)\]', s2)
                if not m or int(m.group(1)) > 31: return None
                return int(m.group(1)), m.group(2), int(m.group(3))
            def copy(q, el, idx, imm4, rn, rd):
                esz = {'b':8,'h':16,'s':32,'d':64}[el]
                if idx > 128 // esz - 1: raise Bad('ins: lane 索引越界')
                sh = {8:1,16:2,32:3,64:4}[esz]
                imm5 = (idx << sh) | (1 << (sh - 1))
                return [(q << 30) | 0x0E000000 | (imm5 << 16) | (imm4 << 11) |
                        (1 << 10) | (rn << 5) | rd]
            la, lb = lane(parts[0]), lane(parts[1])
            if la:
                z = parse_reg(parts[1])
                if z is None: raise Bad("bad register '%s'" % parts[1])
                if (la[1] == 'd') != parts[1].startswith('x'):
                    raise Bad('ins: D 元素用 x 源, B/H/S 元素用 w 源')
                return 0, copy(1, la[1], la[2], 3, z[0], la[0]), ''
            if lb:
                if lb[1] not in ('s','d'):
                    raise Bad('mov: B/H lane 到 GPR 无 MOV 别名, 请用 umov')
                z = parse_reg(parts[0])
                if z is None: raise Bad("bad register '%s'" % parts[0])
                q = 1 if parts[0].startswith('x') else 0
                if lb[1] == 'd' and not q: raise Bad('mov: D 元素要求 Xd')
                return 0, copy(q, lb[1], lb[2], 7, lb[0], z[0]), ''
            raise Bad('mov: bad operand')
        if mn in ('svc','hlt','brk'):
            base = 0xD4000001 if mn=='svc' else (0xD4200000 if mn=='brk' else 0xD4400000)
            need(1); v = imm(0)
            return 0, [(base | ((v & 0xFFFF) << 5)) & M32], ''
        if mn == 'ret':
            z = parse_reg(t(0)) if n >= 1 else None
            r1 = z[0] if z else 30
            return 0, one(9, [2, r1]), ''
        if mn in ('br','blr'):
            need(1); r1 = reg(0)[0]
            return 0, one(9, [1 if mn=='blr' else 0, r1]), ''
        if mn in ('b','bl'):
            need(1); off = rel(0)
            if off & 3: raise Bad('branch target not aligned (off=%d pos=%d)' % (off, pos))
            return 0, one(5, [1 if mn=='bl' else 0, to_u64(off)]), ''
        if mn.startswith('b.'):
            cc = cond_code(mn[2:])
            if cc >= 0:
                need(1); off = rel(0)
                return 0, one(6, [cc, to_u64(off)]), ''
        if mn in ('cbz','cbnz'):
            need(2); r1,_,i64_1 = reg(0); off = rel(1)
            return 0, one(7, [i64_1, 1 if mn=='cbnz' else 0, r1, to_u64(off)]), ''
        if mn in ('tbz','tbnz'):
            need(3); r1 = reg(0)[0]
            v = parse_expr(t(1), syms, pass_)
            if v is None: raise Bad('tbz: bad bit')
            bit = v & U64; o = rel(2)
            if bit > 63: raise Bad('tbz bit > 63')
            return 0, one(8, [1 if mn=='tbnz' else 0, bit, r1, to_u64(o)]), ''
        if mn in ('adr','adrp'):
            # decode phase62: 精确 2 + 不许 sp/w 同 C
            if n != 2: raise Bad('%s: bad operand' % mn)
            rd, sp1, i64_1 = reg(0)
            if sp1 or not i64_1: raise Bad('%s: bad operand' % mn)
            v = parse_expr(t(1), syms, pass_)
            if v is None: raise Bad('adr: unknown label')
            is_adrp = mn == 'adrp'
            off = (s64(v & ~0xFFF) - (pos & ~0xFFF)) if is_adrp else (s64(v) - pos)
            return 0, one(4, [int(is_adrp), rd, to_u64(off)]), ''
        if mn in ('movz','movk','movn'):
            opc = 2 if mn=='movz' else (3 if mn=='movk' else 0)
            hw = 0
            if n not in (2,3): raise Bad('%s: bad operand count' % mn)
            rd,sp1,i64_1 = reg(0)
            # decode phase62: :abs_g*_nc:/:abs_g3: 隐含 hw
            z = parse_expr_mod(t(1), syms, pass_, False, True)
            if z is None: raise Bad('%s: bad immediate' % mn)
            v, mod_kind = z
            if sp1: raise Bad('%s: bad operand' % mn)
            if mod_kind:
                if n == 3: raise Bad('%s: modifier with shift' % mn)
                hw = mod_kind - 2
                if hw >= (4 if i64_1 else 2):
                    raise Bad('%s: modifier hw out of range' % mn)
                return 0, one(1, [i64_1, opc, rd, v, hw]), ''
            if n == 3:
                z = parse_shift(t(2))
                if not z or z[0] != 0 or z[1] % 16 or z[1] >= (64 if i64_1 else 32):
                    raise Bad('%s: bad shift' % mn)
                hw = z[1] // 16
            return 0, one(1, [i64_1, opc, rd, v, hw]), ''
        if mn == 'mov':
            # decode phase61: 优选形同 C phase49 (单块 MOVZ 含 hw>0/
            # 取反单块 MOVN/位掩码 ORR nz>=2), sp 立即数与 w 超宽
            # 拒绝, 精确 2 操作数; 此前多字序列/sp 误放行/w 截断
            if n != 2: raise Bad('mov: bad operand count')
            rd,sp1,i64_1 = reg(0)
            if t(1).startswith('#'):
                if sp1: raise Bad('mov: sp must not take immediate')
                v = imm(1)
                if not i64_1 and v > 0xFFFFFFFF and (v >> 32) != 0xFFFFFFFF:
                    raise Bad('mov: immediate out of range')
                mask = U64 if i64_1 else 0xFFFFFFFF
                v &= mask; inv = (~v) & mask
                halves = 4 if i64_1 else 2
                nz = [(v >> (16*h)) & 0xFFFF for h in range(halves)]
                if sum(1 for x in nz if x) <= 1:
                    fh = next((h for h in range(halves) if nz[h]), 0)
                    return 0, one(1, [i64_1, 2, rd, nz[fh], fh]), ''
                inz = [(inv >> (16*h)) & 0xFFFF for h in range(halves)]
                if sum(1 for x in inz if x) <= 1:
                    fh = next((h for h in range(halves) if inz[h]), 0)
                    return 0, one(1, [i64_1, 0, rd, inz[fh], fh]), ''
                if encode_bitmask(v, bool(i64_1)) is not None:
                    return 0, one(2, [i64_1, 1, rd, 31, v]), ''
                ws = []; first = True
                for h in range(halves):
                    if not nz[h]: continue
                    ws += one(1, [i64_1, 2 if first else 3, rd, nz[h], h])
                    first = False
                return 0, ws, ''
            z = parse_reg(t(1))
            if z is None: raise Bad('mov: bad operand')
            r2, sp2, i64_2 = z
            if i64_2 != i64_1: raise Bad('mov: register width mismatch')
            if sp1 or sp2: return 0, one(0, [i64_1, 0, 0, rd, r2, 0, 0]), ''
            return 0, one(10, [i64_1, 1, 0, 0, 0, r2, 31, rd]), ''
        if mn.startswith('add') or mn.startswith('sub') or mn in ('cmp','cmn'):
            is_cmp = mn in ('cmp','cmn')
            is_sub = mn.startswith('s') or is_cmp
            s_ = 1 if (mn in ('adds','subs') or is_cmp) else 0
            if mn == 'cmn': is_sub = False
            need(2)
            if is_cmp:
                rn,sp1,i64_1 = reg(0); rd = 31; sp_any = bool(sp1)
            else:
                need(3); rd,sp1,i64_1 = reg(0); rn,sp2,i64_2 = reg(1)
                if i64_2 != i64_1: raise Bad('%s: register width mismatch' % mn)
                if s_ and sp1: raise Bad('%s: Rd must not be sp' % mn)
                sp_any = bool(sp1 or sp2)
            if n not in ((2, 3) if is_cmp else (3, 4)):
                raise Bad('%s: bad operand count' % mn)
            oi = 1 if is_cmp else 2
            if t(oi).startswith('#') or t(oi).startswith(':'):
                # decode phase61: 负立即数翻转/lsl #12 校验同 C
                # phase49; 此前负数误拒、#1,lsl#12 编 imm0、
                # lsl#24/asr/多余操作数静默吞
                # decode phase62: :lo12: 只许 add 本体
                base = 2 if is_cmp else 3
                if n not in (base, base + 1):
                    raise Bad('%s: bad operand count' % mn)
                shift = 0
                z = parse_expr_mod(t(oi), syms, pass_, mn == 'add', False)
                if z is None: raise Bad('%s: bad immediate' % mn)
                v, mod_kind = z
                if mod_kind and n == base + 1:
                    raise Bad('%s: :lo12: with shift' % mn)
                if n == base + 1:
                    z = parse_shift(t(base))
                    if not z or z[0] != 0 or z[1] not in (0, 12):
                        raise Bad('%s: bad shift' % mn)
                    shift = z[1] // 12
                if s64(v) < 0:
                    mag = (-s64(v)) & U64
                    if shift and mag > 0xFFF:
                        raise Bad('%s: immediate out of range' % mn)
                    v = (mag << 12) if shift else mag
                    is_sub = not is_sub
                elif shift:
                    if v > 0xFFF:
                        raise Bad('%s: immediate out of range' % mn)
                    v <<= 12
                return 0, one(0, [i64_1, int(is_sub), s_, rd, rn, v, shift]), ''
            rm,sp3,i64_3 = reg(oi); shift = 0; amt = 0
            if sp3: raise Bad('%s: bad register' % mn)
            if n > (2 if is_cmp else 3):
                si = 2 if is_cmp else 3
                q = parse_extend(t(si))
                if q:
                    return 0, one(12, [i64_1, int(is_sub), s_, q[0], q[1], rm, rn, rd]), ''
                z = parse_shift(t(si))
                if z:
                    if z[0] == 3 or z[1] >= (64 if i64_1 else 32) or sp_any or i64_3 != i64_1:
                        raise Bad('%s: bad shift/register' % mn)
                    shift, amt = z
            elif sp_any:
                if i64_3 != i64_1: raise Bad('%s: register width mismatch' % mn)
                return 0, one(12, [i64_1, int(is_sub), s_, 3 if i64_1 else 2, 0, rm, rn, rd]), ''
            if i64_3 != i64_1: raise Bad('%s: register width mismatch' % mn)
            return 0, one(11, [i64_1, int(is_sub), s_, shift, amt, rm, rn, rd]), ''
        # ---- 第二片: 尾部分派其余 9 组 ----
        h = mnem_lookup(0, mn)
        if h[0] == 1:
            is_tst = mn == 'tst'
            need(2 if is_tst else 3)
            rd,sp1,i64_1 = reg(0)
            if sp1: raise Bad('%s: bad register' % mn)
            rn = rd; rd = 31
            if not is_tst:
                rn,sp2,i64_2 = reg(1); rd = reg(0)[0]
                if sp2 or i64_2 != i64_1: raise Bad('%s: bad register' % mn)
            oi = 1 if is_tst else 2
            if t(oi).startswith('#'):
                v = imm(oi)
                return 0, one(2, [i64_1, h[2], rd, rn, v]), ''
            rm,sp3,i64_3 = reg(oi); shift = 0; amt = 0
            if sp3 or i64_3 != i64_1: raise Bad('%s: bad register' % mn)
            if n > (2 if is_tst else 3):
                z = parse_shift(t(2 if is_tst else 3))
                if z: shift, amt = z
            return 0, one(10, [i64_1, h[2], h[3], shift, amt, rm, rn, rd]), ''
        if mn in ('lsl','lsr','asr'):
            typ = 0 if mn=='lsl' else (1 if mn=='lsr' else 2)
            need(3); rd,_,i64_1 = reg(0); rn = reg(1)[0]
            if t(2).startswith('#'):
                v = imm(2)
                width = 64 if i64_1 else 32
                sh = v
                if sh >= width: raise Bad('shift amount too large')
                immr, imms = ((width-sh)&(width-1), width-1-sh) if typ==0 else (sh, width-1)
                return 0, one(3, [i64_1, 0 if typ==2 else 2, rd, rn, immr, imms]), ''
            rm = reg(2)[0]
            return 0, one(14, [i64_1, 8+typ, rm, rn, rd]), ''
        if mn in ('udiv','sdiv'):
            need(3); rd,_,i64_1 = reg(0); rn = reg(1)[0]; rm = reg(2)[0]
            return 0, one(14, [i64_1, 2 if mn=='udiv' else 3, rm, rn, rd]), ''
        if mn in ('mul','madd','msub'):
            ra = 31; sub = mn == 'msub'
            need(3); rd,_,i64_1 = reg(0); rn = reg(1)[0]; rm = reg(2)[0]
            if mn == 'madd' or sub: need(4); ra = reg(3)[0]
            return 0, one(15, [i64_1, 0, int(sub), rm, ra, rn, rd]), ''
        h = mnem_lookup(1, mn)
        if h[0] == 1:
            if n != 4: raise Bad('%s: bad operand count' % mn)
            rd,sp1,i64_1 = reg(0); rn,sp2,i64_2 = reg(1); rm,sp3,i64_3 = reg(2)
            if sp1 or sp2 or sp3 or i64_2 != i64_1 or i64_3 != i64_1:
                raise Bad('%s: registers must match width, no sp' % mn)
            cc = cond_code(t(3))
            if cc < 0: raise Bad("bad condition '%s'" % t(3))
            return 0, one(13, [i64_1, h[2], h[3], cc, rm, rn, rd]), ''
        if mn in ('cset','csetm'):
            if n != 2: raise Bad('%s: bad operand count' % mn)
            rd,sp1,i64_1 = reg(0)
            if sp1: raise Bad('%s: bad register' % mn)
            cc = cond_code(t(1))
            if cc < 0: raise Bad('bad condition')
            is_m = mn == 'csetm'
            return 0, one(13, [i64_1, int(is_m), 0 if is_m else 1, cc^1, 31, 31, rd]), ''
        if mn in ('cinc','cinv','cneg'):
            if n != 3: raise Bad('%s: bad operand count' % mn)
            rd,sp1,i64_1 = reg(0); rn,sp2,i64_2 = reg(1)
            if sp1 or sp2 or i64_2 != i64_1:
                raise Bad('%s: registers must match width, no sp' % mn)
            cc = cond_code(t(2))
            if cc < 0: raise Bad('bad condition')
            return 0, one(13, [i64_1, 0 if mn=='cinc' else 1,
                               0 if mn=='cinv' else 1, cc^1, rn, rn, rd]), ''
        # decode phase55: 与 C/Rust 同口径校验 + casp/caspt/
        # cast/ldxp/ldtxr 家族补齐 (此前 cas 前缀误拒/unknown)
        def mem_ok():
            if '[' not in rest or pre or post:
                raise Bad('%s: needs [xn] memory operand, no writeback' % mn)
        def base_ok(b):
            if not b[2] or (not b[1] and b[0] == 31):
                raise Bad('%s: base must be x register or sp' % mn)
        h = mnem_lookup(2, mn)
        if h[0] == 1:
            acq, rel, sz, st = h[5], h[6], h[7], h[3]
            if st and acq: raise Bad("%s: ST* 别名要求 A=0 (Rt=XZR)" % mn)
            mem_ok()
            if st:
                if n != 2: raise Bad('%s: too few operands' % mn)
                q = reg(0); rs, i64_1 = q[0], q[2]; b = reg(1); rn = b[0]; rt = 31
                if q[1] or (h[8] and i64_1):
                    raise Bad('%s: bad source register' % mn)
            else:
                if n != 3: raise Bad('%s: too few operands' % mn)
                q = reg(0); rs, i64_1 = q[0], q[2]
                t_ = reg(1); rt = t_[0]; b = reg(2); rn = b[0]
                if q[1] or t_[1] or i64_1 != t_[2] or (h[8] and i64_1):
                    raise Bad('%s: registers must match width, no sp' % mn)
            base_ok(b)
            if not h[8]: sz = 3 if i64_1 else 2
            return 0, one(20, [sz, acq, rel, rs, h[2], rn, rt]), ''
        h = mnem_lookup(3, mn)
        if h[0] == 1:
            acq, rel, sz = h[5], h[6], h[7]
            if acq or rel: raise Bad("%s: 独占访问无 a/l 后缀 (用 ldaxr/stlxr)" % mn)
            mem_ok()
            if h[2]:
                if n != 2: raise Bad('%s: too few operands' % mn)
                q = reg(0); rt, i64_1 = q[0], q[2]; b = reg(1); rn = b[0]; rs = 31; i64_2 = 0
                if q[1] or (h[8] and i64_1):
                    raise Bad('%s: bad destination register' % mn)
            else:
                if n != 3: raise Bad('%s: too few operands' % mn)
                w_ = reg(0); rs = w_[0]; q = reg(1); rt, i64_2 = q[0], q[2]
                b = reg(2); rn = b[0]; i64_1 = 0
                if w_[1] or q[1] or w_[2] or (h[8] and i64_2):
                    raise Bad('%s: status must be w register, no sp' % mn)
            base_ok(b)
            if not h[8]: sz = (3 if i64_1 else 2) if h[2] else (3 if i64_2 else 2)
            return 0, one(21, [sz, h[2], h[3], rs, rn, rt]), ''
        if mn in ('ldtxr','ldatxr','sttxr','stltxr'):
            mem_ok(); o0 = int(mn in ('ldatxr','stltxr'))
            if mn[0] == 'l':
                if n != 2: raise Bad('%s: too few operands' % mn)
                t_ = reg(0); b = reg(1)
                if t_[1]: raise Bad('%s: bad register/base' % mn)
                base_ok(b)
                return 0, [((3 if t_[2] else 2) << 30) | 0x09000000 |
                           (1 << 22) | (31 << 16) | (o0 << 15) |
                           (31 << 10) | (b[0] << 5) | t_[0]], ''
            if n != 3: raise Bad('%s: too few operands' % mn)
            w_ = reg(0); t_ = reg(1); b = reg(2)
            if w_[1] or t_[1] or w_[2]:
                raise Bad('%s: status must be w register, base x/sp' % mn)
            base_ok(b)
            return 0, [((3 if t_[2] else 2) << 30) | 0x09000000 |
                       (w_[0] << 16) | (o0 << 15) | (31 << 10) |
                       (b[0] << 5) | t_[0]], ''
        if mn in ('caspt','caspat','casplt','caspalt'):
            mem_ok()
            acq = int(mn in ('caspat','caspalt')); rel = int(mn in ('casplt','caspalt'))
            if n != 5: raise Bad('%s: too few operands' % mn)
            r = [reg(i) for i in range(5)]
            if any(q[1] or not q[2] for q in r[:4]) or \
               r[0][0] & 1 or r[2][0] & 1 or r[1][0] != r[0][0]+1 or \
               r[3][0] != r[2][0]+1 or r[0][0] > 30 or r[2][0] > 30:
                raise Bad('caspt: X reg pair must be even/contiguous')
            base_ok(r[4])
            return 0, [0x49800000 | (acq << 22) | (r[0][0] << 16) |
                       (rel << 15) | (31 << 10) | (r[4][0] << 5) | r[2][0]], ''
        if mn in ('cast','casat','caslt','casalt'):
            mem_ok()
            acq = int(mn in ('casat','casalt')); rel = int(mn in ('caslt','casalt'))
            if n != 3: raise Bad('%s: too few operands' % mn)
            q = reg(0); t_ = reg(1); b = reg(2)
            if q[1] or t_[1] or not q[2] or not t_[2]:
                raise Bad('cast: only x form exists, base x/sp')
            base_ok(b)
            return 0, [0xc9800000 | (acq << 22) | (q[0] << 16) |
                       (rel << 15) | (31 << 10) | (b[0] << 5) | t_[0]], ''
        if mn.startswith('casp'):
            ok, acq, rel, sz, fixed = suffix(mn[4:], 3)
            if not ok or fixed: raise Bad('bad CASP suffix')
            mem_ok()
            if n != 5: raise Bad('%s: too few operands' % mn)
            r = [reg(i) for i in range(5)]
            if any(q[1] for q in r[:4]) or r[0][0] & 1 or r[2][0] & 1 or \
               r[1][0] != r[0][0]+1 or r[3][0] != r[2][0]+1 or \
               r[0][0] > 30 or r[2][0] > 30 or \
               any(q[2] != r[0][2] for q in r[1:4]):
                raise Bad('casp: reg pair must be even/contiguous')
            base_ok(r[4])
            return 0, [((1 if r[0][2] else 0) << 30) | (0x08 << 24) |
                       (acq << 22) | (1 << 21) | (r[0][0] << 16) |
                       (rel << 15) | (31 << 10) | (r[4][0] << 5) | r[2][0]], ''
        if mn in ('ldxp','ldaxp','stxp','stlxp'):
            mem_ok(); o0 = int(mn in ('ldaxp','stlxp'))
            if mn[0] == 'l':
                if n != 3: raise Bad('%s: too few operands' % mn)
                t_ = reg(0); t2 = reg(1); b = reg(2)
                if t_[1] or t2[1] or t_[2] != t2[2]:
                    raise Bad('%s: reg pair width mismatch/base' % mn)
                base_ok(b)
                return 0, [((3 if t_[2] else 2) << 30) | (0x08 << 24) |
                           (1 << 22) | (1 << 21) | (31 << 16) | (o0 << 15) |
                           (t2[0] << 10) | (b[0] << 5) | t_[0]], ''
            if n != 4: raise Bad('%s: too few operands' % mn)
            w_ = reg(0); t_ = reg(1); t2 = reg(2); b = reg(3)
            if w_[1] or t_[1] or t2[1] or w_[2] or t_[2] != t2[2]:
                raise Bad('%s: status w, reg pair width mismatch/base' % mn)
            base_ok(b)
            return 0, [((3 if t_[2] else 2) << 30) | (0x08 << 24) |
                       (1 << 21) | (w_[0] << 16) | (o0 << 15) |
                       (t2[0] << 10) | (b[0] << 5) | t_[0]], ''
        if mn.startswith('cas'):
            ok, acq, rel, sz, fixed = suffix(mn[3:], 3)
            if not ok: raise Bad('bad CAS suffix')
            mem_ok()
            if n != 3: raise Bad('%s: too few operands' % mn)
            q = reg(0); t_ = reg(1); b = reg(2)
            if q[1] or t_[1] or q[2] != t_[2] or (fixed and q[2]):
                raise Bad('%s: registers must match width, no sp, base x/sp' % mn)
            base_ok(b)
            if not fixed: sz = 3 if q[2] else 2
            return 0, one(22, [sz, acq, rel, q[0], b[0], t_[0]]), ''
        # decode phase56: ordered/RCpc 家族 (此前三方汇编全缺)
        ORD = {'ldar':(0x08DFFC00,-1),'ldarb':(0x08DFFC00,0),
               'ldarh':(0x08DFFC00,1),'stlr':(0x089FFC00,-1),
               'stlrb':(0x089FFC00,0),'stlrh':(0x089FFC00,1),
               'ldlar':(0x08DF7C00,-1),'ldlarb':(0x08DF7C00,0),
               'ldlarh':(0x08DF7C00,1),'stllr':(0x089F7C00,-1),
               'stllrb':(0x089F7C00,0),'stllrh':(0x089F7C00,1),
               'ldapr':(0x38BFC000,-1),'ldaprb':(0x38BFC000,0),
               'ldaprh':(0x38BFC000,1)}
        UNC = {'ldapur':(-1,1),'ldapurb':(0,1),'ldapurh':(1,1),
               'ldapursb':(0,2),'ldapursh':(1,2),'ldapursw':(2,3),
               'stlur':(-1,0),'stlurb':(0,0),'stlurh':(1,0)}
        if mn in ORD or mn in UNC:
            mem_ok()
            if n not in (2, 3): raise Bad('%s: too few operands' % mn)
            t_ = reg(0); b = reg(1); o = 0
            if n == 3:
                if not t(2).startswith('#'):
                    raise Bad("%s: bad offset '%s'" % (mn, t(2)))
                o = imm(2)
                if o >= 1 << 63: o -= 1 << 64
            fsz = ORD[mn][1] if mn in ORD else UNC[mn][0]
            is_sw = mn in UNC and UNC[mn][1] == 3
            signed = mn in UNC and UNC[mn][1] >= 2
            if t_[1] or (fsz >= 0 and t_[2] and not signed) or \
               (is_sw and not t_[2]):
                raise Bad('%s: bad register/base' % mn)
            base_ok(b)
            sz = fsz if fsz >= 0 else (3 if t_[2] else 2)
            if mn in ORD:
                if o != 0:
                    raise Bad('%s: index must be absent or #0' % mn)
                return 0, [(sz << 30) | ORD[mn][0] | (b[0] << 5) | t_[0]], ''
            if o < -256 or o > 255:
                raise Bad('%s: offset %d out of range [-256,255]' % (mn, o))
            opc = (2 if t_[2] else 3) if UNC[mn][1] == 2 else \
                  2 if UNC[mn][1] == 3 else UNC[mn][1]
            return 0, [(sz << 30) | 0x19000000 | (opc << 22) |
                       ((o & 0x1FF) << 12) | (b[0] << 5) | t_[0]], ''
        h = mnem_lookup(4, mn)
        if h[0] == 1:
            # decode phase53: 与 C/Rust 单寄存器访存同口径
            size, opc = h[2], h[3]
            is_ldur, is_stur = mn == 'ldur', mn == 'stur'
            is_unscaled = is_ldur or is_stur or mn in (
                'ldurb','sturb','ldurh','sturh','ldursb','ldursh','ldursw')
            is_tr = mn.startswith('ldtr') or mn.startswith('sttr')
            def regoff(scale, rm_is64):
                if n < 4:
                    if not rm_is64:
                        raise Bad('%s: w register offset needs uxtw/sxtw' % mn)
                    return 3, 0
                z = parse_extend(t(3))
                if z: opt, amt = z
                else:
                    z = parse_shift(t(3))
                    if not z or z[0] != 0:
                        raise Bad('%s: bad register-offset suffix' % mn)
                    opt, amt = 3, z[1]
                if opt not in (2, 3, 6, 7):
                    raise Bad('%s: extend not valid for load/store register offset' % mn)
                if (opt in (2, 6)) == bool(rm_is64):
                    raise Bad('%s: register width mismatch with extend' % mn)
                if amt not in (0, scale):
                    raise Bad('%s: register-offset shift must be 0 or %d' % (mn, scale))
                return opt, 1 if amt else 0
            vreg = None
            if n >= 1 and mn in ('ldr','str','ldur','stur') and len(t(0)) >= 2 \
               and t(0)[0] in 'bhsdq' and t(0)[1:].isdigit() \
               and int(t(0)[1:]) <= 31:
                vreg = (t(0)[0], int(t(0)[1:]))
            if vreg:
                letter, v = vreg; load = opc & 1
                vsize, vopc, vscale = {
                    'b': (0, load, 0), 'h': (1, load, 1),
                    's': (2, load, 2), 'd': (3, load, 3),
                    'q': (0, 3 if load else 2, 4)}[letter]
                if n == 2 and '[' not in rest:
                    if mn != 'ldr' or letter in 'bh':
                        raise Bad('%s: no %s literal form' % (mn, letter))
                    tv = parse_expr(t(1), syms, pass_)
                    if tv is None:
                        raise Bad("%s: unknown literal label '%s'" % (mn, t(1)))
                    off = s64(tv) - pos
                    if off & 3 or not (-(1 << 20) <= off < (1 << 20)):
                        raise Bad('%s: literal offset out of range' % mn)
                    lc = {'s': 0, 'd': 1, 'q': 2}[letter]
                    return 0, [(lc << 30) | (0x18 << 24) | (1 << 26) |
                               ((((off & U64) >> 2) & 0x7FFFF) << 5) | v], ''
                if '[' not in rest:
                    raise Bad('%s: needs [xn] memory operand' % mn)
                need(2); rn, sp2, i64_2 = reg(1)
                if not i64_2 or (not sp2 and rn == 31):
                    raise Bad('%s: base must be x register or sp' % mn)
                if (is_ldur or is_stur) and (pre or post):
                    raise Bad('%s: no writeback form' % mn)
                base = (vsize << 30) | (0x38 << 24) | (1 << 26) | (vopc << 22)
                o = 0
                if n >= 3:
                    if t(2).startswith('#') or t(2).startswith(':'):
                        if n > 3: raise Bad('%s: too many operands' % mn)
                        # decode phase62: :lo12: 只 unsigned 形
                        z = parse_expr_mod(t(2), syms, pass_, True, False)
                        if z is None: raise Bad('bad offset')
                        tv, mod_kind = z
                        o = s64(tv)
                        if mod_kind and (pre or post or is_ldur or is_stur
                                or o & ((1 << vscale) - 1)):
                            raise Bad('%s: bad :lo12: form' % mn)
                    else:
                        if is_ldur or is_stur: raise Bad('%s: imm9 only' % mn)
                        if pre or post or n > 4:
                            raise Bad('%s: bad register-offset form' % mn)
                        rm, sp3, i64_3 = reg(2)
                        if sp3: raise Bad('%s: bad offset register' % mn)
                        opt, sbit = regoff(vscale, i64_3)
                        return 0, [base | (1 << 21) | (rm << 16) | (opt << 13) |
                                   (sbit << 12) | (2 << 10) | (rn << 5) | v], ''
                if is_ldur or is_stur: sub = 0
                elif post: sub = 1
                elif pre: sub = 3
                elif o >= 0 and not (o & ((1 << vscale) - 1)) \
                        and (o >> vscale) <= 0xFFF: sub = 4
                elif -256 <= o <= 255: sub = 0
                else: raise Bad('%s: offset %d out of range' % (mn, o))
                if sub == 4:
                    return 0, [base | (1 << 24) | ((o >> vscale) << 10) |
                               (rn << 5) | v], ''
                if not (-256 <= o <= 255):
                    raise Bad('%s: offset %d out of range' % (mn, o))
                return 0, [base | (((o & U64) & 0x1FF) << 12) | (sub << 10) |
                           (rn << 5) | v], ''
            if n == 2 and '[' not in rest:
                # decode phase52: 只 ldr/ldrsw, sp/ldrsw w 拒绝,
                # lc 按目标宽度 (此前 ldr w 误编 ldr x)
                if mn not in ('ldr', 'ldrsw'):
                    raise Bad('%s: no literal form' % mn)
                rd, sp1, i64_1 = reg(0)
                if sp1 or (mn == 'ldrsw' and not i64_1):
                    raise Bad('%s: bad literal destination' % mn)
                v = parse_expr(t(1), syms, pass_)
                if v is None: raise Bad("%s: unknown literal label '%s'" % (mn, t(1)))
                lc = 2 if mn == 'ldrsw' else (1 if i64_1 else 0)
                return 0, one(18, [lc, rd, to_u64(s64(v) - pos)]), ''
            if '[' not in rest:
                raise Bad('%s: needs [xn] memory operand' % mn)
            need(2); rd, sp1, i64_1 = reg(0); rn, sp2, i64_2 = reg(1)
            if sp1: raise Bad('%s: bad destination register' % mn)
            if not i64_2 or (not sp2 and rn == 31):
                raise Bad('%s: base must be x register or sp' % mn)
            if mn in ('ldr','str','ldur','stur','ldtr','sttr'):
                size = 3 if i64_1 else 2
            elif mn in ('ldrsb','ldrsh','ldtrsb','ldtrsh','ldursb','ldursh'):
                opc = 2 if i64_1 else 3
            elif mn in ('ldrsw','ldtrsw','ldursw'):
                if not i64_1: raise Bad('%s: requires x register' % mn)
            elif i64_1:
                raise Bad('%s: requires w register' % mn)
            if (is_tr or is_unscaled) and (post or pre):
                raise Bad('%s: no writeback form' % mn)
            o = 0
            if n >= 3:
                if t(2).startswith('#') or t(2).startswith(':'):
                    if n > 3: raise Bad('%s: too many operands' % mn)
                    # decode phase62: :lo12: 只 unsigned 形
                    z = parse_expr_mod(t(2), syms, pass_, True, False)
                    if z is None: raise Bad('bad offset')
                    v, mod_kind = z
                    o = s64(v)
                    if mod_kind and (pre or post or is_tr or is_unscaled
                            or o & ((1 << size) - 1)):
                        raise Bad('%s: bad :lo12: form' % mn)
                else:
                    if is_tr or is_unscaled: raise Bad('%s: imm9 only' % mn)
                    if pre or post or n > 4:
                        raise Bad('%s: bad register-offset form' % mn)
                    rm, sp3, i64_3 = reg(2)
                    if sp3: raise Bad('%s: bad offset register' % mn)
                    opt, sbit = regoff(size, i64_3)
                    return 0, one(17, [size, opc, rd, rn, rm, opt, sbit]), ''
            if is_tr: sub = 2
            elif is_unscaled: sub = 0
            elif post: sub = 1
            elif pre: sub = 3
            elif o >= 0 and not (o & ((1 << size) - 1)) and (o >> size) <= 0xFFF:
                sub = 4
            elif -256 <= o <= 255: sub = 0
            else: raise Bad('%s: offset %d out of range' % (mn, o))
            return 0, one(16, [size, opc, rd, rn, to_u64(o), sub]), ''
        if mn in ('ldp','stp','ldnp','stnp','ldpsw'):
            # decode phase54: 与 C/Rust pair 同口径 (此前只有
            # 整数 ldp/stp, 校验全缺)
            load = mn[0] == 'l'; nontemp = mn in ('ldnp','stnp')
            need(3)
            if '[' not in rest: raise Bad('%s: needs [xn] memory operand' % mn)
            if n > 4: raise Bad('%s: too many operands' % mn)
            if nontemp and (post or pre): raise Bad('%s: no writeback form' % mn)
            mode = 0 if nontemp else (1 if post else (3 if pre else 2))
            o = 0
            if n >= 4:
                v = parse_expr(t(3), syms, pass_)
                if v is None: raise Bad('bad pair offset')
                o = s64(v)
            def vreg(i):
                z = t(i).strip()
                if len(z) >= 2 and z[0] in 'sdq' and z[1:].isdigit() \
                   and int(z[1:]) <= 31:
                    return z[0], int(z[1:])
                return None
            vr = vreg(0)
            if vr:
                if mn == 'ldpsw': raise Bad('ldpsw: requires x registers')
                vr2 = vreg(1)
                if not vr2 or vr2[0] != vr[0]:
                    raise Bad('%s: pair registers must both be %c' % (mn, vr[0]))
                if load and not nontemp and vr[1] == vr2[1]:
                    raise Bad('%s: pair registers must differ' % mn)
                rn, sp3, i64_3 = reg(2)
                if not i64_3 or (not sp3 and rn == 31):
                    raise Bad('%s: base must be x register or sp' % mn)
                popc = 'sdq'.index(vr[0]); scale = 4 << popc
                imm7 = abs(o) // scale * (1 if o >= 0 else -1)
                if o % scale or imm7 < -64 or imm7 > 63:
                    raise Bad('pair offset %d out of range' % o)
                return 0, [(popc << 30) | (0x28 << 24) | (1 << 26) |
                           (mode << 23) | ((1 if load else 0) << 22) |
                           ((imm7 & 0x7F) << 15) | (vr2[1] << 10) |
                           (rn << 5) | vr[1]], ''
            rd, sp1, i64_1 = reg(0); rt2, sp2, i64_2 = reg(1)
            rn, sp3, i64_3 = reg(2)
            if sp1 or sp2: raise Bad('%s: bad pair register' % mn)
            if not i64_3 or (not sp3 and rn == 31):
                raise Bad('%s: base must be x register or sp' % mn)
            if i64_1 != i64_2: raise Bad('%s: pair register width mismatch' % mn)
            if load and not nontemp and rd == rt2:
                raise Bad('%s: pair registers must differ' % mn)
            if (post or pre) and not sp3 and (rd == rn or rt2 == rn):
                raise Bad('%s: writeback base in pair registers' % mn)
            if mn == 'ldpsw':
                if not i64_1: raise Bad('ldpsw: requires x registers')
                popc = 1
            else:
                popc = 2 if i64_1 else 0
            return 0, one(19, [popc, mode, 1 if load else 0,
                               to_u64(o), rt2, rn, rd]), ''
        return 1, [], ''
    except Bad as e:
        return -1, [], e.msg

# ---------------- 样本 ----------------
# (mn, rest, pass, pos, syms)
def samples():
    out = []
    def add(mn, rest, pass_=1, pos=0, syms=None): out.append((mn, rest, pass_, pos, syms or {}))
    S = {'foo': 0x40, 'L': 0x200, 'K': 7, '_start': 0, 'beg': 0x1000,
         '1f': 0x200, '1b': 0x40, '2f': 0x204, '2b': 0x44,
         '.': 0x40}  # phase65/66 合成符号 (本地标签/当前地址)
    groups = [
        ['nop','yield','wfe','sev','svc #0','svc #0x80','hlt #1','brk #0xffff'],
        ['wfi','sevl','esb','csdb','clrex','ssbb','pssbb','hint #0','hint #127',
         'hint #128','dmb sy','dmb ishld','dsb ish','dsb','isb','isb ish','dmb xx',
         'mrs x0, nzcv','msr nzcv, x1','mrs x2, ctr_el0','mrs x3, cntvct_el0',
         'msr ctr_el0, x0','mrs x0, sctlr_el1','dc zva, sp','dc cvau, x1',
         # decode phase58: 系统面同步样本
         'sb','dgh','cfinv','xaflag','pacm','retaa','eret','clrex #5',
         'clrex #16','dfb','dsb synxs','dsb #28','dsb #17','dmb #15',
         'isb #0','isb ish','msr ssbs, #1','msr pan, #1','msr ssbs, #16',
         'mrs x0, clidr_el1','mrs x0, ccsidr2_el1','msr csselr_el1, x1',
         'mrs x0, fpmr','mrs x0, id_aa64isar2_el1','mrs sp, nzcv',
         'mrs w0, nzcv','dc igvac, x0','dc cipae, x0','dc ivau, x0',
         'ic zva, x0','dc zva, w0','dc zva, x0, x1','bti','bti jc',
         'bti xx','psb csync','chkfeat x16','chkfeat x0','wfet x0',
         'wfit xzr','cfp rctx, x0','cpp rctx, x1','cfp x0','stshh keep',
         'shuh','shuh ph','nop x0','hint #1, x0',
         # decode phase59: SYS/SYSL/AT/TLBI/PLBI/GIC 命名同步样本
         'sys #0, c7, c6, #1, x0','sys #3, c7, c14, #1',
         'sysl x0, #3, c7, c14, #1','sys #8, c7, c6, #1, x0',
         'sys #0, c16, c6, #1, x0','sys #0, c7, c6, #1, sp',
         'at s1e1r, x0','at s1e3a, xzr','at vae1, x0','at s1e1r, x0, x1',
         'tlbi vmalle1is','tlbi vae1, x0','tlbi vae1osnxs, xzr',
         'tlbi vmallws2e1is','tlbi s1e1r, x0','tlbi vae1, x0, x1',
         'tlbi vmalle1is, x0','plbi vmalle1os','plbi perme1os, x0',
         'plbi alle1isnxs','gic cddis, x0','gic ldpri, xzr',
         'gicr x0, cdia','gicr cdia, x0','trcit x0','gcspushm x0',
         'gcsss1 x0','apas x0','gcspopm x0','gcsss2 x0','apas sp',
         # decode phase60: PAC 寄存器形/PACGA/BRAA 同步样本
         'pacia x0, x1','pacia x0, sp','autdb xzr, x2','paciza x0',
         'xpaci xzr','pacga x0, x1, x2','pacga x0, x1, sp',
         'autiasppcr x0','autibsppcr xzr','autiasppc -16',
         'retaasppc -262140','braa x0, x1','blraa x0, sp','braaz xzr',
         'pacia x0, x1, x2','pacia sp, x1','pacia x0, xzr',
         'pacga x0, x1, xzr','autiasppc 16','braa x0, xzr','braaz sp',
         'dc civac, x2','ic ivau, x3','ic iallu','ic ialluis','dc xx, x0',
         'prfm pldl1keep, [sp]','prfm pstl2strm, [x0, #16]',
         'prfum plil1keep, [x0, #-8]','prfm #31, [sp, #64]','prfm xx, [sp]',
         # decode phase52: literal/prfm 寄存器偏移/rprfm
         'prfm pldl1keep, foo','prfm ir, [x0, x1]','prfm pldslckeep, [sp, xzr]',
         'prfm pldl1keep, [x0, w1, uxtw #3]','prfm pldl1keep, [w0]',
         'prfum pldl1keep, foo','rprfm #16, x1, [x0]','rprfm pldkeep, xzr, [sp]',
         'rprfm #64, x1, [x0]','ldr x0, foo','ldr w0, foo','ldrsw x0, foo',
         'ldr sp, foo','ldrsw w0, foo','str x0, foo','ldrb w0, foo',
         'adc x0, x1, x2','adcs w0, w1, w2','sbc x0, x1, x2','sbcs x3, x4, x5',
         'ngc x0, x1','ngcs w2, w3','neg x0, x1','negs w0, w1','neg x0, x1, lsl #2',
         'mvn x0, x1','mvn w2, w3, lsr #4','ccmp x0, x1, #5, eq',
         'ccmn x0, #3, #0, ne','ccmp w0, w1, #15, al','ccmp x0, x1, #0, xx',
         'ccmp x0, x1, #16, eq','mov v0.b[0], w1','mov v1.s[2], w3',
         'mov v2.d[1], x4','mov w5, v0.s[1]','mov x6, v3.d[0]',
         'mov w7, v0.b[0]'],
        ['ret','ret x3','br x4','blr x30','b foo','bl L','b .+4','b foo-8',
         'b.eq foo','b.ne L','cbz x0, foo','cbnz w3, L','tbz x1, #3, foo',
         'tbnz x2, #63, L','adr x0, foo','adrp x1, L','adr x5, beg',
         # decode phase62: A+B 表达式 + :lo12:/:abs_g*_nc: 修饰符
         'adr x0, foo+4','adrp x1, beg+0x1000','adr x0, foo+4-8',
         'add x0, x0, :lo12:L','add x0, x0, #:lo12:foo+8',
         'movz x0, #:abs_g0_nc:L','movk x0, #:abs_g1_nc:beg',
         'movk x0, #:abs_g3:beg','ldr x0, [x1, #:lo12:L]',
         'ldr q0, [x1, #:lo12:L]','prfm pldl1keep, [x0, #:lo12:L]',
         # decode phase63: 完整表达式 (括号/一元/乘除移位/位运算)
         'adr x0, (foo+4)','adr x0, foo+(1<<4)','b foo+(1<<2)',
         'add x0, x0, #(2+3)*4','add x0, x0, #1<<2+1',
         'add x0, x0, #2|1+2','movz x0, #(1<<8)|3',
         'add x0, x0, :lo12:(L+8)','ldr x0, [x1, #(1<<4)]',
         'add x0, x0, #~0','add x0, x0, #16/2','adr x0, foo+(L-foo)',
         # decode phase64: 比较/逻辑表达式 (真=-1/逻辑真=1)
         'add x0, x0, #-(1<2)','add x0, x0, #(2>3)+7',
         'movz x0, #(1==1)&&1','add x0, x0, #(1<>2)+1',
         'add x0, x0, #((L-foo)==16)+3','add x0, x0, #(0||5)',
         'add x0, x0, #-(3>=3)','add x0, x0, #(1<2<3)+2',
         # decode phase66: 字符字面量 + "." 当前地址
         "movz x0, #'a'", r"movz x0, #'\n'", "movz x0, #','",
         "add x0, x0, #'a'+1", 'b .', 'b .+4', 'adr x0, .',
         'add x0, x0, #.-.', "ldr x0, [x1, #'a']"],
        ['movz x0, #0','movz w1, #0xffff','movk x2, #0x1234, lsl #16',
         'movn x3, #1','mov x0, #0','mov x0, #0x1122334455667788',
         'mov w1, #0x1234','mov x0, x1','mov sp, x2','mov x3, sp',
         'mov x0, #0xff00ff00ff00ff00','mov x0, #0xaaaaaaaaaaaaaaaa'],
        ['add x0, x1, x2','sub x3, x4, #8','adds x0, x1, #0xfff','subs w2, w3, w4',
         'cmp x0, #1','cmn x1, x2','add x0, x1, #1, lsl #12',
         'sub x0, x1, x2, lsl #3','add x0, x1, w2, uxtw #2',
         'cmp x0, x1, asr #5','add x0, sp, #16','sub sp, sp, #32'],
        # 错误与边界
        ['svc','svc x0','ret zz','br','b','b x0','b foo','b.eq','adr x0','adr zz, foo',
         'movz','movz zz, #1','mov x0','mov x0, zz','mov x0, #zz',
         'add x0, x1','add','cmp x0','tbz x0, #99, foo','tbz x0, zz, foo',
         # decode phase62 拒绝形
         'adr w0, foo','adr sp, foo','adr x0, foo, x1',
         'sub x0, x1, :lo12:foo','adds x0, x1, :lo12:foo',
         'movz x0, #:abs_g1_nc:foo, lsl #16','movz w0, #:abs_g2_nc:foo',
         'adr x0, :lo12:foo','ldp x0, x1, [x2, #:lo12:foo]',
         # decode phase63 拒绝形
         'adr x0, foo*2','adr x0, -foo','adr x0, ~foo',
         'add x0, x0, #1/0','add x0, x0, #(4','add x0, x0, #4+',
         # decode phase64 拒绝形
         'add x0, x0, #foo==foo','add x0, x0, #foo&&1',
         'add x0, x0, #1=1','add x0, x0, #0&&1/0',
         'add x0, x0, #1< <2',
         # decode phase65 拒绝形 (大写/尾随/未定义/系数)
         'b 1F','b 1fb','b 3f','add x0, x0, #-(1f)',
         'add x0, x0, #1f==1f',
         # decode phase66 拒绝形
         "movz x0, #'ab'", "movz x0, #''", "movz x0, #'a",
         'add x0, x0, #.*2', 'add x0, x0, #-.',
         'add x0, x0, #.==.'],
        # ---- 第二片: 尾部分派其余 9 组 ----
        ['and x0, x1, x2','orr x3, x4, #0xff','eor w0, w1, w2',
         'ands x0, x1, x2','bic x0, x1, x2','orn x0, x1, x2, lsl #3',
         'eon x0, x1, x2','bics x0, x1, x2','tst x0, #1','tst x1, x2',
         'and x0, x1, #0xff00ff00ff00ff00','orr x0, x1, #0xaaaaaaaaaaaaaaaa'],
        ['lsl x0, x1, #3','lsr w0, w1, #31','asr x0, x1, #63',
         'lsl x0, x1, x2','lsr w0, w1, w2','asr x0, x1, x2',
         'lsl x0, x1, #0','asr w0, w1, #31'],
        ['udiv x0, x1, x2','sdiv w0, w1, w2','mul x0, x1, x2',
         'madd x0, x1, x2, x3','msub w0, w1, w2, w3'],
        ['csel x0, x1, x2, eq','csinc x0, x1, x2, ne','csinv x0, x1, x2, lt',
         'csneg x0, x1, x2, ge','cset x0, hi','csetm w1, lo',
         # decode phase57: sf 前置 + cinc 家族 + w 形 + 拒绝形
         'add w0, w1, #5','add w0, w1, w2, uxtw','cmp sp, x1',
         'movz w0, #5','mov w0, w1','mov sp, x1','and w0, w1, #0xff',
         'csel w0, w1, w2, ne','cset w0, eq','cinc x0, x1, eq',
         'cinv w0, w1, lt','cneg x0, x1, ge','csel sp, x1, x2, eq',
         'csel x0, w1, x2, eq','cinc x0, x1, eq, x2',
         'movz w0, #5, lsl #32','add x0, w1, #5',
         # decode phase61: mov 优选形 + add 负立即数翻转/lsl12
         'mov x0, #0xffff0000','mov x0, #-1','mov w0, #0xff00ff00',
         'mov x0, #0xffffffff0000ffff','add x0, x1, #-5',
         'sub x0, x1, #-5','cmp x0, #-5','cmn x0, #-5',
         'add x0, x1, #-1, lsl #12','add x0, x1, #4096',
         'mov sp, #5','add x0, x1, #5, lsl #24'],
        ['ldadd x0, x1, [x2]','ldaddal w0, w1, [x2]','ldaddb x0, x1, [x2]',
         'ldclr x0, x1, [x2]','ldeor w0, w1, [x2]','ldset x0, x1, [x2]',
         'ldsmax x0, x1, [x2]','ldsmin x0, x1, [x2]','ldumax x0, x1, [x2]',
         'ldumin x0, x1, [x2]','swp x0, x1, [x2]','swpa x0, x1, [x2]',
         'stadd x0, [x1]','stclrl x0, [x1]','stsetb x0, [x1]',
         'stuminh w0, [x1]'],
        ['ldxr x0, [x1]','ldaxr w0, [x1]','stxr w0, x1, [x2]',
         'stlxr w0, w1, [x2]','ldxrb w0, [x1]','stxrh w0, w1, [x2]'],
        ['cas x0, x1, [x2]','casa w0, w1, [x2]','casl x0, x1, [x2]',
         'casal x0, x1, [x2]','casb w0, w1, [x2]','cash x0, x1, [x2]'],
        # decode phase55: casp/caspt/cast/ldxp/ldtxr + 拒绝形
        ['casp x0, x1, x2, x3, [x4]','caspal w0, w1, w2, w3, [sp]',
         'caspt x0, x1, x2, x3, [x4]','cast x0, x1, [x2]',
         'casalt x0, x1, [x2]','ldxp x0, x1, [x2]',
         'stxp w0, x1, x2, [x3]','ldtxr x0, [x2]',
         'stltxr w0, x1, [x2]','ldadd sp, x1, [x2]',
         'ldadd x0, x1, [w2]','ldadd w0, x1, [x2]',
         'ldaddaa x0, x1, [x2]','stadd x0, x1, [x2]',
         'stxr x0, x1, [x2]','ldxrb x0, [x2]','cas x0, x1, x2',
         'casp x0, w1, x2, x3, [x4]','ldxp sp, x1, [x2]',
         'stxp x0, x1, x2, [x3]'],
        # decode phase56: ordered/RCpc 家族 + 拒绝形
        ['ldar x0, [x2]','ldarb w0, [sp]','stlr x0, [x2]',
         'stlrh w0, [x2]','ldlar x0, [x2]','stllr w0, [x2]',
         'ldapr x0, [x2]','ldaprb w0, [x2]','ldar x0, [x2, #0]',
         'ldapur x0, [x2, #8]','ldapur w0, [x2, #-8]',
         'ldapurb w0, [x2]','ldapursb w0, [x2]',
         'ldapursh x0, [x2]','ldapursw x0, [x2]',
         'stlur x0, [x2, #255]','stlurb w0, [x2]',
         'ldar x0, [x2, #8]','ldapur x0, [x2, #256]',
         'ldarb x0, [x2]','ldar sp, [x2]','ldar x0, [w2]',
         'ldapur x0, [x2], #8','ldapursw w0, [x2]'],
        ['str x0, [x1]','ldr x0, [x1]','strb w0, [x1, #1]','ldrb w0, [x1, #-1]',
         'strh w0, [x1, #8]','ldrh w0, [x1, #0x100]','ldrsw x0, [x1, #4]',
         'ldrsb w0, [x1]','ldrsh x0, [x1]','stur x0, [x1, #-8]',
         'ldur w0, [x1, #255]','ldr x0, [x1, x2]','str x0, [x1, x2, lsl #3]',
         'ldr x0, [x1, #8]!','ldr x0, [x1], #8','ldr x0, =L',
         'ldr w0, foo','ldr x0, [sp, #16]'],
        ['ldp x0, x1, [sp]','stp x0, x1, [sp, #16]','ldp w0, w1, [x2, #-8]',
         'stp x0, x1, [x2, #64]!','ldp x0, x1, [x2], #16',
         # decode phase54: pair 全族 + 拒绝形
         'ldnp x0, x1, [x2, #16]','stnp w0, w1, [sp, #-8]',
         'ldpsw x0, x1, [x2], #16','ldp s0, s1, [x2, #8]',
         'ldp q0, q1, [x2, #32]','stp d0, d1, [sp, #-16]!',
         'ldnp x0, x0, [x2]','ldp sp, x1, [x2]','ldp x0, x1, [w2]',
         'ldnp x0, x1, [x2], #16','ldpsw s0, s1, [x2]',
         'ldp x0, x0, [x2]','ldp x2, x3, [x2, #16]!',
         'ldp x0, x1, [x2, #16, x3]','ldp x0, x1, x2, #16'],
        # 第二片错误与边界
        ['and x0, x1','and x0, x1, #zz','tst x0','tst x0, zz',
         'lsl x0, x1, #64','lsr w0, w1, #32','asr x0, x1, #99',
         'lsl x0, x1, zz','udiv x0, x1','mul x0, x1','madd x0, x1, x2',
         'csel x0, x1, x2, zz','cset x0, zz','ldadda x0, [x1]',
         'stadda x0, [x1]','ldxra x0, [x1]','casz x0, x1, [x2]',
         'ldr x0, [x1, #0x10000]','ldr x0, zz','ldp x0, x1, [x2, #3]',
         'ldp x0, x1'],
        # MISS 组 (交给 C 回退)
        ['zzz_unknown x0, x1','fmov v0.2d, #1.0','addv b0, v1.8b',
         'zip1 v0.8b, v1.8b, v2.8b','unknown x0, x1'],
    ]
    for g in groups:
        for line in g:
            parts = line.split(None, 1)
            mn = parts[0]; rest = parts[1] if len(parts) > 1 else ''
            for p in (1, 2): add(mn, rest, p, 0, S)
    # 不同 pos 影响 adr/rel_off
    for pos in (0, 4, 0x40, 0x1000, 0x1234):
        for line in ('b foo','adr x0, foo','adrp x1, beg','bl L','cbz x0, L'):
            mn, rest = line.split(None, 1); add(mn, rest, 2, pos, S)
    # 从 .s 示例抽真实指令行
    exdir = R('examples')
    seen = set()
    for f in sorted(os.listdir(exdir)):
        if not f.endswith('.s'): continue
        for ln in open(R('examples', f), encoding='utf-8', errors='replace'):
            ln = ln.split('//')[0].strip()
            if not ln or ln.startswith('.') or ln.startswith('#'): continue
            # 去标签
            if ':' in ln.split()[0]: ln = ln.split(':', 1)[1].strip()
            if not ln or ln.startswith('.'): continue
            z = ln.split(None, 1)
            mn = z[0]; rest = z[1] if len(z) > 1 else ''
            key = (mn, rest)
            if key in seen: continue
            seen.add(key)
            add(mn, rest, 2, 0, S)
    # 固定种子模糊
    import random
    rng = random.Random(0xA64FEED)
    mns = ('nop','svc','ret','br','blr','b','bl','b.eq','b.zz','cbz','cbnz',
           'tbz','tbnz','adr','adrp','movz','movk','movn','mov','add','sub',
           'adds','subs','cmp','cmn','ldr','and','csel','zzz',
           'orr','tst','lsl','asr','udiv','mul','madd','cset','csinc',
           'ldadd','stadd','ldxr','stxr','cas','strb','ldur','ldp','stp')
    regs = ('x0','x1','w3','sp','xzr','lr','zz','x31','w30')
    imms = ('#0','#1','#0x2a','#0xffff','#0x1122334455667788','#-1','#zz','foo','K','L','foo-4','zz')
    for _ in range(500):
        mn = rng.choice(mns)
        k = rng.randrange(0, 5)
        rest = ', '.join(rng.choice(regs+imms) for _ in range(k))
        add(mn, rest, rng.choice((1,2)), rng.choice((0,4,0x40)), S)
    return out

def write_cases(path, cases):
    with open(path, 'w') as f:
        f.write('# hex(mn)|hex(rest)|pass|pos|syms\n')
        for mn, rest, p, pos, syms in cases:
            sy = ';'.join('%s:0x%x' % (k.encode().hex(), v) for k, v in syms.items())
            f.write('%s|%s|%d|0x%x|%s\n' % (mn.encode().hex(), rest.encode().hex(), p, pos, sy))

def hx(b): return b.hex() if b else '-'
def unhx(x): return b'' if x in ('','-') else bytes.fromhex(x)
def words_hex(ws): return hx(b''.join(w.to_bytes(4,'little') for w in ws))

def run(cmd): return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad = []; seen = 0
    for ln in out.split('\n'):
        if not ln.startswith('INSTR-CASE '): continue
        z = ln.split()
        idx = int(z[1]); seen += 1
        if len(z) >= 3 and z[2] == 'PREFIX':
            continue   # 前置组命中, Rust 决策器不在业务路径上
        rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, re_, eq = z[4], z[5], z[6], z[7], int(z[8])
        if idx >= len(cases): bad.append('INSTR-CASE 索引越界'); continue
        mn, rest, p, pos, syms = cases[idx]
        prc, pws, perr = decide(mn, rest, p, pos, syms)
        if prc != rc:
            bad.append('INSTR-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        if prc == 0:
            exp = words_hex(pws)
            if rw != exp: bad.append('INSTR-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('INSTR-CASE %d: C 裁判字节与模型不符 want=%s got=%s' %
                                     (idx, exp, cw))
            if ce != '-' or re_ != '-' or nw != len(pws):
                bad.append('INSTR-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            exp_e = hx(perr.encode())
            if re_ != exp_e: bad.append('INSTR-CASE %d: Rust err 与模型不符 want=%s got=%s' %
                                        (idx, exp_e, re_))
            if ce != exp_e: bad.append('INSTR-CASE %d: C err 与模型不符 want=%s got=%s' %
                                       (idx, exp_e, ce))
        if eq != 1: bad.append('INSTR-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^INSTR-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 INSTR-DIFF 汇总行')
    else:
        nc, mism = int(m.group(1)), int(m.group(2))
        if nc != len(cases) or nc != seen: bad.append('INSTR-DIFF cases 数不符')
        if mism: bad.append('INSTR-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 指令分派决策层三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-instr-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 INSTR-CASE 由独立 Python 决策/编码模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])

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
    check('uk_rs_asm_instr' in nm.stdout,
          '混合 CLI 链接了 Rust 指令分派决策符号 uk_rs_asm_instr')
    check(decide('nop','',1,0,{})[1] != decide('svc','#0',1,0,{})[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-instr-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 INSTR-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个指令分派样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
