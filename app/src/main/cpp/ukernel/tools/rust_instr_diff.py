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
def prep(rest):
    post = 0; pre = 0
    j = rest.find(']')
    if j >= 0 and rest[j+1:].lstrip(WS).startswith(','): post = 1
    if '!' in rest: pre = 1
    b = ''.join(' ' if c in '[]!=' else c for c in rest)
    toks = []; i = 0
    while i < len(b) and len(toks) < 12:
        while i < len(b) and b[i] == ',': i += 1
        if i >= len(b): break
        st = i
        while i < len(b) and b[i] != ',': i += 1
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
    elif i < len(s) and s[i] == '0': radix = 8
    ds = i
    valid = '0123456789abcdefABCDEF' if radix == 16 else ('01234567' if radix == 8 else '0123456789')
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
    if s.startswith('#'): s = s[1:]
    s = s.lstrip(WS)[:159].rstrip(WS)
    minus = None if s.startswith('-') else next((i for i,c in enumerate(s) if i>0 and c=='-'), None)
    if minus is not None:
        a = parse_expr(s[:minus].strip(WS), syms, pass_)
        b = parse_expr(s[minus+1:].lstrip(WS), syms, pass_)
        if a is None or b is None: return None
        return (a - b) & U64
    v = parse_num(s)
    if v is not None: return v
    nm = s.strip(WS)
    if nm in syms: return syms[nm]
    return 0 if pass_ == 1 else None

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
    if kind == 0:   # e_arith_imm(op,S,Rd,Rn,imm,shift)
        op,S,rd,rn,imm,shift = a
        v = imm >> (shift*12)
        if v > 0xFFF: return None, 'immediate 0x%x out of range for ADD/SUB' % imm
        return (0x80000000 | (op<<30) | (S<<29) | (0x11<<24) | (shift<<22) |
                (v<<10) | (rn<<5) | rd) & M32, None
    if kind == 1:   # e_movwide(opc,Rd,imm,hw)
        opc,rd,imm,hw = a
        if imm > 0xFFFF: return None, 'move-wide immediate 0x%x > 16 bits' % imm
        return (0x80000000 | (opc<<29) | (0x25<<23) | (hw<<21) | (imm<<5) | rd) & M32, None
    if kind == 2:   # e_logical_imm(opc,Rd,Rn,imm)
        opc,rd,rn,imm = a
        z = encode_bitmask(imm, True)
        if z is None: return None, '0x%x is not an AArch64 logical bitmask immediate' % imm
        n,immr,imms = z
        return (0x80000000 | (opc<<29) | (0x24<<23) | (n<<22) |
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
    if kind == 10:  # e_logical_reg(opc,N,shift,imm6,Rm,Rn,Rd)
        opc,n_,shift,imm6,rm,rn,rd = a
        return (0x80000000 | (opc<<29) | (0x0A<<24) | (shift<<22) | (n_<<21) |
                (rm<<16) | (imm6<<10) | (rn<<5) | rd) & M32, None
    if kind == 11:  # e_arith_reg(op,S,shift,imm6,Rm,Rn,Rd)
        op,s_,shift,imm6,rm,rn,rd = a
        return (0x80000000 | (op<<30) | (s_<<29) | (0x0B<<24) | (shift<<22) |
                (rm<<16) | (imm6<<10) | (rn<<5) | rd) & M32, None
    if kind == 12:  # e_arith_ext(op,S,option,imm3,Rm,Rn,Rd)
        op,s_,opt,imm3,rm,rn,rd = a
        return (0x80000000 | (op<<30) | (s_<<29) | (0x0B<<24) | (1<<21) |
                (rm<<16) | (opt<<13) | (imm3<<10) | (rn<<5) | rd) & M32, None
    if kind == 3:   # e_bitfield(sf,opc,Rd,Rn,immr,imms)
        sf,opc,rd,rn,immr,imms = a
        return ((sf<<31) | (opc<<29) | (0x26<<23) | (sf<<22) |
                (immr<<16) | (imms<<10) | (rn<<5) | rd) & M32, None
    if kind == 13:  # e_csel(op,op2,cond,Rm,Rn,Rd)
        op,op2,cond,rm,rn,rd = a
        return (0x80000000 | (op<<30) | (0xD4<<21) | (rm<<16) |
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
            if off < 0 or v > 0xFFF: return None, 'unsigned offset %d out of range' % off
            return ((size<<30) | (0x39<<24) | (opc<<22) | (v<<10) | (rn<<5) | rt) & M32, None
        if sub == 5: return None, 'internal: use e_ldst_reg'
        if off < -256 or off > 255: return None, 'ldst immediate %d out of range' % off
        return (base | (((off & U64) & 0x1FF)<<12) | (sub<<10) | (rn<<5) | rt) & M32, None
    if kind == 17:  # e_ldst_reg(size,opc,Rt,Rn,Rm,option,Sbit)
        size,opc,rt,rn,rm,opt,sb = a
        return ((size<<30) | (0x38<<24) | (opc<<22) | (rm<<16) | (opt<<13) |
                (sb<<12) | (2<<10) | (rn<<5) | rt) & M32, None
    if kind == 18:  # e_literal(lc,Rt,off)
        lc,rt,off = a
        if s64(off) & 3: return None, 'literal target not aligned'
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
        ('stur',3,0),('ldur',3,1)]
LSE = [('ldadd',0,0),('ldclr',1,0),('ldeor',2,0),('ldset',3,0),
       ('ldsmax',4,0),('ldsmin',5,0),('ldumax',6,0),('ldumin',7,0),('swp',8,0),
       ('stadd',0,1),('stclr',1,1),('steor',2,1),('stset',3,1),
       ('stsmax',4,1),('stsmin',5,1),('stumax',6,1),('stumin',7,1)]
EX = [('ldxr',1,0),('ldaxr',1,1),('stxr',0,0),('stlxr',0,1)]
MTABLES = {0:LOGIC, 1:CONDSEL, 2:LSE, 3:EX, 4:LDST}

def suffix(s, sz):
    acq = rel = fixed = 0
    for c in s:
        if c == 'a': acq = 1
        elif c == 'l': rel = 1
        elif c == 'b': sz = 0; fixed = 1
        elif c == 'h': sz = 1; fixed = 1
        else: return (0, acq, rel, sz, fixed)
    return (1, acq, rel, sz, fixed)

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
        # 第二阶段: hint 家族真实编码 + 系统/带进位/条件比较/lane 别名
        HINTS = {'nop':0xD503201F,'yield':0xD503203F,'wfe':0xD503205F,
                 'wfi':0xD503207F,'sev':0xD503209F,'sevl':0xD50320BF,
                 'esb':0xD503221F,'csdb':0xD503229F,'clrex':0xD503305F,
                 'ssbb':0xD50330FF,'pssbb':0xD50334FF}
        if mn in HINTS: return 0, [HINTS[mn]], ''
        if mn == 'hint':
            need(1); v = parse_expr(t(0), syms, pass_)
            if v is None or v > 127: raise Bad('hint: bad imm')
            return 0, [0xD503201F | (v << 5)], ''
        if mn in ('dmb','dsb','isb'):
            opts = {'sy':15,'st':14,'ld':13,'ish':11,'ishst':10,'ishld':9,
                    'nsh':7,'nshst':6,'nshld':5,'osh':3,'oshst':2,'oshld':1}
            crm, found = 15, n == 0
            if n >= 1 and t(0) in opts: crm, found = opts[t(0)], True
            if not found: raise Bad('%s: bad barrier option' % mn)
            if mn == 'isb':
                if crm != 15: raise Bad('isb: only sy')
                return 0, [0xD5033FDF], ''
            return 0, [(0xD503309F if mn=='dsb' else 0xD50330BF) | (crm << 8)], ''
        if mn in ('mrs','msr'):
            sr = {'nzcv':(0xD53B4200,0xD51B4200),'daif':(0xD53B4220,0xD51B4220),
                  'fpcr':(0xD53B4400,0xD51B4400),'fpsr':(0xD53B4420,0xD51B4420),
                  'currentel':(0xD5384240,0),'ctr_el0':(0xD53B0020,0),
                  'dczid_el0':(0xD53B00E0,0),'cntfrq_el0':(0xD53BE000,0),
                  'cntvct_el0':(0xD53BE040,0)}
            is_mrs = mn == 'mrs'; need(2)
            nm = t(1) if is_mrs else t(0)
            if nm not in sr: raise Bad("%s: unsupported sysreg '%s'" % (mn, nm))
            rd, wr = sr[nm]
            if not is_mrs and not wr: raise Bad('msr: %s read-only here' % nm)
            r1 = reg(0 if is_mrs else 1)[0]
            return 0, [(rd if is_mrs else wr) | r1], ''
        if mn in ('dc','ic'):
            ops = {'zva':0xD50B7420,'cvau':0xD50B7B20,'cvac':0xD50B7A20,
                   'civac':0xD50B7E20,'cvap':0xD50B7C20,'cvadp':0xD50B7D20,
                   'ivau':0xD50B7520,'iallu':0xD508751F,'ialluis':0xD508711F}
            need(1)
            if t(0) not in ops: raise Bad("%s: unsupported op '%s'" % (mn, t(0)))
            w = ops[t(0)]
            if w & 31 == 31: return 0, [w], ''
            need(2); return 0, [w | reg(1)[0]], ''
        if mn in ('prfm','prfum'):
            prf = {'pldl1keep':0,'pldl1strm':1,'pldl2keep':2,'pldl2strm':3,
                   'pldl3keep':4,'pldl3strm':5,'plil1keep':8,'plil1strm':9,
                   'plil2keep':10,'plil2strm':11,'plil3keep':12,'plil3strm':13,
                   'pstl1keep':16,'pstl1strm':17,'pstl2keep':18,'pstl2strm':19,
                   'pstl3keep':20,'pstl3strm':21}
            need(2)
            if t(0).startswith('#'):
                v = parse_expr(t(0), syms, pass_)
                if v is None or v > 31: raise Bad('prfm: bad prfop')
                op = v
            elif t(0) in prf: op = prf[t(0)]
            else: raise Bad("prfm: bad prfop '%s'" % t(0))
            rn = reg(1)[0]; o = 0
            if n >= 3:
                v = parse_expr(t(2), syms, pass_)
                if v is None: raise Bad('prfm: bad offset')
                o = v if v < (1 << 63) else v - (1 << 64)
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
            need(2); rd = reg(0)[0]
            v = parse_expr(t(1), syms, pass_)
            if v is None: raise Bad('adr: unknown label')
            is_adrp = mn == 'adrp'
            off = (s64(v & ~0xFFF) - (pos & ~0xFFF)) if is_adrp else (s64(v) - pos)
            return 0, one(4, [int(is_adrp), rd, to_u64(off)]), ''
        if mn in ('movz','movk','movn'):
            opc = 2 if mn=='movz' else (3 if mn=='movk' else 0)
            hw = 0
            need(2); rd = reg(0)[0]; v = imm(1)
            if n >= 3:
                z = parse_shift(t(2))
                if z and z[0] == 0: hw = z[1] // 16
            return 0, one(1, [opc, rd, v, hw]), ''
        if mn == 'mov':
            need(2); rd,sp1,i64_1 = reg(0)
            if t(1).startswith('#'):
                v = imm(1)
                if v == 0: return 0, one(1, [2, rd, 0, 0]), ''
                halves = 4 if i64_1 else 2
                nz = sum(1 for h in range(halves) if (v >> (16*h)) & 0xFFFF)
                if nz > 2 and encode_bitmask(v, bool(i64_1)) is not None:
                    return 0, one(2, [1, rd, 31, v]), ''
                ws = []; first = True
                for h in range(halves):
                    part = (v >> (16*h)) & 0xFFFF
                    if part == 0 and not first: continue
                    ws += one(1, [2 if first else 3, rd, part, h]); first = False
                return 0, ws, ''
            z = parse_reg(t(1))
            if z is None: raise Bad('mov: bad operand')
            r2, sp2, _ = z
            if sp1 or sp2: return 0, one(0, [0, 0, rd, r2, 0, 0]), ''
            return 0, one(10, [1, 0, 0, 0, r2, 31, rd]), ''
        if mn.startswith('add') or mn.startswith('sub') or mn in ('cmp','cmn'):
            is_cmp = mn in ('cmp','cmn')
            is_sub = mn.startswith('s') or is_cmp
            s_ = 1 if (mn in ('adds','subs') or is_cmp) else 0
            if mn == 'cmn': is_sub = False
            need(2)
            if is_cmp: rn = reg(0)[0]; rd = 31
            else:
                need(3); rd = reg(0)[0]; rn = reg(1)[0]
            oi = 1 if is_cmp else 2
            if t(oi).startswith('#'):
                shift = 0; v = imm(oi)
                if n > (2 if is_cmp else 3):
                    si = 2 if is_cmp else 3
                    z = parse_shift(t(si))
                    if z and z[0] == 0: shift = z[1] // 12
                return 0, one(0, [int(is_sub), s_, rd, rn, v, shift]), ''
            rm = reg(oi)[0]; shift = 0; amt = 0
            if n > (2 if is_cmp else 3):
                si = 2 if is_cmp else 3
                z = parse_shift(t(si))
                if z: shift, amt = z
                else:
                    q = parse_extend(t(si))
                    if q:
                        return 0, one(12, [int(is_sub), s_, q[0], q[1], rm, rn, rd]), ''
            return 0, one(11, [int(is_sub), s_, shift, amt, rm, rn, rd]), ''
        # ---- 第二片: 尾部分派其余 9 组 ----
        h = mnem_lookup(0, mn)
        if h[0] == 1:
            is_tst = mn == 'tst'
            need(2 if is_tst else 3)
            rd = reg(0)[0]; rn = rd; rd = 31
            if not is_tst: rn = reg(1)[0]; rd = reg(0)[0]
            oi = 1 if is_tst else 2
            if t(oi).startswith('#'):
                v = imm(oi)
                return 0, one(2, [h[2], rd, rn, v]), ''
            rm = reg(oi)[0]; shift = 0; amt = 0
            if n > (2 if is_tst else 3):
                z = parse_shift(t(2 if is_tst else 3))
                if z: shift, amt = z
            return 0, one(10, [h[2], h[3], shift, amt, rm, rn, rd]), ''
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
            need(4); rd = reg(0)[0]; rn = reg(1)[0]; rm = reg(2)[0]
            cc = cond_code(t(3))
            if cc < 0: raise Bad("bad condition '%s'" % t(3))
            return 0, one(13, [h[2], h[3], cc, rm, rn, rd]), ''
        if mn in ('cset','csetm'):
            need(2); rd = reg(0)[0]
            cc = cond_code(t(1))
            if cc < 0: raise Bad('bad condition')
            is_m = mn == 'csetm'
            return 0, one(13, [int(is_m), 0 if is_m else 1, cc^1, 31, 31, rd]), ''
        h = mnem_lookup(2, mn)
        if h[0] == 1:
            acq, rel, sz, st = h[5], h[6], h[7], h[3]
            if st and acq: raise Bad("%s: ST* 别名要求 A=0 (Rt=XZR)" % mn)
            if st:
                need(2); q = reg(0); rs, i64_1 = q[0], q[2]; rn = reg(1)[0]; rt = 31
            else:
                need(3); q = reg(0); rs, i64_1 = q[0], q[2]
                rt = reg(1)[0]; rn = reg(2)[0]
            if h[8] == 0: sz = 3 if i64_1 else 2
            return 0, one(20, [sz, acq, rel, rs, h[2], rn, rt]), ''
        h = mnem_lookup(3, mn)
        if h[0] == 1:
            acq, rel, sz = h[5], h[6], h[7]
            if acq or rel: raise Bad("%s: 独占访问无 a/l 后缀 (用 ldaxr/stlxr)" % mn)
            if h[2]:
                need(2); q = reg(0); rt, i64_1 = q[0], q[2]; rn = reg(1)[0]; rs = 31; i64_2 = 0
            else:
                need(3); rs = reg(0)[0]; q = reg(1); rt, i64_2 = q[0], q[2]; rn = reg(2)[0]; i64_1 = 0
            if h[8] == 0: sz = (3 if i64_1 else 2) if h[2] else (3 if i64_2 else 2)
            return 0, one(21, [sz, h[2], h[3], rs, rn, rt]), ''
        if mn.startswith('cas'):
            ok, acq, rel, sz, fixed = suffix(mn[3:], 3)
            if not ok: raise Bad('bad CAS suffix')
            need(3); rs,_,i64_1 = reg(0); rt = reg(1)[0]; rn = reg(2)[0]
            if not fixed: sz = 3 if i64_1 else 2
            return 0, one(22, [sz, acq, rel, rs, rn, rt]), ''
        h = mnem_lookup(4, mn)
        if h[0] == 1:
            size, opc = h[2], h[3]
            is_ldur, is_stur = mn == 'ldur', mn == 'stur'
            if n == 2 and '[' not in rest:
                rd = reg(0)[0]
                v = parse_expr(t(1), syms, pass_)
                if v is None: raise Bad("%s: unknown literal label '%s'" % (mn, t(1)))
                lc = 1 if size == 3 else (2 if size == 2 else 0)
                return 0, one(18, [lc, rd, to_u64(s64(v) - pos)]), ''
            need(2); rd = reg(0)[0]; rn = reg(1)[0]
            sub = 4; o = 0
            if n >= 3:
                if t(2).startswith('#'):
                    v = parse_expr(t(2), syms, pass_)
                    if v is None: raise Bad('bad offset')
                    o = s64(v)
                else:
                    rm = reg(2)[0]; sbit = 1 if size else 0
                    if n >= 4:
                        z = parse_shift(t(3))
                        if z and z[0] == 0: sbit = 1 if z[1] else 0
                    return 0, one(17, [size, opc, rd, rn, rm, 3, sbit]), ''
            if is_ldur or is_stur: sub = 0
            elif post: sub = 1
            elif pre: sub = 3
            return 0, one(16, [size, opc, rd, rn, to_u64(o), sub]), ''
        if mn in ('ldp','stp'):
            need(3); rd,_,i64_1 = reg(0); rt2 = reg(1)[0]; rn = reg(2)[0]
            o = 0
            if n >= 4:
                v = parse_expr(t(3), syms, pass_)
                if v is None: raise Bad('bad pair offset')
                o = s64(v)
            mode = 1 if post else (3 if pre else 2)
            return 0, one(19, [2 if i64_1 else 0, mode, 1 if mn=='ldp' else 0,
                               to_u64(o), rt2, rn, rd]), ''
        return 1, [], ''
    except Bad as e:
        return -1, [], e.msg

# ---------------- 样本 ----------------
# (mn, rest, pass, pos, syms)
def samples():
    out = []
    def add(mn, rest, pass_=1, pos=0, syms=None): out.append((mn, rest, pass_, pos, syms or {}))
    S = {'foo': 0x40, 'L': 0x200, 'K': 7, '_start': 0, 'beg': 0x1000}
    groups = [
        ['nop','yield','wfe','sev','svc #0','svc #0x80','hlt #1','brk #0xffff'],
        ['wfi','sevl','esb','csdb','clrex','ssbb','pssbb','hint #0','hint #127',
         'hint #128','dmb sy','dmb ishld','dsb ish','dsb','isb','isb ish','dmb xx',
         'mrs x0, nzcv','msr nzcv, x1','mrs x2, ctr_el0','mrs x3, cntvct_el0',
         'msr ctr_el0, x0','mrs x0, sctlr_el1','dc zva, sp','dc cvau, x1',
         'dc civac, x2','ic ivau, x3','ic iallu','ic ialluis','dc xx, x0',
         'prfm pldl1keep, [sp]','prfm pstl2strm, [x0, #16]',
         'prfum plil1keep, [x0, #-8]','prfm #31, [sp, #64]','prfm xx, [sp]',
         'adc x0, x1, x2','adcs w0, w1, w2','sbc x0, x1, x2','sbcs x3, x4, x5',
         'ngc x0, x1','ngcs w2, w3','neg x0, x1','negs w0, w1','neg x0, x1, lsl #2',
         'mvn x0, x1','mvn w2, w3, lsr #4','ccmp x0, x1, #5, eq',
         'ccmn x0, #3, #0, ne','ccmp w0, w1, #15, al','ccmp x0, x1, #0, xx',
         'ccmp x0, x1, #16, eq','mov v0.b[0], w1','mov v1.s[2], w3',
         'mov v2.d[1], x4','mov w5, v0.s[1]','mov x6, v3.d[0]',
         'mov w7, v0.b[0]'],
        ['ret','ret x3','br x4','blr x30','b foo','bl L','b .+4','b foo-8',
         'b.eq foo','b.ne L','cbz x0, foo','cbnz w3, L','tbz x1, #3, foo',
         'tbnz x2, #63, L','adr x0, foo','adrp x1, L','adr x5, beg'],
        ['movz x0, #0','movz w1, #0xffff','movk x2, #0x1234, lsl #16',
         'movn x3, #1','mov x0, #0','mov x0, #0x1122334455667788',
         'mov w1, #0x1234','mov x0, x1','mov sp, x2','mov x3, sp',
         'mov x0, #0xff00ff00ff00ff00','mov x0, #0xaaaaaaaaaaaaaaaa'],
        ['add x0, x1, x2','sub x3, x4, #8','adds x0, x1, #0xfff','subs w2, w3, w4',
         'cmp x0, #1','cmn x1, x2','add x0, x1, #0x1000, lsl #12',
         'sub x0, x1, x2, lsl #3','add x0, x1, w2, uxtw #2',
         'cmp x0, x1, asr #5','add x0, sp, #16','sub sp, sp, #32'],
        # 错误与边界
        ['svc','svc x0','ret zz','br','b','b x0','b foo','b.eq','adr x0','adr zz, foo',
         'movz','movz zz, #1','mov x0','mov x0, zz','mov x0, #zz',
         'add x0, x1','add','cmp x0','tbz x0, #99, foo','tbz x0, zz, foo'],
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
         'csneg x0, x1, x2, ge','cset x0, hi','csetm w1, lo'],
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
        ['str x0, [x1]','ldr x0, [x1]','strb w0, [x1, #1]','ldrb w0, [x1, #-1]',
         'strh w0, [x1, #8]','ldrh w0, [x1, #0x100]','ldrsw x0, [x1, #4]',
         'ldrsb w0, [x1]','ldrsh x0, [x1]','stur x0, [x1, #-8]',
         'ldur w0, [x1, #255]','ldr x0, [x1, x2]','str x0, [x1, x2, lsl #3]',
         'ldr x0, [x1, #8]!','ldr x0, [x1], #8','ldr x0, =L',
         'ldr w0, foo','ldr x0, [sp, #16]'],
        ['ldp x0, x1, [sp]','stp x0, x1, [sp, #16]','ldp w0, w1, [x2, #-8]',
         'stp x0, x1, [x2, #64]!','ldp x0, x1, [x2], #16'],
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
