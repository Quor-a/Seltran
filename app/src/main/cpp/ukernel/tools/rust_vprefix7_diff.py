#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix7_diff.py — 阶段 2 第十七步: SIMD/FP 前置组第七片三方对拍。

三份无共享实现:
  - C:      asm_sme_c / asm_sve_c 真实发射 (业务链 sme 在 sve 之前)
  - Rust:   rust/src/vparse7.rs 的 uk_rs_asm_vprefix7 (直接产出指令字)
  - Python: 本文件从 C 源独立解析 sve_pattern 17 项表 + pred_count 规则
            + 决策/位拼装模型

覆盖: SVE (PTRUE/PTRUES/WHILELT·LE·LO·LS/谓词 ADD·SUB/LD1B·ST1B) 与
SME (SMSTART/SMSTOP/ZERO/MOVA·MOV/FMOPA·SMOPA·UMOPA/ZA tile 访存),
含 10 个辅助的截断/strtoul/strtoull/skipws/strncasecmp_p 语义。
输入 hex(mn)|hex(rest), 诊断 `--arm64-rs-vprefix7-selftest` 输出 VP7-CASE,
本工具逐行复算 rc/words/字节/错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix7_diff.py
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
WS = b' \t\n\x0b\x0c\r'

def trim(b):
    a, z = 0, len(b)
    while a < z and b[a] in WS: a += 1
    while z > a and b[z-1] in WS: z -= 1
    return b[a:z]

def skipws(b):
    a = 0
    while a < len(b) and b[a] in WS: a += 1
    return b[a:]

def parse_num(s):
    """对齐 C parse_num_c + strtoull(s,&end,0) (要求消费到结尾)。"""
    if not s: return None
    neg = False
    if s[0] in b'+-': neg = s[0] == ord('-'); s = s[1:]
    if not s: return None
    inner = False
    if s[0] in b'+-': inner = s[0] == ord('-'); s = s[1:]
    z = strtoul_prefix(s, 0)
    if z is None or z[1] != len(s): return None
    v = z[0]
    if inner: v = (-v) & U64
    if neg: v = (-v) & U64
    return v

def strtoul_prefix(s, base):
    """C strtoul(s,&e,base): 返回 (值, 消费长度), 不要求到结尾。"""
    i = 0
    while i < len(s) and s[i] in WS: i += 1
    neg = False
    if i < len(s) and s[i] in b'+-': neg = s[i] == ord('-'); i += 1
    if base == 0:
        if i+1 < len(s) and s[i] == ord('0') and s[i+1] in b'xX': radix, ds = 16, i+2
        elif i+1 < len(s) and s[i] == ord('0') and s[i+1] in b'bB': radix, ds = 2, i+2  # decode phase99
        elif i < len(s) and s[i] == ord('0'): radix, ds = 8, i
        else: radix, ds = 10, i
    else: radix, ds = base, i
    j = ds
    while j < len(s):
        c = s[j]
        ok = (48 <= c <= 57) or (radix == 16 and (97 <= c <= 102 or 65 <= c <= 70))
        if radix == 2: ok = 48 <= c <= 49
        elif radix == 8: ok = 48 <= c <= 55
        elif radix == 10: ok = 48 <= c <= 57
        elif radix == 16: ok = (48 <= c <= 57) or (97 <= c <= 102) or (65 <= c <= 70)
        if not ok: break
        j += 1
    if j == ds:
        if radix == 8 and ds < len(s) and s[ds] == ord('0'): return 0, ds+1
        if radix == 2: return 0, ds-1  # decode phase99: 0b 无位只消费 0
        return None
    v = 0
    for c in s[ds:j]:
        d = c-48 if c <= 57 else (c-97+10 if c >= 97 else c-65+10)
        v = min(v*radix + d, U64)
    if neg: v = (-v) & U64
    return v, j

def strtoul10(s): return strtoul_prefix(s, 10)

def sve_split(s, mx):
    work = bytearray(s) + b'\0'
    depth = 0
    for i in range(len(work)):
        c = work[i]
        if c in b'{[': depth += 1
        elif c in b'}]': depth -= 1
        elif c == ord(',') and depth == 0: work[i] = 0
    out = []; start = 0
    for i in range(len(work)):
        if work[i] == 0:
            if len(out) < mx: out.append(bytes(trim(work[start:i])))
            start = i+1
    return out

def szof(c):
    if c in b'bB': return 0
    if c in b'hH': return 1
    if c in b'sS': return 2
    if c in b'dD': return 3
    return 4

def sve_zreg(s):
    p = 0
    while p < len(s) and s[p] in b'{ ': p += 1
    if p >= len(s) or s[p] not in b'zZ': return None
    z = strtoul10(s[p+1:])
    if z is None or z[1] == 0 or z[0] > 31: return None
    q = p+1+z[1]
    k = s.find(b'.', q)
    if k < 0: return None
    c = s[k+1] if k+1 < len(s) else 0
    sz = szof(bytes([c]))
    tail = s[k+2:]
    if sz > 3 or (tail and tail != b'}'): return None
    return z[0], sz

def sve_preg(s):
    if not s or s[0] not in b'pP': return None
    z = strtoul10(s[1:])
    if z is None or z[1] == 0 or z[0] > 15: return None
    r = s[1+z[1]:]
    if not r: return z[0], 0, 0
    if len(r) == 2 and r[0] == ord('/') and r[1] in b'mz':
        return z[0], 0, (1 if r[1] == ord('m') else 2)
    if r[0] == ord('.') and len(r) == 2:
        sz = szof(r[1:2])
        if sz <= 3: return z[0], sz, 3
    return None

def sve_gpr(s0):
    p = skipws(s0)
    if p == b'xzr': return 31, 1
    if p == b'wzr': return 31, 0
    if p == b'sp': return 31, 1
    if not p: return None
    sf = 1 if p[0] in b'xX' else (0 if p[0] in b'wW' else -1)
    if sf < 0: return None
    z = strtoul10(p[1:])
    if z is None or z[1] == 0 or z[0] > 31 or 1+z[1] != len(p): return None
    return z[0], sf

def sve_pattern(s):
    p = skipws(s)
    for n, v in PATTERNS:
        if n.encode() == p: return v
    if p[:1] == b'#':
        v = parse_num(p[1:])
        if v is not None and v <= 31: return v
    return None

def pred_count(pat):
    if pat == 0: return 1
    if pat <= 8: return 1
    if pat <= 13: return 1
    if pat in (29, 30): return 2
    if pat == 31: return 3
    return 0

def strncasecmp_p(a, b, n):
    for i in range(n):
        x = a[i] if i < len(a) else 0
        y = b[i] if i < len(b) else 0
        if 65 <= x <= 90: x += 32
        if 65 <= y <= 90: y += 32
        if x != y: return False
        if x == 0: return True
    return True

def sve_addr(s):
    n = len(s)
    if n < 3 or n >= 256 or s[0] != ord('[') or s[n-1] != ord(']'): return None
    b = bytearray(s[1:n-1])
    k = b.find(b',')
    q = None
    if k >= 0: q = bytes(skipws(b[k+1:])); b = b[:k]
    z = sve_gpr(bytes(b))
    if z is None: return None
    rn = z[0]; imm4 = 0
    if q is not None:
        if q[:1] != b'#': return None
        zp = strtoul_prefix(q[1:], 0)
        if zp is None or zp[1] == 0: return None
        v, e = zp
        tail = skipws(q[1+e:])
        if tail:
            if tail[0] != ord(','): return None
            if not strncasecmp_p(skipws(tail[1:]), b'mul vl', 6): return None
        if v > 7 and v < 0xFFFFFFFFFFFFFFF8: return None
        imm4 = (v if v < (1<<63) else v-(1<<64)) & 15
    return rn, imm4, 1

def sme_tsz(s): return {b'b':0,b'h':1,b's':2,b'd':3}.get(s)

def sme_tile(s):
    buf = s[:127]
    p = 0
    while p < len(buf) and buf[p] in b'{ ': p += 1
    t = buf[p:]
    if t[:2] != b'za': return None
    z = strtoul10(t[2:])
    if z is None: return None
    tl, q = z[0], 2+z[1]
    v = 0 if t[q:q+1] == b'h' else (1 if t[q:q+1] == b'v' else -1)
    if v < 0 or t[q+1:q+2] != b'.': return None
    sz = sme_tsz(t[q+2:q+3])
    if sz is None or tl >= (1 << sz): return None
    k = t.find(b'[')
    if k < 0 or t[k+1:k+2] != b'w': return None
    z = strtoul10(t[k+2:])
    if z is None or z[0] < 12 or z[0] > 15: return None
    q2 = k+2+z[1]
    if t[q2:q2+1] != b',': return None
    q2 += 1
    while q2 < len(t) and t[q2] in b' #': q2 += 1
    z2 = strtoul10(t[q2:])
    if z2 is None or z2[0] >= (16 >> sz): return None
    return v, sz, z[0]-12, z2[0], tl

def sve_imm(s):
    if s[:1] != b'#': return None
    z = strtoul_prefix(s[1:], 0)
    if z is None or z[1] == 0 or 1+z[1] != len(s): return None
    v = z[0]
    return v-(1<<64) if v >= (1<<63) else v

def sme_preg(s, suf):
    if s[:1] != b'p': return None
    z = strtoul10(s[1:])
    if z is None or z[0] > 7: return None
    if s[1+z[1]:] != suf: return None
    return z[0]

# ---------------- 官方表 (从 C 源独立解析) ----------------
def load_tables():
    s = open(R('src','uk_arm64_asm.c'), encoding='utf-8').read()
    a = s.index('static int sve_pattern('); a = s.index('pats[] = {', a); b = s.index('};', a)
    pats = [(n,int(v)) for n,v in re.findall(r'\{"([^"]+)",(\d+)\}', s[a:b])]
    h = open(R('src','uk_arm64_int.h'), encoding='utf-8').read()
    assert 'a64_sve_pred_count' in h and '14..28 未建模' in h, 'pred_count 规则源缺失'
    return pats
PATTERNS = load_tables()

class Bad(Exception):
    def __init__(self, m): self.m = m
    @staticmethod
    def err(m): raise Bad(m)

def bad_op(mn): return '%s: 非法 SVE 操作数 (固定 VL=128 教学子集)' % mn
def bad_sme(mn, rest): return '%s: 无效 SME 语法: %s' % (mn, rest)

def decide(mn, rest):
    """返回 (rc, words, err); 业务链 sme 在 sve 之前。"""
    try:
        rb = rest.encode()
        work = rb[:2047]
        t = sve_split(work, 8)
        n = len(t)
        g = lambda k: t[k] if k < n else b''
        MOPA = ('fmopa','fmops','bfmopa','bfmops','smopa','smops','umopa','umops',
                'sumopa','sumops','usmopa','usmops')
        SME = ('smstart','smstop','zero','mova','mov','addha','addva','rdsvl',
               'addsvl','addspl','ld1b','st1b','ld1h','st1h','ld1w','st1w',
               'ld1d','st1d') + MOPA
        SVE = ('ptrue','ptrues','whilelt','whilele','whilelo','whilels','add','sub','ld1b','st1b')
        # ---- asm_sme (第五阶段 B 扩展同步 C asm_sme_c) ----
        shared_no_za = (mn == 'mov' or mn.startswith('ld1') or mn.startswith('st1')) \
            and b'za' not in rb
        if mn in SME and not shared_no_za:
            if mn in ('smstart','smstop'):
                start = 1 if mn == 'smstart' else 0
                if n == 0 or (n == 1 and not g(0)): k2 = 6 + start
                elif n == 1 and g(0) == b'sm': k2 = 2 + start
                elif n == 1 and g(0) == b'za': k2 = 4 + start
                else: Bad.err(bad_sme(mn, rest))
                return 0, [(0xD503407F | (k2 << 8)) & M32], ''
            if mn in ('rdsvl','addsvl','addspl'):
                is_rd = mn == 'rdsvl'
                a = sve_gpr(g(0))
                if n != (2 if is_rd else 3) or a is None or a[1] != 1:
                    Bad.err(bad_sme(mn, rest))
                rd = a[0]; rn = 31
                if not is_rd:
                    b2 = sve_gpr(g(1))
                    if b2 is None or b2[1] != 1: Bad.err(bad_sme(mn, rest))
                    rn = b2[0]
                imm = sve_imm(g(1 if is_rd else 2))
                if imm is None or imm < -32 or imm > 31: Bad.err(bad_sme(mn, rest))
                if is_rd:
                    w = 0x04BF5800 | ((imm & 63) << 5) | rd
                else:
                    w = 0x04205800 | ((1 << 22) if mn == 'addspl' else 0) | \
                        (rn << 16) | ((imm & 63) << 5) | rd
                return 0, [w & M32], ''
            if mn == 'zero':
                if n != 1: Bad.err(bad_sme(mn, rest))
                name = bytearray(g(0)[:63]); p = 0
                while p < len(name) and name[p] == ord('{'): p += 1
                k = bytes(name[p:]).find(b'}')
                if k >= 0: name = name[:p+k]
                q = bytes(name[p:])
                if q in (b'za', b'za0.b'): imm8 = 0xFF
                elif q[:2] == b'za':
                    z = strtoul10(q[2:])
                    if z is None: Bad.err(bad_sme(mn, rest))
                    tile, rem = z[0], q[2+z[1]:]
                    if rem[:1] != b'.': Bad.err(bad_sme(mn, rest))
                    sz = sme_tsz(rem[1:])
                    if sz is None: Bad.err(bad_sme(mn, rest))
                    if sz == 0 and tile == 0: imm8 = 0xFF
                    elif sz == 1 and tile < 2: imm8 = (0x55 << tile) & M32
                    elif sz == 2 and tile < 4: imm8 = (0x11 << tile) & M32
                    elif sz == 3 and tile < 8: imm8 = (1 << tile) & M32
                    else: Bad.err(bad_sme(mn, rest))
                else: Bad.err(bad_sme(mn, rest))
                return 0, [(0xC0080000 | imm8) & M32], ''
            if mn == 'mova' or (mn == 'mov' and b'za' in rb):
                if n != 3: Bad.err(bad_sme(mn, rest))
                d = 0 if b'za' in g(0) else 1
                pg = sme_preg(g(1), b'/m')
                if pg is None: Bad.err(bad_sme(mn, rest))
                if d:
                    a = sve_zreg(g(0)); b = sme_tile(g(2))
                    if a is None or b is None: Bad.err(bad_sme(mn, rest))
                    zn, zsz = a; v, tsz, rs, imm, tile = b
                else:
                    b = sme_tile(g(0)); a = sve_zreg(g(2))
                    if a is None or b is None: Bad.err(bad_sme(mn, rest))
                    zn, zsz = a; v, tsz, rs, imm, tile = b
                sz = tsz
                if sz != zsz: Bad.err('%s: SME MOVA 排列不一致' % mn)
                field = (tile << (4 - sz)) | imm
                low = ((field << 5) | zn) if d else ((zn << 5) | field)
                return 0, [(0xC0000000 | (sz << 22) | (d << 17) |
                            (v << 15) | (rs << 13) | (pg << 10) | low) & M32], ''
            if mn in ('addha','addva'):
                if n != 4 or g(0)[:2] != b'za': Bad.err(bad_sme(mn, rest))
                z = strtoul10(g(0)[2:])
                if z is None: Bad.err(bad_sme(mn, rest))
                tile, rem = z[0], g(0)[2+z[1]:]
                sz = 2 if rem == b'.s' else (3 if rem == b'.d' else -1)
                if sz < 0 or tile >= (1 << sz): Bad.err(bad_sme(mn, rest))
                pg = sme_preg(g(1), b'/m'); pm = sme_preg(g(2), b'/m')
                a = sve_zreg(g(3))
                if pg is None or pm is None or a is None or a[1] != sz:
                    Bad.err(bad_sme(mn, rest))
                zn = a[0]
                return 0, [(0xC0100000 | (sz << 22) |
                            ((1 << 16) if mn == 'addva' else 0) |
                            (pm << 13) | (pg << 10) | (zn << 5) | tile) & M32], ''
            if mn in MOPA:
                if n != 5 or g(0)[:2] != b'za': Bad.err(bad_sme(mn, rest))
                z = strtoul10(g(0)[2:])
                if z is None: Bad.err(bad_sme(mn, rest))
                tile, rem = z[0], g(0)[2+z[1]:]
                sz = 2 if rem == b'.s' else (3 if rem == b'.d' else -1)
                if sz < 0 or tile >= (1 << sz): Bad.err(bad_sme(mn, rest))
                pg = sme_preg(g(1), b'/m'); pm = sme_preg(g(2), b'/m')
                if pg is None or pm is None: Bad.err(bad_sme(mn, rest))
                isfp = mn[0] in 'fb'; sub = mn.endswith('s')
                a = sve_zreg(g(3))
                if a is None: Bad.err(bad_sme(mn, rest))
                zn, zsz = a
                if isfp and mn[0] == 'b':
                    if sz != 2 or zsz != 1: Bad.err(bad_sme(mn, rest))
                    op = 12
                elif isfp:
                    if zsz != sz: Bad.err(bad_sme(mn, rest))
                    op = 4 if sz == 2 else 6
                else:
                    if zsz != (0 if sz == 2 else 1): Bad.err(bad_sme(mn, rest))
                    if mn.startswith('smop'): op = 4 if sz == 2 else 6
                    elif mn.startswith('sumop'): op = 5 if sz == 2 else 7
                    elif mn.startswith('usmop'): op = 12 if sz == 2 else 14
                    else: op = 13 if sz == 2 else 15
                a2 = sve_zreg(g(4))
                if a2 is None: Bad.err(bad_sme(mn, rest))
                zm, zsz2 = a2
                if isfp and mn[0] == 'b':
                    if zsz2 != 1: Bad.err(bad_sme(mn, rest))
                elif zsz2 != (sz if isfp else (0 if sz == 2 else 1)):
                    Bad.err(bad_sme(mn, rest))
                return 0, [((0x80000000 if isfp else 0xA0000000) | (op << 21) |
                            (zm << 16) | (pm << 13) | (pg << 10) | (zn << 5) |
                            (0x10 if sub else 0) | tile) & M32], ''
            # LD1/ST1 ZA tile slice (.b/.h/.w/.d)
            l = mn[0] == 'l'
            want = {'b':0,'h':1,'w':2}.get(mn[3], 3)
            if n != 3: Bad.err(bad_sme(mn, rest))
            b = sme_tile(g(0))
            if b is None or b[1] != want: Bad.err(bad_sme(mn, rest))
            v, tsz, rs, imm, tile = b
            pg = sme_preg(g(1), b'/z' if l else b'')
            if pg is None: Bad.err(bad_sme(mn, rest))
            p = g(2)
            if p[:2] != b'[x': Bad.err(bad_sme(mn, rest))
            z = strtoul10(p[2:])
            if z is None or z[0] > 30: Bad.err(bad_sme(mn, rest))
            rn = z[0]; e2 = 2+z[1]; rm = 31
            if p[e2:e2+1] == b',':
                if tsz != 0: Bad.err(bad_sme(mn, rest))
                e2 += 1
                while p[e2:e2+1] == b' ': e2 += 1
                if p[e2:e2+1] != b'x': Bad.err(bad_sme(mn, rest))
                z2 = strtoul10(p[e2+1:])
                if z2 is None or z2[0] > 30: Bad.err(bad_sme(mn, rest))
                rm = z2[0]; e2 = e2+1+z2[1]
            if p[e2:e2+1] != b']': Bad.err(bad_sme(mn, rest))
            field = imm if tsz == 0 else ((tile << (4 - tsz)) | imm)
            return 0, [(0xE0000000 | (tsz << 22) | (0 if l else (1<<21)) | (rm << 16) |
                        (v << 15) | (rs << 13) | (pg << 10) | (rn << 5) | field) & M32], ''
        # ---- asm_sve ----
        if mn in SVE:
            if mn in ('add','sub') and b'/m' not in rb: return 1, [], ''
            if mn in ('ptrue','ptrues'):
                ptrues = mn == 'ptrues'
                ok = 1 <= n <= 2 and sve_preg(g(0)) is not None and sve_preg(g(0))[2] == 3 \
                     and (n != 2 or sve_pattern(g(1)) is not None)
                if not ok: Bad.err(bad_op(mn))
                pd, sz, _ = sve_preg(g(0))
                pat = sve_pattern(g(1)) if n == 2 else 31
                if pred_count(pat) == 0: Bad.err('%s: pattern #%d 未建模' % (mn, pat))
                return 0, [(0x2518E000 | (sz << 22) | (pat << 5) | (int(ptrues) << 4) | pd) & M32], ''
            if mn.startswith('while'):
                u = 1 if ((mn[5] == 'l' and mn[6] == 'o') or mn == 'whilels') else 0
                eq = 1 if mn in ('whilele','whilels') else 0
                a, b = sve_gpr(g(1)), sve_gpr(g(2))
                ok = n == 3 and sve_preg(g(0)) is not None and sve_preg(g(0))[2] == 3 \
                     and a is not None and b is not None and a[1] == b[1]
                if not ok: Bad.err(bad_op(mn))
                pd, sz, _ = sve_preg(g(0)); r1, sf1 = a; r2 = b[0]
                return 0, [(0x25200400 | (sz << 22) | (r2 << 16) | (sf1 << 12) |
                            (u << 11) | (r1 << 5) | (eq << 4) | pd) & M32], ''
            if mn in ('add','sub'):
                op = 1 if mn == 'sub' else 0
                p0, p1, p2, p3 = sve_zreg(g(0)), sve_preg(g(1)), sve_zreg(g(2)), sve_zreg(g(3))
                ok = n == 4 and p0 is not None and p1 is not None and p1[2] == 1 \
                     and p2 is not None and p3 is not None
                if not ok: Bad.err(bad_op(mn))
                zdn, sz = p0; pg = p1[0]; r1, sza = p2; zm, szb = p3
                if pg > 7: Bad.err('%s: 谓词寄存器须为 p0..p7 (官方 Pg 3 位)' % mn)
                if r1 != zdn or sza != sz or szb != sz:
                    Bad.err('%s: Zdn/排列必须与官方约束一致' % mn)
                return 0, [(0x04000000 | (sz << 22) | (op << 16) | (pg << 10) | (zm << 5) | zdn) & M32], ''
            # ld1b / st1b
            ld = mn == 'ld1b'
            p0, p1 = sve_zreg(g(0)), sve_preg(g(1))
            if not (n == 3 and p0 is not None and p1 is not None): Bad.err(bad_op(mn))
            zt, sz = p0; pg, _, suf = p1
            if suf != (2 if ld else 0): Bad.err(bad_op(mn))
            if pg > 7: Bad.err('%s: 谓词寄存器须为 p0..p7 (官方 Pg 3 位)' % mn)
            p2 = sve_addr(g(2))
            if p2 is None: Bad.err(bad_op(mn))
            r1, imm4, _ = p2
            dt = sz << 1
            return 0, [((0xA400A000 if ld else 0xE400E000) | (dt << 20) | ((imm4 & 15) << 16) |
                        (pg << 10) | (r1 << 5) | zt) & M32], ''
        return 1, [], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    pregT = ('p0.b','p1.h','p7.s','p15.d','p0','p3/m','p4/z','p16.b','p0.q','q0.b','p0.B')
    pats = [n for n,_ in PATTERNS] + ['#0','#5','#13','#14','#28','#29','#31','#32','#zz','bogus']
    # PTRUE / PTRUES
    for mn in ('ptrue','ptrues'):
        for pr in pregT:
            add('%s %s' % (mn, pr))
            for pat in pats: add('%s %s, %s' % (mn, pr, pat))
        add('%s p0.b, vl1, all' % mn)
        add('%s' % mn)
    # WHILE*
    gprs = ('x0','w1','xzr','wzr','sp','x30','w31','q0','x32','x1, x2')
    for mn in ('whilelt','whilele','whilelo','whilels'):
        for pr in pregT:
            for a in gprs:
                for b in ('x2','w3','xzr','sp'):
                    add('%s %s, %s, %s' % (mn, pr, a, b))
        add('%s p0.s, x1' % mn)
        add('%s p0.s, x1, x2, x3' % mn)
    # 谓词 ADD/SUB
    arrs = ('b','h','s','d')
    for mn in ('add','sub'):
        for sz in arrs:
            for pg in ('p0/m','p7/m','p8/m','p0/z','p0'):
                add('%s z0.%s, %s, z0.%s, z1.%s' % (mn, sz, pg, sz, sz))
            add('%s z0.%s, p0/m, z1.%s, z1.%s' % (mn, sz, sz, sz))
            add('%s z0.%s, p0/m, z0.%s, z1.%s' % (mn, sz, 'h' if sz != 'h' else 'b', sz))
            add('%s z0.%s, p0/m, z0.%s' % (mn, sz, sz))
            add('%s z32.%s, p0/m, z0.%s, z1.%s' % (mn, sz, sz, sz))
        add('%s z0.s, p0/m, z0.s, z1.s' % mn)
        add('%s x0, p0/m, x0, x1' % mn)
    # SVE LD1B/ST1B
    addrs = ('[x1]','[sp]','[x1, #0]','[x1, #7]','[x1, #-8]','[x1, #8]',
             '[x1, #0, mul vl]','[x2, #7, MUL VL]','[x1, #0, mul v]',
             '[w1]','[x1','x1','[zz]','[x1, #zz]','[x1, #0, mul vl, x3]')
    for mn in ('ld1b','st1b'):
        for zt in ('z0.b','z1.h','z31.d','z32.b','z0.q','{z0.b}'):
            for pr in ('p0/z','p7/z','p0','p0/m','p8/z','p0.s'):
                for ad in addrs:
                    add('%s %s, %s, %s' % (mn, zt, pr, ad))
        add('%s z0.b, p0/z' % mn)
    # SME SMSTART/SMSTOP
    for mn in ('smstart','smstop'):
        for a in ('sm','za','SM','zz','sm, za',''):
            add('%s %s' % (mn, a))
    # ZERO
    zeros = ('{za}','za','za0.b','za0.h','za1.h','za0.s','za3.s','za0.d','za7.d',
             'za8.d','{za1.h}','{za2.s}','{za0.d}','za0.q','zz','{za0.b, za1.b}')
    for z in zeros: add('zero %s' % z)
    # MOVA / MOV
    tiles = ('za0h.b[w12, 0]','za0v.s[w14, #3]','{za0h.h[w15, 2]}',
             'za0h.d[w12, 0]','za1h.b[w12, 0]','za0h.b[w11, 0]',
             'za0h.b[w16, 0]','za0h.b[w12, 16]','za0h.b[w12]')
    zregs = ('z0.b','z1.s','z31.b','z32.b','z0.q')
    for mn in ('mova','mov'):
        for tl in tiles:
            for zr in zregs:
                for pg in ('p0/m','p7/m','p8/m','p0'):
                    add('%s %s, %s, %s' % (mn, tl, pg, zr))
                    add('%s %s, %s, %s' % (mn, zr, pg, tl))
        add('%s za0h.b[w12, 0], p0/m' % mn)
    # MOPA
    for mn in ('fmopa','smopa','umopa'):
        for tile in ('za0.s','za3.s','za4.s','za0.b','za0'):
            for pg in ('p0/m','p7/m','p8/m'):
                for a,b in (('z0.s','z1.s'),('z31.b','z7.b'),('z32.s','z1.s'),('z0.s','z8.s')):
                    add('%s %s, %s, %s, %s, %s' % (mn, tile, pg, pg, a, b))
        add('%s za0.s, p0/m, p0/m, z0.s' % mn)
    # SME LD1B/ST1B ZA slice
    for mn in ('ld1b','st1b'):
        for tl in tiles:
            for pg in ('p0/z','p7','p8/z','p0/m'):
                for ad in ('[x1]','[x1, x2]','[x1,  x30]','[w1]','[x31]','[x1, w2]','[x1','[x1, x2'):
                    add('%s %s, %s, %s' % (mn, tl, pg, ad))
    # SME 第五阶段 B 扩展: 裸 smstart/rdsvl/addha/mopa 族/ZA ldst .h.w.d/mova .d tile
    for mn in ('smstart','smstop'): add(mn)
    for mn in ('rdsvl',):
        for a in ('x0, #1','x0, #-32','x0, #31','x0, #32','x0, #-33','w0, #1',
                  'x0, 1','x0, #0x10','x0, #010','xzr, #0','sp, #1','x0'):
            add('%s %s' % (mn, a))
    for mn in ('addsvl','addspl'):
        for a in ('x0, x1, #1','x0, x1, #-32','x0, sp, #31','x0, w1, #1',
                  'w0, x1, #1','x0, x1, #32','x0, x1'):
            add('%s %s' % (mn, a))
    for mn in ('addha','addva'):
        for a in ('za0.s, p0/m, p1/m, z0.s','za3.s, p7/m, p0/m, z31.s',
                  'za0.d, p0/m, p0/m, z0.d','za7.d, p0/m, p0/m, z0.d',
                  'za4.s, p0/m, p0/m, z0.s','za8.d, p0/m, p0/m, z0.d',
                  'za0.s, p0/m, p0/m, z0.d','za0.b, p0/m, p0/m, z0.b',
                  'za0.s, p8/m, p0/m, z0.s','za0.s, p0, p0/m, z0.s'):
            add('%s %s' % (mn, a))
    for mn in ('fmops','bfmopa','bfmops','smops','umops','sumopa','sumops',
               'usmopa','usmops'):
        for a in ('za0.s, p0/m, p1/m, z0.s, z1.s','za1.s, p0/m, p0/m, z0.h, z1.h',
                  'za0.d, p0/m, p0/m, z0.d, z1.d','za0.d, p0/m, p0/m, z0.h, z1.h',
                  'za0.s, p0/m, p0/m, z0.b, z1.b','za2.s, p7/m, p7/m, z31.b, z7.b'):
            add('%s %s' % (mn, a))
    for mn,tl in (('ld1h','za0h.h[w12, 0]'),('ld1h','za1v.h[w13, 7]'),
                  ('st1h','za1h.h[w12, 3]'),('ld1w','za3h.w[w14, 1]'),
                  ('st1w','za0v.w[w12, 0]'),('ld1d','za7h.d[w15, 1]'),
                  ('st1d','za0v.d[w12, 0]'),('ld1h','za2h.h[w12, 0]'),
                  ('ld1w','za0h.w[w12, 4]'),('ld1d','za0h.d[w12, 2]'),
                  ('ld1h','za0h.b[w12, 0]')):
        pg = 'p0/z' if mn[0] == 'l' else 'p0'
        for ad in ('[x1]','[x1, x2]','[x31]'):
            add('%s {%s}, %s, %s' % (mn, tl, pg, ad))
    for a in ('mova za1h.h[w12, 1], p0/m, z0.h','mova z0.h, p0/m, za1v.h[w12, 1]',
              'mova za3h.s[w12, 2], p0/m, z0.s','mova za7h.d[w12, 1], p0/m, z0.d',
              'mova z0.d, p0/m, za0v.d[w12, 0]','mov za1h.h[w12, 0], p0/m, z0.h',
              'mova zah.b[w12, 0], p0/m, z0.b','mova za0h.b[w12, 0], p/m, z0.b'):
        add(a)
    # Miss 组
    for l in ('zip1 v0.8b, v1.8b, v2.8b','saddl v0.8h, v1.8b, v2.8b',
              'rev64 v0.16b, v1.16b','add x0, x1, x2','zzz v0.8b, v1.8b',
              'ld1 {v0.8b}, [x1]','ld1r {v0.8b}, [x1]'):
        add(l)
    # 固定缓冲截断
    add('ptrue p0.b, ' + 'all,'*700)
    add('whilelt p0.s, ' + 'x1,'*700)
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
            k = (z[0], z[1] if len(z) > 1 else '')
            if k in seen: continue
            seen.add(k); out.append(k)
    # 固定种子模糊
    import random
    rng = random.Random(0xA640D717)
    mns = ('ptrue','ptrues','whilelt','whilele','whilelo','whilels','add','sub',
           'ld1b','st1b','smstart','smstop','zero','mova','mov','fmopa','smopa',
           'umopa','fmops','bfmopa','sumopa','usmops','addha','addva',
           'rdsvl','addsvl','addspl','zip1','saddl','zzz')
    toks = ('p0.b','p0/m','p0/z','p0','z0.b','z0.s','z1.d','x1','w2','xzr','sp',
            'vl1','all','#7','#-8','mul vl','za0','za0.s','za0h.b[w12, 0]',
            'p7/m','z31.b','[x1]','[x1, #0, mul vl]','sm','za','{za}','zz','.s')
    for _ in range(1200):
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
        if not ln.startswith('VP7-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VP7-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VP7-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:40])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VP7-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:40]))
            if cw != exp: bad.append('VP7-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VP7-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VP7-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VP7-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VP7-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VP7-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VP7-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VP7-DIFF cases 数不符')
        if mism: bad.append('VP7-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第七片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
check(len(PATTERNS) == 17, '官方 sve_pattern 17 项表与 pred_count 规则完整解析')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix7-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VP7-CASE 由独立 Python 表/决策/位拼装模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('VP7-CASE '): stat[ln.split()[2]] = stat.get(ln.split()[2],0)+1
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
    check('uk_rs_asm_vprefix7' in nm.stdout,
          '混合 CLI 链接了 Rust 第七片符号 uk_rs_asm_vprefix7')
    check(decide('ptrue','p0.b')[1] != decide('ptrues','p0.b')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix7-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VP7-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组第七片样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
