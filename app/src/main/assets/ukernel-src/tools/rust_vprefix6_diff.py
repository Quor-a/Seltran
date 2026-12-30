#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix6_diff.py — 阶段 2 第十六步: SIMD/FP 前置组第六片三方对拍。

三份无共享实现:
  - C:      asm_ldst_lane_c / asm_ldst_multi_c 真实发射
  - Rust:   rust/src/vparse6.rs 的 uk_rs_asm_vprefix6 (复用 enc2 kind 25/23)
  - Python: 本文件从 C 源独立解析 ldm_arrange/opc 两张表 + 决策/编码模型

覆盖: ld1..ld4/st1..st4 的单结构 lane 形式与多结构/交织形式, 含
寄存器列表连续性、排列一致性、lane 索引 Q/S/size 反推、基址与后索引
立即数校验, 以及 snprintf 各级固定缓冲截断。
输入 hex(mn)|hex(rest), 诊断 `--arm64-rs-vprefix6-selftest` 输出 VP6-CASE,
本工具逐行复算 rc/words/字节/错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix6_diff.py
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
    """返回 (reg, arr, idx), 对齐 C sf_parse_reg (63 字节截断)。"""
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
    """对齐 C strtok(list,","), 返回 (items, overflow)。"""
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

def ldst_mn(mn):
    if len(mn) != 3: return None
    if not ((mn[0] == 'l' and mn[1] == 'd') or (mn[0] == 's' and mn[1] == 't')): return None
    if mn[2] < '1' or mn[2] > '4': return None
    return (1 if mn[0] == 'l' else 0, int(mn[2]))

def enc_ldst_lane(a):
    q,post,l,r,rm,opcode,ss,size,rn,rt = a
    return ((q<<30) | (0x0D<<24) | (post<<23) | (l<<22) | (r<<21) |
            (rm<<16) | (opcode<<13) | (ss<<12) | (size<<10) | (rn<<5) | rt) & M32

def enc_ldst_multi(a):
    q,l,rm,opcode,size,rn,rt,post = a  # phase31: post 显式 (x0 后索引)
    return ((q<<30) | (0x0C<<24) | (post<<23) | (l<<22) | (rm<<16) |
            (opcode<<12) | (size<<10) | (rn<<5) | rt) & M32

# ---------------- 官方两张表 (从 C 源独立解析) ----------------
def load_tables():
    s = open(R('src','uk_arm64_asm.c'), encoding='utf-8').read()
    a = s.index('static int ldm_arrange('); b = s.index('};', a)
    ldm = [(n,int(q),int(sz)) for n,q,sz in
           re.findall(r'\{"([^"]+)",(\d+),(\d+)\}', s[a:b])]
    a = s.index('static int asm_ldst_multi_c('); b = s.index('};', a)
    opc = [(int(r),int(se),int(op,16)) for r,se,op in
           re.findall(r'\{(\d+),(\d+),(0x[0-9A-Fa-f]+)\}', s[a:b])]
    return ldm, opc
LDM, OPC = load_tables()

class Bad(Exception):
    def __init__(self, m): self.m = m
    @staticmethod
    def err(m): raise Bad(m)

def tail(p0, mn, want_imm, bad_num, bad_val):
    """对齐 C 两组共用的基址 + 后索引尾部形状。返回 (Rn,Rm,post)。"""
    p = skipws(p0)
    if p and p[0] == ',': p = skipws(p[1:])
    if not p or p[0] != '[': Bad.err('%s: 需要 [基址]' % mn)
    if ']' not in p: Bad.err("%s: 基址缺少 ']'" % mn)
    cl = p.index(']')
    base = trim(cbytes(p[1:cl], 31))
    z = parse_reg(base)
    if z is None: Bad.err("%s: bad base '%s'" % (mn, base))
    rn = z[0]
    p = skipws(p[cl+1:])
    rm, post = 0, 0
    if p and p[0] == ',':
        imm = trim(p[1:]); post = 1
        if imm and imm[0] == '#':
            v = parse_num(imm[1:])
            if v is None: Bad.err(bad_num)
            if v != want_imm: Bad.err(bad_val)
            rm = 31
        else:
            z = parse_reg(imm)
            if z is None or z[0] == 31 or not z[2]:
                Bad.err('%s: 后索引寄存器应为 x0..x30' % mn)
            rm = z[0]
    return rn, rm, post

def vreg_list(mn, items):
    # phase31: 列表/范围双形, 与 C parse_vreg_list 同口径
    regs = []; arr = []; overflow = False
    for it in items:
        if '-' in it:
            a, b = it.split('-', 1); a = trim(a); b = trim(b)
            za, zb = sf_parse_reg(a), sf_parse_reg(b)
            if (za is None or zb is None or not a.startswith('v')
                    or not b.startswith('v') or za[2] >= 0 or zb[2] >= 0
                    or za[1] != zb[1]):
                Bad.err("%s: bad vector register range '%s'" % (mn, a))
            cnt = ((zb[0] - za[0]) & 31) + 1
            if cnt < 2: Bad.err('%s: 范围形至少两个向量寄存器' % mn)
            for k in range(cnt):
                if len(regs) >= 4: overflow = True
                else: regs.append((za[0]+k) & 31); arr.append(za[1])
        else:
            q = sf_parse_reg(it)
            if q is None or not it.startswith('v') or q[2] >= 0:
                Bad.err("%s: bad vector register '%s'" % (mn, it))
            if len(regs) >= 4: overflow = True
            else: regs.append(q[0]); arr.append(q[1])
    return regs, arr, overflow

def decide(mn, rest):
    """返回 (rc, words, err)。"""
    try:
        z = ldst_mn(mn)
        if z is None: return 1, [], ''
        l, selem = z
        work = cbytes(rest, 2047)
        lb = work.find('{'); rb = work.find('}')
        lb = lb if lb >= 0 else None; rb = rb if rb >= 0 else None

        # ---- asm_ldst_lane ----
        if lb is not None and rb is not None and rb >= lb:
            after = skipws(work[rb+1:])
            if after and after[0] == '[' and len(after) > 1 and after[1].isdigit():
                if ']' not in after[1:]:
                    Bad.err("%s: lane 索引缺少 ']'" % mn)
                le = 1 + after[1:].index(']')
                lane = cbytes(after[1:le], 31)
                index = parse_num(lane)
                if index is None: Bad.err("%s: bad lane index '%s'" % (mn, lane))
                lst = cbytes(work[lb+1:rb], 255)
                items, tok_overflow = tok_list(lst, 4)
                regs, arr, overflow = vreg_list(mn, items)
                if overflow or tok_overflow: Bad.err('%s: 寄存器列表过长' % mn)
                if len(regs) != selem: Bad.err('%s: 需要恰好 %d 个向量寄存器' % (mn, selem))
                width = 0xFF
                for k in range(selem):
                    w2 = {'b':0,'h':1,'s':2,'d':3}.get(arr[k])
                    if w2 is None:
                        Bad.err("%s: lane 排列应为 b/h/s/d (得到 '%s')" % (mn, arr[k]))
                    if k == 0: width = w2
                    elif w2 != width: Bad.err('%s: lane 排列必须一致' % mn)
                    if regs[k] != ((regs[0] + k) & 31):
                        Bad.err('%s: 寄存器列表必须连续' % mn)
                maxidx = 15 >> width
                if index > maxidx: Bad.err('%s: lane 索引越界 (0..%d)' % (mn, maxidx))
                ix = index
                if width == 0: q, ss, size = (ix>>3)&1, (ix>>2)&1, ix&3
                elif width == 1: q, ss, size = (ix>>2)&1, (ix>>1)&1, (ix&1)<<1
                elif width == 2: q, ss, size = (ix>>1)&1, ix&1, 0
                else: q, ss, size = ix&1, 0, 1
                opcode = (2 if width == 3 else width) << 1
                r = (selem-1) & 1
                opcode |= (selem-1) >> 1
                ebytes = 1 << width
                rt = regs[0]
                p0 = skipws(after[le+1:])
                exp = '%s: 立即数后索引应为 #%d (selem*ebytes)' % (mn, selem*ebytes)
                rn, rm, post = tail(p0, mn, selem*ebytes, exp, exp)
                return 0, [enc_ldst_lane([q,post,l,r,rm,opcode,ss,size,rn,rt])], ''

        # ---- asm_ldst_multi ----
        if lb is None: return 1, [], ''
        if rb is None or rb < lb: Bad.err("%s: 寄存器列表缺少 '}'" % mn)
        lst = cbytes(work[lb+1:rb], 255)
        items, tok_overflow = tok_list(lst, 4)
        regs, arr, overflow = vreg_list(mn, items)
        nreg = len(regs)
        if nreg == 0 or overflow or tok_overflow: Bad.err('%s: 只支持 1~4 个向量寄存器' % mn)
        z = next((x for x in LDM if x[0] == arr[0]), None)
        if z is None: Bad.err("%s: 不支持的排列 '%s'" % (mn, arr[0]))
        qs, size = z[1], z[2]
        for k in range(1, nreg):
            if arr[k] != arr[0] or regs[k] != ((regs[0]+k) & 31):
                Bad.err('%s: 寄存器列表必须连续且排列一致' % mn)
        rt = regs[0]
        if selem > 1 and nreg != selem:
            Bad.err('%s: 交织结构需要恰好 %d 个连续向量寄存器' % (mn, selem))
        rpt = 1 if selem > 1 else nreg
        z = next((x for x in OPC if x[0] == rpt and x[1] == selem), None)
        if z is None: Bad.err('%s: 不支持的寄存器数组合' % mn)
        opcode = z[2]
        if size == 3 and qs == 0 and selem != 1:
            Bad.err('%s: 1D 排列不允许交织结构' % mn)
        p0 = skipws(work[rb+1:])
        datasize = 64 << qs
        expimm = rpt * selem * (datasize // 8)
        rn, rm, post = tail(p0, mn, expimm,
                         '%s: bad post-index immediate' % mn,
                         '%s: 立即数后索引应为 #%d (官方 Q 编码)' % (mn, expimm))
        return 0, [enc_ldst_multi([qs,l,rm,opcode,size,rn,rt,post])], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def vlist(regs, arr):
    return '{' + ', '.join('v%d.%s' % (r, arr) for r in regs) + '}'

def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    mns = ['%s%d' % (pfx, i) for pfx in ('ld','st') for i in range(1,5)]
    # lane: 4 排列 × index 0..maxidx+1 × 后索引变体
    for mn in mns:
        selem = int(mn[2]); L = mn[0] == 'l'
        for arr, width in (('b',0),('h',1),('s',2),('d',3)):
            maxidx = 15 >> width
            ebytes = 1 << width
            for ix in range(0, maxidx+2):
                regs = [(k+2) & 31 for k in range(selem)]
                add('%s %s[%d], [x1]' % (mn, vlist(regs,[arr]*selem), ix))
                add('%s %s[%d], [x1], #%d' % (mn, vlist(regs,[arr]*selem), ix, selem*ebytes))
                add('%s %s[%d], [x1], x3' % (mn, vlist(regs,[arr]*selem), ix))
            # 错误分支
            add('%s %s[0], [x1], #0' % (mn, vlist([(k+2)&31 for k in range(selem)],[arr]*selem)))
            add('%s %s[0]' % (mn, vlist([(k+2)&31 for k in range(selem)],[arr]*selem)))
            add('%s %s[zz], [x1]' % (mn, vlist([(k+2)&31 for k in range(selem)],[arr]*selem)))
            add('%s %s[0], [x1' % (mn, vlist([(k+2)&31 for k in range(selem)],[arr]*selem)))
            add('%s %s[0], [zz]' % (mn, vlist([(k+2)&31 for k in range(selem)],[arr]*selem)))
            add('%s %s[0], [x1], w3' % (mn, vlist([(k+2)&31 for k in range(selem)],[arr]*selem)))
        # 列表连续性 / 排列一致性 / 个数
        good = [(k+2)&31 for k in range(selem)]
        add('%s %s[0], [x1]' % (mn, vlist(good, ['b']*selem)))
        add('%s %s[0], [x1]' % (mn, vlist([9]*selem, ['b']*selem)))
        add('%s %s[0], [x1]' % (mn, vlist(good, ['b'] + ['h']*(selem-1))))
        add('%s %s[0], [x1]' % (mn, vlist(good[:max(1,selem-1)], ['b']*max(1,selem-1))))
        add('%s {v0.8b}[0], [x1]' % mn)
        add('%s %s[0], [x1]' % (mn, vlist(good+[20], ['b']*(selem+1))))
        add('%s %s[0], [x1]' % (mn, '{'+', '.join('v%d.b'%r for r in good)+', }'))
    # multi: 8 排列 × nreg 1..4 × 后索引
    for mn in mns:
        selem = int(mn[2])
        for arr, q, size in LDM:
            datasize = 64 << q
            for nreg in range(1, 5):
                regs = [(k+2) & 31 for k in range(nreg)]
                rpt = 1 if selem > 1 else nreg
                expimm = rpt * selem * (datasize // 8)
                add('%s %s, [x1]' % (mn, vlist(regs,[arr]*nreg)))
                add('%s %s, [x1], #%d' % (mn, vlist(regs,[arr]*nreg), expimm))
                add('%s %s, [x1], #0' % (mn, vlist(regs,[arr]*nreg)))
                add('%s %s, [x1], x3' % (mn, vlist(regs,[arr]*nreg)))
        # 错误分支
        add('%s {v0.8b, [x1]' % mn)
        add('%s {v0.8b}' % mn)
        add('%s {v0.zz}, [x1]' % mn)
        add('%s {v0.8b, v2.8b}, [x1]' % mn)
        add('%s {v0.8b, v2.16b}, [x1]' % mn)
        add('%s {v0.8b, v1.8b, v2.8b, v3.8b, v4.8b}, [x1]' % mn)
        add('%s {v0.8b}, [x1], #zz' % mn)
        add('%s {v0.8b}, [x1], wzr' % mn)
        add('%s {v0.8b}, [zz]' % mn)
        add('%s {v0.8b}, [x1' % mn)
    # 广播形式 (replicate, 4 字符 mn) 与其它 Miss
    for l in ('ld1r {v0.8b}, [x1]','ld2r {v0.8b, v1.8b}, [x1]',
              'zip1 v0.8b, v1.8b, v2.8b','saddl v0.8h, v1.8b, v2.8b',
              'rev64 v0.16b, v1.16b','add x0, x1, x2','zzz v0.8b, v1.8b',
              'ld5 {v0.8b}, [x1]','st0 {v0.8b}, [x1]'):
        add(l)
    # 固定缓冲截断样本
    long_reg = 'v0.' + 'b'*80
    add('ld1 {%s}[0], [x1]' % long_reg)
    add('ld1 {%s}, [x1]' % long_reg)
    add('ld1 {v0.b}[0], [x' + '1'*40 + ']')
    add('ld1 {v0.8b}, [x' + '1'*40 + ']')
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
    rng = random.Random(0xA640D616)
    arrs = ('b','h','s','d','8b','16b','4h','8h','2s','4s','1d','2d','zz')
    bases = ('[x1]','[sp]','[x0], x3','[x2], #8','[x2], #16','[x2], #0',
             '[x2], #zz','[zz]','[x1','x1','[w3]')
    for _ in range(800):
        mn = rng.choice(mns + ['ld1r','st2r','add','zip1','zzz','ld5'])
        n = rng.randrange(0, 6)
        regs = [rng.randrange(0,33) for _ in range(n)]
        ar = [rng.choice(arrs) for _ in range(n)]
        lst = '{' + ', '.join('v%d.%s' % (r,a) for r,a in zip(regs,ar)) + '}'
        if rng.random() < 0.5: lst += '[%d]' % rng.randrange(0,20)
        rest = lst + (', ' + rng.choice(bases) if rng.random() < 0.9 else '')
        out.append((mn, rest))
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
        if not ln.startswith('VP6-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VP6-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VP6-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VP6-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('VP6-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VP6-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VP6-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VP6-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VP6-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VP6-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VP6-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VP6-DIFF cases 数不符')
        if mism: bad.append('VP6-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第六片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
check(len(LDM) == 8 and len(OPC) == 7, '官方 ldm_arrange 8 项 / opc 7 项表完整解析')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix6-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VP6-CASE 由独立 Python 表/决策/编码模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('VP6-CASE '): stat[ln.split()[2]] = stat.get(ln.split()[2],0)+1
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
    check('uk_rs_asm_vprefix6' in nm.stdout,
          '混合 CLI 链接了 Rust 第六片符号 uk_rs_asm_vprefix6')
    check(decide('ld1','{v0.8b}, [x1]')[1] != decide('st1','{v0.8b}, [x1]')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix6-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VP6-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组第六片样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
