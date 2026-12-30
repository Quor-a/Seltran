#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_enc_diff.py — 阶段 2 第一步: AArch64 编码内核三方对拍 (C/Rust/Python)。

三份无共享实现:
  - C:      src/uk_arm64_asm.c 的 e_*_c (23 个纯位拼装函数, 纯 C 裁判)
  - Rust:   rust/src/enc.rs 的 encode() + uk_rs_encode FFI
  - Python: 本文件按 Arm 位图独立实现的位拼装模型

样本由本工具生成 (23 个 kind x 固定公式组合 + 边界/错误分支), 写成
cases 文件交给 `build/ukernel-rs --arm64-rs-enc-selftest`,
诊断逐行输出 ENC-CASE / ENC-ERR / ENC-DIFF; 本工具用 Python 模型逐行
复算 C 与 Rust 两份 (rc / word / err 文本), 要求完全相等。

另验证业务路径不变: 混合 CLI 跑 3694 个官方锚点的 a64_golden_check.py,
QEMU AArch64 上跑同一 cases 文件与 --selftest。

用法: python3 tools/rust_enc_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def R(*p): return os.path.join(ROOT, *p)
RS = R('build', 'ukernel-rs')
ARM = R('build', 'arm64-v8a', 'ukernel-rs')
QEMU = R('build', 'qemu-tools', 'bin', 'qemu-aarch64-static')
M64 = (1 << 64) - 1

def check(cond, msg):
    print(('PASS ' if cond else 'FAIL ') + msg)
    if not cond: F.append(msg)
F = []

# ---------------- Python 独立位拼装模型 ----------------
def i64(x):
    x &= M64
    return x - (1 << 64) if x >> 63 else x

def ror(x, r, width):
    if width == 0 or width > 64: return x
    if width == 64:
        r &= 63
        return x if not r else ((x >> r) | (x << (64 - r))) & M64
    r &= width - 1
    if not r: return x
    m = (1 << width) - 1; x &= m
    return ((x >> r) | (x << (width - r))) & m

def dec_bitmask(n, immr, imms, is64=True):
    t = (n << 6) | ((~imms) & 0x3f); z = t; ln = 0
    while True:
        z >>= 1
        if not z: break
        ln += 1
    if ln < 1: return None
    levels = (1 << ln) - 1; S = imms & levels; R = immr & levels
    if S == levels: return None
    w = ror((1 << (S + 1)) - 1, R, 1 << ln)
    i = 1 << ln
    while i < 64:
        w |= w << i; w &= M64; i <<= 1
    if not is64: w &= 0xffffffff
    return w

def enc_bitmask(imm, is64=True):
    x = imm & M64 if is64 else imm & 0xffffffff
    for n in range(2):
        for imms in range(64):
            for immr in range(64):
                w = dec_bitmask(n, immr, imms, is64)
                if w == x: return (n, immr, imms)
    return None


# ---- 阶段 2 第二步: 27 个 SIMD/FP 编码族的独立 Python 位拼装模型 ----
def model2(kind, a):
    def U(i): return a[i] & 0xffffffff
    def ok(w): return (0, w & 0xffffffff, '')
    if kind == 23:  # e_ldst_multi (phase31: a7=post 显式, 旧输入 Rm!=0 兜底)
        post = 1 if (len(a) > 7 and U(7)) or U(2) else 0
        return ok((U(0) << 30) | (0x0C << 24) | (post << 23) | (U(1) << 22) | (U(2) << 16) | (U(3) << 12) | (U(4) << 10) | (U(5) << 5) | U(6))
    if kind == 24:  # e_fma3
        return ok((0x1F << 24) | (U(0) << 22) | (U(1) << 21) | (U(2) << 16) | (U(3) << 15) | (U(4) << 10) | (U(5) << 5) | U(6))
    if kind == 25:  # e_ldst_lane
        return ok((U(0) << 30) | (0x0D << 24) | (U(1) << 23) | (U(2) << 22) | (U(3) << 21) | (U(4) << 16) | (U(5) << 13) | (U(6) << 12) | (U(7) << 10) | (U(8) << 5) | U(9))
    if kind == 26:  # e_fmovimm
        return ok((0x1E << 24) | (U(0) << 22) | (1 << 21) | (U(1) << 13) | (1 << 12) | U(2))
    if kind == 27:  # e_fcmp
        return ok((0x1E << 24) | (U(0) << 22) | (1 << 21) | (U(1) << 16) | (8 << 10) | (U(2) << 5) | (U(3) << 4) | (U(4) << 3))
    if kind == 28:  # e_fcsel
        return ok((0x1E << 24) | (U(0) << 22) | (1 << 21) | (U(1) << 16) | (U(2) << 12) | (3 << 10) | (U(3) << 5) | U(4))
    if kind == 29:  # e_fccmp
        return ok((0x1E << 24) | (U(0) << 22) | (1 << 21) | (U(1) << 16) | (U(2) << 12) | (1 << 10) | (U(3) << 5) | (U(4) << 4) | U(5))
    if kind == 30:  # e_shift_imm
        return ok((U(0) << 30) | (U(1) << 29) | (0x0F << 24) | (U(2) << 19) | (U(3) << 16) | (U(4) << 11) | (1 << 10) | (U(5) << 5) | U(6))
    if kind == 31:  # e_adv3
        return ok((U(0) << 30) | (U(1) << 29) | (0x0E << 24) | (U(2) << 22) | (1 << 21) | (U(4) << 16) | (U(3) << 11) | (1 << 10) | (U(5) << 5) | U(6))
    if kind == 32:  # e_fp3
        return ok((U(0) << 30) | (0x0E << 24) | (U(1) << 23) | (U(2) << 22) | (1 << 21) | (U(3) << 16) | (26 << 11) | (1 << 10) | (U(4) << 5) | U(5))
    if kind == 33:  # e_copy
        return ok((U(0) << 30) | (0x0E << 24) | (U(1) << 16) | (U(2) << 11) | (1 << 10) | (U(3) << 5) | U(4))
    if kind == 34:  # e_fp2
        return ok((0x1E << 24) | (U(0) << 22) | (1 << 21) | (U(1) << 16) | (U(2) << 12) | (2 << 10) | (U(3) << 5) | U(4))
    if kind == 35:  # e_fp1
        return ok((0x1E << 24) | (U(0) << 22) | (1 << 21) | (U(1) << 15) | (16 << 10) | (U(2) << 5) | U(3))
    if kind == 36:  # e_cvt
        return ok((U(0) << 31) | (0x1E << 24) | (U(1) << 22) | (1 << 21) | (U(2) << 19) | (U(3) << 16) | (U(4) << 5) | U(5))
    if kind == 37:  # e_fp16v
        return ok((U(0) << 30) | (0x0E << 24) | (U(1) << 29) | (U(2) << 23) | (2 << 21) | (U(4) << 16) | (U(3) << 10) | (U(5) << 5) | U(6))
    if kind == 38:  # e_fp16be
        sc,q,uu,opc,index,rm,rn,rd = (U(i) for i in range(8))
        m = index & 1; l = (index >> 1) & 1; h = (index >> 2) & 1
        base = (0x5f << 24) if sc else ((q << 30) | (0x0f << 24))
        return ok(base | (uu << 29) | (l << 21) | (m << 20) | (rm << 16) |
                  (opc << 12) | (h << 11) | (rn << 5) | rd)
    if kind == 39:  # e_fpacross
        return ok((U(0) << 30) | (U(1) << 29) | (0x0E << 24) | (U(2) << 23) | (0x18 << 17) | (U(3) << 12) | (1 << 11) | (U(4) << 5) | U(5))
    if kind == 40:  # e_fppair
        return ok((0x5E << 24) | (U(0) << 29) | (U(2) << 23) | (U(1) << 22) | (0x18 << 17) | (U(3) << 12) | (1 << 11) | (U(4) << 5) | U(5))
    if kind == 41:  # e_shll
        return ok((U(0) << 30) | (1 << 29) | (0x0E << 24) | (U(1) << 22) | (0x10 << 17) | (0x13 << 12) | (2 << 10) | (U(2) << 5) | U(3))
    if kind == 42:  # e_perm
        return ok((U(0) << 30) | (0x0E << 24) | (U(1) << 22) | (U(2) << 16) | (U(3) << 12) | (2 << 10) | (U(4) << 5) | U(5))
    if kind == 43:  # e_tbl
        return ok((U(0) << 30) | (0x0E << 24) | (U(1) << 16) | (U(2) << 13) | (U(3) << 12) | (U(4) << 5) | U(5))
    if kind == 44:  # e_ext
        return ok((U(0) << 30) | (1 << 29) | (0x0E << 24) | (U(1) << 16) | (U(2) << 11) | (U(3) << 5) | U(4))
    if kind == 45:  # e_modi
        return ok((U(0) << 30) | (U(1) << 29) | (0x0F << 24) | (((U(4) >> 5) & 7) << 16) | (U(2) << 12) | (U(3) << 11) | (1 << 10) | ((U(4) & 31) << 5) | U(5))
    if kind == 46:  # e_intacross
        return ok((U(0) << 30) | (U(1) << 29) | (0x0E << 24) | (U(2) << 22) | (0x18 << 17) | (U(3) << 12) | (1 << 11) | (U(4) << 5) | U(5))
    if kind == 47:  # e_pair3
        return ok((U(0) << 30) | (U(1) << 29) | (0x0E << 24) | (U(2) << 22) | (1 << 21) | (U(3) << 16) | (U(4) << 11) | (1 << 10) | (U(5) << 5) | U(6))
    if kind == 48:  # e_dp1
        return ok((U(0) << 31) | (1 << 30) | (0xD6 << 21) | (U(1) << 10) | (U(2) << 5) | U(3))
    if kind == 49:  # e_extr
        return ok((U(0) << 31) | (0x27 << 23) | (U(0) << 22) | (U(1) << 16) | (U(2) << 10) | (U(3) << 5) | U(4))
    return (-1, 0, 'unknown encode kind')

def model(kind, a):
    """返回 (rc, word, err): rc=0 成功; 错误文本与 C 的 aerr 逐字一致。"""
    if kind >= 23: return model2(kind, a)
    def U(i): return a[i] & 0xffffffff
    def Q(i): return a[i] & M64
    def S(i): return i64(a[i])
    def ok(w): return (0, w & 0xffffffff, '')
    def bad(e): return (-1, 0, e)
    if kind == 0:  # decode phase49: sf 前置
        sf,op,s_,rd,rn,imm,shift = U(0),U(1),U(2),U(3),U(4),Q(5),U(6)
        # C 的 uint64_t >> >=64 是 UB, 本机 gcc 与 Rust release 都按 &63 处理;
        # 这些超范围 shift 样本专测边界 (真实汇编只生成 0/1)。
        v = imm >> ((shift*12) & 63)
        if v > 0xfff: return bad('immediate 0x%x out of range for ADD/SUB' % imm)
        return ok((sf<<31) | (op<<30) | (s_<<29) | (0x11<<24) | (shift<<22) | (v<<10) | (rn<<5) | rd)
    if kind == 1:
        sf,opc,rd,imm,hw = U(0),U(1),U(2),Q(3),U(4)
        if imm > 0xffff: return bad('move-wide immediate 0x%x > 16 bits' % imm)
        return ok((sf<<31) | (opc<<29) | (0x25<<23) | (hw<<21) | (imm<<5) | rd)
    if kind == 2:
        sf,opc,rd,rn,imm = U(0),U(1),U(2),U(3),Q(4)
        e = enc_bitmask(imm, sf != 0)
        if e is None: return bad('0x%x is not an AArch64 logical bitmask immediate' % imm)
        n,immr,imms = e
        return ok((sf<<31) | (opc<<29) | (0x24<<23) | (n<<22) | (immr<<16) | (imms<<10) | (rn<<5) | rd)
    if kind == 3:
        sf,opc,rd,rn,immr,imms = (U(i) for i in range(6))
        return ok((sf<<31)|(opc<<29)|(0x26<<23)|(sf<<22)|(immr<<16)|(imms<<10)|(rn<<5)|rd)
    if kind == 4:
        op,rd,off = U(0),U(1),S(2)
        imm = off >> 12 if op else off
        return ok((op<<31) | (((imm & M64) & 3)<<29) | (0x10<<24) | ((((imm & M64)>>2)&0x7ffff)<<5) | rd)
    if kind == 5:
        bl,off = U(0),S(1)
        if off & 3: return bad('branch target not aligned (off=%d pos=0)' % off)
        return ok((0x94000000 if bl else 0x14000000) | (((off & M64)>>2)&0x03ffffff))
    if kind == 6:
        cond,off = U(0),S(1)
        return ok(0x54000000 | ((((off&M64)>>2)&0x7ffff)<<5) | cond)
    if kind == 7:
        sf,nz,rt,off = U(0),U(1),U(2),S(3)
        return ok((sf<<31)|(26<<25)|(nz<<24)|((((off&M64)>>2)&0x7ffff)<<5)|rt)
    if kind == 8:
        nz,bit,rt,off = U(0),U(1),U(2),S(3)
        if bit > 63: return bad('tbz bit > 63')
        return ok((((bit>>5)&1)<<31)|(27<<25)|(nz<<24)|((bit&31)<<19)|((((off&M64)>>2)&0x3fff)<<5)|rt)
    if kind == 9:
        return ok(0xd6000000 | (U(0)<<21) | (0x1f<<16) | (U(1)<<5))
    if kind == 10:
        sf,opc,n,sh,imm6,rm,rn,rd = (U(i) for i in range(8))
        return ok((sf<<31)|(opc<<29)|(0x0a<<24)|(sh<<22)|(n<<21)|(rm<<16)|(imm6<<10)|(rn<<5)|rd)
    if kind == 11:
        sf,op,s_,sh,imm6,rm,rn,rd = (U(i) for i in range(8))
        return ok((sf<<31)|(op<<30)|(s_<<29)|(0x0b<<24)|(sh<<22)|(rm<<16)|(imm6<<10)|(rn<<5)|rd)
    if kind == 12:
        sf,op,s_,opt,imm3,rm,rn,rd = (U(i) for i in range(8))
        return ok((sf<<31)|(op<<30)|(s_<<29)|(0x0b<<24)|(1<<21)|(rm<<16)|(opt<<13)|(imm3<<10)|(rn<<5)|rd)
    if kind == 13:  # decode phase45 sf 前置, 本轮补工具模型同步
        sf,op,op2,cond,rm,rn,rd = (U(i) for i in range(7))
        return ok((sf<<31)|(op<<30)|(0xd4<<21)|(rm<<16)|(cond<<12)|(op2<<10)|(rn<<5)|rd)
    if kind == 14:
        sf,opcode,rm,rn,rd = (U(i) for i in range(5))
        return ok((sf<<31)|(0xd6<<21)|(rm<<16)|(opcode<<10)|(rn<<5)|rd)
    if kind == 15:
        sf,op54,o0,rm,ra,rn,rd = (U(i) for i in range(7))
        return ok((sf<<31)|(0x1b<<24)|(op54<<21)|(o0<<15)|(rm<<16)|(ra<<10)|(rn<<5)|rd)
    if kind == 16:
        size,opc,rt,rn,off,sub = U(0),U(1),U(2),U(3),S(4),U(5)
        base = (size<<30)|(0x38<<24)|(opc<<22)
        if sub == 4:
            v = (off & M64) >> (size & 63)
            if off < 0 or (off & ((1<<size)-1)) or v > 0xfff: return bad('unsigned offset %d out of range' % off)  # decode phase53 对齐
            return ok((size<<30)|(0x39<<24)|(opc<<22)|(v<<10)|(rn<<5)|rt)
        if sub == 5: return bad('internal: use e_ldst_reg')
        if off < -256 or off > 255: return bad('ldst immediate %d out of range' % off)
        return ok(base | (((off&M64)&0x1ff)<<12)|(sub<<10)|(rn<<5)|rt)
    if kind == 17:
        size,opc,rt,rn,rm,opt,sb = (U(i) for i in range(7))
        return ok((size<<30)|(0x38<<24)|(opc<<22)|(1<<21)|(rm<<16)|(opt<<13)|(sb<<12)|(2<<10)|(rn<<5)|rt)  # decode phase53 bit21
    if kind == 18:
        lc,rt,off = U(0),U(1),S(2)
        if off & 3: return bad('literal target not aligned')
        if off < -(1 << 20) or off >= (1 << 20):
            return bad('literal offset %d out of range' % off)
        return ok((lc<<30)|(0x18<<24)|((((off&M64)>>2)&0x7ffff)<<5)|rt)
    if kind == 19:
        popc,mode,l,off,rt2,rn,rt = U(0),U(1),U(2),S(3),U(4),U(5),U(6)
        scale = 8 if popc == 2 else 4
        imm7 = int(off / scale) if off >= 0 else -((-off)//scale)  # C 的向零取整
        if off % scale or imm7 < -64 or imm7 > 63: return bad('pair offset %d out of range' % off)
        return ok((popc<<30)|(0x28<<24)|(mode<<23)|(l<<22)|((imm7&0x7f)<<15)|(rt2<<10)|(rn<<5)|rt)
    if kind == 20:
        size,acq,rel,rs,opc,rn,rt = (U(i) for i in range(7))
        return ok((size<<30)|(0x38<<24)|(acq<<23)|(rel<<22)|(1<<21)|(rs<<16)|(opc<<12)|(rn<<5)|rt)
    if kind == 21:
        size,l,o0,rs,rn,rt = (U(i) for i in range(6))
        return ok((size<<30)|(0x08<<24)|(l<<22)|(rs<<16)|(o0<<15)|(31<<10)|(rn<<5)|rt)
    if kind == 22:
        size,acq,rel,rs,rn,rt = (U(i) for i in range(6))
        return ok((size<<30)|(0x08<<24)|(1<<23)|(acq<<22)|(1<<21)|(rs<<16)|(rel<<15)|(31<<10)|(rn<<5)|rt)
    return (-1, 0, 'unknown encode kind')

# 50 个 kind 的参数个数: 23 个整数/分支/访存/LSE (阶段 2 第一步)
# + 27 个 SIMD/FP/SVE/SME 编码族 (阶段 2 第二步)
NARGS = [7,5,5,6,3,2,2,4,4,2,8,8,8,7,5,7,6,7,3,7,7,6,6,  # decode phase49/45 sf 前置
         7,7,10,3,5,5,6,7,7,6,5,5,4,6,7,8,6,6,4,6,6,5,6,6,7,4,5]
assert len(NARGS) == 50

def gen_cases():
    out = []
    for kind, n in enumerate(NARGS):
        # 固定公式组合 (确定性伪随机, 覆盖各字段)
        for q in range(36):
            a = []
            for i in range(n):
                a.append((q*0x9e3779b97f4a7c15 + kind*0x2545f4914f6cdd1d + i*0x632be59bd9b4e019) & M64)
            # 寄存器/小字段收敛到合法范围, 避免无意义的巨大值
            for i in range(n):
                a[i] = ((a[i] >> (8*(i%5))) & 0x1f) if i < n-1 else (a[i] & 0x3f)
            if kind in (4,5,6,7,8,16,18,19):  # 最后一个或 off 字段需要有符号整数
                pass
            out.append((kind, a))
        # 边界/错误专项
        special = {
            0: [[1,0,0,0,0,0xfff,0],[0,0,0,0,0,0x1000,0],[1,1,1,31,31,0xfff,1],[0,0,0,0,0,0x100000,1]],
            1: [[1,2,0,0xffff,0],[0,2,31,0x10000,0],[1,3,0,0,3],[0,2,0,5,1]],
            2: [[1,0,0,0,0xff],[0,0,0,0,0xff],[1,0,0,0,0],[1,0,0,0,0x5555555555555555],[0,3,31,31,0xffffffff]],
            5: [[0,0],[1,4],[0,-4],[0,2],[1,-8]],
            8: [[0,63,0,4],[1,64,0,4],[0,0,31,-4]],
            16:[[2,1,0,1,0,4],[2,1,0,1,4096,4],[2,1,0,1,-1,4],[2,1,0,1,256,0],[2,1,0,1,-257,0],[2,1,0,1,0,5],[2,1,0,1,255,3]],
            18:[[0,0,4],[0,0,2],[1,31,-8]],
            19:[[2,0,1,0,1,2,3],[2,0,1,8,1,2,3],[2,0,1,4,1,2,3],[2,0,1,512,1,2,3],[0,1,0,-256,31,31,31]],
        }
        for a in special.get(kind, []):
            out.append((kind, [x & M64 for x in a]))
        # 全 0 / 全小值
        out.append((kind, [0]*n))
        out.append((kind, [(i*3+1) & M64 for i in range(n)]))
    return out

def write_cases(path, cases):
    with open(path,'w') as f:
        f.write('# kind n a0..an-1 (a 为 64 位整数, 负数按位模式传)\n')
        for k,a in cases:
            vals=[]
            for x in a:
                v = x - (1<<64) if x >> 63 else x
                vals.append(str(v))
            f.write('%d %d %s\n' % (k, len(a), ' '.join(vals)))

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def verify(cases, out):
    bad=[]; nerr=0; nok=0; seen=0
    lines = out.split('\n')
    for ln in lines:
        m = re.match(r'^ENC-CASE (\d+) (\d+) (-?\d+) 0x([0-9a-f]+) (-?\d+) 0x([0-9a-f]+)$', ln)
        if not m: continue
        idx,kind,cr,cw,rr,rw = int(m.group(1)),int(m.group(2)),int(m.group(3)),int(m.group(4),16),int(m.group(5)),int(m.group(6),16)
        seen += 1
        if idx >= len(cases): bad.append('ENC-CASE 索引越界'); continue
        k, a = cases[idx]
        exp_rc, exp_w, exp_err = model(k, a)
        ce = re.search(r'^ENC-ERR %d "(.*)"$' % idx, out, re.M)
        ec = re.search(r'^ENC-ERRC %d "(.*)"$' % idx, out, re.M)
        er = re.search(r'^ENC-ERRR %d "(.*)"$' % idx, out, re.M)
        if ec or er: bad.append('ENC-CASE %d: C/Rust 错误文本分歧' % idx)
        got_err = ce.group(1) if ce else ''
        if (cr, rr) != (exp_rc, exp_rc): bad.append('ENC-CASE %d: rc 与模型不符' % idx)
        if exp_rc == 0:
            if (cw, rw) != (exp_w, exp_w): bad.append('ENC-CASE %d: word 与模型不符 (want 0x%08x)' % (idx,exp_w))
            if got_err: bad.append('ENC-CASE %d: 成功却有错误文本' % idx)
            nok += 1
        else:
            if got_err != exp_err: bad.append('ENC-CASE %d: err 文本与模型不符 want=%r got=%r' % (idx,exp_err,got_err))
            nerr += 1
        if kind != k: bad.append('ENC-CASE %d: kind 与样本不符' % idx)
    m = re.search(r'^ENC-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 ENC-DIFF 汇总行')
    else:
        nc, mism = int(m.group(1)), int(m.group(2))
        if nc != len(cases) or nc != seen: bad.append('ENC-DIFF cases 数不符')
        if mism != 0: bad.append('ENC-DIFF mismatches=%d' % mism)
    return nok, nerr, bad

print('AArch64 编码内核三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = gen_cases()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt')
    write_cases(cf, cases)
    r = run([RS, '--arm64-rs-enc-selftest', cf])
    nok, nerr, bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 ENC-CASE 由独立 Python 位拼装模型逐行复算一致 (%d 编码 / %d 错误)' %
          (len(cases), nok, nerr))
    if bad: print('   前 3 处:', bad[:3])

    # 业务路径不变: 混合 CLI 跑 3694 个官方锚点
    g = run(['python3', R('tools','a64_golden_check.py'), '--ukernel', RS, '--tmp', td])
    fails = [l for l in g.stdout.split('\n') if l.startswith('FAIL')]
    check(g.returncode == 0 and not fails,
          '混合 CLI 通过 3694 个官方锚点的 a64_golden_check (%d 项 FAIL)' % len(fails))
    if fails: print('   ', fails[:3])

    # 业务路径: 编码内核走 Rust 的混合 CLI 发射的镜像与纯 C 参照逐字节一致
    CREF = R('build', 'ukernel-c-ref')
    exs = sorted(f for f in os.listdir(R('examples')) if f.endswith('.s'))
    # 静态证据: 混合 CLI 二进制确实链接了 Rust 编码内核符号
    nm = run(['nm', RS])
    check('uk_rs_encode' in nm.stdout,
          '混合 CLI 二进制链接了 Rust 编码内核符号 uk_rs_encode (业务包装生效)')
    if os.path.isfile(CREF):
        diff = 0
        for ex in exs:
            src = R('examples', ex)
            b1 = os.path.join(td, 'c.bin'); b2 = os.path.join(td, 'rs.bin')
            c1 = run([CREF, '--arm64', '--arm64-emit', b1, src])
            c2 = run([RS, '--arm64', '--arm64-emit', b2, src])
            if c1.returncode != c2.returncode or not os.path.isfile(b1) or not os.path.isfile(b2):
                diff += 1; continue
            if open(b1,'rb').read() != open(b2,'rb').read(): diff += 1
        check(diff == 0, '业务路径: %d 个 .s 示例的 --arm64-emit 镜像与纯 C 逐字节一致' % len(exs))
    else:
        print('SKIP 纯 C 参照缺失: 跳过业务镜像逐字节对拍')

    # 防短路自检: 篡改一个样本必须被模型分辨
    k, a = cases[0]; a2 = list(a); a2[2] ^= 1
    check(model(k,a) != model(k,a2), 'Python 裁判对字段篡改有辨别力 (防恒真短路)')

    # QEMU AArch64 目标实跑
    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-enc-selftest', qc])
        nok2, nerr2, bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 ENC-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:3])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个编码样本 (50 个 kind), %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
