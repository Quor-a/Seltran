#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix_diff.py — 阶段 2 第十一步: SIMD/FP 前置组第一片三方对拍。

三份无共享实现:
  - C:      asm_perm_c / asm_tbl_c / asm_ext_c / asm_dup_c 真实发射
  - Rust:   rust/src/vparse.rs 的 uk_rs_asm_vprefix (复用 enc2 kind 33/42/43/44)
  - Python: 本文件独立的 sf_parse_reg / sf_arrange / strtok / 决策 / 编码模型

覆盖 4 组: ZIP/UZP/TRN 重排、TBL/TBX 查表、EXT 提取、DUP 复制。
每行 hex(mn)|hex(rest) 交给 `build/ukernel-rs --arm64-rs-vprefix-selftest`,
诊断输出 VPREFIX-CASE; 本工具用独立 Python 模型逐行复算 rc/words/字节/
错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix_diff.py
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

# ---------------- 独立 Python: 解析工具 ----------------
def trim(b):
    a, z = 0, len(b)
    while a < z and b[a] in WS: a += 1
    while z > a and b[z-1] in WS: z -= 1
    return b[a:z]

def strtok_comma(s, mx):
    out = []; i = 0
    while i < len(s) and len(out) < mx:
        while i < len(s) and s[i] == ',': i += 1
        if i >= len(s): break
        st = i
        while i < len(s) and s[i] != ',': i += 1
        out.append(trim(s[st:i]))
    return out

def sf_parse_reg(s):
    """返回 (reg, arr, idx) 或 None; 对齐 C sf_parse_reg 的 snprintf(b,64) 截断。"""
    b = s[:63]
    idx = -1
    if not b: return None
    if b[0] != 'v':
        if b[0] not in 'bsdhwx': return None
        arr = b[0]
        if b[0] in 'wx' and b[1:] == 'zr': return (31, arr, idx)
        q = b[1:]
        if not q or not q.isdigit() or int(q) > 31: return None
        return (int(q), arr, idx)
    if '.' not in b: return None
    dot = b.index('.')
    head = b[1:dot]
    if not head or not head.isdigit() or int(head) > 31: return None
    reg = int(head)
    tail = b[dot+1:]
    if '[' in tail:
        br = tail.index('[')
        if ']' not in tail[br:]: return None
        cl = br + tail[br:].index(']')
        ivs = tail[br+1:cl]
        if not ivs or not ivs.isdigit(): return None
        iv = int(ivs)
        if iv < 0 or iv > 15: return None
        idx = iv
        tail = tail[:br]
    return (reg, tail[:7], idx)

def sf_arrange(a):
    return {'8b':(0,0),'16b':(1,0),'4h':(0,1),'8h':(1,1),
            '2s':(0,2),'4s':(1,2),'2d':(1,3)}.get(a)

def parse_c_ulong(s):
    if not s: return None
    if len(s) >= 2 and s[0] == '0' and s[1] in 'xX': radix, st = 16, 2
    elif s[0] == '0': radix, st = 8, 0
    else: radix, st = 10, 0
    valid = '0123456789abcdefABCDEF' if radix == 16 else ('01234567' if radix == 8 else '0123456789')
    i = st
    while i < len(s) and s[i] in valid: i += 1
    if i != len(s): return None
    if i == st: return 0 if radix == 8 and st == 0 else None
    v = 0
    for c in s[st:i]:
        v = v * radix + int(c, 16 if radix == 16 else radix)
        if v > U64: return None  # ERANGE 拒绝
    return v

# ---------------- 独立 Python: enc2 编码公式 ----------------
def enc2(kind, a):
    if kind == 42:   # e_perm(Q,size,Rm,opc3,Rn,Rd)
        q,size,rm,opc3,rn,rd = a
        return ((q<<30) | (0x0E<<24) | (size<<22) | (rm<<16) |
                (opc3<<12) | (2<<10) | (rn<<5) | rd) & M32
    if kind == 43:   # e_tbl(Q,Rm,len,op,Rn,Rd)
        q,rm,ln,op,rn,rd = a
        return ((q<<30) | (0x0E<<24) | (rm<<16) | (ln<<13) |
                (op<<12) | (rn<<5) | rd) & M32
    if kind == 44:   # e_ext(Q,Rm,imm4,Rn,Rd)
        q,rm,imm4,rn,rd = a
        return ((q<<30) | (1<<29) | (0x0E<<24) | (rm<<16) |
                (imm4<<11) | (rn<<5) | rd) & M32
    if kind == 33:   # e_copy(Q,imm5,imm4,Rn,Rd)
        q,imm5,imm4,rn,rd = a
        return ((q<<30) | (0x0E<<24) | (imm5<<16) | (imm4<<11) |
                (1<<10) | (rn<<5) | rd) & M32
    raise ValueError('unknown kind')

class Bad(Exception):
    def __init__(self, m): self.m = m

def decide(mn, rest):
    """返回 (rc, words, err): rc 0=命中成功 1=交回 C 链 -1=命中错误。"""
    def one(kind, a): return [enc2(kind, a)]
    try:
        PERM = {'uzp1':1,'trn1':2,'zip1':3,'uzp2':5,'trn2':6,'zip2':7}
        if mn in PERM:
            opc3 = PERM[mn]
            tok = strtok_comma(rest, 3)
            if len(tok) != 3: raise Bad('%s: 需要 vD.T, vN.T, vM.T' % mn)
            reg = []; arr = []
            for k in range(3):
                z = sf_parse_reg(tok[k])
                if z is None or not tok[k].startswith('v') or z[2] >= 0:
                    raise Bad("%s: 需要带排列的向量寄存器 '%s'" % (mn, tok[k]))
                reg.append(z[0]); arr.append(z[1])
            if arr[0] != arr[1] or arr[0] != arr[2]:
                raise Bad('%s: 三个操作数排列必须一致' % mn)
            q, size = sf_arrange(arr[0]) if sf_arrange(arr[0]) else (None, None)
            if q is None: raise Bad("%s: 不支持的排列 '%s'" % (mn, arr[0]))
            if size == 3 and not q:
                raise Bad("%s: 2D 排列需 Q=1 (官方 size::Q=='110' RESERVED)" % mn)
            return 0, one(42, [q,size,reg[2],opc3,reg[1],reg[0]]), ''
        if mn in ('tbl','tbx'):
            op = 1 if mn == 'tbx' else 0
            lb = rest.find('{'); rb = rest.find('}')
            if lb < 0 or rb < 0 or rb < lb:
                raise Bad('%s: 需要 { vN.16b, ... } 表列表' % mn)
            ds = trim(rest[:lb])
            while ds and ds[-1] in ', ': ds = ds[:-1]
            ds = trim(ds)
            p = trim(rest[rb+1:])
            if p.startswith(','): p = trim(p[1:])
            dz, pz = sf_parse_reg(ds), sf_parse_reg(p)
            if (dz is None or not ds.startswith('v') or dz[2] >= 0 or
                pz is None or not p.startswith('v') or pz[2] >= 0):
                raise Bad('%s: 需要 vD.(8b|16b), { ... }, vM.(8b|16b)' % mn)
            dreg, darr = dz[0], dz[1]; mreg, marr = pz[0], pz[1]
            if darr not in ('8b','16b'): raise Bad('%s: 目标排列应为 8b/16b' % mn)
            q = 1 if darr == '16b' else 0
            if marr != darr: raise Bad('%s: 索引排列应与目标一致 (%s)' % (mn, darr))
            items = strtok_comma(rest[lb+1:rb], 5)
            lreg0 = 0; nreg = 0
            for item in items:
                if nreg == 4: raise Bad('%s: 表寄存器最多 4 个 (官方)' % mn)
                z = sf_parse_reg(item)
                if z is None or not item.startswith('v') or z[2] >= 0 or z[1] != '16b':
                    raise Bad("%s: 表列表项应为 vN.16b ('%s')" % (mn, item))
                r = z[0]
                if nreg == 0: lreg0 = r
                elif r != ((lreg0 + nreg) & 31):
                    raise Bad('%s: 表寄存器须按 (Rn+i) MOD 32 连续' % mn)
                nreg += 1
            if nreg < 1 or nreg > 4: raise Bad('%s: 表寄存器数应为 1..4' % mn)
            return 0, one(43, [q,mreg,nreg-1,op,lreg0,dreg]), ''
        if mn == 'ext':
            tok = strtok_comma(rest, 4)
            if len(tok) != 4 or not tok[3].startswith('#'):
                raise Bad('ext: 需要 vD.T, vN.T, vM.T, #imm')
            reg = []; arr = []
            for k in range(3):
                z = sf_parse_reg(tok[k])
                if z is None or not tok[k].startswith('v') or z[2] >= 0:
                    raise Bad("ext: 需要带排列的向量寄存器 '%s'" % tok[k])
                reg.append(z[0]); arr.append(z[1])
            if arr[0] not in ('8b','16b'): raise Bad('ext: 排列应为 8b/16b')
            q = 1 if arr[0] == '16b' else 0
            if arr[0] != arr[1] or arr[0] != arr[2]:
                raise Bad('ext: 三个向量排列必须一致')
            lim = 15 if q else 7
            im = parse_c_ulong(tok[3][1:])
            if im is None or im > lim:
                raise Bad('ext: 索引应为 #0..#%d (官方 Q::imm4)' % lim)
            return 0, one(44, [q,reg[2],im,reg[1],reg[0]]), ''
        if mn == 'dup':
            tok = strtok_comma(rest, 2)
            if len(tok) != 2: raise Bad('dup: 需要 2 个操作数')
            z0, z1 = sf_parse_reg(tok[0]), sf_parse_reg(tok[1])
            if z0 is None: raise Bad("dup: 非法寄存器 '%s'" % tok[0])
            if z1 is None: raise Bad("dup: 非法寄存器 '%s'" % tok[1])
            r0,a0,i0 = z0; r1,a1,i1 = z1
            if not tok[0].startswith('v'):
                el = tok[0][0]; ee = {'b':8,'h':16,'s':32,'d':64}.get(el, 0)
                if el not in 'bhsd' or i0 >= 0 or not tok[1].startswith('v') \
                        or i1 < 0 or a1[0] != el or len(a1) != 1:
                    raise Bad('dup: 标量目标应为 b/h/s/dD, vN.E[idx] 且宽度一致')
                if i1 > 128 // ee - 1: raise Bad('dup: lane 索引越界')
                size = {8:0,16:1,32:2,64:3}[ee]
                imm5 = (i1 << (size + 1)) | (1 << size)
                return 0, [0x5E000400 | (imm5 << 16) | (r1 << 5) | r0], ''
            if i0 >= 0 or sf_arrange(a0) is None:
                raise Bad('dup: 目标应为带排列的向量寄存器 vD.T')
            q, size = sf_arrange(a0)
            esz = 8 << size; sh = size + 1
            imm4 = 0
            c1 = tok[1][0]
            if c1 in 'wx':
                imm4 = 1
                if (esz == 64 and c1 != 'x') or (esz != 64 and c1 != 'w'):
                    raise Bad('dup: 2D 用 x 源, 其余用 w 源')
                imm5 = 1 << size
                if size == 3 and not q:
                    raise Bad('dup: 2D 需 Q=1 (官方 imm5=x1000&&Q=0 UNDEFINED)')
            elif c1 == 'v' and i1 >= 0:
                el = a1[0]; ee = {'b':8,'h':16,'s':32,'d':64}.get(el, 0)
                if el not in 'bhsd': raise Bad('dup: 源 lane 排列应为 b/h/s/d')
                if ee != esz: raise Bad('dup: 源 lane 元素宽度应与目标一致')
                if i1 > 128 // esz - 1: raise Bad('dup: lane 索引越界')
                if esz == 64 and not q:
                    raise Bad('dup: 2D 需 Q=1 (官方 imm5=x1000&&Q=0 UNDEFINED)')
                imm5 = (i1 << sh) | (1 << size)
            else:
                raise Bad('dup: 源应为 vN.E[idx] 或 wN/xN')
            return 0, one(33, [q,imm5,imm4,r1,r0]), ''
        return 1, [], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    groups = [
        ['zip1 v0.8b, v1.8b, v2.8b','zip2 v0.16b, v1.16b, v2.16b',
         'uzp1 v0.4h, v1.4h, v2.4h','uzp2 v0.8h, v1.8h, v2.8h',
         'trn1 v0.2s, v1.2s, v2.2s','trn2 v0.4s, v1.4s, v2.4s',
         'zip1 v0.2d, v1.2d, v2.2d','trn1 v31.2d, v30.2d, v29.2d'],
        ['tbl v0.8b, {v1.16b}, v2.8b','tbl v0.16b, {v1.16b, v2.16b}, v3.16b',
         'tbx v0.16b, {v31.16b, v0.16b, v1.16b, v2.16b}, v3.16b',
         'tbl v0.8b, { v1.16b , v2.16b , v3.16b , v4.16b }, v5.8b',
         'tbx v0.8b, {v1.16b}, v2.8b'],
        ['ext v0.8b, v1.8b, v2.8b, #0','ext v0.16b, v1.16b, v2.16b, #15',
         'ext v0.8b, v1.8b, v2.8b, #7','ext v0.16b, v1.16b, v2.16b, #0x8'],
        ['dup v0.8b, w1','dup v0.16b, w2','dup v0.4h, w3','dup v0.8h, w4',
         'dup v0.2s, w5','dup v0.4s, w6','dup v0.2d, x7',
         'dup v0.8b, v1.b[3]','dup v0.16b, v1.b[15]',
         'dup v0.4h, v1.h[3]','dup v0.8h, v1.h[7]',
         'dup v0.2s, v1.s[1]','dup v0.4s, v1.s[3]','dup v0.2d, v1.d[1]',
         'dup v0.2d, v1.d[0]'],
        # 错误 / 边界
        ['zip1 v0.8b, v1.8b','zip1 x0, x1, x2','zip1 v0.8b, v1.16b, v2.8b',
         'zip1 v0.2d, v1.2d, v2.2d, #0','zip1 v0.2s, v1.2s, v2.2s',
         'tbl v0.8b, v1.16b, v2.8b','tbl v0.4h, {v1.16b}, v2.4h',
         'tbl v0.8b, {v1.16b}, v2.16b','tbl v0.16b, {}, v2.16b',
         'tbl v0.16b, {v1.16b, v3.16b}, v2.16b',
         'tbl v0.16b, {v1.16b, v2.16b, v3.16b, v4.16b, v5.16b}, v6.16b',
         'tbl v0.16b, {v1.8b}, v2.16b','tbx v0.16b, {v31.16b,v0.16b}, v2.16b',
         'ext v0.8b, v1.8b, v2.8b','ext v0.8b, v1.8b, v2.8b, #8',
         'ext v0.16b, v1.16b, v2.16b, #16','ext v0.4h, v1.4h, v2.4h, #1',
         'ext v0.8b, v1.8b, v2.16b, #1','ext v0.8b, v1.8b, v2.8b, #zz',
         'dup v0.8b','dup v0.8b, x1','dup v0.2d, w1','dup v0.2s, x1',
         'dup v0.8b, v1.h[0]','dup v0.8b, v1.b[16]','dup v0.2d, v1.d[1], x2',
         'dup v0.2s, v1.s[3]','dup v0.4s, v1.s[4]','dup x0, w1'],
        # MISS 组
        ['add x0, x1, x2','ldr x0, [x1]','addv b0, v1.8b','abd v0.8b, v1.8b, v2.8b',
         'smstart sm','fmov v0.2d, #1.0','zzz v0.8b, v1.8b'],
    ]
    for g in groups:
        for l in g: add(l)
    # 从 .s 示例抽真实指令行 (含这 4 组)
    exdir = R('examples'); seen = set()
    for f in sorted(os.listdir(exdir)):
        if not f.endswith('.s'): continue
        for ln in open(R('examples', f), encoding='utf-8', errors='replace'):
            ln = ln.split('//')[0].strip()
            if not ln or ln.startswith('.') or ln.startswith('#'): continue
            if ':' in ln.split()[0]: ln = ln.split(':', 1)[1].strip()
            if not ln: continue
            z = ln.split(None, 1)
            mn, rest = z[0], z[1] if len(z) > 1 else ''
            k = (mn, rest)
            if k in seen: continue
            seen.add(k); out.append(k)
    # 固定种子模糊
    import random
    rng = random.Random(0xA640BEEF)
    mns = ('zip1','zip2','uzp1','uzp2','trn1','trn2','tbl','tbx','ext','dup',
           'add','abd','ldr','zzz','fmov')
    regs = ('v0.8b','v1.16b','v2.4h','v3.2s','v4.2d','v5.b[0]','v6.d[1]',
            'w0','x1','sp','x31','v32.8b','zz')
    exts = ('#0','#7','#15','#16','#0x8','{v1.16b}','{v31.16b, v0.16b}',
            '{v1.16b, v3.16b}','#zz','=L','v1.b[16]')
    for _ in range(500):
        mn = rng.choice(mns)
        k = rng.randrange(0, 6)
        rest = ', '.join(rng.choice(regs + exts) for _ in range(k))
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
        if not ln.startswith('VPREFIX-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VPREFIX-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VPREFIX-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VPREFIX-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('VPREFIX-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VPREFIX-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VPREFIX-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VPREFIX-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VPREFIX-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VPREFIX-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VPREFIX-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VPREFIX-DIFF cases 数不符')
        if mism: bad.append('VPREFIX-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第一片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VPREFIX-CASE 由独立 Python 解析/编码模型逐行复算一致' % len(cases))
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
    check('uk_rs_asm_vprefix' in nm.stdout,
          '混合 CLI 链接了 Rust 前置组符号 uk_rs_asm_vprefix')
    check(decide('zip1','v0.8b, v1.8b, v2.8b')[1] != decide('zip2','v0.8b, v1.8b, v2.8b')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VPREFIX-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
