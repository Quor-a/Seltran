#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix9_diff.py — 阶段 2 第十九步: SIMD/FP 前置组第九片三方对拍。

三份无共享实现:
  - C:      asm_modi_c 真实发射
  - Rust:   rust/src/vparse9.rs 的 uk_rs_asm_vprefix9 (复用 enc2 kind 45)
  - Python: 本文件独立决策/编码/浮点展开模型

覆盖: MOVI/MVNI/ORR/BIC/FMOV 向量立即数, 含 8b/16b/4h/8h/2s/4s/2d
排列、lsl/msl 移位、2D 位模式变体、VFPExpandImm 浮点立即数展开
(float/double/half)、官方 UNDEFINED 组合与各级固定缓冲截断。
输入 hex(mn)|hex(rest), 诊断 `--arm64-rs-vprefix9-selftest` 输出 VP9-CASE,
本工具逐行复算 rc/words/字节/错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix9_diff.py
退出码 0=0 处分歧, 1=有分歧。
"""
import os, re, struct, subprocess, sys, tempfile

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

def strtok4(rest):
    """C: snprintf(work,512,"%s",rest) 截断到 511 字节 + strtok(work,",") 前 4 个。"""
    w = rest[:511]
    out = []; i = 0
    while i < len(w) and len(out) < 4:
        while i < len(w) and w[i] == ',': i += 1
        if i >= len(w): break
        st = i
        while i < len(w) and w[i] != ',': i += 1
        out.append(trim(w[st:i]))
    return out

def strtoull0(s):
    """C strtoull(s,&e,0) + *e==0 + errno(ERANGE) 检查, 返回 u64 或 None。"""
    if not s: return 0
    neg = s[0] == '-'
    if s[0] in '+-': s = s[1:]
    if not s: return 0        # C strtoull 空串返回 0 且 *e==0
    if len(s) >= 2 and s[0] == '0' and s[1] in 'xX': radix, st = 16, 2
    elif s[0] == '0': radix, st = 8, 0
    else: radix, st = 10, 0
    valid = '0123456789abcdefABCDEF' if radix == 16 else ('01234567' if radix == 8 else '0123456789')
    i = st
    while i < len(s) and s[i] in valid: i += 1
    if i != len(s) or i == st: return None
    v = 0
    for c in s[st:i]:
        v = v * radix + int(c, 16 if radix == 16 else radix)
    if v > U64: return None
    return (-v) & U64 if neg else v

def parse_c_ulong(s):
    """C 的 strtoul(...,0) + *e 检查 (lsl/msl 分支), u64 饱和。"""
    return strtoull0(s) if s else None

def c_strtod(t):
    """复刻 C strtod(s,&end,0) + !*end, 含 C99 十六进制浮点。"""
    if not t: return None
    neg = t[0] == '-'
    if t[0] in '+-': t = t[1:]
    if not t: return None
    if len(t) >= 2 and t[:2].lower() == '0x':
        body = t[2:]
        pi = -1
        for i, c in enumerate(body):
            if c in 'pP': pi = i; break
        mant = body[:pi] if pi >= 0 else body
        exp = 0
        if pi >= 0:
            e = body[pi+1:]
            if not e: return None
            en = e[0] == '-'
            if e[0] in '+-': e = e[1:]
            if not e or not e.isdigit(): return None
            exp = int(e) * (-1 if en else 1)
        a, _, b = mant.partition('.')
        if '.' in b: return None
        if not a and not b: return None
        if any(c not in '0123456789abcdefABCDEF' for c in a+b): return None
        v = 0.0
        for c in a: v = v*16 + int(c,16)
        scale = 1/16
        for c in b:
            v += int(c,16)*scale; scale /= 16
        try: v *= 2.0 ** exp
        except OverflowError: return None
        return -v if neg else v
    try:
        v = float(t)
    except ValueError:
        return None
    return -v if neg else v

def sf_fpimm(s):
    """C sf_fpimm: strtod(s+1,&end) 且 end!=s+1 && !*end。"""
    if not s.startswith('#'): return None
    return c_strtod(s[1:])

def f32_bits(f):
    return struct.unpack('<I', struct.pack('<f', f))[0]

def f32_to_half(f):
    """复刻 C sf_imm8 的 float->half 软件转换分支。"""
    fb = f32_bits(f)
    sg = fb >> 31; e = (fb >> 23) & 0xFF; m = fb & 0x7FFFFF
    eh = e - 127 + 15
    v = abs(float(f))
    if e == 0xFF:
        return (sg << 15) | (31 << 10) | (0x200 if m else 0)
    elif e == 0 or eh <= 0:
        scaled = v * 268435456.0
        fl = float(int(scaled)); fp = scaled - fl
        mm = int(fl)
        if fp > 0.5 or (fp == 0.5 and (mm & 1)): mm += 1
        return (sg << 15) | ((1 << 10) if mm >= 1024 else mm)
    elif eh >= 31:
        return (sg << 15) | (31 << 10)
    else:
        top = m >> 13; rem = m & 0x1FFF
        rnd = rem > 0x1000 or (rem == 0x1000 and (top & 1))
        mm = top + (1 if rnd else 0); eh2 = eh
        if mm == 1024: mm = 0; eh2 += 1
        return (sg << 15) | ((31 << 10) if eh2 >= 31 else (eh2 << 10)) | mm

def sf_imm8(val, esz):
    """VFPExpandImm 逆运算 + 回验, 复刻 C 的 sf_imm8。"""
    if esz == 64: bits = struct.unpack('<Q', struct.pack('<d', val))[0]
    elif esz == 32: bits = f32_bits(val)
    else: bits = f32_to_half(val)
    if esz == 64:
        if bits & ((1 << 48) - 1): return None
        a = (bits >> 63) & 1; bb = (bits >> 62) & 1; b = 1 - bb
        rep = (bits >> 54) & 0xFF; low = (bits >> 48) & 0x3F
        if rep != (0xFF if b else 0): return None
        chk = (a << 63) | (bb << 62) | ((0xFF if b else 0) << 54) | (low << 48)
    elif esz == 32:
        if bits & ((1 << 19) - 1): return None
        a = (bits >> 31) & 1; bb = (bits >> 30) & 1; b = 1 - bb
        rep = (bits >> 25) & 0x1F; low = (bits >> 19) & 0x3F
        if rep != (0x1F if b else 0): return None
        chk = (a << 31) | (bb << 30) | ((0x1F if b else 0) << 25) | (low << 19)
    else:
        if bits & 0x3F: return None
        a = (bits >> 15) & 1; bb = (bits >> 14) & 1; b = 1 - bb
        rep = (bits >> 12) & 0x3; low = (bits >> 6) & 0x3F
        if rep != (0x3 if b else 0): return None
        chk = (a << 15) | (bb << 14) | ((0x3 if b else 0) << 12) | (low << 6)
    imm8 = (a << 7) | (b << 6) | low
    if chk != bits: return None
    return imm8

def e_modi(a):
    q,op,cmode,o2,imm8,rd = a
    return ((q<<30)|(op<<29)|(0x0F<<24)|(((imm8>>5)&7)<<16)|
            (cmode<<12)|(o2<<11)|(1<<10)|((imm8&31)<<5)|rd) & M32

class Silent(Exception): pass
class Bad(Exception):
    def __init__(self, m): self.m = m

def c_g(v):
    """C printf %g (默认精度 6) 的近似, 用于复刻错误文本里的浮点。"""
    return '%.6g' % v

def decide(mn, rest):
    """返回 (rc, words, err)。"""
    try:
        is_movi, is_mvni = mn == 'movi', mn == 'mvni'
        is_orr, is_bic, is_fmov = mn == 'orr', mn == 'bic', mn == 'fmov'
        if not (is_movi or is_mvni or is_orr or is_bic or is_fmov):
            return 1, [], ''
        tok = strtok4(rest); n = len(tok)
        if n < 2: return 1, [], ''
        if '[' in tok[0]: return 1, [], ''
        is_dreg = tok[0].startswith('d')
        if not tok[0].startswith('v') and not (is_movi and is_dreg):
            return 1, [], ''
        if not tok[1].startswith('#'):
            if is_orr or is_bic: return 1, [], ''
            raise Bad('%s: 需要 #立即数' % mn)
        if n > 3: raise Bad('%s: 操作数过多' % mn)
        if tok[0].startswith('v'):
            if '.' not in tok[0]: raise Bad('%s: 向量寄存器需要排列 vN.T' % mn)
            dot = tok[0].index('.'); q = tok[0][1:dot]
            if not q or not q.isdigit() or int(q) > 31:
                raise Bad('%s: bad V register' % mn)
            rd = int(q); arr = tok[0][dot+1:][:7]   # C arr[8]
        else:
            q = tok[0][1:]
            if not q or not q.isdigit() or int(q) > 31:
                raise Bad('%s: bad D register' % mn)
            rd = int(q); arr = '2d'
        sh, msl, has_sh = 0, 0, False
        if n == 3:
            p = tok[2]
            if len(p) >= 3 and p[:3].lower() == 'lsl':
                qq = trim(p[3:])
                if not qq.startswith('#'): raise Bad('%s: lsl 需要 #移位量' % mn)
                s = parse_c_ulong(qq[1:])
                if s is None or s > 24 or s % 8: raise Bad('%s: lsl 移位量应为 0/8/16/24' % mn)
                sh = s; has_sh = True
            elif len(p) >= 3 and p[:3].lower() == 'msl':
                qq = trim(p[3:])
                if not qq.startswith('#'): raise Bad('%s: msl 需要 #移位量' % mn)
                s = parse_c_ulong(qq[1:])
                if s is None or s not in (8, 16): raise Bad('%s: msl 移位量应为 8/16' % mn)
                msl = s; has_sh = True
            else: raise Bad('%s: 只支持 lsl/msl 移位' % mn)
        if is_fmov:
            if has_sh: raise Bad('fmov (vector, immediate): 不支持 lsl/msl')
            v = sf_fpimm(tok[1])
            if v is None: raise Bad("fmov: 非法浮点立即数 '%s'" % tok[1])
            spec = {'2s': (0,0,15,0,32,'float'), '4s': (1,0,15,0,32,'float'),
                    '2d': (1,1,15,0,64,'double'), '4h': (0,0,15,1,16,'half'),
                    '8h': (1,0,15,1,16,'half')}
            if arr not in spec:
                raise Bad('fmov (vector, immediate): 排列应为 2s/4s/2d/4h/8h')
            q, op, cmode, o2, esz, kind = spec[arr]
            imm8 = sf_imm8(v, esz)
            if imm8 is None:
                raise Bad('fmov: #%s 不是可编码的 %s 立即数' % (c_g(v), kind))
        elif arr == '2d' or is_dreg:
            if not is_movi or has_sh: raise Bad('%s: 2d 位模式变体只支持 movi' % mn)
            v = strtoull0(tok[1][1:])
            if v is None: raise Bad("movi: 非法 64 位位模式 '%s'" % tok[1])
            q = 1 if (arr == '2d' and tok[0].startswith('v')) else 0
            op, cmode, o2 = 1, 14, 0
            bits = 0
            for i in range(8):
                b = (v >> (i*8)) & 0xFF
                if b not in (0, 0xFF):
                    raise Bad('movi: 64 位位模式每字节须为 00 或 FF')
                if b == 0xFF: bits |= 1 << i
            imm8 = bits
            chk = 0
            for i in range(8):
                if (imm8 >> i) & 1: chk |= 0xFF << (i*8)
            if chk != v: raise Bad('movi: 64 位位模式与 AdvSIMDExpandImm 不符')
        else:
            v = strtoull0(tok[1][1:])
            if v is None or v > 255: raise Bad('%s: 立即数应为 #0..255' % mn)
            imm8 = v
            o2 = 0
            if arr in ('2s','4s'):
                q = 1 if arr == '4s' else 0
                if msl:
                    if not is_movi and not is_mvni: raise Bad('%s: msl 只支持 movi/mvni' % mn)
                    cmode = 13 if msl == 16 else 12
                else:
                    cmode = (sh // 8) * 2
                    if is_orr or is_bic: cmode |= 1
            elif arr in ('4h','8h'):
                q = 1 if arr == '8h' else 0
                if msl: raise Bad('%s: 4h/8h 不支持 msl' % mn)
                cmode = 8 | (sh // 8) * 2
                if is_orr or is_bic: cmode |= 1
                if sh > 8: raise Bad('%s: 4h/8h 的 lsl 只能 0/8' % mn)
            elif arr in ('8b','16b'):
                q = 1 if arr == '16b' else 0
                if not is_movi or has_sh: raise Bad('%s: 8b/16b 只支持 movi 无移位' % mn)
                cmode = 14
            else: raise Bad("%s: 不支持的排列 '%s'" % (mn, arr))
            op = 1 if (is_mvni or is_bic) else 0
        if o2 and cmode != 15: raise Bad('%s: o2=1 仅用于 FMOV(vector,imm) H' % mn)
        if cmode == 15 and not o2 and op and not q:
            raise Bad('%s: FMOV D 需 Q=1 (官方)' % mn)
        if cmode == 14 and op and tok[0].startswith('v') and arr != '2d':
            raise Bad('%s: cmode=1110/op=1 只支持 2d 位模式' % mn)
        return 0, [e_modi([q,op,cmode,o2,imm8,rd])], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    mns = ('movi','mvni','orr','bic','fmov')
    arrs = ('8b','16b','4h','8h','2s','4s','2d','1d','zz')
    ims = ('#0','#1','#2','#8','#16','#31','#32','#63','#64','#127','#128','#255',
           '#256','#0xff','#0x1f','#0X10','#08','#-1','#zz','0','#18446744073709551616')
    # 5 助记符 × 9 排列 × 各立即数
    for mn in mns:
        for arr in arrs:
            for im in ims:
                add('%s v0.%s, %s' % (mn, arr, im))
            # lsl / msl 移位
            for sh in ('#0','#8','#16','#24','#32','#7','#zz'):
                add('%s v0.%s, #1, lsl %s' % (mn, arr, sh))
                add('%s v0.%s, #1, msl %s' % (mn, arr, sh))
                add('%s v0.%s, #1, LSL %s' % (mn, arr, sh))
            add('%s v0.%s, #1, asr #1' % (mn, arr))
            add('%s v0.%s, #1, #2' % (mn, arr))
            add('%s v0.%s' % (mn, arr))
            add('%s v0.%s, #1, lsl #0, #2' % (mn, arr))
    # dN 位模式变体
    pats = ('#0','#0xff','#0xff00','#0x00ff00ff00ff00ff',
            '#0xffffffffffffffff','#0x0100000000000000','#0x00000000000000ff',
            '#0xff00ff00ff00ff00','#0x100','#zz','#0xffffffffffffffffff')
    for mn in mns:
        for p in pats:
            add('%s d0, %s' % (mn, p))
            add('%s v0.2d, %s' % (mn, p))
        add('%s d0, #0xff, lsl #0' % mn)
        add('%s d31, #0' % mn)
        add('%s d32, #0' % mn)
    # fmov 浮点立即数 (可编码 + 不可编码)
    fpvals = ['#0.0','#1.0','#-1.0','#0.5','#2.0','#-2.0','#3.0','#4.0','#8.0',
              '#0.125','#0.25','#0.75','#1.5','#2.5','#3.5','#7.5','#15.5','#31.0',
              '#0.1','#0.3','#1.1','#1.25','#1.75','#100.0','#1e-5','#1e20','#0.00001',
              '#inf','#nan','#zz','#1.0f','#']
    for mn in ('fmov','movi'):
        for arr in ('2s','4s','2d','4h','8h','16b','8b','zz'):
            for v in fpvals:
                add('%s v0.%s, %s' % (mn, arr, v))
            add('%s v0.%s, #1.0, lsl #0' % (mn, arr))
    # 寄存器 / 操作数错误分支
    for l in ('movi v0, #1','movi v32.8b, #1','movi v0.8b, 1','movi x0.8b, #1',
              'movi v0.8b[0], #1','movi v0.8b, #1, #2','movi v0.8b, #1, lsl',
              'movi v0.8b, #1, msl #0','orr v0.8b, #1','bic v0.8b, #1',
              'mvni v0.8b, #1, lsl #0','fmov v0.2s, #1.0, msl #8'):
        add(l)
    # 固定缓冲截断
    add('movi v0.' + 'b'*80 + ', #1')
    add('movi v0.8b, #1, ' + 'lsl #0 ' + 'x'*600)
    add('movi ' + 'v0.8b, #1' + 'x'*600)
    # Miss 组
    for l in ('add x0, x1, x2','zip1 v0.8b, v1.8b, v2.8b','fmov s0, s1',
              'fmov x0, v1.d[1]','ins v0.b, w1','zzz v0.8b, #1'):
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
    rng = random.Random(0xA640D919)
    toks = list(arrs) + list(ims) + fpvals + ['lsl #0','msl #8','LSL #8','asr #1',
                                              'v0.8b','v1.16b','d0','d1','x0','w1','zz']
    for _ in range(900):
        mn = rng.choice(tuple(mns) + ('add','zip1','zzz'))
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
        if not ln.startswith('VP9-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VP9-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VP9-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VP9-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('VP9-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VP9-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VP9-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VP9-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VP9-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VP9-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VP9-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VP9-DIFF cases 数不符')
        if mism: bad.append('VP9-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第九片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
check(sf_imm8(1.0, 32) is not None and sf_imm8(0.3, 32) is None,
      'Python VFPExpandImm 逆运算/回验模型自校验')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix9-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VP9-CASE 由独立 Python 决策/编码/浮点展开模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('VP9-CASE '): stat[ln.split()[2]] = stat.get(ln.split()[2],0)+1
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
    check('uk_rs_asm_vprefix9' in nm.stdout,
          '混合 CLI 链接了 Rust 第九片符号 uk_rs_asm_vprefix9')
    check(decide('movi','v0.8b, #0xff')[1] != decide('mvni','v0.8b, #0xff')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix9-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VP9-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组第九片样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
