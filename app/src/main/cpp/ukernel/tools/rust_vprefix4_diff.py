#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix4_diff.py — 阶段 2 第十四步: SIMD/FP 前置组第四片三方对拍。

三份无共享实现:
  - C:      asm_widen_c / asm_narrow_c 真实发射
  - Rust:   rust/src/vparse4.rs 的 uk_rs_asm_vprefix4 (复用 enc2 kind 30/41)
  - Python: 本文件从 C 源独立解析两张表 + 决策/编码模型

覆盖: asm_widen (SSHLL/USHLL/SXTL/UXTL/SHLL, 含 "2" 后缀、移位立即数
约束、by-element-size 变体) 与 asm_narrow (8 项右移窄化, 含 "2" 后缀)。
输入 hex(mn)|hex(rest), 诊断 `--arm64-rs-vprefix4-selftest` 输出 VP4-CASE,
本工具逐行复算 rc/words/字节/错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix4_diff.py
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
    b = s[:63]; idx = -1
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

def parse_c_ulong(s):
    """对齐 C strtoul(s,&ep,0) + *ep 检查; 溢出饱和 u64。"""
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

def enc_shift_imm(a):
    q,u,immh,immb,opc5,rn,rd = a
    return ((q<<30) | (u<<29) | (0x0F<<24) | (immh<<19) | (immb<<16) |
            (opc5<<11) | (1<<10) | (rn<<5) | rd) & M32

def enc_shll(a):
    q,size,rn,rd = a
    return ((q<<30) | (1<<29) | (0x0E<<24) | (size<<22) | (0x10<<17) |
            (0x13<<12) | (2<<10) | (rn<<5) | rd) & M32

# ---------------- 官方两张表 (从 C 源独立解析) ----------------
def load_tables():
    s = open(R('src','uk_arm64_asm.c'), encoding='utf-8').read()
    a = s.index('static int asm_widen_c('); a = s.index('static const struct', a); b = s.index('};', a)
    w = [dict(n=n, u=int(u), alias=int(al))
         for n,u,al in re.findall(r'\{"([^"]+)",(\d+),(\d+)\}', s[a:b])]
    a = s.index('static int asm_narrow_c('); a = s.index('static const struct', a); b = s.index('};', a)
    n = [dict(n=mn, u=int(u), opc5=int(op,16))
         for mn,u,op in re.findall(r'\{"([^"]+)",(\d+),(0x[0-9A-Fa-f]+)\}', s[a:b])]
    return w, n
TW, TN = load_tables()

class Bad(Exception):
    def __init__(self, m): self.m = m

def decide(mn, rest):
    """返回 (rc, words, err)。"""
    try:
        q = len(mn) > 1 and mn[-1] == '2'
        mlq = len(mn) - (1 if q else 0)
        base = mn[:mlq]
        qu = int(q)
        ow = next((x for x in TW if len(x['n']) == mlq and x['n'] == base), None)
        if ow is not None:
            alias = ow['alias']; by_elem = alias == 2
            tok = strtok_comma(rest, 3)
            need = 2 if alias == 1 else 3
            if len(tok) != need:
                raise Bad('%s: 需要 vD.T, vN.T%s' % (mn, '' if alias == 1 else ', #shift'))
            if alias != 1 and not tok[2].startswith('#'):
                raise Bad('%s: 需要 #shift' % mn)
            reg = []; arr = []
            for k in range(2):
                z = sf_parse_reg(tok[k])
                if z is None or not tok[k].startswith('v') or z[2] >= 0:
                    raise Bad("%s: 需要带排列的向量寄存器 '%s'" % (mn, tok[k]))
                reg.append(z[0]); arr.append(z[1])
            esz, size, sa = {
                '8h': (8, 0, '16b' if q else '8b'),
                '4s': (16, 1, '8h' if q else '4h'),
                '2d': (32, 2, '4s' if q else '2s'),
            }.get(arr[0], (None, 0, None))
            if esz is None: raise Bad('%s: 目标排列应为 8h/4s/2d' % mn)
            if arr[1] != sa:
                raise Bad('%s: 源排列与 %s 后缀不匹配 (应为 %s)' % (mn, '2' if q else '无', sa))
            sh = 0
            if alias != 1:
                sh = parse_c_ulong(tok[2][1:])
                if sh is None: raise Bad("%s: 非法移位立即数 '%s'" % (mn, tok[2]))
            if by_elem:
                if sh != esz:
                    raise Bad('%s: by-element-size 变体移位量应为 #%d (官方 #esize)' % (mn, esz))
                return 0, [enc_shll([qu,size,reg[1],reg[0]])], ''
            if sh >= esz and alias != 1:
                raise Bad('%s: 左移量应为 0..%d (官方 0..esize-1)' % (mn, esz-1))
            immh, immb = (esz + sh) >> 3, (esz + sh) & 7
            if alias == 1: immh, immb = 1 << size, 0
            if immh == 0 or (immh & 8): raise Bad('%s: immh 违反官方约束' % mn)
            return 0, [enc_shift_imm([qu,ow['u'],immh,immb,0x14,reg[1],reg[0]])], ''
        on = next((x for x in TN if len(x['n']) == mlq and x['n'] == base), None)
        if on is not None:
            tok = strtok_comma(rest, 3)
            if len(tok) != 3 or not tok[2].startswith('#'):
                raise Bad('%s: 需要 vD.T, vN.T, #shift' % mn)
            if not tok[0].startswith('v'):   # 标量饱和窄化 (phase34)
                if q or (on['opc5'] == 16 and not on['u']) or \
                        (on['opc5'] == 17 and not on['u']):
                    raise Bad('%s: 无此标量形 (非饱和 shrn/rshrn 仅向量)' % mn)
                reg = []; arr = []
                for k in range(2):
                    z = sf_parse_reg(tok[k])
                    if z is None or z[2] >= 0:
                        raise Bad("%s: 需要标量寄存器 '%s'" % (mn, tok[k]))
                    reg.append(z[0]); arr.append(z[1])
                esz = {('b','h'): 8, ('h','s'): 16,
                       ('s','d'): 32}.get((arr[0], arr[1]))
                if esz is None:
                    raise Bad('%s: 标量形应为 bN,hN | hN,sN | sN,dN' % mn)
                sh = parse_c_ulong(tok[2][1:])
                if sh is None or sh < 1 or sh > esz:
                    raise Bad('%s: 右移量应为 1..%d' % (mn, esz))
                immval = 2*esz - sh
                return 0, [enc_shift_imm([1,on['u'],immval >> 3,immval & 7,
                                          on['opc5'],reg[1],reg[0]])
                           | (1 << 28)], ''
            reg = []; arr = []
            for k in range(2):
                z = sf_parse_reg(tok[k])
                if z is None or not tok[k].startswith('v') or z[2] >= 0:
                    raise Bad("%s: 需要带排列的向量寄存器 '%s'" % (mn, tok[k]))
                reg.append(z[0]); arr.append(z[1])
            esz, da, sa = {
                '8b': (8, '16b' if q else '8b', '8h'),
                '16b': (8, '16b' if q else '8b', '8h'),
                '4h': (16, '8h' if q else '4h', '4s'),
                '8h': (16, '8h' if q else '4h', '4s'),
                '2s': (32, '4s' if q else '2s', '2d'),
                '4s': (32, '4s' if q else '2s', '2d'),
            }.get(arr[0], (None, None, None))
            if esz is None: raise Bad('%s: 目标排列应为 8b/16b, 4h/8h, 2s/4s' % mn)
            if arr[0] != da or arr[1] != sa:
                raise Bad('%s: 排列与 %s 后缀不匹配 (应为 %s, %s)' % (mn, '2' if q else '无', da, sa))
            sh = parse_c_ulong(tok[2][1:])
            if sh is None or sh < 1 or sh > esz:
                raise Bad('%s: 右移量应为 1..%d' % (mn, esz))
            immval = 2*esz - sh
            immh, immb = immval >> 3, immval & 7
            if immh == 0 or (immh & 8):
                raise Bad('%s: immh 违反官方约束 (UNDEFINED)' % mn)
            return 0, [enc_shift_imm([qu,on['u'],immh,immb,on['opc5'],reg[1],reg[0]])], ''
        return 1, [], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    # widen: 5 助记符 × Q × 3 目标排列 × 各合法 #shift
    for o in TW:
        for q in (0,1):
            mn = o['n'] + ('2' if q else '')
            for darr, esz, sa in (('8h',8,'16b' if q else '8b'),
                                  ('4s',16,'8h' if q else '4h'),
                                  ('2d',32,'4s' if q else '2s')):
                if o['alias'] == 1:
                    add('%s v0.%s, v1.%s' % (mn, darr, sa))
                    add('%s v0.%s, v1.%s, #0' % (mn, darr, sa))
                elif o['alias'] == 2:
                    add('%s v0.%s, v1.%s, #%d' % (mn, darr, sa, esz))
                    add('%s v0.%s, v1.%s, #0' % (mn, darr, sa))
                else:
                    for sh in range(0, esz+2):
                        add('%s v0.%s, v1.%s, #%d' % (mn, darr, sa, sh))
            # 排列/操作数错误分支
            add('%s v0.8b, v1.8b, #0' % mn)
            add('%s v0.8h, v1.16b, #0' % mn)
            add('%s v0.8h, v1.8b' % mn)
            add('%s v0.8h, v1.8b, #zz' % mn)
            add('%s x0, x1, #0' % mn)
            add('%s v0.8h, v1.8b, #0x0' % mn)
    # narrow: 8 助记符 × Q × 3 目标排列 × 各 #shift
    for o in TN:
        for q in (0,1):
            mn = o['n'] + ('2' if q else '')
            for darr, esz, sa in (('8b' if not q else '16b',8,'8h'),
                                  ('4h' if not q else '8h',16,'4s'),
                                  ('2s' if not q else '4s',32,'2d')):
                for sh in range(0, esz+2):
                    add('%s v0.%s, v1.%s, #%d' % (mn, darr, sa, sh))
            add('%s v0.8b, v1.8b, #1' % mn)
            add('%s v0.8b, v1.4s, #1' % mn)
            add('%s v0.8b, v1.8h' % mn)
            add('%s v0.8b, v1.8h, #zz' % mn)
            add('%s x0, x1, #1' % mn)
    # Miss 组
    for l in ('zip1 v0.8b, v1.8b, v2.8b','saddl v0.8h, v1.8b, v2.8b',
              'rev64 v0.16b, v1.16b','add x0, x1, x2','zzz v0.8b, v1.8b',
              'sshlll v0.8h, v1.8b, #0','shll3 v0.8h, v1.8b, #8'):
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
            k = (z[0], z[1] if len(z) > 1 else '')
            if k in seen: continue
            seen.add(k); out.append(k)
    # 固定种子模糊
    import random
    rng = random.Random(0xA640D414)
    mns = tuple(x['n'] for x in TW) + tuple(x['n'] for x in TN) + \
          ('zip1','saddl','rev64','add','zzz')
    arrs = ('8b','16b','4h','8h','2s','4s','2d','zz')
    ims = ('#0','#1','#2','#8','#16','#32','#33','#0x8','#zz','0')
    for _ in range(600):
        mn = rng.choice(mns)
        if rng.random() < 0.3: mn += '2'
        k = rng.randrange(0, 4)
        ops = ['v%d.%s' % (rng.randrange(0,33), rng.choice(arrs)) for _ in range(k)]
        if rng.random() < 0.6: ops.append(rng.choice(ims))
        out.append((mn, ', '.join(ops)))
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
        if not ln.startswith('VP4-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VP4-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VP4-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VP4-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('VP4-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VP4-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VP4-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VP4-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VP4-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VP4-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VP4-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VP4-DIFF cases 数不符')
        if mism: bad.append('VP4-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第四片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
check(len(TW) == 5 and len(TN) == 8, '官方 widen 5 项 / narrow 8 项表完整解析')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix4-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VP4-CASE 由独立 Python 表/决策/编码模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('VP4-CASE '): stat[ln.split()[2]] = stat.get(ln.split()[2],0)+1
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
    check('uk_rs_asm_vprefix4' in nm.stdout,
          '混合 CLI 链接了 Rust 第四片符号 uk_rs_asm_vprefix4')
    check(decide('sshll','v0.8h, v1.8b, #0')[1] != decide('ushll','v0.8h, v1.8b, #0')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix4-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VP4-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组第四片样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
