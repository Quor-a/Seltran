#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix2_diff.py — 阶段 2 第十二步: SIMD/FP 前置组第二片三方对拍。

三份无共享实现:
  - C:      asm_abd_c / asm_fabd_c / asm_fp3_c / asm_crypto_c 真实发射
  - Rust:   rust/src/vparse2.rs 的 uk_rs_asm_vprefix2 (复用 enc2 kind 24)
  - Python: 本文件独立解析/编码/格式匹配模型 (crypto 表从 C 头解析官方定义)

覆盖 4 组: SABA/UABA/SABD/UABD、FABD (vector)、标量 FMADD 家族、
31 项 crypto 扩展。输入格式 hex(mn)|hex(rest), 诊断
`--arm64-rs-vprefix2-selftest` 输出 VP2-CASE, 本工具逐行复算
rc/words/字节/错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix2_diff.py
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
    b = s[:63]
    idx = -1
    if not b: return None
    if b[0] != 'v':
        if b[0] not in 'sdhwx': return None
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

def enc_fma3(a):
    typ,neg,rm,sub,ra,rn,rd = a
    return ((0x1F<<24) | (typ<<22) | (neg<<21) | (rm<<16) |
            (sub<<15) | (ra<<10) | (rn<<5) | rd) & M32

# ---------------- 官方 crypto 表 (从 C 头解析, 非共享实现) ----------------
def load_crypto():
    h = open(R('src','uk_arm64_int.h'), encoding='utf-8').read()
    a = h.index('a64_crypto_ops[] = {'); b = h.index('};', a)
    rows = re.findall(
        r'\{"([^"]+)",\s*"([^"]+)",\s*(0x[0-9A-Fa-f]+)u?,\s*(0x[0-9A-Fa-f]+)u?,\s*(\d+),\s*\{([^}]*)\},\s*(\d+),\s*(\d+)\}',
        h[a:b])
    out = []
    for mn,fmt,mask,val,nr,rsh,imm_sh,imm_bits in rows:
        out.append(dict(mn=mn, fmt=fmt, mask=int(mask,16), val=int(val,16),
                        nr=int(nr), rsh=[int(x.strip()) for x in rsh.split(',')],
                        imm_sh=int(imm_sh), imm_bits=int(imm_bits)))
    return out
CRYPTO = load_crypto()

def crypto_parse_fmt(fmt, rest, nr, has_imm):
    f = fmt.replace(' ', '')[:159]
    q = rest.replace(' ', '')[:159]
    a = b = 0; r = []
    want = nr + (1 if has_imm else 0)
    while a < len(f):
        if f[a:a+2] == '%u':
            a += 2
            v = 0; nd = 0
            while b < len(q) and q[b].isdigit():
                v = min(v*10 + int(q[b]), 0xFFFFFFFF)
                b += 1; nd += 1
            if nd == 0 or len(r) >= want: return None
            r.append(v)
        else:
            if b >= len(q) or f[a] != q[b]: return None
            a += 1; b += 1
    return r if (b == len(q) and len(r) == want) else None

class Bad(Exception):
    def __init__(self, m): self.m = m

def decide(mn, rest):
    """返回 (rc, words, err)。"""
    try:
        ABD = {'sabd':(0,14),'uabd':(1,14),'saba':(0,15),'uaba':(1,15)}
        if mn in ABD:
            u, opc5 = ABD[mn]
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
            z = sf_arrange(arr[0])
            if z is None or z[1] == 3:
                raise Bad('%s: 排列应为 8b/16b, 4h/8h, 2s/4s (size=11 官方 UNDEFINED)' % mn)
            q, size = z
            return 0, [((q<<30) | (u<<29) | (0x0E<<24) | (size<<22) | (1<<21) |
                        (reg[2]<<16) | (opc5<<11) | (1<<10) | (reg[1]<<5) | reg[0]) & M32], ''
        if mn == 'fabd':
            tok = strtok_comma(rest, 3)
            if len(tok) != 3: raise Bad('fabd: 需要 vD.T, vN.T, vM.T')
            if not tok[0].startswith('v'):  # phase36 标量 fabd
                reg = []; arr = []
                for k in range(3):
                    z = sf_parse_reg(tok[k])
                    if z is None or z[2] >= 0 or len(z[1]) != 1 or z[1] not in 'hsd':
                        raise Bad("fabd: 需要带排列的向量寄存器 '%s'" % tok[k])
                    reg.append(z[0]); arr.append(z[1])
                if arr[0] != arr[1] or arr[0] != arr[2]:
                    raise Bad('fabd: 三个操作数排列必须一致')
                w = (0x7EC21400 | (reg[2]<<16) | (reg[1]<<5) | reg[0]) \
                    if arr[0] == 'h' else \
                    (0x7EA0D400 | ((arr[0] == 'd')<<22) | (reg[2]<<16) |
                     (reg[1]<<5) | reg[0])
                return 0, [w & M32], ''
            reg = []; arr = []
            for k in range(3):
                z = sf_parse_reg(tok[k])
                if z is None or not tok[k].startswith('v') or z[2] >= 0:
                    raise Bad("fabd: 需要带排列的向量寄存器 '%s'" % tok[k])
                reg.append(z[0]); arr.append(z[1])
            if arr[0] != arr[1] or arr[0] != arr[2]:
                raise Bad('fabd: 三个操作数排列必须一致')
            fp16,q,sz = {'4h':(1,0,0),'8h':(1,1,0),'2s':(0,0,0),
                         '4s':(0,1,0),'2d':(0,1,1)}.get(arr[0], (None,0,0))
            if fp16 is None: raise Bad('fabd: 排列应为 4h/8h, 2s/4s, 2d')
            w = ((q<<30) | (1<<29) | (0x0E<<24) | (3<<22) | (reg[2]<<16) |
                 (0x05<<10) | (reg[1]<<5) | reg[0]) if fp16 else \
                ((q<<30) | (1<<29) | (0x0E<<24) | (1<<23) | (sz<<22) | (1<<21) |
                 (reg[2]<<16) | (0x35<<10) | (reg[1]<<5) | reg[0])
            return 0, [w & M32], ''
        FP3 = {'fmadd':(0,0),'fmsub':(0,1),'fnmadd':(1,0),'fnmsub':(1,1)}
        if mn in FP3:
            neg, sub = FP3[mn]
            tok = strtok_comma(rest, 4)
            if len(tok) != 4 or tok[0][0] not in 'sdh':
                raise Bad('%s: 需要 4 个标量 FP 寄存器 sN/dN/hN' % mn)
            reg = []; c = []
            for k in range(4):
                z = sf_parse_reg(tok[k])
                if z is None: raise Bad("%s: bad operand '%s'" % (mn, tok[k]))
                reg.append(z[0]); c.append(z[1][0])
            for k in range(1,4):
                if c[k] != c[0]: raise Bad('%s: 寄存器宽度不一致' % mn)
            ftype = {'s':0,'d':1,'h':3}.get(c[0], 0xFF)
            return 0, [enc_fma3([ftype,neg,reg[2],sub,reg[3],reg[1],reg[0]])], ''
        o = next((x for x in CRYPTO if x['mn'] == mn), None)
        if o is not None:
            has_imm = o['imm_bits'] != 0
            r = crypto_parse_fmt(o['fmt'], rest, o['nr'], has_imm)
            if r is None:
                raise Bad('%s: 操作数应为 %s (排列/立即数字段不符官方 Assembler Symbols)' % (mn, o['fmt']))
            w = o['val']
            for k in range(o['nr']):
                if r[k] > 31: raise Bad('%s: 寄存器 v%d 超出 v0..v31' % (mn, r[k]))
                w |= r[k] << o['rsh'][k]
            if has_imm:
                lim = 1 << o['imm_bits']
                v = r[o['nr']]
                if v >= lim: raise Bad('%s: 立即数 #%d 超出 0..%d' % (mn, v, lim-1))
                w |= v << o['imm_sh']
            return 0, [w & M32], ''
        return 1, [], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def fmt_to_rest(o, regs, imm=0):
    """把 fmt 的 %u 依次替换成 regs (+imm)，生成一个合法 rest。"""
    out = []; it = iter(list(regs) + ([imm] if o['imm_bits'] else []))
    i = 0
    while i < len(o['fmt']):
        if o['fmt'][i:i+2] == '%u':
            out.append(str(next(it))); i += 2
        else:
            out.append(o['fmt'][i]); i += 1
    return ''.join(out)

def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    # abd 4 助记符 × 各合法排列
    for mn in ('sabd','uabd','saba','uaba'):
        for a in ('8b','16b','4h','8h','2s','4s'):
            add('%s v0.%s, v1.%s, v2.%s' % (mn,a,a,a))
        add('%s v0.2d, v1.2d, v2.2d' % mn)          # size=11 UNDEFINED
        add('%s v0.8b, v1.16b, v2.8b' % mn)          # 排列不一致
        add('%s v0.8b, v1.8b' % mn)                   # 缺操作数
        add('%s x0, x1, x2' % mn)
    # fabd 各排列
    for a in ('4h','8h','2s','4s','2d'):
        add('fabd v0.%s, v1.%s, v2.%s' % (a,a,a))
    for l in ('fabd v0.8b, v1.8b, v2.8b','fabd v0.16b, v1.16b, v2.16b',
              'fabd v0.4h, v1.8h, v2.4h','fabd v0.2s, v1.2s','fabd x0, x1, x2'):
        add(l)
    # fp3 4 助记符 × s/d/h
    for mn in ('fmadd','fmsub','fnmadd','fnmsub'):
        for t in ('s','d','h'):
            add('%s %s0, %s1, %s2, %s3' % (mn,t,t,t,t))
        add('%s s0, d1, s2, s3' % mn)
        add('%s s0, s1, s2' % mn)
        add('%s x0, x1, x2, x3' % mn)
        add('%s s0, s1, s2, zz' % mn)
    # crypto 31 项: 合法串 (含立即数)、非法串、寄存器越界
    for o in CRYPTO:
        n = o['nr'] + (1 if o['imm_bits'] else 0)
        regs = [(k*7+3) & 31 for k in range(n)]
        add(o['mn'] + ' ' + fmt_to_rest(o, regs[:o['nr']], regs[-1] if o['imm_bits'] else 0))
        if o['imm_bits']:
            add(o['mn'] + ' ' + fmt_to_rest(o, regs[:o['nr']], (1<<o['imm_bits'])-1))
            add(o['mn'] + ' ' + fmt_to_rest(o, regs[:o['nr']], 1<<o['imm_bits']))
        bad_regs = [32] + [0]*(n-1)
        add(o['mn'] + ' ' + fmt_to_rest(o, bad_regs[:o['nr']], 0))
        add(o['mn'] + ' v0.16b')                        # 格式不符
    # Miss 组
    for l in ('zip1 v0.8b, v1.8b, v2.8b','ext v0.8b, v1.8b, v2.8b, #0',
              'dup v0.8b, w1','add x0, x1, x2','ldr x0, [x1]',
              'addv b0, v1.8b','smstart sm','zzz v0.8b, v1.8b'):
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
    rng = random.Random(0xA640CEDE)
    mns = tuple(x['mn'] for x in CRYPTO) + ('sabd','uaba','fabd','fmadd','fnmsub',
                                            'zip1','ext','dup','add','zzz')
    regs = ('v0.8b','v1.16b','v2.4h','v3.2s','v4.2d','v5.b[0]','s0','d1','h2',
            'q3','s31','v32.16b','#0','#3','#63','v0.s[1]','zz')
    for _ in range(500):
        mn = rng.choice(mns)
        k = rng.randrange(0, 5)
        out.append((mn, ', '.join(rng.choice(regs) for _ in range(k))))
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
        if not ln.startswith('VP2-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VP2-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VP2-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VP2-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('VP2-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VP2-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VP2-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VP2-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VP2-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VP2-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VP2-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VP2-DIFF cases 数不符')
        if mism: bad.append('VP2-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第二片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
check(len(CRYPTO) == 31, '官方 crypto 表 31 项完整解析')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix2-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VP2-CASE 由独立 Python 解析/编码/格式匹配模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('VP2-CASE '): stat[ln.split()[2]] = stat.get(ln.split()[2],0)+1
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
    check('uk_rs_asm_vprefix2' in nm.stdout,
          '混合 CLI 链接了 Rust 第二片符号 uk_rs_asm_vprefix2')
    check(decide('sabd','v0.8b, v1.8b, v2.8b')[1] != decide('uaba','v0.8b, v1.8b, v2.8b')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix2-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VP2-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组第二片样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
