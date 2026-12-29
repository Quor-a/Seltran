#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix3_diff.py — 阶段 2 第十三步: SIMD/FP 前置组第三片三方对拍。

三份无共享实现:
  - C:      asm_3v_c / asm_misc_c 真实发射
  - Rust:   rust/src/vparse3.rs 的 uk_rs_asm_vprefix3
  - Python: 本文件从 C 源独立解析 a64_asm3_ops/a64_misc_ops 两张表 + 决策模型

覆盖: 26 项 three-different 查表 (含 "2" 后缀/排列反推/size 约束)、
285 项 two-register misc 查表 (含 M_SHLL 回退/排列篡改/M_CMP0 #0.0 形式)。
输入 hex(mn)|hex(rest), 诊断 `--arm64-rs-vprefix3-selftest` 输出 VP3-CASE,
本工具逐行复算 rc/words/字节/错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix3_diff.py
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

# ---------------- 官方两张表 (从 C 源独立解析) ----------------
def load_tables():
    s = open(R('src','uk_arm64_asm.c'), encoding='utf-8').read()
    a = s.index('static const a64_asm3_t a64_asm3_ops[] = {'); b = s.index('};', a)
    cat3 = {'A3_LONG':0,'A3_WIDE':1,'A3_NARROW':2}
    t3 = []
    for n,o,u,c,al in re.findall(r'\{"([^"]+)",(\d+),(\d+),(A3_\w+),(0x[0-9A-Fa-f]+)\}', s[a:b]):
        t3.append(dict(n=n, opc=int(o), u=int(u), cat=cat3[c], allow=int(al,16)))
    a = s.index('static const a64_misc_t a64_misc_ops[] = {'); b = s.index('};', a)
    names = 'M_REV M_PAIR M_SATADD M_BITS M_RINT M_FCVT M_TOFP M_FCVTN M_FCVTL M_XTN M_SQXTN M_FUN1 M_SHLL M_CMP0'.split()
    mc = {n:i for i,n in enumerate(names)}
    tm = []
    for mn,da,sa,g,u,sz,op,q,c in re.findall(
        r'\{"([^"]+)","([^"]*)","([^"]*)",\s*(\d+),(\d+),(\d+),\s*(\d+),(\d+),(M_\w+)\}', s[a:b]):
        tm.append(dict(mn=mn, da=da, sa=sa, g=int(g), u=int(u), size=int(sz),
                       opc=int(op), q=int(q), cat=mc[c]))
    return t3, tm
T3, TM = load_tables()
M_SHLL, M_CMP0, A3_NARROW, A3_LONG = 12, 13, 2, 0
WIDE = ['8h','4s','2d','1q']
NAR = [['8b','16b'],['4h','8h'],['2s','4s'],['1d','2d']]

class Bad(Exception):
    def __init__(self, m): self.m = m

def decide(mn, rest):
    """返回 (rc, words, err)。"""
    try:
        q = len(mn) > 1 and mn[-1] == '2'
        base = mn[:-1] if q else mn
        base = base[:15]
        qi = 1 if q else 0
        o3 = next((x for x in T3 if x['n'] == base), None)
        if o3 is not None:
            tok = strtok_comma(rest, 3)
            if len(tok) != 3: raise Bad('%s: 需要 vD.T, vN.T, vM.T' % mn)
            reg = []; arr = []
            for k in range(3):
                z = sf_parse_reg(tok[k])
                if z is None or not tok[k].startswith('v') or z[2] >= 0:
                    raise Bad("%s: 需要带排列的向量寄存器 '%s'" % (mn, tok[k]))
                reg.append(z[0]); arr.append(z[1])
            size = 4
            for k in range(4):
                want = NAR[k][qi] if o3['cat'] == A3_NARROW else WIDE[k]
                if arr[0] == want: size = k; break
            if size == 4:
                raise Bad("%s: 目标排列 '%s' 与 %s 后缀不匹配" % (mn, arr[0], '2' if q else '无'))
            if o3['allow'] & (1 << size) == 0:
                raise Bad('%s: 排列 %s 违反官方 size 约束 (UNDEFINED/RESERVED)' % (mn, arr[0]))
            if o3['cat'] == A3_LONG: w1, w2 = NAR[size][qi], NAR[size][qi]
            elif o3['cat'] == 1: w1, w2 = WIDE[size], NAR[size][qi]
            else: w1, w2 = WIDE[size], WIDE[size]
            if arr[1] != w1 or arr[2] != w2:
                raise Bad('%s: 排列应为 %s, %s, %s' % (mn,
                          NAR[size][qi] if o3['cat'] == A3_NARROW else WIDE[size], w1, w2))
            w = ((int(q)<<30) | (o3['u']<<29) | (0x0E<<24) | (size<<22) | (1<<21) |
                 (reg[2]<<16) | (o3['opc']<<12) | (reg[1]<<5) | reg[0]) & M32
            return 0, [w], ''
        # asm_misc: FCMGT/FCMGE/FCMEQ/FCMLE/FCMLT (zero) #0.0 形式
        if mn in ('fcmgt', 'fcmge', 'fcmeq', 'fcmle', 'fcmlt'):
            tok = strtok_comma(rest, 3)
            if len(tok) == 3 and tok[2].startswith('#'):
                if tok[2] not in ('#0.0', '#0'):
                    raise Bad('%s: 向量比较立即数仅支持 #0.0' % mn)
                z0, z1 = sf_parse_reg(tok[0]), sf_parse_reg(tok[1])
                if z0 is None or z1 is None or not tok[0].startswith('v') \
                        or not tok[1].startswith('v'):
                    raise Bad('%s: 操作数应为 vD.T, vN.T, #0.0' % mn)
                om = next((x for x in TM if x['mn'] == mn and x['da'] == z0[1]
                           and x['sa'] == z1[1]), None)
                if om is None or om['cat'] != M_CMP0:
                    raise Bad('%s: 排列 %s, %s 不支持' % (mn, z0[1], z1[1]))
                w = ((om['q']<<30) | (om['u']<<29) | (0x0E<<24) | (om['size']<<22) |
                     (1<<21) | (om['g']<<16) | (om['opc']<<11) | (z1[0]<<5) | z0[0]) & M32
                return 0, [w], ''
            if len(tok) == 3 and not tok[2].startswith('v') and tok[0].startswith('v'):
                raise Bad('%s: 第三个操作数应为 #0.0' % mn)
            return 1, [], ''
        # asm_misc
        tok = strtok_comma(rest, 3)
        if len(tok) == 2:
            reg = []; arr = []; ok = True
            for k in range(2):
                z = sf_parse_reg(tok[k])
                if z is None or not tok[k].startswith('v') or z[2] >= 0:
                    ok = False; break
                reg.append(z[0]); arr.append(z[1])
            if ok:
                om = next((x for x in TM if x['mn']==mn and x['da']==arr[0] and x['sa']==arr[1]), None)
                if om is None or om['cat'] == M_SHLL:
                    if any(x['mn']==mn and x['cat'] != M_SHLL for x in TM):
                        raise Bad('%s: 排列 %s, %s 与官方 Assembler Symbols 不符 (或 size=11 RESERVED)'
                                  % (mn, arr[0], arr[1]))
                    return 1, [], ''
                w = ((om['q']<<30) | (om['u']<<29) | (0x0E<<24) | (om['size']<<22) |
                     (1<<21) | (om['g']<<16) | (om['opc']<<11) | (reg[1]<<5) | reg[0]) & M32
                return 0, [w], ''
        return 1, [], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    # 26 项 three-different: 每个后缀 × 各 Q × 各 size 的合法排列 + 篡改
    for o in T3:
        for q in (0, 1):
            mn = o['n'] + ('2' if q else '')
            for size in range(4):
                if o['allow'] & (1<<size) == 0: continue
                if o['cat'] == A3_LONG: a0, a1, a2 = WIDE[size], NAR[size][q], NAR[size][q]
                elif o['cat'] == 1: a0, a1, a2 = WIDE[size], WIDE[size], NAR[size][q]
                else: a0, a1, a2 = NAR[size][q], WIDE[size], WIDE[size]
                add('%s v0.%s, v1.%s, v2.%s' % (mn,a0,a1,a2))
            add('%s v0.8b, v1.8b, v2.8b' % mn)
            add('%s v0.8h, v1.8h' % mn)
            add('%s x0, x1, x2' % mn)
            add('%s v0.16b, v1.16b, v2.16b' % mn)
    # 285 项 misc: 合法 (da,sa) + 篡改 da/sa + 非 v 操作数
    for o in TM:
        add('%s v0.%s, v1.%s' % (o['mn'], o['da'], o['sa']))
        if o['cat'] == M_CMP0:
            add('%s v0.%s, v1.%s, #0.0' % (o['mn'], o['da'], o['sa']))
            add('%s v0.%s, v1.%s, #0' % (o['mn'], o['da'], o['sa']))
            add('%s v0.%s, v1.%s, #1.0' % (o['mn'], o['da'], o['sa']))
            add('%s v0.8b, v1.8b, #0.0' % o['mn'])
            add('%s v0.%s, v1.%s, x2' % (o['mn'], o['da'], o['sa']))
            add('%s v0.%s, v1.%s, v2.%s' % (o['mn'], o['da'], o['sa'], o['sa']))
        add('%s v0.8b, v1.%s' % (o['mn'], o['sa']))
        add('%s v0.%s, v1.16b' % (o['mn'], o['da']))
        add('%s v0.%s' % (o['mn'], o['da']))
        add('%s x0, x1' % o['mn'])
    # Miss 组
    for l in ('zip1 v0.8b, v1.8b, v2.8b','sabd v0.8b, v1.8b, v2.8b',
              'aese v0.16b, v1.16b','add x0, x1, x2','zzz v0.8b, v1.8b',
              'saddlzzzzzzzzzzz2 v0.8h, v1.16b, v2.16b'):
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
    rng = random.Random(0xA640D3C3)
    mns = tuple(x['n'] for x in T3) + tuple(set(x['mn'] for x in TM)) + \
          ('zip1','sabd','aese','add','zzz')
    arrs = ('8b','16b','4h','8h','2s','4s','2d','1q','1d','zz','b[0]')
    for _ in range(600):
        mn = rng.choice(mns)
        if rng.random() < 0.3: mn += '2'
        k = rng.randrange(0, 4)
        out.append((mn, ', '.join('v%d.%s' % (rng.randrange(0,33), rng.choice(arrs)) for _ in range(k))))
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
        if not ln.startswith('VP3-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VP3-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VP3-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VP3-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('VP3-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VP3-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VP3-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VP3-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VP3-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VP3-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VP3-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VP3-DIFF cases 数不符')
        if mism: bad.append('VP3-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第三片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
check(len(T3) == 26 and len(TM) == 285, '官方 a64_asm3_ops 26 项 / a64_misc_ops 285 项完整解析')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix3-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VP3-CASE 由独立 Python 表解析/决策模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('VP3-CASE '): stat[ln.split()[2]] = stat.get(ln.split()[2],0)+1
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
    check('uk_rs_asm_vprefix3' in nm.stdout,
          '混合 CLI 链接了 Rust 第三片符号 uk_rs_asm_vprefix3')
    check(decide('saddl','v0.8h, v1.8b, v2.8b')[1] != decide('uaddl','v0.8h, v1.8b, v2.8b')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix3-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VP3-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组第三片样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
