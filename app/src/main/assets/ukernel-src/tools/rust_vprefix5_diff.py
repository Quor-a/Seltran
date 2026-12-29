#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust_vprefix5_diff.py — 阶段 2 第十五步: SIMD/FP 前置组第五片三方对拍。

三份无共享实现:
  - C:      asm_intreduce_c 真实发射
  - Rust:   rust/src/vparse5.rs 的 uk_rs_asm_vprefix5 (复用 enc2 kind 46/47/40)
  - Python: 本文件从 C 源独立解析 intacross_ops/pair3_ops 两张表 + 决策/编码模型

覆盖 asm_intreduce 三类决策: 标量跨通道缩减 (addv/saddlv/uaddlv/smaxv/
umaxv/sminv/uminv, 含加宽目标约束)、向量 pairwise (addp/smaxp/umaxp/
sminp/uminp, 含 2D 仅 ADDP)、ADDP 标量特例 (dD, vN.2d)。
输入 hex(mn)|hex(rest), 诊断 `--arm64-rs-vprefix5-selftest` 输出 VP5-CASE,
本工具逐行复算 rc/words/字节/错误文本与 C 侧等价判定。

用法: python3 tools/rust_vprefix5_diff.py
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
ARRS = ('8b','16b','4h','8h','2s','4s','2d','1d')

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

def sf_arrange(a):
    return {'8b':(0,0),'16b':(1,0),'4h':(0,1),'8h':(1,1),
            '2s':(0,2),'4s':(1,2),'2d':(1,3)}.get(a)

def intred_scalar(s):
    """对齐 C intred_scalar: strtoul(s+1,&end,10) + 全串/范围检查。"""
    if not s or s[0] not in 'bhsd': return None
    q = s[1:].lstrip(WS)
    neg = False
    if q.startswith('+'): q = q[1:]
    elif q.startswith('-'): q = q[1:]; neg = True
    if not q or not q.isdigit(): return None
    v = int(q)
    if v > 2**64-1: v = 2**64-1
    if neg and v != 0: return None
    if v > 31: return None
    return (s[0], v)

def enc_intacross(a):
    q,u,size,opc,rn,rd = a
    return ((q<<30)|(u<<29)|(0x0E<<24)|(size<<22)|(0x18<<17)|
            (opc<<12)|(1<<11)|(rn<<5)|rd) & M32

def enc_pair3(a):
    q,u,size,rm,opc,rn,rd = a
    return ((q<<30)|(u<<29)|(0x0E<<24)|(size<<22)|(1<<21)|(rm<<16)|
            (opc<<11)|(1<<10)|(rn<<5)|rd) & M32

def enc_fppair(a):
    u,sz,mi,opc,rn,rd = a
    return ((0x5E<<24)|(u<<29)|(mi<<23)|(sz<<22)|(0x18<<17)|
            (opc<<12)|(1<<11)|(rn<<5)|rd) & M32

# ---------------- 官方两张表 (从 C 源独立解析) ----------------
def load_tables():
    s = open(R('src','uk_arm64_asm.c'), encoding='utf-8').read()
    a = s.index('static const struct { const char *n; unsigned U, opc, widen; } intacross_ops[]')
    b = s.index('};', a)
    ia = [dict(n=n, u=int(u), opc=int(op,16), widen=int(w))
          for n,u,op,w in re.findall(r'\{"([^"]+)",(\d+),(0x[0-9A-Fa-f]+),(\d+)\}', s[a:b])]
    a = s.index('static const struct { const char *n; unsigned U, opc; } pair3_ops[]')
    b = s.index('};', a)
    p3 = [dict(n=n, u=int(u), opc=int(op,16))
          for n,u,op in re.findall(r'\{"([^"]+)",(\d+),(0x[0-9A-Fa-f]+)\}', s[a:b])]
    return ia, p3
IA, P3 = load_tables()

class Bad(Exception):
    def __init__(self, m): self.m = m

def decide(mn, rest):
    """返回 (rc, words, err)。"""
    try:
        oia = next((x for x in IA if x['n'] == mn), None)
        op3 = next((x for x in P3 if x['n'] == mn), None)
        if oia is not None: cls = 1
        elif op3 is not None: cls = 2
        elif mn == 'addp': cls = 3
        else: return 1, [], ''
        tok = strtok_comma(rest, 3)
        if cls == 2 and mn == 'addp' and len(tok) == 2: cls = 3
        # cls1: 标量跨通道缩减 (C 不检查 sf_parse_reg 的 lane idx)
        if cls == 1:
            if len(tok) != 2: raise Bad('%s: 需要 2 个操作数 (标量目标, 向量源)' % mn)
            z = intred_scalar(tok[0])
            r1 = sf_parse_reg(tok[1]) if tok[1].startswith('v') else None
            ar = sf_arrange(r1[1]) if r1 is not None else None
            if z is None or r1 is None or ar is None:
                raise Bad('%s: 目标应为 bN/hN/sN/dN, 源应为 vN.8b|16b|4h|8h|2s|4s' % mn)
            la, rd = z
            q, size = ar
            if size == 3: raise Bad('%s: 2D 源排列按官方位图为 UNDEFINED' % mn)
            if size == 2 and q == 0:
                raise Bad('%s: 2S 源 (size=10,Q=0) 按官方位图为 UNDEFINED' % mn)
            lb = r1[1][-1]
            if oia['widen']:
                want = {'b':'h','h':'s'}.get(lb, 'd')
                if la != want:
                    raise Bad('%s: 加宽缩减目标应为 %sN (源元素 %s 的 2 倍宽)' % (mn, want, lb))
            elif la != lb:
                raise Bad('%s: 目标标量宽度 %s 与源元素 %s 不符' % (mn, la, lb))
            return 0, [enc_intacross([q,oia['u'],size,oia['opc'],r1[0],rd])], ''
        # cls2: 向量 pairwise (C 不检查 lane idx)
        if cls == 2:
            if len(tok) != 3: raise Bad('%s: 需要 3 个同排列向量操作数' % mn)
            reg = []; arr = []; sa = []; q = 0
            for k in range(3):
                z = sf_parse_reg(tok[k]) if tok[k].startswith('v') else None
                ar = sf_arrange(z[1]) if z is not None else None
                if z is None or ar is None:
                    raise Bad("%s: 非法向量排列 '%s' (应为 8b..2d)" % (mn, tok[k]))
                reg.append(z[0]); arr.append(z[1]); sa.append(ar[1])
                if k == 0: q = ar[0]
                if k and (sa[k] != sa[0] or arr[k] != arr[0]):
                    raise Bad('%s: 三个操作数排列必须一致' % mn)
            size = sa[0]
            if size == 3 and q == 0: raise Bad('%s: 2D 需 Q=1 (官方 UNDEFINED)' % mn)
            if size == 3 and mn != 'addp':
                raise Bad('%s: 2D 排列仅 ADDP 支持 (MAXP/MINP 官方 UNDEFINED)' % mn)
            return 0, [enc_pair3([q,op3['u'],size,reg[2],op3['opc'],reg[1],reg[0]])], ''
        # cls3: ADDP scalar
        if len(tok) != 2: raise Bad('addp (scalar): 应为 dN, vN.2d')
        z = intred_scalar(tok[0])
        r1 = sf_parse_reg(tok[1]) if tok[1].startswith('v') else None
        if z is None or z[0] != 'd' or r1 is None or r1[1] != '2d':
            raise Bad('addp (scalar): 应为 dN, vN.2d')
        return 0, [enc_fppair([0,1,1,0x1B,r1[0],z[1]])], ''
    except Bad as e:
        return -1, [], e.m

# ---------------- 样本 ----------------
def samples():
    out = []
    def add(line):
        z = line.split(None, 1)
        out.append((z[0], z[1] if len(z) > 1 else ''))
    # intacross: 7 项 × 4 目标字母 × 9 源排列 (含 1d/2d/lane)
    for o in IA:
        for la in 'bhsd':
            for a in ARRS + ('8b[0]','2d[1]'):
                add('%s %s0, v1.%s' % (o['n'], la, a))
        for l in ('%s x0, v1.8b' % o['n'], '%s b32, v1.8b' % o['n'],
                  '%s b0' % o['n'], '%s b0, v1.8b, v2.8b' % o['n'],
                  '%s b+1, v1.8b' % o['n'], '%s b-0, v1.8b' % o['n'],
                  '%s b-1, v1.8b' % o['n'], '%s b0, v1.zz' % o['n']):
            add(l)
    # pair3: 5 项 × 各排列一致组合 + 排列不一致 + 操作数个数错
    for o in P3:
        for a in ARRS:
            add('%s v0.%s, v1.%s, v2.%s' % (o['n'], a, a, a))
            add('%s v0.%s, v1.16b, v2.%s' % (o['n'], a, a))
        for l in ('%s v0.8b, v1.8b' % o['n'], '%s x0, x1, x2' % o['n'],
                  '%s v0.8b, v1.8b, v2.8b, v3.8b' % o['n'],
                  '%s v0.8b[0], v1.8b[0], v2.8b[0]' % o['n']):
            add(l)
    # ADDP 标量特例与 cls 切换边界
    for l in ('addp d0, v1.2d','addp d0, v1.2d[0]','addp s0, v1.2d',
              'addp d0, v1.4s','addp d0, v1.2d, v2.2d','addp d0',
              'addp d32, v1.2d','addp x0, v1.2d','addp v0.8b, v1.8b, v2.8b',
              'addp v0.2d, v1.2d, v2.2d'):
        add(l)
    # Miss 组
    for l in ('zip1 v0.8b, v1.8b, v2.8b','sabd v0.8b, v1.8b, v2.8b',
              'saddl v0.8h, v1.8b, v2.8b','add x0, x1, x2','zzz v0.8b, v1.8b'):
        add(l)
    # 从 .s 示例抽真实指令行
    seen = set()
    for f in sorted(os.listdir(R('examples'))):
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
    rng = random.Random(0xA640D515)
    mns = tuple(x['n'] for x in IA) + tuple(x['n'] for x in P3) + \
          ('zip1','sabd','saddl','add','zzz')
    scals = ('b0','h1','s2','d3','x0','b32','b+1','b-0','zz')
    for _ in range(600):
        mn = rng.choice(mns)
        k = rng.randrange(0, 4)
        ops = []
        for _ in range(k):
            ops.append('v%d.%s' % (rng.randrange(0,33), rng.choice(ARRS + ('8b[0]','zz'))))
        if rng.random() < 0.4: ops.insert(0, rng.choice(scals))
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
        if not ln.startswith('VP5-CASE '): continue
        z = ln.split()
        idx = int(z[1]); rc = int(z[2]); nw = int(z[3])
        rw, cw, ce, rh, eq = z[4], z[5], z[6], z[7], int(z[8])
        seen += 1
        if idx >= len(cases): bad.append('VP5-CASE 索引越界'); continue
        mn, rest = cases[idx]
        prc, pws, perr = decide(mn, rest)
        if prc != rc:
            bad.append('VP5-CASE %d: rc 与模型不符 want=%d got=%d (%s %s)' %
                       (idx, prc, rc, mn, rest[:30])); continue
        exp = words_hex(pws)
        if prc == 0:
            if rw != exp: bad.append('VP5-CASE %d: Rust words 与模型不符 want=%s got=%s (%s %s)' %
                                     (idx, exp, rw, mn, rest[:30]))
            if cw != exp: bad.append('VP5-CASE %d: C 裁判字节与模型不符 want=%s got=%s' % (idx, exp, cw))
            if ce != '-' or rh != '-' or nw != len(pws):
                bad.append('VP5-CASE %d: 命中成功却带错误文本' % idx)
        elif prc == -1:
            ex = hx(perr.encode())
            if rh != ex: bad.append('VP5-CASE %d: Rust err 与模型不符 want=%s got=%s' % (idx, ex, rh))
            if ce != ex: bad.append('VP5-CASE %d: C err 与模型不符 want=%s got=%s' % (idx, ex, ce))
        if eq != 1: bad.append('VP5-CASE %d: C/Rust 等价判定为 0' % idx)
    m = re.search(r'^VP5-DIFF cases=(\d+) mismatches=(\d+)', out, re.M)
    if not m: bad.append('缺 VP5-DIFF 汇总行')
    else:
        n, mism = int(m.group(1)), int(m.group(2))
        if n != len(cases) or n != seen: bad.append('VP5-DIFF cases 数不符')
        if mism: bad.append('VP5-DIFF mismatches=%d' % mism)
    return bad

print('AArch64 SIMD/FP 前置组第五片三方对拍: C / Rust / Python')
check(os.path.isfile(RS), 'Rust 混合 CLI 已构建')
check(len(IA) == 7 and len(P3) == 5, '官方 intacross_ops 7 项 / pair3_ops 5 项完整解析')
if F: sys.exit(1)

cases = samples()
with tempfile.TemporaryDirectory() as td:
    cf = os.path.join(td, 'cases.txt'); write_cases(cf, cases)
    r = run([RS, '--arm64-rs-vprefix5-selftest', cf])
    bad = verify(cases, r.stdout)
    check(r.returncode == 0 and not bad,
          '宿主: %d 个 VP5-CASE 由独立 Python 表/决策/编码模型逐行复算一致' % len(cases))
    if bad: print('   前 5 处:', bad[:5])
    stat = {}
    for ln in r.stdout.split('\n'):
        if ln.startswith('VP5-CASE '): stat[ln.split()[2]] = stat.get(ln.split()[2],0)+1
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
    check('uk_rs_asm_vprefix5' in nm.stdout,
          '混合 CLI 链接了 Rust 第五片符号 uk_rs_asm_vprefix5')
    check(decide('addv','b0, v1.8b')[1] != decide('smaxv','b0, v1.8b')[1],
          'Python 裁判对助记符篡改有辨别力 (防恒真短路)')

    if os.path.isfile(ARM) and os.access(QEMU, os.X_OK):
        qc = os.path.join(td, 'qcases.txt'); write_cases(qc, cases)
        q = run([QEMU, ARM, '--arm64-rs-vprefix5-selftest', qc])
        bad2 = verify(cases, q.stdout)
        check(q.returncode == 0 and not bad2,
              'QEMU AArch64: %d 个 VP5-CASE 三方一致' % len(cases))
        if bad2: print('   ', bad2[:5])
        st = run([QEMU, ARM, '--selftest'])
        check(st.returncode == 0 and 'SELFTEST OK' in st.stdout,
              'QEMU AArch64 混合 CLI --selftest 全过')
    else:
        print('SKIP AArch64 混合 CLI / QEMU 缺失')

print('---- 累计 %d 个 SIMD 前置组第五片样本, %d 处分歧 ----' % (len(cases), len(F)))
sys.exit(1 if F else 0)
