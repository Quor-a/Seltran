#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fp_rounding_model.py — IEEE-754 正确舍入参考模型与校准用例生成器。

用途: 为解释器的 FSQRT / FPMulAdd 提供**不依赖 libm、不依赖硬件**的独立 oracle,
等价于清单里"用硬件结果校准正确舍入"的严格版本 (精确有理数 + 整数 isqrt)。

依据: IEEE 754-2019 §4 (roundTiesToEven)、§5.4.1 sqrt 正确舍入、§5.4 fma 单次舍入;
Arm DDI 0602 "FSQRT"/"FMADD"/"FPMulAdd" Operation 伪代码与 FPCR 默认 RN 模式;
C99 §7.12.12/7.12.13 (sqrt/fma 正确舍入, 解释器据此实现)。

模型:
  decode(bits, fmt) -> 精确 Fraction (H/S/D 三种 binary 格式)
  rn(q, fmt)        -> roundTiesToEven 位模式 (含 subnormal / overflow / 进位)
  specials(fmt)     -> Arm FPDefaultNaN (0x7E00/0x7FC00000/0x7FF8000000000000) 与 ±Inf
  sqrt_ref(bits)    -> isqrt 高精度整数缩放 + 舍入稳健性检查 (K 自动加倍)
  fma_ref(a,n,m)    -> Fraction 精确 a + n*m 后单次舍入 (FMADD/FMSUB/FNMADD/FNMSUB)
  legacy_sqrt/legacy_fma -> 复现旧教学近似, 用来挑出"近似会错"的校准用例

输出 (固定种子, 可复现):
  tests/arm64_fp_rounding_golden.txt   每行: op fmt neg sub a n m expected
  运行末尾打印自校验摘要 (含精确模型 vs 旧近似差异数)
用法: python3 tools/fp_rounding_model.py [--check <golden.txt>]
"""
import sys, random, math
from fractions import Fraction

FMT = {'H': (5, 10, 15), 'S': (8, 23, 127), 'D': (11, 52, 1023)}  # (expbits, mantbits, bias)
def p2(k):
    return Fraction(1 << k, 1) if k >= 0 else Fraction(1, 1 << (-k))
def nb(fmt):
    eb, mb, _ = FMT[fmt]; return 1 + eb + mb
def specials(fmt):
    eb, mb, _ = FMT[fmt]
    return {'nan': (((1 << eb) - 1) << mb) | (1 << (mb - 1)),  # Arm FPDefaultNaN (正 quiet NaN)
            'pinf': ((1 << eb) - 1) << mb,
            'ninf': (1 << (eb + mb)) | (((1 << eb) - 1) << mb)}

def decode(bits, fmt):
    """-> (kind, sign, Fraction) ; kind in finite/inf/nan ; 有限时 q 带符号"""
    eb, mb, bias = FMT[fmt]
    s = (bits >> (eb + mb)) & 1; e = (bits >> mb) & ((1 << eb) - 1); m = bits & ((1 << mb) - 1)
    sign = -1 if s else 1
    if e == (1 << eb) - 1:
        return ('nan' if m else 'inf'), sign, None
    if e == 0:
        q = Fraction(m, 1) * p2(1 - bias - mb)       # subnormal: m * 2^(emin-mb)
    else:
        q = Fraction((1 << mb) | m, 1) * p2(e - bias - mb)
    return 'finite', sign, q * sign

def rn(q, fmt):
    """精确有理数 q -> roundTiesToEven 位模式 (含 ±0 / subnormal / overflow->Inf)"""
    eb, mb, bias = FMT[fmt]; emin = 1 - bias; emax = bias
    sign = -1 if q < 0 else 1
    a = abs(q)
    sb = (1 << (eb + mb)) if sign < 0 else 0
    if a == 0: return sb
    e = 0
    while a >= p2(e + 1): e += 1
    while a < p2(e): e -= 1
    ulpe = max(e - mb, emin - mb)
    scaled = a / p2(ulpe)
    fl = scaled.numerator // scaled.denominator
    rem = scaled - fl
    if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and (fl & 1)): fl += 1
    if fl == 0: return sb
    if ulpe == emin - mb and fl < (1 << mb):
        return sb | fl                                   # subnormal
    if fl >= (1 << (mb + 1)):
        fl >>= 1; ulpe += 1
    E = ulpe + mb                                        # unbiased exponent
    if E > emax: return sb | (((1 << eb) - 1) << mb)    # Inf
    return sb | ((E + bias) << mb) | (fl - (1 << mb))

def sqrt_ref(bits, fmt):
    """IEEE-754 正确舍入 sqrt: 整数 isqrt 缩放 + 舍入稳健性检查, 不用 libm"""
    k, sign, q = decode(bits, fmt); sp = specials(fmt)
    if k == 'nan': return sp['nan']
    if k == 'inf': return sp['pinf'] if sign > 0 else sp['nan']
    if q == 0: return (1 << (nb(fmt) - 1)) if sign < 0 else 0   # ±0
    if q < 0: return sp['nan']
    a = q; K = 256
    while True:
        # t = floor(sqrt(a) * 2^K), 故 sqrt(a) ∈ [t/2^K, (t+1)/2^K)
        num = a.numerator << (2 * K)
        t = math.isqrt(num // a.denominator)
        approx = Fraction(2 * t + 1, 2 << K)              # 区间中点 (t+0.5)/2^K
        err = p2(-(K + 1))                                  # |sqrt(a) - approx| <= err
        lo, hi = approx - err, approx + err
        r0, r1, r2 = rn(approx, fmt), rn(lo, fmt), rn(hi, fmt)
        if r0 == r1 == r2: return r0
        K *= 2
        if K > 4096: raise RuntimeError('sqrt 舍入中点无法判定')

def fma_ref(a, n, m, fmt, neg, sub):
    """FPMulAdd 单次舍入: FMADD(a+n*m), FMSUB(a-n*m), FNMADD(-a-n*m), FNMSUB(-a+n*m)"""
    sp = specials(fmt)
    ka, _, qa = decode(a, fmt); kn, _, qn = decode(n, fmt); km, _, qm = decode(m, fmt)
    if 'nan' in (ka, kn, km): return sp['nan']
    inf_a, inf_n, inf_m = ka == 'inf', kn == 'inf', km == 'inf'
    if (inf_n and qm == 0) or (inf_m and qn == 0) or \
       (inf_a and (inf_n or inf_m)): return sp['nan']
    if inf_a: return a                                    # a 是 Inf, 有限乘积不改变
    if inf_n or inf_m:                                   # 乘积是 Inf, 符号由 neg^sub 定
        sgn = (decode(n, fmt)[1] * decode(m, fmt)[1]) * (-1 if (neg ^ sub) else 1)
        return sp['pinf'] if sgn > 0 else sp['ninf']
    prod = qn * qm
    if neg ^ sub: prod = -prod
    if neg: qa = -qa
    return rn(qa + prod, fmt)

# ---- 旧教学近似 (用于挑出"近似会错"的校准用例) ----
def legacy_sqrt(bits, fmt):
    """旧实现: 位级初值 + 6 次牛顿迭代 (double), 32 位再 (float) 转换, half 再舍入"""
    import struct
    k, sign, q = decode(bits, fmt)
    if k == 'nan' or (k == 'inf' and sign < 0) or (k == 'finite' and q < 0):
        return specials(fmt)['nan']
    if k == 'inf': return specials(fmt)['pinf']
    if q == 0: return (1 << (nb(fmt) - 1)) if sign < 0 else 0
    d = float(q)
    u = struct.unpack('<Q', struct.pack('<d', d))[0]
    x = (u >> 1) + 0x1FF8000000000000
    r = struct.unpack('<d', struct.pack('<Q', x))[0]
    for _ in range(6): r = 0.5 * (r + d / r)
    if fmt == 'D': return rn(Fraction(r), 'D')
    if fmt == 'S': return rn(Fraction(struct.unpack('<f', struct.pack('<f', r))[0]), 'S')
    # half: double -> half 用 rn(Fraction(r),'H')
    return rn(Fraction(r), 'H')
def legacy_fma(a, n, m, fmt, neg, sub):
    """旧实现: 操作数转 double, a + n*m 在 double 中算 (两次舍入), 再转目标精度"""
    ka, _, qa = decode(a, fmt); kn, _, qn = decode(n, fmt); km, _, qm = decode(m, fmt)
    if 'nan' in (ka, kn, km) or 'inf' in (ka, kn, km): return specials(fmt)['nan']
    # 旧实现: 操作数转 double, n*m 先 double 舍入 (第二步), 再加 a 再 double 舍入 (第三步),
    # 最后转目标精度 (H/S 还要一次), 共 2~3 次舍入 -> 与 FPMulAdd 单次舍入有别。
    pd = rn(qn * qm, 'D')
    kp, _, qp = decode(pd, 'D')
    if kp != 'finite': return specials(fmt)['nan']
    if neg ^ sub: qp = -qp
    if neg: qa = -qa
    d = rn(qa + qp, 'D')
    kd, _, qd = decode(d, 'D')
    if kd == 'inf': return specials(fmt)['pinf'] if d == specials('D')['pinf'] else specials(fmt)['ninf']
    if kd == 'nan': return specials(fmt)['nan']
    return rn(qd, fmt)      # 再舍入到目标精度

# ---- 用例集 ----
def randbits(fmt, rng, lo_exp=None):
    eb, mb, bias = FMT[fmt]
    e = rng.randrange(0, (1 << eb) - 1) if lo_exp is None else lo_exp
    return (rng.randrange(2) << (eb + mb)) | (e << mb) | rng.randrange(1 << mb)
def cases():
    rng = random.Random(0xA64F500D)
    C = []
    def add(op, fmt, neg, sub, a, n, m):
        exp = sqrt_ref(a, fmt) if op == 'sqrt' else fma_ref(a, n, m, fmt, neg, sub)
        C.append((op, fmt, neg, sub, a, n, m, exp))
    # FSQRT 定向: 完全平方/次正规/舍入中点/最小最大正规/符号
    sq_dir = {'H': [0, 0x3C00, 0x4000, 0x4400, 0x0001, 0x03FF, 0x0400, 0x7BFF, 0x3555, 0x6A00],
              'S': [0, 0x3F800000, 0x40000000, 0x40800000, 0x00000001, 0x007FFFFF,
                    0x00800000, 0x7F7FFFFF, 0x3F7FFFFF, 0x40490FDB],
              'D': [0, 0x3FF0000000000000, 0x4000000000000000, 0x4008000000000000,
                    1, 0x000FFFFFFFFFFFFF, 0x0010000000000000, 0x7FEFFFFFFFFFFFFF,
                    0x3FEFFFFFFFFFFFFF, 0x400921FB54442D18]}
    for fmt in 'HSD':
        for a in sq_dir[fmt]: add('sqrt', fmt, 0, 0, a, 0, 0)
        for _ in range(24): add('sqrt', fmt, 0, 0, randbits(fmt, rng), 0, 0)
    # FMA 定向: 四种变体 × 三格式, 含相消/舍入中点/大指数差
    for fmt in 'HSD':
        eb, mb, bias = FMT[fmt]
        one = bias << mb
        two = (bias + 1) << mb
        half = (bias - 1) << mb
        tiny = 1
        vals = [one, two, half, tiny, (bias + 3) << mb, ((1 << mb) - 1)]
        for neg in (0, 1):
            for sub in (0, 1):
                for i in range(9):
                    a, n, m = rng.choice(vals), rng.choice(vals), rng.choice(vals)
                    add('fma', fmt, neg, sub, a, n, m)
        for _ in range(16):
            add('fma', fmt, rng.randrange(2), rng.randrange(2),
                randbits(fmt, rng), randbits(fmt, rng), randbits(fmt, rng))
    # 双舍入敏感: 随机大样本里挑出旧 double 中间近似与正确结果不同的 case
    # (double FPMulAdd 的乘积先舍入到 53 位再加, 与单次舍入最容易分歧)
    for fmt in 'DHS':
        found = 0
        for _ in range(60000):
            a, n, m = randbits(fmt, rng), randbits(fmt, rng), randbits(fmt, rng)
            neg, sub = rng.randrange(2), rng.randrange(2)
            exp = fma_ref(a, n, m, fmt, neg, sub)
            if legacy_fma(a, n, m, fmt, neg, sub) != exp:
                add('fma', fmt, neg, sub, a, n, m); found += 1
                if found >= 8: break
    # sqrt 旧牛顿近似偏差 case
    for fmt in 'HSD':
        found = 0
        for _ in range(4000):
            a = randbits(fmt, rng)
            if legacy_sqrt(a, fmt) != sqrt_ref(a, fmt):
                add('sqrt', fmt, 0, 0, a, 0, 0); found += 1
                if found >= 4: break
    return C

def line(c):
    op, fmt, neg, sub, a, n, m, exp = c
    return '%s %s %d %d 0x%X 0x%X 0x%X 0x%X' % (op, fmt, neg, sub, a, n, m, exp)
def parse(line_s):
    t = line_s.split()
    return (t[0], t[1], int(t[2]), int(t[3]), int(t[4], 16), int(t[5], 16),
            int(t[6], 16), int(t[7], 16))

def main():
    C = cases()
    if '--check' in sys.argv:
        path = sys.argv[sys.argv.index('--check') + 1]
        got = [parse(l) for l in open(path).read().split('\n') if l.strip() and not l.startswith('#')]
        assert got == C, 'golden 与精确模型不一致 (%d vs %d)' % (len(got), len(C))
        for c in C:
            op, fmt, neg, sub, a, n, m, exp = c
            ref = sqrt_ref(a, fmt) if op == 'sqrt' else fma_ref(a, n, m, fmt, neg, sub)
            assert ref == exp, (c, ref)
        print('精确模型复核 %d 条校准用例全部一致' % len(C))
        return
    path = 'tests/arm64_fp_rounding_golden.txt'
    with open(path, 'w') as f:
        f.write('# FSQRT/FPMulAdd IEEE-754 正确舍入校准向量 (tools/fp_rounding_model.py 生成)\n')
        f.write('# op fmt neg sub a n m expected   (全部为位模式, 十六进制)\n')
        for c in C: f.write(line(c) + '\n')
    nf = sum(1 for c in C if c[0] == 'fma'); ns = len(C) - nf
    badf = sum(1 for c in C if c[0] == 'fma' and legacy_fma(c[4], c[5], c[6], c[1], c[2], c[3]) != c[7])
    bads = sum(1 for c in C if c[0] == 'sqrt' and legacy_sqrt(c[4], c[1]) != c[7])
    print('生成 %s: %d 条 (FSQRT %d / FPMulAdd %d)' % (path, len(C), ns, nf))
    print('旧教学近似在这些用例上会算错: FPMulAdd %d 条, FSQRT %d 条' % (badf, bads))

if __name__ == '__main__': main()
