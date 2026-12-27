#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""a64_qemu_calibration.py — 用 QEMU 独立实现扩大 FSQRT/FPMulAdd 校准覆盖面。

固定 270 条 golden 之外的**独立随机扩展样本** (固定种子, 可复现), 由
tools/fp_rounding_model.py 的精确有理数模型给出期望位模式, 再由
tools/a64_semantic_diff.py --vectors 做「精确模型 ↔ 解释器 ↔ QEMU」三方差分。

两组:
  --normal N   常规有限数随机 (排除全 1 指数 => 不含 Inf/NaN)
  --edge N     边界组: ±0 / 次正规 / 最大次正规 / ±Inf / quiet NaN 输入
               (用于探查 FPProcessNaN / FPCR.DN / DefaultNaN 的教学边界,
                分歧会被如实报告, 不计入"正确舍入"闭环)

用法:
  python3 tools/a64_qemu_calibration.py --out /tmp/extra.txt --normal 540 --edge 60
  python3 tools/a64_qemu_calibration.py --out ... --diff   # 生成后直接跑三方差分
"""
import sys, os, random, importlib.util, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location('m', os.path.join(ROOT, 'tools/fp_rounding_model.py'))
M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)

def special_vals(fmt):
    eb, mb, bias = M.FMT[fmt]; sp = M.specials(fmt)
    top = 1 << (eb + mb)
    return [0, top, 1, (1 << mb) - 1, (1 << mb), ((bias * 2) << mb) - 1,
            sp['pinf'], sp['ninf'], sp['nan'], sp['nan'] | 1]

def gen(n_normal, n_edge, seed=0x51A64D1F):
    rng = random.Random(seed)
    C = []
    for _ in range(n_normal):
        fmt = rng.choice('HSD'); op = rng.choice(['sqrt', 'fma'])
        neg, sub = rng.randrange(2), rng.randrange(2)
        a, n, m = M.randbits(fmt, rng), M.randbits(fmt, rng), M.randbits(fmt, rng)
        exp = M.sqrt_ref(a, fmt) if op == 'sqrt' else M.fma_ref(a, n, m, fmt, neg, sub)
        C.append((op, fmt, neg, sub, a, n, m, exp))
    for _ in range(n_edge):
        fmt = rng.choice('HSD'); op = rng.choice(['sqrt', 'fma'])
        neg, sub = rng.randrange(2), rng.randrange(2)
        v = special_vals(fmt)
        a = rng.choice(v)
        n, m = (rng.choice(v), rng.choice(v)) if op == 'fma' else (0, 0)
        exp = M.sqrt_ref(a, fmt) if op == 'sqrt' else M.fma_ref(a, n, m, fmt, neg, sub)
        C.append((op, fmt, neg, sub, a, n, m, exp))
    return C

def main():
    def a(k, d):
        return sys.argv[sys.argv.index(k) + 1] if k in sys.argv else d
    out = a('--out', '/tmp/a64_qemu_extra.txt')
    nn, ne = int(a('--normal', 540)), int(a('--edge', 60))
    C = gen(nn, ne)
    with open(out, 'w') as f:
        f.write('# QEMU 扩展校准向量 (tools/a64_qemu_calibration.py, 固定种子)\n')
        f.write('# op fmt neg sub a n m expected\n')
        for c in C: f.write(M.line(c) + '\n')
    print('生成 %s: %d 条 (常规 %d / 边界 %d)' % (out, len(C), nn, ne))
    if '--diff' in sys.argv:
        cmd = [sys.executable, os.path.join(ROOT, 'tools/a64_semantic_diff.py'),
               '--qemu', '--vectors', out]
        if '--require-qemu' in sys.argv: cmd.append('--require-qemu')
        print('运行: ' + ' '.join(cmd))
        return subprocess.run(cmd, cwd=ROOT).returncode
    return 0

if __name__ == '__main__': sys.exit(main())
