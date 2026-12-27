#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_fp_rounding_asm.py — 从正确舍入校准向量生成端到端 A64 断言程序。
用法:
  python3 tools/gen_fp_rounding_asm.py [--out examples/arm64_fp_rounding.s]
        [--vectors tests/arm64_fp_rounding_golden.txt] [--one <case-index>]
  --one 供 tools/a64_semantic_diff.py 生成单条指令差分程序 (写到 stdout)。
每条用例: mov 位模式到 GPR -> FMOV 按位装入标量 FP 寄存器 ->
FSQRT/FMADD/FMSUB/FNMADD/FNMSUB -> FMOV 按位读回 -> cmp 期望位模式 -> b.ne .Lfail。
"""
import sys, importlib.util
spec = importlib.util.spec_from_file_location('m', 'tools/fp_rounding_model.py')
M = importlib.util.module_from_spec(spec); spec.loader.exec_module(M)

def emit(c, with_tail=False):
    op, fmt, neg, sub, a, n, m, exp = c
    X = 'x' if fmt == 'D' else 'w'
    gpr = 'x' if fmt == 'D' else 'w'
    pre = {'H': 'h', 'S': 's', 'D': 'd'}[fmt]
    L = []
    if op == 'sqrt':
        L.append('    mov %s3, #%d' % (gpr, a))
        L.append('    fmov %s0, %s3' % (pre, gpr))
        L.append('    fsqrt %s4, %s0' % (pre, pre))
    else:
        for reg, val in ((3, a), (4, n), (5, m)):
            L.append('    mov %s%d, #%d' % (gpr, reg, val))
        for i in range(3):
            L.append('    fmov %s%d, %s%d' % (pre, i, gpr, 3 + i))
        mn = {(0,0):'fmadd', (0,1):'fmsub', (1,0):'fnmadd', (1,1):'fnmsub'}[(neg, sub)]
        # 官方语法: FMADD Rd, Rn, Rm, Ra (Ra 为加数, 位于第 4 操作数)
        # 上面把 a 装入 reg0, n 装入 reg1, m 装入 reg2 -> Rn=reg1, Rm=reg2, Ra=reg0
        L.append('    %s %s6, %s1, %s2, %s0' % (mn, pre, pre, pre, pre))
        # 读回: 结果在 v6 的标量部分, 用 fmov w/x, h6/s6/d6
        L.append('    fmov %s6, %s6' % (gpr, pre))
    if op == 'sqrt':
        L.append('    fmov %s6, %s4' % (gpr, pre))
    L.append('    mov %s10, #%d' % (gpr, exp))
    L.append('    cmp %s6, %s10' % (gpr, gpr))
    L.append('    b.ne .Lfail')
    return '\n'.join(L) + '\n'

def main():
    vs = 'tests/arm64_fp_rounding_golden.txt'
    out = 'examples/arm64_fp_rounding.s'
    if '--vectors' in sys.argv: vs = sys.argv[sys.argv.index('--vectors') + 1]
    if '--out' in sys.argv: out = sys.argv[sys.argv.index('--out') + 1]
    C = [M.parse(l) for l in open(vs).read().split('\n') if l.strip() and not l.startswith('#')]
    if '--one' in sys.argv:
        i = int(sys.argv[sys.argv.index('--one') + 1])
        sys.stdout.write('; case %d: %s\n.str ok_s "fp=OK\\n"\n.str fail_s "fp=FAIL\\n"\n_start:\n' % (i, M.line(C[i])))
        sys.stdout.write(emit(C[i]))
        sys.stdout.write('''    adr x1, ok_s
    mov x0, #1
    mov x2, #6
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #7
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
''')
        return
    H = '''; arm64_fp_rounding.s — FSQRT / FPMulAdd IEEE-754 正确舍入校准 (端到端)
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp_rounding.s
;
; 期望值由 tools/fp_rounding_model.py 的**精确有理数 + 整数 isqrt 模型**生成
; (不依赖 libm / 硬件), 依据 IEEE 754-2019 roundTiesToEven 与 Arm DDI 0602
; FSQRT/FPMulAdd 的 Operation 伪代码; 用例含完全平方、次正规、舍入中点、
; 双舍入敏感 (旧 double 中间计算会错) 与牛顿迭代偏差 (旧 sqrt 会错) case。
; 解释器改用 C99 sqrt/sqrtf/fma/fmaf 单次舍入后应全部通过, 打印 fp=OK。
.str ok_s "fp=OK\\n"
.str fail_s "fp=FAIL\\n"
_start:
'''
    body = ''.join('    ; [%d] %s\n' % (i, M.line(c)) + emit(c) for i, c in enumerate(C))
    tail = '''
    adr x1, ok_s
    mov x0, #1
    mov x2, #6
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #7
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
'''
    open(out, 'w').write(H + body + tail)
    print('生成 %s: %d 条校准用例, %d 行' % (out, len(C), len((H + body + tail).split('\n'))))

if __name__ == '__main__': main()
