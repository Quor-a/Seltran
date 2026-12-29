#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_int_ops_asm.py — 生成 examples/arm64_int_ops.s 的断言段。

期望值由 Python 独立整数/CRC 模型计算 (CRC 用 zlib 标准向量校准), 不读
本项目解释器输出, 再由解释器与 QEMU 双向实跑核对。
用法: python3 tools/gen_int_ops_asm.py > examples/arm64_int_ops.s
"""
import zlib

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

def arm_crc32(acc, data, nbytes, poly=0xEDB88320):
    crc = acc & MASK32
    val = data & ((1 << (8 * nbytes)) - 1)
    for i in range(8 * nbytes):
        mix = (crc ^ ((val >> i) & 1)) & 1
        crc >>= 1
        if mix: crc ^= poly
    return crc

# 标准向量校准: CRC-32("123456789") = 0xCBF43926
V = int.from_bytes(b'123456789', 'little')
assert arm_crc32(0xFFFFFFFF, V, 9) ^ MASK32 == 0xCBF43926
assert zlib.crc32(b'123456789') == 0xCBF43926

def ror(x, r, w): return ((x >> r) | (x << (w - r))) & ((1 << w) - 1)

def umulh(a, b):
    a0, a1, b0, b1 = a & MASK32, a >> 32, b & MASK32, b >> 32
    p00, p01, p10, p11 = a0*b0, a0*b1, a1*b0, a1*b1
    mid = (p00 >> 32) + (p01 & MASK32) + (p10 & MASK32)
    return (p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32)) & MASK64

def smulh(a, b):
    h = umulh(a, b)
    if a >= 1 << 63: h -= b
    if b >= 1 << 63: h -= a
    return h & MASK64

def cls(v, w):
    sign = (v >> (w - 1)) & 1
    n = 0
    for i in range(w - 2, -1, -1):
        if ((v >> i) & 1) == sign: n += 1
        else: break
    return n

def revbytes(v, w, group):
    r = 0
    for i in range(w // 8):
        g, k = i // group, i % group
        r |= ((v >> (8 * i)) & 0xFF) << (8 * (g * group + group - 1 - k))
    return r

# (助记符行, 输入寄存器设置行列表, 期望值, 期望宽度)
cases = []
def C(insn, setup, exp, w=64): cases.append((insn, setup, exp & ((1<<w)-1), w))

C('ubfx x0, x1, #4, #8', ['movz x1, #0xdef0', 'movk x1, #0x9abc, lsl #16',
                          'movk x1, #0x5678, lsl #32', 'movk x1, #0x1234, lsl #48'], 0xEF)
C('ubfiz w0, w1, #4, #8', ['movz w1, #0xff'], 0xFF0, 32)
C('sbfx x0, x1, #60, #4', ['movz x1, #0', 'movk x1, #0xf000, lsl #48'], MASK64)
C('sbfiz w0, w1, #2, #6', ['movz w1, #0x3f'], 0xFFFFFFFC, 32)
C('bfi x0, x1, #4, #8', ['movz x0, #0x1234', 'movz x1, #0xab'], 0x1AB4)
C('bfxil w0, w1, #8, #12', ['movz w0, #0xffff', 'movz w1, #0xabcd', 'movk w1, #0x1234, lsl #16'],
  ((0xFFFF & ~(0xFFF << 8)) | (0x234 << 0)) & MASK32, 32)  # 见下方复核
C('bfc x0, #4, #8', ['movz x0, #0xffff'], 0xF00F)
C('uxtb w0, w1', ['movz w1, #0xab', 'movk w1, #0x12, lsl #16'], 0xAB, 32)
C('uxth w0, w1', ['movz w1, #0xabcd', 'movk w1, #0x1234, lsl #16'], 0xABCD, 32)
C('sxtb x0, w1', ['movz w1, #0x80'], 0xFFFFFFFFFFFFFF80)
C('sxth x0, w1', ['movz w1, #0x8000'], 0xFFFFFFFFFFFF8000)
C('sxtw x0, w1', ['movz w1, #0x0', 'movk w1, #0x8000, lsl #16'], 0xFFFFFFFF80000000)
C('extr x0, x1, x2, #8', ['movz x1, #0x1234', 'movz x2, #0xabcd'], 0x34000000000000AB)
C('smaddl x0, w1, w2, x3', ['movz w1, #0x2', 'movz w2, #0xffff', 'movk w2, #0xffff, lsl #16',
                             'movz x3, #7'], 7 + (-1)*2)
C('smsubl x0, w1, w2, x3', ['movz w1, #3', 'movz w2, #0xfffe', 'movk w2, #0xffff, lsl #16',
                             'movz x3, #100'], 100 - (-2)*3)
C('umaddl x0, w1, w2, x3', ['movz w1, #0xffff', 'movk w1, #0xffff, lsl #16',
                             'movz w2, #0xffff', 'movk w2, #0xffff, lsl #16', 'movz x3, #1'],
  MASK32*MASK32 + 1)
C('umsubl x0, w1, w2, x3', ['movz w1, #10', 'movz w2, #20', 'movz x3, #1000'], 800)
C('smull x0, w1, w2', ['movz w1, #0xfffe', 'movk w1, #0xffff, lsl #16', 'movz w2, #3'],
  (-2)*3 & MASK64)
C('umull x0, w1, w2', ['movz w1, #0xffff', 'movk w1, #0xffff, lsl #16', 'movz w2, #2'],
  (MASK32*2) & MASK64)
C('smulh x0, x1, x2', ['movz x1, #0', 'movk x1, #0x8000, lsl #48',
                        'movz x2, #2'], smulh(1<<63, 2))
C('umulh x0, x1, x2', ['movz x1, #0', 'movk x1, #0x8000, lsl #48',
                        'movz x2, #2'], umulh(1<<63, 2))
C('mneg w0, w1, w2', ['movz w1, #7', 'movz w2, #6'], (-42) & MASK32, 32)
C('lslv w0, w1, w2', ['movz w1, #0x1234', 'movz w2, #4'], 0x12340, 32)
C('lsrv x0, x1, x2', ['movz x1, #0x1234', 'movk x1, #0xabcd, lsl #16', 'movz x2, #8'], 0xABCD12)
C('asrv w0, w1, w2', ['movz w1, #0x0', 'movk w1, #0x8000, lsl #16', 'movz w2, #4'],
  0xF8000000, 32)
C('rorv x0, x1, x2', ['movz x1, #0x1234', 'movz x2, #4'], 0x4000000000000123)
C('clz x0, x1', ['movz x1, #1'], 63)
C('cls w0, w1', ['movz w1, #0x0fff', 'movk w1, #0x0000, lsl #16'], cls(0x0FFF, 32), 32)
C('rbit w0, w1', ['movz w1, #1'], 0x80000000, 32)
C('rev x0, x1', ['movz x1, #0x1234', 'movk x1, #0xabcd, lsl #16'], revbytes(0xABCD1234, 64, 8))
C('rev16 w0, w1', ['movz w1, #0x1234', 'movk w1, #0xabcd, lsl #16'], revbytes(0xABCD1234, 32, 2), 32)
C('rev32 x0, x1', ['movz x1, #0x1234', 'movk x1, #0xabcd, lsl #16',
                   'movk x1, #0x5678, lsl #32', 'movk x1, #0x9abc, lsl #48'],
  revbytes(0x9ABC5678ABCD1234, 64, 4))
C('crc32b w0, w1, w2', ['movz w1, #0xffff', 'movk w1, #0xffff, lsl #16', 'movz w2, #0x31'],
  arm_crc32(0xFFFFFFFF, 0x31, 1), 32)
C('crc32w w0, w1, w2', ['movz w1, #0xffff', 'movk w1, #0xffff, lsl #16',
                         'movz w2, #0x3231', 'movk w2, #0x3433, lsl #16'],
  arm_crc32(0xFFFFFFFF, int.from_bytes(b'1234','little'), 4), 32)
C('crc32cb w0, w1, w2', ['movz w1, #0xffff', 'movk w1, #0xffff, lsl #16', 'movz w2, #0x31'],
  arm_crc32(0xFFFFFFFF, 0x31, 1, 0x82F63B78), 32)
C('crc32cx w0, w1, x2', ['movz w1, #0xffff', 'movk w1, #0xffff, lsl #16',
                          'movz x2, #0x3231', 'movk x2, #0x3433, lsl #16',
                          'movk x2, #0x3635, lsl #32', 'movk x2, #0x3837, lsl #48'],
  arm_crc32(0xFFFFFFFF, int.from_bytes(b'12345678','little'), 8, 0x82F63B78), 32)

# bfxil 复核: w0=0xFFFF, w1=0x1234ABCD, 取 w1 的 [19:8] 插入 w0 的 [11:0]
_bfxil = ((0xFFFF & ~0xFFF) | ((0x1234ABCD >> 8) & 0xFFF)) & MASK32
cases[5] = (cases[5][0], cases[5][1], _bfxil, 32)

HDR = '''; arm64_int_ops.s — A64 整数位域 / 加宽乘 / 位计数 / CRC32 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_int_ops.s
;
; 由 tools/gen_int_ops_asm.py 生成: 期望值来自 Python 独立整数/CRC 模型
; (CRC 用 zlib 标准向量 CRC-32("123456789")=0xCBF43926 校准), 再由本项目
; 解释器与 QEMU 6.2 双向实跑核对。位图与 clang 14 官方编码见 upstream/A64-INT-OPS.md。
; 任一断言失败打印 intops=FAIL 并 exit(1); 全过打印 intops=OK。

.str ok_s   "intops=OK\\n"
.str fail_s "intops=FAIL\\n"

_start:
'''
TAIL = '''    adr x1, ok_s
    mov x0, #1
    mov x2, #9
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #11
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
'''

def load_expect(v, w):
    """movz/movk 序列把期望值装入 x10/w10"""
    parts = [(v >> (16*i)) & 0xFFFF for i in range(w//16)]
    r = 'x10' if w == 64 else 'w10'
    out = ['movz %s, #0x%x' % (r, parts[0])]
    for i in range(1, len(parts)):
        if parts[i]: out.append('movk %s, #0x%x, lsl #%d' % (r, parts[i], 16*i))
    return out

out = [HDR]
for insn, setup, exp, w in cases:
    out.append('    ; ' + insn + '  -> ' + ('0x%X' % exp))
    out += ['    ' + x for x in setup]
    out.append('    ' + insn)
    # 结果在 x0/w0 -> umov 不需要, 直接 mov x5/x5 由 cmp 比较
    # 用 mov 把结果搬到 x5 (本项目汇编器 mov 是 movz? 用 add x5, x0, #0)
    out.append('    add x5, x0, #0' if w == 64 else '    add w5, w0, #0')
    out += ['    ' + x for x in load_expect(exp, w)]
    out.append('    cmp %s, %s' % ('x5' if w == 64 else 'w5', 'x10' if w == 64 else 'w10'))
    out.append('    b.ne .Lfail')
    out.append('')
out.append(TAIL)
print('\n'.join(out))
