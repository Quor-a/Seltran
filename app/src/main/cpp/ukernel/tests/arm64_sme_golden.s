; arm64_sme_golden.s — FEAT_SME ZA 教学子集黄金编码夹具
; 每行编码由 NDK clang 14 (LLVM 14) -march=armv9-a+sme 汇编器产出,
; 并与 LLVM MC SME 测试 CHECK-ENCODING 原文锚点核对 (如 [0x25,0x0c,0x02,0xc0]
; -> 0xC0020C25)。官方位图/存储映射见 Arm DDI 0602 / DDI 0487 B1.4.10-11。
; 期望 word 列表见 tests/run_tests.sh 的 SME 段。
smstart sm
smstart za
smstop sm
smstop za
zero {za}
zero {za0.h}
zero {za1.h}
zero {za0.s}
zero {za3.s}
zero {za0.d}
zero {za7.d}
mova z0.b, p0/m, za0h.b[w12, #0]
mova z5.b, p3/m, za0h.b[w12, #1]
mova z31.b, p7/m, za0h.b[w15, #15]
mova z0.b, p1/m, za0v.b[w13, #2]
mova za0h.b[w12, #0], p0/m, z0.b
mova za0h.b[w12, #1], p3/m, z5.b
mova za0v.b[w13, #2], p1/m, z0.b
mova z0.h, p2/m, za0h.h[w14, #3]
mova z0.s, p2/m, za0h.s[w14, #3]
fmopa za0.s, p0/m, p1/m, z0.s, z1.s
fmopa za1.s, p2/m, p3/m, z4.s, z5.s
smopa za0.s, p0/m, p1/m, z0.b, z1.b
umopa za0.s, p0/m, p1/m, z0.b, z1.b
ld1b {za0h.b[w12, 0]}, p0/z, [x0]
st1b {za0h.b[w12, 0]}, p0, [x0]
ld1b {za0v.b[w13, 7]}, p3/z, [x1, x2]
st1b {za0h.b[w15, 15]}, p7, [x20]
