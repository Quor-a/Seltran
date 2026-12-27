; arm64_sve_golden.s — FEAT_SVE 固定 VL=128 教学子集黄金编码夹具
; 每行编码与 GNU as 2.38 -march=armv8.2-a+sve、LLVM MC 原文锚点逐条核对:
;   r323124 (ptrue.s)、r338211 (whilelt/le/lo/ls.s)、r322073 (add-sub-predicated.s)、
;   r331260 (st1b.s)、rL330423 (ld1b scalar+scalar)。
; 期望 word 列表见 tests/run_tests.sh 的 SVE 段。
ptrue p0.b, pow2
ptrue p0.s, pow2
ptrue p15.b
ptrue p7.s, vl5
ptrue p7.s, all
ptrue p7.b, mul3
ptrue p3.h, vl16
whilelt p15.b, xzr, x0
whilelt p15.b, x0, xzr
whilelt p15.b, wzr, w0
whilelt p15.s, w0, wzr
whilelt p15.d, x0, xzr
whilele p15.b, xzr, x0
whilele p15.s, w0, wzr
whilelo p15.b, xzr, x0
whilelo p15.d, x0, xzr
whilels p15.b, xzr, x0
whilels p15.h, wzr, w0
add z23.b, p3/m, z23.b, z13.b
add z0.h, p0/m, z0.h, z0.h
add z0.d, p0/m, z0.d, z0.d
add z21.s, p5/m, z21.s, z10.s
sub z31.d, p7/m, z31.d, z31.d
sub z23.h, p3/m, z23.h, z13.h
ld1b {z0.b}, p0/z, [x0]
ld1b {z21.s}, p5/z, [x10, #5, mul vl]
ld1b {z5.h}, p3/z, [x17, #-8, mul vl]
st1b {z21.d}, p5, [x10, #5, mul vl]
st1b {z0.h}, p0, [x1, #-8, mul vl]
st1b {z0.s}, p0, [x2]
