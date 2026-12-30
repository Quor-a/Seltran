; arm64_two_reg_misc.s — AdvSIMD two-register misc 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_two_reg_misc.s
;
; 编码按 Arm DDI 0602 各位图、Arm DDI 0487 C3.8.13 类表、
; LLVM MC neon-simd-misc.s 的 260 个原文锚点。
; 用 INS 构造 128 位向量, 用 UMOV 断言 254 个查表项的执行结果:
; XTN/SQXTN/UQXTN/SQXTUN 截断与饱和窄化、FCVTN/FCVTXN/FCVTL 精度转换、
; SCVTF/UCVTF 与 FCVT{NS,PS,MS,AS,ZS} 向量转换、FRINT* 舍入、
; FABS/FNEG/FSQRT/FRECPE/FRSQRTE 估计、ABS/NEG/CLS/CLZ/CNT/RBIT/MVN 位操作、
; REV16/32/64、SADDLP/UADDLP 与 SADALP/UADALP、SUQADD/USQADD 饱和累加。
; 教学近似: FP 用 half/float/double 中间计算, 舍入与倒数/平方根估计为初等近似。
; 任一断言失败打印 misc2=FAIL 并 exit(1); 全过打印 misc2=OK。

.str ok_s   "misc2=OK\n"
.str fail_s "misc2=FAIL\n"

_start:
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev64 v0.16b, v1.16b (Q=1)
    rev64 v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #72760731789955362
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3694171492931115434
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #34
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #51
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev64 v0.8h, v1.8h (Q=1)
    rev64 v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #144537950028505617
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4914384135939140249
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #8721
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #17459
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev64 v0.4s, v1.4s (Q=1)
    rev64 v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #9259121562786852867
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7373874953585264759
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #571600899
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1716864051
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev64 v0.8b, v1.8b (Q=0)
    rev64 v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #72760731789955362
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #34
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev64 v0.4h, v1.4h (Q=0)
    rev64 v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #144537950028505617
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #8721
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #513
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev64 v0.2s, v1.2s (Q=0)
    rev64 v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #9259121562786852867
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #571600899
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2155807233
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev32 v0.16b, v1.16b (Q=1)
    rev32 v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #283745614267842432
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #8613303243629679974
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #119
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev32 v0.8h, v1.8h (Q=1)
    rev32 v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #17294704450476277887
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9833515886637704789
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #32895
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #34935
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev32 v0.8b, v1.8b (Q=0)
    rev32 v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #283745614267842432
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev32 v0.4h, v1.4h (Q=0)
    rev32 v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #17294704450476277887
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #32895
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #61443
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev16 v0.16b, v1.16b (Q=1)
    rev16 v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #1234553579319066882
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #11072794061275804484
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #153
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [REV] rev16 v0.8b, v1.8b (Q=0)
    rev16 v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #1234553579319066882
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #17
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] saddlp v0.8h, v1.16b (Q=1)
    saddlp v0.8h, v1.16b
    umov x5, v0.d[0]
    mov x10, #14636647249281027
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18393826773805236343
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #65347
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] saddlp v0.4h, v1.8b (Q=0)
    saddlp v0.4h, v1.8b
    umov x5, v0.d[0]
    mov x10, #14636647249281027
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #51
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] saddlp v0.4s, v1.8h (Q=1)
    saddlp v0.4s, v1.8h
    umov x5, v0.d[0]
    mov x10, #19881403581056
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446518742545377928
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294935168
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #4294914832
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] saddlp v0.2s, v1.4h (Q=0)
    saddlp v0.2s, v1.4h
    umov x5, v0.d[0]
    mov x10, #19881403581056
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294935168
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4628
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] saddlp v0.2d, v1.4s (Q=1)
    saddlp v0.2d, v1.4s
    umov x5, v0.d[0]
    mov x10, #18446744072141992452
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #284085418
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446744072141992452
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #284085418
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] saddlp v0.1d, v1.2s (Q=0)
    saddlp v0.1d, v1.2s
    umov x5, v0.d[0]
    mov x10, #18446744072141992452
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446744072141992452
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uaddlp v0.8h, v1.16b (Q=1)
    uaddlp v0.8h, v1.16b
    umov x5, v0.d[0]
    mov x10, #14356267506008067
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #90917512706457719
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #323
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uaddlp v0.4h, v1.8b (Q=0)
    uaddlp v0.4h, v1.8b
    umov x5, v0.d[0]
    mov x10, #14356267506008067
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #51
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uaddlp v0.4s, v1.8h (Q=1)
    uaddlp v0.4s, v1.8h
    umov x5, v0.d[0]
    mov x10, #301352085389952
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #337618789247624
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #33408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #78608
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uaddlp v0.2s, v1.4h (Q=0)
    uaddlp v0.2s, v1.4h
    umov x5, v0.d[0]
    mov x10, #301352085389952
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #33408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #70164
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uaddlp v0.2d, v1.4s (Q=1)
    uaddlp v0.2d, v1.4s
    umov x5, v0.d[0]
    mov x10, #2727408132
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4579052714
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2727408132
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4579052714
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uaddlp v0.1d, v1.2s (Q=0)
    uaddlp v0.1d, v1.2s
    umov x5, v0.d[0]
    mov x10, #2727408132
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2727408132
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] sadalp v0.8h, v1.16b (Q=1)
    sadalp v0.8h, v1.16b
    umov x5, v0.d[0]
    mov x10, #1099457760548753170
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1031903817690124166
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3858
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #3666
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] sadalp v0.4h, v1.8b (Q=0)
    sadalp v0.4h, v1.8b
    umov x5, v0.d[0]
    mov x10, #1099457760548753170
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3858
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #3906
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] sadalp v0.4s, v1.8h (Q=1)
    sadalp v0.4s, v1.8h
    umov x5, v0.d[0]
    mov x10, #1085122469679763855
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1084877261406976407
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252613007
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #252592671
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] sadalp v0.2s, v1.4h (Q=0)
    sadalp v0.2s, v1.4h
    umov x5, v0.d[0]
    mov x10, #1085122469679763855
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252613007
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #252649763
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] sadalp v0.2d, v1.4s (Q=1)
    sadalp v0.2d, v1.4s
    umov x5, v0.d[0]
    mov x10, #1085102591003590931
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085102592855235513
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1085102591003590931
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085102592855235513
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] sadalp v0.1d, v1.2s (Q=0)
    sadalp v0.1d, v1.2s
    umov x5, v0.d[0]
    mov x10, #1085102591003590931
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1085102591003590931
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uadalp v0.8h, v1.16b (Q=1)
    uadalp v0.8h, v1.16b
    umov x5, v0.d[0]
    mov x10, #1099458860077158162
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1176020105277607814
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3858
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #4178
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uadalp v0.4h, v1.8b (Q=0)
    uadalp v0.4h, v1.8b
    umov x5, v0.d[0]
    mov x10, #1099458860077158162
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3858
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #3906
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uadalp v0.4s, v1.8h (Q=1)
    uadalp v0.4s, v1.8h
    umov x5, v0.d[0]
    mov x10, #1085403944656540047
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085440211360397719
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252678543
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #252723743
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uadalp v0.2s, v1.4h (Q=0)
    uadalp v0.2s, v1.4h
    umov x5, v0.d[0]
    mov x10, #1085403944656540047
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252678543
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #252715299
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uadalp v0.2d, v1.4s (Q=1)
    uadalp v0.2d, v1.4s
    umov x5, v0.d[0]
    mov x10, #1085102595298558227
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085102597150202809
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1085102595298558227
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085102597150202809
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [PAIR] uadalp v0.1d, v1.2s (Q=0)
    uadalp v0.1d, v1.2s
    umov x5, v0.d[0]
    mov x10, #1085102595298558227
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1085102595298558227
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] suqadd v0.16b, v1.16b (Q=1)
    suqadd v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #3539969024538382608
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9187201950266184514
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] suqadd v0.8h, v1.8h (Q=1)
    suqadd v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #3539970042454020368
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9223231297040962370
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4368
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #32767
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] suqadd v0.4s, v1.4s (Q=1)
    suqadd v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #3540109762035187711
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9223372034529317698
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2147483647
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #2147483647
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] suqadd v0.2d, v1.2d (Q=1)
    suqadd v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #3540109762296156432
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9223372036854775807
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #3540109762296156432
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9223372036854775807
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] suqadd v0.8b, v1.8b (Q=0)
    suqadd v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #3539969024538382608
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #49
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] suqadd v0.4h, v1.4h (Q=0)
    suqadd v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #3539970042454020368
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4368
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #12576
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] suqadd v0.2s, v1.2s (Q=0)
    suqadd v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #3540109762035187711
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2147483647
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #824246034
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] usqadd v0.16b, v1.16b (Q=1)
    usqadd v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #3539829384431931664
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #577495126850
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] usqadd v0.8h, v1.8h (Q=1)
    usqadd v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #3539829307113214224
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1969509186
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4368
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] usqadd v0.4s, v1.4s (Q=1)
    usqadd v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #3540109759887704064
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1969509186
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] usqadd v0.2d, v1.2d (Q=1)
    usqadd v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #3540109762296156432
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #3540109762296156432
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] usqadd v0.8b, v1.8b (Q=0)
    usqadd v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #3539829384431931664
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #49
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] usqadd v0.4h, v1.4h (Q=0)
    usqadd v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #3539829307113214224
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4368
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #12576
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SATADD] usqadd v0.2s, v1.2s (Q=0)
    usqadd v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #3540109759887704064
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #824246034
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqabs v0.16b, v1.16b (Q=1)
    sqabs v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #2454760879103607297
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6226077464076305459
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #86
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqabs v0.8h, v1.8h (Q=1)
    sqabs v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #2454760853333934593
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6154018847836161075
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #513
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #21863
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqabs v0.4s, v1.4s (Q=1)
    sqabs v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #2455007169708359167
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737372859450419
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2139160063
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1432778633
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqabs v0.2d, v1.2d (Q=1)
    sqabs v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #2455007169725006337
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722317
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007169725006337
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722317
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqabs v0.8b, v1.8b (Q=0)
    sqabs v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #2454760879103607297
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #34
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqabs v0.4h, v1.4h (Q=0)
    sqabs v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #2454760853333934593
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #513
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8721
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqabs v0.2s, v1.2s (Q=0)
    sqabs v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #2455007169708359167
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2139160063
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571600899
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqneg v0.16b, v1.16b (Q=1)
    sqneg v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #16064077076805844735
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6226077542263798989
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #86
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqneg v0.8h, v1.8h (Q=1)
    sqneg v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #15992018383256288767
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6154018848697465805
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65023
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #21863
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqneg v0.4s, v1.4s (Q=1)
    sqneg v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #15991736908279512575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737373720689613
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2139160063
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1432778633
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqneg v0.2d, v1.2d (Q=1)
    sqneg v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #15991736903984545279
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722317
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #15991736903984545279
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722317
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqneg v0.8b, v1.8b (Q=0)
    sqneg v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #16064077076805844735
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #222
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqneg v0.4h, v1.4h (Q=0)
    sqneg v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #15992018383256288767
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65023
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #56815
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] sqneg v0.2s, v1.2s (Q=0)
    sqneg v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #15991736908279512575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2139160063
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3723366397
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] abs v0.16b, v1.16b (Q=1)
    abs v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #2454760879120384513
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6226077464076305459
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #86
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] abs v0.8h, v1.8h (Q=1)
    abs v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #2454760853333934593
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6154018847836161075
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #513
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #21863
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] abs v0.4s, v1.4s (Q=1)
    abs v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #2455007169708359167
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737372859450419
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2139160063
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1432778633
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] abs v0.2d, v1.2d (Q=1)
    abs v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #2455007169725006337
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722317
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007169725006337
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722317
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] abs v0.8b, v1.8b (Q=0)
    abs v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #2454760879120384513
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #34
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] abs v0.4h, v1.4h (Q=0)
    abs v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #2454760853333934593
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #513
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8721
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] abs v0.2s, v1.2s (Q=0)
    abs v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #2455007169708359167
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2139160063
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571600899
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] neg v0.16b, v1.16b (Q=1)
    neg v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #16064077076822621951
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6226077542263798989
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #86
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] neg v0.8h, v1.8h (Q=1)
    neg v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #15992018383256288767
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6154018848697465805
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65023
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #21863
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] neg v0.4s, v1.4s (Q=1)
    neg v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #15991736908279512575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737373720689613
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2139160063
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1432778633
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] neg v0.2d, v1.2d (Q=1)
    neg v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #15991736903984545279
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722317
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #15991736903984545279
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722317
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] neg v0.8b, v1.8b (Q=0)
    neg v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #16064077076822621951
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #222
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] neg v0.4h, v1.4h (Q=0)
    neg v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #15992018383256288767
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65023
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #56815
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] neg v0.2s, v1.2s (Q=0)
    neg v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #15991736908279512575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2139160063
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3723366397
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] cls v0.16b, v1.16b (Q=1)
    cls v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #72623864001070342
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] cls v0.8h, v1.8h (Q=1)
    cls v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #281487861612549
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #5
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] cls v0.4s, v1.4s (Q=1)
    cls v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #4294967296
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] cls v0.8b, v1.8b (Q=0)
    cls v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #72623864001070342
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] cls v0.4h, v1.4h (Q=0)
    cls v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #281487861612549
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #5
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] cls v0.2s, v1.2s (Q=0)
    cls v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #4294967296
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] clz v0.16b, v1.16b (Q=1)
    clz v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #144959638775858695
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4311810306
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #7
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] clz v0.8h, v1.8h (Q=1)
    clz v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #562949953421318
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #65537
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] clz v0.4s, v1.4s (Q=1)
    clz v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #8589934592
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] clz v0.8b, v1.8b (Q=0)
    clz v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #144959638775858695
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #7
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] clz v0.4h, v1.4h (Q=0)
    clz v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #562949953421318
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] clz v0.2s, v1.2s (Q=0)
    clz v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #8589934592
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] cnt v0.16b, v1.16b (Q=1)
    cnt v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #144682544682959105
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #289358500918985220
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] cnt v0.8b, v1.8b (Q=0)
    cnt v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #144682544682959105
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] mvn v0.16b, v1.16b (Q=1)
    mvn v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #15991736903984545278
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6153737369425722316
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #85
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] mvn v0.8b, v1.8b (Q=0)
    mvn v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #15991736903984545278
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #221
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] rbit v0.16b, v1.16b (Q=1)
    rbit v0.16b, v1.16b
    umov x5, v0.d[0]
    mov x10, #4938214308753326208
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6167980880282919628
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #85
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [BITS] rbit v0.8b, v1.8b (Q=0)
    rbit v0.8b, v1.8b
    umov x5, v0.d[0]
    mov x10, #4938214308753326208
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #68
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fabs v0.4h, v1.4h (Q=0)
    fabs v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #4035298384720969216
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15872
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #14336
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fabs v0.8h, v1.8h (Q=1)
    fabs v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #4035298384720969216
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323534808085971968
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15872
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fabs v0.4s, v1.4s (Q=1)
    fabs v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #4611686019496935424
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4539628425468444672
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1069547520
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1056964608
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fabs v0.2d, v1.2d (Q=1)
    fabs v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4609434218613702656
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4609434218613702656
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fabs v0.2s, v1.2s (Q=0)
    fabs v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #4611686019496935424
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1069547520
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fneg v0.4h, v1.4h (Q=0)
    fneg v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #13258811159064133120
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #48640
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #47104
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fneg v0.8h, v1.8h (Q=1)
    fneg v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #13258811159064133120
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13547047582429135872
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #48640
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #48128
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fneg v0.4s, v1.4s (Q=1)
    fneg v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #4611686021644419072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13763000464470704128
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #3217031168
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #3204448256
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fneg v0.2d, v1.2d (Q=1)
    fneg v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #13832806255468478464
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #13832806255468478464
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fneg v0.2s, v1.2s (Q=0)
    fneg v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #4611686021644419072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #3217031168
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [XTN] xtn2 v0.16b, v1.8h (Q=1)
    xtn2 v0.16b, v1.8h
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #11058401087848677121
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #15
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #153
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [XTN] xtn2 v0.8h, v1.4s (Q=1)
    xtn2 v0.8h, v1.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9833403301247517185
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3855
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #34935
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [XTN] xtn2 v0.4s, v1.2d (Q=1)
    xtn2 v0.4s, v1.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7373874952878883329
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252645135
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1716864051
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [XTN] xtn v0.8b, v1.8h (Q=0)
    xtn v0.8b, v1.8h
    umov x5, v0.d[0]
    mov x10, #11058401087848677121
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #153
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [XTN] xtn v0.4h, v1.4s (Q=0)
    xtn v0.4h, v1.4s
    umov x5, v0.d[0]
    mov x10, #9833403301247517185
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #513
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #34935
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [XTN] xtn v0.2s, v1.2d (Q=0)
    xtn v0.2s, v1.2d
    umov x5, v0.d[0]
    mov x10, #7373874952878883329
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155807233
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1716864051
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTUN] sqxtun2 v0.16b, v1.8h (Q=1)
    sqxtun2 v0.16b, v1.8h
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281474959933695
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #15
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTUN] sqxtun2 v0.8h, v1.4s (Q=1)
    sqxtun2 v0.8h, v1.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281474976645120
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3855
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTUN] sqxtun2 v0.4s, v1.2d (Q=1)
    sqxtun2 v0.4s, v1.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4294967295
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252645135
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTUN] sqxtun v0.8b, v1.8h (Q=0)
    sqxtun v0.8b, v1.8h
    umov x5, v0.d[0]
    mov x10, #281474959933695
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTUN] sqxtun v0.4h, v1.4s (Q=0)
    sqxtun v0.4h, v1.4s
    umov x5, v0.d[0]
    mov x10, #281474976645120
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTUN] sqxtun v0.2s, v1.2d (Q=0)
    sqxtun v0.2s, v1.2d
    umov x5, v0.d[0]
    mov x10, #4294967295
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTN] sqxtn2 v0.16b, v1.8h (Q=1)
    sqxtn2 v0.16b, v1.8h
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9259541019450441855
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #15
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTN] sqxtn2 v0.8h, v1.4s (Q=1)
    sqxtn2 v0.8h, v1.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9223512772195614720
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3855
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #32768
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTN] sqxtn2 v0.4s, v1.2d (Q=1)
    sqxtn2 v0.4s, v1.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9223372039002259455
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252645135
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #2147483648
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTN] sqxtn v0.8b, v1.8h (Q=0)
    sqxtn v0.8b, v1.8h
    umov x5, v0.d[0]
    mov x10, #9259541019450441855
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTN] sqxtn v0.4h, v1.4s (Q=0)
    sqxtn v0.4h, v1.4s
    umov x5, v0.d[0]
    mov x10, #9223512772195614720
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #32768
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #32768
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [SQXTN] sqxtn v0.2s, v1.2d (Q=0)
    sqxtn v0.2s, v1.2d
    umov x5, v0.d[0]
    mov x10, #9223372039002259455
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2147483647
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2147483648
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [UQXTN] uqxtn2 v0.16b, v1.8h (Q=1)
    uqxtn2 v0.16b, v1.8h
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #15
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [UQXTN] uqxtn2 v0.8h, v1.4s (Q=1)
    uqxtn2 v0.8h, v1.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3855
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [UQXTN] uqxtn2 v0.4s, v1.2d (Q=1)
    uqxtn2 v0.4s, v1.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252645135
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [UQXTN] uqxtn v0.8b, v1.8h (Q=0)
    uqxtn v0.8b, v1.8h
    umov x5, v0.d[0]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [UQXTN] uqxtn v0.4h, v1.4s (Q=0)
    uqxtn v0.4h, v1.4s
    umov x5, v0.d[0]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [UQXTN] uqxtn v0.2s, v1.2d (Q=0)
    uqxtn v0.2s, v1.2d
    umov x5, v0.d[0]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTN] fcvtn2 v0.8h, v1.4s (Q=1)
    fcvtn2 v0.8h, v1.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4035298386868452864
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3855
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #14336
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTN] fcvtn2 v0.4s, v1.2d (Q=1)
    fcvtn2 v0.4s, v1.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058056351711232
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252645135
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTN] fcvtn v0.4h, v1.4s (Q=0)
    fcvtn v0.4h, v1.4s
    umov x5, v0.d[0]
    mov x10, #4035298386868452864
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15872
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #14336
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTN] fcvtn v0.2s, v1.2d (Q=0)
    fcvtn v0.2s, v1.2d
    umov x5, v0.d[0]
    mov x10, #13835058056351711232
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1069547520
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTN] fcvtxn2 v0.4s, v1.2d (Q=1)
    fcvtxn2 v0.4s, v1.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058056351711232
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252645135
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTN] fcvtxn v0.2s, v1.2d (Q=0)
    fcvtxn v0.2s, v1.2d
    umov x5, v0.d[0]
    mov x10, #13835058056351711232
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1069547520
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTL] fcvtl v0.4s, v1.4h (Q=0)
    fcvtl v0.4s, v1.4h
    umov x5, v0.d[0]
    mov x10, #13835058056351711232
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4539628425468444672
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1069547520
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTL] fcvtl v0.2d, v1.2s (Q=0)
    fcvtl v0.2d, v1.2s
    umov x5, v0.d[0]
    mov x10, #4609434218613702656
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4609434218613702656
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTL] fcvtl2 v0.4s, v1.8h (Q=1)
    fcvtl2 v0.4s, v1.8h
    umov x5, v0.d[0]
    mov x10, #13781014860835848192
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4575657222498942976
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1082130432
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVTL] fcvtl2 v0.2d, v1.4s (Q=1)
    fcvtl2 v0.2d, v1.4s
    umov x5, v0.d[0]
    mov x10, #4614500768194494464
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4602678819172646912
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4614500768194494464
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4602678819172646912
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintn v0.4h, v1.4h (Q=0)
    frintn v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #72570988675072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintn v0.8h, v1.8h (Q=1)
    frintn v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #72570988675072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323534810267010048
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintn v0.4s, v1.4s (Q=1)
    frintn v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1077936128
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintn v0.2d, v1.2d (Q=1)
    frintn v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintn v0.2s, v1.2s (Q=0)
    frintn v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinta v0.4h, v1.4h (Q=0)
    frinta v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #4323528213264351232
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinta v0.8h, v1.8h (Q=1)
    frinta v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #4323528213264351232
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323534810267010048
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinta v0.4s, v1.4s (Q=1)
    frinta v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4575657222486360064
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinta v0.2d, v1.2d (Q=1)
    frinta v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinta v0.2s, v1.2s (Q=0)
    frinta v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintp v0.4h, v1.4h (Q=0)
    frintp v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #4323530412287606784
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintp v0.8h, v1.8h (Q=1)
    frintp v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #4323530412287606784
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323534809260377088
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintp v0.4s, v1.4s (Q=1)
    frintp v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4575657222490554368
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintp v0.2d, v1.2d (Q=1)
    frintp v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintp v0.2s, v1.2s (Q=0)
    frintp v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintm v0.4h, v1.4h (Q=0)
    frintm v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #72570988674048
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintm v0.8h, v1.8h (Q=1)
    frintm v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #72570988674048
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323534810267010048
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintm v0.4s, v1.4s (Q=1)
    frintm v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #13835058056347516928
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1077936128
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintm v0.2d, v1.2d (Q=1)
    frintm v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4607182418800017408
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4607182418800017408
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintm v0.2s, v1.2s (Q=0)
    frintm v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #13835058056347516928
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintx v0.4h, v1.4h (Q=0)
    frintx v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #72570988675072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintx v0.8h, v1.8h (Q=1)
    frintx v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #72570988675072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323534810267010048
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintx v0.4s, v1.4s (Q=1)
    frintx v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1077936128
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintx v0.2d, v1.2d (Q=1)
    frintx v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintx v0.2s, v1.2s (Q=0)
    frintx v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintz v0.4h, v1.4h (Q=0)
    frintz v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #72570988674048
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintz v0.8h, v1.8h (Q=1)
    frintz v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #72570988674048
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323534809260377088
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintz v0.4s, v1.4s (Q=1)
    frintz v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #13835058056347516928
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1077936128
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintz v0.2d, v1.2d (Q=1)
    frintz v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4607182418800017408
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4607182418800017408
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frintz v0.2s, v1.2s (Q=0)
    frintz v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #13835058056347516928
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinti v0.4h, v1.4h (Q=0)
    frinti v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #72570988675072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinti v0.8h, v1.8h (Q=1)
    frinti v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #72570988675072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323534810267010048
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinti v0.4s, v1.4s (Q=1)
    frinti v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1077936128
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinti v0.2d, v1.2d (Q=1)
    frinti v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13835058055282163712
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [RINT] frinti v0.2s, v1.2s (Q=0)
    frinti v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #13835058056355905536
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtns v0.4h, v1.4h (Q=0)
    fcvtns v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #17179738114
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtns v0.8h, v1.8h (Q=1)
    fcvtns v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #17179738114
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281513631350788
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtns v0.4s, v1.4s (Q=1)
    fcvtns v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #18446744065119617026
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtns v0.2d, v1.2d (Q=1)
    fcvtns v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtns v0.2s, v1.2s (Q=0)
    fcvtns v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #18446744065119617026
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtnu v0.4h, v1.4h (Q=0)
    fcvtnu v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #12884901890
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtnu v0.8h, v1.8h (Q=1)
    fcvtnu v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #12884901890
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281509336449028
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtnu v0.4s, v1.4s (Q=1)
    fcvtnu v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtnu v0.2d, v1.2d (Q=1)
    fcvtnu v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtnu v0.2s, v1.2s (Q=0)
    fcvtnu v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtps v0.4h, v1.4h (Q=0)
    fcvtps v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #281496451416066
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtps v0.8h, v1.8h (Q=1)
    fcvtps v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #281496451416066
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281509336449028
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtps v0.4s, v1.4s (Q=1)
    fcvtps v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #18446744065119617026
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4294967300
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtps v0.2d, v1.2d (Q=1)
    fcvtps v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtps v0.2s, v1.2s (Q=0)
    fcvtps v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #18446744065119617026
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtpu v0.4h, v1.4h (Q=0)
    fcvtpu v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #281492156579842
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtpu v0.8h, v1.8h (Q=1)
    fcvtpu v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #281492156579842
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281509336449028
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtpu v0.4s, v1.4s (Q=1)
    fcvtpu v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4294967300
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtpu v0.2d, v1.2d (Q=1)
    fcvtpu v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtpu v0.2s, v1.2s (Q=0)
    fcvtpu v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtms v0.4h, v1.4h (Q=0)
    fcvtms v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #17179738113
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtms v0.8h, v1.8h (Q=1)
    fcvtms v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #17179738113
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281513631350788
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtms v0.4s, v1.4s (Q=1)
    fcvtms v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #18446744065119617025
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtms v0.2d, v1.2d (Q=1)
    fcvtms v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtms v0.2s, v1.2s (Q=0)
    fcvtms v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #18446744065119617025
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtmu v0.4h, v1.4h (Q=0)
    fcvtmu v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #12884901889
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtmu v0.8h, v1.8h (Q=1)
    fcvtmu v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #12884901889
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281509336449028
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtmu v0.4s, v1.4s (Q=1)
    fcvtmu v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtmu v0.2d, v1.2d (Q=1)
    fcvtmu v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtmu v0.2s, v1.2s (Q=0)
    fcvtmu v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzs v0.4h, v1.4h (Q=0)
    fcvtzs v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #17179738113
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzs v0.8h, v1.8h (Q=1)
    fcvtzs v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #17179738113
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281509336449028
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzs v0.4s, v1.4s (Q=1)
    fcvtzs v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #18446744065119617025
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzs v0.2d, v1.2d (Q=1)
    fcvtzs v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzs v0.2s, v1.2s (Q=0)
    fcvtzs v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #18446744065119617025
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzu v0.4h, v1.4h (Q=0)
    fcvtzu v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #12884901889
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzu v0.8h, v1.8h (Q=1)
    fcvtzu v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #12884901889
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281509336449028
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzu v0.4s, v1.4s (Q=1)
    fcvtzu v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzu v0.2d, v1.2d (Q=1)
    fcvtzu v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtzu v0.2s, v1.2s (Q=0)
    fcvtzu v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtas v0.4h, v1.4h (Q=0)
    fcvtas v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #281492156448770
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtas v0.8h, v1.8h (Q=1)
    fcvtas v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #281492156448770
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281513631350788
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtas v0.4s, v1.4s (Q=1)
    fcvtas v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #18446744065119617026
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4294967299
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtas v0.2d, v1.2d (Q=1)
    fcvtas v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtas v0.2s, v1.2s (Q=0)
    fcvtas v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #18446744065119617026
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtau v0.4h, v1.4h (Q=0)
    fcvtau v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #281487861612546
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtau v0.8h, v1.8h (Q=1)
    fcvtau v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #281487861612546
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #281509336449028
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtau v0.4s, v1.4s (Q=1)
    fcvtau v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4294967299
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtau v0.2d, v1.2d (Q=1)
    fcvtau v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FCVT] fcvtau v0.2s, v1.2s (Q=0)
    fcvtau v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] urecpe v0.4s, v1.4s (Q=1)
    urecpe v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #12285819787761680383
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] urecpe v0.2s, v1.2s (Q=0)
    urecpe v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #12285819787761680383
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2860515328
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] ursqrte v0.4s, v1.4s (Q=1)
    ursqrte v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #10628495124889337855
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073701163008
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] ursqrte v0.2s, v1.2s (Q=0)
    ursqrte v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #10628495124889337855
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2474639360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] scvtf v0.4h, v1.4h (Q=0)
    scvtf v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #8089287361025302530
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #24578
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #28738
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] scvtf v0.8h, v1.8h (Q=1)
    scvtf v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #8089287361025302530
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #17678589488338924611
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #24578
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #62806
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] scvtf v0.4s, v1.4s (Q=1)
    scvtf v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #5622823028204175868
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #14891940446045252232
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #3472818684
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #3467300079
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] scvtf v0.2d, v1.2d (Q=1)
    scvtf v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4882193332320616321
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #14111283542074223279
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4882193332320616321
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #14111283542074223279
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] scvtf v0.2s, v1.2s (Q=0)
    scvtf v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #5622823028204175868
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #3472818684
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1309165504
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] ucvtf v0.4h, v1.4h (Q=0)
    ucvtf v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #8089163672410415106
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #24578
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #28738
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] ucvtf v0.8h, v1.8h (Q=1)
    ucvtf v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #8089163672410415106
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #8743026487049155651
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #24578
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #31061
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] ucvtf v0.4s, v1.4s (Q=1)
    ucvtf v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #5622823026056789762
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #5704540688734792328
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1325432578
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1328191880
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] ucvtf v0.2d, v1.2d (Q=1)
    ucvtf v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4882193332320616321
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4892408040376814249
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4882193332320616321
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4892408040376814249
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [TOFP] ucvtf v0.2s, v1.2s (Q=0)
    ucvtf v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #5622823026056789762
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1325432578
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1309165504
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frecpe v0.4h, v1.4h (Q=0)
    frecpe v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #4610618309824231764
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #14676
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #16380
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frecpe v0.8h, v1.8h (Q=1)
    frecpe v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #4610618309824231764
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4322382504923509756
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #14676
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15356
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frecpe v0.4s, v1.4s (Q=1)
    frecpe v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #13762859724815630336
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4611545281989541888
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1059749888
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1073709056
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frecpe v0.2d, v1.2d (Q=1)
    frecpe v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4604174154986422272
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13826033263841378304
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4604174154986422272
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #13826033263841378304
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frecpe v0.2s, v1.2s (Q=0)
    frecpe v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #13762859724815630336
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1059749888
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3204415488
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frsqrte v0.4h, v1.4h (Q=0)
    frsqrte v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #4441737188295588488
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #14984
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #15780
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frsqrte v0.8h, v1.8h (Q=1)
    frsqrte v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #4441737188295588488
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4322388722973685756
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #14984
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15356
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frsqrte v0.4s, v1.4s (Q=1)
    frsqrte v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #9205357639407566848
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4590434658743615488
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1062273024
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1068793856
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frsqrte v0.2d, v1.2d (Q=1)
    frsqrte v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4605528753311842304
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9221120237041090560
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4605528753311842304
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9221120237041090560
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] frsqrte v0.2s, v1.2s (Q=0)
    frsqrte v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #9205357639407566848
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1062273024
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2143289344
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fsqrt v0.4h, v1.4h (Q=0)
    fsqrt v0.4h, v1.4h
    umov x5, v0.d[0]
    mov x10, #4154640159524011238
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15590
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #14760
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4035298386868452864
    ins v1.d[0], x3
    mov x3, #4323534810233455616
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fsqrt v0.8h, v1.8h (Q=1)
    fsqrt v0.8h, v1.8h
    umov x5, v0.d[0]
    mov x10, #4154640159524011238
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4323527834199932928
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #15590
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fsqrt v0.4s, v1.4s (Q=1)
    fsqrt v0.4s, v1.4s
    umov x5, v0.d[0]
    mov x10, #9205357639412532337
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4554552040950776154
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1067238513
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1060439283
    cmp w5, w10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #4609434218613702656
    ins v1.d[0], x3
    mov x3, #13835058055282163712
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fsqrt v0.2d, v1.2d (Q=1)
    fsqrt v0.2d, v1.2d
    umov x5, v0.d[0]
    mov x10, #4608194579719069998
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9221120237041090560
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4608194579719069998
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9221120237041090560
    cmp x5, x10
    b.ne .Lfail
    movi v1.16b, #0
    mov x3, #13835058056351711232
    ins v1.d[0], x3
    mov x3, #4539628425468444672
    ins v1.d[1], x3
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ; [FUN1] fsqrt v0.2s, v1.2s (Q=0)
    fsqrt v0.2s, v1.2s
    umov x5, v0.d[0]
    mov x10, #9205357639412532337
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1067238513
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2143289344
    cmp w5, w10
    b.ne .Lfail

    adr x1, ok_s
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
    mov x2, #10
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
