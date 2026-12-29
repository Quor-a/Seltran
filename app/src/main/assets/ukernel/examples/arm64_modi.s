; arm64_modi.s — AdvSIMD modified immediate 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_modi.s
;
; 编码按 Arm DDI 0602 "MOVI/MVNI/ORR/BIC/FMOV (vector, immediate)" 位图与
; Decode 的 cmode:op 分派表、Arm DDI 0487 J1.4.680 AdvSIMDExpandImm 伪代码、
; LLVM MC neon-mov.s 的 69 个原文锚点 (upstream/A64-SIMD-FP.md)。
; 统一位图 (w & 0x9F800400)==0x0F000400 且 immh=0000。
; 逐条用 UMOV 断言 V 寄存器 lane 值: MOVI 写 imm、MVNI 写 NOT(imm)、
; ORR 读 Vd OR imm、BIC 读 Vd AND NOT(imm)、FMOV 展开 float/half 位模式,
; 覆盖 lsl/msl/8B·16B/2D 位模式/Q=0 清高 64 位。
; 任一断言失败打印 modi=FAIL 并 exit(1); 全过打印 modi=OK。

.str ok_s   "modi=OK\n"
.str fail_s "modi=FAIL\n"

_start:
    movi v0.2s, #0x12, lsl #8
    umov w5, v0.s[0]
    mov w10, #4608
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4608
    cmp w5, w10
    b.ne .Lfail
    movi v0.4s, #0x12, lsl #16
    umov w5, v0.s[0]
    mov w10, #1179648
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1179648
    cmp w5, w10
    b.ne .Lfail
    movi v0.4s, #0x12
    umov w5, v0.s[0]
    mov w10, #18
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #18
    cmp w5, w10
    b.ne .Lfail
    movi v1.4h, #0x34, lsl #8
    umov w5, v1.h[0]
    mov w10, #13312
    cmp w5, w10
    b.ne .Lfail
    umov w5, v1.h[3]
    mov w10, #13312
    cmp w5, w10
    b.ne .Lfail
    movi v1.8h, #0x34
    umov w5, v1.h[0]
    mov w10, #52
    cmp w5, w10
    b.ne .Lfail
    umov w5, v1.h[7]
    mov w10, #52
    cmp w5, w10
    b.ne .Lfail
    movi v2.2s, #0x01, msl #8
    umov w5, v2.s[0]
    mov w10, #511
    cmp w5, w10
    b.ne .Lfail
    umov w5, v2.s[1]
    mov w10, #511
    cmp w5, w10
    b.ne .Lfail
    movi v2.4s, #0x01, msl #16
    umov w5, v2.s[0]
    mov w10, #131071
    cmp w5, w10
    b.ne .Lfail
    umov w5, v2.s[3]
    mov w10, #131071
    cmp w5, w10
    b.ne .Lfail
    mvni v2.2s, #0x01, msl #8
    umov w5, v2.s[0]
    mov w10, #4294966784
    cmp w5, w10
    b.ne .Lfail
    umov w5, v2.s[1]
    mov w10, #4294966784
    cmp w5, w10
    b.ne .Lfail
    movi v3.8b, #0x7f
    umov w5, v3.b[0]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v3.b[7]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    movi v3.16b, #0x1f
    umov w5, v3.b[0]
    mov w10, #31
    cmp w5, w10
    b.ne .Lfail
    umov w5, v3.b[15]
    mov w10, #31
    cmp w5, w10
    b.ne .Lfail
    movi v4.2d, #0xff00ff00ff00ff00
    umov x5, v4.d[0]
    mov x10, #18374966859414961920
    cmp x5, x10
    b.ne .Lfail
    umov x5, v4.d[1]
    mov x10, #18374966859414961920
    cmp x5, x10
    b.ne .Lfail
    movi d4, #0x00ff00ff00ff00ff
    umov x5, v4.d[0]
    mov x10, #71777214294589695
    cmp x5, x10
    b.ne .Lfail
    mvni v5.2s, #0x12, lsl #8
    umov w5, v5.s[0]
    mov w10, #4294962687
    cmp w5, w10
    b.ne .Lfail
    umov w5, v5.s[1]
    mov w10, #4294962687
    cmp w5, w10
    b.ne .Lfail
    mvni v5.4h, #0x34
    umov w5, v5.h[0]
    mov w10, #65483
    cmp w5, w10
    b.ne .Lfail
    umov w5, v5.h[3]
    mov w10, #65483
    cmp w5, w10
    b.ne .Lfail
    ; ORR/BIC 先设 Vd 初值 0xf0, 再读回 OR/NOT(imm)
    movi v6.2s, #0xf0
    orr v6.2s, #0x0f
    umov w5, v6.s[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.s[1]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    movi v6.4s, #0xf0
    orr v6.4s, #0x0f, lsl #8
    umov w5, v6.s[0]
    mov w10, #4080
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.s[3]
    mov w10, #4080
    cmp w5, w10
    b.ne .Lfail
    ; BIC 初值 0xff
    movi v6.2s, #0xff
    bic v6.2s, #0x0f
    umov w5, v6.s[0]
    mov w10, #240
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.s[1]
    mov w10, #240
    cmp w5, w10
    b.ne .Lfail
    movi v6.16b, #0xff
    bic v6.8h, #0x0f, lsl #8
    umov w5, v6.h[0]
    mov w10, #61695
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.h[7]
    mov w10, #61695
    cmp w5, w10
    b.ne .Lfail
    fmov v7.2s, #1.0
    umov w5, v7.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    umov w5, v7.s[1]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    fmov v7.4s, #-2.0
    umov w5, v7.s[0]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    umov w5, v7.s[3]
    mov w10, #3221225472
    cmp w5, w10
    b.ne .Lfail
    fmov v7.2d, #1.0
    umov x5, v7.d[0]
    mov x10, #4607182418800017408
    cmp x5, x10
    b.ne .Lfail
    umov x5, v7.d[1]
    mov x10, #4607182418800017408
    cmp x5, x10
    b.ne .Lfail
    fmov v7.4h, #1.0
    umov w5, v7.h[0]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v7.h[3]
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    fmov v7.8h, #-3.5
    umov w5, v7.h[0]
    mov w10, #49920
    cmp w5, w10
    b.ne .Lfail
    umov w5, v7.h[7]
    mov w10, #49920
    cmp w5, w10
    b.ne .Lfail
    ; 先写满 128 位
    movi v8.16b, #0xff
    movi v8.8b, #0x11
    umov x5, v8.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #8
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #9
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
