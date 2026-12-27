; arm64_fp16_scalar.s — FEAT_FP16 标量 hN 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp16_scalar.s
;
; 编码按 LLVM MC arm64-fp-encoding.s / Arm DDI 0487 C2.2.3 VFPExpandImm /
; Arm DDI 0602 "FADD (scalar)" 的 ftype=11 位图 (upstream/A64-SIMD-FP.md)。
; half 位模式: 1.0=0x3C00 2.0=0x4000 3.0=0x4200 4.0=0x4400
;              -1.0=0xBC00 -3.5=0xC300 0.5=0x3800
; 任一断言失败打印 fp16=FAIL 并 exit(1); 全过打印 fp16=OK。

.str ok_s   "fp16=OK\n"
.str fail_s "fp16=FAIL\n"

_start:
    ; ---- 1) FMOV immediate (VFPExpandImm, N=16) 与位模式检查 ----
    fmov h0, #1.0
    umov w5, v0.h[0]
    movz w10, #0x3C00
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]                  ; 标量 FP 写清零 V 其余位
    cmp w5, #0
    b.ne .Lfail
    fmov h1, #2.0
    umov w5, v1.h[0]
    movz w10, #0x4000
    cmp w5, w10
    b.ne .Lfail
    fmov h2, #-3.5
    umov w5, v2.h[0]
    movz w10, #0xC300
    cmp w5, w10
    b.ne .Lfail
    ; ---- 2) FP 2-source 九 opcode (用位模式断言) ----
    fadd h3, h0, h1                   ; 1+2=3
    umov w5, v3.h[0]
    movz w10, #0x4200
    cmp w5, w10
    b.ne .Lfail
    fmul h4, h1, h1                   ; 2*2=4
    umov w5, v4.h[0]
    movz w10, #0x4400
    cmp w5, w10
    b.ne .Lfail
    fsub h5, h3, h0                   ; 3-1=2
    umov w5, v5.h[0]
    movz w10, #0x4000
    cmp w5, w10
    b.ne .Lfail
    fdiv h6, h4, h1                   ; 4/2=2
    umov w5, v6.h[0]
    movz w10, #0x4000
    cmp w5, w10
    b.ne .Lfail
    fmax h7, h0, h1
    umov w5, v7.h[0]
    movz w10, #0x4000
    cmp w5, w10
    b.ne .Lfail
    fmin h8, h0, h1
    umov w5, v8.h[0]
    movz w10, #0x3C00
    cmp w5, w10
    b.ne .Lfail
    fmaxnm h9, h0, h1
    umov w5, v9.h[0]
    movz w10, #0x4000
    cmp w5, w10
    b.ne .Lfail
    fminnm h10, h0, h1
    umov w5, v10.h[0]
    movz w10, #0x3C00
    cmp w5, w10
    b.ne .Lfail
    fnmul h11, h0, h1                 ; -(1*2) = -2 = 0xC000
    umov w5, v11.h[0]
    movz w10, #0xC000
    cmp w5, w10
    b.ne .Lfail
    ; ---- 3) FP 1-source: FMOV/FABS/FNEG/FSQRT ----
    fneg h12, h0                      ; -1.0
    umov w5, v12.h[0]
    movz w10, #0xBC00
    cmp w5, w10
    b.ne .Lfail
    fabs h13, h12
    umov w5, v13.h[0]
    movz w10, #0x3C00
    cmp w5, w10
    b.ne .Lfail
    fsqrt h14, h4                     ; sqrt(4)=2
    umov w5, v14.h[0]
    movz w10, #0x4000
    cmp w5, w10
    b.ne .Lfail
    fmov h15, h3                      ; 寄存器拷贝
    umov w5, v15.h[0]
    movz w10, #0x4200
    cmp w5, w10
    b.ne .Lfail
    ; ---- 4) FP 3-source 四变体 ----
    fmadd h16, h0, h1, h1             ; 1*2+2=4
    umov w5, v16.h[0]
    movz w10, #0x4400
    cmp w5, w10
    b.ne .Lfail
    fmsub h17, h0, h1, h1             ; 1*2-2=0
    umov w5, v17.h[0]
    cmp w5, #0
    b.ne .Lfail
    fnmadd h18, h0, h1, h4            ; -Ha - Hn*Hm = -4-2 = -6 -> 0xC600
    umov w5, v18.h[0]
    movz w10, #0xC600
    cmp w5, w10
    b.ne .Lfail
    fnmsub h19, h0, h1, h4            ; -Ha + Hn*Hm = -4+2 = -2 -> 0xC000
    umov w5, v19.h[0]
    movz w10, #0xC000
    cmp w5, w10
    b.ne .Lfail
    ; ---- 5) FCMP / FCSEL 的 NZCV 通路 ----
    fcmp h0, h1                       ; 1 < 2 -> N=1
    fcsel h20, h0, h1, mi             ; N=1 选 h0
    umov w5, v20.h[0]
    movz w10, #0x3C00
    cmp w5, w10
    b.ne .Lfail
    fcmp h1, h0                       ; 2 > 1 -> C=1
    fcsel h21, h0, h1, cs             ; C=1 选 h0
    umov w5, v21.h[0]
    movz w10, #0x3C00
    cmp w5, w10
    b.ne .Lfail
    fcmp h0, h0                       ; 相等 -> Z=1,C=1
    fcsel h22, h0, h1, eq
    umov w5, v22.h[0]
    movz w10, #0x3C00
    cmp w5, w10
    b.ne .Lfail
    ; ---- 6) FCCMP: 条件成立走比较, 否则用 #nzcv ----
    fcmp h0, h1                       ; N=1 (mi 成立)
    fccmp h0, h1, #2, mi              ; 条件不成立时 #2=C, 成立时再比较 1<2 -> N=1
    fcsel h23, h0, h1, mi
    umov w5, v23.h[0]
    movz w10, #0x3C00
    cmp w5, w10
    b.ne .Lfail
    ; ---- 7) FP <-> 整数转换 ----
    mov w6, #3
    scvtf h24, w6
    umov w5, v24.h[0]
    movz w10, #0x4200
    cmp w5, w10
    b.ne .Lfail
    fcvtzs w7, h24
    cmp w7, #3
    b.ne .Lfail
    ucvtf h25, w6
    umov w5, v25.h[0]
    movz w10, #0x4200
    cmp w5, w10
    b.ne .Lfail
    fcvtzu w8, h25
    cmp w8, #3
    b.ne .Lfail
    ; ---- 8) 用 INS 构造 half 位模式, 验证解释器确实用 IEEE754 binary16 ----
    mov w9, #0x3800                   ; 0.5
    ins v26.h[0], w9
    mov w9, #0x4400                   ; 4.0
    ins v27.h[0], w9
    fmul h28, h26, h27                 ; 0.5*4=2
    umov w5, v28.h[0]
    movz w10, #0x4000
    cmp w5, w10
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
    mov x2, #10
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
