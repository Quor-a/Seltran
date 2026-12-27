; arm64_fp_sd_reduce.s — FP S across / S·D 标量 pairwise 缩减端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp_sd_reduce.s
;
; 编码按 LLVM r255010 neon-across.s / neon-scalar-reduce-pairwise.s 与 Arm DDI 0602
; "FMAXV" Single-precision / "FADDP (scalar)" 位图 (upstream/A64-SIMD-FP.md)。
; IEEE754 位模式: 1.0=0x3F800000 3.0=0x40400000 4.0=0x40800000
;                 7.0=0x40E00000 -3.0=0xC0400000 qNaN=0x7FC00000
;                 double 4.0=0x4010000000000000
; 任一断言失败打印 fpsdred=FAIL 并 exit(1); 全过打印 fpsdred=OK。

.str ok_s   "fpsdred=OK\n"
.str fail_s "fpsdred=FAIL\n"

_start:
    adr x20, a1
    adr x21, a2
    adr x22, a3
    adr x23, a4
    ld1 {v1.4s}, [x20]      ; [1.0, 2.0, 3.0, 4.0]
    ld1 {v2.4s}, [x21]      ; [-3.0, -1.0, 7.0, 2.0]
    ld1 {v3.4s}, [x22]      ; [qNaN, 2.0, 3.0, 4.0]
    ld1 {v4.2d}, [x23]      ; [1.5, 2.5]
    ; FMAXV s0, v1.4s = max(1,2,3,4) = 4.0
    fmaxv s0, v1.4s
    umov w5, v0.s[0]
    mov w10, #1082130432
    cmp w5, w10
    b.ne .Lfail
    ; FMINV s0, v1.4s = 1.0
    fminv s0, v1.4s
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMV s0, v1.4s = 4.0
    fmaxnmv s0, v1.4s
    umov w5, v0.s[0]
    mov w10, #1082130432
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMV s0, v1.4s = 1.0
    fminnmv s0, v1.4s
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    ; FMAXV s0, v2.4s = max(-3,-1,7,2) = 7.0
    fmaxv s0, v2.4s
    umov w5, v0.s[0]
    mov w10, #1088421888
    cmp w5, w10
    b.ne .Lfail
    ; FMINV s0, v2.4s = -3.0
    fminv s0, v2.4s
    umov w5, v0.s[0]
    mov w10, #3225419776
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMV s0, v2.4s = 7.0
    fmaxnmv s0, v2.4s
    umov w5, v0.s[0]
    mov w10, #1088421888
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMV s0, v2.4s = -3.0
    fminnmv s0, v2.4s
    umov w5, v0.s[0]
    mov w10, #3225419776
    cmp w5, w10
    b.ne .Lfail
    ; FMAXV s0, v3.4s (qNaN,2,3,4) -> quiet NaN
    fmaxv s0, v3.4s
    umov w5, v0.s[0]
    mov w10, #2143289344
    cmp w5, w10
    b.ne .Lfail
    ; FMINV s0, v3.4s -> quiet NaN
    fminv s0, v3.4s
    umov w5, v0.s[0]
    mov w10, #2143289344
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMV s0, v3.4s 忽略 NaN -> 4.0
    fmaxnmv s0, v3.4s
    umov w5, v0.s[0]
    mov w10, #1082130432
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMV s0, v3.4s 忽略 NaN -> 2.0
    fminnmv s0, v3.4s
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    ; FADDP s19, v1.2s = 1.0+2.0 = 3.0
    faddp s19, v1.2s
    umov w5, v19.s[0]
    mov w10, #1077936128
    cmp w5, w10
    b.ne .Lfail
    ; FADDP s20, v2.2s = -3.0 + -1.0 = -4.0
    faddp s20, v2.2s
    umov w5, v20.s[0]
    mov w10, #3229614080
    cmp w5, w10
    b.ne .Lfail
    ; FADDP s21, v3.2s = qNaN + 2.0 = NaN
    faddp s21, v3.2s
    umov w5, v21.s[0]
    mov w10, #2143289344
    cmp w5, w10
    b.ne .Lfail
    ; FADDP d22, v4.2d = 1.5+2.5 = 4.0
    faddp d22, v4.2d
    umov x5, v22.d[0]
    mov x10, #4616189618054758400
    cmp x5, x10
    b.ne .Lfail
    ; 32 位标量写清零 V[Rd] 其余位
    fmaxv s6, v1.4s
    umov w5, v6.s[0]
    mov w10, #1082130432
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.s[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.s[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; 64 位标量写清零 V 高 64 位
    faddp d7, v4.2d
    umov x5, v7.d[0]
    mov x10, #4616189618054758400
    cmp x5, x10
    b.ne .Lfail
    umov x5, v7.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #12
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #14
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- 数据区 (小端 IEEE754 位模式) ----
.byte a1 0, 0, 128, 63, 0, 0, 0, 64, 0, 0, 64, 64, 0, 0, 128, 64
.byte a2 0, 0, 64, 192, 0, 0, 128, 191, 0, 0, 224, 64, 0, 0, 0, 64
.byte a3 0, 0, 192, 127, 0, 0, 0, 64, 0, 0, 64, 64, 0, 0, 128, 64
.byte a4 0, 0, 0, 0, 0, 0, 248, 63, 0, 0, 0, 0, 0, 0, 4, 64
