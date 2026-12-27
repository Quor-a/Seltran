; arm64_fp16_reduce.s — FEAT_FP16 across lanes / 标量 pairwise 缩减端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp16_reduce.s
;
; 编码按 LLVM r255010 neon-across.s / neon-scalar-reduce-pairwise.s 与 Arm DDI 0602
; "FMAXV" / "FADDP (scalar)" 的 half 位图 (upstream/A64-SIMD-FP.md)。
; half 位模式: 1=0x3C00 2=0x4000 4=0x4400 8=0x4800 NaN=0x7E00
; 任一断言失败打印 fp16red=FAIL 并 exit(1); 全过打印 fp16red=OK。

.str ok_s   "fp16red=OK\n"
.str fail_s "fp16red=FAIL\n"

_start:
    adr x20, a1
    adr x21, a2
    adr x22, a3
    ld1 {v1.8h}, [x20]      ; [1,2,3,4,5,6,7,8]
    ld1 {v2.8h}, [x21]      ; [-3,-1,7,2,0.5,4,-5,6]
    ld1 {v3.8h}, [x22]      ; [NaN,2,3,4,5,6,7,8]
    ; FMAXV h0, v1.4h = max(1,2,3,4) = 4
    fmaxv h0, v1.4h
    umov w5, v0.h[0]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; FMINV h0, v1.4h = min(1,2,3,4) = 1
    fminv h0, v1.4h
    umov w5, v0.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMAXV h0, v1.8h = 8
    fmaxv h0, v1.8h
    umov w5, v0.h[0]
    movz w10, #18432
    cmp w5, w10
    b.ne .Lfail
    ; FMINV h0, v1.8h = 1
    fminv h0, v1.8h
    umov w5, v0.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMV h0, v1.4h = 4
    fmaxnmv h0, v1.4h
    umov w5, v0.h[0]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMV h0, v1.4h = 1
    fminnmv h0, v1.4h
    umov w5, v0.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMV h0, v1.8h = 8
    fmaxnmv h0, v1.8h
    umov w5, v0.h[0]
    movz w10, #18432
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMV h0, v1.8h = 1
    fminnmv h0, v1.8h
    umov w5, v0.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMAXV h0, v2.8h = max(-3,-1,7,2,0.5,4,-5,6) = 7
    fmaxv h0, v2.8h
    umov w5, v0.h[0]
    movz w10, #18176
    cmp w5, w10
    b.ne .Lfail
    ; FMINV h0, v2.8h = -5
    fminv h0, v2.8h
    umov w5, v0.h[0]
    movz w10, #50432
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMV h0, v2.4h = max(-3,-1,7,2) = 7
    fmaxnmv h0, v2.4h
    umov w5, v0.h[0]
    movz w10, #18176
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMV h0, v2.4h = min(-3,-1,7,2) = -3
    fminnmv h0, v2.4h
    umov w5, v0.h[0]
    movz w10, #49664
    cmp w5, w10
    b.ne .Lfail
    ; FMAXV h0, v3.4h (NaN,2,3,4) -> quiet NaN 0x7E00
    fmaxv h0, v3.4h
    umov w5, v0.h[0]
    movz w10, #32256
    cmp w5, w10
    b.ne .Lfail
    ; FMINV h0, v3.4h (NaN,2,3,4) -> quiet NaN
    fminv h0, v3.4h
    umov w5, v0.h[0]
    movz w10, #32256
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMV h0, v3.4h 忽略 NaN -> 4
    fmaxnmv h0, v3.4h
    umov w5, v0.h[0]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMV h0, v3.4h 忽略 NaN -> 2
    fminnmv h0, v3.4h
    umov w5, v0.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FMAXV h0, v3.8h 跨 128 位仍有 NaN -> quiet NaN
    fmaxv h0, v3.8h
    umov w5, v0.h[0]
    movz w10, #32256
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMV h0, v3.8h 跨 128 位忽略 NaN -> 2
    fminnmv h0, v3.8h
    umov w5, v0.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FADDP h18, v1.2h = 1+2 = 3
    faddp h18, v1.2h
    umov w5, v18.h[0]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    ; FADDP h19, v2.2h = -3 + -1 = -4
    faddp h19, v2.2h
    umov w5, v19.h[0]
    movz w10, #50176
    cmp w5, w10
    b.ne .Lfail
    ; FADDP h20, v3.2h = NaN + 2 = NaN
    faddp h20, v3.2h
    umov w5, v20.h[0]
    movz w10, #32256
    cmp w5, w10
    b.ne .Lfail
    ; 16 位标量写清零 V[Rd] 其余位
    fmaxv h21, v1.4h
    umov w5, v21.h[0]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v21.h[1]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v21.h[2]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v21.h[3]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v21.h[4]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v21.h[5]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v21.h[6]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v21.h[7]
    movz w10, #0
    cmp w5, w10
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

; ---- 数据区: 每个数组 8 个 half (16 字节, 小端) ----
.byte a1 0, 60, 0, 64, 0, 66, 0, 68, 0, 69, 0, 70, 0, 71, 0, 72
.byte a2 0, 194, 0, 188, 0, 71, 0, 64, 0, 56, 0, 68, 0, 197, 0, 70
.byte a3 0, 126, 0, 64, 0, 66, 0, 68, 0, 69, 0, 70, 0, 71, 0, 72
