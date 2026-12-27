; arm64_fp16_vector.s — FEAT_FP16 Advanced SIMD three same (4h/8h) 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp16_vector.s
;
; 编码按 LLVM MC neon-add-sub-instructions.s / LLVM rL255010 / Arm DDI 0602
; "FADD (vector)" Half-precision 位图 (upstream/A64-SIMD-FP.md)。
; half 位模式: 1.0=0x3C00 2.0=0x4000 3.0=0x4200 4.0=0x4400 0.5=0x3800
; 任一断言失败打印 fp16v=FAIL 并 exit(1); 全过打印 fp16v=OK。

.str ok_s   "fp16v=OK\n"
.str fail_s "fp16v=FAIL\n"

_start:
    adr x20, a1
    adr x21, a2
    adr x22, a3
    adr x23, a4
    ld1 {v1.8h}, [x20]      ; [1,2,3,4,1,2,3,4]
    ld1 {v2.8h}, [x21]      ; [1,1,1,1,2,2,2,2]
    ld1 {v3.8h}, [x22]      ; [2,2,2,2,2,2,2,2]
    ld1 {v4.8h}, [x23]      ; [4,4,4,4,4,4,4,4]
    ; FADD 8h: [2,3,4,5,3,4,5,6]
    fadd v5.8h, v1.8h, v2.8h
    umov w5, v5.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v5.h[3]
    movz w10, #17664
    cmp w5, w10
    b.ne .Lfail
    umov w5, v5.h[4]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    umov w5, v5.h[7]
    movz w10, #17920
    cmp w5, w10
    b.ne .Lfail
    ; FSUB 8h: [0,1,2,3,-1,0,1,2]
    fsub v6.8h, v1.8h, v2.8h
    umov w5, v6.h[0]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.h[3]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.h[4]
    movz w10, #48128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.h[7]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FMUL 8h: v1 * 全 2 = [2,4,6,8,2,4,6,8]
    fmul v7.8h, v1.8h, v3.8h
    umov w5, v7.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v7.h[3]
    movz w10, #18432
    cmp w5, w10
    b.ne .Lfail
    umov w5, v7.h[4]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v7.h[7]
    movz w10, #18432
    cmp w5, w10
    b.ne .Lfail
    ; FDIV 8h: [1,2,3,4,0.5,1,1.5,2]
    fdiv v8.8h, v1.8h, v2.8h
    umov w5, v8.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[3]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[4]
    movz w10, #14336
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[7]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FMAX 8h: max(v1, 全 2)
    fmax v9.8h, v1.8h, v3.8h
    umov w5, v9.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v9.h[1]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v9.h[3]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v9.h[4]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FMIN 8h: min(v1, 全 2)
    fmin v10.8h, v1.8h, v3.8h
    umov w5, v10.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v10.h[2]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v10.h[3]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v10.h[4]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNM 8h
    fmaxnm v11.8h, v1.8h, v3.8h
    umov w5, v11.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v11.h[3]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; FMINNM 8h
    fminnm v12.8h, v1.8h, v3.8h
    umov w5, v12.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v12.h[3]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FCMEQ 8h: 相等 lane 为 0xFFFF
    fcmeq v13.8h, v1.8h, v3.8h
    umov w5, v13.h[0]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v13.h[1]
    movz w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v13.h[2]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v13.h[4]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; FCMGE 8h: >= 为 0xFFFF
    fcmge v14.8h, v1.8h, v3.8h
    umov w5, v14.h[0]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v14.h[1]
    movz w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v14.h[3]
    movz w10, #65535
    cmp w5, w10
    b.ne .Lfail
    ; FCMGT 8h: > 为 0xFFFF
    fcmgt v15.8h, v1.8h, v3.8h
    umov w5, v15.h[0]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v15.h[2]
    movz w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v15.h[3]
    movz w10, #65535
    cmp w5, w10
    b.ne .Lfail
    ; FMLA/FMLS: 先给 Rd 初值
    ld1 {v16.8h}, [x20]
    ld1 {v17.8h}, [x23]
    fmla v16.8h, v1.8h, v2.8h
    umov w5, v16.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v16.h[1]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v16.h[3]
    movz w10, #18432
    cmp w5, w10
    b.ne .Lfail
    umov w5, v16.h[4]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    fmls v17.8h, v1.8h, v2.8h
    umov w5, v17.h[0]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    umov w5, v17.h[1]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v17.h[2]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v17.h[3]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; FADDP 8h: concat=vm:vn 相邻元素对相加
    faddp v18.8h, v1.8h, v2.8h
    umov w5, v18.h[0]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    umov w5, v18.h[1]
    movz w10, #18176
    cmp w5, w10
    b.ne .Lfail
    umov w5, v18.h[3]
    movz w10, #18176
    cmp w5, w10
    b.ne .Lfail
    umov w5, v18.h[4]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v18.h[7]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; FMAXP 8h: pair max
    fmaxp v19.8h, v1.8h, v2.8h
    umov w5, v19.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v19.h[1]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v19.h[4]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v19.h[5]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMINP 8h: pair min
    fminp v20.8h, v1.8h, v2.8h
    umov w5, v20.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v20.h[1]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    umov w5, v20.h[4]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v20.h[5]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMP 8h
    fmaxnmp v21.8h, v1.8h, v2.8h
    umov w5, v21.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v21.h[3]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMP 8h
    fminnmp v22.8h, v1.8h, v2.8h
    umov w5, v22.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v22.h[3]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    ; 4h 排列: 64 位向量写清 V 高 64 位
    fadd v23.4h, v1.4h, v2.4h
    umov w5, v23.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v23.h[3]
    movz w10, #17664
    cmp w5, w10
    b.ne .Lfail
    umov w5, v23.h[4]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v23.h[7]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; FMULX 4h (教学近似: 同 FMUL)
    fmulx v24.4h, v1.4h, v2.4h
    umov w5, v24.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v24.h[3]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; FRECPS 4h: 2 - x*y
    frecps v25.4h, v1.4h, v2.4h
    umov w5, v25.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v25.h[1]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #10
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #12
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- 数据区: 每个数组 8 个 half (16 字节, 小端) ----
.byte a1 0, 60, 0, 64, 0, 66, 0, 68, 0, 60, 0, 64, 0, 66, 0, 68
.byte a2 0, 60, 0, 60, 0, 60, 0, 60, 0, 64, 0, 64, 0, 64, 0, 64
.byte a3 0, 64, 0, 64, 0, 64, 0, 64, 0, 64, 0, 64, 0, 64, 0, 64
.byte a4 0, 68, 0, 68, 0, 68, 0, 68, 0, 68, 0, 68, 0, 68, 0, 68
