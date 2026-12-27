; arm64_fp16_byelem.s — FEAT_FP16 by element (向量 4h/8h 与标量 hN 变索引) 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp16_byelem.s
;
; 编码按 LLVM r255010 neon-2velem.s / neon-scalar-by-elem.s 与 Arm DDI 0602
; "FMLA (by element)" / "FMUL (by element)" 的 half 位图 (upstream/A64-SIMD-FP.md)。
; half 位模式: 1=0x3C00 2=0x4000 3=0x4200 4=0x4400 8=0x4800 16=0x4C00
; 任一断言失败打印 fp16be=FAIL 并 exit(1); 全过打印 fp16be=OK。

.str ok_s   "fp16be=OK\n"
.str fail_s "fp16be=FAIL\n"

_start:
    adr x20, a1
    adr x21, a2
    adr x22, a3
    ld1 {v1.8h}, [x20]      ; [1,2,3,4,1,2,3,4]
    ld1 {v2.8h}, [x21]      ; [1,2,3,4,5,6,7,8]  (idxdsize=128 覆盖 index 0..7)
    ; FMUL 4h by v2.h[0]=1: [1,2,3,4]
    fmul v4.4h, v1.4h, v2.h[0]
    umov w5, v4.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v4.h[1]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v4.h[2]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    umov w5, v4.h[3]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; FMUL 4h by v2.h[3]=4: [4,8,12,16]
    fmul v5.4h, v1.4h, v2.h[3]
    umov w5, v5.h[0]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v5.h[1]
    movz w10, #18432
    cmp w5, w10
    b.ne .Lfail
    umov w5, v5.h[2]
    movz w10, #18944
    cmp w5, w10
    b.ne .Lfail
    umov w5, v5.h[3]
    movz w10, #19456
    cmp w5, w10
    b.ne .Lfail
    ; FMUL 8h by v2.h[5]=6 (H=1, idxdsize=128)
    fmul v6.8h, v1.8h, v2.h[5]
    umov w5, v6.h[0]
    movz w10, #17920
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.h[3]
    movz w10, #19968
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.h[4]
    movz w10, #17920
    cmp w5, w10
    b.ne .Lfail
    umov w5, v6.h[7]
    movz w10, #19968
    cmp w5, w10
    b.ne .Lfail
    ; FMULX 4h by v2.h[2]=3 (教学近似同 FMUL)
    fmulx v7.4h, v1.4h, v2.h[2]
    umov w5, v7.h[0]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    umov w5, v7.h[3]
    movz w10, #18944
    cmp w5, w10
    b.ne .Lfail
    ; FMLA 4h: 初值 1 + v1*4
    ld1 {v8.8h}, [x22]
    fmla v8.4h, v1.4h, v2.h[3]
    umov w5, v8.h[0]
    movz w10, #17664
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[1]
    movz w10, #18560
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[2]
    movz w10, #19072
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[3]
    movz w10, #19520
    cmp w5, w10
    b.ne .Lfail
    ; FMLS 4h: 初值 1 - v1*4
    ld1 {v9.8h}, [x22]
    fmls v9.4h, v1.4h, v2.h[3]
    umov w5, v9.h[0]
    movz w10, #49664
    cmp w5, w10
    b.ne .Lfail
    umov w5, v9.h[1]
    movz w10, #50944
    cmp w5, w10
    b.ne .Lfail
    umov w5, v9.h[3]
    movz w10, #52096
    cmp w5, w10
    b.ne .Lfail
    ; FMLA 8h by v2.h[7]=8 (H=1): 初值 1 + v1*8
    ld1 {v10.8h}, [x22]
    fmla v10.8h, v1.8h, v2.h[7]
    umov w5, v10.h[0]
    movz w10, #18560
    cmp w5, w10
    b.ne .Lfail
    umov w5, v10.h[3]
    movz w10, #20512
    cmp w5, w10
    b.ne .Lfail
    umov w5, v10.h[4]
    movz w10, #18560
    cmp w5, w10
    b.ne .Lfail
    umov w5, v10.h[7]
    movz w10, #20512
    cmp w5, w10
    b.ne .Lfail
    ; FMLS 8h by v2.h[7]=8 (H=1): 初值 1 - v1*8
    ld1 {v11.8h}, [x22]
    fmls v11.8h, v1.8h, v2.h[7]
    umov w5, v11.h[0]
    movz w10, #50944
    cmp w5, w10
    b.ne .Lfail
    umov w5, v11.h[3]
    movz w10, #53184
    cmp w5, w10
    b.ne .Lfail
    umov w5, v11.h[4]
    movz w10, #50944
    cmp w5, w10
    b.ne .Lfail
    umov w5, v11.h[7]
    movz w10, #53184
    cmp w5, w10
    b.ne .Lfail
    ; FMULX 8h by v2.h[6]=7 (H=1, U=1)
    fmulx v12.8h, v1.8h, v2.h[6]
    umov w5, v12.h[0]
    movz w10, #18176
    cmp w5, w10
    b.ne .Lfail
    umov w5, v12.h[3]
    movz w10, #20224
    cmp w5, w10
    b.ne .Lfail
    umov w5, v12.h[4]
    movz w10, #18176
    cmp w5, w10
    b.ne .Lfail
    umov w5, v12.h[7]
    movz w10, #20224
    cmp w5, w10
    b.ne .Lfail
    ; 标量 FMUL h13, h1, v2.h[5]=6: 1*6=6
    fmul h13, h1, v2.h[5]
    umov w5, v13.h[0]
    movz w10, #17920
    cmp w5, w10
    b.ne .Lfail
    ; 标量 FMULX h14, h2, v2.h[3]=4: 1*4=4
    fmulx h14, h2, v2.h[3]
    umov w5, v14.h[0]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    ; 标量 FMLA h15, h1, v2.h[3]=4: 初值 1 + 1*4=5
    ld1 {v15.8h}, [x22]
    fmla h15, h1, v2.h[3]
    umov w5, v15.h[0]
    movz w10, #17664
    cmp w5, w10
    b.ne .Lfail
    ; 标量 FMLS h16, h1, v2.h[3]=4: 初值 1 - 1*4=-3
    ld1 {v16.8h}, [x22]
    fmls h16, h1, v2.h[3]
    umov w5, v16.h[0]
    movz w10, #49664
    cmp w5, w10
    b.ne .Lfail
    ; 4h 向量 by-element 写清零 V 高 64 位
    fmul v17.4h, v1.4h, v2.h[0]
    umov w5, v17.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    umov w5, v17.h[3]
    movz w10, #17408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v17.h[4]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v17.h[7]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #11
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #13
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- 数据区: 每个数组 8 个 half (16 字节, 小端) ----
.byte a1 0, 60, 0, 64, 0, 66, 0, 68, 0, 60, 0, 64, 0, 66, 0, 68
.byte a2 0, 60, 0, 64, 0, 66, 0, 68, 0, 69, 0, 70, 0, 71, 0, 72
.byte a3 0, 60, 0, 60, 0, 60, 0, 60, 0, 60, 0, 60, 0, 60, 0, 60
