; arm64_int_reduce.s — AdvSIMD 整数 across-lanes 缩减 / pairwise 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_int_reduce.s
;
; 位图与 clang 14 对拍见 upstream/A64-INT-REDUCE.md:
;   A) ADDV/SADDLV/UADDLV/SMAXV/SMINV/UMAXV/UMINV (标量缩减)
;   B) ADDP/SMAXP/SMINP/UMAXP/UMINP (向量 pairwise three-same)
;   C) ADDP (scalar) dD, vN.2d
; 任一断言失败打印 intreduce=FAIL 并 exit(1); 全过打印 intreduce=OK。
; 结果用 umov 取出标量 lane 后 cmp 期望值, 期望值由 clang 14 / QEMU 实跑复核。

.str ok_s   "intreduce=OK\n"
.str fail_s "intreduce=FAIL\n"

_start:
    adr x20, b1
    adr x21, b2
    adr x22, h1
    adr x23, d1
    ld1 {v1.8b}, [x20]      ; [1,2,3,4,5,6,7,8]
    ld1 {v2.16b}, [x21]     ; [9,10,11,12,13,14,15,16, 250,251,252,253,254,255,0,1]
    ld1 {v3.4h}, [x22]      ; [100,200,300,400]
    ld1 {v4.2d}, [x23]      ; [0x100000000, 0x20]

    ; ---- A) ADDV: 逐 lane 求和 (mod 2^元素宽) ----
    addv b0, v1.8b          ; 1+..+8 = 36
    umov w5, v0.b[0]
    movz w10, #36
    cmp w5, w10
    b.ne .Lfail
    addv h0, v3.4h          ; 100+200+300+400 = 1000
    umov w5, v0.h[0]
    movz w10, #1000
    cmp w5, w10
    b.ne .Lfail

    ; ---- A) SADDLV / UADDLV: 加宽累加 ----
    saddlv h0, v1.8b        ; 有符号 36 -> 36 (16 位)
    umov w5, v0.h[0]
    movz w10, #36
    cmp w5, w10
    b.ne .Lfail
    uaddlv s0, v3.4h        ; 无符号 1000 -> 1000 (32 位)
    umov w5, v0.s[0]
    movz w10, #1000
    cmp w5, w10
    b.ne .Lfail

    ; ---- A) SMAXV / UMINV: 有符号/无符号极值 ----
    smaxv b0, v2.16b        ; 250..255 按有符号是 -6..-1, 最大值 16
    umov w5, v0.b[0]
    movz w10, #16
    cmp w5, w10
    b.ne .Lfail
    uminv b0, v1.8b         ; min(1..8) = 1
    umov w5, v0.b[0]
    movz w10, #1
    cmp w5, w10
    b.ne .Lfail
    sminv h0, v3.4h         ; min(100,200,300,400) = 100
    umov w5, v0.h[0]
    movz w10, #100
    cmp w5, w10
    b.ne .Lfail

    ; ---- B) ADDP (vector): concat = Vn:Vm, 相邻两 lane 相加 ----
    addp v0.8b, v1.8b, v2.8b
    umov w5, v0.b[0]        ; 1+2 = 3
    movz w10, #3
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]        ; 7+8 = 15
    movz w10, #15
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]        ; 9+10 = 19
    movz w10, #19
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]        ; 15+16 = 31
    movz w10, #31
    cmp w5, w10
    b.ne .Lfail
    smaxp v0.16b, v2.16b, v1.16b
    umov w5, v0.b[0]        ; max(9,10) = 10
    movz w10, #10
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]        ; 有符号 max(v2[12],v2[13]) = max(-2,-1) = -1 = 255
    movz w10, #255
    cmp w5, w10
    b.ne .Lfail

    ; ---- C) ADDP (scalar): V[n].D[0] + V[n].D[1] ----
    addp d0, v4.2d          ; 0x100000000 + 0x20 = 0x100000020
    umov x5, v0.d[0]
    movz x10, #0x20
    movk x10, #0x1, lsl #32
    cmp x5, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #13
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #15
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- 数据区 (小端) ----
.byte b1 1, 2, 3, 4, 5, 6, 7, 8
.byte b2 9, 10, 11, 12, 13, 14, 15, 16, 250, 251, 252, 253, 254, 255, 0, 1
.byte h1 100, 0, 200, 0, 44, 1, 144, 1     ; [100,200,300,400]
.byte d1 0, 0, 0, 0, 1, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0
