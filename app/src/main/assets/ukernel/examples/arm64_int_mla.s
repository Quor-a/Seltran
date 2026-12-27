; arm64_int_mla.s — AdvSIMD 整数乘加/乘/多项式乘端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_int_mla.s
;
; 编码按 Arm DDI 0602 "MUL/MLA/MLS/PMUL (vector)" 与 LLVM MC
; neon-mul-div-instructions.s / neon-mla-mls-instructions.s 原文锚点
; (upstream/A64-SIMD-FP.md)。统一位图 (w & 0x9F208400)==0x0E208400。
; 用 LD1 {vN.8b} 装载整数数组, 逐条断言 lane 结果:
;   MUL = (Vn*Vm) mod 2^esize; MLA/MLS 读 Vd 初值再 ±乘积;
;   PMUL = GF(2) 多项式乘 (按位 XOR 累加, mod x^8); Q=0 写清零 V 高 64 位。
; 任一断言失败打印 intmla=FAIL 并 exit(1); 全过打印 intmla=OK。

.str ok_s   "intmla=OK\n"
.str fail_s "intmla=FAIL\n"

_start:
    adr x20, a1
    adr x21, a2
    ld1 {v1.8b}, [x20]      ; [1,2,3,4,5,6,7,8]
    ld1 {v2.8b}, [x21]      ; [2,2,2,2,0,1,0xFF,3]
    ld1 {v3.4h}, [x20]      ; half 位模式 = 0x0201,0x0403,0x0605,0x0807
    ld1 {v4.4h}, [x21]      ; 0x0202,0x0202,0x0100,0x03FF
    ; MUL v0.8b = (Vn*Vm) mod 2^8, 含 0xFF 与 0 源
    mul v0.8b, v1.8b, v2.8b
    umov w5, v0.b[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #249
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #24
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; MLA v0.8b = 已有 v0 + 乘积 = 2*(a*b) mod 256
    mla v0.8b, v1.8b, v2.8b
    umov w5, v0.b[0]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #12
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #12
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #242
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #48
    cmp w5, w10
    b.ne .Lfail
    ; MLS v0.8b = 已有 v0 - 乘积 = a*b mod 256
    mls v0.8b, v1.8b, v2.8b
    umov w5, v0.b[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #249
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #24
    cmp w5, w10
    b.ne .Lfail
    ; INS 设 v0.b[0]=10 后 MLA = 10 + 1*2 = 12
    mov w1, #10
    ins v0.b[0], w1
    mla v0.8b, v1.8b, v2.8b
    umov w5, v0.b[0]
    mov w10, #12
    cmp w5, w10
    b.ne .Lfail
    ; MLS 从 12 减去 1*2 = 10
    mls v0.8b, v1.8b, v2.8b
    umov w5, v0.b[0]
    mov w10, #10
    cmp w5, w10
    b.ne .Lfail
    ; PMUL v0.8b = GF(2) 多项式乘, 如 3*2=6、7*0xFF=0x???
    pmul v0.8b, v1.8b, v2.8b
    umov w5, v0.b[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #253
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #24
    cmp w5, w10
    b.ne .Lfail
    ; PMUL 16b (Q=1) 高 lane 也生效
    pmul v0.16b, v1.16b, v2.16b
    umov w5, v0.b[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; MUL v0.4h = (0x0201*0x0202, 0x0403*0x0202, 0x0605*0x0100, ...) mod 2^16
    mul v0.4h, v3.4h, v4.4h
    umov w5, v0.h[0]
    mov w10, #1538
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #3590
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #1280
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; MLA/MLS v0.8h (Q=1) 与 4s 排列 (Vd 初值通路)
    mla v0.8h, v3.8h, v4.8h
    umov w5, v0.h[0]
    mov w10, #3076
    cmp w5, w10
    b.ne .Lfail
    mls v0.4s, v3.4s, v4.4s
    umov w5, v0.s[0]
    mov w10, #134219266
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

; ---- 数据区 (小端整数数组) ----
.byte a1 1, 2, 3, 4, 5, 6, 7, 8
.byte a2 2, 2, 2, 2, 0, 1, 255, 3
