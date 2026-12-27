; arm64_fcvt_round.s — FP <-> 整数转换 12 助记符 / 5 种舍入端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fcvt_round.s
;
; 编码按 Arm DDI 0602 "FCVTAS/FCVTPS/FCVTZS (scalar)"、ISA Database
; fcvtas/fcvtps/fcvtzs 基值与 mlirformat fpint.rs 的 rmode/opcode 表
; (upstream/A64-SIMD-FP.md)。统一位图 (w & 0x7F20FC00)==0x1E200000。
; 用 INS 把 IEEE754 位模式装入 v0 低 lane, 再逐条断言 GPR 结果:
;   N=nearest ties even / P=toward +inf / M=toward -inf / Z=toward zero /
;   A=nearest ties away; 官方 FPToFixed 的 NaN -> 0 与超界饱和行为。
; 任一断言失败打印 fcvtround=FAIL 并 exit(1); 全过打印 fcvtround=OK。

.str ok_s   "fcvtround=OK\n"
.str fail_s "fcvtround=FAIL\n"

_start:
    ; FCVTNS w5, s0 = N (1.5)
    mov w1, #1069547520
    ins v0.s[0], w1
    fcvtns w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPS w5, s0 = P (1.5)
    mov w1, #1069547520
    ins v0.s[0], w1
    fcvtps w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTMS w5, s0 = M (1.5)
    mov w1, #1069547520
    ins v0.s[0], w1
    fcvtms w5, s0
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZS w5, s0 = Z (1.5)
    mov w1, #1069547520
    ins v0.s[0], w1
    fcvtzs w5, s0
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAS w5, s0 = A (1.5)
    mov w1, #1069547520
    ins v0.s[0], w1
    fcvtas w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTNS w5, s0 = N (2.5)
    mov w1, #1075838976
    ins v0.s[0], w1
    fcvtns w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPS w5, s0 = P (2.5)
    mov w1, #1075838976
    ins v0.s[0], w1
    fcvtps w5, s0
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    ; FCVTMS w5, s0 = M (2.5)
    mov w1, #1075838976
    ins v0.s[0], w1
    fcvtms w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZS w5, s0 = Z (2.5)
    mov w1, #1075838976
    ins v0.s[0], w1
    fcvtzs w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAS w5, s0 = A (2.5)
    mov w1, #1075838976
    ins v0.s[0], w1
    fcvtas w5, s0
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    ; FCVTNS w5, s0 = N (-1.5)
    mov w1, #3217031168
    ins v0.s[0], w1
    fcvtns w5, s0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPS w5, s0 = P (-1.5)
    mov w1, #3217031168
    ins v0.s[0], w1
    fcvtps w5, s0
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    ; FCVTMS w5, s0 = M (-1.5)
    mov w1, #3217031168
    ins v0.s[0], w1
    fcvtms w5, s0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZS w5, s0 = Z (-1.5)
    mov w1, #3217031168
    ins v0.s[0], w1
    fcvtzs w5, s0
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAS w5, s0 = A (-1.5)
    mov w1, #3217031168
    ins v0.s[0], w1
    fcvtas w5, s0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTNS w5, s0 = N (-2.5)
    mov w1, #3223322624
    ins v0.s[0], w1
    fcvtns w5, s0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPS w5, s0 = P (-2.5)
    mov w1, #3223322624
    ins v0.s[0], w1
    fcvtps w5, s0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTMS w5, s0 = M (-2.5)
    mov w1, #3223322624
    ins v0.s[0], w1
    fcvtms w5, s0
    mov w10, #4294967293
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZS w5, s0 = Z (-2.5)
    mov w1, #3223322624
    ins v0.s[0], w1
    fcvtzs w5, s0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAS w5, s0 = A (-2.5)
    mov w1, #3223322624
    ins v0.s[0], w1
    fcvtas w5, s0
    mov w10, #4294967293
    cmp w5, w10
    b.ne .Lfail
    ; FCVTNU w5, s0 = N (1.5, unsigned)
    mov w1, #1069547520
    ins v0.s[0], w1
    fcvtnu w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAU w5, s0 = A (1.5, unsigned)
    mov w1, #1069547520
    ins v0.s[0], w1
    fcvtau w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZU w5, s0 = Z (1.5, unsigned)
    mov w1, #1069547520
    ins v0.s[0], w1
    fcvtzu w5, s0
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; FCVTNU w5, s0 = N (-1.5, unsigned)
    mov w1, #3217031168
    ins v0.s[0], w1
    fcvtnu w5, s0
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAU w5, s0 = A (-1.5, unsigned)
    mov w1, #3217031168
    ins v0.s[0], w1
    fcvtau w5, s0
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZU w5, s0 = Z (-1.5, unsigned)
    mov w1, #3217031168
    ins v0.s[0], w1
    fcvtzu w5, s0
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPU w5, s0 = P (1.2, unsigned) -> 2
    mov w1, #1067030938
    ins v0.s[0], w1
    fcvtpu w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPU w5, s0 = P (-1.8, unsigned) -> 0 (官方饱和)
    mov w1, #3219547750
    ins v0.s[0], w1
    fcvtpu w5, s0
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPS w5, s0 = P (1.2)
    mov w1, #1067030938
    ins v0.s[0], w1
    fcvtps w5, s0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTMS w5, s0 = M (1.2)
    mov w1, #1067030938
    ins v0.s[0], w1
    fcvtms w5, s0
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZS w5, s0 = Z (1.2)
    mov w1, #1067030938
    ins v0.s[0], w1
    fcvtzs w5, s0
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPS w5, s0 = P (-1.8)
    mov w1, #3219547750
    ins v0.s[0], w1
    fcvtps w5, s0
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    ; FCVTMS w5, s0 = M (-1.8)
    mov w1, #3219547750
    ins v0.s[0], w1
    fcvtms w5, s0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZS w5, s0 = Z (-1.8)
    mov w1, #3219547750
    ins v0.s[0], w1
    fcvtzs w5, s0
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    ; FCVTNS x5, s0 = N (2.5, 64-bit)
    mov w1, #1075838976
    ins v0.s[0], w1
    fcvtns x5, s0
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    ; FCVTAS x5, s0 = A (2.5, 64-bit)
    mov w1, #1075838976
    ins v0.s[0], w1
    fcvtas x5, s0
    mov x10, #3
    cmp x5, x10
    b.ne .Lfail
    ; FCVTZS x5, s0 = Z (2.5, 64-bit)
    mov w1, #1075838976
    ins v0.s[0], w1
    fcvtzs x5, s0
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    ; FCVTNS x5, s0 = N (-2.5, 64-bit)
    mov w1, #3223322624
    ins v0.s[0], w1
    fcvtns x5, s0
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    ; FCVTAS x5, s0 = A (-2.5, 64-bit)
    mov w1, #3223322624
    ins v0.s[0], w1
    fcvtas x5, s0
    mov x10, #18446744073709551613
    cmp x5, x10
    b.ne .Lfail
    ; FCVTZS x5, s0 = Z (-2.5, 64-bit)
    mov w1, #3223322624
    ins v0.s[0], w1
    fcvtzs x5, s0
    mov x10, #18446744073709551614
    cmp x5, x10
    b.ne .Lfail
    ; FCVTNS w5, h0 = N (-2.5 half)
    mov w1, #49408
    ins v0.h[0], w1
    fcvtns w5, h0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAS w5, h0 = A (-2.5 half)
    mov w1, #49408
    ins v0.h[0], w1
    fcvtas w5, h0
    mov w10, #4294967293
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZS w5, h0 = Z (-2.5 half)
    mov w1, #49408
    ins v0.h[0], w1
    fcvtzs w5, h0
    mov w10, #4294967294
    cmp w5, w10
    b.ne .Lfail
    ; FCVTNS w5, d0 = N (2.5 double)
    mov x1, #4612811918334230528
    ins v0.d[0], x1
    fcvtns w5, d0
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAS w5, d0 = A (2.5 double)
    mov x1, #4612811918334230528
    ins v0.d[0], x1
    fcvtas w5, d0
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    ; FCVTPS w5, d0 = P (2.5 double)
    mov x1, #4612811918334230528
    ins v0.d[0], x1
    fcvtps w5, d0
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAS w5, s0 上溢饱和 INT32_MAX
    mov w1, #1621981420
    ins v0.s[0], w1
    fcvtas w5, s0
    mov w10, #2147483647
    cmp w5, w10
    b.ne .Lfail
    ; FCVTAU w5, s0 上溢饱和 UINT32_MAX
    mov w1, #1621981420
    ins v0.s[0], w1
    fcvtau w5, s0
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    ; FCVTNS x5, s0 上溢饱和 INT64_MAX
    mov w1, #1621981420
    ins v0.s[0], w1
    fcvtns x5, s0
    mov x10, #9223372036854775807
    cmp x5, x10
    b.ne .Lfail
    ; FCVTPS w5, s0 下溢饱和 INT32_MIN
    mov w1, #3769465068
    ins v0.s[0], w1
    fcvtps w5, s0
    mov w10, #2147483648
    cmp w5, w10
    b.ne .Lfail
    ; FCVTZS w5, s0 (qNaN) -> 0 (官方 FPToFixed NaN)
    mov w1, #2143289344
    ins v0.s[0], w1
    fcvtzs w5, s0
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #14
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #16
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
