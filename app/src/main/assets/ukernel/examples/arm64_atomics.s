; arm64_atomics.s — ARMv8.1 FEAT_LSE 原子内存操作 / 独占监视器 / CAS 端到端验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_atomics.s
;
; 编码经 LLVM MC test/MC/AArch64/armv8.1a-lse.s 官方 encoding 逐条校准:
;   LSE atomic : size 111000 A R 1 Rs opcode 00 Rn Rt  (opcode 0..8)
;   exclusive  : size 001000 0 L 0 Rs o0 11111 Rn Rt
;   CAS        : size 001000 1 A 1 Rs R 11111 Rn Rt
; 解释器用「单 PE 独占监视器 + 读-改-写」近似 MemAtomic/ExclusiveMonitorsPass。
; 任一断言失败打印 atomics=FAIL 并 exit(1); 全过打印 atomics=OK 与 counter 终值。

.str ok_s   "atomics=OK counter="
.str fail_s "atomics=FAIL\n"
.str nl     "\n"
.equ BUF 32

.align 8
.quad counter 10
.quad slot    0
.quad guard   7

_start:
    adr x9, counter
    adr x10, slot
    adr x11, guard

    ; ---- LDADD: Rt 拿旧值 10, 内存 15 ----
    mov x1, #5
    ldadd x1, x2, [x9]
    cmp x2, #10
    b.ne .Lfail
    ldr x3, [x9]
    cmp x3, #15
    b.ne .Lfail
    ; ---- STADD 别名 (Rt=XZR, 不写回) -> 20 ----
    stadd x1, [x9]
    ldr x3, [x9]
    cmp x3, #20
    b.ne .Lfail
    ; ---- SWP -> 旧值 20, 内存 99 ----
    mov x4, #99
    swp x4, x5, [x9]
    cmp x5, #20
    b.ne .Lfail
    ldr x3, [x9]
    cmp x3, #99
    b.ne .Lfail
    ; ---- LDCLR / LDEOR / LDSET ----
    mov x1, #6
    ldclr x1, x2, [x9]        ; 99 & ~6 = 97
    cmp x2, #99
    b.ne .Lfail
    ldr x3, [x9]
    cmp x3, #97
    b.ne .Lfail
    mov x1, #3
    ldeor x1, x2, [x9]        ; 97 ^ 3 = 98
    cmp x2, #97
    b.ne .Lfail
    ldr x3, [x9]
    cmp x3, #98
    b.ne .Lfail
    mov x1, #1
    ldset x1, x2, [x9]        ; 98 | 1 = 99
    cmp x2, #98
    b.ne .Lfail
    ldr x3, [x9]
    cmp x3, #99
    b.ne .Lfail
    ; ---- LDUMAX / LDUMIN / LDSMAX / LDSMIN ----
    mov x1, #200
    ldumax x1, x2, [x9]
    cmp x2, #99
    b.ne .Lfail
    mov x1, #50
    ldumin x1, x2, [x9]
    cmp x2, #200
    b.ne .Lfail
    mov x1, #100
    ldsmax x1, x2, [x9]
    cmp x2, #50
    b.ne .Lfail
    mov x1, #40
    ldsmin x1, x2, [x9]
    cmp x2, #100
    b.ne .Lfail
    ldr x3, [x9]
    cmp x3, #40
    b.ne .Lfail
    ; ---- acquire/release 变体 LDADDAL -> 42 ----
    mov x1, #2
    ldaddal x1, x2, [x9]
    cmp x2, #40
    b.ne .Lfail
    ldr x3, [x9]
    cmp x3, #42
    b.ne .Lfail

    ; ---- 32 位变体 (size=10) 与 byte 变体 (size=00) ----
    mov x1, #51
    str x1, [x10]
    mov x2, #7
    swp w2, w3, [x10]         ; 低 32 位换成 7, w3 = 51
    cmp x3, #51
    b.ne .Lfail
    ldr w4, [x10]
    cmp x4, #7
    b.ne .Lfail
    mov x1, #3
    ldaddb w1, w2, [x10]      ; 低字节 7+3=10, w2=7
    cmp x2, #7
    b.ne .Lfail
    ldr x3, [x10]
    cmp x3, #10
    b.ne .Lfail

    ; ---- CAS / CASAL: Rs 返回内存旧值, 相等才写 Rt ----
    mov x1, #10
    mov x2, #123
    cas x1, x2, [x10]
    cmp x1, #10
    b.ne .Lfail
    ldr x3, [x10]
    cmp x3, #123
    b.ne .Lfail
    mov x1, #999
    mov x2, #55
    casal x1, x2, [x10]       ; 不等, 不写, x1 = 123
    cmp x1, #123
    b.ne .Lfail
    ldr x3, [x10]
    cmp x3, #123
    b.ne .Lfail

    ; ---- LDXR/STXR 成功: status=0, guard=88 ----
    ldxr x5, [x11]
    cmp x5, #7
    b.ne .Lfail
    mov x6, #88
    stxr w7, x6, [x11]
    cmp x7, #0
    b.ne .Lfail
    ldr x3, [x11]
    cmp x3, #88
    b.ne .Lfail
    ; ---- 监视器被 LSE 原子写清: STXR 失败 status=1 ----
    ldxr x5, [x11]
    mov x1, #1
    stadd x1, [x11]            ; 清独占监视器, guard=89
    mov x6, #777
    stxr w7, x6, [x11]
    cmp x7, #1
    b.ne .Lfail
    ldr x3, [x11]
    cmp x3, #89
    b.ne .Lfail
    ; ---- LDAXR/STLXR 变体 ----
    ldaxr x5, [x11]
    mov x6, #90
    stlxr w7, x6, [x11]
    cmp x7, #0
    b.ne .Lfail
    ldr x3, [x11]
    cmp x3, #90
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0
    ldr x0, [x9]
    bl putdec
    adr x1, nl
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- putdec: 把 x0 按十进制写到 stdout ----
putdec:
    sub sp, sp, #64
    mov x9, #0
    cmp x0, #0
    b.ge .Lpd_pos
    mov x9, #1
    sub x10, xzr, x0
    b .Lpd_val
.Lpd_pos:
    mov x10, x0
.Lpd_val:
    add x12, sp, #BUF
    mov x13, #0
.Lpd_loop:
    mov x14, #10
    udiv x15, x10, x14
    mul x16, x15, x14
    sub x17, x10, x16
    add x17, x17, #48
    strb w17, [x12], #1
    add x13, x13, #1
    mov x10, x15
    cbnz x10, .Lpd_loop
    cbz x9, .Lpd_print
    mov x17, #45
    strb w17, [x12], #1
    add x13, x13, #1
.Lpd_print:
    cbz x13, .Lpd_done
    sub x12, x12, #1
    mov x0, #1
    mov x1, x12
    mov x2, #1
    mov x8, #64
    svc #0
    sub x13, x13, #1
    b .Lpd_print
.Lpd_done:
    add sp, sp, #64
    ret
