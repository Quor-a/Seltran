; arm64_alu.s — AArch64 指令覆盖自检: 栈帧、位运算、条件选择、TBZ、
; 乘除移位、加载存储各类寻址、literal、ADRP、循环。
; 全部校验通过时打印 "alu=OK\n" 并以 exit_group(0) 退出; 任一失败打印 FAIL 并退出 1。
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_alu.s

.str ok_s   "alu=OK\n"
.str fail_s "alu=FAIL\n"
.align 8
.quad val 0x1122334455667788

_start:
    ; ---- 栈帧 (stp/ldp, SP 语义) ----
    sub sp, sp, #48
    mov x29, #0x5a5
    stp x29, x30, [sp, #32]
    add x29, sp, #0
    ldr x15, [sp, #32]       ; 验证 stp/ldp 的 imm7 偏移确实是 #32
    cmp x15, #0x5a5
    b.ne .Lfail

    ; ---- 逻辑运算 ----
    mov x0, #0xff
    movz x1, #0x0f0f
    and x2, x0, x1            ; 0x0f
    orr x3, x2, x1           ; 0x0f0f = 3855
    eor x4, x3, x3           ; 0
    cmp x2, #15
    b.ne .Lfail
    cmp x3, #3855
    b.ne .Lfail
    cbnz x4, .Lfail

    ; ---- 条件选择 ----
    cset x5, eq               ; 1
    csel x6, x0, x1, eq      ; 0xff
    cmp x5, #1
    b.ne .Lfail
    cmp x6, #255
    b.ne .Lfail
    tbz x5, #0, .Lfail
    tbnz x5, #1, .Lfail

    ; ---- 乘除 / 移位 / 位域 ----
    mov x7, #7
    mul x8, x7, x7           ; 49
    lsl x9, x8, #3           ; 392
    asr x10, x9, #3          ; 49
    udiv x11, x9, x7         ; 56
    cmp x9, #392
    b.ne .Lfail
    cmp x10, #49
    b.ne .Lfail
    cmp x11, #56
    b.ne .Lfail

    ; ---- 加载存储: unsigned offset / post-index / literal ----
    str x9, [sp, #8]
    ldr x12, [sp, #8]
    cmp x12, x9
    b.ne .Lfail
    str x9, [sp]             ; 让 [sp] 处有值
    ldr x13, [sp], #0        ; post-index, offset 0, sp 不变
    cmp x13, x9
    b.ne .Lfail
    ldr x14, [sp], #8        ; post-index writeback: sp += 8
    sub sp, sp, #8           ; 恢复
    cmp x14, x9
    b.ne .Lfail
    ldr x16, val             ; LDR (literal)
    movz x17, #0x7788
    movk x17, #0x5566, lsl #16
    movk x17, #0x3344, lsl #32
    movk x17, #0x1122, lsl #48
    cmp x16, x17
    b.ne .Lfail

    ; ---- ADRP: 页基址 ----
    adrp x19, ok_s
    cbnz x19, .Lfail         ; 64KB 地址空间里 ok_s 在第 0 页

    ; ---- 循环求和 10+9+...+1 = 55 ----
    mov x20, #0
    mov x21, #10
.Lsum:
    add x20, x20, x21
    subs x21, x21, #1
    b.ne .Lsum
    cmp x20, #55
    b.ne .Lfail

    ; ---- 恢复栈帧并返回 ----
    ldp x29, x30, [sp, #32]
    add sp, sp, #48
    adr x1, ok_s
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
