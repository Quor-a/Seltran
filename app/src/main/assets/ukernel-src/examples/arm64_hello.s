; arm64_hello.s — 运行在真实 AArch64 指令解释器上的程序
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_hello.s
; 展示: MOVZ/MOVK、ADR、循环、UDIV/MUL、post-index STRB、BL/RET、栈、
;       SVC 复用 ukernel 的 Linux/私有 syscall ABI 与 SELinux 策略决策。

.str hello   "hello from AArch64 interpreter\n"
.str api_s   "api="
.str pv_s    " policyvers="
.str prop_s  " set_prop="
.str ctx_s   " audit: "
.str nl      "\n"
.str c_prop  "u:object_r:system_prop:s0"
.str imm_s   " movz+movk="

.equ BUF 32

_start:
    ; ---- write(1, hello, 0)  —— x2=0 时内核按 C 串自动求长度 ----
    mov x0, #1
    adr x1, hello
    mov x2, #0
    mov x8, #64
    svc #0

    ; ---- UK_GETAPI (1030) ----
    adr x1, api_s
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0
    mov x8, #1030
    svc #0
    bl putdec

    ; ---- UK_POLICYVERS (1031) ----
    adr x1, pv_s
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0
    mov x8, #1031
    svc #0
    bl putdec

    ; ---- UK_SET_PROP (1042): property_service:set 策略计算 would-deny 登记, allow-only 只放行返回 0 ----
    adr x1, prop_s
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0
    adr x0, c_prop
    mov x8, #1042
    svc #0
    bl putdec

    ; ---- UK_AUDIT (1029): 读出最近一条 type=1400 审计 ----
    mov x0, #16384
    mov x1, #600
    mov x8, #1029
    svc #0
    adr x1, ctx_s
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0
    mov x0, #1
    mov x1, #16384
    mov x2, #0
    mov x8, #64
    svc #0
    adr x1, nl
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0

    ; ---- MOVZ + MOVK 拼 32 位以上立即数 ----
    adr x1, imm_s
    mov x0, #1
    mov x2, #0
    mov x8, #64
    svc #0
    movz x0, #0x1234
    movk x0, #0xabcd, lsl #16
    bl putdec

    mov x8, #93           ; exit_group
    mov x0, #0
    svc #0

; ---- putdec: 把 x0 按有符号十进制写到 stdout ----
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
    strb w17, [x12], #1        ; post-index: 写入后 x12 += 1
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
