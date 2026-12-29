; arm64_weak_memory.s — 第四阶段 A 弱内存序/RCpc/icache 端到端示例
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_weak_memory.s
; LDAR/STLR/LDAPR 汇编器尚不支持, 用 .word 原始编码 (clang oracle 核对:
; ldar x20,[x10]=c8dffd94 stlr x2,[x10]=c89ffd42 ldapr x21,[x9]=f8bfc121)。
; weakness 默认 0.5 为 L3 推断未校准 (batch-69); 本例只断言架构保证
; (forwarding coherence / release 累积 / SMC 维护后见新代码), 任意
; weakness 档都应通过。任一断言失败打印 weakmem=FAIL 并 exit(1)。

.str ok_s   "weakmem=OK\n"
.str fail_s "weakmem=FAIL\n"

.align 64
.quad cell_a 0
.quad cell_b 0
.quad cell_c 0
.quad cell_d 0

_start:
    adr x9, cell_a
    adr x10, cell_b
    adr x11, cell_c
    adr x12, cell_d

    ; ---- store-to-load forwarding (含部分重叠) ----
    mov x1, #0x7788
    movk x1, #0x5566, lsl #16
    str x1, [x9]
    mov w2, #0xaa
    strb w2, [x9, #3]
    ldr x3, [x9]
    mov x4, #0x7788
    movk x4, #0xaa66, lsl #16
    cmp x3, x4
    b.ne .Lfail

    ; ---- MP: STR data; STLR flag / LDAR flag=1 后 LDR data 必见新值 ----
    mov x1, #42
    str x1, [x9]
    mov x2, #1
    .word i_stlr 0xc89ffd42
    .word i_ldar 0xc8dffd54
    cmp x20, #1
    b.ne .Lfail
    ldr x3, [x9]
    cmp x3, #42
    b.ne .Lfail

    ; ---- LDAPR 同址 forwarding 不绕过自己的 STLR ----
    mov x1, #77
    .word i_stlr2 0xc89ffd21
    .word i_ldapr 0xf8bfc135
    cmp x21, #77
    b.ne .Lfail

    ; ---- DMB ISH 后全局可见 ----
    mov x1, #5
    str x1, [x11]
    dmb ish
    ldr x3, [x11]
    cmp x3, #5
    b.ne .Lfail

    ; ---- JIT 发布序列: 改写 + DC CVAU/DSB/IC IVAU/DSB/ISB 后见新代码 ----
    adr x9, target
    movz x1, #0x0c74
    movk x1, #0xd280, lsl #16
    .word i_patch 0xb9000121
    dc cvau, x9
    dsb ish
    ic ivau, x9
    dsb ish
    isb
target:
    mov x20, #1
    cmp x20, #99
    b.ne .Lfail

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
