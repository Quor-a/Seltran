; arm64_adc_ccmp_sys.s — 第二阶段新增指令端到端示例:
; ADC/SBC/NGC/CCMP/NEG/MVN/PRFM/DC/屏障/hint/MRS-MSR 子集。
; 断言失败打印 adc-ccmp-sys=FAIL 并 exit(1), 全过打印 adc-ccmp-sys=OK。
.str ok_s   "adc-ccmp-sys=OK\n"
.str fail_s "adc-ccmp-sys=FAIL\n"

_start:
    mov x0, #10
    mov x1, #3
    neg x2, x1
    cmn x2, #3
    b.ne .Lfail
    mvn x3, x1
    cmn x3, #4
    b.ne .Lfail
    cmp x0, x0
    adc x4, x1, x1
    cmp x4, #7
    b.ne .Lfail
    cmp x0, x0
    sbc x5, x0, x1
    cmp x5, #7
    b.ne .Lfail
    cmp x0, x0
    ccmp x0, x1, #0, eq
    cset x6, gt
    cmp x6, #1
    b.ne .Lfail
    cmp x1, x0
    ccmp x0, x1, #5, eq
    mrs x7, nzcv
    mov x8, #0x50000000
    cmp x7, x8
    b.ne .Lfail
    mov x8, #0
    msr nzcv, x8
    mrs x9, nzcv
    cmp x9, #0
    b.ne .Lfail
    prfm pldl1keep, [sp]
    prfum pstl1keep, [sp, #-8]
    dc zva, sp
    dmb sy
    dsb ish
    isb
    wfi
    hint #3
    mrs x10, currentel
    cmp x10, #0
    b.ne .Lfail
    mrs x11, cntfrq_el0
    mov x12, #19200000
    cmp x11, x12
    b.ne .Lfail
    cmp x0, x0
    ngc x12, x1
    cmn x12, #3
    b.ne .Lfail
    adr x1, ok_s
    mov x0, #1
    mov x2, #16
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0
.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #18
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
