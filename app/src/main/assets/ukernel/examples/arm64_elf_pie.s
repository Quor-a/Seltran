; arm64_elf_pie.s — ET_DYN (PIE) ELF 的 payload, 验证动态段与 RELA 重定位
; 用法 (复现夹具):
;   ./build/ukernel --arm64 --arm64-emit /tmp/pie.bin examples/arm64_elf_pie.s
;   python3 tools/gen_aarch64_elf.py --payload /tmp/pie.bin --type pie --out /tmp/pie.elf
;   ./build/ukernel --api 37 --arm64 /tmp/pie.elf
;   ./build/ukernel --api 37 --arm64 --arm64-elf-bias 0x4000 /tmp/pie.elf
; GOT @ vaddr 0x1400 的 6 个槽依次由 RELATIVE / ABS64 / GLOB_DAT / NONE /
; ABS64(SHN_ABS) / JUMP_SLOT 重定位填写; 断言刻意用 PC 相对 (adr) 与相对差值,
; 故同一份代码在任意加载基址 bias 下都应通过 —— 真正检验 B = bias 是否生效:
; RELATIVE 结果必须随 bias 移动, SHN_ABS 符号不加 bias, R_AARCH64_NONE 保持哨兵。
.space 0x200
_start:
    adrp x1, 0x1000
    ldr x0, [x1, #0x400]        ; GOT[0] RELATIVE -> &uk_data
    ldr x3, [x0]                ; *(&uk_data) == MAGIC
    mov x10, #0x1122334455667788
    cmp x3, x10
    b.ne .Lfail
    ldr x2, [x1, #0x408]        ; GOT[1] ABS64 uk_data + 0x10
    sub x4, x2, x0              ; == 0x10 (addend 生效, bias 抵消)
    mov x10, #0x10
    cmp x4, x10
    b.ne .Lfail
    ldr x5, [x1, #0x410]        ; GOT[2] GLOB_DAT uk_func
    adr x6, _start
    cmp x5, x6
    b.ne .Lfail
    ldr x5, [x1, #0x418]        ; GOT[3] NONE, 应保持文件哨兵
    mov x10, #0xaaaaaaaaaaaaaaaa
    cmp x5, x10
    b.ne .Lfail
    ldr x5, [x1, #0x420]        ; GOT[4] ABS64 uk_abs (SHN_ABS 不加 bias)
    mov x10, #0x7000
    cmp x5, x10
    b.ne .Lfail
    ldr x5, [x1, #0x428]        ; GOT[5] JUMP_SLOT uk_func
    adr x6, _start
    cmp x5, x6
    b.ne .Lfail
    adr x1, ok_s
    mov x0, #1
    mov x2, #7
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0
.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #9
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
.str ok_s "elf=OK\n"
.str fail_s "elf=FAIL\n"
