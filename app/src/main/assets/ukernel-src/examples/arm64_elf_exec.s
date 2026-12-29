; arm64_elf_exec.s — 静态 ET_EXEC ELF 的 payload (由 tools/gen_aarch64_elf.py 嵌入)
; 用法 (复现夹具):
;   ./build/ukernel --arm64 --arm64-emit /tmp/exec.bin examples/arm64_elf_exec.s
;   python3 tools/gen_aarch64_elf.py --payload /tmp/exec.bin --type exec --out /tmp/exec.elf
;   ./build/ukernel --api 37 --arm64 /tmp/exec.elf        # 打印 elf=OK
; 代码被放置到 ELF 的 .text (vaddr 0x200), 故 .space 0x200 让 PC 相对指令
; (adrp/adr) 在汇编期与运行期地址一致; 数据 MAGIC 位于 vaddr 0x1500。
; 夹具第 2 个 PT_LOAD 的 p_memsz 比 p_filesz 多 0x100 (BSS);
; 校验: PT_LOAD 文件映射与 BSS 清零、e_entry 入口、无 PT_DYNAMIC 的静态加载路径。
.space 0x200
_start:
    adrp x1, 0x1000
    ldr x0, [x1, #0x500]        ; 0x1500 = .data MAGIC
    mov x10, #0x1122334455667788
    cmp x0, x10
    b.ne .Lfail
    ldr x5, [x1, #0x600]        ; 0x1600 = BSS (p_memsz > p_filesz), 必须为 0
    cmp x5, #0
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
