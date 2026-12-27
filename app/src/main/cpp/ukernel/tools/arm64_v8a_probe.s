/* arm64_v8a_probe.s — 目标 ABI (arm64-v8a / AArch64) 的真实机器码探针
 *
 * 用 GNU as (aarch64-linux-gnu) 汇编、ld 链接成 ELF64 AArch64 静态可执行文件,
 * 由 qemu-aarch64-static 执行。syscall 编号采用 Linux arm64 asm-generic 口径
 * (64=write, 93=exit), 与 src/ukernel.c::uk_sys 的表完全一致。
 * 这是「目标架构」的可验证证据, 不是 x86 宿主 gcc 的自测产物。
 */
    .text
    .global _start
_start:
    mov     x0, #1                  /* stdout */
    adr     x1, msg
    mov     x2, #msg_len
    mov     x8, #64                 /* __NR_write (asm-generic) */
    svc     #0
    mov     x0, #0
    mov     x8, #93                 /* __NR_exit */
    svc     #0

    .align 2
msg:
    .ascii "arm64-v8a: AArch64 ELF + asm-generic syscall OK\n"
    .set msg_len, . - msg
