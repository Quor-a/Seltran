/* arm64_tls_align.s — 让静态 arm64-v8a ELF 的 PT_TLS p_align >= 64
 * AArch64 Bionic 静态链接器要求 TLS 段至少 64 字节对齐; lld 默认按 .tdata
 * 的 8 字节对齐生成 PT_TLS。此节强制 64 字节对齐, 仅影响段描述符。 */
    .section .tdata,"awT",@progbits
    .p2align 6
    .byte 0
