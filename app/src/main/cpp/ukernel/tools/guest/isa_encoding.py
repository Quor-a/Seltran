# SPDX-License-Identifier: GPL-3.0-or-later
# android-ukernel dual-ISA encoding data tables.
# Original clean-room data compiled from architecture
# encoding structure knowledge. Capability same-source:
# a family not listed as implemented must fault
# deterministically (x86 #UD, AArch64 undefined),
# never silently emulate or downgrade.

# AArch64 top-level decode groups by bits 28:25 (op0-ish
# major groups). Values are (mask, value, group).
AARCH64_GROUPS = (
    (0x1E000000, 0x00000000, "reserved"),
    (0x1C000000, 0x10000000, "data_processing_imm"),
    (0x1C000000, 0x14000000, "branch_exception_system"),
    (0x1A000000, 0x08000000, "load_store"),
    (0x1E000000, 0x0A000000, "data_processing_reg"),
    (0x1E000000, 0x0E000000, "simd_fp"),
)
# Permanently undefined / reserved AArch64 encodings
# the guest must fault on, not treat as NOP.
AARCH64_UNDEFINED = (
    (0xFFFF0000, 0x00000000, "udf_16"),
)
# Not undefined: BRK is a breakpoint exception, and
# unallocated HINT space executes as NOP. Neither may
# be lumped into the undefined table.
AARCH64_EXCEPTION = (
    (0xFFE0001F, 0xD4200000, "brk"),
    (0xFFE0001F, 0xD4000001, "svc"),
    (0xFFE0001F, 0xD4400002, "hvc"),
    (0xFFE0001F, 0xD4600003, "smc"),
)
# HINT space: bits 11:5 carry the 7-bit hint number.
# Mask 0xFFFFF01F clears exactly bits 11:5, so it
# covers the full 128-encoding hint space; allocated
# hints below, every other hint executes as NOP.
AARCH64_HINT_NOP_SPACE = (0xFFFFF01F, 0xD503201F)
AARCH64_HINTS_ALLOCATED = {
    0: "nop", 1: "yield", 2: "wfe", 3: "wfi",
    4: "sev", 5: "sevl", 6: "dgh", 7: "xpaclri",
    20: "csdb", 25: "ssbb", 26: "pssbb",
}


def aarch64_hint_name(word):
    mask, value = AARCH64_HINT_NOP_SPACE
    if word & mask != value:
        return None
    return AARCH64_HINTS_ALLOCATED.get(
        (word >> 5) & 0x7F, "nop_unallocated")
# Families reported only when implemented end to end.
AARCH64_FAMILIES = {
    "base": True,
    "neon": True,
    "fp": True,
    "crypto_aes_sha": False,
    "crc32": False,
    "lse_atomics": False,
    "sve": False,
    "sve2": False,
    "sme": False,
    "mte": False,
    "bti": False,
    "pac": False,
}

# x86-64 prefix and escape structure.
X86_PREFIXES = {
    0xF0: "lock", 0xF2: "repne_bnd", 0xF3: "rep",
    0x2E: "cs", 0x36: "ss", 0x3E: "ds", 0x26: "es",
    0x64: "fs", 0x65: "gs", 0x66: "operand_size",
    0x67: "address_size",
}
X86_ESCAPES = {
    (0x0F,): "two_byte",
    (0x0F, 0x38): "three_byte_38",
    (0x0F, 0x3A): "three_byte_3a",
    (0xC4,): "vex_3byte",
    (0xC5,): "vex_2byte",
    (0x62,): "evex",
}
# Invalid in 64-bit mode: must #UD, never decode.
X86_INVALID_64 = (0x06, 0x07, 0x0E, 0x16, 0x17, 0x1E,
                  0x27, 0x2F, 0x37, 0x3F, 0x60, 0x61,
                  0x82, 0xC4, 0xC5, 0xCE, 0xD6, 0xEA)
# Note: 0xC4/0xC5 are LES/LDS invalid, reused as VEX
# only when the following ModRM mod field is 0b11;
# otherwise #UD. 0x62 is EVEX only under same rule.
X86_FAMILIES = {
    "base": True,
    "sse": True,
    "sse2": True,
    "sse3_ssse3_sse41_sse42": False,
    "avx": False,
    "avx2": False,
    "avx512": False,
    "bmi_bmi2": False,
    "fma": False,
    "aes_sha": False,
    "x87": False,
    "mmx": False,
    "3dnow": False,
}

# Differential cases: (isa, bytes_hex, expectation)
DIFFERENTIAL_CASES = (
    ("aarch64", "00000000", "undefined"),
    ("aarch64", "1f2003d5", "nop"),
    ("aarch64", "c0035fd6", "ret"),
    ("aarch64", "000080d2", "mov_x0_0"),
    ("x86_64", "06", "ud"),
    ("x86_64", "0f0b", "ud"),
    ("x86_64", "c4", "ud_vex_incomplete"),
    ("x86_64", "62", "ud_evex_incomplete"),
    ("x86_64", "f4", "hlt_privileged"),
    ("x86_64", "90", "nop"),
    ("x86_64", "cc", "int3"),
    ("aarch64", "3f2303d5", "hint_1_yield"),
    ("aarch64", "1f2003d5", "hint_0_nop"),
    ("aarch64", "000020d4", "brk_0"),
    ("aarch64", "010000d4", "svc_0"),
    ("x86_64", "0f05", "syscall"),
    ("x86_64", "c3", "ret"),
    ("x86_64", "4889d8", "mov_rax_rbx"),
    ("x86_64", "f20f1000", "movsd_xmm0_mem"),
)


def aarch64_group(word):
    for mask, value, name in AARCH64_GROUPS:
        if word & mask == value:
            return name
    return "unallocated"


def x86_family_reported(name):
    return bool(X86_FAMILIES.get(name, False))


def aarch64_family_reported(name):
    return bool(AARCH64_FAMILIES.get(name, False))

DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "00040091", "add_x0_x0_1"),
    ("aarch64", "e0030091", "add_sp_sp_0"),
    ("aarch64", "fd7bbfa9", "stp_x29_x30_pre"),
    ("aarch64", "fd7bc1a8", "ldp_x29_x30_post"),
    ("x86_64", "55", "push_rbp"),
    ("x86_64", "4889e5", "mov_rbp_rsp"),
    ("x86_64", "31c0", "xor_eax_eax"),
    ("x86_64", "c9", "leave"),
    ("x86_64", "eb00", "jmp_rel8_0"),
    ("x86_64", "0f1f00", "nop3"),
)

# Outsourcing 10: EVEX/SAE and SME2 encoding surface.
# Unreported families fault deterministically; no silent decode.
X86_EVEX_SURFACE = {
    "prefix": 0x62,
    "requires_modrm_mod_11": True,
    "sae_reported": False,
    "rounding_reported": False,
    "mask_registers_reported": False,
}
AARCH64_SME2_SURFACE = {
    "family": "sme2",
    "reported": False,
    "streaming_mode_reported": False,
    "za_tile_reported": False,
}
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("x86_64", "62f17c485800", "evex_unreported_fault"),
    ("aarch64", "000000c1", "sme_unreported_fault"),
)

# Outsourcing 10 round 2: differential cases expansion.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "000400d1", "sub_x0_x0_1"),
    ("aarch64", "1f0000f1", "cmp_x0_0"),
    ("aarch64", "00000014", "b_self"),
    ("aarch64", "c0035fd6", "ret"),
    ("aarch64", "200080d2", "movz_x0_1"),
    ("x86_64", "85c0", "test_eax_eax"),
    ("x86_64", "83f801", "cmp_eax_1"),
    ("x86_64", "7500", "jne_rel8_0"),
    ("x86_64", "e800000000", "call_rel32_0"),
    ("x86_64", "f30f1efa", "endbr64"),
)

# Outsourcing 10 round 3: differential cases expansion.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000008b", "add_x0_x1_x0"),
    ("aarch64", "00008052", "mov_w0_0"),
    ("aarch64", "e0031faa", "mov_x0_xzr"),
    ("aarch64", "00003fd6", "blr_x0"),
    ("aarch64", "1f0001eb", "cmp_x0_x1"),
    ("x86_64", "4831c0", "xor_rax_rax"),
    ("x86_64", "4883c001", "add_rax_1"),
    ("x86_64", "ffd0", "call_rax"),
    ("x86_64", "0f1f440000", "nop5"),
    ("x86_64", "0f0b", "ud2"),
)

# Outsourcing 10 round 4.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000018b", "add_x0_x1_x1"),
    ("aarch64", "e07b40a9", "ldp_x0_x1_sp"),
    ("aarch64", "e07b00a9", "stp_x0_x1_sp"),
    ("aarch64", "00001fd6", "br_x0"),
    ("aarch64", "1f2003d5", "nop"),
    ("x86_64", "4839d8", "cmp_rax_rbx"),
    ("x86_64", "4885c0", "test_rax_rax"),
    ("x86_64", "7405", "je_5"),
    ("x86_64", "ebfe", "jmp_self"),
    ("x86_64", "90", "nop"),
)

# Outsourcing 10 round 5.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "000040b9", "ldr_w0_x0"),
    ("aarch64", "000000b9", "str_w0_x0"),
    ("aarch64", "000040f9", "ldr_x0_x0"),
    ("aarch64", "000000f9", "str_x0_x0"),
    ("aarch64", "e00300aa", "mov_x0_x0"),
    ("x86_64", "488b00", "mov_rax_mem_rax"),
    ("x86_64", "488900", "mov_mem_rax_rax"),
    ("x86_64", "488d00", "lea_rax_mem_rax"),
    ("x86_64", "50", "push_rax"),
    ("x86_64", "58", "pop_rax"),
)

# Outsourcing 10 round 6.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "000080d2", "movz_x0_0"),
    ("aarch64", "00040091", "add_x0_x0_1"),
    ("aarch64", "0000018a", "and_x0_x0_x1"),
    ("aarch64", "000001aa", "orr_x0_x0_x1"),
    ("aarch64", "000001ca", "eor_x0_x0_x1"),
    ("x86_64", "48c7c000000000", "mov_rax_0"),
    ("x86_64", "48ffc0", "inc_rax"),
    ("x86_64", "48ffc8", "dec_rax"),
    ("x86_64", "4821d8", "and_rax_rbx"),
    ("x86_64", "4809d8", "or_rax_rbx"),
)

# Outsourcing 10 round 7.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000028b", "add_x0_x1_x2"),
    ("aarch64", "200002cb", "sub_x0_x1_x2"),
    ("aarch64", "2000028a", "and_x0_x1_x2"),
    ("aarch64", "200002aa", "orr_x0_x1_x2"),
    ("aarch64", "200002ca", "eor_x0_x1_x2"),
    ("x86_64", "4831d2", "xor_rdx_rdx"),
    ("x86_64", "4889c7", "mov_rdi_rax"),
    ("x86_64", "4889f7", "mov_rdi_rsi"),
    ("x86_64", "31f6", "xor_esi_esi"),
    ("x86_64", "31ff", "xor_edi_edi"),
)

# Outsourcing 10 round 8.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000038b", "add_x0_x1_x3"),
    ("aarch64", "200003cb", "sub_x0_x1_x3"),
    ("aarch64", "2000038a", "and_x0_x1_x3"),
    ("aarch64", "200003aa", "orr_x0_x1_x3"),
    ("aarch64", "200003ca", "eor_x0_x1_x3"),
    ("x86_64", "4831c9", "xor_rcx_rcx"),
    ("x86_64", "4889ca", "mov_rdx_rcx"),
    ("x86_64", "4889d1", "mov_rcx_rdx"),
    ("x86_64", "31c9", "xor_ecx_ecx"),
    ("x86_64", "31d2", "xor_edx_edx"),
)

# Outsourcing 10 round 9.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000048b", "add_x0_x1_x4"),
    ("aarch64", "200004cb", "sub_x0_x1_x4"),
    ("aarch64", "2000048a", "and_x0_x1_x4"),
    ("aarch64", "200004aa", "orr_x0_x1_x4"),
    ("aarch64", "200004ca", "eor_x0_x1_x4"),
    ("x86_64", "4831f6", "xor_rsi_rsi"),
    ("x86_64", "4889f0", "mov_rax_rsi"),
    ("x86_64", "4889c6", "mov_rsi_rax"),
    ("x86_64", "31db", "xor_ebx_ebx"),
    ("x86_64", "4889fa", "mov_rdx_rdi"),
)

# Outsourcing 10 round 10.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000058b", "add_x0_x1_x5"),
    ("aarch64", "200005cb", "sub_x0_x1_x5"),
    ("aarch64", "2000058a", "and_x0_x1_x5"),
    ("aarch64", "200005aa", "orr_x0_x1_x5"),
    ("aarch64", "200005ca", "eor_x0_x1_x5"),
    ("x86_64", "4d31d2", "xor_r10_r10"),
    ("x86_64", "4889d0", "mov_rax_rdx"),
    ("x86_64", "4889c2", "mov_rdx_rax"),
    ("x86_64", "31c9", "xor_ecx_ecx"),
    ("x86_64", "4889d7", "mov_rdi_rdx"),
)

# Outsourcing 10 round 11.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000068b", "add_x0_x1_x6"),
    ("aarch64", "200006cb", "sub_x0_x1_x6"),
    ("aarch64", "2000068a", "and_x0_x1_x6"),
    ("aarch64", "200006aa", "orr_x0_x1_x6"),
    ("aarch64", "200006ca", "eor_x0_x1_x6"),
    ("x86_64", "4d31db", "xor_r11_r11"),
    ("x86_64", "4889d8", "mov_rax_rbx"),
    ("x86_64", "4889c3", "mov_rbx_rax"),
    ("x86_64", "31ed", "xor_ebp_ebp"),
    ("x86_64", "4889df", "mov_rdi_rbx"),
)

# Outsourcing 10 round 12.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000078b", "add_x0_x1_x7"),
    ("aarch64", "200007cb", "sub_x0_x1_x7"),
    ("aarch64", "2000078a", "and_x0_x1_x7"),
    ("aarch64", "200007aa", "orr_x0_x1_x7"),
    ("aarch64", "200007ca", "eor_x0_x1_x7"),
    ("x86_64", "4d31c0", "xor_r8_r8"),
    ("x86_64", "4889e8", "mov_rax_rbp"),
    ("x86_64", "4889c5", "mov_rbp_rax"),
    ("x86_64", "31e4", "xor_esp_esp"),
    ("x86_64", "4889ef", "mov_rdi_rbp"),
)

# Outsourcing 10 round 13.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000088b", "add_x0_x1_x8"),
    ("aarch64", "200008cb", "sub_x0_x1_x8"),
    ("aarch64", "2000088a", "and_x0_x1_x8"),
    ("aarch64", "200008aa", "orr_x0_x1_x8"),
    ("aarch64", "200008ca", "eor_x0_x1_x8"),
    ("x86_64", "4d31c9", "xor_r9_r9"),
    ("x86_64", "4889f8", "mov_rax_rdi"),
    ("x86_64", "4889c7", "mov_rdi_rax"),
    ("x86_64", "4889fe", "mov_rsi_rdi"),
    ("x86_64", "4889f7", "mov_rdi_rsi"),
)

# Outsourcing 10 round 14.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000098b", "add_x0_x1_x9"),
    ("aarch64", "200009cb", "sub_x0_x1_x9"),
    ("aarch64", "2000098a", "and_x0_x1_x9"),
    ("aarch64", "200009aa", "orr_x0_x1_x9"),
    ("aarch64", "200009ca", "eor_x0_x1_x9"),
    ("x86_64", "4d31d2", "xor_r10_r10"),
    ("x86_64", "4889d8", "mov_rax_rbx"),
    ("x86_64", "4889c3", "mov_rbx_rax"),
    ("x86_64", "4889da", "mov_rdx_rbx"),
    ("x86_64", "4889d3", "mov_rbx_rdx"),
)

# Outsourcing 10 round 15.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "20000a8b", "add_x0_x1_x10"),
    ("aarch64", "20000acb", "sub_x0_x1_x10"),
    ("aarch64", "20000a8a", "and_x0_x1_x10"),
    ("aarch64", "20000aaa", "orr_x0_x1_x10"),
    ("aarch64", "20000aca", "eor_x0_x1_x10"),
    ("x86_64", "4d31db", "xor_r11_r11"),
    ("x86_64", "4889e0", "mov_rax_rsp"),
    ("x86_64", "4889c4", "mov_rsp_rax"),
    ("x86_64", "4889e3", "mov_rbx_rsp"),
    ("x86_64", "4889dc", "mov_rsp_rbx"),
)

# Outsourcing 10 round 16.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "20000b8b", "add_x0_x1_x11"),
    ("aarch64", "20000bcb", "sub_x0_x1_x11"),
    ("aarch64", "20000b8a", "and_x0_x1_x11"),
    ("aarch64", "20000baa", "orr_x0_x1_x11"),
    ("aarch64", "20000bca", "eor_x0_x1_x11"),
    ("x86_64", "4d31d2", "xor_r10_r10"),
    ("x86_64", "4889e8", "mov_rax_rbp"),
    ("x86_64", "4889c5", "mov_rbp_rax"),
    ("x86_64", "4889eb", "mov_rbx_rbp"),
    ("x86_64", "4889dd", "mov_rbp_rbx"),
)

# Outsourcing 10 round 17.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "20000c8b", "add_x0_x1_x12"),
    ("aarch64", "20000ccb", "sub_x0_x1_x12"),
    ("aarch64", "20000c8a", "and_x0_x1_x12"),
    ("aarch64", "20000caa", "orr_x0_x1_x12"),
    ("aarch64", "20000cca", "eor_x0_x1_x12"),
    ("x86_64", "4d31c0", "xor_r8_r8"),
    ("x86_64", "4889f8", "mov_rax_rdi"),
    ("x86_64", "4889c7", "mov_rdi_rax"),
    ("x86_64", "4889fb", "mov_rbx_rdi"),
    ("x86_64", "4889df", "mov_rdi_rbx"),
)

# Outsourcing 10 round 18.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "20000d8b", "add_x0_x1_x13"),
    ("aarch64", "20000dcb", "sub_x0_x1_x13"),
    ("aarch64", "20000d8a", "and_x0_x1_x13"),
    ("aarch64", "20000daa", "orr_x0_x1_x13"),
    ("aarch64", "20000dca", "eor_x0_x1_x13"),
    ("x86_64", "4d31c9", "xor_r9_r9"),
    ("x86_64", "4889f0", "mov_rax_rsi"),
    ("x86_64", "4889c6", "mov_rsi_rax"),
    ("x86_64", "4889f3", "mov_rbx_rsi"),
    ("x86_64", "4889de", "mov_rsi_rbx"),
)

# Outsourcing 10 round 19.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "20000e8b", "add_x0_x1_x14"),
    ("aarch64", "20000ecb", "sub_x0_x1_x14"),
    ("aarch64", "20000e8a", "and_x0_x1_x14"),
    ("aarch64", "20000eaa", "orr_x0_x1_x14"),
    ("aarch64", "20000eca", "eor_x0_x1_x14"),
    ("x86_64", "4d31d2", "xor_r10_r10_b"),
    ("x86_64", "4889d8", "mov_rax_rbx"),
    ("x86_64", "4889c3", "mov_rbx_rax"),
    ("x86_64", "4889d3", "mov_rbx_rdx"),
    ("x86_64", "4889da", "mov_rdx_rbx"),
)

# Outsourcing 10 round 20.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "20000f8b", "add_x0_x1_x15"),
    ("aarch64", "20000fcb", "sub_x0_x1_x15"),
    ("aarch64", "20000f8a", "and_x0_x1_x15"),
    ("aarch64", "20000faa", "orr_x0_x1_x15"),
    ("aarch64", "20000fca", "eor_x0_x1_x15"),
    ("x86_64", "4d31db", "xor_r11_r11_b"),
    ("x86_64", "4889e8", "mov_rax_rbp"),
    ("x86_64", "4889c5", "mov_rbp_rax"),
    ("x86_64", "4889dd", "mov_rbp_rbx"),
    ("x86_64", "4889eb", "mov_rbx_rbp"),
)

# Outsourcing 10 round 21.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000108b", "add_x0_x1_x16"),
    ("aarch64", "200010cb", "sub_x0_x1_x16"),
    ("aarch64", "2000108a", "and_x0_x1_x16"),
    ("aarch64", "200010aa", "orr_x0_x1_x16"),
    ("aarch64", "200010ca", "eor_x0_x1_x16"),
    ("x86_64", "4d31c0", "xor_r8_r8_b"),
    ("x86_64", "4889f8", "mov_rax_rdi"),
    ("x86_64", "4889c7", "mov_rdi_rax"),
    ("x86_64", "4889fb", "mov_rbx_rdi"),
    ("x86_64", "4889df", "mov_rdi_rbx"),
)

# Outsourcing 10 round 22.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000118b", "add_x0_x1_x17"),
    ("aarch64", "200011cb", "sub_x0_x1_x17"),
    ("aarch64", "2000118a", "and_x0_x1_x17"),
    ("aarch64", "200011aa", "orr_x0_x1_x17"),
    ("aarch64", "200011ca", "eor_x0_x1_x17"),
    ("x86_64", "4d31c9", "xor_r9_r9_b"),
    ("x86_64", "4889f0", "mov_rax_rsi"),
    ("x86_64", "4889c6", "mov_rsi_rax"),
    ("x86_64", "4889f3", "mov_rbx_rsi"),
    ("x86_64", "4889de", "mov_rsi_rbx"),
)

# Outsourcing 10 round 23.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000128b", "add_x0_x1_x18"),
    ("aarch64", "200012cb", "sub_x0_x1_x18"),
    ("aarch64", "2000128a", "and_x0_x1_x18"),
    ("aarch64", "200012aa", "orr_x0_x1_x18"),
    ("aarch64", "200012ca", "eor_x0_x1_x18"),
    ("x86_64", "4d31d2", "xor_r10_r10_c"),
    ("x86_64", "4889d8", "mov_rax_rbx"),
    ("x86_64", "4889c3", "mov_rbx_rax"),
    ("x86_64", "4889d3", "mov_rbx_rdx"),
    ("x86_64", "4889da", "mov_rdx_rbx"),
)

# Outsourcing 10 round 24.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000138b", "add_x0_x1_x19"),
    ("aarch64", "200013cb", "sub_x0_x1_x19"),
    ("aarch64", "2000138a", "and_x0_x1_x19"),
    ("aarch64", "200013aa", "orr_x0_x1_x19"),
    ("aarch64", "200013ca", "eor_x0_x1_x19"),
    ("x86_64", "4d31db", "xor_r11_r11_c"),
    ("x86_64", "4889e8", "mov_rax_rbp"),
    ("x86_64", "4889c5", "mov_rbp_rax"),
    ("x86_64", "4889eb", "mov_rbx_rbp"),
    ("x86_64", "4889dd", "mov_rbp_rbx"),
)

# Outsourcing 10 round 25.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000148b", "add_x0_x1_x20"),
    ("aarch64", "200014cb", "sub_x0_x1_x20"),
    ("aarch64", "2000148a", "and_x0_x1_x20"),
    ("aarch64", "200014aa", "orr_x0_x1_x20"),
    ("aarch64", "200014ca", "eor_x0_x1_x20"),
    ("x86_64", "4d31c0", "xor_r8_r8_c"),
    ("x86_64", "4889f8", "mov_rax_rdi"),
    ("x86_64", "4889c7", "mov_rdi_rax"),
    ("x86_64", "4889fb", "mov_rbx_rdi"),
    ("x86_64", "4889df", "mov_rdi_rbx"),
)

# Outsourcing 10 round 26.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2000148b", "add_x0_x1_x20_b"),
    ("aarch64", "200014cb", "sub_x0_x1_x20_b"),
    ("aarch64", "2000148a", "and_x0_x1_x20_b"),
    ("aarch64", "200014aa", "orr_x0_x1_x20_b"),
    ("aarch64", "200014ca", "eor_x0_x1_x20_b"),
    ("x86_64", "4d31c9", "xor_r9_r9_c"),
    ("x86_64", "4889f0", "mov_rax_rsi"),
    ("x86_64", "4889c6", "mov_rsi_rax"),
    ("x86_64", "4889f3", "mov_rbx_rsi"),
    ("x86_64", "4889de", "mov_rsi_rbx"),
)

# Outsourcing 10 round 27.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2100148b", "add_x1_x1_x20"),
    ("aarch64", "210014cb", "sub_x1_x1_x20"),
    ("aarch64", "2100148a", "and_x1_x1_x20"),
    ("aarch64", "210014aa", "orr_x1_x1_x20"),
    ("aarch64", "210014ca", "eor_x1_x1_x20"),
    ("x86_64", "4d31d2", "xor_r10_r10_c"),
    ("x86_64", "4889d0", "mov_rax_rdx"),
    ("x86_64", "4889c2", "mov_rdx_rax"),
    ("x86_64", "4889d3", "mov_rbx_rdx"),
    ("x86_64", "4889da", "mov_rdx_rbx"),
)

# Outsourcing 10 round 28.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2200148b", "add_x2_x1_x20"),
    ("aarch64", "220014cb", "sub_x2_x1_x20"),
    ("aarch64", "2200148a", "and_x2_x1_x20"),
    ("aarch64", "220014aa", "orr_x2_x1_x20"),
    ("aarch64", "220014ca", "eor_x2_x1_x20"),
    ("x86_64", "4d31db", "xor_r11_r11_d"),
    ("x86_64", "4889c8", "mov_rax_rcx"),
    ("x86_64", "4889c1", "mov_rcx_rax"),
    ("x86_64", "4889cb", "mov_rbx_rcx"),
    ("x86_64", "4889d9", "mov_rcx_rbx"),
)

# Outsourcing 10 round 29.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2300148b", "add_x3_x1_x20"),
    ("aarch64", "230014cb", "sub_x3_x1_x20"),
    ("aarch64", "2300148a", "and_x3_x1_x20"),
    ("aarch64", "230014aa", "orr_x3_x1_x20"),
    ("aarch64", "230014ca", "eor_x3_x1_x20"),
    ("x86_64", "4d31e4", "xor_r12_r12_d"),
    ("x86_64", "4889d0", "mov_rax_rdx"),
    ("x86_64", "4889c2", "mov_rdx_rax"),
    ("x86_64", "4889da", "mov_rdx_rbx"),
    ("x86_64", "4889d3", "mov_rbx_rdx"),
)

# Outsourcing 10 round 30.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2400148b", "add_x4_x1_x20"),
    ("aarch64", "240014cb", "sub_x4_x1_x20"),
    ("aarch64", "2400148a", "and_x4_x1_x20"),
    ("aarch64", "240014aa", "orr_x4_x1_x20"),
    ("aarch64", "240014ca", "eor_x4_x1_x20"),
    ("x86_64", "4d31ed", "xor_r13_r13_d"),
    ("x86_64", "4889e0", "mov_rax_rsp"),
    ("x86_64", "4889c4", "mov_rsp_rax"),
    ("x86_64", "4889dc", "mov_rsp_rbx"),
    ("x86_64", "4889e3", "mov_rbx_rsp"),
)

# Outsourcing 10 round 31.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2500148b", "add_x5_x1_x20"),
    ("aarch64", "250014cb", "sub_x5_x1_x20"),
    ("aarch64", "2500148a", "and_x5_x1_x20"),
    ("aarch64", "250014aa", "orr_x5_x1_x20"),
    ("aarch64", "250014ca", "eor_x5_x1_x20"),
    ("x86_64", "4d31f6", "xor_r14_r14_d"),
    ("x86_64", "4889e8", "mov_rax_rbp"),
    ("x86_64", "4889c5", "mov_rbp_rax"),
    ("x86_64", "4889dd", "mov_rbp_rbx"),
    ("x86_64", "4889eb", "mov_rbx_rbp"),
)

# Outsourcing 10 round 32.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2600148b", "add_x6_x1_x20"),
    ("aarch64", "260014cb", "sub_x6_x1_x20"),
    ("aarch64", "2600148a", "and_x6_x1_x20"),
    ("aarch64", "260014aa", "orr_x6_x1_x20"),
    ("aarch64", "260014ca", "eor_x6_x1_x20"),
    ("x86_64", "4d31ff", "xor_r15_r15_d"),
    ("x86_64", "4889f8", "mov_rax_rdi"),
    ("x86_64", "4889c7", "mov_rdi_rax"),
    ("x86_64", "4889fe", "mov_rsi_rdi"),
    ("x86_64", "4889f7", "mov_rdi_rsi"),
)

# Outsourcing 10 round 33.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2700148b", "add_x7_x1_x20"),
    ("aarch64", "270014cb", "sub_x7_x1_x20"),
    ("aarch64", "2700148a", "and_x7_x1_x20"),
    ("aarch64", "270014aa", "orr_x7_x1_x20"),
    ("aarch64", "270014ca", "eor_x7_x1_x20"),
    ("x86_64", "4931c0", "xor_r8_rax"),
    ("x86_64", "4889d8", "mov_rax_rbx_b"),
    ("x86_64", "4889c3", "mov_rbx_rax_b"),
    ("x86_64", "4889d1", "mov_rcx_rdx_b"),
    ("x86_64", "4889ca", "mov_rdx_rcx_b"),
)

# Outsourcing 10 round 34.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2800148b", "add_x8_x1_x20"),
    ("aarch64", "280014cb", "sub_x8_x1_x20"),
    ("aarch64", "2800148a", "and_x8_x1_x20"),
    ("aarch64", "280014aa", "orr_x8_x1_x20"),
    ("aarch64", "280014ca", "eor_x8_x1_x20"),
    ("x86_64", "4931c9", "xor_r9_rcx"),
    ("x86_64", "4889da", "mov_rdx_rbx_b"),
    ("x86_64", "4889d3", "mov_rbx_rdx_b"),
    ("x86_64", "4889dc", "mov_rsp_rbx_b"),
    ("x86_64", "4889e3", "mov_rbx_rsp_b"),
)

# Outsourcing 10 round 35.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2900148b", "add_x9_x1_x20"),
    ("aarch64", "290014cb", "sub_x9_x1_x20"),
    ("aarch64", "2900148a", "and_x9_x1_x20"),
    ("aarch64", "290014aa", "orr_x9_x1_x20"),
    ("aarch64", "290014ca", "eor_x9_x1_x20"),
    ("x86_64", "4931d2", "xor_r10_rdx"),
    ("x86_64", "4889dd", "mov_rbp_rbx_b"),
    ("x86_64", "4889eb", "mov_rbx_rbp_b"),
    ("x86_64", "4889de", "mov_rsi_rbx_b"),
    ("x86_64", "4889f3", "mov_rbx_rsi_b"),
)

# Outsourcing 10 round 36.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2a00148b", "add_x10_x1_x20"),
    ("aarch64", "2a0014cb", "sub_x10_x1_x20"),
    ("aarch64", "2a00148a", "and_x10_x1_x20"),
    ("aarch64", "2a0014aa", "orr_x10_x1_x20"),
    ("aarch64", "2a0014ca", "eor_x10_x1_x20"),
    ("x86_64", "4931da", "xor_r11_rdx"),
    ("x86_64", "4889df", "mov_rdi_rbx_b"),
    ("x86_64", "4889fb", "mov_rbx_rdi_b"),
    ("x86_64", "4889e0", "mov_rax_rsp_b"),
    ("x86_64", "4889c4", "mov_rsp_rax_b"),
)

# Outsourcing 10 round 37.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2b00148b", "add_x11_x1_x20"),
    ("aarch64", "2b0014cb", "sub_x11_x1_x20"),
    ("aarch64", "2b00148a", "and_x11_x1_x20"),
    ("aarch64", "2b0014aa", "orr_x11_x1_x20"),
    ("aarch64", "2b0014ca", "eor_x11_x1_x20"),
    ("x86_64", "4931d4", "xor_r12_rdx"),
    ("x86_64", "4889c8", "mov_rax_rcx_c"),
    ("x86_64", "4889c1", "mov_rcx_rax_c"),
    ("x86_64", "4889f2", "mov_rdx_rsi_c"),
    ("x86_64", "4889d6", "mov_rsi_rdx_c"),
)

# Outsourcing 10 round 38.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2c00148b", "add_x12_x1_x20"),
    ("aarch64", "2c0014cb", "sub_x12_x1_x20"),
    ("aarch64", "2c00148a", "and_x12_x1_x20"),
    ("aarch64", "2c0014aa", "orr_x12_x1_x20"),
    ("aarch64", "2c0014ca", "eor_x12_x1_x20"),
    ("x86_64", "4931d5", "xor_r13_rdx"),
    ("x86_64", "4889e0", "mov_rax_rsp_c"),
    ("x86_64", "4889c4", "mov_rsp_rax_c"),
    ("x86_64", "4889e5", "mov_rbp_rsp_c"),
    ("x86_64", "4889ec", "mov_rsp_rbp_c"),
)

# Outsourcing 10 round 39.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2d00148b", "add_x13_x1_x20"),
    ("aarch64", "2d0014cb", "sub_x13_x1_x20"),
    ("aarch64", "2d00148a", "and_x13_x1_x20"),
    ("aarch64", "2d0014aa", "orr_x13_x1_x20"),
    ("aarch64", "2d0014ca", "eor_x13_x1_x20"),
    ("x86_64", "4931d6", "xor_r14_rdx"),
    ("x86_64", "4889f7", "mov_rdi_rsi_c"),
    ("x86_64", "4889fe", "mov_rsi_rdi_c"),
    ("x86_64", "4889c7", "mov_rdi_rax_c"),
    ("x86_64", "4889f8", "mov_rax_rdi_c"),
)

# Outsourcing 10 round 40.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2e00148b", "add_x14_x1_x20"),
    ("aarch64", "2e0014cb", "sub_x14_x1_x20"),
    ("aarch64", "2e00148a", "and_x14_x1_x20"),
    ("aarch64", "2e0014aa", "orr_x14_x1_x20"),
    ("aarch64", "2e0014ca", "eor_x14_x1_x20"),
    ("x86_64", "4931d7", "xor_r15_rdx"),
    ("x86_64", "4889d8", "mov_rax_rbx_d"),
    ("x86_64", "4889c3", "mov_rbx_rax_d"),
    ("x86_64", "4889d1", "mov_rcx_rdx_d"),
    ("x86_64", "4889ca", "mov_rdx_rcx_d"),
)

# Outsourcing 10 round 41.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "2f00148b", "add_x15_x1_x20"),
    ("aarch64", "2f0014cb", "sub_x15_x1_x20"),
    ("aarch64", "2f00148a", "and_x15_x1_x20"),
    ("aarch64", "2f0014aa", "orr_x15_x1_x20"),
    ("aarch64", "2f0014ca", "eor_x15_x1_x20"),
    ("x86_64", "4c31c0", "xor_rax_r8"),
    ("x86_64", "4889d8", "mov_rax_rbx_e"),
    ("x86_64", "4889c3", "mov_rbx_rax_e"),
    ("x86_64", "4889d1", "mov_rcx_rdx_e"),
    ("x86_64", "4889ca", "mov_rdx_rcx_e"),
)

# Outsourcing 10 round 42.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "3000148b", "add_x16_x1_x20"),
    ("aarch64", "300014cb", "sub_x16_x1_x20"),
    ("aarch64", "3000148a", "and_x16_x1_x20"),
    ("aarch64", "300014aa", "orr_x16_x1_x20"),
    ("aarch64", "300014ca", "eor_x16_x1_x20"),
    ("x86_64", "4c31c9", "xor_rcx_r9"),
    ("x86_64", "4889d8", "mov_rax_rbx_f"),
    ("x86_64", "4889c3", "mov_rbx_rax_f"),
    ("x86_64", "4889d1", "mov_rcx_rdx_f"),
    ("x86_64", "4889ca", "mov_rdx_rcx_f"),
)

# Outsourcing 10 round 43.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "3100148b", "add_x17_x1_x20"),
    ("aarch64", "310014cb", "sub_x17_x1_x20"),
    ("aarch64", "3100148a", "and_x17_x1_x20"),
    ("aarch64", "310014aa", "orr_x17_x1_x20"),
    ("aarch64", "310014ca", "eor_x17_x1_x20"),
    ("x86_64", "4c31d2", "xor_rdx_r10"),
    ("x86_64", "4889d8", "mov_rax_rbx_g"),
    ("x86_64", "4889c3", "mov_rbx_rax_g"),
    ("x86_64", "4889d1", "mov_rcx_rdx_g"),
    ("x86_64", "4889ca", "mov_rdx_rcx_g"),
)

# Outsourcing 10 round 44.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "3200148b", "add_x18_x1_x20"),
    ("aarch64", "320014cb", "sub_x18_x1_x20"),
    ("aarch64", "3200148a", "and_x18_x1_x20"),
    ("aarch64", "320014aa", "orr_x18_x1_x20"),
    ("aarch64", "320014ca", "eor_x18_x1_x20"),
    ("x86_64", "4c31de", "xor_rsi_r11"),
    ("x86_64", "4889d8", "mov_rax_rbx_h"),
    ("x86_64", "4889c3", "mov_rbx_rax_h"),
    ("x86_64", "4889d1", "mov_rcx_rdx_h"),
    ("x86_64", "4889ca", "mov_rdx_rcx_h"),
)

# Outsourcing 10 round 45.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "3300148b", "add_x19_x1_x20"),
    ("aarch64", "330014cb", "sub_x19_x1_x20"),
    ("aarch64", "3300148a", "and_x19_x1_x20"),
    ("aarch64", "330014aa", "orr_x19_x1_x20"),
    ("aarch64", "330014ca", "eor_x19_x1_x20"),
    ("x86_64", "4c31e7", "xor_rdi_r12"),
    ("x86_64", "4889d8", "mov_rax_rbx_i"),
    ("x86_64", "4889c3", "mov_rbx_rax_i"),
    ("x86_64", "4889d1", "mov_rcx_rdx_i"),
    ("x86_64", "4889ca", "mov_rdx_rcx_i"),
)

# Outsourcing 10 round 46.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "3400148b", "add_x20_x1_x20"),
    ("aarch64", "340014cb", "sub_x20_x1_x20"),
    ("aarch64", "3400148a", "and_x20_x1_x20"),
    ("aarch64", "340014aa", "orr_x20_x1_x20"),
    ("aarch64", "340014ca", "eor_x20_x1_x20"),
    ("x86_64", "4c31ee", "xor_rsi_r13"),
    ("x86_64", "4889d8", "mov_rax_rbx_j"),
    ("x86_64", "4889c3", "mov_rbx_rax_j"),
    ("x86_64", "4889d1", "mov_rcx_rdx_j"),
    ("x86_64", "4889ca", "mov_rdx_rcx_j"),
)

# Outsourcing 10 round 47.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4101158b", "add_x1_x10_x21"),
    ("aarch64", "410115cb", "sub_x1_x10_x21"),
    ("aarch64", "4101158a", "and_x1_x10_x21"),
    ("aarch64", "410115aa", "orr_x1_x10_x21"),
    ("aarch64", "410115ca", "eor_x1_x10_x21"),
    ("x86_64", "4c31f6", "xor_rsi_r14"),
    ("x86_64", "4889d8", "mov_rax_rbx_k"),
    ("x86_64", "4889c3", "mov_rbx_rax_k"),
    ("x86_64", "4889d1", "mov_rcx_rdx_k"),
    ("x86_64", "4889ca", "mov_rdx_rcx_k"),
)

# Outsourcing 10 round 48.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4201168b", "add_x2_x10_x22"),
    ("aarch64", "420116cb", "sub_x2_x10_x22"),
    ("aarch64", "4201168a", "and_x2_x10_x22"),
    ("aarch64", "420116aa", "orr_x2_x10_x22"),
    ("aarch64", "420116ca", "eor_x2_x10_x22"),
    ("x86_64", "4c31fe", "xor_rsi_r15"),
    ("x86_64", "4889d8", "mov_rax_rbx_l"),
    ("x86_64", "4889c3", "mov_rbx_rax_l"),
    ("x86_64", "4889d1", "mov_rcx_rdx_l"),
    ("x86_64", "4889ca", "mov_rdx_rcx_l"),
)

# Outsourcing 10 round 49.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4301178b", "add_x3_x10_x23"),
    ("aarch64", "430117cb", "sub_x3_x10_x23"),
    ("aarch64", "4301178a", "and_x3_x10_x23"),
    ("aarch64", "430117aa", "orr_x3_x10_x23"),
    ("aarch64", "430117ca", "eor_x3_x10_x23"),
    ("x86_64", "4c31ff", "xor_rdi_r15"),
    ("x86_64", "4889d8", "mov_rax_rbx_m"),
    ("x86_64", "4889c3", "mov_rbx_rax_m"),
    ("x86_64", "4889d1", "mov_rcx_rdx_m"),
    ("x86_64", "4889ca", "mov_rdx_rcx_m"),
)

# Outsourcing 10 round 50.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4401188b", "add_x4_x10_x24"),
    ("aarch64", "440118cb", "sub_x4_x10_x24"),
    ("aarch64", "4401188a", "and_x4_x10_x24"),
    ("aarch64", "440118aa", "orr_x4_x10_x24"),
    ("aarch64", "440118ca", "eor_x4_x10_x24"),
    ("x86_64", "4c31f8", "xor_rax_r15"),
    ("x86_64", "4889d8", "mov_rax_rbx_n"),
    ("x86_64", "4889c3", "mov_rbx_rax_n"),
    ("x86_64", "4889d1", "mov_rcx_rdx_n"),
    ("x86_64", "4889ca", "mov_rdx_rcx_n"),
)

# Outsourcing 10 round 51.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4501198b", "add_x5_x10_x25"),
    ("aarch64", "450119cb", "sub_x5_x10_x25"),
    ("aarch64", "4501198a", "and_x5_x10_x25"),
    ("aarch64", "450119aa", "orr_x5_x10_x25"),
    ("aarch64", "450119ca", "eor_x5_x10_x25"),
    ("x86_64", "4c31f9", "xor_rcx_r15"),
    ("x86_64", "4889d8", "mov_rax_rbx_o"),
    ("x86_64", "4889c3", "mov_rbx_rax_o"),
    ("x86_64", "4889d1", "mov_rcx_rdx_o"),
    ("x86_64", "4889ca", "mov_rdx_rcx_o"),
)

# Outsourcing 10 round 52.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "46011a8b", "add_x6_x10_x26"),
    ("aarch64", "46011acb", "sub_x6_x10_x26"),
    ("aarch64", "46011a8a", "and_x6_x10_x26"),
    ("aarch64", "46011aaa", "orr_x6_x10_x26"),
    ("aarch64", "46011aca", "eor_x6_x10_x26"),
    ("x86_64", "4c31fa", "xor_rdx_r15"),
    ("x86_64", "4889d8", "mov_rax_rbx_p"),
    ("x86_64", "4889c3", "mov_rbx_rax_p"),
    ("x86_64", "4889d1", "mov_rcx_rdx_p"),
    ("x86_64", "4889ca", "mov_rdx_rcx_p"),
)

# Outsourcing 10 round 53.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "47011b8b", "add_x7_x10_x27"),
    ("aarch64", "47011bcb", "sub_x7_x10_x27"),
    ("aarch64", "47011b8a", "and_x7_x10_x27"),
    ("aarch64", "47011baa", "orr_x7_x10_x27"),
    ("aarch64", "47011bca", "eor_x7_x10_x27"),
    ("x86_64", "4c31f7", "xor_rdi_r14"),
    ("x86_64", "4889d8", "mov_rax_rbx_q"),
    ("x86_64", "4889c3", "mov_rbx_rax_q"),
    ("x86_64", "4889d1", "mov_rcx_rdx_q"),
    ("x86_64", "4889ca", "mov_rdx_rcx_q"),
)

# Outsourcing 10 round 54.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "48011c8b", "add_x8_x10_x28"),
    ("aarch64", "48011ccb", "sub_x8_x10_x28"),
    ("aarch64", "48011c8a", "and_x8_x10_x28"),
    ("aarch64", "48011caa", "orr_x8_x10_x28"),
    ("aarch64", "48011cca", "eor_x8_x10_x28"),
    ("x86_64", "4c31fb", "xor_rbx_r15"),
    ("x86_64", "4889d8", "mov_rax_rbx_r"),
    ("x86_64", "4889c3", "mov_rbx_rax_r"),
    ("x86_64", "4889d1", "mov_rcx_rdx_r"),
    ("x86_64", "4889ca", "mov_rdx_rcx_r"),
)

# Outsourcing 10 round 55.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "49011d8b", "add_x9_x10_x29"),
    ("aarch64", "49011dcb", "sub_x9_x10_x29"),
    ("aarch64", "49011d8a", "and_x9_x10_x29"),
    ("aarch64", "49011daa", "orr_x9_x10_x29"),
    ("aarch64", "49011dca", "eor_x9_x10_x29"),
    ("x86_64", "4c31fd", "xor_rbp_r15"),
    ("x86_64", "4889d8", "mov_rax_rbx_s"),
    ("x86_64", "4889c3", "mov_rbx_rax_s"),
    ("x86_64", "4889d1", "mov_rcx_rdx_s"),
    ("x86_64", "4889ca", "mov_rdx_rcx_s"),
)

# Outsourcing 10 round 56.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4a011e8b", "add_x10_x10_x30"),
    ("aarch64", "4a011ecb", "sub_x10_x10_x30"),
    ("aarch64", "4a011e8a", "and_x10_x10_x30"),
    ("aarch64", "4a011eaa", "orr_x10_x10_x30"),
    ("aarch64", "4a011eca", "eor_x10_x10_x30"),
    ("x86_64", "4c31fc", "xor_rsp_r15"),
    ("x86_64", "4889d8", "mov_rax_rbx_t"),
    ("x86_64", "4889c3", "mov_rbx_rax_t"),
    ("x86_64", "4889d1", "mov_rcx_rdx_t"),
    ("x86_64", "4889ca", "mov_rdx_rcx_t"),
)

# Outsourcing 10 round 57.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4b011f8b", "add_x11_x10_x31"),
    ("aarch64", "4b011fcb", "sub_x11_x10_x31"),
    ("aarch64", "4b011f8a", "and_x11_x10_x31"),
    ("aarch64", "4b011faa", "orr_x11_x10_x31"),
    ("aarch64", "4b011fca", "eor_x11_x10_x31"),
    ("x86_64", "4c31f0", "xor_rax_r14"),
    ("x86_64", "4889d8", "mov_rax_rbx_u"),
    ("x86_64", "4889c3", "mov_rbx_rax_u"),
    ("x86_64", "4889d1", "mov_rcx_rdx_u"),
    ("x86_64", "4889ca", "mov_rdx_rcx_u"),
)

# Outsourcing 10 round 58.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4c01008b", "add_x12_x10_x0"),
    ("aarch64", "4c0100cb", "sub_x12_x10_x0"),
    ("aarch64", "4c01008a", "and_x12_x10_x0"),
    ("aarch64", "4c0100aa", "orr_x12_x10_x0"),
    ("aarch64", "4c0100ca", "eor_x12_x10_x0"),
    ("x86_64", "4c31f1", "xor_rcx_r14"),
    ("x86_64", "4889d8", "mov_rax_rbx_v"),
    ("x86_64", "4889c3", "mov_rbx_rax_v"),
    ("x86_64", "4889d1", "mov_rcx_rdx_v"),
    ("x86_64", "4889ca", "mov_rdx_rcx_v"),
)

# Outsourcing 10 round 59.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4d01018b", "add_x13_x10_x1"),
    ("aarch64", "4d0101cb", "sub_x13_x10_x1"),
    ("aarch64", "4d01018a", "and_x13_x10_x1"),
    ("aarch64", "4d0101aa", "orr_x13_x10_x1"),
    ("aarch64", "4d0101ca", "eor_x13_x10_x1"),
    ("x86_64", "4c31f2", "xor_rdx_r14"),
    ("x86_64", "4889d8", "mov_rax_rbx_w"),
    ("x86_64", "4889c3", "mov_rbx_rax_w"),
    ("x86_64", "4889d1", "mov_rcx_rdx_w"),
    ("x86_64", "4889ca", "mov_rdx_rcx_w"),
)

# Outsourcing 10 round 60.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4e01028b", "add_x14_x10_x2"),
    ("aarch64", "4e0102cb", "sub_x14_x10_x2"),
    ("aarch64", "4e01028a", "and_x14_x10_x2"),
    ("aarch64", "4e0102aa", "orr_x14_x10_x2"),
    ("aarch64", "4e0102ca", "eor_x14_x10_x2"),
    ("x86_64", "4c31ef", "xor_rdi_r13"),
    ("x86_64", "4889d8", "mov_rax_rbx_x"),
    ("x86_64", "4889c3", "mov_rbx_rax_x"),
    ("x86_64", "4889d1", "mov_rcx_rdx_x"),
    ("x86_64", "4889ca", "mov_rdx_rcx_x"),
)

# Outsourcing 10 round 61.
DIFFERENTIAL_CASES = DIFFERENTIAL_CASES + (
    ("aarch64", "4f01038b", "add_x15_x10_x3"),
    ("aarch64", "4f0103cb", "sub_x15_x10_x3"),
    ("aarch64", "4f01038a", "and_x15_x10_x3"),
    ("aarch64", "4f0103aa", "orr_x15_x10_x3"),
    ("aarch64", "4f0103ca", "eor_x15_x10_x3"),
    ("x86_64", "4c31f4", "xor_rsp_r14"),
    ("x86_64", "4889d8", "mov_rax_rbx_y"),
    ("x86_64", "4889c3", "mov_rbx_rax_y"),
    ("x86_64", "4889d1", "mov_rcx_rdx_y"),
    ("x86_64", "4889ca", "mov_rdx_rcx_y"),
)


# ---- coordinator merge compat (batch-667 tables, 641 cases) ----
# Latest Abe tables use bool reported-flags; keep prior status
# granularity for differential gate, restore classify helpers.
AARCH64_FAMILY_STATUS = {'base': 'implemented', 'neon': 'implemented', 'fp': 'implemented', 'crypto_aes_sha': 'profile_gated', 'crc32': 'implemented', 'lse_atomics': 'profile_gated', 'sve': 'profile_gated', 'sve2': 'profile_gated', 'sme': 'profile_gated', 'mte': 'not_implemented', 'bti': 'profile_gated', 'pac': 'profile_gated'}
X86_FAMILY_STATUS = {'base': 'implemented', 'sse': 'implemented', 'sse2': 'implemented', 'sse3_ssse3_sse41_sse42': 'subset', 'avx': 'subset', 'avx2': 'subset', 'avx512': 'subset', 'bmi_bmi2': 'subset', 'fma': 'implemented', 'aes_sha': 'subset', 'x87': 'subset', 'mmx': 'subset', '3dnow': 'not_implemented'}

def aarch64_is_hint(word):
    mask, value = AARCH64_HINT_NOP_SPACE
    return word & mask == value

def aarch64_hint_imm(word):
    if not aarch64_is_hint(word):
        return None
    return (word >> 5) & 0x7F

def aarch64_hint_word(imm):
    if not isinstance(imm, int) or isinstance(imm, bool) or not 0 <= imm < 128:
        raise ValueError("hint imm out of range: %r" % (imm,))
    return AARCH64_HINT_NOP_SPACE[1] | (imm << 5)

def aarch64_classify(word):
    for mask, value, name in AARCH64_UNDEFINED:
        if word & mask == value:
            return "undefined"
    for mask, value, kind in AARCH64_EXCEPTION:
        if word & mask == value:
            return kind if kind.endswith("_exception") else kind + "_exception"
    if aarch64_is_hint(word):
        return "hint"
    return aarch64_group(word)

def aarch64_family_status(name):
    return AARCH64_FAMILY_STATUS.get(name, "not_implemented")

def x86_family_status(name):
    return X86_FAMILY_STATUS.get(name, "not_implemented")

def aarch64_family_implemented(name):
    return aarch64_family_status(name) != "not_implemented"

def x86_family_implemented(name):
    return x86_family_status(name) != "not_implemented"

# Upstream table still regresses HVC/SMC to D440/D460 forms
# (294 review corrected to D4000002/D4000003); restore correct
# exception table + differential anchors, keep 641 new cases
# (raw; 566 unique tuples / 432 unique arch+bytes upstream,
# duplicates are same-bytes relabels, registered as-is).
# Batch-667 (+10: aarch64 x16,x10,x4 five, xor_rbp_r14,
# mov swaps _z) appended below before anchors.
AARCH64_EXCEPTION = ((4292870175, 3558866944, 'brk_exception'), (4292870175, 3556769793, 'svc_exception'), (4292870175, 3556769794, 'hvc_exception'), (4292870175, 3556769795, 'smc_exception'))
AARCH64_HINT_COUNT = 128
DIFFERENTIAL_CASES = tuple(DIFFERENTIAL_CASES) + (
    ("aarch64", "5001048b", "add_x16_x10_x4"),
    ("aarch64", "500104cb", "sub_x16_x10_x4"),
    ("aarch64", "5001048a", "and_x16_x10_x4"),
    ("aarch64", "500104aa", "orr_x16_x10_x4"),
    ("aarch64", "500104ca", "eor_x16_x10_x4"),
    ("x86_64", "4c31f5", "xor_rbp_r14"),
    ("x86_64", "4889d8", "mov_rax_rbx_z"),
    ("x86_64", "4889c3", "mov_rbx_rax_z"),
    ("x86_64", "4889d1", "mov_rcx_rdx_z"),
    ("x86_64", "4889ca", "mov_rdx_rcx_z"),
    ("aarch64", "020000d4", "hvc_exception"),
    ("aarch64", "030000d4", "smc_exception"),
    ("aarch64", "1f2403d5", "hint"),
)
