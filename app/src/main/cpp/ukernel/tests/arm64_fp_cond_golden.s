; arm64_fp_cond_golden.s — FP 立即数/比较/条件选择/FSQRT 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word)。
; 来源: LLVM MC test/MC/AArch64/arm64-fp-encoding.s、QEMU handle_fmovi 补丁、
;       Arm DDI 0487 C2.2.3 / C7 位图、ISA Database、mlirformat fcmp.rs。
; 位图见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- FMOV (scalar, immediate): imm8 = VFPExpandImm 逆运算 ----
    fmov s0, #1.0
    fmov s0, #2.0
    fmov s0, #0.5
    fmov s0, #-2.0
    fmov d0, #1.0
    fmov d0, #0.125
    ; ---- FCMP / FCMPE (含 #0.0) ----
    fcmp s0, s1
    fcmp d0, d1
    fcmp s0, #0.0
    fcmp d0, #0.0
    fcmpe s0, s1
    fcmpe d0, d1
    ; ---- FCSEL (cond 在 bits15:12) ----
    fcsel s1, s2, s3, eq
    fcsel d1, d2, d3, ne
    fcsel s1, s2, s3, gt
    ; ---- FCCMP / FCCMPE (bits11:10=01, nzcv 在 bits3:0) ----
    fccmp s1, s2, #0, eq
    fccmpe s1, s2, #0, eq
    fccmp d1, d2, #5, ne
    fccmpe d1, d2, #15, gt
    ; ---- FSQRT (FP 1-source 组 opc6=3) ----
    fsqrt s1, s2
    fsqrt d1, d2
