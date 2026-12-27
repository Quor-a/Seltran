; arm64_ldst_fma_golden.s — AdvSIMD LD1/ST1 多结构 / FP 3-source / 2-source 补 opcode
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word)。
; 来源: LLVM MC neon-simd-ldst-multi-elem.s (ST1/LD1 官方 encoding)、
;       LLVM MC arm64-fp-encoding.s (fmadd/fnmadd/fnmsub/fnmul official encoding)、
;       QEMU a64.decode (FP 3-source 位模式)、Arm DDI 0487/0602 位图、ISA Database。
; 位图见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [MC neon-simd-ldst-multi-elem.s] ST1 单寄存器 8 种排列 ----
    st1 {v0.16b}, [x0]
    st1 {v15.8h}, [x15]
    st1 {v31.4s}, [sp]
    st1 {v0.2d}, [x0]
    st1 {v0.8b}, [x0]
    st1 {v15.4h}, [x15]
    st1 {v31.2s}, [sp]
    st1 {v0.1d}, [x0]
    ; ---- [MC] ST1 双寄存器 ----
    st1 {v0.16b, v1.16b}, [x0]
    st1 {v15.8h, v16.8h}, [x15]
    st1 {v31.4s, v0.4s}, [sp]
    st1 {v0.8b, v1.8b}, [x0]
    ; ---- [位图] ST1 三/四寄存器 (opcode 0110/0010) ----
    st1 {v0.16b, v1.16b, v2.16b}, [x0]
    st1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0]
    ; ---- [MC] LD1 单/双寄存器 ----
    ld1 {v0.16b}, [x0]
    ld1 {v15.8h}, [x15]
    ld1 {v31.4s}, [sp]
    ld1 {v0.2d}, [x0]
    ld1 {v0.8b}, [x0]
    ld1 {v15.4h}, [x15]
    ld1 {v0.16b, v1.16b}, [x0]
    ; ---- [位图] 后索引: 立即数 Rm=31 / 寄存器 Rm=xN ----
    ld1 {v0.16b}, [x0], #16
    st1 {v0.8b}, [x0], #8
    ld1 {v0.16b}, [x0], x2
    st1 {v0.8b, v1.8b}, [x0], #16
    ; ---- [MC arm64-fp-encoding.s / QEMU a64.decode] FP 3-source ----
    fmadd s1, s2, s3, s4
    fmadd d1, d2, d3, d4
    fmsub s1, s2, s3, s4
    fmsub d1, d2, d3, d4
    fnmadd s1, s2, s3, s4
    fnmadd d1, d2, d3, d4
    fnmsub s1, s2, s3, s4
    fnmsub d1, d2, d3, d4
    ; ---- [MC / 2-source opcode 表] FMAXNM/FMINNM/FNMUL ----
    fmaxnm s1, s2, s3
    fmaxnm d1, d2, d3
    fminnm s1, s2, s3
    fminnm d1, d2, d3
    fnmul s1, s2, s3
    fnmul d1, d2, d3
