; arm64_ldst_replicate_golden.s — LD1R..LD4R 广播形式官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word)。
; 来源: LLVM MC test/MC/AArch64/neon-simd-ldst-one-elem.s 的 encoding 行、
;       ISA Database ld2r 条目基值、Arm DDI 0487/0602 LDNR shared decode。
; 位图与 replicate 判定见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [MC] LD1R 8 种 size:Q 排列 ----
    ld1r {v0.16b}, [x0]
    ld1r {v15.8h}, [x15]
    ld1r {v31.4s}, [sp]
    ld1r {v0.2d}, [x0]
    ld1r {v0.8b}, [x0]
    ld1r {v15.4h}, [x15]
    ld1r {v31.2s}, [sp]
    ld1r {v0.1d}, [x0]
    ; ---- [MC] LD2R 8 种排列 ----
    ld2r {v0.16b, v1.16b}, [x0]
    ld2r {v15.8h, v16.8h}, [x15]
    ld2r {v31.4s, v0.4s}, [sp]
    ld2r {v0.2d, v1.2d}, [x0]
    ld2r {v0.8b, v1.8b}, [x0]
    ld2r {v15.4h, v16.4h}, [x15]
    ld2r {v31.2s, v0.2s}, [sp]
    ld2r {v31.1d, v0.1d}, [sp]
    ; ---- [MC / 位图] LD3R 8 种排列 ----
    ld3r {v0.16b, v1.16b, v2.16b}, [x0]
    ld3r {v15.8h, v16.8h, v17.8h}, [x15]
    ld3r {v31.4s, v0.4s, v1.4s}, [sp]
    ld3r {v0.2d, v1.2d, v2.2d}, [x0]
    ld3r {v0.8b, v1.8b, v2.8b}, [x0]
    ld3r {v15.4h, v16.4h, v17.4h}, [x15]
    ld3r {v31.2s, v0.2s, v1.2s}, [sp]
    ld3r {v31.1d, v0.1d, v1.1d}, [sp]
    ; ---- [MC / 位图] LD4R 8 种排列 ----
    ld4r {v0.16b, v1.16b, v2.16b, v3.16b}, [x0]
    ld4r {v15.8h, v16.8h, v17.8h, v18.8h}, [x15]
    ld4r {v31.4s, v0.4s, v1.4s, v2.4s}, [sp]
    ld4r {v0.2d, v1.2d, v2.2d, v3.2d}, [x0]
    ld4r {v0.8b, v1.8b, v2.8b, v3.8b}, [x0]
    ld4r {v15.4h, v16.4h, v17.4h, v18.4h}, [x15]
    ld4r {v31.2s, v0.2s, v1.2s, v2.2s}, [sp]
    ld4r {v31.1d, v0.1d, v1.1d, v2.1d}, [sp]
    ; ---- [MC] 后索引: 立即数 = selem*ebytes / 寄存器 ----
    ld1r {v0.16b}, [x0], #1
    ld2r {v0.16b, v1.16b}, [x0], #2
    ld3r {v0.16b, v1.16b, v2.16b}, [x0], x9
    ld4r {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #4
    ; ---- [ISA Database ld2r] 立即数/寄存器后索引基值 ----
    ld2r {v0.8b, v1.8b}, [x0], #2
    ld2r {v0.8b, v1.8b}, [x0], x0
