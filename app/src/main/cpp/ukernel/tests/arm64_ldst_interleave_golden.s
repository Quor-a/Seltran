; arm64_ldst_interleave_golden.s — LD2/3/4·ST2/3/4 交织结构官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word)。
; 来源: LLVM MC test/MC/AArch64/neon-simd-ldst-multi-elem.s 的 encoding 行、
;       Arm DDI 0487/0602 "LD1/LD2/LD3/LD4 (multiple structures)" shared decode。
; 位图与 (rpt,selem) 表见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [MC] LD2 三种排列 / 两种基址 ----
    ld2 {v0.16b, v1.16b}, [x0]
    ld2 {v15.8h, v16.8h}, [x15]
    ld2 {v31.4s, v0.4s}, [sp]
    ; ---- [MC] LD3 ----
    ld3 {v0.16b, v1.16b, v2.16b}, [x0]
    ld3 {v15.8h, v16.8h, v17.8h}, [x15]
    ld3 {v31.4s, v0.4s, v1.4s}, [sp]
    ; ---- [MC] LD4 ----
    ld4 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0]
    ld4 {v15.8h, v16.8h, v17.8h, v18.8h}, [x15]
    ld4 {v31.4s, v0.4s, v1.4s, v2.4s}, [sp]
    ; ---- [MC] ST2 ----
    st2 {v0.2d, v1.2d}, [x0]
    st2 {v15.8h, v16.8h}, [x15]
    st2 {v31.4s, v0.4s}, [sp]
    ; ---- [MC] ST3 ----
    st3 {v0.2d, v1.2d, v2.2d}, [x0]
    st3 {v15.8h, v16.8h, v17.8h}, [x15]
    st3 {v31.4s, v0.4s, v1.4s}, [sp]
    ; ---- [MC] ST4 ----
    st4 {v0.2d, v1.2d, v2.2d, v3.2d}, [x0]
    st4 {v15.8h, v16.8h, v17.8h, v18.8h}, [x15]
    st4 {v31.4s, v0.4s, v1.4s, v2.4s}, [sp]
    ; ---- [位图] 64 位向量排列 (Q=0) ----
    ld2 {v0.8b, v1.8b}, [x0]
    st3 {v0.4h, v1.4h, v2.4h}, [x0]
    ld4 {v0.2s, v1.2s, v2.2s, v3.2s}, [x0]
    ; ---- [MC] 1D 排列在 LD1 多寄存器下合法 (官方 shared decode: selem==1) ----
    st1 {v0.1d, v1.1d}, [x0]
    ; ---- [位图] 后索引: 立即数 = rpt*selem*(datasize/8) / 寄存器 ----
    ld2 {v0.16b, v1.16b}, [x0], #32
    st3 {v0.16b, v1.16b, v2.16b}, [x0], #48
    ld2 {v0.16b, v1.16b}, [x0], x3
    st4 {v0.8b, v1.8b, v2.8b, v3.8b}, [x0], #32
