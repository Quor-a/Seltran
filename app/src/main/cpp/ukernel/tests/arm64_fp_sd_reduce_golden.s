; arm64_fp_sd_reduce_golden.s — FP S across / S·D 标量 pairwise 缩减官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: LLVM r255010 "[AArch64] Add ARMv8.2-A FP16 vector instructions" 中
;       test/MC/AArch64/neon-across.s 的 4 个 S 变体 ; CHECK 行与
;       test/MC/AArch64/neon-scalar-reduce-pairwise.s 的 faddp s19/d20 锚点、
;       ISA Database fmaxv/fminv 条目基值 0x6E30F800 与 0x6EB0F800、
;       Arm DDI 0602 "FMAXV" Single-precision 位图 (sz::Q=='01') 与 "FADDP (scalar)"。
; 位图 0 1 1 01110 00 11000 0 opcode(4) 10 Rn Rd (S across) /
;      0 1 U 11110 0 sz 11000 01101 10 Rn Rd (标量 pairwise), 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [r255010 / neon-across.s + ISA Database 基值] 4 个 S across 原文锚点 ----
    fmaxnmv s0, v1.4s  ; 6E30C820
    fminnmv s0, v1.4s  ; 6EB0C820
    fmaxv s0, v1.4s  ; 6E30F820
    fminv s0, v1.4s  ; 6EB0F820
    ; ---- [r255010 / neon-scalar-reduce-pairwise.s] 2 个标量 pairwise 原文锚点 ----
    faddp s19, v2.2s  ; 7E30D853
    faddp d20, v1.2d  ; 7E70D834
    ; ---- [位图] min/opcode、Rn/Rd 上限与非平凡寄存器号 ----
    fmaxnmv s11, v7.4s  ; 6E30C8EB
    fminnmv s15, v12.4s  ; 6EB0C98F
    fmaxv s19, v17.4s  ; 6E30FA33
    fminv s23, v22.4s  ; 6EB0FAD7
    fmaxv s31, v31.4s  ; 6E30FBFF
    fminnmv s0, v31.4s  ; 6EB0CBE0
    fmaxnmv s1, v0.4s  ; 6E30C801
    faddp h18, v3.2h  ; 5E30D872
    faddp s0, v0.2s  ; 7E30D800
    faddp s31, v31.2s  ; 7E30DBFF
    faddp s7, v19.2s  ; 7E30DA67
    faddp d0, v0.2d  ; 7E70D800
    faddp d31, v31.2d  ; 7E70DBFF
    faddp d9, v17.2d  ; 7E70DA29
