; arm64_fp16_reduce_golden.s — FEAT_FP16 across lanes / 标量 pairwise 缩减官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: LLVM r255010 "[AArch64] Add ARMv8.2-A FP16 vector instructions" 新增的
;       test/MC/AArch64/neon-across.s 8 个 ; CHECK 行与
;       test/MC/AArch64/neon-scalar-reduce-pairwise.s 的 faddp h18, v3.2h 锚点、
;       Arm DDI 0602 "FMAXV" Half-precision 位图与 "FADDP (scalar)"、
;       ISA Database fminv 条目基值 0x0EB0F800。
; 位图 0 Q 0 01110 00 11000 0 opcode(4) 10 Rn Rd (across) /
;      0 1 0 11110 00 11000 01101 10 Rn Rd (scalar pairwise), 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [r255010 / neon-across.s] 8 个 across 原文锚点 ----
    fmaxnmv h0, v1.4h  ; 0E30C820
    fminnmv h0, v1.4h  ; 0EB0C820
    fmaxv h0, v1.4h  ; 0E30F820
    fminv h0, v1.4h  ; 0EB0F820
    fmaxnmv h0, v1.8h  ; 4E30C820
    fminnmv h0, v1.8h  ; 4EB0C820
    fmaxv h0, v1.8h  ; 4E30F820
    fminv h0, v1.8h  ; 4EB0F820
    ; ---- [r255010 / neon-scalar-reduce-pairwise.s] 标量 pairwise 原文锚点 ----
    faddp h18, v3.2h  ; 5E30D872
    ; ---- [位图] Q/min/opcode 组合、Rn/Rd 全覆盖到 31 ----
    fmaxnmv h20, v10.4h  ; 0E30C954
    fminnmv h22, v13.8h  ; 4EB0C9B6
    fmaxv h24, v16.4h  ; 0E30FA18
    fminv h26, v19.8h  ; 4EB0FA7A
    fmaxv h31, v31.8h  ; 4E30FBFF
    fminnmv h0, v31.4h  ; 0EB0CBE0
    faddp h0, v0.2h  ; 5E30D800
    faddp h31, v31.2h  ; 5E30DBFF
    faddp h7, v19.2h  ; 5E30DA67
