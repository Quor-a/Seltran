; arm64_fp16_vector_golden.s — FEAT_FP16 Advanced SIMD three same 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word)。
; 来源: LLVM MC test/MC/AArch64/neon-add-sub-instructions.s 的 fadd/fsub 4h/8h encoding 行、
;       LLVM Phabricator rL255010 "[AArch64] Add ARMv8.2-A FP16 vector instructions" 的
;       21 个 ; CHECK: encoding 锚点、ISA Database fadd/fmul 条目基值、
;       Arm DDI 0602 "FADD (vector)" Half-precision 位图与 Advanced SIMD three same opcode 表。
; 位图 0 Q A 01110 U 10 Rm opcode(6) Rn Rd 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [rL255010] 21 个 FP16 向量 three-same opcode (v0.4h, v0.4h, v0.4h) ----
    faddp v0.4h, v0.4h, v0.4h
    fadd v0.4h, v0.4h, v0.4h
    fcmeq v0.4h, v0.4h, v0.4h
    fcmge v0.4h, v0.4h, v0.4h
    fcmgt v0.4h, v0.4h, v0.4h
    fdiv v0.4h, v0.4h, v0.4h
    fmaxnmp v0.4h, v0.4h, v0.4h
    fmaxnm v0.4h, v0.4h, v0.4h
    fmaxp v0.4h, v0.4h, v0.4h
    fmax v0.4h, v0.4h, v0.4h
    fminnmp v0.4h, v0.4h, v0.4h
    fminnm v0.4h, v0.4h, v0.4h
    fminp v0.4h, v0.4h, v0.4h
    fmin v0.4h, v0.4h, v0.4h
    fmla v0.4h, v0.4h, v0.4h
    fmls v0.4h, v0.4h, v0.4h
    fmulx v0.4h, v0.4h, v0.4h
    fmul v0.4h, v0.4h, v0.4h
    frecps v0.4h, v0.4h, v0.4h
    frsqrts v0.4h, v0.4h, v0.4h
    fsub v0.4h, v0.4h, v0.4h
    ; ---- [LLVM MC neon-add-sub-instructions.s] fadd/fsub 4h/8h 4 个原文锚点 ----
    fadd v0.4h, v1.4h, v2.4h
    fadd v0.8h, v1.8h, v2.8h
    fsub v0.4h, v1.4h, v2.4h
    fsub v0.8h, v1.8h, v2.8h
    ; ---- [位图] 8h 排列、非平凡寄存器号、pair 组 ----
    fmul v3.8h, v4.8h, v5.8h
    fdiv v6.8h, v7.8h, v8.8h
    fmla v9.8h, v10.8h, v11.8h
    fmls v12.8h, v13.8h, v14.8h
    faddp v15.8h, v16.8h, v17.8h
    fmaxp v18.8h, v19.8h, v20.8h
    fminp v21.8h, v22.8h, v23.8h
    fmaxnmp v24.8h, v25.8h, v26.8h
    fminnmp v27.8h, v28.8h, v29.8h
    fcmgt v30.4h, v31.4h, v0.4h
    frecps v0.8h, v1.8h, v2.8h
