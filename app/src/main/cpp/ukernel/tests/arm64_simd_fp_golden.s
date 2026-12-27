; arm64_simd_fp_golden.s — LLVM MC / Arm DDI 0487 / ISA Database 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word)。
; 位图与来源见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [MC neon-add-sub-instructions.s] Advanced SIMD 整数 three same ----
    add v0.8b, v1.8b, v2.8b
    add v0.16b, v1.16b, v2.16b
    add v0.4h, v1.4h, v2.4h
    add v0.8h, v1.8h, v2.8h
    add v0.2s, v1.2s, v2.2s
    add v0.4s, v1.4s, v2.4s
    add v0.2d, v1.2d, v2.2d
    sub v0.16b, v1.16b, v2.16b
    sub v0.2d, v1.2d, v2.2d
    ; ---- [MC neon-add-sub-instructions.s] Advanced SIMD FP three same ----
    fadd v0.2s, v1.2s, v2.2s
    fadd v0.4s, v1.4s, v2.4s
    fadd v0.2d, v1.2d, v2.2d
    fsub v0.2s, v1.2s, v2.2s
    fsub v0.4s, v1.4s, v2.4s
    fsub v0.2d, v1.2d, v2.2d
    ; ---- [MC neon-simd-copy.s] Advanced SIMD copy ----
    ins v20.s[0], w30
    ins v1.d[1], x7
    smov w1, v0.b[15]
    smov x14, v6.h[4]
    umov w1, v0.b[15]
    umov w14, v6.h[4]
    umov x0, v0.d[0]
    ; ---- [MC arm64-fp-encoding.s] 标量 FP 2-source / 1-source ----
    fadd s1, s2, s3
    fadd d1, d2, d3
    fdiv s1, s2, s3
    fdiv d1, d2, d3
    fmax s1, s2, s3
    fabs s1, s2
    fabs d1, d2
    ; ---- [ISA Database / Arm DDI 0487 位图] 配套变体 ----
    fmul s1, s2, s3
    fsub s1, s2, s3
    fmov s1, s2
    fneg s1, s2
    scvtf s0, w0
    scvtf d0, x0
    ucvtf s0, w0
    fcvtzs w0, s0
    fcvtzs x0, d0
    fcvtzu w0, s0
