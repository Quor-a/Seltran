; arm64_fp16_golden.s — FEAT_FP16 标量 hN 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word)。
; 来源: LLVM MC test/MC/AArch64/arm64-fp-encoding.s 的 "; FP16:" encoding 行、
;       ISA Database fmul/fsqrt 条目基值、Arm DDI 0487 C2.2.3 VFPExpandImm、
;       Arm DDI 0602 "FADD (scalar)" 的 ftype 与 esize = 8 << UInt(ftype EOR '10')。
; 位图与 ftype=11 判定见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [MC] FP 2-source 九个 opcode (h1,h2,h3) ----
    fmul h1, h2, h3
    fdiv h1, h2, h3
    fadd h1, h2, h3
    fsub h1, h2, h3
    fmax h1, h2, h3
    fmin h1, h2, h3
    fmaxnm h1, h2, h3
    fminnm h1, h2, h3
    fnmul h1, h2, h3
    ; ---- [MC] FP 1-source 四个 opcode (h1,h2) ----
    fmov h1, h2
    fabs h1, h2
    fneg h1, h2
    fsqrt h1, h2
    ; ---- [位图] FP 3-source 四变体 (h1,h2,h3,h4) ----
    fmadd h1, h2, h3, h4
    fmsub h1, h2, h3, h4
    fnmadd h1, h2, h3, h4
    fnmsub h1, h2, h3, h4
    ; ---- [VFPExpandImm] FMOV immediate (N=16) ----
    fmov h1, #1.0
    fmov h1, #2.0
    fmov h1, #-3.5
    ; ---- [MC / 位图] FP 比较与条件 ----
    fcmp h1, h2
    fcmp h1, #0.0
    fcmpe h1, h2
    fcmpe h1, #0.0
    fccmp h1, h2, #0, eq
    fccmpe h1, h2, #0, eq
    fcsel h1, h2, h3, eq
    fcsel h1, h2, h3, ne
    ; ---- [位图] FP <-> 整数转换 ----
    scvtf h1, w2
    scvtf h1, x2
    ucvtf h1, w2
    fcvtzs w2, h1
    fcvtzs x2, h1
    fcvtzu w2, h1
