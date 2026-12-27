; arm64_fmov_general_golden.s — FMOV (general) 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 "FMOV (general)" 位图与 Decode 的 opcode<2:1>:rmode 分派
;       ('11 00' FMOV / '11 01' FMOV D[1] / '11 11' FJCVTZS)、官方 Syntax 的 10 种形式、
;       LLVM MC basic-a64-instructions.s 的 // CHECK: encoding: [..] 原文锚点 7 条、
;       ISA Database fmov_2 的 Instruction Forms 基值 0x1E260000 / 0x1E270000 /
;       0x1EE60000 / 0x9EE60000 / 0x1EE70000、mlirformat fpint.rs 的 00/110 FMOV 条目。
; 统一位图 sf 0 0 11110 ftype 1 rmode(2) opcode(3) 000000 Rn Rd
;   -> (w & 0x7F20FC00)==0x1E200000; 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [LLVM MC basic-a64-instructions.s] 7 个原文 encoding 锚点 ----
    fmov w3, s9  ; 1E260123
    fmov s9, w3  ; 1E270069
    fmov x20, d31  ; 9E6603F4
    fmov d1, x15  ; 9E6701E1
    fmov x3, v12.d[1]  ; 9EAE0183
    fmov v1.d[1], x19  ; 9EAF0261
    fmov v3.d[1], xzr  ; 9EAF03E3
    ; ---- [ISA Database fmov_2] 5 个 Instruction Forms 基值 (Rn=Rd=0) ----
    fmov w0, s0  ; 1E260000
    fmov s0, w0  ; 1E270000
    fmov w0, h0  ; 1EE60000
    fmov x0, h0  ; 9EE60000
    fmov h0, w0  ; 1EE70000
    ; ---- [官方 Syntax 10 种形式] × 7 组寄存器号 (含 0/31 边界) ----
    fmov w0, s0  ; 1E260000
    fmov w2, s1  ; 1E260022
    fmov w9, s3  ; 1E260069
    fmov w19, s7  ; 1E2600F3
    fmov w31, s15  ; 1E2601FF
    fmov w16, s30  ; 1E2603D0
    fmov w31, s31  ; 1E2603FF
    fmov s0, w0  ; 1E270000
    fmov s2, w1  ; 1E270022
    fmov s9, w3  ; 1E270069
    fmov s19, w7  ; 1E2700F3
    fmov s31, w15  ; 1E2701FF
    fmov s16, w30  ; 1E2703D0
    fmov s31, w31  ; 1E2703FF
    fmov x0, d0  ; 9E660000
    fmov x2, d1  ; 9E660022
    fmov x9, d3  ; 9E660069
    fmov x19, d7  ; 9E6600F3
    fmov x31, d15  ; 9E6601FF
    fmov x16, d30  ; 9E6603D0
    fmov x31, d31  ; 9E6603FF
    fmov d0, x0  ; 9E670000
    fmov d2, x1  ; 9E670022
    fmov d9, x3  ; 9E670069
    fmov d19, x7  ; 9E6700F3
    fmov d31, x15  ; 9E6701FF
    fmov d16, x30  ; 9E6703D0
    fmov d31, x31  ; 9E6703FF
    fmov w0, h0  ; 1EE60000
    fmov w2, h1  ; 1EE60022
    fmov w9, h3  ; 1EE60069
    fmov w19, h7  ; 1EE600F3
    fmov w31, h15  ; 1EE601FF
    fmov w16, h30  ; 1EE603D0
    fmov w31, h31  ; 1EE603FF
    fmov x0, h0  ; 9EE60000
    fmov x2, h1  ; 9EE60022
    fmov x9, h3  ; 9EE60069
    fmov x19, h7  ; 9EE600F3
    fmov x31, h15  ; 9EE601FF
    fmov x16, h30  ; 9EE603D0
    fmov x31, h31  ; 9EE603FF
    fmov h0, w0  ; 1EE70000
    fmov h2, w1  ; 1EE70022
    fmov h9, w3  ; 1EE70069
    fmov h19, w7  ; 1EE700F3
    fmov h31, w15  ; 1EE701FF
    fmov h16, w30  ; 1EE703D0
    fmov h31, w31  ; 1EE703FF
    fmov h0, x0  ; 9EE70000
    fmov h2, x1  ; 9EE70022
    fmov h9, x3  ; 9EE70069
    fmov h19, x7  ; 9EE700F3
    fmov h31, x15  ; 9EE701FF
    fmov h16, x30  ; 9EE703D0
    fmov h31, x31  ; 9EE703FF
    fmov x0, v0.d[1]  ; 9EAE0000
    fmov x2, v1.d[1]  ; 9EAE0022
    fmov x9, v3.d[1]  ; 9EAE0069
    fmov x19, v7.d[1]  ; 9EAE00F3
    fmov x31, v15.d[1]  ; 9EAE01FF
    fmov x16, v30.d[1]  ; 9EAE03D0
    fmov x31, v31.d[1]  ; 9EAE03FF
    fmov v0.d[1], x0  ; 9EAF0000
    fmov v2.d[1], x1  ; 9EAF0022
    fmov v9.d[1], x3  ; 9EAF0069
    fmov v19.d[1], x7  ; 9EAF00F3
    fmov v31.d[1], x15  ; 9EAF01FF
    fmov v16.d[1], x30  ; 9EAF03D0
    fmov v31.d[1], x31  ; 9EAF03FF
    ; ---- [位图] D[1] 与 XZR / WZR 组合 ----
    fmov v3.d[1], xzr  ; 9EAF03E3
    fmov v31.d[1], xzr  ; 9EAF03FF
    fmov x31, v0.d[1]  ; 9EAE001F
    fmov w31, s0  ; 1E26001F
