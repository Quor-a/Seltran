; arm64_ldst_lane_golden.s — AdvSIMD single structure / lane 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word)。
; 来源: LLVM MC test/MC/AArch64/neon-simd-ldst-one-elem.s 的 encoding 行、
;       ISA Database ld3 条目基值、Arm DDI 0487/0602 "LD1..LD4 (single structure)" 位图。
; 位图与 lane index 编码规则见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [MC] LD1 四种宽度, 7 个原文锚点中的前 4 个 ----
    ld1 {v0.b}[9], [x0]
    ld1 {v15.h}[7], [x15]
    ld1 {v31.s}[3], [sp]
    ld1 {v0.d}[1], [x0]
    ; ---- [MC] LD2 三种宽度 (余下 3 个原文锚点) ----
    ld2 {v0.b, v1.b}[9], [x0]
    ld2 {v15.h, v16.h}[7], [x15]
    ld2 {v31.s, v0.s}[3], [sp]
    ; ---- [位图] ST1..ST4 同一张 opcode/R 表 ----
    st1 {v0.b}[9], [x0]
    st1 {v0.s}[3], [x0]
    st2 {v0.h, v1.h}[7], [x0]
    st3 {v0.d, v1.d, v2.d}[1], [x0]
    st4 {v0.s, v1.s, v2.s, v3.s}[3], [x0]
    ; ---- [ISA Database ld3] 6 个基值, lane index = 0 ----
    ld3 {v0.s, v1.s, v2.s}[0], [x0]
    ld3 {v0.d, v1.d, v2.d}[0], [x0]
    ld3 {v0.b, v1.b, v2.b}[0], [x0], #3
    ld3 {v0.h, v1.h, v2.h}[0], [x0], #6
    ld3 {v0.s, v1.s, v2.s}[0], [x0], #12
    ld3 {v0.d, v1.d, v2.d}[0], [x0], #24
    ; ---- [位图] 后索引立即数 = selem*ebytes / 寄存器后索引 ----
    ld1 {v0.b}[0], [x0], #1
    ld1 {v0.h}[0], [x0], #2
    ld1 {v0.s}[0], [x0], #4
    ld1 {v0.d}[0], [x0], #8
    ld2 {v0.b, v1.b}[0], [x0], #2
    ld3 {v0.b, v1.b, v2.b}[0], [x0], #3
    ld4 {v0.b, v1.b, v2.b, v3.b}[0], [x0], #4
    ld2 {v0.b, v1.b}[0], [x0], x3
    st3 {v0.s, v1.s, v2.s}[0], [x0], x4
