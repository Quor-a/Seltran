; arm64_fp16_byelem_golden.s — FEAT_FP16 by element 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: LLVM r255010 "[AArch64] Add ARMv8.2-A FP16 vector instructions" 新增的
;       test/MC/AArch64/neon-2velem.s 与 neon-scalar-by-elem.s 的 ; CHECK: encoding 行、
;       ISA Database fmla/fmul 条目基值 (0x0F001000 / 0x0F009000 / 0x5F001000 / 0x5F009000)、
;       Arm DDI 0602 "FMLA (by element)" / "FMUL (by element)" 的 Vector/Scalar half 位图。
; 位图 0 Q U 01111 00 L M Rm opcode(4) H 0 Rn Rd (向量) /
;      0 1 U 11111 00 L M Rm opcode(4) H 0 Rn Rd (标量), index=UInt(H:L:M), 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [r255010 / neon-2velem.s] 8 个向量 by-element 原文锚点 ----
    fmla v0.4h, v1.4h, v2.h[2]
    fmla v3.8h, v8.8h, v2.h[1]
    fmls v0.4h, v1.4h, v2.h[2]
    fmls v3.8h, v8.8h, v2.h[1]
    fmul v0.4h, v1.4h, v2.h[2]
    fmul v0.8h, v1.8h, v2.h[2]
    fmulx v0.4h, v1.4h, v2.h[2]
    fmulx v0.8h, v1.8h, v2.h[2]
    ; ---- [r255010 / neon-scalar-by-elem.s] 4 个标量变索引原文锚点 ----
    fmla h0, h1, v1.h[5]
    fmls h2, h3, v4.h[5]
    fmul h0, h1, v1.h[5]
    fmulx h6, h2, v8.h[5]
    ; ---- [位图] index 0..7 全覆盖 (H:L:M 三位)、Q/U、Rm 上限、非平凡寄存器号 ----
    fmul v0.4h, v1.4h, v2.h[0]  ; 0F029020
    fmul v0.4h, v1.4h, v3.h[1]  ; 0F139020
    fmul v0.4h, v1.4h, v4.h[2]  ; 0F249020
    fmul v0.4h, v1.4h, v5.h[3]  ; 0F359020
    fmul v0.4h, v1.4h, v6.h[4]  ; 0F069820
    fmul v0.4h, v1.4h, v7.h[5]  ; 0F179820
    fmul v0.4h, v1.4h, v8.h[6]  ; 0F289820
    fmul v0.4h, v1.4h, v9.h[7]  ; 0F399820
    fmla v4.8h, v3.8h, v15.h[0]  ; 4F0F1064
    fmla v4.8h, v3.8h, v14.h[1]  ; 4F1E1064
    fmla v4.8h, v3.8h, v13.h[2]  ; 4F2D1064
    fmla v4.8h, v3.8h, v12.h[3]  ; 4F3C1064
    fmla v4.8h, v3.8h, v11.h[4]  ; 4F0B1864
    fmla v4.8h, v3.8h, v10.h[5]  ; 4F1A1864
    fmla v4.8h, v3.8h, v9.h[6]  ; 4F291864
    fmla v4.8h, v3.8h, v8.h[7]  ; 4F381864
    fmulx h6, h5, v0.h[0]  ; 7F0090A6
    fmls h30, h31, v15.h[7]  ; 5F3F5BFE
    fmls v30.4h, v31.4h, v15.h[7]  ; 0F3F5BFE
    fmulx v8.8h, v7.8h, v0.h[7]  ; 6F3098E8
