; arm64_fp_pair_golden.s — FP 标量 pairwise (FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP) 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 "FMAXP (scalar)" / "FADDP (scalar)" 位图、
;       ISA_A64_xml_A_profile-2024-06 的 fmaxnmp_advsimd_pair / fminp_advsimd_pair 位图表、
;       ISA Database fmaxp 条目基值 0x5E30F800 (FMAXP H,2H) 与 0x7E30F800 (FMAXP S,2S)、
;       LLVM r255010 neon-scalar-reduce-pairwise.s 的 3 个 faddp 原文锚点、
;       LLVM D2299 NeonI_ScalarPair_SD_sizes<...,0b01101,"faddp",0> 定义。
; 统一位图 0 1 U 11110 0 o1 sz 11000 0 opcode(4) 10 Rn Rd
;   -> (w & 0xDE3F0C00)==0x5E300800; U=bit29, o1=bit23, sz=bit22, opcode=bits15:12,
;   opcode: 1101=FADDP / 1100=NM 组 / 1111=普通组, 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [r255010 / neon-scalar-reduce-pairwise.s] 3 个 FADDP 原文锚点 ----
    faddp h18, v3.2h  ; 5E30D872
    faddp s19, v2.2s  ; 7E30D853
    faddp d20, v1.2d  ; 7E70D834
    ; ---- [ISA Database / Arm 位图] 5 个助记符的官方基值 (Rn=Rd=0) ----
    faddp h0, v0.2h  ; 5E30D800
    fmaxp h0, v0.2h  ; 5E30F800
    fminp h0, v0.2h  ; 5EB0F800
    fmaxnmp h0, v0.2h  ; 5E30C800
    fminnmp h0, v0.2h  ; 5EB0C800
    fmaxp s0, v0.2s  ; 7E30F800
    fminp s0, v0.2s  ; 7EB0F800
    fmaxnmp s0, v0.2s  ; 7E30C800
    fminnmp s0, v0.2s  ; 7EB0C800
    fmaxp d0, v0.2d  ; 7E70F800
    fminp d0, v0.2d  ; 7EF0F800
    fmaxnmp d0, v0.2d  ; 7E70C800
    fminnmp d0, v0.2d  ; 7EF0C800
    faddp s0, v0.2s  ; 7E30D800
    faddp d0, v0.2d  ; 7E70D800
    ; ---- [位图] 5 助记符 × H/S/D 全覆盖、Rn/Rd 上限与非平凡寄存器号 ----
    faddp h7, v3.2h  ; 5E30D867
    faddp s10, v4.2s  ; 7E30D88A
    faddp d13, v5.2d  ; 7E70D8AD
    fmaxnmp h16, v6.2h  ; 5E30C8D0
    fmaxnmp s19, v7.2s  ; 7E30C8F3
    fmaxnmp d22, v8.2d  ; 7E70C916
    fminnmp h25, v9.2h  ; 5EB0C939
    fminnmp s28, v10.2s  ; 7EB0C95C
    fminnmp d1, v11.2d  ; 7EF0C961
    fmaxp h4, v12.2h  ; 5E30F984
    fmaxp s7, v13.2s  ; 7E30F9A7
    fmaxp d10, v14.2d  ; 7E70F9CA
    fminp h13, v15.2h  ; 5EB0F9ED
    fminp s16, v16.2s  ; 7EB0FA10
    fminp d19, v17.2d  ; 7EF0FA33
    fminnmp d31, v31.2d  ; 7EF0CBFF
    fmaxp s0, v31.2s  ; 7E30FBE0
    fminp h16, v15.2h  ; 5EB0F9F0
    fmaxnmp d7, v19.2d  ; 7E70CA67
