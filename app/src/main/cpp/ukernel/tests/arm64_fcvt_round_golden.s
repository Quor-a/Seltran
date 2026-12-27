; arm64_fcvt_round_golden.s — FP <-> 整数转换 12 助记符 / 5 种舍入官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 "FCVTAS (scalar)" / "FCVTPS (scalar)" / "FCVTNS (scalar SIMD&FP)" 位图、
;       ISA Database fcvtas / fcvtps / fcvtzs 条目的 Instruction Forms 基值、
;       mlirformat fpint.rs 的 rmode/opcode 表 (00/000 FCVTNS, 01/000 FCVTPS,
;       10/000 FCVTMS, 11/000 FCVTZS, 00/100 FCVTAS; opcode 末位 1 为无符号)。
; 统一位图 sf 0 0 11110 ftype 1 rmode(2) opcode(3) 000000 Rn Rd
;   -> (w & 0x7F20FC00)==0x1E200000; 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [ISA Database / Arm 官方] 显式锚点基值 ----
    fcvtas w0, s0  ; 1E240000
    fcvtas w0, h0  ; 1EE40000
    fcvtps w0, s0  ; 1E280000
    fcvtps x0, s0  ; 9E280000
    fcvtps w0, d0  ; 1E680000
    fcvtps x0, d0  ; 9E680000
    fcvtps w0, h0  ; 1EE80000
    fcvtps x0, h0  ; 9EE80000
    fcvtzs w0, s0  ; 1E380000
    fcvtzs w0, h0  ; 1EF80000
    fcvtzs x0, h0  ; 9EF80000
    fcvtns w0, s0  ; 1E200000
    fcvtms w0, s0  ; 1E300000
    scvtf s0, w0  ; 1E220000
    ucvtf s0, w0  ; 1E230000
    ; ---- [位图] 12 助记符 × ftype(S/D/H) × sf(W/X) 组合 ----
    scvtf s0, w0  ; 1E220000
    scvtf s0, x0  ; 9E220000
    scvtf d0, w0  ; 1E620000
    scvtf d0, x0  ; 9E620000
    scvtf h0, w0  ; 1EE20000
    scvtf h0, x0  ; 9EE20000
    ucvtf s0, w0  ; 1E230000
    ucvtf s0, x0  ; 9E230000
    ucvtf d0, w0  ; 1E630000
    ucvtf d0, x0  ; 9E630000
    ucvtf h0, w0  ; 1EE30000
    ucvtf h0, x0  ; 9EE30000
    fcvtns w0, s0  ; 1E200000
    fcvtns x0, s0  ; 9E200000
    fcvtns w0, d0  ; 1E600000
    fcvtns x0, d0  ; 9E600000
    fcvtns w0, h0  ; 1EE00000
    fcvtns x0, h0  ; 9EE00000
    fcvtnu w0, s0  ; 1E210000
    fcvtnu x0, s0  ; 9E210000
    fcvtnu w0, d0  ; 1E610000
    fcvtnu x0, d0  ; 9E610000
    fcvtnu w0, h0  ; 1EE10000
    fcvtnu x0, h0  ; 9EE10000
    fcvtps w0, s0  ; 1E280000
    fcvtps x0, s0  ; 9E280000
    fcvtps w0, d0  ; 1E680000
    fcvtps x0, d0  ; 9E680000
    fcvtps w0, h0  ; 1EE80000
    fcvtps x0, h0  ; 9EE80000
    fcvtpu w0, s0  ; 1E290000
    fcvtpu x0, s0  ; 9E290000
    fcvtpu w0, d0  ; 1E690000
    fcvtpu x0, d0  ; 9E690000
    fcvtpu w0, h0  ; 1EE90000
    fcvtpu x0, h0  ; 9EE90000
    fcvtms w0, s0  ; 1E300000
    fcvtms x0, s0  ; 9E300000
    fcvtms w0, d0  ; 1E700000
    fcvtms x0, d0  ; 9E700000
    fcvtms w0, h0  ; 1EF00000
    fcvtms x0, h0  ; 9EF00000
    fcvtmu w0, s0  ; 1E310000
    fcvtmu x0, s0  ; 9E310000
    fcvtmu w0, d0  ; 1E710000
    fcvtmu x0, d0  ; 9E710000
    fcvtmu w0, h0  ; 1EF10000
    fcvtmu x0, h0  ; 9EF10000
    fcvtzs w0, s0  ; 1E380000
    fcvtzs x0, s0  ; 9E380000
    fcvtzs w0, d0  ; 1E780000
    fcvtzs x0, d0  ; 9E780000
    fcvtzs w0, h0  ; 1EF80000
    fcvtzs x0, h0  ; 9EF80000
    fcvtzu w0, s0  ; 1E390000
    fcvtzu x0, s0  ; 9E390000
    fcvtzu w0, d0  ; 1E790000
    fcvtzu x0, d0  ; 9E790000
    fcvtzu w0, h0  ; 1EF90000
    fcvtzu x0, h0  ; 9EF90000
    fcvtas w0, s0  ; 1E240000
    fcvtas x0, s0  ; 9E240000
    fcvtas w0, d0  ; 1E640000
    fcvtas x0, d0  ; 9E640000
    fcvtas w0, h0  ; 1EE40000
    fcvtas x0, h0  ; 9EE40000
    fcvtau w0, s0  ; 1E250000
    fcvtau x0, s0  ; 9E250000
    fcvtau w0, d0  ; 1E650000
    fcvtau x0, d0  ; 9E650000
    fcvtau w0, h0  ; 1EE50000
    fcvtau x0, h0  ; 9EE50000
    ; ---- [位图] Rn/Rd 上限与非平凡寄存器号 ----
    scvtf s7, w3  ; 1E220067
    ucvtf d14, x8  ; 9E63010E
    fcvtns w21, h13  ; 1EE001B5
    fcvtnu x28, s18  ; 9E21025C
    fcvtps w4, d23  ; 1E6802E4
    fcvtpu x11, h28  ; 9EE9038B
    fcvtms w18, s2  ; 1E300052
    fcvtmu x25, d7  ; 9E7100F9
    fcvtzs w1, h12  ; 1EF80181
    fcvtzu x8, s17  ; 9E390228
    fcvtas w15, d22  ; 1E6402CF
    fcvtau x22, h27  ; 9EE50376
    fcvtas x31, h31  ; 9EE403FF
    fcvtau w0, s31  ; 1E2503E0
    fcvtpu x7, d19  ; 9E690267
    fcvtzs x31, s0  ; 9E38001F
