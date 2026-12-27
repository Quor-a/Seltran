; arm64_int_mla_golden.s — AdvSIMD 整数乘加/乘/多项式乘官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 "MUL (vector)" / "MLA (vector)" / "MLS (vector)" / "PMUL (vector)" 位图、
;       LLVM MC test/MC/AArch64/neon-mul-div-instructions.s 与 neon-mla-mls-instructions.s
;       的 ; CHECK: encoding: [0x..,0x..,0x..,0x..] 原文锚点、ISA Database mul 条目
;       基值 0x0E209C00 与位模式 0|Q|0|01110|size|1|Rm|10011|1|Rn|Rd。
; 统一位图 0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd
;   opcode=10000 ADD/SUB (U), 10010 MLA/MLS (U), 10011 MUL/PMUL (U);
;   size=11 官方 RESERVED, PMUL 仅 8B/16B。见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [LLVM MC neon-mul-div-instructions.s] 6 个 MUL 原文锚点 ----
    mul v0.8b, v1.8b, v2.8b  ; 0E229C20
    mul v0.16b, v1.16b, v2.16b  ; 4E229C20
    mul v0.4h, v1.4h, v2.4h  ; 0E629C20
    mul v0.8h, v1.8h, v2.8h  ; 4E629C20
    mul v0.2s, v1.2s, v2.2s  ; 0EA29C20
    mul v0.4s, v1.4s, v2.4s  ; 4EA29C20
    ; ---- [LLVM MC neon-mla-mls-instructions.s] 12 个 MLA/MLS 原文锚点 ----
    mla v0.8b, v1.8b, v2.8b  ; 0E229420
    mla v0.16b, v1.16b, v2.16b  ; 4E229420
    mla v0.4h, v1.4h, v2.4h  ; 0E629420
    mla v0.8h, v1.8h, v2.8h  ; 4E629420
    mla v0.2s, v1.2s, v2.2s  ; 0EA29420
    mla v0.4s, v1.4s, v2.4s  ; 4EA29420
    mls v0.8b, v1.8b, v2.8b  ; 2E229420
    mls v0.16b, v1.16b, v2.16b  ; 6E229420
    mls v0.4h, v1.4h, v2.4h  ; 2E629420
    mls v0.8h, v1.8h, v2.8h  ; 6E629420
    mls v0.2s, v1.2s, v2.2s  ; 2EA29420
    mls v0.4s, v1.4s, v2.4s  ; 6EA29420
    ; ---- [LLVM MC neon-mul-div-instructions.s] 2 个 PMUL 原文锚点 ----
    pmul v17.8b, v31.8b, v16.8b  ; 2E309FF1
    pmul v0.16b, v1.16b, v2.16b  ; 6E229C20
    ; ---- [位图] 6 助记符 × 6 合法排列, 非平凡寄存器号 ----
    add v11.8b, v3.8b, v7.8b  ; 0E27846B
    add v18.16b, v8.16b, v10.16b  ; 4E2A8512
    add v25.4h, v13.4h, v13.4h  ; 0E6D85B9
    add v1.8h, v18.8h, v16.8h  ; 4E708641
    add v8.2s, v23.2s, v19.2s  ; 0EB386E8
    add v15.4s, v28.4s, v22.4s  ; 4EB6878F
    sub v22.8b, v2.8b, v25.8b  ; 2E398456
    sub v29.16b, v7.16b, v28.16b  ; 6E3C84FD
    sub v5.4h, v12.4h, v0.4h  ; 2E608585
    sub v12.8h, v17.8h, v3.8h  ; 6E63862C
    sub v19.2s, v22.2s, v6.2s  ; 2EA686D3
    sub v26.4s, v27.4s, v9.4s  ; 6EA9877A
    mla v2.8b, v1.8b, v12.8b  ; 0E2C9422
    mla v9.16b, v6.16b, v15.16b  ; 4E2F94C9
    mla v16.4h, v11.4h, v18.4h  ; 0E729570
    mla v23.8h, v16.8h, v21.8h  ; 4E759617
    mla v30.2s, v21.2s, v24.2s  ; 0EB896BE
    mla v6.4s, v26.4s, v27.4s  ; 4EBB9746
    mls v13.8b, v0.8b, v30.8b  ; 2E3E940D
    mls v20.16b, v5.16b, v2.16b  ; 6E2294B4
    mls v27.4h, v10.4h, v5.4h  ; 2E65955B
    mls v3.8h, v15.8h, v8.8h  ; 6E6895E3
    mls v10.2s, v20.2s, v11.2s  ; 2EAB968A
    mls v17.4s, v25.4s, v14.4s  ; 6EAE9731
    mul v24.8b, v30.8b, v17.8b  ; 0E319FD8
    mul v0.16b, v4.16b, v20.16b  ; 4E349C80
    mul v7.4h, v9.4h, v23.4h  ; 0E779D27
    mul v14.8h, v14.8h, v26.8h  ; 4E7A9DCE
    mul v21.2s, v19.2s, v29.2s  ; 0EBD9E75
    mul v28.4s, v24.4s, v1.4s  ; 4EA19F1C
    pmul v4.8b, v29.8b, v4.8b  ; 2E249FA4
    pmul v11.16b, v3.16b, v7.16b  ; 6E279C6B
    ; ---- [位图] Rn/Rm/Rd 上限与 Q/U 组合 ----
    mul v31.16b, v31.16b, v31.16b  ; 4E3F9FFF
    mls v0.8h, v31.8h, v0.8h  ; 6E6097E0
    mla v17.4s, v0.4s, v31.4s  ; 4EBF9411
    pmul v31.16b, v31.16b, v31.16b  ; 6E3F9FFF
    sub v31.8b, v0.8b, v0.8b  ; 2E20841F
    add v3.4h, v19.4h, v7.4h  ; 0E678663
