; arm64_ext_dup_abd_golden.s — AdvSIMD EXT/DUP/ABD/FABD 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 "EXT"/"SABD"/"SABA"/"UABD"/"UABA"/"FABD (vector)"/
;       "DUP (element)"/"DUP (general)" 位图、Decode 与 Assembler Symbols,
;       Arm DDI 0487 C7.2.41 (DUP general) / C3.8.x SIMD 指令总表,
;       LLVM MC test/MC/AArch64/neon-extract.s (4) / neon-aba-abd.s (28) /
;       neon-simd-copy.s (14 个 DUP) 的 46 个 // CHECK: encoding: [..] 原文锚点。
; EXT: 0 Q 1 01110 000 Rm 0 imm4 0 Rn Rd, Q==0 && imm4[3]==1 UNDEFINED。
; ABD/ABA: 0 Q U 01110 size 1 Rm opcode(5) 1 Rn Rd,
;   opcode(5)=01110/01111, size==11 UNDEFINED。
; FABD: S/D 0 Q 1 01110 1 sz 1 Rm 110101 Rn Rd (sz:Q=='10' UNDEFINED);
;   FP16 0 Q 1 01110 1 10 Rm 000101 Rn Rd。
; DUP: copy 类 0x0E000400 的 imm4=0000 (element) / 0001 (general) 子类。
; 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [LLVM MC] 46 个原文 encoding 锚点 ----
    ext v0.8b, v1.8b, v2.8b, #3  ; 2E021820
    ext v0.16b, v1.16b, v2.16b, #3  ; 6E021820
    ext v0.8b, v1.8b, v2.8b, #7  ; 2E023820
    ext v0.16b, v1.16b, v2.16b, #15  ; 6E027820
    uaba v0.8b, v1.8b, v2.8b  ; 2E227C20
    uaba v0.16b, v1.16b, v2.16b  ; 6E227C20
    uaba v0.4h, v1.4h, v2.4h  ; 2E627C20
    uaba v0.8h, v1.8h, v2.8h  ; 6E627C20
    uaba v0.2s, v1.2s, v2.2s  ; 2EA27C20
    uaba v0.4s, v1.4s, v2.4s  ; 6EA27C20
    saba v0.8b, v1.8b, v2.8b  ; 0E227C20
    saba v0.16b, v1.16b, v2.16b  ; 4E227C20
    saba v0.4h, v1.4h, v2.4h  ; 0E627C20
    saba v0.8h, v1.8h, v2.8h  ; 4E627C20
    saba v0.2s, v1.2s, v2.2s  ; 0EA27C20
    saba v0.4s, v1.4s, v2.4s  ; 4EA27C20
    uabd v0.8b, v1.8b, v2.8b  ; 2E227420
    uabd v0.16b, v1.16b, v2.16b  ; 6E227420
    uabd v0.4h, v1.4h, v2.4h  ; 2E627420
    uabd v0.8h, v1.8h, v2.8h  ; 6E627420
    uabd v0.2s, v1.2s, v2.2s  ; 2EA27420
    uabd v0.4s, v1.4s, v2.4s  ; 6EA27420
    sabd v0.8b, v1.8b, v2.8b  ; 0E227420
    sabd v0.16b, v1.16b, v2.16b  ; 4E227420
    sabd v0.4h, v1.4h, v2.4h  ; 0E627420
    sabd v0.8h, v1.8h, v2.8h  ; 4E627420
    sabd v0.2s, v1.2s, v2.2s  ; 0EA27420
    sabd v0.4s, v1.4s, v2.4s  ; 4EA27420
    fabd v0.4h, v1.4h, v2.4h  ; 2EC21420
    fabd v0.2s, v1.2s, v2.2s  ; 2EA2D420
    fabd v31.4s, v15.4s, v16.4s  ; 6EB0D5FF
    fabd v7.2d, v8.2d, v25.2d  ; 6EF9D507
    dup v1.8b, v2.b[2]  ; 0E050441
    dup v11.4h, v7.h[7]  ; 0E1E04EB
    dup v17.2s, v20.s[0]  ; 0E040691
    dup v1.16b, v2.b[2]  ; 4E050441
    dup v11.8h, v7.h[7]  ; 4E1E04EB
    dup v17.4s, v20.s[0]  ; 4E040691
    dup v5.2d, v1.d[1]  ; 4E180425
    dup v1.8b, w1  ; 0E010C21
    dup v11.4h, w14  ; 0E020DCB
    dup v17.2s, w30  ; 0E040FD1
    dup v1.16b, w2  ; 4E010C41
    dup v11.8h, w16  ; 4E020E0B
    dup v17.4s, w28  ; 4E040F91
    dup v5.2d, x0  ; 4E080C05
    ; ---- [官方位图] EXT: Q × imm4 边界 × Rn/Rm/Rd ----
    ext v0.8b, v1.8b, v2.8b, #0  ; 2E020020
    ext v31.8b, v9.8b, v7.8b, #0  ; 2E07013F
    ext v15.8b, v31.8b, v15.8b, #0  ; 2E0F03EF
    ext v0.8b, v1.8b, v2.8b, #3  ; 2E021820
    ext v31.8b, v9.8b, v7.8b, #3  ; 2E07193F
    ext v15.8b, v31.8b, v15.8b, #3  ; 2E0F1BEF
    ext v0.8b, v1.8b, v2.8b, #7  ; 2E023820
    ext v31.8b, v9.8b, v7.8b, #7  ; 2E07393F
    ext v15.8b, v31.8b, v15.8b, #7  ; 2E0F3BEF
    ext v0.16b, v1.16b, v2.16b, #0  ; 6E020020
    ext v31.16b, v9.16b, v7.16b, #0  ; 6E07013F
    ext v15.16b, v31.16b, v15.16b, #0  ; 6E0F03EF
    ext v0.16b, v1.16b, v2.16b, #7  ; 6E023820
    ext v31.16b, v9.16b, v7.16b, #7  ; 6E07393F
    ext v15.16b, v31.16b, v15.16b, #7  ; 6E0F3BEF
    ext v0.16b, v1.16b, v2.16b, #15  ; 6E027820
    ext v31.16b, v9.16b, v7.16b, #15  ; 6E07793F
    ext v15.16b, v31.16b, v15.16b, #15  ; 6E0F7BEF
    ; ---- [官方位图] SABA/UABA/SABD/UABD: 4 × Q × 3 size × Rn/Rm/Rd ----
    sabd v0.8b, v1.8b, v2.8b  ; 0E227420
    sabd v31.8b, v9.8b, v7.8b  ; 0E27753F
    sabd v15.8b, v31.8b, v15.8b  ; 0E2F77EF
    sabd v0.4h, v1.4h, v2.4h  ; 0E627420
    sabd v31.4h, v9.4h, v7.4h  ; 0E67753F
    sabd v15.4h, v31.4h, v15.4h  ; 0E6F77EF
    sabd v0.2s, v1.2s, v2.2s  ; 0EA27420
    sabd v31.2s, v9.2s, v7.2s  ; 0EA7753F
    sabd v15.2s, v31.2s, v15.2s  ; 0EAF77EF
    sabd v0.16b, v1.16b, v2.16b  ; 4E227420
    sabd v31.16b, v9.16b, v7.16b  ; 4E27753F
    sabd v15.16b, v31.16b, v15.16b  ; 4E2F77EF
    sabd v0.8h, v1.8h, v2.8h  ; 4E627420
    sabd v31.8h, v9.8h, v7.8h  ; 4E67753F
    sabd v15.8h, v31.8h, v15.8h  ; 4E6F77EF
    sabd v0.4s, v1.4s, v2.4s  ; 4EA27420
    sabd v31.4s, v9.4s, v7.4s  ; 4EA7753F
    sabd v15.4s, v31.4s, v15.4s  ; 4EAF77EF
    uabd v0.8b, v1.8b, v2.8b  ; 2E227420
    uabd v31.8b, v9.8b, v7.8b  ; 2E27753F
    uabd v15.8b, v31.8b, v15.8b  ; 2E2F77EF
    uabd v0.4h, v1.4h, v2.4h  ; 2E627420
    uabd v31.4h, v9.4h, v7.4h  ; 2E67753F
    uabd v15.4h, v31.4h, v15.4h  ; 2E6F77EF
    uabd v0.2s, v1.2s, v2.2s  ; 2EA27420
    uabd v31.2s, v9.2s, v7.2s  ; 2EA7753F
    uabd v15.2s, v31.2s, v15.2s  ; 2EAF77EF
    uabd v0.16b, v1.16b, v2.16b  ; 6E227420
    uabd v31.16b, v9.16b, v7.16b  ; 6E27753F
    uabd v15.16b, v31.16b, v15.16b  ; 6E2F77EF
    uabd v0.8h, v1.8h, v2.8h  ; 6E627420
    uabd v31.8h, v9.8h, v7.8h  ; 6E67753F
    uabd v15.8h, v31.8h, v15.8h  ; 6E6F77EF
    uabd v0.4s, v1.4s, v2.4s  ; 6EA27420
    uabd v31.4s, v9.4s, v7.4s  ; 6EA7753F
    uabd v15.4s, v31.4s, v15.4s  ; 6EAF77EF
    saba v0.8b, v1.8b, v2.8b  ; 0E227C20
    saba v31.8b, v9.8b, v7.8b  ; 0E277D3F
    saba v15.8b, v31.8b, v15.8b  ; 0E2F7FEF
    saba v0.4h, v1.4h, v2.4h  ; 0E627C20
    saba v31.4h, v9.4h, v7.4h  ; 0E677D3F
    saba v15.4h, v31.4h, v15.4h  ; 0E6F7FEF
    saba v0.2s, v1.2s, v2.2s  ; 0EA27C20
    saba v31.2s, v9.2s, v7.2s  ; 0EA77D3F
    saba v15.2s, v31.2s, v15.2s  ; 0EAF7FEF
    saba v0.16b, v1.16b, v2.16b  ; 4E227C20
    saba v31.16b, v9.16b, v7.16b  ; 4E277D3F
    saba v15.16b, v31.16b, v15.16b  ; 4E2F7FEF
    saba v0.8h, v1.8h, v2.8h  ; 4E627C20
    saba v31.8h, v9.8h, v7.8h  ; 4E677D3F
    saba v15.8h, v31.8h, v15.8h  ; 4E6F7FEF
    saba v0.4s, v1.4s, v2.4s  ; 4EA27C20
    saba v31.4s, v9.4s, v7.4s  ; 4EA77D3F
    saba v15.4s, v31.4s, v15.4s  ; 4EAF7FEF
    uaba v0.8b, v1.8b, v2.8b  ; 2E227C20
    uaba v31.8b, v9.8b, v7.8b  ; 2E277D3F
    uaba v15.8b, v31.8b, v15.8b  ; 2E2F7FEF
    uaba v0.4h, v1.4h, v2.4h  ; 2E627C20
    uaba v31.4h, v9.4h, v7.4h  ; 2E677D3F
    uaba v15.4h, v31.4h, v15.4h  ; 2E6F7FEF
    uaba v0.2s, v1.2s, v2.2s  ; 2EA27C20
    uaba v31.2s, v9.2s, v7.2s  ; 2EA77D3F
    uaba v15.2s, v31.2s, v15.2s  ; 2EAF7FEF
    uaba v0.16b, v1.16b, v2.16b  ; 6E227C20
    uaba v31.16b, v9.16b, v7.16b  ; 6E277D3F
    uaba v15.16b, v31.16b, v15.16b  ; 6E2F7FEF
    uaba v0.8h, v1.8h, v2.8h  ; 6E627C20
    uaba v31.8h, v9.8h, v7.8h  ; 6E677D3F
    uaba v15.8h, v31.8h, v15.8h  ; 6E6F7FEF
    uaba v0.4s, v1.4s, v2.4s  ; 6EA27C20
    uaba v31.4s, v9.4s, v7.4s  ; 6EA77D3F
    uaba v15.4s, v31.4s, v15.4s  ; 6EAF7FEF
    ; ---- [官方位图] FABD (S/D 与 FP16) ----
    fabd v0.2s, v1.2s, v2.2s  ; 2EA2D420
    fabd v31.2s, v9.2s, v7.2s  ; 2EA7D53F
    fabd v15.2s, v31.2s, v15.2s  ; 2EAFD7EF
    fabd v0.4s, v1.4s, v2.4s  ; 6EA2D420
    fabd v31.4s, v9.4s, v7.4s  ; 6EA7D53F
    fabd v15.4s, v31.4s, v15.4s  ; 6EAFD7EF
    fabd v0.2d, v1.2d, v2.2d  ; 6EE2D420
    fabd v31.2d, v9.2d, v7.2d  ; 6EE7D53F
    fabd v15.2d, v31.2d, v15.2d  ; 6EEFD7EF
    fabd v0.4h, v1.4h, v2.4h  ; 2EC21420
    fabd v31.4h, v9.4h, v7.4h  ; 2EC7153F
    fabd v15.4h, v31.4h, v15.4h  ; 2ECF17EF
    fabd v0.8h, v1.8h, v2.8h  ; 6EC21420
    fabd v31.8h, v9.8h, v7.8h  ; 6EC7153F
    fabd v15.8h, v31.8h, v15.8h  ; 6ECF17EF
    ; ---- [官方位图] DUP (element): Q × esize × lane 边界 × Rn/Rd ----
    dup v1.8b, v2.b[0]  ; 0E010441
    dup v15.8b, v31.b[0]  ; 0E0107EF
    dup v1.8b, v2.b[7]  ; 0E0F0441
    dup v15.8b, v31.b[7]  ; 0E0F07EF
    dup v1.8b, v2.b[15]  ; 0E1F0441
    dup v15.8b, v31.b[15]  ; 0E1F07EF
    dup v1.4h, v2.h[0]  ; 0E020441
    dup v15.4h, v31.h[0]  ; 0E0207EF
    dup v1.4h, v2.h[3]  ; 0E0E0441
    dup v15.4h, v31.h[3]  ; 0E0E07EF
    dup v1.4h, v2.h[7]  ; 0E1E0441
    dup v15.4h, v31.h[7]  ; 0E1E07EF
    dup v1.2s, v2.s[0]  ; 0E040441
    dup v15.2s, v31.s[0]  ; 0E0407EF
    dup v1.2s, v2.s[1]  ; 0E0C0441
    dup v15.2s, v31.s[1]  ; 0E0C07EF
    dup v1.2s, v2.s[3]  ; 0E1C0441
    dup v15.2s, v31.s[3]  ; 0E1C07EF
    dup v1.16b, v2.b[0]  ; 4E010441
    dup v15.16b, v31.b[0]  ; 4E0107EF
    dup v1.16b, v2.b[7]  ; 4E0F0441
    dup v15.16b, v31.b[7]  ; 4E0F07EF
    dup v1.16b, v2.b[15]  ; 4E1F0441
    dup v15.16b, v31.b[15]  ; 4E1F07EF
    dup v1.8h, v2.h[0]  ; 4E020441
    dup v15.8h, v31.h[0]  ; 4E0207EF
    dup v1.8h, v2.h[3]  ; 4E0E0441
    dup v15.8h, v31.h[3]  ; 4E0E07EF
    dup v1.8h, v2.h[7]  ; 4E1E0441
    dup v15.8h, v31.h[7]  ; 4E1E07EF
    dup v1.4s, v2.s[0]  ; 4E040441
    dup v15.4s, v31.s[0]  ; 4E0407EF
    dup v1.4s, v2.s[1]  ; 4E0C0441
    dup v15.4s, v31.s[1]  ; 4E0C07EF
    dup v1.4s, v2.s[3]  ; 4E1C0441
    dup v15.4s, v31.s[3]  ; 4E1C07EF
    dup v1.2d, v2.d[0]  ; 4E080441
    dup v15.2d, v31.d[0]  ; 4E0807EF
    dup v1.2d, v2.d[1]  ; 4E180441
    dup v15.2d, v31.d[1]  ; 4E1807EF
    ; ---- [官方位图] DUP (general): Q × esize × Rn/Rd ----
    dup v1.8b, w1  ; 0E010C21
    dup v31.8b, w30  ; 0E010FDF
    dup v0.8b, w15  ; 0E010DE0
    dup v1.4h, w1  ; 0E020C21
    dup v31.4h, w30  ; 0E020FDF
    dup v0.4h, w15  ; 0E020DE0
    dup v1.2s, w1  ; 0E040C21
    dup v31.2s, w30  ; 0E040FDF
    dup v0.2s, w15  ; 0E040DE0
    dup v1.16b, w1  ; 4E010C21
    dup v31.16b, w30  ; 4E010FDF
    dup v0.16b, w15  ; 4E010DE0
    dup v1.8h, w1  ; 4E020C21
    dup v31.8h, w30  ; 4E020FDF
    dup v0.8h, w15  ; 4E020DE0
    dup v1.4s, w1  ; 4E040C21
    dup v31.4s, w30  ; 4E040FDF
    dup v0.4s, w15  ; 4E040DE0
    dup v1.2d, x1  ; 4E080C21
    dup v31.2d, x30  ; 4E080FDF
    dup v0.2d, x15  ; 4E080DE0
