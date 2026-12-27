; arm64_permute_tbl_golden.s — AdvSIMD permute 与 table lookup 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 "ZIP1/ZIP2"/"UZP1/UZP2"/"TRN1/TRN2"/"TBL"/"TBX"
;       位图与 Assembler Symbols 排列表、Arm DDI 0487 C3.8.x permutation/lookup 表、
;       LLVM MC test/MC/AArch64/neon-perm.s 的 42 个与 neon-tbl.s 的 20 个
;       // CHECK: encoding: [..] 原文锚点。
; permute 位图 0 Q 0 01110 size 0 Rm 0 opcode(3) 10 Rn Rd,
;   opcode(3)=001/010/011/101/110/111 → UZP1/TRN1/ZIP1/UZP2/TRN2/ZIP2,
;   size::Q=='110' 官方 UNDEFINED (2D 需 Q=1)。
; table lookup 位图 0 Q 0 01110 000 Rm 0 len op 00 Rn Rd,
;   len=表寄存器数-1, op=0 TBL/1 TBX, 表寄存器按 (Rn+i) MOD 32 环绕。
; 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [LLVM MC neon-perm.s / neon-tbl.s] 62 个原文 encoding 锚点 ----
    uzp1 v0.8b, v1.8b, v2.8b  ; 0E021820
    uzp1 v0.16b, v1.16b, v2.16b  ; 4E021820
    uzp1 v0.4h, v1.4h, v2.4h  ; 0E421820
    uzp1 v0.8h, v1.8h, v2.8h  ; 4E421820
    uzp1 v0.2s, v1.2s, v2.2s  ; 0E821820
    uzp1 v0.4s, v1.4s, v2.4s  ; 4E821820
    uzp1 v0.2d, v1.2d, v2.2d  ; 4EC21820
    trn1 v0.8b, v1.8b, v2.8b  ; 0E022820
    trn1 v0.16b, v1.16b, v2.16b  ; 4E022820
    trn1 v0.4h, v1.4h, v2.4h  ; 0E422820
    trn1 v0.8h, v1.8h, v2.8h  ; 4E422820
    trn1 v0.2s, v1.2s, v2.2s  ; 0E822820
    trn1 v0.4s, v1.4s, v2.4s  ; 4E822820
    trn1 v0.2d, v1.2d, v2.2d  ; 4EC22820
    zip1 v0.8b, v1.8b, v2.8b  ; 0E023820
    zip1 v0.16b, v1.16b, v2.16b  ; 4E023820
    zip1 v0.4h, v1.4h, v2.4h  ; 0E423820
    zip1 v0.8h, v1.8h, v2.8h  ; 4E423820
    zip1 v0.2s, v1.2s, v2.2s  ; 0E823820
    zip1 v0.4s, v1.4s, v2.4s  ; 4E823820
    zip1 v0.2d, v1.2d, v2.2d  ; 4EC23820
    uzp2 v0.8b, v1.8b, v2.8b  ; 0E025820
    uzp2 v0.16b, v1.16b, v2.16b  ; 4E025820
    uzp2 v0.4h, v1.4h, v2.4h  ; 0E425820
    uzp2 v0.8h, v1.8h, v2.8h  ; 4E425820
    uzp2 v0.2s, v1.2s, v2.2s  ; 0E825820
    uzp2 v0.4s, v1.4s, v2.4s  ; 4E825820
    uzp2 v0.2d, v1.2d, v2.2d  ; 4EC25820
    trn2 v0.8b, v1.8b, v2.8b  ; 0E026820
    trn2 v0.16b, v1.16b, v2.16b  ; 4E026820
    trn2 v0.4h, v1.4h, v2.4h  ; 0E426820
    trn2 v0.8h, v1.8h, v2.8h  ; 4E426820
    trn2 v0.2s, v1.2s, v2.2s  ; 0E826820
    trn2 v0.4s, v1.4s, v2.4s  ; 4E826820
    trn2 v0.2d, v1.2d, v2.2d  ; 4EC26820
    zip2 v0.8b, v1.8b, v2.8b  ; 0E027820
    zip2 v0.16b, v1.16b, v2.16b  ; 4E027820
    zip2 v0.4h, v1.4h, v2.4h  ; 0E427820
    zip2 v0.8h, v1.8h, v2.8h  ; 4E427820
    zip2 v0.2s, v1.2s, v2.2s  ; 0E827820
    zip2 v0.4s, v1.4s, v2.4s  ; 4E827820
    zip2 v0.2d, v1.2d, v2.2d  ; 4EC27820
    tbl v0.8b, { v1.16b }, v2.8b  ; 0E020020
    tbl v0.8b, { v1.16b, v2.16b }, v2.8b  ; 0E022020
    tbl v0.8b, { v1.16b, v2.16b, v3.16b }, v2.8b  ; 0E024020
    tbl v0.8b, { v1.16b, v2.16b, v3.16b, v4.16b }, v2.8b  ; 0E026020
    tbl v0.8b, { v31.16b, v0.16b, v1.16b, v2.16b }, v2.8b  ; 0E0263E0
    tbl v0.16b, { v1.16b }, v2.16b  ; 4E020020
    tbl v0.16b, { v1.16b, v2.16b }, v2.16b  ; 4E022020
    tbl v0.16b, { v1.16b, v2.16b, v3.16b }, v2.16b  ; 4E024020
    tbl v0.16b, { v1.16b, v2.16b, v3.16b, v4.16b }, v2.16b  ; 4E026020
    tbl v0.16b, { v30.16b, v31.16b, v0.16b, v1.16b }, v2.16b  ; 4E0263C0
    tbx v0.8b, { v1.16b }, v2.8b  ; 0E021020
    tbx v0.8b, { v1.16b, v2.16b }, v2.8b  ; 0E023020
    tbx v0.8b, { v1.16b, v2.16b, v3.16b }, v2.8b  ; 0E025020
    tbx v0.8b, { v1.16b, v2.16b, v3.16b, v4.16b }, v2.8b  ; 0E027020
    tbx v0.8b, { v31.16b, v0.16b, v1.16b, v2.16b }, v2.8b  ; 0E0273E0
    tbx v0.16b, { v1.16b }, v2.16b  ; 4E021020
    tbx v0.16b, { v1.16b, v2.16b }, v2.16b  ; 4E023020
    tbx v0.16b, { v1.16b, v2.16b, v3.16b }, v2.16b  ; 4E025020
    tbx v0.16b, { v1.16b, v2.16b, v3.16b, v4.16b }, v2.16b  ; 4E027020
    tbx v0.16b, { v30.16b, v31.16b, v0.16b, v1.16b }, v2.16b  ; 4E0273C0
    ; ---- [官方位图] permute: 6 助记符 × Q × 4 种 size × Rn/Rm/Rd 边界 ----
    uzp1 v0.8b, v1.8b, v2.8b  ; 0E021820
    uzp1 v31.8b, v9.8b, v7.8b  ; 0E07193F
    uzp1 v15.8b, v31.8b, v15.8b  ; 0E0F1BEF
    uzp1 v1.8b, v0.8b, v0.8b  ; 0E001801
    uzp1 v0.4h, v1.4h, v2.4h  ; 0E421820
    uzp1 v31.4h, v9.4h, v7.4h  ; 0E47193F
    uzp1 v15.4h, v31.4h, v15.4h  ; 0E4F1BEF
    uzp1 v1.4h, v0.4h, v0.4h  ; 0E401801
    uzp1 v0.2s, v1.2s, v2.2s  ; 0E821820
    uzp1 v31.2s, v9.2s, v7.2s  ; 0E87193F
    uzp1 v15.2s, v31.2s, v15.2s  ; 0E8F1BEF
    uzp1 v1.2s, v0.2s, v0.2s  ; 0E801801
    uzp1 v0.16b, v1.16b, v2.16b  ; 4E021820
    uzp1 v31.16b, v9.16b, v7.16b  ; 4E07193F
    uzp1 v15.16b, v31.16b, v15.16b  ; 4E0F1BEF
    uzp1 v1.16b, v0.16b, v0.16b  ; 4E001801
    uzp1 v0.8h, v1.8h, v2.8h  ; 4E421820
    uzp1 v31.8h, v9.8h, v7.8h  ; 4E47193F
    uzp1 v15.8h, v31.8h, v15.8h  ; 4E4F1BEF
    uzp1 v1.8h, v0.8h, v0.8h  ; 4E401801
    uzp1 v0.4s, v1.4s, v2.4s  ; 4E821820
    uzp1 v31.4s, v9.4s, v7.4s  ; 4E87193F
    uzp1 v15.4s, v31.4s, v15.4s  ; 4E8F1BEF
    uzp1 v1.4s, v0.4s, v0.4s  ; 4E801801
    uzp1 v0.2d, v1.2d, v2.2d  ; 4EC21820
    uzp1 v31.2d, v9.2d, v7.2d  ; 4EC7193F
    uzp1 v15.2d, v31.2d, v15.2d  ; 4ECF1BEF
    uzp1 v1.2d, v0.2d, v0.2d  ; 4EC01801
    trn1 v0.8b, v1.8b, v2.8b  ; 0E022820
    trn1 v31.8b, v9.8b, v7.8b  ; 0E07293F
    trn1 v15.8b, v31.8b, v15.8b  ; 0E0F2BEF
    trn1 v1.8b, v0.8b, v0.8b  ; 0E002801
    trn1 v0.4h, v1.4h, v2.4h  ; 0E422820
    trn1 v31.4h, v9.4h, v7.4h  ; 0E47293F
    trn1 v15.4h, v31.4h, v15.4h  ; 0E4F2BEF
    trn1 v1.4h, v0.4h, v0.4h  ; 0E402801
    trn1 v0.2s, v1.2s, v2.2s  ; 0E822820
    trn1 v31.2s, v9.2s, v7.2s  ; 0E87293F
    trn1 v15.2s, v31.2s, v15.2s  ; 0E8F2BEF
    trn1 v1.2s, v0.2s, v0.2s  ; 0E802801
    trn1 v0.16b, v1.16b, v2.16b  ; 4E022820
    trn1 v31.16b, v9.16b, v7.16b  ; 4E07293F
    trn1 v15.16b, v31.16b, v15.16b  ; 4E0F2BEF
    trn1 v1.16b, v0.16b, v0.16b  ; 4E002801
    trn1 v0.8h, v1.8h, v2.8h  ; 4E422820
    trn1 v31.8h, v9.8h, v7.8h  ; 4E47293F
    trn1 v15.8h, v31.8h, v15.8h  ; 4E4F2BEF
    trn1 v1.8h, v0.8h, v0.8h  ; 4E402801
    trn1 v0.4s, v1.4s, v2.4s  ; 4E822820
    trn1 v31.4s, v9.4s, v7.4s  ; 4E87293F
    trn1 v15.4s, v31.4s, v15.4s  ; 4E8F2BEF
    trn1 v1.4s, v0.4s, v0.4s  ; 4E802801
    trn1 v0.2d, v1.2d, v2.2d  ; 4EC22820
    trn1 v31.2d, v9.2d, v7.2d  ; 4EC7293F
    trn1 v15.2d, v31.2d, v15.2d  ; 4ECF2BEF
    trn1 v1.2d, v0.2d, v0.2d  ; 4EC02801
    zip1 v0.8b, v1.8b, v2.8b  ; 0E023820
    zip1 v31.8b, v9.8b, v7.8b  ; 0E07393F
    zip1 v15.8b, v31.8b, v15.8b  ; 0E0F3BEF
    zip1 v1.8b, v0.8b, v0.8b  ; 0E003801
    zip1 v0.4h, v1.4h, v2.4h  ; 0E423820
    zip1 v31.4h, v9.4h, v7.4h  ; 0E47393F
    zip1 v15.4h, v31.4h, v15.4h  ; 0E4F3BEF
    zip1 v1.4h, v0.4h, v0.4h  ; 0E403801
    zip1 v0.2s, v1.2s, v2.2s  ; 0E823820
    zip1 v31.2s, v9.2s, v7.2s  ; 0E87393F
    zip1 v15.2s, v31.2s, v15.2s  ; 0E8F3BEF
    zip1 v1.2s, v0.2s, v0.2s  ; 0E803801
    zip1 v0.16b, v1.16b, v2.16b  ; 4E023820
    zip1 v31.16b, v9.16b, v7.16b  ; 4E07393F
    zip1 v15.16b, v31.16b, v15.16b  ; 4E0F3BEF
    zip1 v1.16b, v0.16b, v0.16b  ; 4E003801
    zip1 v0.8h, v1.8h, v2.8h  ; 4E423820
    zip1 v31.8h, v9.8h, v7.8h  ; 4E47393F
    zip1 v15.8h, v31.8h, v15.8h  ; 4E4F3BEF
    zip1 v1.8h, v0.8h, v0.8h  ; 4E403801
    zip1 v0.4s, v1.4s, v2.4s  ; 4E823820
    zip1 v31.4s, v9.4s, v7.4s  ; 4E87393F
    zip1 v15.4s, v31.4s, v15.4s  ; 4E8F3BEF
    zip1 v1.4s, v0.4s, v0.4s  ; 4E803801
    zip1 v0.2d, v1.2d, v2.2d  ; 4EC23820
    zip1 v31.2d, v9.2d, v7.2d  ; 4EC7393F
    zip1 v15.2d, v31.2d, v15.2d  ; 4ECF3BEF
    zip1 v1.2d, v0.2d, v0.2d  ; 4EC03801
    uzp2 v0.8b, v1.8b, v2.8b  ; 0E025820
    uzp2 v31.8b, v9.8b, v7.8b  ; 0E07593F
    uzp2 v15.8b, v31.8b, v15.8b  ; 0E0F5BEF
    uzp2 v1.8b, v0.8b, v0.8b  ; 0E005801
    uzp2 v0.4h, v1.4h, v2.4h  ; 0E425820
    uzp2 v31.4h, v9.4h, v7.4h  ; 0E47593F
    uzp2 v15.4h, v31.4h, v15.4h  ; 0E4F5BEF
    uzp2 v1.4h, v0.4h, v0.4h  ; 0E405801
    uzp2 v0.2s, v1.2s, v2.2s  ; 0E825820
    uzp2 v31.2s, v9.2s, v7.2s  ; 0E87593F
    uzp2 v15.2s, v31.2s, v15.2s  ; 0E8F5BEF
    uzp2 v1.2s, v0.2s, v0.2s  ; 0E805801
    uzp2 v0.16b, v1.16b, v2.16b  ; 4E025820
    uzp2 v31.16b, v9.16b, v7.16b  ; 4E07593F
    uzp2 v15.16b, v31.16b, v15.16b  ; 4E0F5BEF
    uzp2 v1.16b, v0.16b, v0.16b  ; 4E005801
    uzp2 v0.8h, v1.8h, v2.8h  ; 4E425820
    uzp2 v31.8h, v9.8h, v7.8h  ; 4E47593F
    uzp2 v15.8h, v31.8h, v15.8h  ; 4E4F5BEF
    uzp2 v1.8h, v0.8h, v0.8h  ; 4E405801
    uzp2 v0.4s, v1.4s, v2.4s  ; 4E825820
    uzp2 v31.4s, v9.4s, v7.4s  ; 4E87593F
    uzp2 v15.4s, v31.4s, v15.4s  ; 4E8F5BEF
    uzp2 v1.4s, v0.4s, v0.4s  ; 4E805801
    uzp2 v0.2d, v1.2d, v2.2d  ; 4EC25820
    uzp2 v31.2d, v9.2d, v7.2d  ; 4EC7593F
    uzp2 v15.2d, v31.2d, v15.2d  ; 4ECF5BEF
    uzp2 v1.2d, v0.2d, v0.2d  ; 4EC05801
    trn2 v0.8b, v1.8b, v2.8b  ; 0E026820
    trn2 v31.8b, v9.8b, v7.8b  ; 0E07693F
    trn2 v15.8b, v31.8b, v15.8b  ; 0E0F6BEF
    trn2 v1.8b, v0.8b, v0.8b  ; 0E006801
    trn2 v0.4h, v1.4h, v2.4h  ; 0E426820
    trn2 v31.4h, v9.4h, v7.4h  ; 0E47693F
    trn2 v15.4h, v31.4h, v15.4h  ; 0E4F6BEF
    trn2 v1.4h, v0.4h, v0.4h  ; 0E406801
    trn2 v0.2s, v1.2s, v2.2s  ; 0E826820
    trn2 v31.2s, v9.2s, v7.2s  ; 0E87693F
    trn2 v15.2s, v31.2s, v15.2s  ; 0E8F6BEF
    trn2 v1.2s, v0.2s, v0.2s  ; 0E806801
    trn2 v0.16b, v1.16b, v2.16b  ; 4E026820
    trn2 v31.16b, v9.16b, v7.16b  ; 4E07693F
    trn2 v15.16b, v31.16b, v15.16b  ; 4E0F6BEF
    trn2 v1.16b, v0.16b, v0.16b  ; 4E006801
    trn2 v0.8h, v1.8h, v2.8h  ; 4E426820
    trn2 v31.8h, v9.8h, v7.8h  ; 4E47693F
    trn2 v15.8h, v31.8h, v15.8h  ; 4E4F6BEF
    trn2 v1.8h, v0.8h, v0.8h  ; 4E406801
    trn2 v0.4s, v1.4s, v2.4s  ; 4E826820
    trn2 v31.4s, v9.4s, v7.4s  ; 4E87693F
    trn2 v15.4s, v31.4s, v15.4s  ; 4E8F6BEF
    trn2 v1.4s, v0.4s, v0.4s  ; 4E806801
    trn2 v0.2d, v1.2d, v2.2d  ; 4EC26820
    trn2 v31.2d, v9.2d, v7.2d  ; 4EC7693F
    trn2 v15.2d, v31.2d, v15.2d  ; 4ECF6BEF
    trn2 v1.2d, v0.2d, v0.2d  ; 4EC06801
    zip2 v0.8b, v1.8b, v2.8b  ; 0E027820
    zip2 v31.8b, v9.8b, v7.8b  ; 0E07793F
    zip2 v15.8b, v31.8b, v15.8b  ; 0E0F7BEF
    zip2 v1.8b, v0.8b, v0.8b  ; 0E007801
    zip2 v0.4h, v1.4h, v2.4h  ; 0E427820
    zip2 v31.4h, v9.4h, v7.4h  ; 0E47793F
    zip2 v15.4h, v31.4h, v15.4h  ; 0E4F7BEF
    zip2 v1.4h, v0.4h, v0.4h  ; 0E407801
    zip2 v0.2s, v1.2s, v2.2s  ; 0E827820
    zip2 v31.2s, v9.2s, v7.2s  ; 0E87793F
    zip2 v15.2s, v31.2s, v15.2s  ; 0E8F7BEF
    zip2 v1.2s, v0.2s, v0.2s  ; 0E807801
    zip2 v0.16b, v1.16b, v2.16b  ; 4E027820
    zip2 v31.16b, v9.16b, v7.16b  ; 4E07793F
    zip2 v15.16b, v31.16b, v15.16b  ; 4E0F7BEF
    zip2 v1.16b, v0.16b, v0.16b  ; 4E007801
    zip2 v0.8h, v1.8h, v2.8h  ; 4E427820
    zip2 v31.8h, v9.8h, v7.8h  ; 4E47793F
    zip2 v15.8h, v31.8h, v15.8h  ; 4E4F7BEF
    zip2 v1.8h, v0.8h, v0.8h  ; 4E407801
    zip2 v0.4s, v1.4s, v2.4s  ; 4E827820
    zip2 v31.4s, v9.4s, v7.4s  ; 4E87793F
    zip2 v15.4s, v31.4s, v15.4s  ; 4E8F7BEF
    zip2 v1.4s, v0.4s, v0.4s  ; 4E807801
    zip2 v0.2d, v1.2d, v2.2d  ; 4EC27820
    zip2 v31.2d, v9.2d, v7.2d  ; 4EC7793F
    zip2 v15.2d, v31.2d, v15.2d  ; 4ECF7BEF
    zip2 v1.2d, v0.2d, v0.2d  ; 4EC07801
    ; ---- [官方位图] TBL/TBX: op × Q × 4 种表数 × Rn/Rm/Rd 边界 (含 MOD 32 环绕) ----
    tbl v0.8b, { v1.16b }, v2.8b  ; 0E020020
    tbl v31.8b, { v30.16b }, v9.8b  ; 0E0903DF
    tbl v15.8b, { v31.16b }, v15.8b  ; 0E0F03EF
    tbl v1.8b, { v0.16b }, v0.8b  ; 0E000001
    tbl v0.8b, { v1.16b, v2.16b }, v2.8b  ; 0E022020
    tbl v31.8b, { v30.16b, v31.16b }, v9.8b  ; 0E0923DF
    tbl v15.8b, { v31.16b, v0.16b }, v15.8b  ; 0E0F23EF
    tbl v1.8b, { v0.16b, v1.16b }, v0.8b  ; 0E002001
    tbl v0.8b, { v1.16b, v2.16b, v3.16b }, v2.8b  ; 0E024020
    tbl v31.8b, { v30.16b, v31.16b, v0.16b }, v9.8b  ; 0E0943DF
    tbl v15.8b, { v31.16b, v0.16b, v1.16b }, v15.8b  ; 0E0F43EF
    tbl v1.8b, { v0.16b, v1.16b, v2.16b }, v0.8b  ; 0E004001
    tbl v0.8b, { v1.16b, v2.16b, v3.16b, v4.16b }, v2.8b  ; 0E026020
    tbl v31.8b, { v30.16b, v31.16b, v0.16b, v1.16b }, v9.8b  ; 0E0963DF
    tbl v15.8b, { v31.16b, v0.16b, v1.16b, v2.16b }, v15.8b  ; 0E0F63EF
    tbl v1.8b, { v0.16b, v1.16b, v2.16b, v3.16b }, v0.8b  ; 0E006001
    tbl v0.16b, { v1.16b }, v2.16b  ; 4E020020
    tbl v31.16b, { v30.16b }, v9.16b  ; 4E0903DF
    tbl v15.16b, { v31.16b }, v15.16b  ; 4E0F03EF
    tbl v1.16b, { v0.16b }, v0.16b  ; 4E000001
    tbl v0.16b, { v1.16b, v2.16b }, v2.16b  ; 4E022020
    tbl v31.16b, { v30.16b, v31.16b }, v9.16b  ; 4E0923DF
    tbl v15.16b, { v31.16b, v0.16b }, v15.16b  ; 4E0F23EF
    tbl v1.16b, { v0.16b, v1.16b }, v0.16b  ; 4E002001
    tbl v0.16b, { v1.16b, v2.16b, v3.16b }, v2.16b  ; 4E024020
    tbl v31.16b, { v30.16b, v31.16b, v0.16b }, v9.16b  ; 4E0943DF
    tbl v15.16b, { v31.16b, v0.16b, v1.16b }, v15.16b  ; 4E0F43EF
    tbl v1.16b, { v0.16b, v1.16b, v2.16b }, v0.16b  ; 4E004001
    tbl v0.16b, { v1.16b, v2.16b, v3.16b, v4.16b }, v2.16b  ; 4E026020
    tbl v31.16b, { v30.16b, v31.16b, v0.16b, v1.16b }, v9.16b  ; 4E0963DF
    tbl v15.16b, { v31.16b, v0.16b, v1.16b, v2.16b }, v15.16b  ; 4E0F63EF
    tbl v1.16b, { v0.16b, v1.16b, v2.16b, v3.16b }, v0.16b  ; 4E006001
    tbx v0.8b, { v1.16b }, v2.8b  ; 0E021020
    tbx v31.8b, { v30.16b }, v9.8b  ; 0E0913DF
    tbx v15.8b, { v31.16b }, v15.8b  ; 0E0F13EF
    tbx v1.8b, { v0.16b }, v0.8b  ; 0E001001
    tbx v0.8b, { v1.16b, v2.16b }, v2.8b  ; 0E023020
    tbx v31.8b, { v30.16b, v31.16b }, v9.8b  ; 0E0933DF
    tbx v15.8b, { v31.16b, v0.16b }, v15.8b  ; 0E0F33EF
    tbx v1.8b, { v0.16b, v1.16b }, v0.8b  ; 0E003001
    tbx v0.8b, { v1.16b, v2.16b, v3.16b }, v2.8b  ; 0E025020
    tbx v31.8b, { v30.16b, v31.16b, v0.16b }, v9.8b  ; 0E0953DF
    tbx v15.8b, { v31.16b, v0.16b, v1.16b }, v15.8b  ; 0E0F53EF
    tbx v1.8b, { v0.16b, v1.16b, v2.16b }, v0.8b  ; 0E005001
    tbx v0.8b, { v1.16b, v2.16b, v3.16b, v4.16b }, v2.8b  ; 0E027020
    tbx v31.8b, { v30.16b, v31.16b, v0.16b, v1.16b }, v9.8b  ; 0E0973DF
    tbx v15.8b, { v31.16b, v0.16b, v1.16b, v2.16b }, v15.8b  ; 0E0F73EF
    tbx v1.8b, { v0.16b, v1.16b, v2.16b, v3.16b }, v0.8b  ; 0E007001
    tbx v0.16b, { v1.16b }, v2.16b  ; 4E021020
    tbx v31.16b, { v30.16b }, v9.16b  ; 4E0913DF
    tbx v15.16b, { v31.16b }, v15.16b  ; 4E0F13EF
    tbx v1.16b, { v0.16b }, v0.16b  ; 4E001001
    tbx v0.16b, { v1.16b, v2.16b }, v2.16b  ; 4E023020
    tbx v31.16b, { v30.16b, v31.16b }, v9.16b  ; 4E0933DF
    tbx v15.16b, { v31.16b, v0.16b }, v15.16b  ; 4E0F33EF
    tbx v1.16b, { v0.16b, v1.16b }, v0.16b  ; 4E003001
    tbx v0.16b, { v1.16b, v2.16b, v3.16b }, v2.16b  ; 4E025020
    tbx v31.16b, { v30.16b, v31.16b, v0.16b }, v9.16b  ; 4E0953DF
    tbx v15.16b, { v31.16b, v0.16b, v1.16b }, v15.16b  ; 4E0F53EF
    tbx v1.16b, { v0.16b, v1.16b, v2.16b }, v0.16b  ; 4E005001
    tbx v0.16b, { v1.16b, v2.16b, v3.16b, v4.16b }, v2.16b  ; 4E027020
    tbx v31.16b, { v30.16b, v31.16b, v0.16b, v1.16b }, v9.16b  ; 4E0973DF
    tbx v15.16b, { v31.16b, v0.16b, v1.16b, v2.16b }, v15.16b  ; 4E0F73EF
    tbx v1.16b, { v0.16b, v1.16b, v2.16b, v3.16b }, v0.16b  ; 4E007001
