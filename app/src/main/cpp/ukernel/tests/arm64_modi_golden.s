; arm64_modi_golden.s — AdvSIMD modified immediate 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 "MOVI/MVNI/ORR/BIC (vector, immediate)"/"FMOV (vector, immediate)" 位图
;       与 Decode 的 cmode:op 分派表、LLVM MC test/MC/AArch64/neon-mov.s 的
;       // CHECK: encoding: [..] 原文锚点 69 条、ISA Database movi 位图基值
;       0x0F000400/0x0F00E400/0x2F00E400/0x6F00E400、Arm DDI 0487 J1.4.680 AdvSIMDExpandImm。
; 统一位图 0 Q op 0111100000 abc cmode(4) o2 1 defgh Rd
;   -> (w & 0x9F800400)==0x0F000400 且 immh=0000; 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [LLVM MC neon-mov.s] 69 个原文 encoding 锚点 ----
    movi v0.2s, #0x1  ; 0F000420
    movi v1.2s, #0x0  ; 0F000401
    movi v15.2s, #0x1, lsl #8  ; 0F00242F
    movi v16.2s, #0x1, lsl #16  ; 0F004430
    movi v31.2s, #0x1, lsl #24  ; 0F00643F
    movi v0.4s, #0x1  ; 4F000420
    movi v0.4s, #0x1, lsl #8  ; 4F002420
    movi v0.4s, #0x1, lsl #16  ; 4F004420
    movi v0.4s, #0x1, lsl #24  ; 4F006420
    movi v0.4h, #0x1  ; 0F008420
    movi v0.4h, #0x1, lsl #8  ; 0F00A420
    movi v0.8h, #0x1  ; 4F008420
    movi v0.8h, #0x1, lsl #8  ; 4F00A420
    mvni v0.2s, #0x1  ; 2F000420
    mvni v1.2s, #0x0  ; 2F000401
    mvni v0.2s, #0x1, lsl #8  ; 2F002420
    mvni v0.2s, #0x1, lsl #16  ; 2F004420
    mvni v0.2s, #0x1, lsl #24  ; 2F006420
    mvni v0.4s, #0x1  ; 6F000420
    mvni v15.4s, #0x1, lsl #8  ; 6F00242F
    mvni v16.4s, #0x1, lsl #16  ; 6F004430
    mvni v31.4s, #0x1, lsl #24  ; 6F00643F
    mvni v0.4h, #0x1  ; 2F008420
    mvni v0.4h, #0x1, lsl #8  ; 2F00A420
    mvni v0.8h, #0x1  ; 6F008420
    mvni v0.8h, #0x1, lsl #8  ; 6F00A420
    bic v0.2s, #0x1  ; 2F001420
    bic v1.2s, #0x0  ; 2F001401
    bic v0.2s, #0x1, lsl #8  ; 2F003420
    bic v0.2s, #0x1, lsl #16  ; 2F005420
    bic v0.2s, #0x1, lsl #24  ; 2F007420
    bic v0.4s, #0x1  ; 6F001420
    bic v0.4s, #0x1, lsl #8  ; 6F003420
    bic v0.4s, #0x1, lsl #16  ; 6F005420
    bic v0.4s, #0x1, lsl #24  ; 6F007420
    bic v15.4h, #0x1  ; 2F00942F
    bic v16.4h, #0x1, lsl #8  ; 2F00B430
    bic v0.8h, #0x1  ; 6F009420
    bic v31.8h, #0x1, lsl #8  ; 6F00B43F
    orr v0.2s, #0x1  ; 0F001420
    orr v1.2s, #0x0  ; 0F001401
    orr v0.2s, #0x1, lsl #8  ; 0F003420
    orr v0.2s, #0x1, lsl #16  ; 0F005420
    orr v0.2s, #0x1, lsl #24  ; 0F007420
    orr v0.4s, #0x1  ; 4F001420
    orr v0.4s, #0x1, lsl #8  ; 4F003420
    orr v0.4s, #0x1, lsl #16  ; 4F005420
    orr v0.4s, #0x1, lsl #24  ; 4F007420
    orr v31.4h, #0x1  ; 0F00943F
    orr v15.4h, #0x1, lsl #8  ; 0F00B42F
    orr v0.8h, #0x1  ; 4F009420
    orr v16.8h, #0x1, lsl #8  ; 4F00B430
    movi v0.2s, #0x1, msl #8  ; 0F00C420
    movi v1.2s, #0x1, msl #16  ; 0F00D421
    movi v0.4s, #0x1, msl #8  ; 4F00C420
    movi v31.4s, #0x1, msl #16  ; 4F00D43F
    mvni v1.2s, #0x1, msl #8  ; 2F00C421
    mvni v0.2s, #0x1, msl #16  ; 2F00D420
    mvni v31.4s, #0x1, msl #8  ; 6F00C43F
    mvni v0.4s, #0x1, msl #16  ; 6F00D420
    movi v0.8b, #0x0  ; 0F00E400
    movi v31.8b, #0xff  ; 0F07E7FF
    movi v15.16b, #0xf  ; 4F00E5EF
    movi v31.16b, #0x1f  ; 4F00E7FF
    movi v0.2d, #0xff00ff00ff00ff00  ; 6F05E540
    movi d0, #0xff00ff00ff00ff00  ; 2F05E540
    fmov v1.2s, #1.00000000  ; 0F03F601
    fmov v15.4s, #1.00000000  ; 4F03F60F
    fmov v31.2d, #1.00000000  ; 6F03F61F
    ; ---- [官方位图] cmode=0xx0/0xx1/10x0/10x1/110x/1110 全组合 × op/Q/Rd/imm8 ----
    movi v0.2s, #0  ; 0F000400
    movi v7.4s, #1  ; 4F000427
    mvni v15.2s, #127  ; 2F0307EF
    mvni v31.4s, #170  ; 6F05055F
    orr v0.2s, #255  ; 0F0717E0
    orr v7.4s, #0  ; 4F001407
    bic v15.2s, #1  ; 2F00142F
    bic v31.4s, #127  ; 6F0317FF
    movi v0.2s, #170, lsl #8  ; 0F052540
    movi v7.4s, #255, lsl #8  ; 4F0727E7
    mvni v15.2s, #0, lsl #8  ; 2F00240F
    mvni v31.4s, #1, lsl #8  ; 6F00243F
    orr v0.2s, #127, lsl #8  ; 0F0337E0
    orr v7.4s, #170, lsl #8  ; 4F053547
    bic v15.2s, #255, lsl #8  ; 2F0737EF
    bic v31.4s, #0, lsl #8  ; 6F00341F
    movi v0.2s, #1, lsl #16  ; 0F004420
    movi v7.4s, #127, lsl #16  ; 4F0347E7
    mvni v15.2s, #170, lsl #16  ; 2F05454F
    mvni v31.4s, #255, lsl #16  ; 6F0747FF
    orr v0.2s, #0, lsl #16  ; 0F005400
    orr v7.4s, #1, lsl #16  ; 4F005427
    bic v15.2s, #127, lsl #16  ; 2F0357EF
    bic v31.4s, #170, lsl #16  ; 6F05555F
    movi v0.2s, #255, lsl #24  ; 0F0767E0
    movi v7.4s, #0, lsl #24  ; 4F006407
    mvni v15.2s, #1, lsl #24  ; 2F00642F
    mvni v31.4s, #127, lsl #24  ; 6F0367FF
    orr v0.2s, #170, lsl #24  ; 0F057540
    orr v7.4s, #255, lsl #24  ; 4F0777E7
    bic v15.2s, #0, lsl #24  ; 2F00740F
    bic v31.4s, #1, lsl #24  ; 6F00743F
    movi v0.4h, #127  ; 0F0387E0
    movi v7.8h, #170  ; 4F058547
    mvni v15.4h, #255  ; 2F0787EF
    mvni v31.8h, #0  ; 6F00841F
    orr v0.4h, #1  ; 0F009420
    orr v7.8h, #127  ; 4F0397E7
    bic v15.4h, #170  ; 2F05954F
    bic v31.8h, #255  ; 6F0797FF
    movi v0.4h, #0, lsl #8  ; 0F00A400
    movi v7.8h, #1, lsl #8  ; 4F00A427
    mvni v15.4h, #127, lsl #8  ; 2F03A7EF
    mvni v31.8h, #170, lsl #8  ; 6F05A55F
    orr v0.4h, #255, lsl #8  ; 0F07B7E0
    orr v7.8h, #0, lsl #8  ; 4F00B407
    bic v15.4h, #1, lsl #8  ; 2F00B42F
    bic v31.8h, #127, lsl #8  ; 6F03B7FF
    movi v0.2s, #170, msl #8  ; 0F05C540
    movi v7.4s, #255, msl #8  ; 4F07C7E7
    mvni v15.2s, #0, msl #8  ; 2F00C40F
    mvni v31.4s, #1, msl #8  ; 6F00C43F
    movi v0.2s, #127, msl #16  ; 0F03D7E0
    movi v7.4s, #170, msl #16  ; 4F05D547
    mvni v15.2s, #255, msl #16  ; 2F07D7EF
    mvni v31.4s, #0, msl #16  ; 6F00D41F
    ; ---- [官方位图] FMOV (vector, immediate) S/D/H 与 o2=1 半精度 ----
    fmov v0.2s, #1  ; 0F03F600
    fmov v31.2s, #1  ; 0F03F61F
    fmov v0.2s, #2  ; 0F00F400
    fmov v31.2s, #2  ; 0F00F41F
    fmov v0.2s, #-1.5  ; 0F07F700
    fmov v31.2s, #-1.5  ; 0F07F71F
    fmov v0.2s, #-16  ; 0F05F600
    fmov v31.2s, #-16  ; 0F05F61F
    fmov v0.4s, #1  ; 4F03F600
    fmov v31.4s, #1  ; 4F03F61F
    fmov v0.4s, #2  ; 4F00F400
    fmov v31.4s, #2  ; 4F00F41F
    fmov v0.4s, #-1.5  ; 4F07F700
    fmov v31.4s, #-1.5  ; 4F07F71F
    fmov v0.4s, #-16  ; 4F05F600
    fmov v31.4s, #-16  ; 4F05F61F
    fmov v0.2d, #1  ; 6F03F600
    fmov v31.2d, #1  ; 6F03F61F
    fmov v0.2d, #2  ; 6F00F400
    fmov v31.2d, #2  ; 6F00F41F
    fmov v0.2d, #-1.5  ; 6F07F700
    fmov v31.2d, #-1.5  ; 6F07F71F
    fmov v0.2d, #-16  ; 6F05F600
    fmov v31.2d, #-16  ; 6F05F61F
    fmov v0.4h, #1.75  ; 0F03FE00
    fmov v31.4h, #1.75  ; 0F03FE1F
    fmov v0.4h, #2  ; 0F00FC00
    fmov v31.4h, #2  ; 0F00FC1F
    fmov v0.4h, #-1.875  ; 0F07FF00
    fmov v31.4h, #-1.875  ; 0F07FF1F
    fmov v0.4h, #-3.5  ; 0F05FE00
    fmov v31.4h, #-3.5  ; 0F05FE1F
    fmov v0.8h, #1.75  ; 4F03FE00
    fmov v31.8h, #1.75  ; 4F03FE1F
    fmov v0.8h, #2  ; 4F00FC00
    fmov v31.8h, #2  ; 4F00FC1F
    fmov v0.8h, #-1.875  ; 4F07FF00
    fmov v31.8h, #-1.875  ; 4F07FF1F
    fmov v0.8h, #-3.5  ; 4F05FE00
    fmov v31.8h, #-3.5  ; 4F05FE1F
    ; ---- [官方位图] movi 2d 位模式与 dN 别名 ----
    movi d7, #0xff00ff00ff00ff00  ; 2F05E547
    movi v7.2d, #0xff00ff00ff00ff00  ; 6F05E547
    movi d7, #0x00ff00ff00ff00ff  ; 2F02E6A7
    movi v7.2d, #0x00ff00ff00ff00ff  ; 6F02E6A7
    movi d7, #0xffffffffffffffff  ; 2F07E7E7
    movi v7.2d, #0xffffffffffffffff  ; 6F07E7E7
    movi d7, #0x0000000000000000  ; 2F00E407
    movi v7.2d, #0x0000000000000000  ; 6F00E407
    movi d7, #0x00000000ffffffff  ; 2F00E5E7
    movi v7.2d, #0x00000000ffffffff  ; 6F00E5E7
    movi d7, #0xffffffff00000000  ; 2F07E607
    movi v7.2d, #0xffffffff00000000  ; 6F07E607
