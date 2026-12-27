; arm64_shift_long_golden.s — AdvSIMD shift left long (widening) 官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 "SSHLL/SSHLL2"/"USHLL/USHLL2"/"SHLL/SHLL2" 位图与
;       Assembler Symbols 排列表、Arm DDI 0487 C3.8.20 SIMD shift (immediate) 指令表、
;       LLVM MC test/MC/AArch64/neon-shift-left-long.s / neon-sxtl.s / neon-uxtl.s /
;       arm64-advsimd.s 的 59 个 // CHECK: encoding: [..] 原文锚点 (去重后)、
;       ISA Database shll 位图基值 0x2E213800 与位模式
;       0|Q|1|01110|size|10000|10011|10|Rn|Rd。
; 两类位图: SSHLL/USHLL 为 0 Q U 011110 immh immb 10100 1 Rn Rd (opc5=10100);
; SHLL/SHLL2 为 0 Q 1 01110 size 10000 10011 10 Rn Rd (独立类 0x2E213800);
; SXTL/SXTL2/UXTL/UXTL2 是 shift=0 的官方别名, llvm-mc 输出 sshll/ushll #0。
; 见 upstream/A64-SIMD-FP.md。
_start:
    ; ---- [LLVM MC] 59 个去重原文 encoding 锚点 (点后缀语法归一为统一语法) ----
    sshll v0.8h, v1.8b, #3  ; 0F0BA420
    sshll v0.4s, v1.4h, #3  ; 0F13A420
    sshll v0.2d, v1.2s, #3  ; 0F23A420
    sshll2 v0.8h, v1.16b, #3  ; 4F0BA420
    sshll2 v0.4s, v1.8h, #3  ; 4F13A420
    sshll2 v0.2d, v1.4s, #3  ; 4F23A420
    ushll v0.8h, v1.8b, #3  ; 2F0BA420
    ushll v0.4s, v1.4h, #3  ; 2F13A420
    ushll v0.2d, v1.2s, #3  ; 2F23A420
    ushll2 v0.8h, v1.16b, #3  ; 6F0BA420
    ushll2 v0.4s, v1.8h, #3  ; 6F13A420
    ushll2 v0.2d, v1.4s, #3  ; 6F23A420
    sshll v0.8h, v1.8b, #0  ; 0F08A420
    sshll v0.4s, v1.4h, #0  ; 0F10A420
    sshll v0.2d, v1.2s, #0  ; 0F20A420
    sshll2 v0.8h, v1.16b, #0  ; 4F08A420
    sshll2 v0.4s, v1.8h, #0  ; 4F10A420
    sshll2 v0.2d, v1.4s, #0  ; 4F20A420
    ushll v0.8h, v1.8b, #0  ; 2F08A420
    ushll v0.4s, v1.4h, #0  ; 2F10A420
    ushll v0.2d, v1.2s, #0  ; 2F20A420
    ushll2 v0.8h, v1.16b, #0  ; 6F08A420
    ushll2 v0.4s, v1.8h, #0  ; 6F10A420
    ushll2 v0.2d, v1.4s, #0  ; 6F20A420
    shll v1.8h, v2.8b, #8  ; 2E213841
    shll v3.4s, v4.4h, #16  ; 2E613883
    shll v5.2d, v6.2s, #32  ; 2EA138C5
    shll2 v7.8h, v8.16b, #8  ; 6E213907
    shll2 v9.4s, v10.8h, #16  ; 6E613949
    shll2 v11.2d, v12.4s, #32  ; 6EA1398B
    shll v1.4s, v2.4h, #16  ; 2E613841
    shll v1.2d, v2.2s, #32  ; 2EA13841
    shll2 v1.8h, v2.16b, #8  ; 6E213841
    shll2 v1.4s, v2.8h, #16  ; 6E613841
    shll2 v1.2d, v2.4s, #32  ; 6EA13841
    sshll v0.8h, v0.8b, #1  ; 0F09A400
    sshll2 v0.8h, v0.16b, #2  ; 4F0AA400
    sshll v0.4s, v0.4h, #3  ; 0F13A400
    sshll2 v0.4s, v0.8h, #4  ; 4F14A400
    sshll v0.2d, v0.2s, #5  ; 0F25A400
    sshll2 v0.2d, v0.4s, #6  ; 4F26A400
    ushll v0.8h, v0.8b, #1  ; 2F09A400
    ushll2 v0.8h, v0.16b, #2  ; 6F0AA400
    ushll v0.4s, v0.4h, #3  ; 2F13A400
    ushll2 v0.4s, v0.8h, #4  ; 6F14A400
    ushll v0.2d, v0.2s, #5  ; 2F25A400
    ushll2 v0.2d, v0.4s, #6  ; 6F26A400
    sshll2 v10.8h, v3.16b, #6  ; 4F0EA46A
    sshll2 v11.4s, v4.8h, #5  ; 4F15A48B
    sshll2 v12.2d, v5.4s, #4  ; 4F24A4AC
    sshll v13.8h, v6.8b, #3  ; 0F0BA4CD
    sshll v14.4s, v7.4h, #2  ; 0F12A4EE
    sshll v15.2d, v8.2s, #7  ; 0F27A50F
    ushll2 v10.8h, v3.16b, #6  ; 6F0EA46A
    ushll2 v11.4s, v4.8h, #5  ; 6F15A48B
    ushll2 v12.2d, v5.4s, #4  ; 6F24A4AC
    ushll v13.8h, v6.8b, #3  ; 2F0BA4CD
    ushll v14.4s, v7.4h, #2  ; 2F12A4EE
    ushll v15.2d, v8.2s, #7  ; 2F27A50F
    ; ---- [官方位图] SSHLL/USHLL: U × Q(part) × 3 种 esize × shift 边界 × Rn/Rd ----
    sshll v7.8h, v9.8b, #0  ; 0F08A527
    sshll v15.8h, v31.8b, #1  ; 0F09A7EF
    sshll v15.8h, v31.8b, #4  ; 0F0CA7EF
    sshll v15.8h, v31.8b, #7  ; 0F0FA7EF
    sshll v15.4s, v31.4h, #0  ; 0F10A7EF
    sshll v0.4s, v1.4h, #1  ; 0F11A420
    sshll v7.4s, v9.4h, #8  ; 0F18A527
    sshll v15.4s, v31.4h, #15  ; 0F1FA7EF
    sshll v7.2d, v9.2s, #0  ; 0F20A527
    sshll v15.2d, v31.2s, #1  ; 0F21A7EF
    sshll v15.2d, v31.2s, #16  ; 0F30A7EF
    sshll v15.2d, v31.2s, #31  ; 0F3FA7EF
    sshll2 v15.8h, v31.16b, #0  ; 4F08A7EF
    sshll2 v0.8h, v1.16b, #1  ; 4F09A420
    sshll2 v0.8h, v1.16b, #4  ; 4F0CA420
    sshll2 v0.8h, v1.16b, #7  ; 4F0FA420
    sshll2 v0.4s, v1.8h, #0  ; 4F10A420
    sshll2 v7.4s, v9.8h, #1  ; 4F11A527
    sshll2 v15.4s, v31.8h, #8  ; 4F18A7EF
    sshll2 v0.4s, v1.8h, #15  ; 4F1FA420
    sshll2 v15.2d, v31.4s, #0  ; 4F20A7EF
    sshll2 v0.2d, v1.4s, #1  ; 4F21A420
    sshll2 v0.2d, v1.4s, #16  ; 4F30A420
    sshll2 v0.2d, v1.4s, #31  ; 4F3FA420
    ushll v7.8h, v9.8b, #0  ; 2F08A527
    ushll v15.8h, v31.8b, #1  ; 2F09A7EF
    ushll v15.8h, v31.8b, #4  ; 2F0CA7EF
    ushll v15.8h, v31.8b, #7  ; 2F0FA7EF
    ushll v15.4s, v31.4h, #0  ; 2F10A7EF
    ushll v0.4s, v1.4h, #1  ; 2F11A420
    ushll v7.4s, v9.4h, #8  ; 2F18A527
    ushll v15.4s, v31.4h, #15  ; 2F1FA7EF
    ushll v7.2d, v9.2s, #0  ; 2F20A527
    ushll v15.2d, v31.2s, #1  ; 2F21A7EF
    ushll v15.2d, v31.2s, #16  ; 2F30A7EF
    ushll v15.2d, v31.2s, #31  ; 2F3FA7EF
    ushll2 v15.8h, v31.16b, #0  ; 6F08A7EF
    ushll2 v0.8h, v1.16b, #1  ; 6F09A420
    ushll2 v0.8h, v1.16b, #4  ; 6F0CA420
    ushll2 v0.8h, v1.16b, #7  ; 6F0FA420
    ushll2 v0.4s, v1.8h, #0  ; 6F10A420
    ushll2 v7.4s, v9.8h, #1  ; 6F11A527
    ushll2 v15.4s, v31.8h, #8  ; 6F18A7EF
    ushll2 v0.4s, v1.8h, #15  ; 6F1FA420
    ushll2 v15.2d, v31.4s, #0  ; 6F20A7EF
    ushll2 v0.2d, v1.4s, #1  ; 6F21A420
    ushll2 v0.2d, v1.4s, #16  ; 6F30A420
    ushll2 v0.2d, v1.4s, #31  ; 6F3FA420
    ; ---- [官方位图] SXTL/SXTL2/UXTL/UXTL2 别名 (immh 单 bit, immb=000) ----
    sxtl v0.8h, v0.8b  ; 0F08A400
    sxtl v31.8h, v15.8b  ; 0F08A5FF
    sxtl v15.8h, v31.8b  ; 0F08A7EF
    sxtl v0.4s, v0.4h  ; 0F10A400
    sxtl v31.4s, v15.4h  ; 0F10A5FF
    sxtl v15.4s, v31.4h  ; 0F10A7EF
    sxtl v0.2d, v0.2s  ; 0F20A400
    sxtl v31.2d, v15.2s  ; 0F20A5FF
    sxtl v15.2d, v31.2s  ; 0F20A7EF
    sxtl2 v0.8h, v0.16b  ; 4F08A400
    sxtl2 v31.8h, v15.16b  ; 4F08A5FF
    sxtl2 v15.8h, v31.16b  ; 4F08A7EF
    sxtl2 v0.4s, v0.8h  ; 4F10A400
    sxtl2 v31.4s, v15.8h  ; 4F10A5FF
    sxtl2 v15.4s, v31.8h  ; 4F10A7EF
    sxtl2 v0.2d, v0.4s  ; 4F20A400
    sxtl2 v31.2d, v15.4s  ; 4F20A5FF
    sxtl2 v15.2d, v31.4s  ; 4F20A7EF
    uxtl v0.8h, v0.8b  ; 2F08A400
    uxtl v31.8h, v15.8b  ; 2F08A5FF
    uxtl v15.8h, v31.8b  ; 2F08A7EF
    uxtl v0.4s, v0.4h  ; 2F10A400
    uxtl v31.4s, v15.4h  ; 2F10A5FF
    uxtl v15.4s, v31.4h  ; 2F10A7EF
    uxtl v0.2d, v0.2s  ; 2F20A400
    uxtl v31.2d, v15.2s  ; 2F20A5FF
    uxtl v15.2d, v31.2s  ; 2F20A7EF
    uxtl2 v0.8h, v0.16b  ; 6F08A400
    uxtl2 v31.8h, v15.16b  ; 6F08A5FF
    uxtl2 v15.8h, v31.16b  ; 6F08A7EF
    uxtl2 v0.4s, v0.8h  ; 6F10A400
    uxtl2 v31.4s, v15.8h  ; 6F10A5FF
    uxtl2 v15.4s, v31.8h  ; 6F10A7EF
    uxtl2 v0.2d, v0.4s  ; 6F20A400
    uxtl2 v31.2d, v15.4s  ; 6F20A5FF
    uxtl2 v15.2d, v31.4s  ; 6F20A7EF
    ; ---- [官方位图] SHLL/SHLL2 (by element size): Q × 3 种 size × Rn/Rd ----
    shll v0.8h, v0.8b, #8  ; 2E213800
    shll v0.8h, v1.8b, #8  ; 2E213820
    shll v31.8h, v15.8b, #8  ; 2E2139FF
    shll v15.8h, v31.8b, #8  ; 2E213BEF
    shll v7.8h, v9.8b, #8  ; 2E213927
    shll v0.4s, v0.4h, #16  ; 2E613800
    shll v0.4s, v1.4h, #16  ; 2E613820
    shll v31.4s, v15.4h, #16  ; 2E6139FF
    shll v15.4s, v31.4h, #16  ; 2E613BEF
    shll v7.4s, v9.4h, #16  ; 2E613927
    shll v0.2d, v0.2s, #32  ; 2EA13800
    shll v0.2d, v1.2s, #32  ; 2EA13820
    shll v31.2d, v15.2s, #32  ; 2EA139FF
    shll v15.2d, v31.2s, #32  ; 2EA13BEF
    shll v7.2d, v9.2s, #32  ; 2EA13927
    shll2 v0.8h, v0.16b, #8  ; 6E213800
    shll2 v0.8h, v1.16b, #8  ; 6E213820
    shll2 v31.8h, v15.16b, #8  ; 6E2139FF
    shll2 v15.8h, v31.16b, #8  ; 6E213BEF
    shll2 v7.8h, v9.16b, #8  ; 6E213927
    shll2 v0.4s, v0.8h, #16  ; 6E613800
    shll2 v0.4s, v1.8h, #16  ; 6E613820
    shll2 v31.4s, v15.8h, #16  ; 6E6139FF
    shll2 v15.4s, v31.8h, #16  ; 6E613BEF
    shll2 v7.4s, v9.8h, #16  ; 6E613927
    shll2 v0.2d, v0.4s, #32  ; 6EA13800
    shll2 v0.2d, v1.4s, #32  ; 6EA13820
    shll2 v31.2d, v15.4s, #32  ; 6EA139FF
    shll2 v15.2d, v31.4s, #32  ; 6EA13BEF
    shll2 v7.2d, v9.4s, #32  ; 6EA13927
