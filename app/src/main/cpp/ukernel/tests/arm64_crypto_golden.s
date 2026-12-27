; arm64_crypto_golden.s — AdvSIMD crypto 扩展官方 encoding 对照夹具
; 每条指令的期望 32 位编码在 tests/run_tests.sh 里逐字核对 (小端 word), 行尾注释同步标注。
; 来源: Arm DDI 0602 各指令页位图与 Assembler Symbols、Arm DDI 0487 C7.2、
; LLVM MC test/MC/AArch64/neon-crypto.s 与 armv8.2a-crypto.s 的 31 个
; // CHECK: encoding: [..] 原文锚点; QEMU target/arm/tcg/a64.decode 的
; @rr_q1e0 / @r2r_q1e0 / @rrr_q1e0 / @rrrr_q1e3 / @crypto3i 字段模板。
; 三类官方位图:
;   (a) two-register misc crypto  0 Q 0 01110 00 10100 01000 opcode 10 Rn Rd (AESE 等)
;       / 0 Q 0 11110 00 10100 01000 opcode 10 Rn Rd (SHA1H/SHA1SU1/SHA256SU0)
;   (b) three-register crypto     0 Q 0 11110 00 Rm 0 opcode 00 Rn Rd (SHA1C/SHA256H 等)
;   (c) three-register extension 1100 1110 op0 Rm opcode Rn Rd (FEAT_SHA3/SM4/SHA512)
; 见 upstream/A64-ELF.md 与 upstream/A64-SIMD-FP.md 的 SIMD/crypto 小节。
_start:
    ; ---- [LLVM MC] 31 个原文 encoding 锚点 ----
    aese v0.16b, v1.16b  ; 4E284820
    aesd v0.16b, v1.16b  ; 4E285820
    aesmc v0.16b, v1.16b  ; 4E286820
    aesimc v0.16b, v1.16b  ; 4E287820
    sha1h s0, s1  ; 5E280820
    sha1su1 v0.4s, v1.4s  ; 5E281820
    sha256su0 v0.4s, v1.4s  ; 5E282820
    sha1c q0, s1, v2.4s  ; 5E020020
    sha1p q0, s1, v2.4s  ; 5E021020
    sha1m q0, s1, v2.4s  ; 5E022020
    sha1su0 v0.4s, v1.4s, v2.4s  ; 5E023020
    sha256h q0, q1, v2.4s  ; 5E024020
    sha256h2 q0, q1, v2.4s  ; 5E025020
    sha256su1 v0.4s, v1.4s, v2.4s  ; 5E026020
    sha512h q0, q1, v2.2d  ; CE628020
    sha512h2 q0, q1, v2.2d  ; CE628420
    sha512su0 v11.2d, v12.2d  ; CEC0818B
    sha512su1 v11.2d, v13.2d, v14.2d  ; CE6E89AB
    eor3 v25.16b, v12.16b, v7.16b, v2.16b  ; CE070999
    rax1 v30.2d, v29.2d, v26.2d  ; CE7A8FBE
    xar v26.2d, v21.2d, v27.2d, #63  ; CE9BFEBA
    bcax v31.16b, v26.16b, v2.16b, v1.16b  ; CE22075F
    sm3ss1 v20.4s, v23.4s, v21.4s, v22.4s  ; CE555AF4
    sm3tt1a v20.4s, v23.4s, v21.s[3]  ; CE55B2F4
    sm3tt1b v20.4s, v23.4s, v21.s[3]  ; CE55B6F4
    sm3tt2a v20.4s, v23.4s, v21.s[3]  ; CE55BAF4
    sm3tt2b v20.4s, v23.4s, v21.s[3]  ; CE55BEF4
    sm3partw1 v30.4s, v29.4s, v26.4s  ; CE7AC3BE
    sm3partw2 v30.4s, v29.4s, v26.4s  ; CE7AC7BE
    sm4ekey v11.4s, v11.4s, v19.4s  ; CE73C96B
    sm4e v2.4s, v15.4s  ; CEC085E2
    ; ---- [官方位图] 31 项 × Rn/Rd/Rm/Ra 边界与立即数变体 ----
    aese v2.16b, v1.16b  ; 4E284822
    aese v31.16b, v30.16b  ; 4E284BDF
    aesd v2.16b, v1.16b  ; 4E285822
    aesd v31.16b, v30.16b  ; 4E285BDF
    aesmc v2.16b, v1.16b  ; 4E286822
    aesmc v31.16b, v30.16b  ; 4E286BDF
    aesimc v2.16b, v1.16b  ; 4E287822
    aesimc v31.16b, v30.16b  ; 4E287BDF
    sha1h s2, s1  ; 5E280822
    sha1h s31, s30  ; 5E280BDF
    sha1su1 v2.4s, v1.4s  ; 5E281822
    sha1su1 v31.4s, v30.4s  ; 5E281BDF
    sha256su0 v2.4s, v1.4s  ; 5E282822
    sha256su0 v31.4s, v30.4s  ; 5E282BDF
    sha1c q2, s1, v15.4s  ; 5E0F0022
    sha1c q31, s30, v0.4s  ; 5E0003DF
    sha1p q2, s1, v15.4s  ; 5E0F1022
    sha1p q31, s30, v0.4s  ; 5E0013DF
    sha1m q2, s1, v15.4s  ; 5E0F2022
    sha1m q31, s30, v0.4s  ; 5E0023DF
    sha1su0 v2.4s, v1.4s, v15.4s  ; 5E0F3022
    sha1su0 v31.4s, v30.4s, v0.4s  ; 5E0033DF
    sha256h q2, q1, v15.4s  ; 5E0F4022
    sha256h q31, q30, v0.4s  ; 5E0043DF
    sha256h2 q2, q1, v15.4s  ; 5E0F5022
    sha256h2 q31, q30, v0.4s  ; 5E0053DF
    sha256su1 v2.4s, v1.4s, v15.4s  ; 5E0F6022
    sha256su1 v31.4s, v30.4s, v0.4s  ; 5E0063DF
    sha512h q2, q1, v15.2d  ; CE6F8022
    sha512h q31, q30, v0.2d  ; CE6083DF
    sha512h2 q2, q1, v15.2d  ; CE6F8422
    sha512h2 q31, q30, v0.2d  ; CE6087DF
    sha512su0 v2.2d, v1.2d  ; CEC08022
    sha512su0 v31.2d, v30.2d  ; CEC083DF
    sha512su1 v2.2d, v1.2d, v15.2d  ; CE6F8822
    sha512su1 v31.2d, v30.2d, v0.2d  ; CE608BDF
    eor3 v2.16b, v1.16b, v15.16b, v31.16b  ; CE0F7C22
    eor3 v31.16b, v30.16b, v0.16b, v3.16b  ; CE000FDF
    rax1 v2.2d, v1.2d, v15.2d  ; CE6F8C22
    rax1 v31.2d, v30.2d, v0.2d  ; CE608FDF
    xar v2.2d, v1.2d, v15.2d, #0  ; CE8F0022
    xar v2.2d, v1.2d, v15.2d, #63  ; CE8FFC22
    xar v31.2d, v30.2d, v0.2d, #0  ; CE8003DF
    xar v31.2d, v30.2d, v0.2d, #63  ; CE80FFDF
    bcax v2.16b, v1.16b, v15.16b, v31.16b  ; CE2F7C22
    bcax v31.16b, v30.16b, v0.16b, v3.16b  ; CE200FDF
    sm3ss1 v2.4s, v1.4s, v15.4s, v31.4s  ; CE4F7C22
    sm3ss1 v31.4s, v30.4s, v0.4s, v3.4s  ; CE400FDF
    sm3tt1a v2.4s, v1.4s, v15.s[0]  ; CE4F8022
    sm3tt1a v2.4s, v1.4s, v15.s[3]  ; CE4FB022
    sm3tt1a v31.4s, v30.4s, v0.s[0]  ; CE4083DF
    sm3tt1a v31.4s, v30.4s, v0.s[3]  ; CE40B3DF
    sm3tt1b v2.4s, v1.4s, v15.s[0]  ; CE4F8422
    sm3tt1b v2.4s, v1.4s, v15.s[3]  ; CE4FB422
    sm3tt1b v31.4s, v30.4s, v0.s[0]  ; CE4087DF
    sm3tt1b v31.4s, v30.4s, v0.s[3]  ; CE40B7DF
    sm3tt2a v2.4s, v1.4s, v15.s[0]  ; CE4F8822
    sm3tt2a v2.4s, v1.4s, v15.s[3]  ; CE4FB822
    sm3tt2a v31.4s, v30.4s, v0.s[0]  ; CE408BDF
    sm3tt2a v31.4s, v30.4s, v0.s[3]  ; CE40BBDF
    sm3tt2b v2.4s, v1.4s, v15.s[0]  ; CE4F8C22
    sm3tt2b v2.4s, v1.4s, v15.s[3]  ; CE4FBC22
    sm3tt2b v31.4s, v30.4s, v0.s[0]  ; CE408FDF
    sm3tt2b v31.4s, v30.4s, v0.s[3]  ; CE40BFDF
    sm3partw1 v2.4s, v1.4s, v15.4s  ; CE6FC022
    sm3partw1 v31.4s, v30.4s, v0.4s  ; CE60C3DF
    sm3partw2 v2.4s, v1.4s, v15.4s  ; CE6FC422
    sm3partw2 v31.4s, v30.4s, v0.4s  ; CE60C7DF
    sm4ekey v2.4s, v1.4s, v15.4s  ; CE6FC822
    sm4ekey v31.4s, v30.4s, v0.4s  ; CE60CBDF
    sm4e v2.4s, v1.4s  ; CEC08422
    sm4e v31.4s, v30.4s  ; CEC087DF
