; arm64_int_ops_golden.s — A64 整数位域 / 加宽乘 / 位计数 / CRC32 官方编码夹具
; 每条指令行尾 `; XXXXXXXX` 是 clang 14 (-march=armv9-a+crc, llvm-objdump) 的
; 原文编码锚点, 由 tools/a64_golden_check.py 逐条核对; 位图见 upstream/A64-INT-OPS.md。
; 覆盖 Bitfield 别名 (UBFX/UBFIZ/SBFX/SBFIZ/BFI/BFXIL/BFC/UXT*/SXT*)、LSL/LSR/ASR
; 别名、EXTR、DP(3 source) 加宽与高半乘、DP(2 source) LSLV/LSRV/ASRV/RORV/CRC32*、
; DP(1 source) RBIT/REV16/REV/REV32/CLZ/CLS, 以及 UDIV/SDIV/MADD/MSUB/MUL 的
; 32/64 位 sf 边界。来源: Arm DDI 0602 指令页位图 + LLVM MC 原文 encoding 锚点。
_start:
    ubfx w2, w0, #0, #1  ; 53000002
    ubfx w9, w3, #0, #1  ; 53000069
    ubfx w29, w15, #0, #1  ; 530001FD
    ubfx w2, w0, #3, #5  ; 53031C02
    ubfx w9, w3, #3, #5  ; 53031C69
    ubfx w29, w15, #3, #5  ; 53031DFD
    ubfx w2, w0, #4, #8  ; 53042C02
    ubfx w9, w3, #4, #8  ; 53042C69
    ubfx w29, w15, #4, #8  ; 53042DFD
    ubfx w2, w0, #16, #16  ; 53107C02
    ubfx w9, w3, #16, #16  ; 53107C69
    ubfx w29, w15, #16, #16  ; 53107DFD
    ubfx w2, w0, #31, #1  ; 531F7C02
    ubfx w9, w3, #31, #1  ; 531F7C69
    ubfx w29, w15, #31, #1  ; 531F7DFD
    ubfiz w2, w0, #0, #1  ; 53000002
    ubfiz w9, w3, #0, #1  ; 53000069
    ubfiz w29, w15, #0, #1  ; 530001FD
    ubfiz w2, w0, #3, #5  ; 531D1002
    ubfiz w9, w3, #3, #5  ; 531D1069
    ubfiz w29, w15, #3, #5  ; 531D11FD
    ubfiz w2, w0, #4, #8  ; 531C1C02
    ubfiz w9, w3, #4, #8  ; 531C1C69
    ubfiz w29, w15, #4, #8  ; 531C1DFD
    ubfiz w2, w0, #16, #16  ; 53103C02
    ubfiz w9, w3, #16, #16  ; 53103C69
    ubfiz w29, w15, #16, #16  ; 53103DFD
    ubfiz w2, w0, #31, #1  ; 53010002
    ubfiz w9, w3, #31, #1  ; 53010069
    ubfiz w29, w15, #31, #1  ; 530101FD
    sbfx w2, w0, #0, #1  ; 13000002
    sbfx w9, w3, #0, #1  ; 13000069
    sbfx w29, w15, #0, #1  ; 130001FD
    sbfx w2, w0, #3, #5  ; 13031C02
    sbfx w9, w3, #3, #5  ; 13031C69
    sbfx w29, w15, #3, #5  ; 13031DFD
    sbfx w2, w0, #4, #8  ; 13042C02
    sbfx w9, w3, #4, #8  ; 13042C69
    sbfx w29, w15, #4, #8  ; 13042DFD
    sbfx w2, w0, #16, #16  ; 13107C02
    sbfx w9, w3, #16, #16  ; 13107C69
    sbfx w29, w15, #16, #16  ; 13107DFD
    sbfx w2, w0, #31, #1  ; 131F7C02
    sbfx w9, w3, #31, #1  ; 131F7C69
    sbfx w29, w15, #31, #1  ; 131F7DFD
    sbfiz w2, w0, #0, #1  ; 13000002
    sbfiz w9, w3, #0, #1  ; 13000069
    sbfiz w29, w15, #0, #1  ; 130001FD
    sbfiz w2, w0, #3, #5  ; 131D1002
    sbfiz w9, w3, #3, #5  ; 131D1069
    sbfiz w29, w15, #3, #5  ; 131D11FD
    sbfiz w2, w0, #4, #8  ; 131C1C02
    sbfiz w9, w3, #4, #8  ; 131C1C69
    sbfiz w29, w15, #4, #8  ; 131C1DFD
    sbfiz w2, w0, #16, #16  ; 13103C02
    sbfiz w9, w3, #16, #16  ; 13103C69
    sbfiz w29, w15, #16, #16  ; 13103DFD
    sbfiz w2, w0, #31, #1  ; 13010002
    sbfiz w9, w3, #31, #1  ; 13010069
    sbfiz w29, w15, #31, #1  ; 130101FD
    bfi w2, w0, #0, #1  ; 33000002
    bfi w9, w3, #0, #1  ; 33000069
    bfi w29, w15, #0, #1  ; 330001FD
    bfi w2, w0, #3, #5  ; 331D1002
    bfi w9, w3, #3, #5  ; 331D1069
    bfi w29, w15, #3, #5  ; 331D11FD
    bfi w2, w0, #4, #8  ; 331C1C02
    bfi w9, w3, #4, #8  ; 331C1C69
    bfi w29, w15, #4, #8  ; 331C1DFD
    bfi w2, w0, #16, #16  ; 33103C02
    bfi w9, w3, #16, #16  ; 33103C69
    bfi w29, w15, #16, #16  ; 33103DFD
    bfi w2, w0, #31, #1  ; 33010002
    bfi w9, w3, #31, #1  ; 33010069
    bfi w29, w15, #31, #1  ; 330101FD
    bfxil w2, w0, #0, #1  ; 33000002
    bfxil w9, w3, #0, #1  ; 33000069
    bfxil w29, w15, #0, #1  ; 330001FD
    bfxil w2, w0, #3, #5  ; 33031C02
    bfxil w9, w3, #3, #5  ; 33031C69
    bfxil w29, w15, #3, #5  ; 33031DFD
    bfxil w2, w0, #4, #8  ; 33042C02
    bfxil w9, w3, #4, #8  ; 33042C69
    bfxil w29, w15, #4, #8  ; 33042DFD
    bfxil w2, w0, #16, #16  ; 33107C02
    bfxil w9, w3, #16, #16  ; 33107C69
    bfxil w29, w15, #16, #16  ; 33107DFD
    bfxil w2, w0, #31, #1  ; 331F7C02
    bfxil w9, w3, #31, #1  ; 331F7C69
    bfxil w29, w15, #31, #1  ; 331F7DFD
    bfc w0, #0, #1  ; 330003E0
    bfc w3, #0, #1  ; 330003E3
    bfc w0, #4, #8  ; 331C1FE0
    bfc w3, #4, #8  ; 331C1FE3
    bfc w0, #16, #16  ; 33103FE0
    bfc w3, #16, #16  ; 33103FE3
    ubfx x2, x0, #0, #1  ; D3400002
    ubfx x9, x3, #0, #1  ; D3400069
    ubfx x29, x15, #0, #1  ; D34001FD
    ubfx x2, x0, #3, #5  ; D3431C02
    ubfx x9, x3, #3, #5  ; D3431C69
    ubfx x29, x15, #3, #5  ; D3431DFD
    ubfx x2, x0, #4, #8  ; D3442C02
    ubfx x9, x3, #4, #8  ; D3442C69
    ubfx x29, x15, #4, #8  ; D3442DFD
    ubfx x2, x0, #32, #32  ; D360FC02
    ubfx x9, x3, #32, #32  ; D360FC69
    ubfx x29, x15, #32, #32  ; D360FDFD
    ubfx x2, x0, #63, #1  ; D37FFC02
    ubfx x9, x3, #63, #1  ; D37FFC69
    ubfx x29, x15, #63, #1  ; D37FFDFD
    ubfiz x2, x0, #0, #1  ; D3400002
    ubfiz x9, x3, #0, #1  ; D3400069
    ubfiz x29, x15, #0, #1  ; D34001FD
    ubfiz x2, x0, #3, #5  ; D37D1002
    ubfiz x9, x3, #3, #5  ; D37D1069
    ubfiz x29, x15, #3, #5  ; D37D11FD
    ubfiz x2, x0, #4, #8  ; D37C1C02
    ubfiz x9, x3, #4, #8  ; D37C1C69
    ubfiz x29, x15, #4, #8  ; D37C1DFD
    ubfiz x2, x0, #32, #32  ; D3607C02
    ubfiz x9, x3, #32, #32  ; D3607C69
    ubfiz x29, x15, #32, #32  ; D3607DFD
    ubfiz x2, x0, #63, #1  ; D3410002
    ubfiz x9, x3, #63, #1  ; D3410069
    ubfiz x29, x15, #63, #1  ; D34101FD
    sbfx x2, x0, #0, #1  ; 93400002
    sbfx x9, x3, #0, #1  ; 93400069
    sbfx x29, x15, #0, #1  ; 934001FD
    sbfx x2, x0, #3, #5  ; 93431C02
    sbfx x9, x3, #3, #5  ; 93431C69
    sbfx x29, x15, #3, #5  ; 93431DFD
    sbfx x2, x0, #4, #8  ; 93442C02
    sbfx x9, x3, #4, #8  ; 93442C69
    sbfx x29, x15, #4, #8  ; 93442DFD
    sbfx x2, x0, #32, #32  ; 9360FC02
    sbfx x9, x3, #32, #32  ; 9360FC69
    sbfx x29, x15, #32, #32  ; 9360FDFD
    sbfx x2, x0, #63, #1  ; 937FFC02
    sbfx x9, x3, #63, #1  ; 937FFC69
    sbfx x29, x15, #63, #1  ; 937FFDFD
    sbfiz x2, x0, #0, #1  ; 93400002
    sbfiz x9, x3, #0, #1  ; 93400069
    sbfiz x29, x15, #0, #1  ; 934001FD
    sbfiz x2, x0, #3, #5  ; 937D1002
    sbfiz x9, x3, #3, #5  ; 937D1069
    sbfiz x29, x15, #3, #5  ; 937D11FD
    sbfiz x2, x0, #4, #8  ; 937C1C02
    sbfiz x9, x3, #4, #8  ; 937C1C69
    sbfiz x29, x15, #4, #8  ; 937C1DFD
    sbfiz x2, x0, #32, #32  ; 93607C02
    sbfiz x9, x3, #32, #32  ; 93607C69
    sbfiz x29, x15, #32, #32  ; 93607DFD
    sbfiz x2, x0, #63, #1  ; 93410002
    sbfiz x9, x3, #63, #1  ; 93410069
    sbfiz x29, x15, #63, #1  ; 934101FD
    bfi x2, x0, #0, #1  ; B3400002
    bfi x9, x3, #0, #1  ; B3400069
    bfi x29, x15, #0, #1  ; B34001FD
    bfi x2, x0, #3, #5  ; B37D1002
    bfi x9, x3, #3, #5  ; B37D1069
    bfi x29, x15, #3, #5  ; B37D11FD
    bfi x2, x0, #4, #8  ; B37C1C02
    bfi x9, x3, #4, #8  ; B37C1C69
    bfi x29, x15, #4, #8  ; B37C1DFD
    bfi x2, x0, #32, #32  ; B3607C02
    bfi x9, x3, #32, #32  ; B3607C69
    bfi x29, x15, #32, #32  ; B3607DFD
    bfi x2, x0, #63, #1  ; B3410002
    bfi x9, x3, #63, #1  ; B3410069
    bfi x29, x15, #63, #1  ; B34101FD
    bfxil x2, x0, #0, #1  ; B3400002
    bfxil x9, x3, #0, #1  ; B3400069
    bfxil x29, x15, #0, #1  ; B34001FD
    bfxil x2, x0, #3, #5  ; B3431C02
    bfxil x9, x3, #3, #5  ; B3431C69
    bfxil x29, x15, #3, #5  ; B3431DFD
    bfxil x2, x0, #4, #8  ; B3442C02
    bfxil x9, x3, #4, #8  ; B3442C69
    bfxil x29, x15, #4, #8  ; B3442DFD
    bfxil x2, x0, #32, #32  ; B360FC02
    bfxil x9, x3, #32, #32  ; B360FC69
    bfxil x29, x15, #32, #32  ; B360FDFD
    bfxil x2, x0, #63, #1  ; B37FFC02
    bfxil x9, x3, #63, #1  ; B37FFC69
    bfxil x29, x15, #63, #1  ; B37FFDFD
    bfc x0, #0, #1  ; B34003E0
    bfc x3, #0, #1  ; B34003E3
    bfc x0, #4, #8  ; B37C1FE0
    bfc x3, #4, #8  ; B37C1FE3
    bfc x0, #32, #32  ; B3607FE0
    bfc x3, #32, #32  ; B3607FE3
    uxtb w2, w0  ; 53001C02
    uxtb w9, w3  ; 53001C69
    uxtb w29, w15  ; 53001DFD
    uxth w2, w0  ; 53003C02
    uxth w9, w3  ; 53003C69
    uxth w29, w15  ; 53003DFD
    sxtb x2, w0  ; 93401C02
    sxtb x9, w3  ; 93401C69
    sxtb x29, w15  ; 93401DFD
    sxth x2, w0  ; 93403C02
    sxth x9, w3  ; 93403C69
    sxth x29, w15  ; 93403DFD
    sxtw x2, w0  ; 93407C02
    sxtw x9, w3  ; 93407C69
    sxtw x29, w15  ; 93407DFD
    lsl w2, w0, #0  ; 53007C02
    lsl w9, w3, #0  ; 53007C69
    lsl w2, w0, #1  ; 531F7802
    lsl w9, w3, #1  ; 531F7869
    lsl w2, w0, #7  ; 53196002
    lsl w9, w3, #7  ; 53196069
    lsl w2, w0, #16  ; 53103C02
    lsl w9, w3, #16  ; 53103C69
    lsl w2, w0, #31  ; 53010002
    lsl w9, w3, #31  ; 53010069
    lsr w2, w0, #0  ; 53007C02
    lsr w9, w3, #0  ; 53007C69
    lsr w2, w0, #1  ; 53017C02
    lsr w9, w3, #1  ; 53017C69
    lsr w2, w0, #7  ; 53077C02
    lsr w9, w3, #7  ; 53077C69
    lsr w2, w0, #16  ; 53107C02
    lsr w9, w3, #16  ; 53107C69
    lsr w2, w0, #31  ; 531F7C02
    lsr w9, w3, #31  ; 531F7C69
    asr w2, w0, #0  ; 13007C02
    asr w9, w3, #0  ; 13007C69
    asr w2, w0, #1  ; 13017C02
    asr w9, w3, #1  ; 13017C69
    asr w2, w0, #7  ; 13077C02
    asr w9, w3, #7  ; 13077C69
    asr w2, w0, #16  ; 13107C02
    asr w9, w3, #16  ; 13107C69
    asr w2, w0, #31  ; 131F7C02
    asr w9, w3, #31  ; 131F7C69
    udiv w2, w0, w1  ; 1AC10802
    udiv w9, w3, w7  ; 1AC70869
    udiv w29, w15, w30  ; 1ADE09FD
    sdiv w2, w0, w1  ; 1AC10C02
    sdiv w9, w3, w7  ; 1AC70C69
    sdiv w29, w15, w30  ; 1ADE0DFD
    mul w2, w0, w1  ; 1B017C02
    mul w9, w3, w7  ; 1B077C69
    mul w29, w15, w30  ; 1B1E7DFD
    madd w2, w0, w1, w3  ; 1B010C02
    madd w9, w3, w7, w11  ; 1B072C69
    madd w29, w15, w30, wzr  ; 1B1E7DFD
    msub w2, w0, w1, w3  ; 1B018C02
    msub w9, w3, w7, w11  ; 1B07AC69
    msub w29, w15, w30, wzr  ; 1B1EFDFD
    lsl x2, x0, #0  ; D340FC02
    lsl x9, x3, #0  ; D340FC69
    lsl x2, x0, #1  ; D37FF802
    lsl x9, x3, #1  ; D37FF869
    lsl x2, x0, #7  ; D379E002
    lsl x9, x3, #7  ; D379E069
    lsl x2, x0, #32  ; D3607C02
    lsl x9, x3, #32  ; D3607C69
    lsl x2, x0, #63  ; D3410002
    lsl x9, x3, #63  ; D3410069
    lsr x2, x0, #0  ; D340FC02
    lsr x9, x3, #0  ; D340FC69
    lsr x2, x0, #1  ; D341FC02
    lsr x9, x3, #1  ; D341FC69
    lsr x2, x0, #7  ; D347FC02
    lsr x9, x3, #7  ; D347FC69
    lsr x2, x0, #32  ; D360FC02
    lsr x9, x3, #32  ; D360FC69
    lsr x2, x0, #63  ; D37FFC02
    lsr x9, x3, #63  ; D37FFC69
    asr x2, x0, #0  ; 9340FC02
    asr x9, x3, #0  ; 9340FC69
    asr x2, x0, #1  ; 9341FC02
    asr x9, x3, #1  ; 9341FC69
    asr x2, x0, #7  ; 9347FC02
    asr x9, x3, #7  ; 9347FC69
    asr x2, x0, #32  ; 9360FC02
    asr x9, x3, #32  ; 9360FC69
    asr x2, x0, #63  ; 937FFC02
    asr x9, x3, #63  ; 937FFC69
    udiv x2, x0, x1  ; 9AC10802
    udiv x9, x3, x7  ; 9AC70869
    udiv x29, x15, x30  ; 9ADE09FD
    sdiv x2, x0, x1  ; 9AC10C02
    sdiv x9, x3, x7  ; 9AC70C69
    sdiv x29, x15, x30  ; 9ADE0DFD
    mul x2, x0, x1  ; 9B017C02
    mul x9, x3, x7  ; 9B077C69
    mul x29, x15, x30  ; 9B1E7DFD
    madd x2, x0, x1, x3  ; 9B010C02
    madd x9, x3, x7, x11  ; 9B072C69
    madd x29, x15, x30, xzr  ; 9B1E7DFD
    msub x2, x0, x1, x3  ; 9B018C02
    msub x9, x3, x7, x11  ; 9B07AC69
    msub x29, x15, x30, xzr  ; 9B1EFDFD
    extr w2, w0, w1, #0  ; 13810002
    extr w9, w3, w7, #0  ; 13870069
    extr w2, w0, w1, #1  ; 13810402
    extr w9, w3, w7, #1  ; 13870469
    extr w2, w0, w1, #8  ; 13812002
    extr w9, w3, w7, #8  ; 13872069
    extr w2, w0, w1, #31  ; 13817C02
    extr w9, w3, w7, #31  ; 13877C69
    extr x2, x0, x1, #0  ; 93C10002
    extr x9, x3, x7, #0  ; 93C70069
    extr x2, x0, x1, #1  ; 93C10402
    extr x9, x3, x7, #1  ; 93C70469
    extr x2, x0, x1, #8  ; 93C12002
    extr x9, x3, x7, #8  ; 93C72069
    extr x2, x0, x1, #63  ; 93C1FC02
    extr x9, x3, x7, #63  ; 93C7FC69
    mneg w2, w0, w1  ; 1B01FC02
    mneg x9, x3, x7  ; 9B07FC69
    mneg w29, w15, w30  ; 1B1EFDFD
    smaddl x2, w0, w1, x3  ; 9B210C02
    smaddl x9, w3, w7, x11  ; 9B272C69
    smaddl x29, w15, w30, xzr  ; 9B3E7DFD
    smsubl x2, w0, w1, x3  ; 9B218C02
    smsubl x9, w3, w7, x11  ; 9B27AC69
    smsubl x29, w15, w30, xzr  ; 9B3EFDFD
    umaddl x2, w0, w1, x3  ; 9BA10C02
    umaddl x9, w3, w7, x11  ; 9BA72C69
    umaddl x29, w15, w30, xzr  ; 9BBE7DFD
    umsubl x2, w0, w1, x3  ; 9BA18C02
    umsubl x9, w3, w7, x11  ; 9BA7AC69
    umsubl x29, w15, w30, xzr  ; 9BBEFDFD
    smull x2, w0, w1  ; 9B217C02
    smull x9, w3, w7  ; 9B277C69
    smull x29, w15, w30  ; 9B3E7DFD
    umull x2, w0, w1  ; 9BA17C02
    umull x9, w3, w7  ; 9BA77C69
    umull x29, w15, w30  ; 9BBE7DFD
    smulh x2, x0, x1  ; 9B417C02
    smulh x9, x3, x7  ; 9B477C69
    smulh x29, x15, x30  ; 9B5E7DFD
    umulh x2, x0, x1  ; 9BC17C02
    umulh x9, x3, x7  ; 9BC77C69
    umulh x29, x15, x30  ; 9BDE7DFD
    madd x2, x0, x1, x3  ; 9B010C02
    madd x9, x3, x7, x11  ; 9B072C69
    madd x29, x15, x30, xzr  ; 9B1E7DFD
    msub x2, x0, x1, x3  ; 9B018C02
    msub x9, x3, x7, x11  ; 9B07AC69
    msub x29, x15, x30, xzr  ; 9B1EFDFD
    lslv w2, w0, w1  ; 1AC12002
    lslv w9, w3, w7  ; 1AC72069
    lslv x2, x0, x1  ; 9AC12002
    lslv x9, x3, x7  ; 9AC72069
    lsrv w2, w0, w1  ; 1AC12402
    lsrv w9, w3, w7  ; 1AC72469
    lsrv x2, x0, x1  ; 9AC12402
    lsrv x9, x3, x7  ; 9AC72469
    asrv w2, w0, w1  ; 1AC12802
    asrv w9, w3, w7  ; 1AC72869
    asrv x2, x0, x1  ; 9AC12802
    asrv x9, x3, x7  ; 9AC72869
    rorv w2, w0, w1  ; 1AC12C02
    rorv w9, w3, w7  ; 1AC72C69
    rorv x2, x0, x1  ; 9AC12C02
    rorv x9, x3, x7  ; 9AC72C69
    crc32b w2, w0, w1  ; 1AC14002
    crc32b w9, w3, w7  ; 1AC74069
    crc32b w29, w15, w30  ; 1ADE41FD
    crc32h w2, w0, w1  ; 1AC14402
    crc32h w9, w3, w7  ; 1AC74469
    crc32h w29, w15, w30  ; 1ADE45FD
    crc32w w2, w0, w1  ; 1AC14802
    crc32w w9, w3, w7  ; 1AC74869
    crc32w w29, w15, w30  ; 1ADE49FD
    crc32x w2, w0, x1  ; 9AC14C02
    crc32x w9, w3, x7  ; 9AC74C69
    crc32x w29, w15, x30  ; 9ADE4DFD
    crc32cb w2, w0, w1  ; 1AC15002
    crc32cb w9, w3, w7  ; 1AC75069
    crc32cb w29, w15, w30  ; 1ADE51FD
    crc32ch w2, w0, w1  ; 1AC15402
    crc32ch w9, w3, w7  ; 1AC75469
    crc32ch w29, w15, w30  ; 1ADE55FD
    crc32cw w2, w0, w1  ; 1AC15802
    crc32cw w9, w3, w7  ; 1AC75869
    crc32cw w29, w15, w30  ; 1ADE59FD
    crc32cx w2, w0, x1  ; 9AC15C02
    crc32cx w9, w3, x7  ; 9AC75C69
    crc32cx w29, w15, x30  ; 9ADE5DFD
    rbit w2, w0  ; 5AC00002
    rbit w9, w3  ; 5AC00069
    rbit w29, w15  ; 5AC001FD
    rev16 w2, w0  ; 5AC00402
    rev16 w9, w3  ; 5AC00469
    rev16 w29, w15  ; 5AC005FD
    rev w2, w0  ; 5AC00802
    rev w9, w3  ; 5AC00869
    rev w29, w15  ; 5AC009FD
    rev32 x2, x0  ; DAC00802
    rev32 x9, x3  ; DAC00869
    rev32 x29, x15  ; DAC009FD
    clz w2, w0  ; 5AC01002
    clz w9, w3  ; 5AC01069
    clz w29, w15  ; 5AC011FD
    cls w2, w0  ; 5AC01402
    cls w9, w3  ; 5AC01469
    cls w29, w15  ; 5AC015FD
    rbit x2, x0  ; DAC00002
    rbit x9, x3  ; DAC00069
    rev16 x2, x0  ; DAC00402
    rev16 x9, x3  ; DAC00469
    rev x2, x0  ; DAC00C02
    rev x9, x3  ; DAC00C69
    clz x2, x0  ; DAC01002
    clz x9, x3  ; DAC01069
    cls x2, x0  ; DAC01402
    cls x9, x3  ; DAC01469
