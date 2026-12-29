; arm64_fp_rounding.s — FSQRT / FPMulAdd IEEE-754 正确舍入校准 (端到端)
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp_rounding.s
;
; 期望值由 tools/fp_rounding_model.py 的**精确有理数 + 整数 isqrt 模型**生成
; (不依赖 libm / 硬件), 依据 IEEE 754-2019 roundTiesToEven 与 Arm DDI 0602
; FSQRT/FPMulAdd 的 Operation 伪代码; 用例含完全平方、次正规、舍入中点、
; 双舍入敏感 (旧 double 中间计算会错) 与牛顿迭代偏差 (旧 sqrt 会错) case。
; 解释器改用 C99 sqrt/sqrtf/fma/fmaf 单次舍入后应全部通过, 打印 fp=OK。
.str ok_s "fp=OK\n"
.str fail_s "fp=FAIL\n"
_start:
    ; [0] sqrt H 0 0 0x0 0x0 0x0 0x0
    mov w3, #0
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #0
    cmp w6, w10
    b.ne .Lfail
    ; [1] sqrt H 0 0 0x3C00 0x0 0x0 0x3C00
    mov w3, #15360
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #15360
    cmp w6, w10
    b.ne .Lfail
    ; [2] sqrt H 0 0 0x4000 0x0 0x0 0x3DA8
    mov w3, #16384
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #15784
    cmp w6, w10
    b.ne .Lfail
    ; [3] sqrt H 0 0 0x4400 0x0 0x0 0x4000
    mov w3, #17408
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #16384
    cmp w6, w10
    b.ne .Lfail
    ; [4] sqrt H 0 0 0x1 0x0 0x0 0xC00
    mov w3, #1
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #3072
    cmp w6, w10
    b.ne .Lfail
    ; [5] sqrt H 0 0 0x3FF 0x0 0x0 0x1FFF
    mov w3, #1023
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #8191
    cmp w6, w10
    b.ne .Lfail
    ; [6] sqrt H 0 0 0x400 0x0 0x0 0x2000
    mov w3, #1024
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #8192
    cmp w6, w10
    b.ne .Lfail
    ; [7] sqrt H 0 0 0x7BFF 0x0 0x0 0x5BFF
    mov w3, #31743
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #23551
    cmp w6, w10
    b.ne .Lfail
    ; [8] sqrt H 0 0 0x3555 0x0 0x0 0x389E
    mov w3, #13653
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #14494
    cmp w6, w10
    b.ne .Lfail
    ; [9] sqrt H 0 0 0x6A00 0x0 0x0 0x52EE
    mov w3, #27136
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #21230
    cmp w6, w10
    b.ne .Lfail
    ; [10] sqrt H 0 0 0xB817 0x0 0x0 0x7E00
    mov w3, #47127
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [11] sqrt H 0 0 0xC147 0x0 0x0 0x7E00
    mov w3, #49479
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [12] sqrt H 0 0 0xC93C 0x0 0x0 0x7E00
    mov w3, #51516
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [13] sqrt H 0 0 0x762A 0x0 0x0 0x58F7
    mov w3, #30250
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #22775
    cmp w6, w10
    b.ne .Lfail
    ; [14] sqrt H 0 0 0x97C1 0x0 0x0 0x7E00
    mov w3, #38849
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [15] sqrt H 0 0 0x24F8 0x0 0x0 0x3075
    mov w3, #9464
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #12405
    cmp w6, w10
    b.ne .Lfail
    ; [16] sqrt H 0 0 0x5679 0x0 0x0 0x4917
    mov w3, #22137
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #18711
    cmp w6, w10
    b.ne .Lfail
    ; [17] sqrt H 0 0 0x239A 0x0 0x0 0x2FCC
    mov w3, #9114
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #12236
    cmp w6, w10
    b.ne .Lfail
    ; [18] sqrt H 0 0 0x971F 0x0 0x0 0x7E00
    mov w3, #38687
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [19] sqrt H 0 0 0xBB92 0x0 0x0 0x7E00
    mov w3, #48018
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [20] sqrt H 0 0 0xF7A2 0x0 0x0 0x7E00
    mov w3, #63394
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [21] sqrt H 0 0 0xA7C7 0x0 0x0 0x7E00
    mov w3, #42951
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [22] sqrt H 0 0 0x34DB 0x0 0x0 0x3868
    mov w3, #13531
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #14440
    cmp w6, w10
    b.ne .Lfail
    ; [23] sqrt H 0 0 0xAFF1 0x0 0x0 0x7E00
    mov w3, #45041
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [24] sqrt H 0 0 0xBED3 0x0 0x0 0x7E00
    mov w3, #48851
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [25] sqrt H 0 0 0xB427 0x0 0x0 0x7E00
    mov w3, #46119
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [26] sqrt H 0 0 0x679 0x0 0x0 0x2117
    mov w3, #1657
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #8471
    cmp w6, w10
    b.ne .Lfail
    ; [27] sqrt H 0 0 0xE634 0x0 0x0 0x7E00
    mov w3, #58932
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [28] sqrt H 0 0 0x584D 0x0 0x0 0x49DE
    mov w3, #22605
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #18910
    cmp w6, w10
    b.ne .Lfail
    ; [29] sqrt H 0 0 0xE770 0x0 0x0 0x7E00
    mov w3, #59248
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [30] sqrt H 0 0 0x281D 0x0 0x0 0x31BD
    mov w3, #10269
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #12733
    cmp w6, w10
    b.ne .Lfail
    ; [31] sqrt H 0 0 0x8C38 0x0 0x0 0x7E00
    mov w3, #35896
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [32] sqrt H 0 0 0xA6C3 0x0 0x0 0x7E00
    mov w3, #42691
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #32256
    cmp w6, w10
    b.ne .Lfail
    ; [33] sqrt H 0 0 0x2DAD 0x0 0x0 0x34C4
    mov w3, #11693
    fmov h0, w3
    fsqrt h4, h0
    fmov w6, h4
    mov w10, #13508
    cmp w6, w10
    b.ne .Lfail
    ; [34] sqrt S 0 0 0x0 0x0 0x0 0x0
    mov w3, #0
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #0
    cmp w6, w10
    b.ne .Lfail
    ; [35] sqrt S 0 0 0x3F800000 0x0 0x0 0x3F800000
    mov w3, #1065353216
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1065353216
    cmp w6, w10
    b.ne .Lfail
    ; [36] sqrt S 0 0 0x40000000 0x0 0x0 0x3FB504F3
    mov w3, #1073741824
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1068827891
    cmp w6, w10
    b.ne .Lfail
    ; [37] sqrt S 0 0 0x40800000 0x0 0x0 0x40000000
    mov w3, #1082130432
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1073741824
    cmp w6, w10
    b.ne .Lfail
    ; [38] sqrt S 0 0 0x1 0x0 0x0 0x1A3504F3
    mov w3, #1
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #439682291
    cmp w6, w10
    b.ne .Lfail
    ; [39] sqrt S 0 0 0x7FFFFF 0x0 0x0 0x1FFFFFFF
    mov w3, #8388607
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #536870911
    cmp w6, w10
    b.ne .Lfail
    ; [40] sqrt S 0 0 0x800000 0x0 0x0 0x20000000
    mov w3, #8388608
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #536870912
    cmp w6, w10
    b.ne .Lfail
    ; [41] sqrt S 0 0 0x7F7FFFFF 0x0 0x0 0x5F7FFFFF
    mov w3, #2139095039
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1602224127
    cmp w6, w10
    b.ne .Lfail
    ; [42] sqrt S 0 0 0x3F7FFFFF 0x0 0x0 0x3F7FFFFF
    mov w3, #1065353215
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1065353215
    cmp w6, w10
    b.ne .Lfail
    ; [43] sqrt S 0 0 0x40490FDB 0x0 0x0 0x3FE2DFC5
    mov w3, #1078530011
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1071833029
    cmp w6, w10
    b.ne .Lfail
    ; [44] sqrt S 0 0 0xE64837CB 0x0 0x0 0x7FC00000
    mov w3, #3863492555
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [45] sqrt S 0 0 0x46A9E0B1 0x0 0x0 0x431375AB
    mov w3, #1185538225
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1125348779
    cmp w6, w10
    b.ne .Lfail
    ; [46] sqrt S 0 0 0x6B679BA1 0x0 0x0 0x55737FAC
    mov w3, #1801952161
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1433632684
    cmp w6, w10
    b.ne .Lfail
    ; [47] sqrt S 0 0 0x2BC22400 0x0 0x0 0x359DA38A
    mov w3, #734143488
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #899523466
    cmp w6, w10
    b.ne .Lfail
    ; [48] sqrt S 0 0 0x66D2613F 0x0 0x0 0x53241974
    mov w3, #1725063487
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1394874740
    cmp w6, w10
    b.ne .Lfail
    ; [49] sqrt S 0 0 0xDEDA5FA3 0x0 0x0 0x7FC00000
    mov w3, #3738853283
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [50] sqrt S 0 0 0x5DF80579 0x0 0x0 0x4EB22D17
    mov w3, #1576535417
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1320299799
    cmp w6, w10
    b.ne .Lfail
    ; [51] sqrt S 0 0 0x60C1CDDB 0x0 0x0 0x501D808D
    mov w3, #1623313883
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1344110733
    cmp w6, w10
    b.ne .Lfail
    ; [52] sqrt S 0 0 0x1F277D96 0x0 0x0 0x2F4F11AC
    mov w3, #522681750
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #793711020
    cmp w6, w10
    b.ne .Lfail
    ; [53] sqrt S 0 0 0x7A2E143A 0x0 0x0 0x5CD31A37
    mov w3, #2049840186
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1557338679
    cmp w6, w10
    b.ne .Lfail
    ; [54] sqrt S 0 0 0xAA3DA6CE 0x0 0x0 0x7FC00000
    mov w3, #2856167118
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [55] sqrt S 0 0 0xF748B2BC 0x0 0x0 0x7FC00000
    mov w3, #4148736700
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [56] sqrt S 0 0 0xA3467D71 0x0 0x0 0x7FC00000
    mov w3, #2739305841
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [57] sqrt S 0 0 0xC8BB51BD 0x0 0x0 0x7FC00000
    mov w3, #3367719357
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [58] sqrt S 0 0 0xD35DF0A3 0x0 0x0 0x7FC00000
    mov w3, #3546149027
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [59] sqrt S 0 0 0xC032154A 0x0 0x0 0x7FC00000
    mov w3, #3224507722
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [60] sqrt S 0 0 0xB6D3C9B3 0x0 0x0 0x7FC00000
    mov w3, #3067333043
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [61] sqrt S 0 0 0xF5ED580C 0x0 0x0 0x7FC00000
    mov w3, #4125972492
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [62] sqrt S 0 0 0xF97AC81F 0x0 0x0 0x7FC00000
    mov w3, #4185573407
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [63] sqrt S 0 0 0x5056EDD8 0x0 0x0 0x47EA913E
    mov w3, #1347874264
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1206554942
    cmp w6, w10
    b.ne .Lfail
    ; [64] sqrt S 0 0 0x5A0A6D94 0x0 0x0 0x4CBC3FAC
    mov w3, #1510632852
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1287405484
    cmp w6, w10
    b.ne .Lfail
    ; [65] sqrt S 0 0 0x7C2E1D3A 0x0 0x0 0x5DD31FAC
    mov w3, #2083396922
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #1574117292
    cmp w6, w10
    b.ne .Lfail
    ; [66] sqrt S 0 0 0xF9C6B4C8 0x0 0x0 0x7FC00000
    mov w3, #4190549192
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #2143289344
    cmp w6, w10
    b.ne .Lfail
    ; [67] sqrt S 0 0 0x48FB943 0x0 0x0 0x2207A25A
    mov w3, #76527939
    fmov s0, w3
    fsqrt s4, s0
    fmov w6, s4
    mov w10, #570925658
    cmp w6, w10
    b.ne .Lfail
    ; [68] sqrt D 0 0 0x0 0x0 0x0 0x0
    mov x3, #0
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #0
    cmp x6, x10
    b.ne .Lfail
    ; [69] sqrt D 0 0 0x3FF0000000000000 0x0 0x0 0x3FF0000000000000
    mov x3, #4607182418800017408
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4607182418800017408
    cmp x6, x10
    b.ne .Lfail
    ; [70] sqrt D 0 0 0x4000000000000000 0x0 0x0 0x3FF6A09E667F3BCD
    mov x3, #4611686018427387904
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4609047870845172685
    cmp x6, x10
    b.ne .Lfail
    ; [71] sqrt D 0 0 0x4008000000000000 0x0 0x0 0x3FFBB67AE8584CAA
    mov x3, #4613937818241073152
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4610479282544200874
    cmp x6, x10
    b.ne .Lfail
    ; [72] sqrt D 0 0 0x1 0x0 0x0 0x1E60000000000000
    mov x3, #1
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #2188749418902061056
    cmp x6, x10
    b.ne .Lfail
    ; [73] sqrt D 0 0 0xFFFFFFFFFFFFF 0x0 0x0 0x1FFFFFFFFFFFFFFF
    mov x3, #4503599627370495
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #2305843009213693951
    cmp x6, x10
    b.ne .Lfail
    ; [74] sqrt D 0 0 0x10000000000000 0x0 0x0 0x2000000000000000
    mov x3, #4503599627370496
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #2305843009213693952
    cmp x6, x10
    b.ne .Lfail
    ; [75] sqrt D 0 0 0x7FEFFFFFFFFFFFFF 0x0 0x0 0x5FEFFFFFFFFFFFFF
    mov x3, #9218868437227405311
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #6913025428013711359
    cmp x6, x10
    b.ne .Lfail
    ; [76] sqrt D 0 0 0x3FEFFFFFFFFFFFFF 0x0 0x0 0x3FEFFFFFFFFFFFFF
    mov x3, #4607182418800017407
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4607182418800017407
    cmp x6, x10
    b.ne .Lfail
    ; [77] sqrt D 0 0 0x400921FB54442D18 0x0 0x0 0x3FFC5BF891B4EF6A
    mov x3, #4614256656552045848
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4610661241675116394
    cmp x6, x10
    b.ne .Lfail
    ; [78] sqrt D 0 0 0x81E10CEB20EFADAA 0x0 0x0 0x7FF8000000000000
    mov x3, #9358775704662027690
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [79] sqrt D 0 0 0x1B554C20F3EB4F31 0x0 0x0 0x2DA275AA7FADD6F2
    mov x3, #1969564116459409201
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #3288320053080872690
    cmp x6, x10
    b.ne .Lfail
    ; [80] sqrt D 0 0 0xABBD071AB55664C9 0x0 0x0 0x7FF8000000000000
    mov x3, #12375055162376873161
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [81] sqrt D 0 0 0x76014C916B13A9E3 0x0 0x0 0x5AF78730E2FE69BE
    mov x3, #8503161758902626787
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #6554856426697550270
    cmp x6, x10
    b.ne .Lfail
    ; [82] sqrt D 0 0 0x45395B55B51C823E 0x0 0x0 0x429424678D018608
    mov x3, #4988118485958427198
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4797499530222339592
    cmp x6, x10
    b.ne .Lfail
    ; [83] sqrt D 0 0 0x48DAF928E4E4A177 0x0 0x0 0x4464C63A034D0928
    mov x3, #5249782269687931255
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4928281844715948328
    cmp x6, x10
    b.ne .Lfail
    ; [84] sqrt D 0 0 0xE986C8894350E6F0 0x0 0x0 0x7FF8000000000000
    mov x3, #16827357549581887216
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [85] sqrt D 0 0 0xE5B27B48AA75A791 0x0 0x0 0x7FF8000000000000
    mov x3, #16551427132567693201
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [86] sqrt D 0 0 0xC6B42E747BECC7A0 0x0 0x0 0x7FF8000000000000
    mov x3, #14318120193147848608
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [87] sqrt D 0 0 0xE16FF2793209A3DC 0x0 0x0 0x7FF8000000000000
    mov x3, #16244468983293125596
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [88] sqrt D 0 0 0x14B8B7F3781C8EA 0x0 0x0 0x209DB062BDE1556C
    mov x3, #93321595799587050
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #2350228518696211820
    cmp x6, x10
    b.ne .Lfail
    ; [89] sqrt D 0 0 0xC6995546BCE1D54D 0x0 0x0 0x7FF8000000000000
    mov x3, #14310563053251450189
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [90] sqrt D 0 0 0x456BE6A336AD2B07 0x0 0x0 0x42ADE15873C91236
    mov x3, #5002345399796443911
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4804744147490116150
    cmp x6, x10
    b.ne .Lfail
    ; [91] sqrt D 0 0 0xBA3838DAFA396C6 0x0 0x0 0x25C8FD27512A8F6E
    mov x3, #838658600181405382
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #2722704320052760430
    cmp x6, x10
    b.ne .Lfail
    ; [92] sqrt D 0 0 0x909784B506744CC7 0x0 0x0 0x7FF8000000000000
    mov x3, #10418942175977163975
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [93] sqrt D 0 0 0x8EE57CE332A1D5B0 0x0 0x0 0x7FF8000000000000
    mov x3, #10296773438301394352
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [94] sqrt D 0 0 0xCF569FB90CA02B92 0x0 0x0 0x7FF8000000000000
    mov x3, #14940304430977788818
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [95] sqrt D 0 0 0xCECB80E125BFA487 0x0 0x0 0x7FF8000000000000
    mov x3, #14901145496574731399
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [96] sqrt D 0 0 0xC559B5E73EFA1A1E 0x0 0x0 0x7FF8000000000000
    mov x3, #14220597303197702686
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [97] sqrt D 0 0 0x456EFD3FE2466D10 0x0 0x0 0x42AF7D9632A20039
    mov x3, #5003214686876232976
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #4805197411475652665
    cmp x6, x10
    b.ne .Lfail
    ; [98] sqrt D 0 0 0xC3C43ADEDE3B4CA7 0x0 0x0 0x7FF8000000000000
    mov x3, #14106464661716815015
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [99] sqrt D 0 0 0x59B14EC36D117926 0x0 0x0 0x4CD0A4183DFB11AD
    mov x3, #6463033541508823334
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #5535104366064374189
    cmp x6, x10
    b.ne .Lfail
    ; [100] sqrt D 0 0 0xB8813EF422087AEB 0x0 0x0 0x7FF8000000000000
    mov x3, #13294976793238338283
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [101] sqrt D 0 0 0xCB782E0A60603D81 0x0 0x0 0x7FF8000000000000
    mov x3, #14661519209006120321
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #9221120237041090560
    cmp x6, x10
    b.ne .Lfail
    ; [102] fma H 0 0 0x3C00 0x4000 0x3FF 0x3C00
    mov w3, #15360
    mov w4, #16384
    mov w5, #1023
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #15360
    cmp w6, w10
    b.ne .Lfail
    ; [103] fma H 0 0 0x1 0x3800 0x4800 0x4400
    mov w3, #1
    mov w4, #14336
    mov w5, #18432
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #17408
    cmp w6, w10
    b.ne .Lfail
    ; [104] fma H 0 0 0x3FF 0x3800 0x4800 0x4400
    mov w3, #1023
    mov w4, #14336
    mov w5, #18432
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #17408
    cmp w6, w10
    b.ne .Lfail
    ; [105] fma H 0 0 0x3C00 0x3800 0x4800 0x4500
    mov w3, #15360
    mov w4, #14336
    mov w5, #18432
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #17664
    cmp w6, w10
    b.ne .Lfail
    ; [106] fma H 0 0 0x4800 0x3C00 0x3800 0x4840
    mov w3, #18432
    mov w4, #15360
    mov w5, #14336
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #18496
    cmp w6, w10
    b.ne .Lfail
    ; [107] fma H 0 0 0x4800 0x4000 0x4000 0x4A00
    mov w3, #18432
    mov w4, #16384
    mov w5, #16384
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #18944
    cmp w6, w10
    b.ne .Lfail
    ; [108] fma H 0 0 0x3C00 0x3800 0x3FF 0x3C00
    mov w3, #15360
    mov w4, #14336
    mov w5, #1023
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #15360
    cmp w6, w10
    b.ne .Lfail
    ; [109] fma H 0 0 0x4000 0x3FF 0x3C00 0x4000
    mov w3, #16384
    mov w4, #1023
    mov w5, #15360
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #16384
    cmp w6, w10
    b.ne .Lfail
    ; [110] fma H 0 0 0x3C00 0x3800 0x1 0x3C00
    mov w3, #15360
    mov w4, #14336
    mov w5, #1
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #15360
    cmp w6, w10
    b.ne .Lfail
    ; [111] fma H 0 1 0x4000 0x1 0x3FF 0x4000
    mov w3, #16384
    mov w4, #1
    mov w5, #1023
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #16384
    cmp w6, w10
    b.ne .Lfail
    ; [112] fma H 0 1 0x4800 0x1 0x4000 0x4800
    mov w3, #18432
    mov w4, #1
    mov w5, #16384
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #18432
    cmp w6, w10
    b.ne .Lfail
    ; [113] fma H 0 1 0x3C00 0x3800 0x4000 0x0
    mov w3, #15360
    mov w4, #14336
    mov w5, #16384
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #0
    cmp w6, w10
    b.ne .Lfail
    ; [114] fma H 0 1 0x3C00 0x4800 0x3800 0xC200
    mov w3, #15360
    mov w4, #18432
    mov w5, #14336
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #49664
    cmp w6, w10
    b.ne .Lfail
    ; [115] fma H 0 1 0x1 0x3800 0x4800 0xC400
    mov w3, #1
    mov w4, #14336
    mov w5, #18432
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #50176
    cmp w6, w10
    b.ne .Lfail
    ; [116] fma H 0 1 0x3800 0x3C00 0x1 0x3800
    mov w3, #14336
    mov w4, #15360
    mov w5, #1
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #14336
    cmp w6, w10
    b.ne .Lfail
    ; [117] fma H 0 1 0x3C00 0x4000 0x3FF 0x3C00
    mov w3, #15360
    mov w4, #16384
    mov w5, #1023
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #15360
    cmp w6, w10
    b.ne .Lfail
    ; [118] fma H 0 1 0x1 0x4000 0x3800 0xBC00
    mov w3, #1
    mov w4, #16384
    mov w5, #14336
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #48128
    cmp w6, w10
    b.ne .Lfail
    ; [119] fma H 0 1 0x4800 0x3FF 0x4800 0x4800
    mov w3, #18432
    mov w4, #1023
    mov w5, #18432
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #18432
    cmp w6, w10
    b.ne .Lfail
    ; [120] fma H 1 0 0x1 0x3FF 0x3C00 0x8400
    mov w3, #1
    mov w4, #1023
    mov w5, #15360
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #33792
    cmp w6, w10
    b.ne .Lfail
    ; [121] fma H 1 0 0x4800 0x4000 0x3FF 0xC800
    mov w3, #18432
    mov w4, #16384
    mov w5, #1023
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #51200
    cmp w6, w10
    b.ne .Lfail
    ; [122] fma H 1 0 0x3FF 0x3FF 0x4000 0x89FE
    mov w3, #1023
    mov w4, #1023
    mov w5, #16384
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #35326
    cmp w6, w10
    b.ne .Lfail
    ; [123] fma H 1 0 0x3FF 0x4000 0x3800 0xBC00
    mov w3, #1023
    mov w4, #16384
    mov w5, #14336
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #48128
    cmp w6, w10
    b.ne .Lfail
    ; [124] fma H 1 0 0x3C00 0x3800 0x3C00 0xBE00
    mov w3, #15360
    mov w4, #14336
    mov w5, #15360
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #48640
    cmp w6, w10
    b.ne .Lfail
    ; [125] fma H 1 0 0x3FF 0x3800 0x1 0x8400
    mov w3, #1023
    mov w4, #14336
    mov w5, #1
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #33792
    cmp w6, w10
    b.ne .Lfail
    ; [126] fma H 1 0 0x4800 0x1 0x3800 0xC800
    mov w3, #18432
    mov w4, #1
    mov w5, #14336
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #51200
    cmp w6, w10
    b.ne .Lfail
    ; [127] fma H 1 0 0x3C00 0x4000 0x3800 0xC000
    mov w3, #15360
    mov w4, #16384
    mov w5, #14336
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #49152
    cmp w6, w10
    b.ne .Lfail
    ; [128] fma H 1 0 0x4000 0x3C00 0x4800 0xC900
    mov w3, #16384
    mov w4, #15360
    mov w5, #18432
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #51456
    cmp w6, w10
    b.ne .Lfail
    ; [129] fma H 1 1 0x3FF 0x1 0x3FF 0x83FF
    mov w3, #1023
    mov w4, #1
    mov w5, #1023
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #33791
    cmp w6, w10
    b.ne .Lfail
    ; [130] fma H 1 1 0x3800 0x4000 0x4800 0x4BC0
    mov w3, #14336
    mov w4, #16384
    mov w5, #18432
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #19392
    cmp w6, w10
    b.ne .Lfail
    ; [131] fma H 1 1 0x4800 0x1 0x3C00 0xC800
    mov w3, #18432
    mov w4, #1
    mov w5, #15360
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #51200
    cmp w6, w10
    b.ne .Lfail
    ; [132] fma H 1 1 0x3FF 0x4000 0x4800 0x4C00
    mov w3, #1023
    mov w4, #16384
    mov w5, #18432
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #19456
    cmp w6, w10
    b.ne .Lfail
    ; [133] fma H 1 1 0x1 0x3FF 0x4000 0x7FD
    mov w3, #1
    mov w4, #1023
    mov w5, #16384
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #2045
    cmp w6, w10
    b.ne .Lfail
    ; [134] fma H 1 1 0x3800 0x3800 0x3800 0xB400
    mov w3, #14336
    mov w4, #14336
    mov w5, #14336
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #46080
    cmp w6, w10
    b.ne .Lfail
    ; [135] fma H 1 1 0x3C00 0x4800 0x3800 0x4200
    mov w3, #15360
    mov w4, #18432
    mov w5, #14336
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #16896
    cmp w6, w10
    b.ne .Lfail
    ; [136] fma H 1 1 0x4000 0x3C00 0x4000 0x0
    mov w3, #16384
    mov w4, #15360
    mov w5, #16384
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #0
    cmp w6, w10
    b.ne .Lfail
    ; [137] fma H 1 1 0x4000 0x3FF 0x3FF 0xC000
    mov w3, #16384
    mov w4, #1023
    mov w5, #1023
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #49152
    cmp w6, w10
    b.ne .Lfail
    ; [138] fma H 1 0 0x1EB0 0x5559 0xE382 0x7C00
    mov w3, #7856
    mov w4, #21849
    mov w5, #58242
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #31744
    cmp w6, w10
    b.ne .Lfail
    ; [139] fma H 1 0 0x20F7 0x11D8 0xAD43 0xA0EF
    mov w3, #8439
    mov w4, #4568
    mov w5, #44355
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #41199
    cmp w6, w10
    b.ne .Lfail
    ; [140] fma H 1 1 0x5223 0xBC8E 0x9F38 0xD223
    mov w3, #21027
    mov w4, #48270
    mov w5, #40760
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #53795
    cmp w6, w10
    b.ne .Lfail
    ; [141] fma H 0 0 0xB447 0xF398 0xD03C 0x7C00
    mov w3, #46151
    mov w4, #62360
    mov w5, #53308
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #31744
    cmp w6, w10
    b.ne .Lfail
    ; [142] fma H 1 0 0x884E 0xD3D4 0x460B 0x5DEA
    mov w3, #34894
    mov w4, #54228
    mov w5, #17931
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #24042
    cmp w6, w10
    b.ne .Lfail
    ; [143] fma H 0 1 0x861A 0x9487 0xEAAA 0xC38B
    mov w3, #34330
    mov w4, #38023
    mov w5, #60074
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #50059
    cmp w6, w10
    b.ne .Lfail
    ; [144] fma H 1 1 0x92F9 0x75FC 0xF14B 0xFC00
    mov w3, #37625
    mov w4, #30204
    mov w5, #61771
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #64512
    cmp w6, w10
    b.ne .Lfail
    ; [145] fma H 1 0 0x46B7 0x7178 0x1B6F 0xD1EC
    mov w3, #18103
    mov w4, #29048
    mov w5, #7023
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #53740
    cmp w6, w10
    b.ne .Lfail
    ; [146] fma H 1 0 0xEE52 0x1DC6 0x4A15 0x6E52
    mov w3, #61010
    mov w4, #7622
    mov w5, #18965
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #28242
    cmp w6, w10
    b.ne .Lfail
    ; [147] fma H 1 1 0x46CE 0x51A4 0x61E6 0x7828
    mov w3, #18126
    mov w4, #20900
    mov w5, #25062
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #30760
    cmp w6, w10
    b.ne .Lfail
    ; [148] fma H 1 0 0xA257 0x9D79 0x1169 0x2257
    mov w3, #41559
    mov w4, #40313
    mov w5, #4457
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #8791
    cmp w6, w10
    b.ne .Lfail
    ; [149] fma H 0 1 0xB657 0xE3EA 0xE504 0xFC00
    mov w3, #46679
    mov w4, #58346
    mov w5, #58628
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #64512
    cmp w6, w10
    b.ne .Lfail
    ; [150] fma H 0 1 0x88F1 0x1794 0xAFA2 0x494
    mov w3, #35057
    mov w4, #6036
    mov w5, #44962
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmsub h6, h1, h2, h0
    fmov w6, h6
    mov w10, #1172
    cmp w6, w10
    b.ne .Lfail
    ; [151] fma H 1 0 0x9A1E 0xCA39 0x72A0 0x7C00
    mov w3, #39454
    mov w4, #51769
    mov w5, #29344
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #31744
    cmp w6, w10
    b.ne .Lfail
    ; [152] fma H 0 0 0x2628 0x93FA 0x1F7C 0x2628
    mov w3, #9768
    mov w4, #37882
    mov w5, #8060
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #9768
    cmp w6, w10
    b.ne .Lfail
    ; [153] fma H 1 0 0x2AD2 0x8829 0x67CE 0x3269
    mov w3, #10962
    mov w4, #34857
    mov w5, #26574
    fmov h0, w3
    fmov h1, w4
    fmov h2, w5
    fnmadd h6, h1, h2, h0
    fmov w6, h6
    mov w10, #12905
    cmp w6, w10
    b.ne .Lfail
    ; [154] fma S 0 0 0x3F800000 0x3F000000 0x41000000 0x40A00000
    mov w3, #1065353216
    mov w4, #1056964608
    mov w5, #1090519040
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1084227584
    cmp w6, w10
    b.ne .Lfail
    ; [155] fma S 0 0 0x3F800000 0x1 0x3F800000 0x3F800000
    mov w3, #1065353216
    mov w4, #1
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1065353216
    cmp w6, w10
    b.ne .Lfail
    ; [156] fma S 0 0 0x7FFFFF 0x7FFFFF 0x1 0x7FFFFF
    mov w3, #8388607
    mov w4, #8388607
    mov w5, #1
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #8388607
    cmp w6, w10
    b.ne .Lfail
    ; [157] fma S 0 0 0x7FFFFF 0x3F800000 0x41000000 0x41000000
    mov w3, #8388607
    mov w4, #1065353216
    mov w5, #1090519040
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1090519040
    cmp w6, w10
    b.ne .Lfail
    ; [158] fma S 0 0 0x1 0x3F000000 0x3F800000 0x3F000000
    mov w3, #1
    mov w4, #1056964608
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1056964608
    cmp w6, w10
    b.ne .Lfail
    ; [159] fma S 0 0 0x41000000 0x41000000 0x41000000 0x42900000
    mov w3, #1090519040
    mov w4, #1090519040
    mov w5, #1090519040
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1116733440
    cmp w6, w10
    b.ne .Lfail
    ; [160] fma S 0 0 0x41000000 0x3F000000 0x3F800000 0x41080000
    mov w3, #1090519040
    mov w4, #1056964608
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1091043328
    cmp w6, w10
    b.ne .Lfail
    ; [161] fma S 0 0 0x41000000 0x3F800000 0x40000000 0x41200000
    mov w3, #1090519040
    mov w4, #1065353216
    mov w5, #1073741824
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1092616192
    cmp w6, w10
    b.ne .Lfail
    ; [162] fma S 0 0 0x40000000 0x41000000 0x1 0x40000000
    mov w3, #1073741824
    mov w4, #1090519040
    mov w5, #1
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1073741824
    cmp w6, w10
    b.ne .Lfail
    ; [163] fma S 0 1 0x3F000000 0x1 0x3F000000 0x3F000000
    mov w3, #1056964608
    mov w4, #1
    mov w5, #1056964608
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1056964608
    cmp w6, w10
    b.ne .Lfail
    ; [164] fma S 0 1 0x1 0x40000000 0x7FFFFF 0x80FFFFFD
    mov w3, #1
    mov w4, #1073741824
    mov w5, #8388607
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #2164260861
    cmp w6, w10
    b.ne .Lfail
    ; [165] fma S 0 1 0x3F000000 0x1 0x3F800000 0x3F000000
    mov w3, #1056964608
    mov w4, #1
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1056964608
    cmp w6, w10
    b.ne .Lfail
    ; [166] fma S 0 1 0x40000000 0x3F800000 0x3F800000 0x3F800000
    mov w3, #1073741824
    mov w4, #1065353216
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1065353216
    cmp w6, w10
    b.ne .Lfail
    ; [167] fma S 0 1 0x40000000 0x7FFFFF 0x1 0x40000000
    mov w3, #1073741824
    mov w4, #8388607
    mov w5, #1
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1073741824
    cmp w6, w10
    b.ne .Lfail
    ; [168] fma S 0 1 0x1 0x41000000 0x40000000 0xC1800000
    mov w3, #1
    mov w4, #1090519040
    mov w5, #1073741824
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3246391296
    cmp w6, w10
    b.ne .Lfail
    ; [169] fma S 0 1 0x7FFFFF 0x41000000 0x40000000 0xC1800000
    mov w3, #8388607
    mov w4, #1090519040
    mov w5, #1073741824
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3246391296
    cmp w6, w10
    b.ne .Lfail
    ; [170] fma S 0 1 0x40000000 0x7FFFFF 0x7FFFFF 0x40000000
    mov w3, #1073741824
    mov w4, #8388607
    mov w5, #8388607
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1073741824
    cmp w6, w10
    b.ne .Lfail
    ; [171] fma S 0 1 0x3F800000 0x1 0x40000000 0x3F800000
    mov w3, #1065353216
    mov w4, #1
    mov w5, #1073741824
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1065353216
    cmp w6, w10
    b.ne .Lfail
    ; [172] fma S 1 0 0x1 0x7FFFFF 0x41000000 0x81FFFFFE
    mov w3, #1
    mov w4, #8388607
    mov w5, #1090519040
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #2181038078
    cmp w6, w10
    b.ne .Lfail
    ; [173] fma S 1 0 0x1 0x3F800000 0x3F000000 0xBF000000
    mov w3, #1
    mov w4, #1065353216
    mov w5, #1056964608
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3204448256
    cmp w6, w10
    b.ne .Lfail
    ; [174] fma S 1 0 0x7FFFFF 0x40000000 0x1 0x80800001
    mov w3, #8388607
    mov w4, #1073741824
    mov w5, #1
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #2155872257
    cmp w6, w10
    b.ne .Lfail
    ; [175] fma S 1 0 0x3F000000 0x7FFFFF 0x3F800000 0xBF000000
    mov w3, #1056964608
    mov w4, #8388607
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3204448256
    cmp w6, w10
    b.ne .Lfail
    ; [176] fma S 1 0 0x1 0x41000000 0x3F800000 0xC1000000
    mov w3, #1
    mov w4, #1090519040
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3238002688
    cmp w6, w10
    b.ne .Lfail
    ; [177] fma S 1 0 0x7FFFFF 0x41000000 0x7FFFFF 0x820FFFFF
    mov w3, #8388607
    mov w4, #1090519040
    mov w5, #8388607
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #2182086655
    cmp w6, w10
    b.ne .Lfail
    ; [178] fma S 1 0 0x40000000 0x41000000 0x3F800000 0xC1200000
    mov w3, #1073741824
    mov w4, #1090519040
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3240099840
    cmp w6, w10
    b.ne .Lfail
    ; [179] fma S 1 0 0x41000000 0x41000000 0x3F800000 0xC1800000
    mov w3, #1090519040
    mov w4, #1090519040
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3246391296
    cmp w6, w10
    b.ne .Lfail
    ; [180] fma S 1 0 0x40000000 0x3F800000 0x7FFFFF 0xC0000000
    mov w3, #1073741824
    mov w4, #1065353216
    mov w5, #8388607
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3221225472
    cmp w6, w10
    b.ne .Lfail
    ; [181] fma S 1 1 0x1 0x3F000000 0x7FFFFF 0x3FFFFE
    mov w3, #1
    mov w4, #1056964608
    mov w5, #8388607
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #4194302
    cmp w6, w10
    b.ne .Lfail
    ; [182] fma S 1 1 0x7FFFFF 0x1 0x3F000000 0x807FFFFE
    mov w3, #8388607
    mov w4, #1
    mov w5, #1056964608
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #2155872254
    cmp w6, w10
    b.ne .Lfail
    ; [183] fma S 1 1 0x40000000 0x3F800000 0x3F000000 0xBFC00000
    mov w3, #1073741824
    mov w4, #1065353216
    mov w5, #1056964608
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3217031168
    cmp w6, w10
    b.ne .Lfail
    ; [184] fma S 1 1 0x3F000000 0x40000000 0x1 0xBF000000
    mov w3, #1056964608
    mov w4, #1073741824
    mov w5, #1
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3204448256
    cmp w6, w10
    b.ne .Lfail
    ; [185] fma S 1 1 0x3F800000 0x7FFFFF 0x1 0xBF800000
    mov w3, #1065353216
    mov w4, #8388607
    mov w5, #1
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3212836864
    cmp w6, w10
    b.ne .Lfail
    ; [186] fma S 1 1 0x3F800000 0x3F000000 0x3F800000 0xBF000000
    mov w3, #1065353216
    mov w4, #1056964608
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3204448256
    cmp w6, w10
    b.ne .Lfail
    ; [187] fma S 1 1 0x3F000000 0x1 0x1 0xBF000000
    mov w3, #1056964608
    mov w4, #1
    mov w5, #1
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3204448256
    cmp w6, w10
    b.ne .Lfail
    ; [188] fma S 1 1 0x40000000 0x3F800000 0x41000000 0x40C00000
    mov w3, #1073741824
    mov w4, #1065353216
    mov w5, #1090519040
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1086324736
    cmp w6, w10
    b.ne .Lfail
    ; [189] fma S 1 1 0x41000000 0x3F000000 0x3F800000 0xC0F00000
    mov w3, #1090519040
    mov w4, #1056964608
    mov w5, #1065353216
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3236954112
    cmp w6, w10
    b.ne .Lfail
    ; [190] fma S 1 1 0xA0E80736 0xFB14E5F2 0x51C691F0 0xFF800000
    mov w3, #2699560758
    mov w4, #4212450802
    mov w5, #1371967984
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #4286578688
    cmp w6, w10
    b.ne .Lfail
    ; [191] fma S 0 1 0x9EB9DED4 0x15D827B 0xBA75A527 0x9EB9DED4
    mov w3, #2662981332
    mov w4, #22905467
    mov w5, #3128272167
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #2662981332
    cmp w6, w10
    b.ne .Lfail
    ; [192] fma S 1 0 0xD195D37D 0x8725A014 0x1551A064 0x5195D37D
    mov w3, #3516257149
    mov w4, #2267389972
    mov w5, #357671012
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1368773501
    cmp w6, w10
    b.ne .Lfail
    ; [193] fma S 1 0 0xB8E6A309 0x23A5A832 0x420937EA 0x38E6A309
    mov w3, #3102122761
    mov w4, #598059058
    mov w5, #1107900394
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #954639113
    cmp w6, w10
    b.ne .Lfail
    ; [194] fma S 0 0 0x747C70A8 0x135D7C80 0xB83B4ACF 0x747C70A8
    mov w3, #1954312360
    mov w4, #324893824
    mov w5, #3090893519
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1954312360
    cmp w6, w10
    b.ne .Lfail
    ; [195] fma S 0 0 0x5D00157C 0xE796BA22 0x4CB86D25 0xF4D92C17
    mov w3, #1560286588
    mov w4, #3885414946
    mov w5, #1287154981
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #4107873303
    cmp w6, w10
    b.ne .Lfail
    ; [196] fma S 1 1 0xA8A9A737 0x34EED808 0xDAD1B0F2 0xD043A375
    mov w3, #2829690679
    mov w4, #888068104
    mov w5, #3671175410
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3494093685
    cmp w6, w10
    b.ne .Lfail
    ; [197] fma S 0 0 0x7F2F7FC9 0xC3845B08 0x4B93D5EC 0x7F2F7FC9
    mov w3, #2133819337
    mov w4, #3280231176
    mov w5, #1267979756
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #2133819337
    cmp w6, w10
    b.ne .Lfail
    ; [198] fma S 0 1 0xB0A47D0B 0x19AC4C4E 0x2EAAD676 0xB0A47D0B
    mov w3, #2963569931
    mov w4, #430722126
    mov w5, #782947958
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #2963569931
    cmp w6, w10
    b.ne .Lfail
    ; [199] fma S 0 0 0x615977C4 0xF39FEC56 0x18847ACB 0x615977C4
    mov w3, #1633253316
    mov w4, #4087344214
    mov w5, #411335371
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1633253316
    cmp w6, w10
    b.ne .Lfail
    ; [200] fma S 0 1 0xA03D3F66 0xBD082FA5 0xEF0BDDA5 0xEC94CF8F
    mov w3, #2688368486
    mov w4, #3171430309
    mov w5, #4010532261
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #3969175439
    cmp w6, w10
    b.ne .Lfail
    ; [201] fma S 1 1 0xAE4585EC 0x27533F86 0x78601458 0x6038E85F
    mov w3, #2923791852
    mov w4, #659767174
    mov w5, #2019562584
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1614342239
    cmp w6, w10
    b.ne .Lfail
    ; [202] fma S 0 1 0xA5582CCC 0x668F81BA 0x789AB8B9 0xFF800000
    mov w3, #2774019276
    mov w4, #1720680890
    mov w5, #2023405753
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #4286578688
    cmp w6, w10
    b.ne .Lfail
    ; [203] fma S 1 0 0xCAEC2727 0x1CA90E2A 0xE7B8B21F 0x4AEC3666
    mov w3, #3404474151
    mov w4, #480841258
    mov w5, #3887641119
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #1256994406
    cmp w6, w10
    b.ne .Lfail
    ; [204] fma S 0 0 0x203E0F85 0xAE654914 0xA2635765 0x203E0F85
    mov w3, #540938117
    mov w4, #2925873428
    mov w5, #2724419429
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fmadd s6, s1, s2, s0
    fmov w6, s6
    mov w10, #540938117
    cmp w6, w10
    b.ne .Lfail
    ; [205] fma S 1 1 0x7C5C6D17 0x2C40AFA8 0x6F474F37 0xFC5C6D17
    mov w3, #2086432023
    mov w4, #742436776
    mov w5, #1866944311
    fmov s0, w3
    fmov s1, w4
    fmov s2, w5
    fnmsub s6, s1, s2, s0
    fmov w6, s6
    mov w10, #4233915671
    cmp w6, w10
    b.ne .Lfail
    ; [206] fma D 0 0 0x4000000000000000 0x3FE0000000000000 0x1 0x4000000000000000
    mov x3, #4611686018427387904
    mov x4, #4602678819172646912
    mov x5, #1
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4611686018427387904
    cmp x6, x10
    b.ne .Lfail
    ; [207] fma D 0 0 0x3FE0000000000000 0x3FE0000000000000 0x4000000000000000 0x3FF8000000000000
    mov x3, #4602678819172646912
    mov x4, #4602678819172646912
    mov x5, #4611686018427387904
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4609434218613702656
    cmp x6, x10
    b.ne .Lfail
    ; [208] fma D 0 0 0xFFFFFFFFFFFFF 0x1 0x3FF0000000000000 0x10000000000000
    mov x3, #4503599627370495
    mov x4, #1
    mov x5, #4607182418800017408
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4503599627370496
    cmp x6, x10
    b.ne .Lfail
    ; [209] fma D 0 0 0x3FF0000000000000 0xFFFFFFFFFFFFF 0x3FF0000000000000 0x3FF0000000000000
    mov x3, #4607182418800017408
    mov x4, #4503599627370495
    mov x5, #4607182418800017408
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4607182418800017408
    cmp x6, x10
    b.ne .Lfail
    ; [210] fma D 0 0 0x3FE0000000000000 0x1 0x4000000000000000 0x3FE0000000000000
    mov x3, #4602678819172646912
    mov x4, #1
    mov x5, #4611686018427387904
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4602678819172646912
    cmp x6, x10
    b.ne .Lfail
    ; [211] fma D 0 0 0x4000000000000000 0x4020000000000000 0x4000000000000000 0x4032000000000000
    mov x3, #4611686018427387904
    mov x4, #4620693217682128896
    mov x5, #4611686018427387904
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4625759767262920704
    cmp x6, x10
    b.ne .Lfail
    ; [212] fma D 0 0 0x3FF0000000000000 0x3FF0000000000000 0x1 0x3FF0000000000000
    mov x3, #4607182418800017408
    mov x4, #4607182418800017408
    mov x5, #1
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4607182418800017408
    cmp x6, x10
    b.ne .Lfail
    ; [213] fma D 0 0 0x4020000000000000 0x3FE0000000000000 0x1 0x4020000000000000
    mov x3, #4620693217682128896
    mov x4, #4602678819172646912
    mov x5, #1
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4620693217682128896
    cmp x6, x10
    b.ne .Lfail
    ; [214] fma D 0 0 0x4000000000000000 0x4020000000000000 0x4020000000000000 0x4050800000000000
    mov x3, #4611686018427387904
    mov x4, #4620693217682128896
    mov x5, #4620693217682128896
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4634344754052595712
    cmp x6, x10
    b.ne .Lfail
    ; [215] fma D 0 1 0x3FE0000000000000 0xFFFFFFFFFFFFF 0x4020000000000000 0x3FE0000000000000
    mov x3, #4602678819172646912
    mov x4, #4503599627370495
    mov x5, #4620693217682128896
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4602678819172646912
    cmp x6, x10
    b.ne .Lfail
    ; [216] fma D 0 1 0xFFFFFFFFFFFFF 0x1 0x4020000000000000 0xFFFFFFFFFFFF7
    mov x3, #4503599627370495
    mov x4, #1
    mov x5, #4620693217682128896
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4503599627370487
    cmp x6, x10
    b.ne .Lfail
    ; [217] fma D 0 1 0x4000000000000000 0x1 0x3FF0000000000000 0x4000000000000000
    mov x3, #4611686018427387904
    mov x4, #1
    mov x5, #4607182418800017408
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4611686018427387904
    cmp x6, x10
    b.ne .Lfail
    ; [218] fma D 0 1 0xFFFFFFFFFFFFF 0x3FF0000000000000 0x4020000000000000 0xC020000000000000
    mov x3, #4503599627370495
    mov x4, #4607182418800017408
    mov x5, #4620693217682128896
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13844065254536904704
    cmp x6, x10
    b.ne .Lfail
    ; [219] fma D 0 1 0x4020000000000000 0x1 0x4000000000000000 0x4020000000000000
    mov x3, #4620693217682128896
    mov x4, #1
    mov x5, #4611686018427387904
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4620693217682128896
    cmp x6, x10
    b.ne .Lfail
    ; [220] fma D 0 1 0x1 0x4020000000000000 0x3FF0000000000000 0xC020000000000000
    mov x3, #1
    mov x4, #4620693217682128896
    mov x5, #4607182418800017408
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13844065254536904704
    cmp x6, x10
    b.ne .Lfail
    ; [221] fma D 0 1 0x4020000000000000 0xFFFFFFFFFFFFF 0x4020000000000000 0x4020000000000000
    mov x3, #4620693217682128896
    mov x4, #4503599627370495
    mov x5, #4620693217682128896
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4620693217682128896
    cmp x6, x10
    b.ne .Lfail
    ; [222] fma D 0 1 0x3FF0000000000000 0x1 0xFFFFFFFFFFFFF 0x3FF0000000000000
    mov x3, #4607182418800017408
    mov x4, #1
    mov x5, #4503599627370495
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4607182418800017408
    cmp x6, x10
    b.ne .Lfail
    ; [223] fma D 0 1 0x4020000000000000 0x3FF0000000000000 0x1 0x4020000000000000
    mov x3, #4620693217682128896
    mov x4, #4607182418800017408
    mov x5, #1
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4620693217682128896
    cmp x6, x10
    b.ne .Lfail
    ; [224] fma D 1 0 0x1 0xFFFFFFFFFFFFF 0x4000000000000000 0x801FFFFFFFFFFFFF
    mov x3, #1
    mov x4, #4503599627370495
    mov x5, #4611686018427387904
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9232379236109516799
    cmp x6, x10
    b.ne .Lfail
    ; [225] fma D 1 0 0x3FF0000000000000 0x4000000000000000 0x3FF0000000000000 0xC008000000000000
    mov x3, #4607182418800017408
    mov x4, #4611686018427387904
    mov x5, #4607182418800017408
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13837309855095848960
    cmp x6, x10
    b.ne .Lfail
    ; [226] fma D 1 0 0xFFFFFFFFFFFFF 0x4000000000000000 0xFFFFFFFFFFFFF 0x8027FFFFFFFFFFFE
    mov x3, #4503599627370495
    mov x4, #4611686018427387904
    mov x5, #4503599627370495
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9234631035923202046
    cmp x6, x10
    b.ne .Lfail
    ; [227] fma D 1 0 0xFFFFFFFFFFFFF 0xFFFFFFFFFFFFF 0xFFFFFFFFFFFFF 0x800FFFFFFFFFFFFF
    mov x3, #4503599627370495
    mov x4, #4503599627370495
    mov x5, #4503599627370495
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9227875636482146303
    cmp x6, x10
    b.ne .Lfail
    ; [228] fma D 1 0 0xFFFFFFFFFFFFF 0x1 0xFFFFFFFFFFFFF 0x800FFFFFFFFFFFFF
    mov x3, #4503599627370495
    mov x4, #1
    mov x5, #4503599627370495
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9227875636482146303
    cmp x6, x10
    b.ne .Lfail
    ; [229] fma D 1 0 0x4000000000000000 0x1 0x3FE0000000000000 0xC000000000000000
    mov x3, #4611686018427387904
    mov x4, #1
    mov x5, #4602678819172646912
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13835058055282163712
    cmp x6, x10
    b.ne .Lfail
    ; [230] fma D 1 0 0x3FE0000000000000 0x4020000000000000 0x1 0xBFE0000000000000
    mov x3, #4602678819172646912
    mov x4, #4620693217682128896
    mov x5, #1
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13826050856027422720
    cmp x6, x10
    b.ne .Lfail
    ; [231] fma D 1 0 0x4000000000000000 0x3FE0000000000000 0xFFFFFFFFFFFFF 0xC000000000000000
    mov x3, #4611686018427387904
    mov x4, #4602678819172646912
    mov x5, #4503599627370495
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13835058055282163712
    cmp x6, x10
    b.ne .Lfail
    ; [232] fma D 1 0 0x4020000000000000 0xFFFFFFFFFFFFF 0xFFFFFFFFFFFFF 0xC020000000000000
    mov x3, #4620693217682128896
    mov x4, #4503599627370495
    mov x5, #4503599627370495
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13844065254536904704
    cmp x6, x10
    b.ne .Lfail
    ; [233] fma D 1 1 0x4020000000000000 0x1 0x4020000000000000 0xC020000000000000
    mov x3, #4620693217682128896
    mov x4, #1
    mov x5, #4620693217682128896
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13844065254536904704
    cmp x6, x10
    b.ne .Lfail
    ; [234] fma D 1 1 0x3FF0000000000000 0x4000000000000000 0x4000000000000000 0x4008000000000000
    mov x3, #4607182418800017408
    mov x4, #4611686018427387904
    mov x5, #4611686018427387904
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4613937818241073152
    cmp x6, x10
    b.ne .Lfail
    ; [235] fma D 1 1 0x3FF0000000000000 0xFFFFFFFFFFFFF 0x3FF0000000000000 0xBFF0000000000000
    mov x3, #4607182418800017408
    mov x4, #4503599627370495
    mov x5, #4607182418800017408
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13830554455654793216
    cmp x6, x10
    b.ne .Lfail
    ; [236] fma D 1 1 0x4000000000000000 0x1 0x4000000000000000 0xC000000000000000
    mov x3, #4611686018427387904
    mov x4, #1
    mov x5, #4611686018427387904
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #13835058055282163712
    cmp x6, x10
    b.ne .Lfail
    ; [237] fma D 1 1 0x3FE0000000000000 0x4020000000000000 0x4020000000000000 0x404FC00000000000
    mov x3, #4602678819172646912
    mov x4, #4620693217682128896
    mov x5, #4620693217682128896
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4634133647820062720
    cmp x6, x10
    b.ne .Lfail
    ; [238] fma D 1 1 0x1 0x3FF0000000000000 0x3FE0000000000000 0x3FE0000000000000
    mov x3, #1
    mov x4, #4607182418800017408
    mov x5, #4602678819172646912
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4602678819172646912
    cmp x6, x10
    b.ne .Lfail
    ; [239] fma D 1 1 0xFFFFFFFFFFFFF 0x3FF0000000000000 0x4000000000000000 0x4000000000000000
    mov x3, #4503599627370495
    mov x4, #4607182418800017408
    mov x5, #4611686018427387904
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4611686018427387904
    cmp x6, x10
    b.ne .Lfail
    ; [240] fma D 1 1 0x4000000000000000 0x4000000000000000 0x4020000000000000 0x402C000000000000
    mov x3, #4611686018427387904
    mov x4, #4611686018427387904
    mov x5, #4620693217682128896
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4624070917402656768
    cmp x6, x10
    b.ne .Lfail
    ; [241] fma D 1 1 0xFFFFFFFFFFFFF 0xFFFFFFFFFFFFF 0x3FE0000000000000 0x8008000000000000
    mov x3, #4503599627370495
    mov x4, #4503599627370495
    mov x5, #4602678819172646912
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9225623836668461056
    cmp x6, x10
    b.ne .Lfail
    ; [242] fma D 0 1 0x96343D846696FD72 0xFB9CACAD94BC5535 0xDB7D113DDD4AADF3 0xFFF0000000000000
    mov x3, #10823343443344293234
    mov x4, #18130556061411464501
    mov x5, #15815816423798386163
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #18442240474082181120
    cmp x6, x10
    b.ne .Lfail
    ; [243] fma D 0 0 0x9B3E6DB0FC4CB0F9 0xA93D95AD8E373F3F 0xAEB678DA2105D40A 0x9B3E6DB0FC4CB0F6
    mov x3, #11186499131349446905
    mov x4, #12195067938637037375
    mov x5, #12589382686613033994
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #11186499131349446902
    cmp x6, x10
    b.ne .Lfail
    ; [244] fma D 0 1 0x87F5D8B8244B956C 0x975BD240132B62C3 0xBDF4565265547473 0x9561AE74BB0BDAD5
    mov x3, #9796974849808897388
    mov x4, #10906542095249138371
    mov x5, #13687660079373120627
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #10764076400769751765
    cmp x6, x10
    b.ne .Lfail
    ; [245] fma D 1 1 0x424BC697334F6B93 0x8D643857823AF6F3 0x96BFBE7B92C09C8C 0xC24BC697334F6B93
    mov x3, #4777130182459747219
    mov x4, #10188330205517117171
    mov x5, #10862610264193277068
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #14000502219314523027
    cmp x6, x10
    b.ne .Lfail
    ; [246] fma D 0 1 0x13649004876759E8 0x534AD0103B8E86D6 0xAA60C226C9AE43BF 0x3DBC156C0081088F
    mov x3, #1397400133517662696
    mov x4, #6001838221561857750
    mov x5, #12277026056060158911
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4448454085544315023
    cmp x6, x10
    b.ne .Lfail
    ; [247] fma D 0 1 0x6DA7EFC75A225209 0x6E3B6E4BDE6ED82 0xFB1423358A6CA132 0x6DA7EFC75A225209
    mov x3, #7901547710734553609
    mov x4, #496441477495713154
    mov x5, #18092124315916738866
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #7901547710734553609
    cmp x6, x10
    b.ne .Lfail
    ; [248] fma D 0 1 0x39C215AE89C03D6D 0x33CC708D5DE127EA 0xAFE090EF770D0510 0x39C215AE89C03D6D
    mov x3, #4161912845023329645
    mov x4, #3732481943651035114
    mov x5, #12673288709589501200
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4161912845023329645
    cmp x6, x10
    b.ne .Lfail
    ; [249] fma D 0 1 0x924F18C0CAA71108 0xEECEA2AB00A79636 0xB8B3DC19A7D0A68E 0xE793034C6FC64712
    mov x3, #10542672469010354440
    mov x4, #17207870081563334198
    mov x5, #13309223326557709966
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #16686684671165482770
    cmp x6, x10
    b.ne .Lfail
    ; [250] fma D 0 0 0xCA22306065F57779 0xAE3CE46772DE1813 0xED3AB7F97D98E9FF 0x5B881FAF7F9893C3
    mov x3, #14565257335455184761
    mov x4, #12555160994162022419
    mov x5, #17094177617820051967
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #6595556492904534979
    cmp x6, x10
    b.ne .Lfail
    ; [251] fma D 0 1 0x1A4F341E2BDC510 0x6F0279B21ECB1BBC 0xCF8ED91B67AA19D8 0x7EA1CF700F477011
    mov x3, #118486954520986896
    mov x4, #7999089694091189180
    mov x5, #14956130124270541272
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9124802400228962321
    cmp x6, x10
    b.ne .Lfail
    ; [252] fma D 1 1 0xF2D87422A5E0ED 0xA01AC61987F496F5 0x83E585E450555B42 0x80F2D87422A5E0ED
    mov x3, #68354937673081069
    mov x4, #11536751208420382453
    mov x5, #9504149804282108738
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9291726974527856877
    cmp x6, x10
    b.ne .Lfail
    ; [253] fma D 1 1 0x82DD8C679F81232C 0x9D8FC639B5690BC0 0x49B19A065C1B147A 0xA7517A3EEEB8734A
    mov x3, #9429847571469247276
    mov x4, #11353511136783305664
    mov x5, #5310194787752285306
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #12056552088159155018
    cmp x6, x10
    b.ne .Lfail
    ; [254] fma D 1 0 0xCC9D55C25AC03876 0xF8FE95BBA1B386CE 0x95BAAB12AEAC67E 0x4C9D55C25AC03876
    mov x3, #14744035048315435126
    mov x4, #17941942598594954958
    mov x5, #674320247127983742
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #5520663011460659318
    cmp x6, x10
    b.ne .Lfail
    ; [255] fma D 1 0 0x7667E7E2E93DB7C0 0xF7A55500D75E8CD9 0x834B8D0EB34EC937 0xF667E7E2E93DB7C0
    mov x3, #8532042980838455232
    mov x4, #17844762560627117273
    mov x5, #9460810536499202359
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #17755415017693231040
    cmp x6, x10
    b.ne .Lfail
    ; [256] fma D 0 1 0x47FDCE413DC919FE 0x87A137BBF6FD1422 0x28423B37EEBCC1C7 0x47FDCE413DC919FE
    mov x3, #5187529125405465086
    mov x4, #9773153946812879906
    mov x5, #2900946221394608583
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #5187529125405465086
    cmp x6, x10
    b.ne .Lfail
    ; [257] fma D 0 1 0x844B469C11CE5A68 0xE46A38F207875CBC 0x1A4AE490376A961 0x2620F268BD7C3EA4
    mov x3, #9532790672387365480
    mov x4, #16459030400338451644
    mov x5, #118411118832429409
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #2747462304365559460
    cmp x6, x10
    b.ne .Lfail
    ; [258] fma D 1 0 0x9319B5B9EE7273EB 0x7D5639E84B841D0F 0xC65D1849C318FD99 0x7FF0000000000000
    mov x3, #10599703008167228395
    mov x4, #9031469772600253711
    mov x5, #14293607497428696473
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9218868437227405312
    cmp x6, x10
    b.ne .Lfail
    ; [259] fma D 1 0 0xB613A32D1159E5F1 0xB7D127B7FE82B2A3 0x411AB5C3C1235804 0x38FCA36E322AF7A4
    mov x3, #13120009553420346865
    mov x4, #13245411650275816099
    mov x5, #4691261814223362052
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #4106336653938456484
    cmp x6, x10
    b.ne .Lfail
    ; [260] fma D 1 0 0x370A5B1D008C40E6 0x4B6EC2CCE13CED66 0x74842EDDA7EECEA3 0xFFF0000000000000
    mov x3, #3966082601974513894
    mov x4, #5435495985490750822
    mov x5, #8395887134865542819
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #18442240474082181120
    cmp x6, x10
    b.ne .Lfail
    ; [261] fma D 0 0 0x4C3203898BE5F2A9 0x6A72C1C96238CB2B 0x7ECBC8C55C20A173 0x7FF0000000000000
    mov x3, #5490454785010561705
    mov x4, #7670406186045852459
    mov x5, #9136617019030937971
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9218868437227405312
    cmp x6, x10
    b.ne .Lfail
    ; [262] fma D 0 0 0x743EDFA91FEB4335 0xFB77CFA9CACDCFD9 0xFBDEEA290932B295 0x7FF0000000000000
    mov x3, #8376378274433680181
    mov x4, #18120179953907388377
    mov x5, #18149201010318553749
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9218868437227405312
    cmp x6, x10
    b.ne .Lfail
    ; [263] fma D 1 1 0x9801E3BC47155BFD 0xDB35C738F7E1E8E0 0x774CD10988FD9740 0xFFF0000000000000
    mov x3, #10953286166527695869
    mov x4, #15795750315562756320
    mov x5, #8596475627626665792
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #18442240474082181120
    cmp x6, x10
    b.ne .Lfail
    ; [264] fma D 0 0 0xCDC624FD6013100D 0xE7D60FFAB1AE8BF1 0x7C121C4283EEE480 0xFFF0000000000000
    mov x3, #14827579493821124621
    mov x4, #16705557437174680561
    mov x5, #8940239282290746496
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fmadd d6, d1, d2, d0
    fmov x6, d6
    mov x10, #18442240474082181120
    cmp x6, x10
    b.ne .Lfail
    ; [265] fma D 1 1 0x359D3774D4824102 0xD261DC27D61591C3 0xFCF8160789CEB312 0x7FF0000000000000
    mov x3, #3863305030274793730
    mov x4, #15159639884359373251
    mov x5, #18228343713414689554
    fmov d0, x3
    fmov d1, x4
    fmov d2, x5
    fnmsub d6, d1, d2, d0
    fmov x6, d6
    mov x10, #9218868437227405312
    cmp x6, x10
    b.ne .Lfail
    ; [266] sqrt D 0 0 0x4CD701A5826EF80C 0x0 0x0 0x46632F9E3A69B2C5
    mov x3, #5536896077244856332
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #5071949961980654277
    cmp x6, x10
    b.ne .Lfail
    ; [267] sqrt D 0 0 0x1E386320DD7B0ECB 0x0 0x0 0x2F13C0DCAFA1AF8D
    mov x3, #2177599412639567563
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #3392266998412062605
    cmp x6, x10
    b.ne .Lfail
    ; [268] sqrt D 0 0 0x279990107904F867 0x0 0x0 0x33C4394E17A620CF
    mov x3, #2853470239340165223
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #3730169398936608975
    cmp x6, x10
    b.ne .Lfail
    ; [269] sqrt D 0 0 0x63F06CBDD7A9600 0x0 0x0 0x231647D4DD8A5711
    mov x3, #450085960424265216
    fmov d0, x3
    fsqrt d4, d0
    fmov x6, d4
    mov x10, #2528287220390582033
    cmp x6, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #6
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #7
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
