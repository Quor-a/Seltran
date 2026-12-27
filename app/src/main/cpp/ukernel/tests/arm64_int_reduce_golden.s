; arm64_int_reduce_golden.s — AdvSIMD 整数 across-lanes 缩减 / pairwise 官方编码夹具
; 每条指令行尾 `; XXXXXXXX` 是 clang 14 (llvm-objdump) 的原文编码锚点,
; 由 tools/a64_golden_check.py 逐条核对; 位图见 upstream/A64-INT-REDUCE.md。
; 覆盖 ADDV/SADDLV/UADDLV/SMAXV/SMINV/UMAXV/UMINV、ADDP/SMAXP/SMINP/UMAXP/UMINP
; (向量 pairwise three-same) 与 ADDP (scalar) dN,vN.2d, 各排列与寄存器边界;
; 官方 UNDEFINED 组合 (2S 源 / MAXP-MINP 2D) 由汇编器明确拒绝, 不入夹具。
; 来源: Arm DDI 0602 指令页位图 + LLVM MC neon-across.s /
; neon-scalar-reduce-pairwise.s / arm64-advsimd.s 的 CHECK-ENCODING 原文锚点。
_start:
    addv b0, v1.8b  ; 0E31B820
    addv b3, v7.8b  ; 0E31B8E3
    addv b15, v31.8b  ; 0E31BBEF
    addv b31, v0.8b  ; 0E31B81F
    addv b0, v1.16b  ; 4E31B820
    addv b3, v7.16b  ; 4E31B8E3
    addv b15, v31.16b  ; 4E31BBEF
    addv b31, v0.16b  ; 4E31B81F
    addv h0, v1.4h  ; 0E71B820
    addv h3, v7.4h  ; 0E71B8E3
    addv h15, v31.4h  ; 0E71BBEF
    addv h31, v0.4h  ; 0E71B81F
    addv h0, v1.8h  ; 4E71B820
    addv h3, v7.8h  ; 4E71B8E3
    addv h15, v31.8h  ; 4E71BBEF
    addv h31, v0.8h  ; 4E71B81F
    addv s0, v1.4s  ; 4EB1B820
    addv s3, v7.4s  ; 4EB1B8E3
    addv s15, v31.4s  ; 4EB1BBEF
    addv s31, v0.4s  ; 4EB1B81F
    saddlv h0, v1.8b  ; 0E303820
    saddlv h3, v7.8b  ; 0E3038E3
    saddlv h15, v31.8b  ; 0E303BEF
    saddlv h31, v0.8b  ; 0E30381F
    saddlv h0, v1.16b  ; 4E303820
    saddlv h3, v7.16b  ; 4E3038E3
    saddlv h15, v31.16b  ; 4E303BEF
    saddlv h31, v0.16b  ; 4E30381F
    saddlv s0, v1.4h  ; 0E703820
    saddlv s3, v7.4h  ; 0E7038E3
    saddlv s15, v31.4h  ; 0E703BEF
    saddlv s31, v0.4h  ; 0E70381F
    saddlv s0, v1.8h  ; 4E703820
    saddlv s3, v7.8h  ; 4E7038E3
    saddlv s15, v31.8h  ; 4E703BEF
    saddlv s31, v0.8h  ; 4E70381F
    saddlv d0, v1.4s  ; 4EB03820
    saddlv d3, v7.4s  ; 4EB038E3
    saddlv d15, v31.4s  ; 4EB03BEF
    saddlv d31, v0.4s  ; 4EB0381F
    uaddlv h0, v1.8b  ; 2E303820
    uaddlv h3, v7.8b  ; 2E3038E3
    uaddlv h15, v31.8b  ; 2E303BEF
    uaddlv h31, v0.8b  ; 2E30381F
    uaddlv h0, v1.16b  ; 6E303820
    uaddlv h3, v7.16b  ; 6E3038E3
    uaddlv h15, v31.16b  ; 6E303BEF
    uaddlv h31, v0.16b  ; 6E30381F
    uaddlv s0, v1.4h  ; 2E703820
    uaddlv s3, v7.4h  ; 2E7038E3
    uaddlv s15, v31.4h  ; 2E703BEF
    uaddlv s31, v0.4h  ; 2E70381F
    uaddlv s0, v1.8h  ; 6E703820
    uaddlv s3, v7.8h  ; 6E7038E3
    uaddlv s15, v31.8h  ; 6E703BEF
    uaddlv s31, v0.8h  ; 6E70381F
    uaddlv d0, v1.4s  ; 6EB03820
    uaddlv d3, v7.4s  ; 6EB038E3
    uaddlv d15, v31.4s  ; 6EB03BEF
    uaddlv d31, v0.4s  ; 6EB0381F
    smaxv b0, v1.8b  ; 0E30A820
    smaxv b3, v7.8b  ; 0E30A8E3
    smaxv b15, v31.8b  ; 0E30ABEF
    smaxv b31, v0.8b  ; 0E30A81F
    smaxv b0, v1.16b  ; 4E30A820
    smaxv b3, v7.16b  ; 4E30A8E3
    smaxv b15, v31.16b  ; 4E30ABEF
    smaxv b31, v0.16b  ; 4E30A81F
    smaxv h0, v1.4h  ; 0E70A820
    smaxv h3, v7.4h  ; 0E70A8E3
    smaxv h15, v31.4h  ; 0E70ABEF
    smaxv h31, v0.4h  ; 0E70A81F
    smaxv h0, v1.8h  ; 4E70A820
    smaxv h3, v7.8h  ; 4E70A8E3
    smaxv h15, v31.8h  ; 4E70ABEF
    smaxv h31, v0.8h  ; 4E70A81F
    smaxv s0, v1.4s  ; 4EB0A820
    smaxv s3, v7.4s  ; 4EB0A8E3
    smaxv s15, v31.4s  ; 4EB0ABEF
    smaxv s31, v0.4s  ; 4EB0A81F
    umaxv b0, v1.8b  ; 2E30A820
    umaxv b3, v7.8b  ; 2E30A8E3
    umaxv b15, v31.8b  ; 2E30ABEF
    umaxv b31, v0.8b  ; 2E30A81F
    umaxv b0, v1.16b  ; 6E30A820
    umaxv b3, v7.16b  ; 6E30A8E3
    umaxv b15, v31.16b  ; 6E30ABEF
    umaxv b31, v0.16b  ; 6E30A81F
    umaxv h0, v1.4h  ; 2E70A820
    umaxv h3, v7.4h  ; 2E70A8E3
    umaxv h15, v31.4h  ; 2E70ABEF
    umaxv h31, v0.4h  ; 2E70A81F
    umaxv h0, v1.8h  ; 6E70A820
    umaxv h3, v7.8h  ; 6E70A8E3
    umaxv h15, v31.8h  ; 6E70ABEF
    umaxv h31, v0.8h  ; 6E70A81F
    umaxv s0, v1.4s  ; 6EB0A820
    umaxv s3, v7.4s  ; 6EB0A8E3
    umaxv s15, v31.4s  ; 6EB0ABEF
    umaxv s31, v0.4s  ; 6EB0A81F
    sminv b0, v1.8b  ; 0E31A820
    sminv b3, v7.8b  ; 0E31A8E3
    sminv b15, v31.8b  ; 0E31ABEF
    sminv b31, v0.8b  ; 0E31A81F
    sminv b0, v1.16b  ; 4E31A820
    sminv b3, v7.16b  ; 4E31A8E3
    sminv b15, v31.16b  ; 4E31ABEF
    sminv b31, v0.16b  ; 4E31A81F
    sminv h0, v1.4h  ; 0E71A820
    sminv h3, v7.4h  ; 0E71A8E3
    sminv h15, v31.4h  ; 0E71ABEF
    sminv h31, v0.4h  ; 0E71A81F
    sminv h0, v1.8h  ; 4E71A820
    sminv h3, v7.8h  ; 4E71A8E3
    sminv h15, v31.8h  ; 4E71ABEF
    sminv h31, v0.8h  ; 4E71A81F
    sminv s0, v1.4s  ; 4EB1A820
    sminv s3, v7.4s  ; 4EB1A8E3
    sminv s15, v31.4s  ; 4EB1ABEF
    sminv s31, v0.4s  ; 4EB1A81F
    uminv b0, v1.8b  ; 2E31A820
    uminv b3, v7.8b  ; 2E31A8E3
    uminv b15, v31.8b  ; 2E31ABEF
    uminv b31, v0.8b  ; 2E31A81F
    uminv b0, v1.16b  ; 6E31A820
    uminv b3, v7.16b  ; 6E31A8E3
    uminv b15, v31.16b  ; 6E31ABEF
    uminv b31, v0.16b  ; 6E31A81F
    uminv h0, v1.4h  ; 2E71A820
    uminv h3, v7.4h  ; 2E71A8E3
    uminv h15, v31.4h  ; 2E71ABEF
    uminv h31, v0.4h  ; 2E71A81F
    uminv h0, v1.8h  ; 6E71A820
    uminv h3, v7.8h  ; 6E71A8E3
    uminv h15, v31.8h  ; 6E71ABEF
    uminv h31, v0.8h  ; 6E71A81F
    uminv s0, v1.4s  ; 6EB1A820
    uminv s3, v7.4s  ; 6EB1A8E3
    uminv s15, v31.4s  ; 6EB1ABEF
    uminv s31, v0.4s  ; 6EB1A81F
    addp v0.8b, v1.8b, v2.8b  ; 0E22BC20
    addp v5.8b, v9.8b, v17.8b  ; 0E31BD25
    addp v31.8b, v30.8b, v29.8b  ; 0E3DBFDF
    addp v0.16b, v1.16b, v2.16b  ; 4E22BC20
    addp v5.16b, v9.16b, v17.16b  ; 4E31BD25
    addp v31.16b, v30.16b, v29.16b  ; 4E3DBFDF
    addp v0.4h, v1.4h, v2.4h  ; 0E62BC20
    addp v5.4h, v9.4h, v17.4h  ; 0E71BD25
    addp v31.4h, v30.4h, v29.4h  ; 0E7DBFDF
    addp v0.8h, v1.8h, v2.8h  ; 4E62BC20
    addp v5.8h, v9.8h, v17.8h  ; 4E71BD25
    addp v31.8h, v30.8h, v29.8h  ; 4E7DBFDF
    addp v0.2s, v1.2s, v2.2s  ; 0EA2BC20
    addp v5.2s, v9.2s, v17.2s  ; 0EB1BD25
    addp v31.2s, v30.2s, v29.2s  ; 0EBDBFDF
    addp v0.4s, v1.4s, v2.4s  ; 4EA2BC20
    addp v5.4s, v9.4s, v17.4s  ; 4EB1BD25
    addp v31.4s, v30.4s, v29.4s  ; 4EBDBFDF
    addp v0.2d, v1.2d, v2.2d  ; 4EE2BC20
    addp v5.2d, v9.2d, v17.2d  ; 4EF1BD25
    addp v31.2d, v30.2d, v29.2d  ; 4EFDBFDF
    smaxp v0.8b, v1.8b, v2.8b  ; 0E22A420
    smaxp v5.8b, v9.8b, v17.8b  ; 0E31A525
    smaxp v31.8b, v30.8b, v29.8b  ; 0E3DA7DF
    smaxp v0.16b, v1.16b, v2.16b  ; 4E22A420
    smaxp v5.16b, v9.16b, v17.16b  ; 4E31A525
    smaxp v31.16b, v30.16b, v29.16b  ; 4E3DA7DF
    smaxp v0.4h, v1.4h, v2.4h  ; 0E62A420
    smaxp v5.4h, v9.4h, v17.4h  ; 0E71A525
    smaxp v31.4h, v30.4h, v29.4h  ; 0E7DA7DF
    smaxp v0.8h, v1.8h, v2.8h  ; 4E62A420
    smaxp v5.8h, v9.8h, v17.8h  ; 4E71A525
    smaxp v31.8h, v30.8h, v29.8h  ; 4E7DA7DF
    smaxp v0.2s, v1.2s, v2.2s  ; 0EA2A420
    smaxp v5.2s, v9.2s, v17.2s  ; 0EB1A525
    smaxp v31.2s, v30.2s, v29.2s  ; 0EBDA7DF
    smaxp v0.4s, v1.4s, v2.4s  ; 4EA2A420
    smaxp v5.4s, v9.4s, v17.4s  ; 4EB1A525
    smaxp v31.4s, v30.4s, v29.4s  ; 4EBDA7DF
    umaxp v0.8b, v1.8b, v2.8b  ; 2E22A420
    umaxp v5.8b, v9.8b, v17.8b  ; 2E31A525
    umaxp v31.8b, v30.8b, v29.8b  ; 2E3DA7DF
    umaxp v0.16b, v1.16b, v2.16b  ; 6E22A420
    umaxp v5.16b, v9.16b, v17.16b  ; 6E31A525
    umaxp v31.16b, v30.16b, v29.16b  ; 6E3DA7DF
    umaxp v0.4h, v1.4h, v2.4h  ; 2E62A420
    umaxp v5.4h, v9.4h, v17.4h  ; 2E71A525
    umaxp v31.4h, v30.4h, v29.4h  ; 2E7DA7DF
    umaxp v0.8h, v1.8h, v2.8h  ; 6E62A420
    umaxp v5.8h, v9.8h, v17.8h  ; 6E71A525
    umaxp v31.8h, v30.8h, v29.8h  ; 6E7DA7DF
    umaxp v0.2s, v1.2s, v2.2s  ; 2EA2A420
    umaxp v5.2s, v9.2s, v17.2s  ; 2EB1A525
    umaxp v31.2s, v30.2s, v29.2s  ; 2EBDA7DF
    umaxp v0.4s, v1.4s, v2.4s  ; 6EA2A420
    umaxp v5.4s, v9.4s, v17.4s  ; 6EB1A525
    umaxp v31.4s, v30.4s, v29.4s  ; 6EBDA7DF
    sminp v0.8b, v1.8b, v2.8b  ; 0E22AC20
    sminp v5.8b, v9.8b, v17.8b  ; 0E31AD25
    sminp v31.8b, v30.8b, v29.8b  ; 0E3DAFDF
    sminp v0.16b, v1.16b, v2.16b  ; 4E22AC20
    sminp v5.16b, v9.16b, v17.16b  ; 4E31AD25
    sminp v31.16b, v30.16b, v29.16b  ; 4E3DAFDF
    sminp v0.4h, v1.4h, v2.4h  ; 0E62AC20
    sminp v5.4h, v9.4h, v17.4h  ; 0E71AD25
    sminp v31.4h, v30.4h, v29.4h  ; 0E7DAFDF
    sminp v0.8h, v1.8h, v2.8h  ; 4E62AC20
    sminp v5.8h, v9.8h, v17.8h  ; 4E71AD25
    sminp v31.8h, v30.8h, v29.8h  ; 4E7DAFDF
    sminp v0.2s, v1.2s, v2.2s  ; 0EA2AC20
    sminp v5.2s, v9.2s, v17.2s  ; 0EB1AD25
    sminp v31.2s, v30.2s, v29.2s  ; 0EBDAFDF
    sminp v0.4s, v1.4s, v2.4s  ; 4EA2AC20
    sminp v5.4s, v9.4s, v17.4s  ; 4EB1AD25
    sminp v31.4s, v30.4s, v29.4s  ; 4EBDAFDF
    uminp v0.8b, v1.8b, v2.8b  ; 2E22AC20
    uminp v5.8b, v9.8b, v17.8b  ; 2E31AD25
    uminp v31.8b, v30.8b, v29.8b  ; 2E3DAFDF
    uminp v0.16b, v1.16b, v2.16b  ; 6E22AC20
    uminp v5.16b, v9.16b, v17.16b  ; 6E31AD25
    uminp v31.16b, v30.16b, v29.16b  ; 6E3DAFDF
    uminp v0.4h, v1.4h, v2.4h  ; 2E62AC20
    uminp v5.4h, v9.4h, v17.4h  ; 2E71AD25
    uminp v31.4h, v30.4h, v29.4h  ; 2E7DAFDF
    uminp v0.8h, v1.8h, v2.8h  ; 6E62AC20
    uminp v5.8h, v9.8h, v17.8h  ; 6E71AD25
    uminp v31.8h, v30.8h, v29.8h  ; 6E7DAFDF
    uminp v0.2s, v1.2s, v2.2s  ; 2EA2AC20
    uminp v5.2s, v9.2s, v17.2s  ; 2EB1AD25
    uminp v31.2s, v30.2s, v29.2s  ; 2EBDAFDF
    uminp v0.4s, v1.4s, v2.4s  ; 6EA2AC20
    uminp v5.4s, v9.4s, v17.4s  ; 6EB1AD25
    uminp v31.4s, v30.4s, v29.4s  ; 6EBDAFDF
    addp d0, v1.2d  ; 5EF1B820
    addp d7, v15.2d  ; 5EF1B9E7
    addp d31, v30.2d  ; 5EF1BBDF
