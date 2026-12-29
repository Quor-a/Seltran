; arm64_permute_tbl.s — AdvSIMD permute 与 table lookup 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_permute_tbl.s
;
; 编码按 Arm DDI 0602 "ZIP1/ZIP2"/"UZP1/UZP2"/"TRN1/TRN2"/"TBL"/"TBX"
; 位图与 Assembler Symbols、LLVM MC neon-perm.s / neon-tbl.s 的 62 个原文锚点。
; 用 INS 构造 128 位源向量, 用 UMOV 断言结果:
; 六种 permute 的奇偶/交错/转置选取、8b/16b/4h/8h/2s/4s/2d 排列;
; TBL 越界写 0 / TBX 越界保留 Vd 原值、1..4 个表寄存器、
; (Rn+i) MOD 32 环绕、Q=0 写低 64 位并清高 64 位。
; 任一断言失败打印 perm=FAIL 并 exit(1); 全过打印 perm=OK。

.str ok_s   "perm=OK\n"
.str fail_s "perm=FAIL\n"

_start:
    ; uzp1 8b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    uzp1 v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #9693015784393343745
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #5
    cmp w5, w10
    b.ne .Lfail
    ; uzp1 16b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    uzp1 v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #1084535218666537729
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10271737169102275200
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #5
    cmp w5, w10
    b.ne .Lfail
    ; uzp1 8h
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    uzp1 v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1012476525100204545
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10199678475535942016
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #2569
    cmp w5, w10
    b.ne .Lfail
    ; uzp2 8b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    uzp2 v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #9765355957231420418
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    ; uzp2 16b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    uzp2 v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #1156875391504614402
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10344077341940351873
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    ; uzp2 8h
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    uzp2 v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1157156870776357891
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10344358821212095362
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #3083
    cmp w5, w10
    b.ne .Lfail
    ; trn1 8b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    trn1 v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #9657833085110288385
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    ; trn1 16b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    trn1 v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #9657833085110288385
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10236554467814901769
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    ; trn1 8h
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    trn1 v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #9620821324687475201
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10199542707392088585
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #1541
    cmp w5, w10
    b.ne .Lfail
    ; trn2 8b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    trn2 v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #9730173257948365058
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    ; trn2 16b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    trn2 v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #9730173257948365058
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10308894640652978442
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    ; trn2 8h
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    trn2 v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #9765501670363628547
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10344223053068241931
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #2055
    cmp w5, w10
    b.ne .Lfail
    ; zip1 8b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    zip1 v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #9440813670436339713
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; zip1 16b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    zip1 v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #9440813670436339713
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9730174361788646405
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; zip1 8h
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    zip1 v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #9476140979045007873
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9765501670397314565
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #1027
    cmp w5, w10
    b.ne .Lfail
    ; zip2 8b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    zip2 v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #9730174361788646405
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    ; zip2 16b
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    zip2 v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #10019535053140953097
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10308895744493259789
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #10
    cmp w5, w10
    b.ne .Lfail
    ; zip2 8h
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    zip2 v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #10054862361749621257
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10344223053101927949
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #3083
    cmp w5, w10
    b.ne .Lfail
    ; zip1 2s (esize=32)
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    zip1 v0.2s, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #9476278952764047873
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #67305985
    cmp w5, w10
    b.ne .Lfail
    ; trn2 4s (esize=32)
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    trn2 v0.4s, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #9765639644116354565
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10344361026820967949
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #269422093
    cmp w5, w10
    b.ne .Lfail
    ; uzp2 2d (esize=64)
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    uzp2 v0.2d, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10344361028892658056
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    ; zip2 2d (esize=64)
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #9765639646188044672
    ins v2.d[0], x3
    mov x3, #10344361028892658056
    ins v2.d[1], x3
    movi v0.16b, #0
    zip2 v0.2d, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10344361028892658056
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    ; TBL 8b 单表: 越界索引 (16/255) 写 0, Q=0 清高 64 位
    movi v10.16b, #0
    mov x3, #506097522914230528
    ins v10.d[0], x3
    mov x3, #1084818905618843912
    ins v10.d[1], x3
    movi v0.16b, #0
    mov x3, #12297829382473034410
    ins v0.d[0], x3
    mov x3, #12297829382473034410
    ins v0.d[1], x3
    movi v5.16b, #0
    mov x3, #578435471161360640
    ins v5.d[0], x3
    mov x3, #0
    ins v5.d[1], x3
    tbl v0.8b, { v10.16b }, v5.8b
    umov x5, v0.d[0]
    mov x10, #578434375676264704
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    ; TBL 16b 四表: 索引跨 4 张表, 越界 64/255 写 0
    movi v10.16b, #0
    mov x3, #506097522914230528
    ins v10.d[0], x3
    mov x3, #1084818905618843912
    ins v10.d[1], x3
    movi v11.16b, #0
    mov x3, #1663540288323457296
    ins v11.d[0], x3
    mov x3, #2242261671028070680
    ins v11.d[1], x3
    movi v12.16b, #0
    mov x3, #2820983053732684064
    ins v12.d[0], x3
    mov x3, #3399704436437297448
    ins v12.d[1], x3
    movi v13.16b, #0
    mov x3, #3978425819141910832
    ins v13.d[0], x3
    mov x3, #4557147201846524216
    ins v13.d[1], x3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    movi v5.16b, #0
    mov x3, #4553191038278176512
    ins v5.d[0], x3
    mov x3, #89851158600351552
    ins v5.d[1], x3
    tbl v0.16b, { v10.16b, v11.16b, v12.16b, v13.16b }, v5.16b
    umov x5, v0.d[0]
    mov x10, #4553191038278176512
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #89851158600286208
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; TBX 8b 单表: 越界索引保留 Vd 原值 0xAA
    movi v10.16b, #0
    mov x3, #506097522914230528
    ins v10.d[0], x3
    mov x3, #1084818905618843912
    ins v10.d[1], x3
    movi v0.16b, #0
    mov x3, #12297829382473034410
    ins v0.d[0], x3
    mov x3, #12297829382473034410
    ins v0.d[1], x3
    movi v5.16b, #0
    mov x3, #578435471161360640
    ins v5.d[0], x3
    mov x3, #0
    ins v5.d[1], x3
    tbx v0.8b, { v10.16b }, v5.8b
    umov x5, v0.d[0]
    mov x10, #578435108672831744
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    ; TBX 16b 四表: 越界 64/255 保留 0xBB
    movi v10.16b, #0
    mov x3, #506097522914230528
    ins v10.d[0], x3
    mov x3, #1084818905618843912
    ins v10.d[1], x3
    movi v11.16b, #0
    mov x3, #1663540288323457296
    ins v11.d[0], x3
    mov x3, #2242261671028070680
    ins v11.d[1], x3
    movi v12.16b, #0
    mov x3, #2820983053732684064
    ins v12.d[0], x3
    mov x3, #3399704436437297448
    ins v12.d[1], x3
    movi v13.16b, #0
    mov x3, #3978425819141910832
    ins v13.d[0], x3
    mov x3, #4557147201846524216
    ins v13.d[1], x3
    movi v0.16b, #0
    mov x3, #13527612320720337851
    ins v0.d[0], x3
    mov x3, #13527612320720337851
    ins v0.d[1], x3
    movi v5.16b, #0
    mov x3, #4553191038278176512
    ins v5.d[0], x3
    mov x3, #89851158600351552
    ins v5.d[1], x3
    tbx v0.16b, { v10.16b, v11.16b, v12.16b, v13.16b }, v5.16b
    umov x5, v0.d[0]
    mov x10, #4553191038278176512
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #89851158600334267
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; TBX 8b 双表: 跨表索引与越界保留
    movi v10.16b, #0
    mov x3, #506097522914230528
    ins v10.d[0], x3
    mov x3, #1084818905618843912
    ins v10.d[1], x3
    movi v11.16b, #0
    mov x3, #1663540288323457296
    ins v11.d[0], x3
    mov x3, #2242261671028070680
    ins v11.d[1], x3
    movi v0.16b, #0
    mov x3, #6510615555426900570
    ins v0.d[0], x3
    mov x3, #6510615555426900570
    ins v0.d[1], x3
    movi v5.16b, #0
    mov x3, #506098601439465472
    ins v5.d[0], x3
    mov x3, #0
    ins v5.d[1], x3
    tbx v0.8b, { v10.16b, v11.16b }, v5.8b
    umov x5, v0.d[0]
    mov x10, #506097893742940160
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #7
    cmp w5, w10
    b.ne .Lfail
    ; TBL 16b 三表: 索引 48..63 越界写 0
    movi v10.16b, #0
    mov x3, #506097522914230528
    ins v10.d[0], x3
    mov x3, #1084818905618843912
    ins v10.d[1], x3
    movi v11.16b, #0
    mov x3, #1663540288323457296
    ins v11.d[0], x3
    mov x3, #2242261671028070680
    ins v11.d[1], x3
    movi v12.16b, #0
    mov x3, #2820983053732684064
    ins v12.d[0], x3
    mov x3, #3399704436437297448
    ins v12.d[1], x3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    movi v5.16b, #0
    mov x3, #4553191038278176512
    ins v5.d[0], x3
    mov x3, #1094142867570559232
    ins v5.d[1], x3
    tbl v0.16b, { v10.16b, v11.16b, v12.16b }, v5.16b
    umov x5, v0.d[0]
    mov x10, #51815006605056
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1094142867570559232
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #15
    cmp w5, w10
    b.ne .Lfail
    ; TBL 8b 四表且 (Rn+i) MOD 32 环绕 {v31,v0,v1,v2}
    movi v31.16b, #0
    mov x3, #506097522914230528
    ins v31.d[0], x3
    mov x3, #1084818905618843912
    ins v31.d[1], x3
    movi v0.16b, #0
    mov x3, #1663540288323457296
    ins v0.d[0], x3
    mov x3, #2242261671028070680
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #2820983053732684064
    ins v1.d[0], x3
    mov x3, #3399704436437297448
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #3978425819141910832
    ins v2.d[0], x3
    mov x3, #4557147201846524216
    ins v2.d[1], x3
    movi v5.16b, #0
    mov x3, #1083114886807953152
    ins v5.d[0], x3
    mov x3, #0
    ins v5.d[1], x3
    tbl v0.8b, { v31.16b, v0.16b, v1.16b, v2.16b }, v5.8b
    umov x5, v0.d[0]
    mov x10, #1082834236464963328
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #15
    cmp w5, w10
    b.ne .Lfail
    ; TBX 16b 四表环绕 {v30,v31,v0,v1}: 越界保留 0xCC
    movi v30.16b, #0
    mov x3, #506097522914230528
    ins v30.d[0], x3
    mov x3, #1084818905618843912
    ins v30.d[1], x3
    movi v31.16b, #0
    mov x3, #1663540288323457296
    ins v31.d[0], x3
    mov x3, #2242261671028070680
    ins v31.d[1], x3
    movi v0.16b, #0
    mov x3, #2820983053732684064
    ins v0.d[0], x3
    mov x3, #3399704436437297448
    ins v0.d[1], x3
    movi v1.16b, #0
    mov x3, #3978425819141910832
    ins v1.d[0], x3
    mov x3, #4557147201846524216
    ins v1.d[1], x3
    movi v5.16b, #0
    mov x3, #4553191038278176512
    ins v5.d[0], x3
    mov x3, #89851158600351552
    ins v5.d[1], x3
    tbx v0.16b, { v30.16b, v31.16b, v0.16b, v1.16b }, v5.16b
    umov x5, v0.d[0]
    mov x10, #4553191038278176512
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #89851158600296744
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #9
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #10
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
