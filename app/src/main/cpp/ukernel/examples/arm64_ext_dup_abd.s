; arm64_ext_dup_abd.s — AdvSIMD EXT/DUP/ABD/FABD 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_ext_dup_abd.s
;
; 编码按 Arm DDI 0602 "EXT"/"SABA"/"UABA"/"SABD"/"UABD"/"FABD (vector)"/
; "DUP (element)"/"DUP (general)" 位图与 Assembler Symbols、
; LLVM MC neon-extract.s / neon-aba-abd.s / neon-simd-copy.s 的 46 个原文锚点。
; 用 INS 构造 128 位向量, 用 UMOV 断言结果:
; EXT 从 Vn:Vm 拼接中按 imm4 取窗口、SABA/SABD/UABA/UABD 的有/无符号
; 绝对差与 Vd 初值累加、FABD 的 float/half/double 绝对差、
; DUP (element)/(general) 的 8b/16b/4h/8h/2s/4s/2d 复制与 lane 边界。
; 任一断言失败打印 misc=FAIL 并 exit(1); 全过打印 misc=OK。

.str ok_s   "misc=OK\n"
.str fail_s "misc=FAIL\n"

_start:
    ; EXT 8b #0: Vn:Vm 拼接窗口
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
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    ext v0.8b, v1.8b, v2.8b, #0
    umov x5, v0.d[0]
    mov x10, #578437695752307201
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    ; EXT 8b #3: Vn:Vm 拼接窗口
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
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    ext v0.8b, v1.8b, v2.8b, #3
    umov x5, v0.d[0]
    mov x10, #9403938268892235012
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #130
    cmp w5, w10
    b.ne .Lfail
    ; EXT 8b #7: Vn:Vm 拼接窗口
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
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    ext v0.8b, v1.8b, v2.8b, #7
    umov x5, v0.d[0]
    mov x10, #9693299473349967880
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #134
    cmp w5, w10
    b.ne .Lfail
    ; EXT 16b #0: Vn:Vm 拼接窗口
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
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    ext v0.16b, v1.16b, v2.16b, #0
    umov x5, v0.d[0]
    mov x10, #578437695752307201
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    ; EXT 16b #3: Vn:Vm 拼接窗口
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
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    ext v0.16b, v1.16b, v2.16b, #3
    umov x5, v0.d[0]
    mov x10, #795458214266537220
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9403938303386717452
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #4
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #130
    cmp w5, w10
    b.ne .Lfail
    ; EXT 16b #8: Vn:Vm 拼接窗口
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
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    ext v0.16b, v1.16b, v2.16b, #8
    umov x5, v0.d[0]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9765639646188044672
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #9
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #135
    cmp w5, w10
    b.ne .Lfail
    ; EXT 16b #15: Vn:Vm 拼接窗口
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
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    ext v0.16b, v1.16b, v2.16b, #15
    umov x5, v0.d[0]
    mov x10, #9693299473349967888
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10272020856054581383
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #142
    cmp w5, w10
    b.ne .Lfail
    ; sabd 8b: 有/无符号绝对差
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    sabd v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #1156875391504614402
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; sabd 16b: 有/无符号绝对差
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    sabd v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #1156875391504614402
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2314318156913841170
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    ; sabd 8h: 有/无符号绝对差
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    sabd v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1084816697938281218
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2242259463347507986
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #770
    cmp w5, w10
    b.ne .Lfail
    ; uabd 8b: 有/无符号绝对差
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    uabd v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #17362208855043013886
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    ; uabd 16b: 有/无符号绝对差
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    uabd v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #17362208855043013886
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16204766089633787118
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    ; uabd 8h: 有/无符号绝对差
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    uabd v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #17362208855043013886
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16204766089633787118
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #64766
    cmp w5, w10
    b.ne .Lfail
    ; saba 8b: 有/无符号绝对差 + Vd 累加
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    saba v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #2386658329751917843
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #19
    cmp w5, w10
    b.ne .Lfail
    ; saba 16b: 有/无符号绝对差 + Vd 累加
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    saba v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #2386658329751917843
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3544101095161144611
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #19
    cmp w5, w10
    b.ne .Lfail
    ; saba 8h: 有/无符号绝对差 + Vd 累加
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    saba v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #2314599636185584659
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3472042401594811427
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #5139
    cmp w5, w10
    b.ne .Lfail
    ; uaba 8b: 有/无符号绝对差 + Vd 累加
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    uaba v0.8b, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #72907546742689039
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #15
    cmp w5, w10
    b.ne .Lfail
    ; uaba 16b: 有/无符号绝对差 + Vd 累加
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    uaba v0.16b, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #72907546742689039
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #17434549027881090559
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #15
    cmp w5, w10
    b.ne .Lfail
    ; uaba 8h: 有/无符号绝对差 + Vd 累加
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #17940646550795321087
    ins v2.d[0], x3
    mov x3, #17361925168090707703
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1229782938247303441
    ins v0.d[0], x3
    mov x3, #1229782938247303441
    ins v0.d[1], x3
    uaba v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #144966240309022223
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #17434549027881090559
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3599
    cmp w5, w10
    b.ne .Lfail
    ; FABD 4H (FEAT_FP16) 半精度绝对差
    movi v1.16b, #0
    mov x3, #0
    ins v1.d[0], x3
    mov x3, #0
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #0
    ins v2.d[0], x3
    mov x3, #0
    ins v2.d[1], x3
    mov w3, #15360
    ins v1.h[0], w3
    mov w3, #16896
    ins v2.h[0], w3
    mov w3, #16384
    ins v1.h[1], w3
    mov w3, #47104
    ins v2.h[1], w3
    mov w3, #48640
    ins v1.h[2], w3
    mov w3, #14336
    ins v2.h[2], w3
    mov w3, #16896
    ins v1.h[3], w3
    mov w3, #16896
    ins v2.h[3], w3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    fabd v0.4h, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #70369834713088
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FABD 8H 半精度
    movi v1.16b, #0
    mov x3, #0
    ins v1.d[0], x3
    mov x3, #0
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #0
    ins v2.d[0], x3
    mov x3, #0
    ins v2.d[1], x3
    mov w3, #15360
    ins v1.h[0], w3
    mov w3, #16896
    ins v2.h[0], w3
    mov w3, #16384
    ins v1.h[1], w3
    mov w3, #47104
    ins v2.h[1], w3
    mov w3, #48640
    ins v1.h[2], w3
    mov w3, #14336
    ins v2.h[2], w3
    mov w3, #16896
    ins v1.h[3], w3
    mov w3, #16896
    ins v2.h[3], w3
    mov w3, #14336
    ins v1.h[4], w3
    mov w3, #15872
    ins v2.h[4], w3
    mov w3, #17408
    ins v1.h[5], w3
    mov w3, #17408
    ins v2.h[5], w3
    mov w3, #49152
    ins v1.h[6], w3
    mov w3, #0
    ins v2.h[6], w3
    mov w3, #17920
    ins v1.h[7], w3
    mov w3, #48128
    ins v2.h[7], w3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    fabd v0.8h, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #70369834713088
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #5116159545437076480
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FABD 2S 单精度
    movi v1.16b, #0
    mov x3, #0
    ins v1.d[0], x3
    mov x3, #0
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #0
    ins v2.d[0], x3
    mov x3, #0
    ins v2.d[1], x3
    mov w3, #1065353216
    ins v1.s[0], w3
    mov w3, #1073741824
    ins v2.s[0], w3
    mov w3, #3227516928
    ins v1.s[1], w3
    mov w3, #1056964608
    ins v2.s[1], w3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    fabd v0.2s, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #4647714816511705088
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    ; FABD 4S 单精度
    movi v1.16b, #0
    mov x3, #0
    ins v1.d[0], x3
    mov x3, #0
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #0
    ins v2.d[0], x3
    mov x3, #0
    ins v2.d[1], x3
    mov w3, #1065353216
    ins v1.s[0], w3
    mov w3, #1073741824
    ins v2.s[0], w3
    mov w3, #3227516928
    ins v1.s[1], w3
    mov w3, #1056964608
    ins v2.s[1], w3
    mov w3, #1090519040
    ins v1.s[2], w3
    mov w3, #3221225472
    ins v2.s[2], w3
    mov w3, #1048576000
    ins v1.s[3], w3
    mov w3, #1061158912
    ins v2.s[3], w3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    fabd v0.4s, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #4647714816511705088
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4539628425482076160
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    ; FABD 2D 双精度
    movi v1.16b, #0
    mov x3, #0
    ins v1.d[0], x3
    mov x3, #0
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #0
    ins v2.d[0], x3
    mov x3, #0
    ins v2.d[1], x3
    mov x3, #4607182418800017408
    ins v1.d[0], x3
    mov x3, #4611686018427387904
    ins v2.d[0], x3
    mov x3, #13838435755002691584
    ins v1.d[1], x3
    mov x3, #4602678819172646912
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    fabd v0.2d, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #4607182418800017408
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4616189618054758400
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4607182418800017408
    cmp x5, x10
    b.ne .Lfail
    ; DUP (element) 8b <- lane[0]
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    dup v0.8b, v1.b[0]
    umov x5, v0.d[0]
    mov x10, #72340172838076673
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; DUP (element) 8b <- lane[7]
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    dup v0.8b, v1.b[7]
    umov x5, v0.d[0]
    mov x10, #578721382704613384
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    ; DUP (element) 16b <- lane[15]
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    dup v0.16b, v1.b[15]
    umov x5, v0.d[0]
    mov x10, #1157442765409226768
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1157442765409226768
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    ; DUP (element) 4h <- lane[3]
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    dup v0.4h, v1.h[3]
    umov x5, v0.d[0]
    mov x10, #578439903432869895
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #2055
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #2055
    cmp w5, w10
    b.ne .Lfail
    ; DUP (element) 8h <- lane[7]
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    dup v0.8h, v1.h[7]
    umov x5, v0.d[0]
    mov x10, #1157161286137483279
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1157161286137483279
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4111
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #4111
    cmp w5, w10
    b.ne .Lfail
    ; DUP (element) 2s <- lane[1]
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    dup v0.2s, v1.s[1]
    umov x5, v0.d[0]
    mov x10, #578437695819679237
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #134678021
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #134678021
    cmp w5, w10
    b.ne .Lfail
    ; DUP (element) 4s <- lane[3]
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    dup v0.4s, v1.s[3]
    umov x5, v0.d[0]
    mov x10, #1157159078524292621
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1157159078524292621
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #269422093
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #269422093
    cmp w5, w10
    b.ne .Lfail
    ; DUP (element) 2d <- lane[1]
    movi v1.16b, #0
    mov x3, #578437695752307201
    ins v1.d[0], x3
    mov x3, #1157159078456920585
    ins v1.d[1], x3
    dup v0.2d, v1.d[1]
    umov x5, v0.d[0]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1157159078456920585
    cmp x5, x10
    b.ne .Lfail
    ; DUP (general) 8b <- 90
    mov w3, #90
    dup v0.8b, w3
    umov x5, v0.d[0]
    mov x10, #6510615555426900570
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #90
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #90
    cmp w5, w10
    b.ne .Lfail
    ; DUP (general) 16b <- 255
    mov w3, #255
    dup v0.16b, w3
    umov x5, v0.d[0]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073709551615
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    ; DUP (general) 4h <- 4660
    mov w3, #4660
    dup v0.4h, w3
    umov x5, v0.d[0]
    mov x10, #1311693406324658740
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4660
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #4660
    cmp w5, w10
    b.ne .Lfail
    ; DUP (general) 8h <- 43981
    mov w3, #43981
    dup v0.8h, w3
    umov x5, v0.d[0]
    mov x10, #12379739850550389709
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12379739850550389709
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #43981
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #43981
    cmp w5, w10
    b.ne .Lfail
    ; DUP (general) 2s <- 1065353216
    mov w3, #1065353216
    dup v0.2s, w3
    umov x5, v0.d[0]
    mov x10, #4575657222473777152
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    ; DUP (general) 4s <- 1073741824
    mov w3, #1073741824
    dup v0.4s, w3
    umov x5, v0.d[0]
    mov x10, #4611686019501129728
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4611686019501129728
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    ; DUP (general) 2d <- 81985529216486895
    mov x3, #81985529216486895
    dup v0.2d, x3
    umov x5, v0.d[0]
    mov x10, #81985529216486895
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #81985529216486895
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #81985529216486895
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #81985529216486895
    cmp x5, x10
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
