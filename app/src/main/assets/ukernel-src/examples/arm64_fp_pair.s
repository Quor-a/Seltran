; arm64_fp_pair.s — FP 标量 pairwise (FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP) 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp_pair.s
;
; 编码按 Arm DDI 0602 "FMAXP (scalar)"/"FADDP (scalar)"、ISA_A64_xml 位图表、
; ISA Database fmaxp 基值与 LLVM r255010 neon-scalar-reduce-pairwise.s 锚点
; (upstream/A64-SIMD-FP.md)。统一位图 (w & 0xDE3F0C00)==0x5E300800。
; 位模式: half 1=0x3C00 2=0x4000 3=0x4200 qNaN=0x7E00;
;         float 1.0=0x3F800000 2.0=0x40000000 qNaN=0x7FC00000;
;         double 1.5=0x3FF8000000000000 2.5=0x4004000000000000
; 任一断言失败打印 fppair=FAIL 并 exit(1); 全过打印 fppair=OK。

.str ok_s   "fppair=OK\n"
.str fail_s "fppair=FAIL\n"

_start:
    adr x20, a1        ; half [1,2,3,4,5,6,7,8]
    adr x21, a2        ; half [qNaN,3,4,5,6,7,8,9]
    adr x22, a3        ; float [1.0,2.0,3.0,4.0]
    adr x23, a4        ; float [-3.0,7.0,2.0,0.5]
    adr x24, a5        ; float [qNaN,2.0,3.0,4.0]
    adr x25, a6        ; double [1.5,2.5]
    adr x26, a7        ; double [3.5,-1.5]
    ld1 {v1.8h}, [x20]
    ld1 {v2.8h}, [x21]
    ld1 {v3.4s}, [x22]
    ld1 {v4.4s}, [x23]
    ld1 {v5.4s}, [x24]
    ld1 {v6.2d}, [x25]
    ld1 {v7.2d}, [x26]
    ; FADDP h0, v1.2h = 1+2 = 3
    faddp h0, v1.2h
    umov w5, v0.h[0]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    ; FMAXP h0, v1.2h = max(1,2) = 2
    fmaxp h0, v1.2h
    umov w5, v0.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FMINP h0, v1.2h = 1
    fminp h0, v1.2h
    umov w5, v0.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMP h0, v1.2h = 2
    fmaxnmp h0, v1.2h
    umov w5, v0.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMP h0, v1.2h = 1
    fminnmp h0, v1.2h
    umov w5, v0.h[0]
    movz w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; FMAXP h0, v2.2h (qNaN,3) -> quiet NaN
    fmaxp h0, v2.2h
    umov w5, v0.h[0]
    movz w10, #32256
    cmp w5, w10
    b.ne .Lfail
    ; FMINP h0, v2.2h -> quiet NaN
    fminp h0, v2.2h
    umov w5, v0.h[0]
    movz w10, #32256
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMP h0, v2.2h 忽略 NaN -> 3
    fmaxnmp h0, v2.2h
    umov w5, v0.h[0]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMP h0, v2.2h 忽略 NaN -> 3
    fminnmp h0, v2.2h
    umov w5, v0.h[0]
    movz w10, #16896
    cmp w5, w10
    b.ne .Lfail
    ; FADDP h0, v2.2h = qNaN + 3 = NaN
    faddp h0, v2.2h
    umov w5, v0.h[0]
    movz w10, #32256
    cmp w5, w10
    b.ne .Lfail
    ; FADDP s0, v3.2s = 1.0+2.0 = 3.0
    faddp s0, v3.2s
    umov w5, v0.s[0]
    mov w10, #1077936128
    cmp w5, w10
    b.ne .Lfail
    ; FMAXP s0, v3.2s = 2.0
    fmaxp s0, v3.2s
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    ; FMINP s0, v3.2s = 1.0
    fminp s0, v3.2s
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMP s0, v3.2s = 2.0
    fmaxnmp s0, v3.2s
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMP s0, v3.2s = 1.0
    fminnmp s0, v3.2s
    umov w5, v0.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    ; FMAXP s0, v4.2s = max(-3.0,7.0) = 7.0
    fmaxp s0, v4.2s
    umov w5, v0.s[0]
    mov w10, #1088421888
    cmp w5, w10
    b.ne .Lfail
    ; FMINP s0, v4.2s = -3.0
    fminp s0, v4.2s
    umov w5, v0.s[0]
    mov w10, #3225419776
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMP s0, v4.2s = 7.0
    fmaxnmp s0, v4.2s
    umov w5, v0.s[0]
    mov w10, #1088421888
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMP s0, v4.2s = -3.0
    fminnmp s0, v4.2s
    umov w5, v0.s[0]
    mov w10, #3225419776
    cmp w5, w10
    b.ne .Lfail
    ; FMAXP s0, v5.2s (qNaN,2.0) -> quiet NaN
    fmaxp s0, v5.2s
    umov w5, v0.s[0]
    mov w10, #2143289344
    cmp w5, w10
    b.ne .Lfail
    ; FMINP s0, v5.2s -> quiet NaN
    fminp s0, v5.2s
    umov w5, v0.s[0]
    mov w10, #2143289344
    cmp w5, w10
    b.ne .Lfail
    ; FMAXNMP s0, v5.2s 忽略 NaN -> 2.0
    fmaxnmp s0, v5.2s
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    ; FMINNMP s0, v5.2s 忽略 NaN -> 2.0
    fminnmp s0, v5.2s
    umov w5, v0.s[0]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    ; FADDP s0, v5.2s = qNaN + 2.0 = NaN
    faddp s0, v5.2s
    umov w5, v0.s[0]
    mov w10, #2143289344
    cmp w5, w10
    b.ne .Lfail
    ; FADDP d0, v6.2d = 1.5+2.5 = 4.0
    faddp d0, v6.2d
    umov x5, v0.d[0]
    mov x10, #4616189618054758400
    cmp x5, x10
    b.ne .Lfail
    ; FMAXP d0, v6.2d = 2.5
    fmaxp d0, v6.2d
    umov x5, v0.d[0]
    mov x10, #4612811918334230528
    cmp x5, x10
    b.ne .Lfail
    ; FMINP d0, v6.2d = 1.5
    fminp d0, v6.2d
    umov x5, v0.d[0]
    mov x10, #4609434218613702656
    cmp x5, x10
    b.ne .Lfail
    ; FMAXNMP d0, v6.2d = 2.5
    fmaxnmp d0, v6.2d
    umov x5, v0.d[0]
    mov x10, #4612811918334230528
    cmp x5, x10
    b.ne .Lfail
    ; FMINNMP d0, v6.2d = 1.5
    fminnmp d0, v6.2d
    umov x5, v0.d[0]
    mov x10, #4609434218613702656
    cmp x5, x10
    b.ne .Lfail
    ; FMAXP d0, v7.2d = max(3.5,-1.5) = 3.5
    fmaxp d0, v7.2d
    umov x5, v0.d[0]
    mov x10, #4615063718147915776
    cmp x5, x10
    b.ne .Lfail
    ; FMINP d0, v7.2d = -1.5
    fminp d0, v7.2d
    umov x5, v0.d[0]
    mov x10, #13832806255468478464
    cmp x5, x10
    b.ne .Lfail
    ; 16 位标量写清零 V[Rd] 其余 half lane
    fmaxp h8, v1.2h
    umov w5, v8.h[0]
    movz w10, #16384
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[1]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[2]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[3]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[4]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[5]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[6]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v8.h[7]
    movz w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; 32 位标量写清零 V[Rd] 其余 s lane
    fminp s9, v3.2s
    umov w5, v9.s[0]
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    umov w5, v9.s[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v9.s[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v9.s[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; 64 位标量写清零 V 高 64 位
    fmaxnmp d10, v6.2d
    umov x5, v10.d[0]
    mov x10, #4612811918334230528
    cmp x5, x10
    b.ne .Lfail
    umov x5, v10.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #11
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #13
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- 数据区 (小端 IEEE754 位模式) ----
.byte a1 0, 60, 0, 64, 0, 66, 0, 68, 0, 69, 0, 70, 0, 71, 0, 72
.byte a2 0, 126, 0, 66, 0, 68, 0, 69, 0, 70, 0, 71, 0, 72, 128, 72
.byte a3 0, 0, 128, 63, 0, 0, 0, 64, 0, 0, 64, 64, 0, 0, 128, 64
.byte a4 0, 0, 64, 192, 0, 0, 224, 64, 0, 0, 0, 64, 0, 0, 0, 63
.byte a5 0, 0, 192, 127, 0, 0, 0, 64, 0, 0, 64, 64, 0, 0, 128, 64
.byte a6 0, 0, 0, 0, 0, 0, 248, 63, 0, 0, 0, 0, 0, 0, 4, 64
.byte a7 0, 0, 0, 0, 0, 0, 12, 64, 0, 0, 0, 0, 0, 0, 248, 191
