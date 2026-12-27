; arm64_shift_narrow.s — AdvSIMD shift right narrow (immediate) 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_shift_narrow.s
;
; 编码按 Arm DDI 0602/0487 各助记符位图与 Decode、LLVM MC neon-simd-shift.s
; 的 48 个原文锚点 (upstream/A64-SIMD-FP.md)。与 shift immediate 共用主类
; (w & 0x9F800400)==0x0F000400, 由 opcode(5)=10000..10011 与 U 区分 8 个助记符。
; 用 INS 构造 128 位源向量, 用 UMOV 断言窄化后的 64 位结果:
; 非饱和截断 / 舍入 / 有符号与无符号饱和、三种 esize、shift 边界、
; Q=0 写低 64 位并清高 64 位、Q=1("2" 后缀) 写高 64 位且低位保持。
; 任一断言失败打印 narrow=FAIL 并 exit(1); 全过打印 narrow=OK。

.str ok_s   "narrow=OK\n"
.str fail_s "narrow=FAIL\n"

_start:
    ; SHRN 8b<-8h #3: 取 (a>>3)&0xff
    movi v1.16b, #0
    mov w2, #4660
    ins v1.h[0], w2
    mov w2, #255
    ins v1.h[1], w2
    mov w2, #32768
    ins v1.h[2], w2
    mov w2, #65535
    ins v1.h[3], w2
    mov w2, #1
    ins v1.h[4], w2
    mov w2, #16
    ins v1.h[5], w2
    mov w2, #1024
    ins v1.h[6], w2
    mov w2, #43981
    ins v1.h[7], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    shrn v0.8b, v1.8h, #3
    umov w5, v0.b[0]
    mov w10, #70
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #31
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #121
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #8754999878909697862
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; SHRN 4h<-4s #1
    movi v1.16b, #0
    mov w2, #305419896
    ins v1.s[0], w2
    mov w2, #65535
    ins v1.s[1], w2
    mov w2, #2147483648
    ins v1.s[2], w2
    mov w2, #4294967295
    ins v1.s[3], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    shrn v0.4h, v1.4s, #1
    umov w5, v0.h[0]
    mov w10, #11068
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #32767
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446462600880270140
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; SHRN 2s<-2d #32 (最大 shift)
    movi v1.16b, #0
    mov x2, #81985529216486895
    ins v1.d[0], x2
    mov x2, #18446744073709551615
    ins v1.d[1], x2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    shrn v0.2s, v1.2d, #32
    umov w5, v0.s[0]
    mov w10, #19088743
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446744069433673063
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; RSHRN 加 1<<(shift-1) 后右移
    movi v1.16b, #0
    mov w2, #4
    ins v1.h[0], w2
    mov w2, #3
    ins v1.h[1], w2
    mov w2, #8
    ins v1.h[2], w2
    mov w2, #7
    ins v1.h[3], w2
    mov w2, #16
    ins v1.h[4], w2
    mov w2, #12
    ins v1.h[5], w2
    mov w2, #65535
    ins v1.h[6], w2
    mov w2, #0
    ins v1.h[7], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    rshrn v0.8b, v1.8h, #3
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2207630032897
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; RSHRN 4h<-4s #16
    movi v1.16b, #0
    mov w2, #32768
    ins v1.s[0], w2
    mov w2, #32767
    ins v1.s[1], w2
    mov w2, #4294967295
    ins v1.s[2], w2
    mov w2, #1
    ins v1.s[3], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    rshrn v0.4h, v1.4s, #16
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; SHRN2 16b<-8h #3: 高 64 位写入, 低位保持
    movi v1.16b, #0
    mov w2, #4660
    ins v1.h[0], w2
    mov w2, #255
    ins v1.h[1], w2
    mov w2, #32768
    ins v1.h[2], w2
    mov w2, #65535
    ins v1.h[3], w2
    mov w2, #1
    ins v1.h[4], w2
    mov w2, #16
    ins v1.h[5], w2
    mov w2, #1024
    ins v1.h[6], w2
    mov w2, #43981
    ins v1.h[7], w2
    mov x3, #1234605616436508552
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    shrn2 v0.16b, v1.8h, #3
    umov w5, v0.b[8]
    mov w10, #70
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[9]
    mov w10, #31
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[10]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[11]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[12]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[13]
    mov w10, #2
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[14]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #121
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1234605616436508552
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #8754999878909697862
    cmp x5, x10
    b.ne .Lfail
    ; SHRN2 4s<-2d #1
    movi v1.16b, #0
    mov x2, #4294967298
    ins v1.d[0], x2
    mov x2, #18446744069414584320
    ins v1.d[1], x2
    mov x3, #16045690984503098046
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    shrn2 v0.4s, v1.2d, #1
    umov w5, v0.s[2]
    mov w10, #2147483649
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #2147483648
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #16045690984503098046
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9223372039002259457
    cmp x5, x10
    b.ne .Lfail
    ; SQSHRN 8b<-8h #1: 饱和到 -128..127
    movi v1.16b, #0
    mov w2, #0
    ins v1.h[0], w2
    mov w2, #127
    ins v1.h[1], w2
    mov w2, #128
    ins v1.h[2], w2
    mov w2, #65408
    ins v1.h[3], w2
    mov w2, #256
    ins v1.h[4], w2
    mov w2, #65280
    ins v1.h[5], w2
    mov w2, #32767
    ins v1.h[6], w2
    mov w2, #32768
    ins v1.h[7], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    sqshrn v0.8b, v1.8h, #1
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #63
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #64
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #192
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #9259260645071666944
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; SQRSHRN 舍入后有符号饱和
    movi v1.16b, #0
    mov w2, #4
    ins v1.h[0], w2
    mov w2, #3
    ins v1.h[1], w2
    mov w2, #255
    ins v1.h[2], w2
    mov w2, #65280
    ins v1.h[3], w2
    mov w2, #1024
    ins v1.h[4], w2
    mov w2, #64512
    ins v1.h[5], w2
    mov w2, #32767
    ins v1.h[6], w2
    mov w2, #32768
    ins v1.h[7], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    sqrshrn v0.8b, v1.8h, #3
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #32
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #224
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #9259260645606424577
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; SQSHRN 4h<-4s #16
    movi v1.16b, #0
    mov w2, #2147483647
    ins v1.s[0], w2
    mov w2, #2147483648
    ins v1.s[1], w2
    mov w2, #1
    ins v1.s[2], w2
    mov w2, #4294967295
    ins v1.s[3], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    sqshrn v0.4h, v1.4s, #16
    umov w5, v0.h[0]
    mov w10, #32767
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #32768
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446462600880357375
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; UQSHRN 8b<-8h #1: 饱和到 0..255
    movi v1.16b, #0
    mov w2, #0
    ins v1.h[0], w2
    mov w2, #255
    ins v1.h[1], w2
    mov w2, #256
    ins v1.h[2], w2
    mov w2, #65535
    ins v1.h[3], w2
    mov w2, #128
    ins v1.h[4], w2
    mov w2, #32767
    ins v1.h[5], w2
    mov w2, #32768
    ins v1.h[6], w2
    mov w2, #65534
    ins v1.h[7], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    uqshrn v0.8b, v1.8h, #1
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #64
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446743253362441984
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; UQRSHRN 舍入后无符号饱和
    movi v1.16b, #0
    mov w2, #4
    ins v1.h[0], w2
    mov w2, #3
    ins v1.h[1], w2
    mov w2, #255
    ins v1.h[2], w2
    mov w2, #65535
    ins v1.h[3], w2
    mov w2, #2048
    ins v1.h[4], w2
    mov w2, #1024
    ins v1.h[5], w2
    mov w2, #0
    ins v1.h[6], w2
    mov w2, #8
    ins v1.h[7], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    uqrshrn v0.8b, v1.8h, #3
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #32
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #72199431023230977
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; UQSHRN 2s<-2d #32
    movi v1.16b, #0
    mov x2, #18446744073709551615
    ins v1.d[0], x2
    mov x2, #4294967296
    ins v1.d[1], x2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    uqshrn v0.2s, v1.2d, #32
    umov w5, v0.s[0]
    mov w10, #4294967295
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #8589934591
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; SQSHRUN: 负数饱和到 0
    movi v1.16b, #0
    mov w2, #0
    ins v1.h[0], w2
    mov w2, #255
    ins v1.h[1], w2
    mov w2, #65408
    ins v1.h[2], w2
    mov w2, #65280
    ins v1.h[3], w2
    mov w2, #256
    ins v1.h[4], w2
    mov w2, #32768
    ins v1.h[5], w2
    mov w2, #32767
    ins v1.h[6], w2
    mov w2, #1
    ins v1.h[7], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    sqshrun v0.8b, v1.8h, #1
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #71776668817063680
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; SQRSHRUN: 舍入后负数饱和到 0
    movi v1.16b, #0
    mov w2, #4
    ins v1.h[0], w2
    mov w2, #65532
    ins v1.h[1], w2
    mov w2, #255
    ins v1.h[2], w2
    mov w2, #65280
    ins v1.h[3], w2
    mov w2, #1024
    ins v1.h[4], w2
    mov w2, #32768
    ins v1.h[5], w2
    mov w2, #32767
    ins v1.h[6], w2
    mov w2, #0
    ins v1.h[7], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    sqrshrun v0.8b, v1.8h, #3
    umov w5, v0.b[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #32
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[4]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[5]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[6]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #71776668819128321
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; SQSHRUN 4h<-4s #16
    movi v1.16b, #0
    mov w2, #4294967295
    ins v1.s[0], w2
    mov w2, #2147483647
    ins v1.s[1], w2
    mov w2, #2147483648
    ins v1.s[2], w2
    mov w2, #1
    ins v1.s[3], w2
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    sqshrun v0.4h, v1.4s, #16
    umov w5, v0.h[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #32767
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2147418112
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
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
    mov x2, #14
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
