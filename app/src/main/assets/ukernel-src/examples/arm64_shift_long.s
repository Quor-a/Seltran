; arm64_shift_long.s — AdvSIMD shift left long (widening) 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_shift_long.s
;
; 编码按 Arm DDI 0602 "SSHLL/SSHLL2"/"USHLL/USHLL2"/"SHLL/SHLL2" 位图与
; Assembler Symbols、LLVM MC neon-shift-left-long.s / neon-sxtl.s /
; neon-uxtl.s / arm64-advsimd.s 的 59 个原文锚点 (upstream/A64-SIMD-FP.md)。
; 用 INS 构造 128 位源向量 (低/高 64 位各一组 lane), 用 UMOV 断言 128 位结果:
; SSHLL 有符号扩展 / USHLL 无符号零扩展 / SHLL by element size (#esize)、
; SXTL/UXTL 官方别名 (shift=0)、"2" 后缀从源高 64 位取数、
; 三种 esize 与 shift 边界, 目标始终写满 128 位。
; 任一断言失败打印 long=FAIL 并 exit(1); 全过打印 long=OK。

.str ok_s   "long=OK\n"
.str fail_s "long=FAIL\n"

_start:
    ; SSHLL 8H<-8B #3: 负数符号扩展后再左移
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #2
    ins v1.b[8], w2
    mov w2, #3
    ins v1.b[9], w2
    mov w2, #4
    ins v1.b[10], w2
    mov w2, #5
    ins v1.b[11], w2
    mov w2, #6
    ins v1.b[12], w2
    mov w2, #7
    ins v1.b[13], w2
    mov w2, #8
    ins v1.b[14], w2
    mov w2, #9
    ins v1.b[15], w2
    movi v0.16b, #0
    sshll v0.8h, v1.8b, #3
    umov w5, v0.h[0]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #1016
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #64512
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65528
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #680
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18444769350892650504
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #191683909392531456
    cmp x5, x10
    b.ne .Lfail
    ; USHLL 8H<-8B #3: 零扩展 (与 SSHLL 在负数上不同)
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #2
    ins v1.b[8], w2
    mov w2, #3
    ins v1.b[9], w2
    mov w2, #4
    ins v1.b[10], w2
    mov w2, #5
    ins v1.b[11], w2
    mov w2, #6
    ins v1.b[12], w2
    mov w2, #7
    ins v1.b[13], w2
    mov w2, #8
    ins v1.b[14], w2
    mov w2, #9
    ins v1.b[15], w2
    movi v0.16b, #0
    ushll v0.8h, v1.8b, #3
    umov w5, v0.h[0]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #1016
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #1024
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #2040
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #1920
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #680
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #574213350602833928
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #191411230508843008
    cmp x5, x10
    b.ne .Lfail
    ; SSHLL #0: 纯符号扩展 (SXTL 语义)
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #2
    ins v1.b[8], w2
    mov w2, #3
    ins v1.b[9], w2
    mov w2, #4
    ins v1.b[10], w2
    mov w2, #5
    ins v1.b[11], w2
    mov w2, #6
    ins v1.b[12], w2
    mov w2, #7
    ins v1.b[13], w2
    mov w2, #8
    ins v1.b[14], w2
    mov w2, #9
    ins v1.b[15], w2
    movi v0.16b, #0
    sshll v0.8h, v1.8b, #0
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #65520
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #85
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446743523962060801
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #24206779278688256
    cmp x5, x10
    b.ne .Lfail
    ; SSHLL #7 (最大 shift=esize-1)
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #2
    ins v1.b[8], w2
    mov w2, #3
    ins v1.b[9], w2
    mov w2, #4
    ins v1.b[10], w2
    mov w2, #5
    ins v1.b[11], w2
    mov w2, #6
    ins v1.b[12], w2
    mov w2, #7
    ins v1.b[13], w2
    mov w2, #8
    ins v1.b[14], w2
    mov w2, #9
    ins v1.b[15], w2
    movi v0.16b, #0
    sshll v0.8h, v1.8b, #7
    umov w5, v0.h[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #16256
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #49152
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #2048
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #63488
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #10880
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18410926383988473984
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3062720425629843456
    cmp x5, x10
    b.ne .Lfail
    ; USHLL 4S<-4H #15
    movi v1.16b, #0
    mov w2, #1
    ins v1.h[0], w2
    mov w2, #32767
    ins v1.h[1], w2
    mov w2, #32768
    ins v1.h[2], w2
    mov w2, #65535
    ins v1.h[3], w2
    mov w2, #4369
    ins v1.h[4], w2
    mov w2, #8738
    ins v1.h[5], w2
    mov w2, #13107
    ins v1.h[6], w2
    mov w2, #17476
    ins v1.h[7], w2
    movi v0.16b, #0
    ushll v0.4s, v1.4h, #15
    umov w5, v0.s[0]
    mov w10, #32768
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1073709056
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #1073741824
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #2147450880
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4611545280939065344
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9223231300440162304
    cmp x5, x10
    b.ne .Lfail
    ; SSHLL 2D<-2S #31: 64 位结果 lane
    movi v1.16b, #0
    mov w2, #1
    ins v1.s[0], w2
    mov w2, #4294967295
    ins v1.s[1], w2
    mov w2, #2147483647
    ins v1.s[2], w2
    mov w2, #2147483648
    ins v1.s[3], w2
    movi v0.16b, #0
    sshll v0.2d, v1.2s, #31
    umov x5, v0.d[0]
    mov x10, #2147483648
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744071562067968
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2147483648
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744071562067968
    cmp x5, x10
    b.ne .Lfail
    ; SSHLL2 8H<-16B #3: 取源高 8 个 B lane
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #254
    ins v1.b[8], w2
    mov w2, #253
    ins v1.b[9], w2
    mov w2, #128
    ins v1.b[10], w2
    mov w2, #127
    ins v1.b[11], w2
    mov w2, #0
    ins v1.b[12], w2
    mov w2, #17
    ins v1.b[13], w2
    mov w2, #34
    ins v1.b[14], w2
    mov w2, #51
    ins v1.b[15], w2
    movi v0.16b, #0
    sshll2 v0.8h, v1.16b, #3
    umov w5, v0.h[0]
    mov w10, #65520
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #65512
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #64512
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #1016
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #136
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #272
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #408
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #286255657561686000
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #114842958737965056
    cmp x5, x10
    b.ne .Lfail
    ; USHLL2 4S<-8H #4
    movi v1.16b, #0
    mov w2, #1
    ins v1.h[0], w2
    mov w2, #32767
    ins v1.h[1], w2
    mov w2, #32768
    ins v1.h[2], w2
    mov w2, #65535
    ins v1.h[3], w2
    mov w2, #43690
    ins v1.h[4], w2
    mov w2, #48059
    ins v1.h[5], w2
    mov w2, #32768
    ins v1.h[6], w2
    mov w2, #1
    ins v1.h[7], w2
    movi v0.16b, #0
    ushll2 v0.4s, v1.8h, #4
    umov w5, v0.s[0]
    mov w10, #699040
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #768944
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #524288
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #3302589333154464
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #68720001024
    cmp x5, x10
    b.ne .Lfail
    ; USHLL2 2D<-4S #7
    movi v1.16b, #0
    mov w2, #1
    ins v1.s[0], w2
    mov w2, #4294967295
    ins v1.s[1], w2
    mov w2, #2147483648
    ins v1.s[2], w2
    mov w2, #3
    ins v1.s[3], w2
    movi v0.16b, #0
    ushll2 v0.2d, v1.4s, #7
    umov x5, v0.d[0]
    mov x10, #274877906944
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #384
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #274877906944
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #384
    cmp x5, x10
    b.ne .Lfail
    ; SXTL 别名 = SSHLL #0
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #2
    ins v1.b[8], w2
    mov w2, #3
    ins v1.b[9], w2
    mov w2, #4
    ins v1.b[10], w2
    mov w2, #5
    ins v1.b[11], w2
    mov w2, #6
    ins v1.b[12], w2
    mov w2, #7
    ins v1.b[13], w2
    mov w2, #8
    ins v1.b[14], w2
    mov w2, #9
    ins v1.b[15], w2
    movi v0.16b, #0
    sxtl v0.8h, v1.8b
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #65520
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #85
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446743523962060801
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #24206779278688256
    cmp x5, x10
    b.ne .Lfail
    ; UXTL 别名 = USHLL #0
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #2
    ins v1.b[8], w2
    mov w2, #3
    ins v1.b[9], w2
    mov w2, #4
    ins v1.b[10], w2
    mov w2, #5
    ins v1.b[11], w2
    mov w2, #6
    ins v1.b[12], w2
    mov w2, #7
    ins v1.b[13], w2
    mov w2, #8
    ins v1.b[14], w2
    mov w2, #9
    ins v1.b[15], w2
    movi v0.16b, #0
    uxtl v0.8h, v1.8b
    umov w5, v0.h[0]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #240
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #85
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #71776668825354241
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #23926403813605376
    cmp x5, x10
    b.ne .Lfail
    ; SXTL2 别名 (源高 64 位)
    movi v1.16b, #0
    mov w2, #1
    ins v1.h[0], w2
    mov w2, #32767
    ins v1.h[1], w2
    mov w2, #32768
    ins v1.h[2], w2
    mov w2, #65535
    ins v1.h[3], w2
    mov w2, #43690
    ins v1.h[4], w2
    mov w2, #48059
    ins v1.h[5], w2
    mov w2, #32768
    ins v1.h[6], w2
    mov w2, #1
    ins v1.h[7], w2
    movi v0.16b, #0
    sxtl2 v0.4s, v1.8h
    umov w5, v0.s[0]
    mov w10, #4294945450
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294949819
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #4294934528
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446669014861064874
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #8589901824
    cmp x5, x10
    b.ne .Lfail
    ; UXTL 2D<-2S 别名
    movi v1.16b, #0
    mov w2, #1
    ins v1.s[0], w2
    mov w2, #4294967295
    ins v1.s[1], w2
    mov w2, #2147483647
    ins v1.s[2], w2
    mov w2, #2147483648
    ins v1.s[3], w2
    movi v0.16b, #0
    uxtl v0.2d, v1.2s
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4294967295
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4294967295
    cmp x5, x10
    b.ne .Lfail
    ; SHLL 8H<-8B #8 (官方 by element size)
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #2
    ins v1.b[8], w2
    mov w2, #3
    ins v1.b[9], w2
    mov w2, #4
    ins v1.b[10], w2
    mov w2, #5
    ins v1.b[11], w2
    mov w2, #6
    ins v1.b[12], w2
    mov w2, #7
    ins v1.b[13], w2
    mov w2, #8
    ins v1.b[14], w2
    mov w2, #9
    ins v1.b[15], w2
    movi v0.16b, #0
    shll v0.8h, v1.8b, #8
    umov w5, v0.h[0]
    mov w10, #256
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #32512
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #32768
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65280
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #4096
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #61440
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #21760
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18374827219290685696
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6125159376282976256
    cmp x5, x10
    b.ne .Lfail
    ; SHLL 4S<-4H #16
    movi v1.16b, #0
    mov w2, #1
    ins v1.h[0], w2
    mov w2, #32767
    ins v1.h[1], w2
    mov w2, #32768
    ins v1.h[2], w2
    mov w2, #65535
    ins v1.h[3], w2
    mov w2, #4369
    ins v1.h[4], w2
    mov w2, #8738
    ins v1.h[5], w2
    mov w2, #13107
    ins v1.h[6], w2
    mov w2, #17476
    ins v1.h[7], w2
    movi v0.16b, #0
    shll v0.4s, v1.4h, #16
    umov w5, v0.s[0]
    mov w10, #65536
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2147418112
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #2147483648
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #4294901760
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #9223090561878130688
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446462600880324608
    cmp x5, x10
    b.ne .Lfail
    ; SHLL 2D<-2S #32
    movi v1.16b, #0
    mov w2, #1
    ins v1.s[0], w2
    mov w2, #4294967295
    ins v1.s[1], w2
    mov w2, #2147483647
    ins v1.s[2], w2
    mov w2, #2147483648
    ins v1.s[3], w2
    movi v0.16b, #0
    shll v0.2d, v1.2s, #32
    umov x5, v0.d[0]
    mov x10, #4294967296
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744069414584320
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4294967296
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744069414584320
    cmp x5, x10
    b.ne .Lfail
    ; SHLL2 8H<-16B #8
    movi v1.16b, #0
    mov w2, #1
    ins v1.b[0], w2
    mov w2, #127
    ins v1.b[1], w2
    mov w2, #128
    ins v1.b[2], w2
    mov w2, #255
    ins v1.b[3], w2
    mov w2, #0
    ins v1.b[4], w2
    mov w2, #16
    ins v1.b[5], w2
    mov w2, #240
    ins v1.b[6], w2
    mov w2, #85
    ins v1.b[7], w2
    mov w2, #254
    ins v1.b[8], w2
    mov w2, #253
    ins v1.b[9], w2
    mov w2, #128
    ins v1.b[10], w2
    mov w2, #127
    ins v1.b[11], w2
    mov w2, #0
    ins v1.b[12], w2
    mov w2, #17
    ins v1.b[13], w2
    mov w2, #34
    ins v1.b[14], w2
    mov w2, #51
    ins v1.b[15], w2
    movi v0.16b, #0
    shll2 v0.8h, v1.16b, #8
    umov w5, v0.h[0]
    mov w10, #65024
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #64768
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[2]
    mov w10, #32768
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #32512
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[5]
    mov w10, #4352
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[6]
    mov w10, #8704
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #13056
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #9151455184549903872
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3674974679614881792
    cmp x5, x10
    b.ne .Lfail
    ; SHLL2 2D<-4S #32
    movi v1.16b, #0
    mov w2, #1
    ins v1.s[0], w2
    mov w2, #4294967295
    ins v1.s[1], w2
    mov w2, #2147483648
    ins v1.s[2], w2
    mov w2, #3
    ins v1.s[3], w2
    movi v0.16b, #0
    shll2 v0.2d, v1.4s, #32
    umov x5, v0.d[0]
    mov x10, #9223372036854775808
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12884901888
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #9223372036854775808
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12884901888
    cmp x5, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #8
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #9
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
