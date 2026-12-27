; arm64_shift_imm.s — AdvSIMD shift by immediate 14 助记符端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_shift_imm.s
;
; 编码按 Arm DDI 0602 "Advanced SIMD shift by immediate"/"SHL"/"SSHR"、
; LLVM MC neon-simd-shift.s 的 90 个原文锚点、ISA Database shl/usra 基值
; 与 OpenJDK 8194256 的 immh:immb 偏移规则 (upstream/A64-SIMD-FP.md)。
; 统一位图 (w & 0x9F800400)==0x0F000400。
; 用 LD1 装载整数位模式数组, 逐条用 UMOV 断言 lane 结果:
;   SSHR/USHR (算术/逻辑右移)、SSRA/USRA (累加)、SRSHR/URSHR/SRSRA/URSRA (舍入)、
;   SRI/SLI (插入)、SHL、SQSHL/UQSHL/SQSHLU (饱和); 含 shift 边界与 Q=0 清高 64 位。
; 任一断言失败打印 shiftimm=FAIL 并 exit(1); 全过打印 shiftimm=OK。

.str ok_s   "shiftimm=OK\n"
.str fail_s "shiftimm=FAIL\n"

_start:
    adr x20, a1
    adr x21, a2
    ld1 {v1.8b}, [x20]
    ld1 {v2.8b}, [x21]
    ; SSHR 算术右移: -128>>3 = -16 (0xF0)
    ld1 {v0.8b}, [x21]
    sshr v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #240
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; USHR 逻辑右移: 0x80>>3 = 0x10
    ld1 {v0.8b}, [x21]
    ushr v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; SSRA 读 Vd 初值再累加算术右移结果
    ld1 {v0.8b}, [x21]
    ssra v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #208
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #39
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #170
    cmp w5, w10
    b.ne .Lfail
    ; USRA 读 Vd 初值再累加逻辑右移结果
    ld1 {v0.8b}, [x21]
    usra v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #240
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #39
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #170
    cmp w5, w10
    b.ne .Lfail
    ; SRSHR 舍入: (6+4)>>3 = 1, 与 SSHR 的 0 区分
    ld1 {v0.8b}, [x21]
    srshr v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #240
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; URSHR 舍入: (6+4)>>3 = 1
    ld1 {v0.8b}, [x21]
    urshr v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; SRSRA 舍入累加
    ld1 {v0.8b}, [x21]
    srsra v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #208
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #39
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #171
    cmp w5, w10
    b.ne .Lfail
    ; URSRA 舍入累加
    ld1 {v0.8b}, [x21]
    ursra v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #240
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #39
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #171
    cmp w5, w10
    b.ne .Lfail
    ; SRI 保留 Vd 高 3 位, 插入 Vn>>3
    ld1 {v0.8b}, [x21]
    sri v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #240
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #160
    cmp w5, w10
    b.ne .Lfail
    ; SHL 左移截断 8 位
    ld1 {v0.8b}, [x21]
    shl v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #48
    cmp w5, w10
    b.ne .Lfail
    ; SLI 保留 Vd 低 3 位, 插入 Vn<<3
    ld1 {v0.8b}, [x21]
    sli v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #7
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #50
    cmp w5, w10
    b.ne .Lfail
    ; SQSHL 有符号饱和: 64<<3=512 -> 127
    ld1 {v0.8b}, [x21]
    sqshl v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #48
    cmp w5, w10
    b.ne .Lfail
    ; UQSHL 无符号饱和: 64<<3=512 -> 255
    ld1 {v0.8b}, [x21]
    uqshl v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #48
    cmp w5, w10
    b.ne .Lfail
    ; SQSHLU 有符号源饱和到无符号: -128 -> 0, 64<<3 -> 255
    ld1 {v0.8b}, [x21]
    sqshlu v0.8b, v1.8b, #3
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #48
    cmp w5, w10
    b.ne .Lfail
    ; SSHR shift=8 (元素宽度上限): -128>>8 = -1 (0xFF)
    ld1 {v0.8b}, [x21]
    sshr v0.8b, v1.8b, #8
    umov w5, v0.b[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; SHL shift=0: 原值不变
    ld1 {v0.8b}, [x21]
    shl v0.8b, v1.8b, #0
    umov w5, v0.b[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #64
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    ; SLI shift=0: 结果等于 Vn (Vd 低位保留 0 位)
    ld1 {v0.8b}, [x21]
    sli v0.8b, v1.8b, #0
    umov w5, v0.b[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #64
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    ; SQSHL shift=7 饱和边界
    ld1 {v0.8b}, [x21]
    sqshl v0.8b, v1.8b, #7
    umov w5, v0.b[0]
    mov w10, #128
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[2]
    mov w10, #127
    cmp w5, w10
    b.ne .Lfail
    ; Q=0 的 8B 写清零 V[Rd] 高 64 位
    ld1 {v0.8b}, [x21]
    sshr v0.8b, v1.8b, #3
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; 16B (Q=1) 与 4H/8H/2S/4S/2D 排列
    ld1 {v1.16b}, [x20]
    ld1 {v3.16b}, [x21]
    ; USHR 16B (Q=1) 高 lane 生效
    ld1 {v0.16b}, [x21]
    ushr v0.16b, v1.16b, #3
    umov w5, v0.b[0]
    mov w10, #16
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #8
    cmp w5, w10
    b.ne .Lfail
    ; SHL 16B (Q=1)
    ld1 {v0.16b}, [x21]
    shl v0.16b, v1.16b, #3
    umov w5, v0.b[0]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[1]
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    ; SSHR 8H (Q=1): 符号扩展的 16 位算术右移
    ld1 {v0.16b}, [x21]
    sshr v0.8h, v1.8h, #3
    umov w5, v0.h[0]
    mov w10, #2064
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #512
    cmp w5, w10
    b.ne .Lfail
    ; USHR 8H 逻辑右移
    ld1 {v0.16b}, [x21]
    ushr v0.8h, v1.8h, #3
    umov w5, v0.h[0]
    mov w10, #2064
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[1]
    mov w10, #512
    cmp w5, w10
    b.ne .Lfail
    ; SHL 4S 32 位 lane 截断
    ld1 {v0.16b}, [x21]
    shl v0.4s, v1.4s, #3
    umov w5, v0.s[0]
    mov w10, #2150761472
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #135274560
    cmp w5, w10
    b.ne .Lfail
    ; SQSHL 4S 饱和到 32 位有符号范围
    ld1 {v0.16b}, [x21]
    sqshl v0.4s, v1.4s, #3
    umov w5, v0.s[0]
    mov w10, #2147483647
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #135274560
    cmp w5, w10
    b.ne .Lfail
    ; USHR 2D 64 位 lane
    ld1 {v0.16b}, [x21]
    ushr v0.2d, v1.2d, #3
    umov x5, v0.d[0]
    mov x10, #9078122083305488
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2296869898757161980
    cmp x5, x10
    b.ne .Lfail
    ; SHL 2D 64 位 lane
    ld1 {v0.16b}, [x21]
    shl v0.2d, v1.2d, #3
    umov x5, v0.d[0]
    mov x10, #580999813331551232
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #17872465004491505408
    cmp x5, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #12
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

; ---- 数据区 (小端整数数组) ----
.byte a1 128, 64, 6, 16, 8, 4, 2, 1, 224, 31, 170, 85, 7, 248, 0, 255
.byte a2 224, 31, 170, 85, 7, 248, 0, 255, 128, 64, 6, 16, 8, 4, 2, 1
