; arm64_int_ops.s — A64 整数位域 / 加宽乘 / 位计数 / CRC32 端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_int_ops.s
;
; 由 tools/gen_int_ops_asm.py 生成: 期望值来自 Python 独立整数/CRC 模型
; (CRC 用 zlib 标准向量 CRC-32("123456789")=0xCBF43926 校准), 再由本项目
; 解释器与 QEMU 6.2 双向实跑核对。位图与 clang 14 官方编码见 upstream/A64-INT-OPS.md。
; 任一断言失败打印 intops=FAIL 并 exit(1); 全过打印 intops=OK。

.str ok_s   "intops=OK\n"
.str fail_s "intops=FAIL\n"

_start:

    ; ubfx x0, x1, #4, #8  -> 0xEF
    movz x1, #0xdef0
    movk x1, #0x9abc, lsl #16
    movk x1, #0x5678, lsl #32
    movk x1, #0x1234, lsl #48
    ubfx x0, x1, #4, #8
    add x5, x0, #0
    movz x10, #0xef
    cmp x5, x10
    b.ne .Lfail

    ; ubfiz w0, w1, #4, #8  -> 0xFF0
    movz w1, #0xff
    ubfiz w0, w1, #4, #8
    add w5, w0, #0
    movz w10, #0xff0
    cmp w5, w10
    b.ne .Lfail

    ; sbfx x0, x1, #60, #4  -> 0xFFFFFFFFFFFFFFFF
    movz x1, #0
    movk x1, #0xf000, lsl #48
    sbfx x0, x1, #60, #4
    add x5, x0, #0
    movz x10, #0xffff
    movk x10, #0xffff, lsl #16
    movk x10, #0xffff, lsl #32
    movk x10, #0xffff, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; sbfiz w0, w1, #2, #6  -> 0xFFFFFFFC
    movz w1, #0x3f
    sbfiz w0, w1, #2, #6
    add w5, w0, #0
    movz w10, #0xfffc
    movk w10, #0xffff, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; bfi x0, x1, #4, #8  -> 0x1AB4
    movz x0, #0x1234
    movz x1, #0xab
    bfi x0, x1, #4, #8
    add x5, x0, #0
    movz x10, #0x1ab4
    cmp x5, x10
    b.ne .Lfail

    ; bfxil w0, w1, #8, #12  -> 0xF4AB
    movz w0, #0xffff
    movz w1, #0xabcd
    movk w1, #0x1234, lsl #16
    bfxil w0, w1, #8, #12
    add w5, w0, #0
    movz w10, #0xf4ab
    cmp w5, w10
    b.ne .Lfail

    ; bfc x0, #4, #8  -> 0xF00F
    movz x0, #0xffff
    bfc x0, #4, #8
    add x5, x0, #0
    movz x10, #0xf00f
    cmp x5, x10
    b.ne .Lfail

    ; uxtb w0, w1  -> 0xAB
    movz w1, #0xab
    movk w1, #0x12, lsl #16
    uxtb w0, w1
    add w5, w0, #0
    movz w10, #0xab
    cmp w5, w10
    b.ne .Lfail

    ; uxth w0, w1  -> 0xABCD
    movz w1, #0xabcd
    movk w1, #0x1234, lsl #16
    uxth w0, w1
    add w5, w0, #0
    movz w10, #0xabcd
    cmp w5, w10
    b.ne .Lfail

    ; sxtb x0, w1  -> 0xFFFFFFFFFFFFFF80
    movz w1, #0x80
    sxtb x0, w1
    add x5, x0, #0
    movz x10, #0xff80
    movk x10, #0xffff, lsl #16
    movk x10, #0xffff, lsl #32
    movk x10, #0xffff, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; sxth x0, w1  -> 0xFFFFFFFFFFFF8000
    movz w1, #0x8000
    sxth x0, w1
    add x5, x0, #0
    movz x10, #0x8000
    movk x10, #0xffff, lsl #16
    movk x10, #0xffff, lsl #32
    movk x10, #0xffff, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; sxtw x0, w1  -> 0xFFFFFFFF80000000
    movz w1, #0x0
    movk w1, #0x8000, lsl #16
    sxtw x0, w1
    add x5, x0, #0
    movz x10, #0x0
    movk x10, #0x8000, lsl #16
    movk x10, #0xffff, lsl #32
    movk x10, #0xffff, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; extr x0, x1, x2, #8  -> 0x34000000000000AB
    movz x1, #0x1234
    movz x2, #0xabcd
    extr x0, x1, x2, #8
    add x5, x0, #0
    movz x10, #0xab
    movk x10, #0x3400, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; smaddl x0, w1, w2, x3  -> 0x5
    movz w1, #0x2
    movz w2, #0xffff
    movk w2, #0xffff, lsl #16
    movz x3, #7
    smaddl x0, w1, w2, x3
    add x5, x0, #0
    movz x10, #0x5
    cmp x5, x10
    b.ne .Lfail

    ; smsubl x0, w1, w2, x3  -> 0x6A
    movz w1, #3
    movz w2, #0xfffe
    movk w2, #0xffff, lsl #16
    movz x3, #100
    smsubl x0, w1, w2, x3
    add x5, x0, #0
    movz x10, #0x6a
    cmp x5, x10
    b.ne .Lfail

    ; umaddl x0, w1, w2, x3  -> 0xFFFFFFFE00000002
    movz w1, #0xffff
    movk w1, #0xffff, lsl #16
    movz w2, #0xffff
    movk w2, #0xffff, lsl #16
    movz x3, #1
    umaddl x0, w1, w2, x3
    add x5, x0, #0
    movz x10, #0x2
    movk x10, #0xfffe, lsl #32
    movk x10, #0xffff, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; umsubl x0, w1, w2, x3  -> 0x320
    movz w1, #10
    movz w2, #20
    movz x3, #1000
    umsubl x0, w1, w2, x3
    add x5, x0, #0
    movz x10, #0x320
    cmp x5, x10
    b.ne .Lfail

    ; smull x0, w1, w2  -> 0xFFFFFFFFFFFFFFFA
    movz w1, #0xfffe
    movk w1, #0xffff, lsl #16
    movz w2, #3
    smull x0, w1, w2
    add x5, x0, #0
    movz x10, #0xfffa
    movk x10, #0xffff, lsl #16
    movk x10, #0xffff, lsl #32
    movk x10, #0xffff, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; umull x0, w1, w2  -> 0x1FFFFFFFE
    movz w1, #0xffff
    movk w1, #0xffff, lsl #16
    movz w2, #2
    umull x0, w1, w2
    add x5, x0, #0
    movz x10, #0xfffe
    movk x10, #0xffff, lsl #16
    movk x10, #0x1, lsl #32
    cmp x5, x10
    b.ne .Lfail

    ; smulh x0, x1, x2  -> 0xFFFFFFFFFFFFFFFF
    movz x1, #0
    movk x1, #0x8000, lsl #48
    movz x2, #2
    smulh x0, x1, x2
    add x5, x0, #0
    movz x10, #0xffff
    movk x10, #0xffff, lsl #16
    movk x10, #0xffff, lsl #32
    movk x10, #0xffff, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; umulh x0, x1, x2  -> 0x1
    movz x1, #0
    movk x1, #0x8000, lsl #48
    movz x2, #2
    umulh x0, x1, x2
    add x5, x0, #0
    movz x10, #0x1
    cmp x5, x10
    b.ne .Lfail

    ; mneg w0, w1, w2  -> 0xFFFFFFD6
    movz w1, #7
    movz w2, #6
    mneg w0, w1, w2
    add w5, w0, #0
    movz w10, #0xffd6
    movk w10, #0xffff, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; lslv w0, w1, w2  -> 0x12340
    movz w1, #0x1234
    movz w2, #4
    lslv w0, w1, w2
    add w5, w0, #0
    movz w10, #0x2340
    movk w10, #0x1, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; lsrv x0, x1, x2  -> 0xABCD12
    movz x1, #0x1234
    movk x1, #0xabcd, lsl #16
    movz x2, #8
    lsrv x0, x1, x2
    add x5, x0, #0
    movz x10, #0xcd12
    movk x10, #0xab, lsl #16
    cmp x5, x10
    b.ne .Lfail

    ; asrv w0, w1, w2  -> 0xF8000000
    movz w1, #0x0
    movk w1, #0x8000, lsl #16
    movz w2, #4
    asrv w0, w1, w2
    add w5, w0, #0
    movz w10, #0x0
    movk w10, #0xf800, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; rorv x0, x1, x2  -> 0x4000000000000123
    movz x1, #0x1234
    movz x2, #4
    rorv x0, x1, x2
    add x5, x0, #0
    movz x10, #0x123
    movk x10, #0x4000, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; clz x0, x1  -> 0x3F
    movz x1, #1
    clz x0, x1
    add x5, x0, #0
    movz x10, #0x3f
    cmp x5, x10
    b.ne .Lfail

    ; cls w0, w1  -> 0x13
    movz w1, #0x0fff
    movk w1, #0x0000, lsl #16
    cls w0, w1
    add w5, w0, #0
    movz w10, #0x13
    cmp w5, w10
    b.ne .Lfail

    ; rbit w0, w1  -> 0x80000000
    movz w1, #1
    rbit w0, w1
    add w5, w0, #0
    movz w10, #0x0
    movk w10, #0x8000, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; rev x0, x1  -> 0x3412CDAB00000000
    movz x1, #0x1234
    movk x1, #0xabcd, lsl #16
    rev x0, x1
    add x5, x0, #0
    movz x10, #0x0
    movk x10, #0xcdab, lsl #32
    movk x10, #0x3412, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; rev16 w0, w1  -> 0xCDAB3412
    movz w1, #0x1234
    movk w1, #0xabcd, lsl #16
    rev16 w0, w1
    add w5, w0, #0
    movz w10, #0x3412
    movk w10, #0xcdab, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; rev32 x0, x1  -> 0x7856BC9A3412CDAB
    movz x1, #0x1234
    movk x1, #0xabcd, lsl #16
    movk x1, #0x5678, lsl #32
    movk x1, #0x9abc, lsl #48
    rev32 x0, x1
    add x5, x0, #0
    movz x10, #0xcdab
    movk x10, #0x3412, lsl #16
    movk x10, #0xbc9a, lsl #32
    movk x10, #0x7856, lsl #48
    cmp x5, x10
    b.ne .Lfail

    ; crc32b w0, w1, w2  -> 0x7C231048
    movz w1, #0xffff
    movk w1, #0xffff, lsl #16
    movz w2, #0x31
    crc32b w0, w1, w2
    add w5, w0, #0
    movz w10, #0x1048
    movk w10, #0x7c23, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; crc32w w0, w1, w2  -> 0x641C1F5C
    movz w1, #0xffff
    movk w1, #0xffff, lsl #16
    movz w2, #0x3231
    movk w2, #0x3433, lsl #16
    crc32w w0, w1, w2
    add w5, w0, #0
    movz w10, #0x1f5c
    movk w10, #0x641c, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; crc32cb w0, w1, w2  -> 0x6F0A661C
    movz w1, #0xffff
    movk w1, #0xffff, lsl #16
    movz w2, #0x31
    crc32cb w0, w1, w2
    add w5, w0, #0
    movz w10, #0x661c
    movk w10, #0x6f0a, lsl #16
    cmp w5, w10
    b.ne .Lfail

    ; crc32cx w0, w1, x2  -> 0x9F787F65
    movz w1, #0xffff
    movk w1, #0xffff, lsl #16
    movz x2, #0x3231
    movk x2, #0x3433, lsl #16
    movk x2, #0x3635, lsl #32
    movk x2, #0x3837, lsl #48
    crc32cx w0, w1, x2
    add w5, w0, #0
    movz w10, #0x7f65
    movk w10, #0x9f78, lsl #16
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
    mov x2, #11
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

