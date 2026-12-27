; arm64_simd_fp.s — Advanced SIMD / 标量浮点教学子集端到端验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_simd_fp.s
;
; 编码按 LLVM MC 官方位图 (upstream/A64-SIMD-FP.md), 解释器用宿主 float/double
; 与 C99 运算做教学近似; 通过 ins/umov 在 GPR 与 V 寄存器之间搬运位模式。
; 任一断言失败打印 simdfp=FAIL 并 exit(1); 全过打印 simdfp=OK。

.str ok_s   "simdfp=OK\n"
.str fail_s "simdfp=FAIL\n"

_start:
    ; ---- 1) 向量整数 ADD/SUB (2D) ----
    mov x1, #1
    mov x2, #2
    mov x3, #10
    mov x4, #20
    ins v10.d[0], x1
    ins v10.d[1], x2
    ins v11.d[0], x3
    ins v11.d[1], x4
    add v12.2d, v10.2d, v11.2d
    umov x5, v12.d[0]
    cmp x5, #11
    b.ne .Lfail
    umov x5, v12.d[1]
    cmp x5, #22
    b.ne .Lfail
    sub v12.2d, v11.2d, v10.2d
    umov x5, v12.d[0]
    cmp x5, #9
    b.ne .Lfail

    ; ---- 2) 向量整数 ADD (16B, 逐 lane 回绕) ----
    mov w1, #250
    mov w2, #10
    ins v10.b[0], w1
    ins v11.b[0], w2
    add v12.16b, v10.16b, v11.16b
    umov w5, v12.b[0]
    cmp w5, #4
    b.ne .Lfail

    ; ---- 3) 向量浮点 FADD/FSUB (4S, IEEE754 位模式) ----
    ; 1.0f=0x3f800000, 2.0f=0x40000000, 3.0f=0x40400000, -1.0f=0xbf800000
    mov w1, #0x3f800000                ; 1.0f
    mov w2, #0x40000000                ; 2.0f
    mov w3, #0x40400000                ; 3.0f
    ins v1.s[0], w1
    ins v2.s[0], w2
    fadd v0.4s, v1.4s, v2.4s
    umov w5, v0.s[0]
    cmp w5, w3
    b.ne .Lfail
    fsub v0.4s, v2.4s, v1.4s          ; 2.0 - 1.0 = 1.0
    umov w5, v0.s[0]
    cmp w5, w1
    b.ne .Lfail

    ; ---- 4) 标量浮点 2-source / 1-source / 转换 ----
    mov w1, #3
    mov w2, #4
    scvtf s0, w1                       ; 3.0
    scvtf s2, w2                       ; 4.0
    fadd s3, s0, s2                    ; 7.0
    fcvtzs w4, s3
    cmp w4, #7
    b.ne .Lfail
    fmul s3, s0, s2                    ; 12.0
    fcvtzs w4, s3
    cmp w4, #12
    b.ne .Lfail
    fdiv s3, s3, s2                    ; 3.0
    fcvtzs w4, s3
    cmp w4, #3
    b.ne .Lfail
    fneg s4, s0                        ; -3.0
    fabs s5, s4                        ; 3.0
    fcvtzs w4, s5
    cmp w4, #3
    b.ne .Lfail
    fmov s6, s0                        ; 位搬运
    fcvtzs w4, s6
    cmp w4, #3
    b.ne .Lfail
    fmax s7, s0, s2                    ; 4.0
    fcvtzs w4, s7
    cmp w4, #4
    b.ne .Lfail

    ; ---- 5) 双精度标量 / 64 位转换 ----
    mov x1, #1000000
    scvtf d0, x1                       ; 1e6 (double)
    mov x2, #3
    scvtf d2, x2                       ; 3.0
    fdiv d3, d0, d2                    ; 333333.333...
    fcvtzs x4, d3
    mov x5, #333333
    cmp x4, x5
    b.ne .Lfail

    ; ---- 6) copy 的零扩展 / 符号扩展 ----
    mov w1, #0xff
    ins v5.b[0], w1
    umov w6, v5.b[0]                   ; 255
    cmp w6, #255
    b.ne .Lfail
    smov w7, v5.b[0]                   ; -1 -> 0xffffffff
    mov w8, #0xffff
    movk w8, #0xffff, lsl #16
    cmp w7, w8
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #10
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #12
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
