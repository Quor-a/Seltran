; arm64_ldst_fma.s — AdvSIMD LD1/ST1 多结构 / FP 3-source FMA 端到端验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_ldst_fma.s
;
; 编码按 LLVM MC / Arm DDI 0487 / QEMU a64.decode 官方位图
; (upstream/A64-SIMD-FP.md)；FPMulAdd 与 FMAXNM 是教学近似, 用可精确表示的值。
; 任一断言失败打印 ldstfma=FAIL 并 exit(1); 全过打印 ldstfma=OK。

.str ok_s   "ldstfma=OK\n"
.str fail_s "ldstfma=FAIL\n"

_start:
    adr x20, arr_a
    adr x21, outbuf
    adr x22, vec_a
    adr x23, vec_b
    adr x24, vec_out

    ; ---- 1) LD1/ST1 16B 往返 ----
    ld1 {v0.16b}, [x20]
    umov w5, v0.b[0]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v0.b[15]
    cmp w5, #22
    b.ne .Lfail
    st1 {v0.16b}, [x21]
    ldrb w5, [x21]
    cmp w5, #7
    b.ne .Lfail
    ldrb w5, [x21, #15]
    cmp w5, #22
    b.ne .Lfail
    ; ---- 2) 4S 向量 ADD 后 ST1 存回内存 ----
    ld1 {v2.4s}, [x22]
    ld1 {v3.4s}, [x23]
    add v4.4s, v2.4s, v3.4s
    st1 {v4.4s}, [x24]
    ldrb w5, [x24]
    cmp w5, #11
    b.ne .Lfail
    ldrb w5, [x24, #12]
    cmp w5, #44
    b.ne .Lfail
    ; ---- 3) 双寄存器 + 立即数后索引: x20 应前进 16 ----
    ld1 {v5.8b, v6.8b}, [x20], #16
    adr x25, arr_b
    cmp x20, x25
    b.ne .Lfail
    umov w5, v6.b[7]
    cmp w5, #22
    b.ne .Lfail
    st1 {v5.8b, v6.8b}, [x21], #16
    adr x25, vec_a
    cmp x21, x25
    b.ne .Lfail
    ldrb w5, [x21]
    cmp w5, #1
    b.ne .Lfail
    ; ---- 4) FP 3-source FMA (S) ----
    fmov s0, #2.0
    fmov s1, #3.0
    fmov s2, #10.0
    fmadd s3, s0, s1, s2          ; 2*3+10 = 16
    fcvtzs w5, s3
    cmp w5, #16
    b.ne .Lfail
    fmsub s3, s0, s1, s2          ; 10-6 = 4
    fcvtzs w5, s3
    cmp w5, #4
    b.ne .Lfail
    fnmadd s3, s0, s1, s2         ; -(10+6) = -16
    fabs s4, s3
    fcvtzs w5, s4
    cmp w5, #16
    b.ne .Lfail
    fnmsub s3, s0, s1, s2         ; -(10-6) = -4
    fabs s4, s3
    fcvtzs w5, s4
    cmp w5, #4
    b.ne .Lfail
    ; ---- 5) FP 3-source FMA (D) ----
    fmov d5, #2.0
    fmov d6, #3.0
    fmov d7, #10.0
    fmadd d8, d5, d6, d7          ; 16.0
    fcvtzs x5, d8
    cmp x5, #16
    b.ne .Lfail
    fnmsub d8, d5, d6, d7         ; -4.0
    fabs d9, d8
    fcvtzs x5, d9
    cmp x5, #4
    b.ne .Lfail
    ; ---- 6) FP 2-source 补 opcode ----
    fnmul s3, s0, s1               ; -6.0
    fabs s4, s3
    fcvtzs w5, s4
    cmp w5, #6
    b.ne .Lfail
    fmaxnm s3, s0, s1              ; 3.0
    fcvtzs w5, s3
    cmp w5, #3
    b.ne .Lfail
    fminnm s3, s0, s1              ; 2.0
    fcvtzs w5, s3
    cmp w5, #2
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

; ---- 数据区 (平坦镜像, adr 取标签地址) ----
.byte arr_a 7,3,1,6,7,1,7,6,5,3,1,3,3,0,6,22
.byte arr_b 99,0,0,0
.byte outbuf 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
.word vec_a 1,2,3,4
.word vec_b 10,20,30,40
.word vec_out 0,0,0,0
