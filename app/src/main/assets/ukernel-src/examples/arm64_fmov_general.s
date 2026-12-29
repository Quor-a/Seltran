; arm64_fmov_general.s — FMOV (general) 10 种官方形式端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fmov_general.s
;
; 编码按 Arm DDI 0602 "FMOV (general)" 的 opcode<2:1>:rmode 分派、
; 官方 Syntax 的 10 种形式、LLVM MC basic-a64-instructions.s 的 7 个原文锚点、
; ISA Database fmov_2 基值 (upstream/A64-SIMD-FP.md)。
; 统一位图 (w & 0x7F20FC00)==0x1E200000。
; 验证 FMOV 是「按位搬、不做数值转换」: 与 FCVTZS 的结果对比、
; ZeroExtend(H->W/X)、V 标量写清零、Vpart[d,1,64] 只改高 64 位、XZR 搬运。
; 任一断言失败打印 fmovgen=FAIL 并 exit(1); 全过打印 fmovgen=OK。

.str ok_s   "fmovgen=OK\n"
.str fail_s "fmovgen=FAIL\n"

_start:
    ; 0x3F800000 = 1.0f (IEEE754 位模式)
    mov w1, #1065353216
    ; W -> S (opcode=7, rmode=00)
    fmov s0, w1
    ; S -> W (opcode=6) 按位回读
    fmov w5, s0
    ; FMOV 按位搬回 0x3F800000, 而非数值 1
    mov w10, #1065353216
    cmp w5, w10
    b.ne .Lfail
    fcvtzs w5, s0
    ; 对比: FCVTZS 做数值转换得 1
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    ; FMOV 写 S 标量时清 V 其余位 (s[1])
    mov w10, #0
    cmp w5, w10
    b.ne .Lfail
    umov x5, v0.d[1]
    ; FMOV 写 S 标量时清 V 高 64 位
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; 0x3C00 = 1.5 half
    mov w1, #15360
    ; W -> H: 取低 16 位
    fmov h2, w1
    ; H -> W: 官方 ZeroExtend(fltval, 32)
    fmov w5, h2
    ; H->W 零扩展得 0x3C00, 不是 1
    mov w10, #15360
    cmp w5, w10
    b.ne .Lfail
    ; H -> X: 官方 ZeroExtend(fltval, 64)
    fmov x5, h2
    ; H->X 同样零扩展
    mov x10, #15360
    cmp x5, x10
    b.ne .Lfail
    fcvtzs w5, h2
    ; 对比: FCVTZS 得 1
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; 0xBEEF
    mov x1, #48879
    ; X -> H: 截断低 16 位
    fmov h4, x1
    fmov w5, h4
    ; H<->X 截断/零扩展一致
    mov w10, #48879
    cmp w5, w10
    b.ne .Lfail
    ; 0x4000000000000000 = 2.0 double
    mov x19, #4611686018427387904
    ; X -> D (opcode=7, sf=1, ftype=01)
    fmov d3, x19
    ; D -> X (opcode=6) 按位回读
    fmov x5, d3
    ; D<->X 按位回读完整 64 位位模式
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    fcvtzs x5, d3
    ; 对比: FCVTZS 得 2
    mov x10, #2
    cmp x5, x10
    b.ne .Lfail
    ; X -> V.D[1]: 只写 V3 高 64 位
    fmov v3.d[1], x19
    ; V.D[1] -> X: 回读高 64 位
    fmov x5, v3.d[1]
    ; D[1] 往返一致
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    umov x5, v3.d[0]
    ; part=1 写不改 V3 低 64 位 (原 d3)
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    ; 0xDEADBEEF
    mov x15, #3735928559
    fmov v3.d[1], x15
    fmov x5, v3.d[1]
    ; D[1] 写入新值后回读
    mov x10, #3735928559
    cmp x5, x10
    b.ne .Lfail
    umov x5, v3.d[0]
    ; 低位仍保持
    mov x10, #4611686018427387904
    cmp x5, x10
    b.ne .Lfail
    ; XZR -> V.D[1]: 高 64 位清零
    fmov v3.d[1], xzr
    fmov x5, v3.d[1]
    ; XZR 搬运清零高 64 位
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    fmov d1, x15
    fmov x20, d1
    ; LLVM MC 锚点形式 fmov d1,x15 / fmov x20,d1 往返
    mov x10, #3735928559
    cmp x20, x10
    b.ne .Lfail
    fmov s9, w3
    fmov w3, s9
    ; LLVM MC 锚点形式 fmov s9,w3 / fmov w3,s9 往返 (w3=0)
    mov w10, #0
    cmp w3, w10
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
