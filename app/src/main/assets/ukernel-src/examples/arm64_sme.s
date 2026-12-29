; arm64_sme.s — FEAT_SME ZA 子集 (默认 SVL=128, UK_SME_SVL 可变) 端到端验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_sme.s
;
; 编码由 NDK clang 14 -march=armv9-a+sme 汇编器做独立 oracle 对拍
; (tools/a64_sme_diff.py: 4190 条 0 分歧), 官方位图与 ZA 存储映射见
; Arm DDI 0487 B1.4.10/11、DDI 0602 各指令页 (upstream/A64-SME.md)。
; Z[n] 复用 V[n], Pg 复用 SVE 谓词, ZA = 16 行 x 16 字节。
; 任一断言失败打印 sme=FAIL 并 exit(1); 全过打印 sme=OK。

.str ok_s   "sme=OK\n"
.str fail_s "sme=FAIL\n"

_start:
    adr x0, data
    adr x20, out
    movz x12, #0                     ; W12 = 0, 所有 slice 用 imm 给索引
    ptrue p0.b                       ; 16 个 B lane 全活跃
    ptrue p1.s                       ; 4 个 S lane 全活跃 (0x1111)
    ld1b {z0.b}, p0/z, [x0]         ; z0.b = [1..16]

    ; ---- PSTATE.SM/ZA 使能 + ZA 全清零 ----
    smstart sm
    smstart za
    zero {za}

    ; ---- MOVA 水平切片: Z -> ZA 行 0, 再读回 ----
    mova za0h.b[w12, #0], p0/m, z0.b
    mova z5.b, p0/m, za0h.b[w12, #0]
    umov w5, v5.b[0]
    movz x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov w5, v5.b[15]
    movz x10, #16
    cmp x5, x10
    b.ne .Lfail

    ; ---- MOVA 垂直切片: Z -> ZA 列 3, 再读回 ----
    mova za0v.b[w12, #3], p0/m, z0.b
    mova z6.b, p0/m, za0v.b[w12, #3]
    umov w5, v6.b[0]
    movz x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov w5, v6.b[7]
    movz x10, #8
    cmp x5, x10
    b.ne .Lfail

    ; ---- ZERO {za0.s}: 只清 ZA0.S tile 的 4 行 (0,4,8,12) ----
    zero {za0.s}
    mova z7.b, p0/m, za0h.b[w12, #0]   ; 行 0 应全 0
    umov w5, v7.b[3]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    mova z7.b, p0/m, za0h.b[w12, #1]   ; 行 1 保留垂直切片写过的列 3
    umov w5, v7.b[3]
    movz x10, #2
    cmp x5, x10
    b.ne .Lfail

    ; ---- FMOPA (32-bit 外积): ZA0.S[r][c] += z1.s[r] * z2.s[c] ----
    ; fmov 向量立即数装真实 FP32 位模式 (1.0f / 2.0f), FPMulAdd 单次舍入
    fmov v1.4s, #1.0
    fmov v2.4s, #2.0
    fmopa za0.s, p1/m, p1/m, z1.s, z2.s   ; 每个 tile 元素 = 2.0f
    mova z8.s, p1/m, za0h.s[w12, #0]      ; tile 行 0 (r=0)
    umov w5, v8.s[0]
    mov x10, #1073741824                  ; 0x40000000 = 2.0f
    cmp x5, x10
    b.ne .Lfail
    umov w5, v8.s[3]
    mov x10, #1073741824
    cmp x5, x10
    b.ne .Lfail
    mova z8.s, p1/m, za0h.s[w12, #1]      ; tile 行 4 (r=1)
    umov w5, v8.s[0]
    mov x10, #1073741824
    cmp x5, x10
    b.ne .Lfail

    ; ---- SMOPA / UMOPA (4xint8 点积外积 -> int32) 到 ZA0.S tile ----
    ; ZA[0][0]=2*(1+4+9+16)=60, ZA[0][3]=2*(13+28+45+64)=300
    ld1b {z1.b}, p0/z, [x0]              ; 恢复整数 byte: [1..16]
    ld1b {z2.b}, p0/z, [x0]
    zero {za0.s}
    ptrue p1.b                       ; phase46: 整数 MOPA 谓词源元素粒度
    smopa za0.s, p1/m, p1/m, z1.b, z2.b
    umopa za0.s, p1/m, p1/m, z1.b, z2.b
    mova z9.s, p1/m, za0h.s[w12, #0]   ; tile 行 0 (r=0)
    umov w5, v9.s[0]
    movz x10, #60
    cmp x5, x10
    b.ne .Lfail
    umov w5, v9.s[3]
    mov x10, #300
    cmp x5, x10
    b.ne .Lfail

    ; ---- ZERO {za1.s}: 只清 ZA1.S tile 的 4 行 (1,5,9,13) ----
    zero {za1.s}
    st1b {za0h.b[w12, 1]}, p0, [x20]   ; 行 1 的垂直切片列 3 原为 2
    ld1b {z11.b}, p0/z, [x20]
    umov w5, v11.b[3]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail

    ; ---- LD1B/ST1B ZA 切片: 内存 <-> ZA 行 4, 再读回断言 ----
    ld1b {za0h.b[w12, 4]}, p0/z, [x0]
    st1b {za0h.b[w12, 4]}, p0, [x20]
    ld1b {z10.b}, p0/z, [x20]
    umov w5, v10.b[0]
    movz x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov w5, v10.b[15]
    movz x10, #16
    cmp x5, x10
    b.ne .Lfail

    smstop za
    smstop sm
    adr x1, ok_s
    movz x0, #1
    movz x2, #7
    movz x8, #64
    svc #0
    movz x8, #93
    movz x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    movz x0, #1
    movz x2, #9
    movz x8, #64
    svc #0
    movz x8, #93
    movz x0, #1
    svc #0

.byte data 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
.byte out  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
