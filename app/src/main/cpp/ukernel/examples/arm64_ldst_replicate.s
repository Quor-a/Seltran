; arm64_ldst_replicate.s — LD1R..LD4R 广播 (load and replicate) 端到端验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_ldst_replicate.s
;
; 编码按 LLVM MC neon-simd-ldst-one-elem.s / ISA Database / Arm DDI 0487/0602
; 官方位图 (upstream/A64-SIMD-FP.md)。语义: 读 selem 个连续元素,
; 每个元素 Replicate 到对应 V 寄存器的 datasize/esize 个 lane。
; 任一断言失败打印 replicate=FAIL 并 exit(1); 全过打印 replicate=OK。

.str ok_s   "replicate=OK\n"
.str fail_s "replicate=FAIL\n"

_start:
    adr x20, arr
    adr x22, words
    adr x23, quads

    ; ---- 1) LD1R 16B: 1 字节广播到 16 个 b lane ----
    ld1r {v0.16b}, [x20]
    umov w5, v0.b[0]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v0.b[7]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v0.b[15]
    cmp w5, #7
    b.ne .Lfail
    ; ---- 2) LD1R 4S: 1 个 word 广播到 4 个 s lane ----
    ld1r {v1.4s}, [x22]
    umov w5, v1.s[0]
    cmp w5, #11
    b.ne .Lfail
    umov w5, v1.s[3]
    cmp w5, #11
    b.ne .Lfail
    ; ---- 3) LD2R 16B: 2 字节分别广播到 v2/v3 ----
    ld2r {v2.16b, v3.16b}, [x20]
    umov w5, v2.b[0]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v2.b[15]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v3.b[0]
    cmp w5, #3
    b.ne .Lfail
    umov w5, v3.b[15]
    cmp w5, #3
    b.ne .Lfail
    ; ---- 4) LD3R 4S: 3 个 word 分别广播到 v4/v5/v6 ----
    ld3r {v4.4s, v5.4s, v6.4s}, [x22]
    umov w5, v4.s[3]
    cmp w5, #11
    b.ne .Lfail
    umov w5, v5.s[3]
    cmp w5, #22
    b.ne .Lfail
    umov w5, v6.s[0]
    cmp w5, #33
    b.ne .Lfail
    ; ---- 5) LD4R 2D: 4 个 doubleword 分别广播到 v7..v10 ----
    ld4r {v7.2d, v8.2d, v9.2d, v10.2d}, [x23]
    umov x5, v7.d[1]
    cmp x5, #11
    b.ne .Lfail
    umov x5, v8.d[0]
    cmp x5, #22
    b.ne .Lfail
    umov x5, v10.d[1]
    cmp x5, #44
    b.ne .Lfail
    ; ---- 6) Q=0 排列: 8 个 b lane 广播, V 高 64 位清零 ----
    ld1r {v11.8b}, [x20]
    umov w5, v11.b[7]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v11.b[8]
    cmp w5, #0
    b.ne .Lfail
    ; ---- 7) 立即数后索引 = selem*ebytes ----
    adr x20, arr
    add x24, x20, #1
    ld1r {v12.16b}, [x20], #1
    cmp x20, x24
    b.ne .Lfail
    umov w5, v12.b[15]
    cmp w5, #7
    b.ne .Lfail
    add x24, x20, #2
    ld2r {v13.16b, v14.16b}, [x20], #2
    cmp x20, x24
    b.ne .Lfail
    umov w5, v14.b[15]
    cmp w5, #1
    b.ne .Lfail
    ; ---- 8) 寄存器后索引 ----
    adr x20, arr
    mov x3, #3
    add x24, x20, #3
    ld3r {v15.8b, v16.8b, v17.8b}, [x20], x3
    cmp x20, x24
    b.ne .Lfail
    umov w5, v17.b[7]
    cmp w5, #1
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #13
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #15
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- 数据区 (平坦镜像, adr 取标签地址; 总长 4 对齐) ----
.byte arr 7,3,1,6
.word words 11,22,33,44
.quad quads 11,22,33,44
