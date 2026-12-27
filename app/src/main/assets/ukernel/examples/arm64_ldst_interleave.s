; arm64_ldst_interleave.s — LD2/3/4·ST2/3/4 交织结构 (structure) 端到端验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_ldst_interleave.s
;
; 编码按 LLVM MC neon-simd-ldst-multi-elem.s / Arm DDI 0487/0602 shared decode
; 官方位图 (upstream/A64-SIMD-FP.md)。交织语义: 内存按 e 外层、s 内层连续排列,
; 即每个 lane 依次写入 Rt..Rt+selem-1 的同一 lane。
; 任一断言失败打印 interleave=FAIL 并 exit(1); 全过打印 interleave=OK。

.str ok_s   "interleave=OK\n"
.str fail_s "interleave=FAIL\n"

_start:
    adr x20, arr2
    adr x21, out2
    adr x22, arr3
    adr x23, arr4
    adr x24, out4

    ; ---- 1) LD2 {v0.16b, v1.16b}: 2 字节一组的交织 ----
    ld2 {v0.16b, v1.16b}, [x20]
    umov w5, v0.b[0]
    cmp w5, #1
    b.ne .Lfail
    umov w5, v1.b[0]
    cmp w5, #101
    b.ne .Lfail
    umov w5, v0.b[15]
    cmp w5, #16
    b.ne .Lfail
    umov w5, v1.b[15]
    cmp w5, #116
    b.ne .Lfail
    st2 {v0.16b, v1.16b}, [x21]
    ldrb w5, [x21]
    cmp w5, #1
    b.ne .Lfail
    ldrb w5, [x21, #1]
    cmp w5, #101
    b.ne .Lfail
    ldrb w5, [x21, #31]
    cmp w5, #116
    b.ne .Lfail
    ; ---- 2) 立即数后索引 #32 = rpt*selem*(datasize/8) ----
    adr x25, arr3
    ld2 {v2.16b, v3.16b}, [x20], #32
    cmp x20, x25
    b.ne .Lfail
    umov w5, v2.b[0]
    cmp w5, #1
    b.ne .Lfail
    ; ---- 3) LD3 {v4.8b, v5.8b, v6.8b}: 3 字节一组, Q=0 排列 ----
    ld3 {v4.8b, v5.8b, v6.8b}, [x22]
    umov w5, v4.b[0]
    cmp w5, #1
    b.ne .Lfail
    umov w5, v5.b[0]
    cmp w5, #2
    b.ne .Lfail
    umov w5, v6.b[0]
    cmp w5, #3
    b.ne .Lfail
    umov w5, v5.b[7]
    cmp w5, #23
    b.ne .Lfail
    st3 {v4.8b, v5.8b, v6.8b}, [x21]
    ldrb w5, [x21, #2]
    cmp w5, #3
    b.ne .Lfail
    ; ---- 4) LD4 {v8.4s, ...}: 4 个 word 一组 ----
    ld4 {v8.4s, v9.4s, v10.4s, v11.4s}, [x23]
    umov w5, v8.s[0]
    cmp w5, #1
    b.ne .Lfail
    umov w5, v9.s[0]
    cmp w5, #101
    b.ne .Lfail
    umov w5, v10.s[0]
    cmp w5, #201
    b.ne .Lfail
    umov w5, v11.s[0]
    cmp w5, #301
    b.ne .Lfail
    umov w5, v8.s[3]
    cmp w5, #4
    b.ne .Lfail
    umov w5, v11.s[3]
    cmp w5, #304
    b.ne .Lfail
    st4 {v8.4s, v9.4s, v10.4s, v11.4s}, [x24]
    ldrb w5, [x24, #4]
    cmp w5, #101
    b.ne .Lfail
    ldrb w5, [x24, #8]
    cmp w5, #201
    b.ne .Lfail
    ldrb w5, [x24, #16]
    cmp w5, #2
    b.ne .Lfail
    ; ---- 5) 寄存器后索引 ----
    mov x3, #32
    adr x26, arr3
    adr x20, arr2
    ld2 {v14.16b, v15.16b}, [x20], x3
    cmp x20, x26
    b.ne .Lfail
    ; ---- 6) 1D 排列在 LD1 多寄存器下合法 (selem==1) ----
    adr x27, arr2
    st1 {v0.1d, v1.1d}, [x27]         ; rpt=2, selem=1: V0.d[0]->+0, V1.d[0]->+8
    ldrb w5, [x27]
    cmp w5, #1
    b.ne .Lfail
    ldrb w5, [x27, #4]
    cmp w5, #5
    b.ne .Lfail
    ldrb w5, [x27, #8]
    cmp w5, #101
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #14
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #16
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- 数据区 (平坦镜像, adr 取标签地址; 总长 4 对齐) ----
.byte arr2 1,101,2,102,3,103,4,104,5,105,6,106,7,107,8,108,9,109,10,110,11,111,12,112,13,113,14,114,15,115,16,116
.byte arr3 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24
.word arr4 1,101,201,301,2,102,202,302,3,103,203,303,4,104,204,304
.byte out2 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
.word out4 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
