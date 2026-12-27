; arm64_ldst_lane.s — AdvSIMD single structure / lane 形式端到端验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_ldst_lane.s
;
; 编码按 LLVM MC neon-simd-ldst-one-elem.s / ISA Database / Arm DDI 0487/0602
; 官方位图 (upstream/A64-SIMD-FP.md)。语义: 只读写指定的单个 lane,
; 跨 selem 个连续 V 寄存器, 内存连续 selem*ebytes 字节, 不影响寄存器其它位。
; 任一断言失败打印 lane=FAIL 并 exit(1); 全过打印 lane=OK。

.str ok_s   "lane=OK\n"
.str fail_s "lane=FAIL\n"

_start:
    adr x20, arr
    adr x21, out
    adr x22, words
    adr x26, smallq

    ; ---- 1) LD1 B: 只写 v0.b[9], 其它 lane 保持 0 ----
    ld1 {v0.b}[9], [x20]
    umov w5, v0.b[9]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v0.b[8]
    cmp w5, #0
    b.ne .Lfail
    st1 {v0.b}[9], [x21]
    ldrb w5, [x21]
    cmp w5, #7
    b.ne .Lfail
    ; ---- 2) LD1 H/S/D: 各自的 lane 与位宽 ----
    ld1 {v1.h}[3], [x20]
    umov w5, v1.h[3]
    cmp w5, #775
    b.ne .Lfail
    umov w5, v1.h[2]
    cmp w5, #0
    b.ne .Lfail
    st1 {v1.h}[3], [x21]
    ldrb w5, [x21, #1]
    cmp w5, #3
    b.ne .Lfail
    ld1 {v2.s}[2], [x26]
    umov w5, v2.s[2]
    cmp w5, #11
    b.ne .Lfail
    ld1 {v3.d}[1], [x26]
    umov x5, v3.d[1]
    cmp x5, #11
    b.ne .Lfail
    ; ---- 3) LD2 B: 两个寄存器同一 lane, 内存连续 2 字节 ----
    ld2 {v4.b, v5.b}[5], [x20]
    umov w5, v4.b[5]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v5.b[5]
    cmp w5, #3
    b.ne .Lfail
    umov w5, v4.b[4]
    cmp w5, #0
    b.ne .Lfail
    st2 {v4.b, v5.b}[5], [x21]
    ldrb w5, [x21]
    cmp w5, #7
    b.ne .Lfail
    ldrb w5, [x21, #1]
    cmp w5, #3
    b.ne .Lfail
    ; ---- 4) LD3 S: 三个寄存器, 内存连续 3 个 word ----
    ld3 {v6.s, v7.s, v8.s}[1], [x22]
    umov w5, v6.s[1]
    cmp w5, #11
    b.ne .Lfail
    umov w5, v7.s[1]
    cmp w5, #22
    b.ne .Lfail
    umov w5, v8.s[1]
    cmp w5, #33
    b.ne .Lfail
    st3 {v6.s, v7.s, v8.s}[1], [x21]
    ldrb w5, [x21, #4]
    cmp w5, #22
    b.ne .Lfail
    ; ---- 5) LD4 B: 四个寄存器, 连续 4 字节 ----
    ld4 {v9.b, v10.b, v11.b, v12.b}[2], [x20]
    umov w5, v9.b[2]
    cmp w5, #7
    b.ne .Lfail
    umov w5, v10.b[2]
    cmp w5, #3
    b.ne .Lfail
    umov w5, v11.b[2]
    cmp w5, #1
    b.ne .Lfail
    umov w5, v12.b[2]
    cmp w5, #6
    b.ne .Lfail
    st4 {v9.b, v10.b, v11.b, v12.b}[2], [x21]
    ldrb w5, [x21, #3]
    cmp w5, #6
    b.ne .Lfail
    ; ---- 6) 立即数后索引 = selem*ebytes ----
    adr x20, arr
    add x23, x20, #1
    ld1 {v13.b}[0], [x20], #1
    cmp x20, x23
    b.ne .Lfail
    add x24, x20, #2
    ld2 {v14.b, v15.b}[0], [x20], #2
    cmp x20, x24
    b.ne .Lfail
    umov w5, v15.b[0]
    cmp w5, #1
    b.ne .Lfail
    ; ---- 7) 寄存器后索引 ----
    adr x20, arr
    mov x3, #4
    add x25, x20, #4
    ld3 {v16.b, v17.b, v18.b}[0], [x20], x3
    cmp x20, x25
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
    mov x2, #10
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0

; ---- 数据区 (平坦镜像, adr 取标签地址; 总长 4 对齐) ----
.byte arr 7,3,1,6,7,1,7,6,5,3,1,3,3,0,6,22
.byte arr_p1 0,0,0,0
.byte arr_p2 0,0,0,0
.byte arr_p4 0,0,0,0
.word words 11,22,33,44
.word smallq 11,0
.byte out 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
