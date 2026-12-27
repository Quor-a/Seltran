; arm64_sve.s — FEAT_SVE 固定 VL=128 教学子集端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_sve.s
;
; 编码按 LLVM MC r323124(PTRUE) / r338211(WHILE*) / r322073(ADD-SUB) /
; r331260(ST1B) 原文锚点, 并用 GNU as 2.38 -march=armv8.2-a+sve 交叉核对;
; 语义按 Arm DDI 0602 各指令页 Operation 伪代码 (upstream/A64-SVE.md)。
; Z 寄存器低 128 位复用 V 寄存器, 因此用既有 umov 断言结果位模式。
; Pg 字段只有 3 位 (p0..p7), 故所有谓词均在此范围内复用。
; 任一断言失败打印 sve=FAIL 并 exit(1); 全过打印 sve=OK。

.str ok_s   "sve=OK\n"
.str fail_s "sve=FAIL\n"

_start:
    adr x0, data
    adr x20, out
    ; ---- PTRUE all (B): 16 个 lane 全活跃, 谓词位 0xffff ----
    ptrue p0.b
    ld1b {z0.b}, p0/z, [x0]          ; z0.b = [1..16]
    ld1b {z1.b}, p0/z, [x0]          ; z1.b = [1..16]
    umov w5, v0.b[15]
    movz x10, #16
    cmp x5, x10
    b.ne .Lfail
    ; ---- PTRUE vl4 + 谓词 ADD (B, /m): 只有前 4 lane 翻倍 ----
    ptrue p1.b, vl4
    add z0.b, p1/m, z0.b, z1.b       ; [2,4,6,8,5,6,...,16]
    umov w5, v0.b[0]
    movz x10, #2
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[3]
    movz x10, #8
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[4]                 ; inactive lane 保持
    movz x10, #5
    cmp x5, x10
    b.ne .Lfail
    ; ---- PTRUE .s all (谓词位 0x1111) + dtype=.s 的零扩展加载 ----
    ptrue p2.s
    ld1b {z2.s}, p2/z, [x0]          ; z2.s = [1,2,3,4] (每 4 字节一位)
    umov w5, v2.s[3]
    movz x10, #4
    cmp x5, x10
    b.ne .Lfail
    add z2.s, p2/m, z2.s, z2.s       ; [2,4,6,8]
    umov w5, v2.s[2]
    movz x10, #6
    cmp x5, x10
    b.ne .Lfail
    sub z2.s, p2/m, z2.s, z2.s       ; 谓词 SUB -> [0,0,0,0]
    umov w5, v2.s[1]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; ---- WHILELT / WHILELE / WHILELS: 有符号与无符号, x 与 w 两种宽度 ----
    movz x1, #3
    movz x2, #9
    whilelt p3.b, x1, x2             ; 9-3 = 6 个 lane -> 0x003f
    ld1b {z3.b}, p3/z, [x0]          ; [1..6, 0...]
    umov w5, v3.b[5]
    movz x10, #6
    cmp x5, x10
    b.ne .Lfail
    umov w5, v3.b[6]                 ; /Z: inactive 清零
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    whilele p4.b, x1, x2             ; <= : 7 个 lane
    ld1b {z4.b}, p4/z, [x0]
    umov w5, v4.b[6]
    movz x10, #7
    cmp x5, x10
    b.ne .Lfail
    umov w5, v4.b[7]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    whilels p5.b, w1, w2             ; 无符号 <=, W 宽度 -> 7 个 B lane
    ld1b {z5.b}, p5/z, [x0]
    umov w5, v5.b[6]
    movz x10, #7
    cmp x5, x10
    b.ne .Lfail
    umov w5, v5.b[7]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; ---- WHILELT(signed) 与 WHILELO(unsigned) 在负输入下分叉 ----
    movn x1, #0                      ; x1 = -1
    whilelt p6.b, x1, x2             ; signed: -1+e < 9 -> 10 个 lane
    ld1b {z6.b}, p6/z, [x0]
    umov w5, v6.b[9]
    movz x10, #10
    cmp x5, x10
    b.ne .Lfail
    umov w5, v6.b[10]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    whilelo p7.b, x1, x2             ; unsigned: 0xffff.. < 9 恒假 -> 全 0
    ld1b {z7.b}, p7/z, [x0]
    umov w5, v7.b[0]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    ; ---- PTRUE 其它 pattern: pow2 / mul3 / mul4 / vl1 (复用 p3..p7) ----
    ptrue p3.b, pow2                 ; 16 个 B lane
    ld1b {z9.b}, p3/z, [x0]
    umov w5, v9.b[15]
    movz x10, #16
    cmp x5, x10
    b.ne .Lfail
    ptrue p4.b, mul3                 ; floor(16/3)*3 = 15
    ld1b {z10.b}, p4/z, [x0]
    umov w5, v10.b[14]
    movz x10, #15
    cmp x5, x10
    b.ne .Lfail
    umov w5, v10.b[15]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    ptrue p5.b, mul4                 ; floor(16/4)*4 = 16
    ld1b {z11.b}, p5/z, [x0]
    umov w5, v11.b[15]
    movz x10, #16
    cmp x5, x10
    b.ne .Lfail
    ptrue p6.b, vl1                  ; 1 个 lane
    ld1b {z12.b}, p6/z, [x0]
    umov w5, v12.b[0]
    movz x10, #1
    cmp x5, x10
    b.ne .Lfail
    umov w5, v12.b[1]
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    ptrue p7.b, vl16                 ; 16 个 B lane (VL=128 下的最大合法命名 pattern)
    ld1b {z13.b}, p7/z, [x0]
    umov w5, v13.b[15]
    movz x10, #16
    cmp x5, x10
    b.ne .Lfail
    ; ---- #1, MUL VL 偏移: 从 data+16 (= data2) 加载 ----
    ptrue p0.b                       ; 恢复全活跃谓词
    ld1b {z14.b}, p0/z, [x0, #1, mul vl]
    umov w5, v14.b[0]
    movz x10, #101
    cmp x5, x10
    b.ne .Lfail
    umov w5, v14.b[15]
    movz x10, #116
    cmp x5, x10
    b.ne .Lfail
    ; ---- ST1B 谓词存储: p1 (前 4 lane) 只写 4 字节 ----
    ptrue p1.b, vl4
    st1b {z0.b}, p1, [x20]
    ld1b {z15.b}, p0/z, [x20]
    umov w5, v15.b[3]
    movz x10, #8
    cmp x5, x10
    b.ne .Lfail
    umov w5, v15.b[4]                ; 未写的内存保持 0
    movz x10, #0
    cmp x5, x10
    b.ne .Lfail
    st1b {z14.b}, p0, [x20, #1, mul vl]  ; 带正偏移的存储
    ld1b {z16.b}, p0/z, [x20, #1, mul vl]
    umov w5, v16.b[15]
    movz x10, #116
    cmp x5, x10
    b.ne .Lfail
    ; ---- 成功 ----
    adr x1, ok_s
    movz x0, #1
    movz x2, #6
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

; 16 字节数据 + 16 字节第二组 (MUL VL 偏移目标) + 32 字节输出缓冲
.byte data 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16
.byte data2 101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116
.byte out 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
.byte out2 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
