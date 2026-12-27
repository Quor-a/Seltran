; arm64_three_different.s — AdvSIMD widening/narrowing 算术端到端语义验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_three_different.s
;
; 编码按 Arm DDI 0602 各位图与 Assembler Symbols、Arm DDI 0487 C3.8.15
; 表 C3-126、LLVM MC neon-3vdiff.s 的 142 个原文锚点。
; 用 INS 构造 128 位源向量, 用 UMOV 断言结果:
; long/wide 类的低/高 64 位源半区 (Q 与 "2" 后缀)、有符号/无符号扩展、
; SADDW/UADDW 宽源加窄源、绝对差与 Vd 累加、乘加/乘减/饱和倍乘、
; PMULL 的 8B/1Q 多项式乘、ADDHN/SUBHN 与 RADDHN/RSUBHN 的舍入窄化、
; narrow 类 Q=1 写 Vd 高 64 位且保留低 64 位。
; 任一断言失败打印 3v=FAIL 并 exit(1); 全过打印 3v=OK。

.str ok_s   "3v=OK\n"
.str fail_s "3v=FAIL\n"

_start:
    ; saddl Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddl v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #18446463148489048063
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #27584826891567123
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65535
    cmp w5, w10
    b.ne .Lfail
    ; saddl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #18446743523953739263
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #108031312400403
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294967168
    cmp w5, w10
    b.ne .Lfail
    ; saddl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #18446744073701164543
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1648496659
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446744073701164543
    cmp x5, x10
    b.ne .Lfail
    ; saddl2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddl2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #18439426570434379907
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18404803520481460231
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #131
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65510
    cmp w5, w10
    b.ne .Lfail
    ; saddl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #18446716332515828867
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446580564304537863
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #42115
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294960837
    cmp w5, w10
    b.ne .Lfail
    ; saddl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #18446744073286296707
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744071214606599
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446744073286296707
    cmp x5, x10
    b.ne .Lfail
    ; uaddl Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddl v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #71776668817359103
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #27584826908344339
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    ; uaddl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #280925220898303
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #108031312465939
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1535
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    ; uaddl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #4286580223
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1648496659
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4286580223
    cmp x5, x10
    b.ne .Lfail
    ; uaddl2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddl2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #64740090762756227
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #101895354632896775
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #131
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #230
    cmp w5, w10
    b.ne .Lfail
    ; uaddl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #253733782987907
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #399436253571335
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #42115
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #59077
    cmp w5, w10
    b.ne .Lfail
    ; uaddl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #3871712387
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6094989575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #3871712387
    cmp x5, x10
    b.ne .Lfail
    ; saddw Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddw v0.8h, v1.8h, v2.8b
    umov x5, v0.d[0]
    mov x10, #2490754496062423551
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12311021308953838659
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #511
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8848
    cmp w5, w10
    b.ne .Lfail
    ; saddw Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddw v0.4s, v1.4s, v2.4h
    umov x5, v0.d[0]
    mov x10, #2455146811996702207
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293077279186445379
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155808255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571633412
    cmp w5, w10
    b.ne .Lfail
    ; saddw Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddw v0.2d, v1.2d, v2.2s
    umov x5, v0.d[0]
    mov x10, #2455007171855779327
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293006705360725059
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007171855779327
    cmp x5, x10
    b.ne .Lfail
    ; saddw2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddw2 v0.8h, v1.8h, v2.16b
    umov x5, v0.d[0]
    mov x10, #2418978853748671057
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12274991962170672067
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #593
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8593
    cmp w5, w10
    b.ne .Lfail
    ; saddw2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddw2 v0.4s, v1.4s, v2.8h
    umov x5, v0.d[0]
    mov x10, #2454866913273012817
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12292937091453871299
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155831889
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571568243
    cmp w5, w10
    b.ne .Lfail
    ; saddw2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    saddw2 v0.2d, v1.2d, v2.4s
    umov x5, v0.d[0]
    mov x10, #2455007167584887377
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293006703221662915
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007167584887377
    cmp x5, x10
    b.ne .Lfail
    ; uaddw Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddw v0.8h, v1.8h, v2.8b
    umov x5, v0.d[0]
    mov x10, #2490754496062423807
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12311021308953838659
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #767
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8848
    cmp w5, w10
    b.ne .Lfail
    ; uaddw Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddw v0.4s, v1.4s, v2.4h
    umov x5, v0.d[0]
    mov x10, #2455146811996702207
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293077279186445379
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155808255
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571633412
    cmp w5, w10
    b.ne .Lfail
    ; uaddw Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddw v0.2d, v1.2d, v2.2s
    umov x5, v0.d[0]
    mov x10, #2455007171855779327
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293006705360725059
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007171855779327
    cmp x5, x10
    b.ne .Lfail
    ; uaddw2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddw2 v0.8h, v1.8h, v2.16b
    umov x5, v0.d[0]
    mov x10, #2491036447786598993
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12347050655737005251
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #593
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8849
    cmp w5, w10
    b.ne .Lfail
    ; uaddw2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddw2 v0.4s, v1.4s, v2.8h
    umov x5, v0.d[0]
    mov x10, #2455148388249723473
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293218566430647491
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155831889
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571633779
    cmp w5, w10
    b.ne .Lfail
    ; uaddw2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uaddw2 v0.2d, v1.2d, v2.4s
    umov x5, v0.d[0]
    mov x10, #2455007171879854673
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293006707516630211
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007171879854673
    cmp x5, x10
    b.ne .Lfail
    ; ssubl Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubl v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #18374968500109115395
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18438581170532843507
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65281
    cmp w5, w10
    b.ne .Lfail
    ; ssubl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #18446464243705314819
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446710959511687155
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294966787
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294902142
    cmp w5, w10
    b.ne .Lfail
    ; ssubl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #18446744069439618563
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073204256755
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446744069439618563
    cmp x5, x10
    b.ne .Lfail
    ; ssubl2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubl2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #65020607949242339
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18440833004707774695
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65507
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #230
    cmp w5, w10
    b.ne .Lfail
    ; ssubl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #252776005231587
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446719789964453863
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294960099
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #58853
    cmp w5, w10
    b.ne .Lfail
    ; ssubl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #3856983011
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073338939367
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #3856983011
    cmp x5, x10
    b.ne .Lfail
    ; usubl Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubl v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #282020437556995
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18438581166254653427
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65283
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; usubl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #1644972473859
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446710955216785395
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294966787
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #382
    cmp w5, w10
    b.ne .Lfail
    ; usubl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #25034243
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073204256755
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #25034243
    cmp x5, x10
    b.ne .Lfail
    ; usubl2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubl2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #18439707087620866019
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18440833004707839975
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65507
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #65510
    cmp w5, w10
    b.ne .Lfail
    ; usubl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #18446715374738072547
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446719789964453863
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4294960099
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #4294960613
    cmp w5, w10
    b.ne .Lfail
    ; usubl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #18446744073271567331
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18446744073338939367
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #18446744073271567331
    cmp x5, x10
    b.ne .Lfail
    ; ssubw Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubw v0.8h, v1.8h, v2.8b
    umov x5, v0.d[0]
    mov x10, #2419259843387589123
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12274992099613819939
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #515
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8594
    cmp w5, w10
    b.ne .Lfail
    ; ssubw Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubw v0.4s, v1.4s, v2.4h
    umov x5, v0.d[0]
    mov x10, #2454867527453310467
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12292936129381213219
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155806211
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571568386
    cmp w5, w10
    b.ne .Lfail
    ; ssubw Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubw v0.2d, v1.2d, v2.2s
    umov x5, v0.d[0]
    mov x10, #2455007167594233347
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293006703206933539
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007167594233347
    cmp x5, x10
    b.ne .Lfail
    ; ssubw2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubw2 v0.8h, v1.8h, v2.16b
    umov x5, v0.d[0]
    mov x10, #2491035485701341617
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12311021446396986531
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #433
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8849
    cmp w5, w10
    b.ne .Lfail
    ; ssubw2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubw2 v0.4s, v1.4s, v2.8h
    umov x5, v0.d[0]
    mov x10, #2455147426176999857
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293076317113787299
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155782577
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571633555
    cmp w5, w10
    b.ne .Lfail
    ; ssubw2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    ssubw2 v0.2d, v1.2d, v2.4s
    umov x5, v0.d[0]
    mov x10, #2455007171865125297
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293006705345995683
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007171865125297
    cmp x5, x10
    b.ne .Lfail
    ; usubw Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubw v0.8h, v1.8h, v2.8b
    umov x5, v0.d[0]
    mov x10, #2419259843387588867
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12274992099613819939
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #259
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8594
    cmp w5, w10
    b.ne .Lfail
    ; usubw Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubw v0.4s, v1.4s, v2.4h
    umov x5, v0.d[0]
    mov x10, #2454867527453310467
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12292936129381213219
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155806211
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571568386
    cmp w5, w10
    b.ne .Lfail
    ; usubw Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubw v0.2d, v1.2d, v2.2s
    umov x5, v0.d[0]
    mov x10, #2455007167594233347
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293006703206933539
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007167594233347
    cmp x5, x10
    b.ne .Lfail
    ; usubw2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubw2 v0.8h, v1.8h, v2.16b
    umov x5, v0.d[0]
    mov x10, #2418977891663413681
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12238962752830653347
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #433
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #8593
    cmp w5, w10
    b.ne .Lfail
    ; usubw2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubw2 v0.4s, v1.4s, v2.8h
    umov x5, v0.d[0]
    mov x10, #2454865951200289201
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12292794842137011107
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2155782577
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #571568019
    cmp w5, w10
    b.ne .Lfail
    ; usubw2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    usubw2 v0.2d, v1.2d, v2.4s
    umov x5, v0.d[0]
    mov x10, #2455007167570158001
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #12293006701051028387
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #2455007167570158001
    cmp x5, x10
    b.ne .Lfail
    ; addhn Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    addhn v0.8b, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #7721956629797732101
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #5
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #107
    cmp w5, w10
    b.ne .Lfail
    ; addhn Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    addhn v0.4h, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #7731245445766381440
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #27466
    cmp w5, w10
    b.ne .Lfail
    ; addhn Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    addhn v0.2s, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #7731036822024884243
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1648496659
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1800022279
    cmp w5, w10
    b.ne .Lfail
    ; addhn2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    addhn2 v0.16b, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7721956629797732101
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[8]
    mov w10, #5
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #107
    cmp w5, w10
    b.ne .Lfail
    ; addhn2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    addhn2 v0.8h, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7731245445766381440
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #27466
    cmp w5, w10
    b.ne .Lfail
    ; addhn2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    addhn2 v0.4s, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7731036822024884243
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #1648496659
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1800022279
    cmp w5, w10
    b.ne .Lfail
    ; raddhn Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    raddhn v0.8b, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #7721957733604261894
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #107
    cmp w5, w10
    b.ne .Lfail
    ; raddhn Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    raddhn v0.4h, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #7731245450061348736
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #27466
    cmp w5, w10
    b.ne .Lfail
    ; raddhn Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    raddhn v0.2s, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #7731036826319851540
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1648496660
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1800022280
    cmp w5, w10
    b.ne .Lfail
    ; raddhn2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    raddhn2 v0.16b, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7721957733604261894
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[8]
    mov w10, #6
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #107
    cmp w5, w10
    b.ne .Lfail
    ; raddhn2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    raddhn2 v0.8h, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7731245450061348736
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #65408
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #27466
    cmp w5, w10
    b.ne .Lfail
    ; raddhn2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    raddhn2 v0.4s, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #7731036826319851540
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #1648496660
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #1800022280
    cmp w5, w10
    b.ne .Lfail
    ; sabal Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabal v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #1156879252798312210
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1093546975019601692
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3858
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #4110
    cmp w5, w10
    b.ne .Lfail
    ; sabal Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabal v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #1085382426870354188
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085135711063981852
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252645644
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #252710289
    cmp w5, w10
    b.ne .Lfail
    ; sabal Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabal v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #1085102596841083148
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085102593076444956
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1085102596841083148
    cmp x5, x10
    b.ne .Lfail
    ; sabal2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabal2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #1149841953180553004
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1091295140844605430
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3884
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #4085
    cmp w5, w10
    b.ne .Lfail
    ; sabal2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabal2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1085355364281428780
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085126880611215144
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252652332
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #252703988
    cmp w5, w10
    b.ne .Lfail
    ; sabal2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabal2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #1085102596428133106
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085102592941762344
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1085102596428133106
    cmp x5, x10
    b.ne .Lfail
    ; uabal Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabal v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #1085384608713805836
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1093546975030087452
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4108
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #3856
    cmp w5, w10
    b.ne .Lfail
    ; uabal Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabal v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #1085104233248657676
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085135711064022786
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252645644
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #252645517
    cmp w5, w10
    b.ne .Lfail
    ; uabal Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabal v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #1085102592596184338
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085102593076444956
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1085102592596184338
    cmp x5, x10
    b.ne .Lfail
    ; uabal2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabal2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #1092421057931579180
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1091295140844605224
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3884
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #3881
    cmp w5, w10
    b.ne .Lfail
    ; uabal2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabal2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1085131295837596460
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085126880611215144
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252652332
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #252651818
    cmp w5, w10
    b.ne .Lfail
    ; uabal2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabal2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #1085102593009134380
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1085102592941762344
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #1085102593009134380
    cmp x5, x10
    b.ne .Lfail
    ; subhn Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    subhn v0.8b, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #16854692897366147582
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #233
    cmp w5, w10
    b.ne .Lfail
    ; subhn Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    subhn v0.4h, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #16854974376639005053
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #381
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #59880
    cmp w5, w10
    b.ne .Lfail
    ; subhn Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    subhn v0.2s, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #16854976584252248051
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #3789672435
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3924355046
    cmp w5, w10
    b.ne .Lfail
    ; subhn2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    subhn2 v0.16b, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16854692897366147582
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[8]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #233
    cmp w5, w10
    b.ne .Lfail
    ; subhn2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    subhn2 v0.8h, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16854974376639005053
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #381
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #59880
    cmp w5, w10
    b.ne .Lfail
    ; subhn2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    subhn2 v0.4s, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16854976584252248051
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #3789672435
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #3924355046
    cmp w5, w10
    b.ne .Lfail
    ; rsubhn Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    rsubhn v0.8b, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #16927033070204223998
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[0]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[7]
    mov w10, #234
    cmp w5, w10
    b.ne .Lfail
    ; rsubhn Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    rsubhn v0.4h, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #16855255855910748542
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #382
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #59881
    cmp w5, w10
    b.ne .Lfail
    ; rsubhn Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    rsubhn v0.2s, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #16854976588547215347
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #3789672435
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3924355047
    cmp w5, w10
    b.ne .Lfail
    ; rsubhn2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    rsubhn2 v0.16b, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16927033070204223998
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.b[8]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.b[15]
    mov w10, #234
    cmp w5, w10
    b.ne .Lfail
    ; rsubhn2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    rsubhn2 v0.8h, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16855255855910748542
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[4]
    mov w10, #382
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[7]
    mov w10, #59881
    cmp w5, w10
    b.ne .Lfail
    ; rsubhn2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    rsubhn2 v0.4s, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #1085102592571150095
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16854976588547215347
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[2]
    mov w10, #3789672435
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[3]
    mov w10, #3924355047
    cmp w5, w10
    b.ne .Lfail
    ; sabdl Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabdl v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #71776660227162115
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #8444382448451597
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #255
    cmp w5, w10
    b.ne .Lfail
    ; sabdl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabdl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #279834299204093
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #33118492831757
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #509
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #65154
    cmp w5, w10
    b.ne .Lfail
    ; sabdl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabdl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #4269933053
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #505294861
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4269933053
    cmp x5, x10
    b.ne .Lfail
    ; sabdl2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabdl2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #64739360609402909
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6192548273455335
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #29
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #230
    cmp w5, w10
    b.ne .Lfail
    ; sabdl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabdl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #252771710278685
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #24288040065049
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #7197
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #58853
    cmp w5, w10
    b.ne .Lfail
    ; sabdl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sabdl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #3856983011
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #370612249
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #3856983011
    cmp x5, x10
    b.ne .Lfail
    ; uabdl Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabdl v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #282016142655741
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #8444382458937357
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #253
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #1
    cmp w5, w10
    b.ne .Lfail
    ; uabdl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabdl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #1640677507581
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #33118492872691
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #509
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #382
    cmp w5, w10
    b.ne .Lfail
    ; uabdl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabdl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #25034243
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #505294861
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #25034243
    cmp x5, x10
    b.ne .Lfail
    ; uabdl2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabdl2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #7318465360429085
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #6192548273455129
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #29
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #26
    cmp w5, w10
    b.ne .Lfail
    ; uabdl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabdl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #28703266446365
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #24288040065049
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #7197
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #6683
    cmp w5, w10
    b.ne .Lfail
    ; uabdl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    uabdl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #437984285
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #370612249
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #437984285
    cmp x5, x10
    b.ne .Lfail
    ; smlal Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlal v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #14956189990333517581
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1697595646553296703
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3853
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #53135
    cmp w5, w10
    b.ne .Lfail
    ; smlal Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlal v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #14973783275889692429
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1700586318180806463
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #253169421
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3486355598
    cmp w5, w10
    b.ne .Lfail
    ; smlal Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlal v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #14973782182753603341
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1700657177116438335
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #14973782182753603341
    cmp x5, x10
    b.ne .Lfail
    ; smlal2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlal2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #15856950258862857983
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2634376255672146687
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #7935
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #56335
    cmp w5, w10
    b.ne .Lfail
    ; smlal2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlal2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #15857548393191014143
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2607047894156390911
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #683114239
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3692123199
    cmp w5, w10
    b.ne .Lfail
    ; smlal2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlal2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #15857553358993194751
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2606951892257223167
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #15857553358993194751
    cmp x5, x10
    b.ne .Lfail
    ; umlal Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlal v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #5660760359440814093
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1697595647090167615
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4109
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #20111
    cmp w5, w10
    b.ne .Lfail
    ; umlal Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlal v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #5678635119973699341
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1700586318718725951
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #253169421
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1322160270
    cmp w5, w10
    b.ne .Lfail
    ; umlal Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlal v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #5678638416294186765
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1700657177116438335
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #5678638416294186765
    cmp x5, x10
    b.ne .Lfail
    ; umlal2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlal2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #4760080777021955839
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10272561488712389119
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #7935
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #16911
    cmp w5, w10
    b.ne .Lfail
    ; umlal2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlal2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #4784604284370517759
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10337758130202882559
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #683114239
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1114002495
    cmp w5, w10
    b.ne .Lfail
    ; umlal2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlal2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #4784684236006719231
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10337988712633610751
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4784684236006719231
    cmp x5, x10
    b.ne .Lfail
    ; sqdmlal Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmlal v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #10415719885498683147
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2316070043790462831
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #253693707
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2425098765
    cmp w5, w10
    b.ne .Lfail
    ; sqdmlal Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmlal v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #10415717699226504971
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #2316211761661726575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #10415717699226504971
    cmp x5, x10
    b.ne .Lfail
    ; sqdmlal2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmlal2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #12183250120101326575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4128993195741631727
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1113583343
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2836633967
    cmp w5, w10
    b.ne .Lfail
    ; sqdmlal2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmlal2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #12183260051705687791
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #4128801191943296239
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #12183260051705687791
    cmp x5, x10
    b.ne .Lfail
    ; smlsl Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlsl v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #5660759268518334225
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #472609538589003487
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3857
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #20111
    cmp w5, w10
    b.ne .Lfail
    ; smlsl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlsl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #5643165982962159377
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #469618866961493727
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252120849
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1313901968
    cmp w5, w10
    b.ne .Lfail
    ; smlsl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlsl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #5643167076098248465
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #469548008025861855
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #5643167076098248465
    cmp x5, x10
    b.ne .Lfail
    ; smlsl2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlsl2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #4760280479260737311
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #17982854482451448607
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65311
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #16911
    cmp w5, w10
    b.ne .Lfail
    ; smlsl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlsl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #4759400869955804959
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18009901368990428191
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4117143327
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1108134367
    cmp w5, w10
    b.ne .Lfail
    ; smlsl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smlsl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #4759395899858657055
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18009997366594628639
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4759395899858657055
    cmp x5, x10
    b.ne .Lfail
    ; umlsl Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlsl v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #14956188899411037713
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #472609542347099871
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #3601
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #53135
    cmp w5, w10
    b.ne .Lfail
    ; umlsl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlsl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #14938314138878152465
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #469618870718541535
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #252120849
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3478097296
    cmp w5, w10
    b.ne .Lfail
    ; umlsl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlsl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #14938310842557665041
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #469548008025861855
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #14938310842557665041
    cmp x5, x10
    b.ne .Lfail
    ; umlsl2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlsl2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #15857149961101639455
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10344669249411206175
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65311
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #56335
    cmp w5, w10
    b.ne .Lfail
    ; umlsl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlsl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #15832344978776301343
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10279191132943936543
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #4117143327
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3686255071
    cmp w5, w10
    b.ne .Lfail
    ; umlsl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umlsl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #15832265022845132575
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #10278960546218241055
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #15832265022845132575
    cmp x5, x10
    b.ne .Lfail
    ; sqdmlsl Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmlsl v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #9223372032811405075
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18300879215061388975
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #251596563
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2147483647
    cmp w5, w10
    b.ne .Lfail
    ; sqdmlsl Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmlsl v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #9223372036854775807
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #18300737497190125231
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #9223372036854775807
    cmp x5, x10
    b.ne .Lfail
    ; sqdmlsl2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmlsl2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #8433699143045492527
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16487956067405187375
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #3686674223
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1963623599
    cmp w5, w10
    b.ne .Lfail
    ; sqdmlsl2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmlsl2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #8433689207146164015
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #16488148066908555567
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #8433689207146164015
    cmp x5, x10
    b.ne .Lfail
    ; smull Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smull v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #13871087397762433022
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #612493058277113904
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #65534
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #49280
    cmp w5, w10
    b.ne .Lfail
    ; smull Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smull v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #13888680683318542334
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #615483729904623664
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #524286
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3233710463
    cmp w5, w10
    b.ne .Lfail
    ; smull Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smull v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #13888679590182453246
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #615554584545288240
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #13888679590182453246
    cmp x5, x10
    b.ne .Lfail
    ; smull2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smull2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #14771847666291707888
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1549273663100996592
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4080
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #52480
    cmp w5, w10
    b.ne .Lfail
    ; smull2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smull2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #14772445800619864048
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1521945301585240816
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #430469104
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #3439478064
    cmp w5, w10
    b.ne .Lfail
    ; smull2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    smull2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #14772450766422044656
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1521849299686073072
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #14772450766422044656
    cmp x5, x10
    b.ne .Lfail
    ; umull Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umull v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #4575657766869663998
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #612493054519017520
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #16256
    cmp w5, w10
    b.ne .Lfail
    ; umull Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umull v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #4593532527402549246
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #615483726147575856
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #524286
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #1069515135
    cmp w5, w10
    b.ne .Lfail
    ; umull Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umull v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #4593535823723036670
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #615554584545288240
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #4593535823723036670
    cmp x5, x10
    b.ne .Lfail
    ; umull2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umull2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #3674978184450805744
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9187458896141239024
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4080
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #13056
    cmp w5, w10
    b.ne .Lfail
    ; umull2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umull2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #3699501691799367664
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9252655537631732464
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #430469104
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #861357360
    cmp w5, w10
    b.ne .Lfail
    ; umull2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    umull2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #3699581643435569136
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9252886120062460656
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #3699581643435569136
    cmp x5, x10
    b.ne .Lfail
    ; sqdmull Q=0 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmull v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #9330617292927533052
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1230967455514280032
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #1048572
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2172453630
    cmp w5, w10
    b.ne .Lfail
    ; sqdmull Q=0 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmull v0.2d, v1.2s, v2.2s
    umov x5, v0.d[0]
    mov x10, #9330615106655354876
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #1231109169090576480
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #9330615106655354876
    cmp x5, x10
    b.ne .Lfail
    ; sqdmull2 Q=1 size=1: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmull2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #11098147527530176480
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3043890603170481632
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #860938208
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2583988832
    cmp w5, w10
    b.ne .Lfail
    ; sqdmull2 Q=1 size=2: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    sqdmull2 v0.2d, v1.4s, v2.4s
    umov x5, v0.d[0]
    mov x10, #11098157459134537696
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #3043698599372146144
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[0]
    mov x10, #11098157459134537696
    cmp x5, x10
    b.ne .Lfail
    ; pmull Q=0 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    pmull v0.8h, v1.8b, v2.8b
    umov x5, v0.d[0]
    mov x10, #4575657766869663998
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #612493054519017520
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #254
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #16256
    cmp w5, w10
    b.ne .Lfail
    ; pmull Q=0 size=3: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    pmull v0.1q, v1.1d, v2.1d
    umov x5, v0.d[0]
    mov x10, #9820222600241807358
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #613082606733442462
    cmp x5, x10
    b.ne .Lfail
    ; pmull2 Q=1 size=0: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    pmull2 v0.8h, v1.16b, v2.16b
    umov x5, v0.d[0]
    mov x10, #3674966639578714096
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9187438005420309744
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.h[0]
    mov w10, #4080
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.h[3]
    mov w10, #13056
    cmp w5, w10
    b.ne .Lfail
    ; pmull2 Q=1 size=3: 官方位图与伪代码语义
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #1085102592571150095
    ins v0.d[0], x3
    mov x3, #1085102592571150095
    ins v0.d[1], x3
    pmull2 v0.1q, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #11689530388004204528
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9196438449908232779
    cmp x5, x10
    b.ne .Lfail
    ; SQDMULL 4H: 倍乘饱和上界
    movi v1.16b, #0
    mov x3, #2147450879
    ins v1.d[0], x3
    mov x3, #2147450879
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #2147450879
    ins v2.d[0], x3
    mov x3, #2147450879
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    sqdmull v0.4s, v1.4h, v2.4h
    umov x5, v0.d[0]
    mov x10, #9222809097638641666
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2147352578
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2147352578
    cmp w5, w10
    b.ne .Lfail
    ; SQDMULL2 4H: 高半区源与饱和
    movi v1.16b, #0
    mov x3, #2147450879
    ins v1.d[0], x3
    mov x3, #2147450879
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #2147450879
    ins v2.d[0], x3
    mov x3, #2147450879
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    sqdmull2 v0.4s, v1.8h, v2.8h
    umov x5, v0.d[0]
    mov x10, #9222809097638641666
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #0
    cmp x5, x10
    b.ne .Lfail
    umov w5, v0.s[0]
    mov w10, #2147352578
    cmp w5, w10
    b.ne .Lfail
    umov w5, v0.s[1]
    mov w10, #2147352578
    cmp w5, w10
    b.ne .Lfail
    ; PMULL 1Q: 64 位多项式乘 -> 128 位
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    pmull v0.1q, v1.1d, v2.1d
    umov x5, v0.d[0]
    mov x10, #9820222600241807358
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #613082606733442462
    cmp x5, x10
    b.ne .Lfail
    ; PMULL2 1Q: 高半区 64 位多项式乘
    movi v1.16b, #0
    mov x3, #2455007169725006337
    ins v1.d[0], x3
    mov x3, #12293006704283829299
    ins v1.d[1], x3
    movi v2.16b, #0
    mov x3, #4625232072531837950
    ins v2.d[0], x3
    mov x3, #13884774193673822288
    ins v2.d[1], x3
    movi v0.16b, #0
    mov x3, #0
    ins v0.d[0], x3
    mov x3, #0
    ins v0.d[1], x3
    pmull2 v0.1q, v1.2d, v2.2d
    umov x5, v0.d[0]
    mov x10, #11689530388004204528
    cmp x5, x10
    b.ne .Lfail
    umov x5, v0.d[1]
    mov x10, #9196438449908232779
    cmp x5, x10
    b.ne .Lfail

    adr x1, ok_s
    mov x0, #1
    mov x2, #6
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #0
    svc #0

.Lfail:
    adr x1, fail_s
    mov x0, #1
    mov x2, #8
    mov x8, #64
    svc #0
    mov x8, #93
    mov x0, #1
    svc #0
