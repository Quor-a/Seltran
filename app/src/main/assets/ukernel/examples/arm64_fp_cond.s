; arm64_fp_cond.s — FP 立即数 / 比较 / 条件选择 / FSQRT 端到端验证
; 用法: ./build/ukernel --api 37 --arm64 examples/arm64_fp_cond.s
;
; 编码按 LLVM MC / Arm DDI 0487 官方位图 (upstream/A64-SIMD-FP.md)；
; NZCV 按 Arm FPCompare 语义: '<'->N, '='->ZC, '>'->C, NaN->CV。
; 任一断言失败打印 fpcond=FAIL 并 exit(1); 全过打印 fpcond=OK。

.str ok_s   "fpcond=OK\n"
.str fail_s "fpcond=FAIL\n"

_start:
    ; ---- 1) FMOV (scalar, immediate) + FCMP 的 NZCV ----
    fmov s0, #1.0
    fmov s1, #2.0
    fcmp s0, s1                        ; 1.0 < 2.0 -> N=1 Z=0 C=0 V=0
    b.ge .Lfail
    b.pl .Lfail
    b.eq .Lfail
    b.cs .Lfail
    fcmp s1, s0                        ; 2.0 > 1.0 -> C=1
    b.mi .Lfail
    b.eq .Lfail
    b.ls .Lfail
    fcmp s0, s0                        ; 相等 -> Z=1 C=1
    b.ne .Lfail
    b.cc .Lfail
    fcmp s0, #0.0                      ; 1.0 > 0.0 -> C=1 (零比较变体)
    b.ls .Lfail
    fcmpe s0, s1                       ; FCMPE 同样走 FPCompare
    b.ge .Lfail

    ; ---- 2) FCSEL: 条件成立取 Rn, 否则取 Rm ----
    fmov s2, #2.0
    fmov s3, #8.0
    fcsel s4, s2, s3, eq               ; 上面 fcmpe 不等 -> eq=false -> s3=8.0
    fcvtzs w5, s4
    cmp w5, #8
    b.ne .Lfail
    fcmp s0, s0                        ; Z=1
    fcsel s4, s2, s3, eq               ; eq=true -> s2=2.0
    fcvtzs w5, s4
    cmp w5, #2
    b.ne .Lfail
    fmov d10, #2.0                     ; 双精度需要独立的 FMOV (scalar, immediate)
    fmov d11, #8.0
    fcsel d4, d10, d11, ne            ; Z=1 -> ne=false -> d11=8.0
    fcvtzs w5, d4
    cmp w5, #8
    b.ne .Lfail

    ; ---- 3) FCCMP / FCCMPE: 条件不成立用 nzcv 立即数 ----
    fcmp s0, s0                        ; Z=1
    fccmp s0, s1, #5, ne              ; ne=false -> NZCV=5 (Z|V)
    b.ne .Lfail
    fccmpe s0, s1, #0, eq             ; eq=true -> 做 FPCompare(1,2) -> N=1
    b.eq .Lfail
    fccmp d0, d1, #0, al              ; AL 恒真 -> 做 FPCompare
    b.pl .Lfail

    ; ---- 4) FSQRT: 完全平方数, 结果可精确表示 ----
    fmov s6, #16.0
    fsqrt s7, s6                       ; 4.0
    fcvtzs w5, s7
    cmp w5, #4
    b.ne .Lfail
    fmov d6, #16.0
    fsqrt d7, d6                       ; 4.0 (double)
    fcvtzs x5, d7
    cmp x5, #4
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
