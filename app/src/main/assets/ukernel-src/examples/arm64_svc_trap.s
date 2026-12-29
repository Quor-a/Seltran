; arm64_svc_trap.s — 「按 PC 区间拦截 SVC + 用户态内核替身」端到端验证
; 用法: ./build/ukernel --api 37 --arm64 --arm64-guest-trap 0x100:0x400 examples/arm64_svc_trap.s
;
; 思路借鉴 iDroid (tiann/iDroid, GPL-3.0) 的 kernel/signals.cpp::install_seccomp:
; seccomp 过滤器只看 instruction_pointer 是否落在 guest 代码区间, 不看调用号;
; 命中后由 ikernel 按 kernel/trap.h 的 x16 规则应答 (platform/Mach/BSD)。
; 本示例把 [0x100,0x400) 当作 guest 代码区, 其余地址走常规宿主 svc (uk_sys)。
; 区间内用 XNU 的 svc #0x80 + x16 调用号, 区间外用 Linux 风格 x8 调用号。
; 任一断言失败打印 guest-trap=FAIL 并 exit(1); 全过打印 guest-trap=OK。

.str ok_s   "guest-trap=OK\n"
.str fail_s "guest-trap=FAIL\n"

_start:
    b .Lguest
.align 256                  ; 0x100: guest 区起点

.Lguest:                    ; ---- [0x100,0x400) 由用户态替身应答 ----
    ; 1) platform call: x16=0x80000000, x3=2 (set cthread), x0=0x1234
    mov x16, #0x80000000
    mov x3, #2
    mov x0, #0x1234
    svc #0x80
    ; 2) x3=3 (get cthread) -> x0 应回 0x1234
    mov x3, #3
    mov x0, #0
    svc #0x80
    mov x10, #0x1234
    cmp x0, x10
    b.ne .Lfail
    ; 3) Mach trap -x16=-31 (mach_msg 号) 未实现 -> KERN_NOT_SUPPORTED=45, C 清零
    ;    (第二阶段: 未知/未实现 Mach trap 不再假成功回 KERN_SUCCESS)
    movn x16, #30
    mov x0, #99
    svc #0x80
    b.cs .Lfail          ; Mach trap 不置 C (必须在 cmp 之前查, cmp 会改 C)
    mov x10, #45
    cmp x0, x10
    b.ne .Lfail
    ; 4) 直接 BSD: x16=20 (getpid) -> 与 SVC 路径同一 pid (默认 1000)
    mov x16, #20
    svc #0x80
    mov x10, #1000
    cmp x0, x10
    b.ne .Lfail
    ; 5) indirect BSD: x16=0, 号在 x0=20, 参数从 x1
    mov x16, #0
    mov x0, #20
    svc #0x80
    mov x10, #1000
    cmp x0, x10
    b.ne .Lfail
    ; 6) 未知 BSD -> errno 78 (ENOSYS), PSTATE.C=1
    mov x16, #999
    svc #0x80
    b.cc .Lfail          ; 错误路径必须置 C (同样要在 cmp 之前查)
    mov x10, #78
    cmp x0, x10
    b.ne .Lfail
    ; 7) ARM 时间 trap -3 -> 递增 tick (首个为 1)
    movn x16, #2
    svc #0x80
    mov x10, #1
    cmp x0, x10
    b.ne .Lfail
    b .Ldone
.align 1024                 ; 0x400: 回到 host 区

.Ldone:                     ; ---- 区间外: 回落 cf->svc (uk_sys Linux ABI) ----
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
