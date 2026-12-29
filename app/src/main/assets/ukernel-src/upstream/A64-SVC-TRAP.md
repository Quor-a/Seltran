# seccomp 式 PC 区间 trap 与 XNU x16 分派（教学子集）

## 缘起

本轮把 **tiann/iDroid 的完整源码**（1412 个文件，`iDroid-main.zip`）下载到沙盒
并逐个读了关键实现。`kernel/signals.cpp:2304 install_seccomp()` 与
`kernel/trap.h` / `kernel/trap.cpp` 揭示了一个很干净的设计：

> **过滤器只看系统调用指令的地址，不看调用号**；命中 guest 代码区间的
> `svc #0x80` 全部交给用户态内核替身，由 `x16` 按 XNU `handle_svc` 的约定
> 分派到 platform call / Mach trap / BSD syscall。

这与本项目 `uk_arm64_conf` 已有的 `svc` 回调接线天然对齐，于是把它做成一个
可验证的教学子集，作为「分析 iDroid 怎么写的」之后的落地增量。

## iDroid 的真实写法（本地源码核对）

`kernel/signals.cpp:2304`，只有 5 条 BPF 指令：

```cpp
BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(seccomp_data, instruction_pointer)+4),
BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K, (uint32_t)(vm::kGuestLo>>32), 0, 2),
BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K, (uint32_t)(vm::guest_hi()>>32), 1, 0),
BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_TRAP),
BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW),
```

`PR_SET_NO_NEW_PRIVS` + `SECCOMP_FILTER_FLAG_TSYNC` 装载；
`vm.h` 里 `kGuestLo=0x100000000`(4 GiB)、`kGuestHiDefault=0x1800000000`(96 GiB)。
`SECCOMP_RET_TRAP` 触发 SIGSYS，`kernel/signals.cpp` 的信号处理里调
`trap::dispatch(uc)`；`kernel/trap.h` 写明 x16 的四类分派：

```
0x80000000  platform call (x3=2 set cthread / 3 get cthread)
负数        Mach trap，号 = -x16，kern_return_t 回 x0
0           indirect BSD，号在 x0，参数从 x1
正数        直接 BSD，号在 x16；出错置 PSTATE.C 且 x0=errno
```

`trap.cpp::call()` 里 `kCarry = 1ull<<29`：成功清 C 并写 `x0=v0, x1=v1`，
失败置 C 并写 `x0=errno`；还处理 `EINTR` 可重启、`sigreturn`、
ARM 时间 trap `-3/-4`。性能上，`loader.cpp::patch_shared_cache_fast_svc()`
把共享缓存里 >99% 的 `svc #0x80` 原地改成 `b thunk_i`，跳板直接进
`idroid_fast_svc_entry` → `trap::dispatch()`，绕开 seccomp/SIGSYS。

## 本项目的教学实现

新增接口（`src/uk_arm64.h`）：

```c
typedef int32_t (*uk_arm64_trap)(void *opaque, uint64_t *x, uint64_t pc,
                                 uint32_t *nzcv, int *halt, int *exitcode);
/* conf: */ uk_arm64_trap trap; uint64_t trap_lo, trap_hi;
```

`src/uk_arm64.c` 的 SVC 分支（与 iDroid 一样**只比较 PC**）：

```c
if (cf->trap && c->pc >= cf->trap_lo && c->pc < cf->trap_hi) {
    int tr = cf->trap(cf->opaque, x, c->pc, &c->f, halt, exitcode);
    if (tr < 0) { why = "guest trap failed"; goto bad; }
    if (tr > 0) goto done;         /* 已应答, 不回落 */
}
/* 区间外 / 未应答: 常规宿主 ABI, x8 -> cf->svc -> uk_sys */
```

返回 `1=已应答 / 0=回落 svc / -1=失败`；`nzcv` 用的是
`uk_arm64_int.h` 的低位 `F_N/F_Z/F_C/F_V` 掩码（iDroid 用 `pstate` bit29 的 C）。

`src/ukernel.c::a64_guest_trap()` 按 `trap.h` 四类规则应答：

| x16 | 教学应答 |
|---|---|
| `0x80000000` | platform call：`x3=2` 存 tsd 并写 `x18`；`x3=3` 回读；其它 `EINVAL` |
| 负数 | Mach trap：`-3/-4` 返回递增 tick，其余 `KERN_SUCCESS=0`，不置 C |
| `0` | indirect BSD：号取 `x0`，参数从 `x1` |
| 正数 | 直接 BSD：`1=exit`、`4=write`(只回报长度)、`20=getpid`→教学哨兵 2026，未知号 `ENOSYS=78` 且置 C |

CLI：`--arm64-guest-trap LO:HI`，结束时把分类计数打到 stderr：

```
arm64: guest-trap [0x100,0x400) total=7 platform=2 mach=2 bsd=2 indirect=1 tsd=0x1234
```

`examples/arm64_svc_trap.s` 用 `.align 256`/`.align 1024` 把镜像切成
`[0x100,0x400)` 的 guest 区与 `>=0x400` 的 host 区；guest 区用
`svc #0x80` + x16 号断言 7 次调用，host 区用 `svc #0` + x8 号走
`uk_sys` 输出 `guest-trap=OK/FAIL`。断言里刻意把 `b.cs`/`b.cc` 放在
`cmp` **之前**——`cmp` 自己会改 C 位，这个坑在写示例时真实踩到并修正。

## 验证

`tests/run_tests.sh` 新增 6 项：

- 端到端 `guest-trap=OK`，分类计数精确等于 7/2/2/2/1 与 `tsd=0x1234`
- 关闭 `--arm64-guest-trap`：guest 区 SVC 回落常规 svc，断言按预期 `FAIL` 且非零退出
- 区间改成 `[0x500,0x600)`（不含 guest 代码）：`total=0` 且 `FAIL`，证明判定只看 PC

## 边界（不假装实现）

- 没有真 `seccomp`/BPF、`SIGSYS` 信号栈、`rt_sigreturn`、TSYNC、NO_NEW_PRIVS；
  本解释器本来就在用户态逐条取指执行，"拦截"是一次普通的分支判定。
- 没有 `fast-svc` 二进制改写（不加载 dyld shared cache，不改写了的机器码）。
- BSD/Mach 只实现了可断言的最小表：**没有 Mach IPC（ports/messages/MIG）、
  kqueue、pthread workqueue、IOKit、fileport、共享内存 arena**，也
  没有 fork 出的真实 Linux 进程——那是 iDroid 里几千倍规模的部分。
- `write` 只回报长度不做宿主 IO；`getpid` 返回教学哨兵 2026；`exit` 直接置 halt。
- 不加载 Apple 固件，也不涉及任何 Apple 代码/许可问题。

一句话：这轮复刻的是 **iDroid 的"按指令地址分流 + x16 应答"这一层骨架**，
用来说明"内核替身"的最小可行形态，而不是复刻 XNU 语义本身。
