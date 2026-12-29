# ukernel 自主开发协议（AI 可执行）

> 目标：让 AI 在 SeltranShell / 终端内，对 ukernel 的四个子系统做**持续的源码级开发**，
> 缺什么自行补齐、有什么 bug 自行修复、真机原生编译回归后投入使用。
> 全部利用 **arm64-v8a 天然环境 + 真 Linux 内核**（终端 Alpine 3.24 aarch64 + proot，
> `--bind=/proc --bind=/sys` 直接可见真内核；`apk add gcc musl-dev python3 binutils` 原生编译）。

## 四大子系统与可改文件

| 子系统 | 源码 | 常见缺口 / bug |
|---|---|---|
| AArch64 汇编 / 解释器 | `src/uk_arm64_asm.c`、`src/uk_arm64.c`、`src/uk_arm64_int.h` | 助记符/编码位图、寻址、SIMD/FP/LSE、ELF64 加载、反汇编 |
| Linux arm64 syscall ABI | `src/ukernel.c` 的 `uk_sys()` | 缺失 syscall 号（如 62 lseek）、fd/偏移/errno 语义、返回类型 |
| AVC 模拟引擎 | `src/ukernel.c` 的 `uk_hook()/uk_avc_raw()`、`uk_audit` | allow/dontaudit/auditallow/neverallow、xperm、permissive、1400 审计 |
| SELinux 策略 / 版本画像 | `tools/ukp_pack.py`、`profiles.json`、`policies/android_base.cil`、`upstream/access_vectors.json` | class/权限集、属性展开、条件布尔、contexts、12 代画像 |
| 真 Linux 6.6 锚定 / KSP / root 直通 / 发行版 | `src/uk_ksp_root.inc`、`src/uk_android_ksp.h`、`src/uk_linux_distros.h`、`src/uk_real_seccomp.h`、`android_ksp.json`、`linux_distros.json` | 12 代 KSP 快照、root 三层判定（DAC/MAC/seccomp）、真实 cBPF 常量、三套发行版画像 |

私有 syscall 号段：1024..1090。其中 1081..1090 来自「真 Linux 6.6 内核锚定」分支增量
（UK_DISTRO / UK_LIBC / UK_KSP_INFO / UK_ROOT_ENTER / UK_ROOT_CAPS / UK_SECCOMP_CHECK /
UK_ROOT_DOMAIN / UK_ROOT_DIRECT_EXEC / UK_ROOT_RESULT / UK_CBPF_RUN），改这些函数改
`src/uk_ksp_root.inc`；CLI 选项 `--distro` / `--root-direct` / `--dump-ksp` /
`--ksp-selftest` / `--real-seccomp-selftest` / `--dump-distros`。

## 闭环命令（SeltranShell `ukernel forge`）

```
ukernel forge env                      # 真机 arm64/内核/SELinux/工具链/当前引擎体检
ukernel forge src                      # 解包源码到 /workspace/ukernel-src/ 并列可改文件
ukernel forge audit                    # 四维缺口与 bug 审计 + 真机内核对照（--json 出机读）
ukernel forge get <file>               # 读源码（相对 ukernel-src 根，如 src/ukernel.c）
ukernel forge patch <file> --b64 <b64> # 写回改后的源码（自动备份 .bak + history.log）
ukernel forge revert [file]            # 回滚到 .bak（不传 file 回滚全部）
ukernel forge diff [file]              # 查看与 .bak 的差异
ukernel forge build                    # 真机 Alpine 原生 gcc -static 编译 → /workspace/ukernel-out/ukernel.new
ukernel forge test [filter]            # 新二进制 --selftest + 精简回归 + 真机内核对照
ukernel forge deploy                   # 验签通过后登记为激活引擎，产出可固化 libukernel.so
ukernel forge status                   # 当前源码改动、激活引擎、产物状态
ukernel forge protocol                 # 本协议
```

终端里 `ukernel forge ...` 等价转发（`sel ukernel forge ...`），与 SeltranShell 共用
`/workspace/ukernel-src/` 与 `/workspace/ukernel-out/`，单一事实源。

## AI 自主迭代流程

1. `ukernel forge env` → 确认 `arm64 / Linux / gcc+python3 就绪`；未就绪按提示在终端 `apk add`。
2. `ukernel forge audit` → 得到「缺什么 / 哪不一致」清单（如 `62(lseek)` 缺口、真机 policyvers 差异）。
3. `ukernel forge get <file>` 读相关实现 → 定位 bug 或缺口 → 写补丁。
4. `ukernel forge patch <file> --b64 <整份文件 base64>` 写回（base64 规避引号/分号/换行拆句）。
5. `ukernel forge build` 真机原生编译 → 验 ELF64 AArch64 + `--selftest`。
6. `ukernel forge test` 跑回归；FAIL 则看诊断改码重复 3~6，直到全绿。
7. `ukernel forge deploy` 投入使用：登记激活引擎 + 产出 `/workspace/ukernel-out/libukernel.so`，
   随下次出包固化进 `jniLibs/arm64-v8a/libukernel.so`。

## 判据（必须全绿才可 deploy）

- 原生编译零错误（`-Wall -Wextra`），产物为 ELF64 AArch64 (e_machine=0xb7)。
- `--selftest` 输出 `SELFTEST OK`。
- `forge test` 回归项全 PASS，且无新增 `-ENOSYS` 误伤。
- 新增 syscall/策略须经 AVC 钩子与 1400 审计一致（不绕过 SELinux 决策）。

## Seccomp cBPF 文本格式与 root/cap 权限边界

`--seccomp <prog.bpf>` 装载可读 cBPF 文本（`#` / `;` 注释，大小写不敏感，编号支持十进制/0x 十六进制）：

```
LD_ABS <off> | LD <off> | LD_B <off> | LD_IMM <k>       ; A = seccomp_data[off] (W=32bit @off, B=8bit)
ALU_AND/ADD/SUB/OR/XOR/LSH/RSH/MUL <k>                  ; A = A op k
JEQ/JGE/JGT/JSET <k> <jt> <jf> | JA <k>                 ; 相对下一条的跳转偏移
RET ALLOW | RET TRAP | RET KILL | RET ERRNO <errno> | RET <0xACTION|DATA>
ALLOW | TRAP | KILL | KILL_PROCESS | ERRNO <errno>      ; 简写 RET
```

`struct seccomp_data`：`+0 nr`、`+4 arch(0xc00000b7)`、`+8 instruction_pointer`、`+16 args[6]`，
常量逐项对齐 `linux/{seccomp,prctl,bpf_common,filter,audit}.h`。多重过滤器按严重度合并
`KILL_PROCESS > KILL_THREAD > TRAP(SIGSYS) > ERRNO > USER_NOTIF > TRACE > LOG > ALLOW`，
**在 syscall 分派之前执行，先于 SELinux AVC**。现行主线为「真 Linux 6.6 主线源码锚定」路线：
动作码 `0x7FFF0000=SECCOMP_RET_ALLOW` / `0x00030000=SECCOMP_RET_TRAP`，
`arm64_app_filter` / `arm64_app_zygote_filter` / `arm64_system_filter` 三类过滤器代际（API26 起 seccomp-bpf、
API30 起分三类），私有 syscall 1081..1090（`UK_DISTRO`/`UK_LIBC`/`UK_KSP_INFO`/`UK_ROOT_ENTER`/
`UK_ROOT_CAPS`/`UK_SECCOMP_CHECK`/`UK_ROOT_DOMAIN`/`UK_ROOT_DIRECT_EXEC`/`UK_ROOT_RESULT`/`UK_CBPF_RUN`）。
CLI 门禁 `--seccomp app|system|none`；兼容旧开关 `--seccomp-auto`(等价 app)、`--seccomp-trace`(出口统计)、
`--seccomp <f.bpf>`(迁移提示)。示例：`examples/real_seccomp.ukl`、`examples/root_direct.ukl`、
`examples/linux_distro.ukl`；矩阵自检 `--real-seccomp-selftest` / `--ksp-selftest` / `--dump-ksp`。

`--root`（兼容旧开关）直通 uid=0 + 全 41 位 capability（`capget(90)/capset(91)/setuid(146)/setresuid(147)` 等），
保持当前 SELinux 域，绕过 Linux DAC 文件权限位；**SELinux AVC 在 root 下仍生效**，
须 CAP_SYS_ADMIN 下 `setenforce 0` 或切换 SELinux 域才放行。`--root-direct`（新路线）做
DAC(uid0+caps 0x2000C6) → MAC(SELinux AVC) → seccomp(代际过滤器) 三层直通判定，进 `u:r:init:s0` 域。

## 为什么「投入使用」可靠（不依赖 root / 不触 W^X）

真机 Android 无 root 时，`untrusted_app` 不能直接 exec `filesDir` 下的新 ELF。
ukernel 自带 **ELF64 AArch64 加载器**，可在当前已签名的 `libukernel.so` 内
**自举解释执行** AI 新编译出的静态 AArch64 ELF（`ukernel --arm64 <ukernel.new>`）；
同时在终端真 Linux 内核环境中，新二进制可直接作为原生 arm64 程序验证。
成果落 `/workspace/ukernel-out/libukernel.so`，与项目 `scripts/build-ukernel-android.sh`
产物同格式，一键同步即可随 APK 固化。

## 边界（诚实）

- 这是用户态 ABI 仿真 + 策略解释器，不加载真驱动、不接管真机 syscall、不读真机 `/sys/fs/selinux/policy`
  （只读 `enforce`/`policyvers` 做对照；策略主体仍是 UKP v1）。
- 统一内存 64KB、500 万步上限、perm 池 ≤64、属性 ≤64；A64 为按官方位图的子集；
  SME/ZA 与可变 VL SVE 未实现。
- 改 `src/` 后必须 `forge build` 重编，否则运行的仍是旧二进制（同 anbash 血训）。
