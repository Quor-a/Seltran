# android-ukernel

> **唯一目标 ABI：`arm64-v8a`（Android / AArch64）。**
> 本项目从头到尾是 arm64 项目：A64 机器码解释器与文本汇编器按 Arm DDI 0487/0602
> 官方位图发射真实 32 位 A64 编码；用户态内核用 Linux **arm64 `asm-generic`**
> syscall 编号；ELF 加载器是 **ELF64 AArch64 + AAELF64 RELA**；JNI 共享库产出只
> 面向 `arm64-v8a`。
>
> **x86 只出现在「宿主开发机与工具链」里，不是目标、不是交付口径**：
> `build/ukernel`（x86-64 ELF）是开发期在沙盒宿主上跑回归的自测二进制；
> `build/jni/libukernel_jni.so`、`jni_harness` 是 mock JNIEnv 的宿主契约自测；
> `tools/setup_qemu_aarch64.sh` 解包的是 amd64 宿主交叉 binutils 与
> `qemu-aarch64-static`（产出仍是 AArch64 ELF）。真正面向目标的产物由
> `build_android.sh`（NDK `aarch64-linux-android`）与
> `tools/build_arm64_v8a_probe.sh` 产出，后者生成的
> `build/arm64-v8a/ukernel-aarch64-probe.elf` 经 `file` 校验为 **ARM aarch64**。

**一个跑在 Android 用户层、不需要 root、不需要内核模块、不需要刷机的「解释器 + 内核」原型。**
它把 Android 8（API 26）到 Android 17（API 37）的内核/GKI/SELinux 版本差异做成运行时画像，
工程里同时实现（核心 C 代码以 C99 为主，但实际依赖 POSIX `regex.h`/`strtok_r`、编译器 `__int128`/`__attribute__` 扩展，JNI 构建另链接 Rust staticlib；配套 Python 工具链）：

1. **双解释器**：① 文本汇编 → 32 位字节码 → 16 寄存器 VM（call/ret、栈、循环、除模、字符串/内存指令）；
   ② **标准 AArch64 (ARMv8-A A64) 机器码解释器**：文本汇编成真实 32 位指令、可导出 raw bin、反汇编与逐条 trace，
   `SVC` 直接复用同一套内核 ABI（`x8`=号、`x0..x5`=参数）。
2. **用户态内核**：Linux arm64 `asm-generic` 系统调用子集的 ABI 仿真（fd 表、内存文件系统、进程上下文、
   uname/getpid/getrandom/clock_gettime、execve 式程序替换），返回 `-errno`。
3. **SELinux 策略解释器**：加载编译后的策略，做属性展开、条件布尔、AVC allow/dontaudit/auditallow、
   neverallow 静态校验，enforcing/permissive 切换，并输出 `type=1400 ... avc: denied` 审计。
   每个对象访问（openat/read/write/execve/setcon，以及 binder、属性、keystore2、memfd、hwservice 钩子）
   都经过 AVC 决策。
4. **版本画像**：12 代 Android 的内核分支、GKI、PLATFORM_SEPOLICY_VERSION、policyvers、class 集与特性，
   程序可通过私有 syscall 直接查询。
5. **上游策略定义快照 + 策略工具链**：`upstream/` 存放按 AOSP 官方 `access_vectors` /
   `security_classes` 语法整理的片段快照，编译期用它校验 class/权限名；配套 CIL → UKP 编译器、
   UKP → CIL 反汇编器、完整性校验器、12 代差异/演进矩阵工具。
6. **libsepol kernel policydb 探测与导入**：`sepolicy_probe.py` 按官方 `policydb_read` 的字段顺序
   读取真机策略头部并与 12 代画像对照，`--body` 逐段解析到 `type_attr_map`；
   `import_sepolicy.py` 把 TE 规则/符号表/条件节点/属性映射/路径标签转成 CIL → UKP，闭环接回解释器。

纯标准 C，无第三方依赖；用 NDK 交叉编译后可直接 `adb shell` 执行。

---

## 快速开始

```sh
# 宿主验证（gcc 直编；有 cmake 时 cmake -S . -B build 亦可）
python3 tools/extract_av.py                 # 从快照生成 upstream/access_vectors.json
python3 tools/gen_profiles.py
python3 tools/ukp_pack.py --all policies/android_base.cil -o build/policies
cp build/policies/android*.ukp policies/          # 同步默认策略路径
gcc -std=c99 -O2 -Isrc -o build/ukernel src/ukernel.c src/uk_arm64.c src/uk_arm64_asm.c -lm
./build/ukernel --dump                    # 打印 12 代版本表
./build/ukernel --selftest                # 内建自检（含 A64 黄金编码核对）
./build/ukernel --api 37 examples/hello.ukl
./build/ukernel --api 37 examples/cross_version.ukl
./build/ukernel --api 37 --allow-control examples/selinux_demo.ukl
./build/ukernel --api 37 --allow-control examples/hooks_demo.ukl
./build/ukernel --api 37 examples/aosp_hooks.ukl
./build/ukernel --api 37 --arm64 examples/arm64_hello.s          # 真实 A64 机器码
./build/ukernel --api 37 --arm64 examples/arm64_alu.s            # 指令覆盖自检
./build/ukernel --api 37 --arm64 examples/arm64_atomics.s        # LSE 原子 / 独占 / CAS
./build/ukernel --api 37 --arm64 examples/arm64_modi.s            # AdvSIMD modified immediate
./build/ukernel --api 37 --arm64 examples/arm64_shift_narrow.s    # AdvSIMD shift right narrow
./build/ukernel --api 37 --arm64 examples/arm64_shift_long.s      # AdvSIMD shift left long
./build/ukernel --api 37 --arm64 examples/arm64_permute_tbl.s    # AdvSIMD permute/TBL/TBX
./build/ukernel --api 37 --arm64 examples/arm64_ext_dup_abd.s    # AdvSIMD EXT/DUP/ABD/FABD
./build/ukernel --api 37 --arm64 examples/arm64_three_different.s  # AdvSIMD widening/narrowing
./build/ukernel --api 37 --arm64 examples/arm64_two_reg_misc.s     # AdvSIMD two-reg misc
./build/ukernel --arm64 --arm64-dis examples/arm64_hello.s       # 反汇编
./build/ukernel --arm64 --arm64-emit out.bin examples/arm64_hello.s
./build/ukernel --arm64 --arm64-bin --arm64-entry 0x70 out.bin   # 装载 raw 镜像
./build/ukernel --api 37 --arm64 tests/arm64_elf_pie.elf         # ELF64 AArch64: PT_LOAD/PT_DYNAMIC/RELA
./build/ukernel --api 37 --arm64 --arm64-elf-bias 0x4000 tests/arm64_elf_pie.elf
./build/ukernel --api 37 --arm64 examples/arm64_crypto.s            # AdvSIMD crypto 31 助记符
./build/ukernel --api 37 --arm64 examples/arm64_fp_rounding.s       # 270 条 IEEE-754 正确舍入校准
python3 tools/jni_contract_check.py                     # JNI 桥静态契约校验
python3 tools/a64_semantic_diff.py --qemu --require-qemu  # QEMU 三方语义差分
python3 tools/a64_sve_diff.py                           # SVE 三方差分 (需 QEMU/交叉工具链)
# libsepol kernel policydb 探测与导入（用官方格式夹具做可复核输入）
python3 tools/make_sepolicy_fixture.py build/sepolicy_fixture.bin
python3 tools/sepolicy_probe.py --body build/sepolicy_fixture.bin     # 真机换成 /sys/fs/selinux/policy
python3 tools/import_sepolicy.py --api 30 --to-cil imported.cil --to-ukp imported.ukp build/sepolicy_fixture.bin
./build/ukernel --api 30 --policy imported.ukp examples/hello.ukl
./build/ukernel --api 30 --policy imported.ukp examples/imported_policy.ukl  # 属性展开语义验证
./build/ukernel --api 30 --policy imported.ukp --allow-control examples/xperm_demo.ukl        # 扩展权限语义验证
python3 tools/ukp_pack.py --api 37 \
    --property-contexts policies/property_contexts --keystore2-contexts policies/keystore2_key_contexts \
    -o policies/android37_full.ukp
./build/ukernel --api 37 --policy policies/android37_full.ukp --allow-control examples/property_contexts_demo.ukl
./build/ukernel --api 37 --policy policies/android37_full.ukp --allow-control examples/aosp_contexts_demo.ukl
./build/ukernel --api 30 --policy imported.ukp examples/filename_trans_demo.ukl  # filename_trans 决策
# 附加真机等价的 file_contexts.bin 路径标签
python3 tools/import_sepolicy.py --api 30 --file-contexts-bin policies/file_contexts.bin     --to-ukp imported_fc.ukp build/sepolicy_fixture.bin
./build/ukernel --api 37 --policy policies/android37_full.ukp examples/keystore2_namespace_demo.ukl
./build/ukernel --api 30 --policy imported_fc.ukp examples/file_contexts_regex_demo.ukl
make test                                # 一键构建+端到端回归 (项数随工具链而变, 缺失工具链的断言显式 SKIP)
```

```sh
# 上游定义校验与策略工具链
python3 tools/extract_av.py --summary
python3 tools/extract_av.py --check policies/android_base.cil
python3 tools/ukp_dump.py --summary policies/android37.ukp
python3 tools/ukp_dump.py --check policies/android37.ukp      # 引用完整性
python3 tools/ukp_dump.py policies/android37.ukp > round.cil  # 反汇编
python3 tools/ukp_pack.py --api 37 -o round.ukp round.cil     # 再编译（闭环）
python3 tools/ukp_diff.py policies/android26.ukp policies/android37.ukp
python3 tools/ukp_diff.py --matrix policies/                  # 12 代演进矩阵
python3 tools/property_contexts.py --selftest                 # AOSP 属性上下文/类型官方语义
python3 tools/property_contexts.py --lookup ro.audio.status.foo policies/property_contexts
python3 tools/keystore2_contexts.py --selftest                 # AOSP keystore2 命名空间官方语义
python3 tools/keystore2_contexts.py --lookup 102 policies/keystore2_key_contexts
python3 tools/ukp_dump.py --check policies/android37_full.ukp  # flags=13 PROPCTX+KS2CTX 尾段
```

```sh
# Android 设备 / Termux
export ANDROID_NDK_HOME=/path/to/ndk
sh build_android.sh              # 产出 build/android/ukernel-arm64-v8a (唯一目标 ABI)
adb push build/android/ukernel-arm64-v8a /data/local/tmp/ukernel
adb push policies/android37.ukp /data/local/tmp/
adb push examples/aosp_hooks.ukl /data/local/tmp/
adb shell chmod +x /data/local/tmp/ukernel
adb shell /data/local/tmp/ukernel --api 37 --policy /data/local/tmp/android37.ukp /data/local/tmp/aosp_hooks.ukl
```

命令行：`ukernel [--api 26..37] [--policy x.ukp] [--permissive] [--verbose] <program.ukl>`，
或 `ukernel --arm64 [--arm64-bin --arm64-entry 0x..] [--arm64-trace] [--arm64-dis] <program.s|program.bin|program.elf>`，
`\x7fELF` 魔数自动切到 ELF 加载器（也可 `--arm64-elf` 强制、`--arm64-elf-bias` 指定 ET_DYN 基址），
另有 `--arm64-emit out.bin`、`--dump`、`--selftest`、`--help`。不传 `--policy` 时按 API 自动找 `policies/androidNN.ukp`。

设备侧同样可直接跑 A64 汇编：`adb shell /data/local/tmp/ukernel --api 37 --arm64 /data/local/tmp/arm64_hello.s`。

---

## 架构与数据流

```
真机 sepolicy / precompiled_sepolicy ──sepolicy_probe.py──> policydb 头部摘要 + 画像对照
        │ import_sepolicy.py (policydb → CIL)                       │
        └──────────────────────────> ukp_pack.py ──> UKP ──> ukernel --policy
AOSP 官方页面检索 ──> upstream/*.snapshot ──extract_av.py──> access_vectors.json
                                                            │ (class/权限名校验)
.ukl 文本 ──内建汇编器──> 字节码 ──VM 解释器──┐
                                                  │ SYSCALL(r8=号, r0..r5=参数)
.s 文本 ──A64 汇编器──> 32 位 A64 指令 ──A64 解释器──┘
   │                         │
   ├─ --arm64-emit -> raw .bin ── --arm64-bin 装载
   └─ --arm64-dis / --arm64-trace 反汇编与逐条执行痕迹
                         ┌──────────────────────┴──────────────────────┐
                         ▼                                             ▼
              Linux arm64 syscall 仿真                    私有 syscall 1024..1091（1081..1091 能力面）
        (read/write/openat/close/uname/getpid/...)      (AVC_QUERY/SETBOOL/ENFORCE/
                         │                              GETAPI/GETKVER/FEATURE/EXEC/
                         │                              10 个安卓专属 class 钩子...)
                         ▼
              AVC 钩子 ←→ UKP 策略 (类型/属性/类/权限/布尔/条件规则/上下文/路径标签/四个可选尾段)
                         │
                         ▼
              memfs 文件标签 + 进程上下文 + 1400 审计日志
```

`tools/ukp_pack.py` 把 AOSP 风格 CIL 子集（`type`/`attribute`/`typeattributeset`/`class`/
`allow`/`neverallow`/`allowxperm`/`typetransition`/`boolean`/`if`/`filecon`/`propertycon`/`keystore2keycon`/`context`）编译成 UKP v1 二进制策略；
`--api N` 从 `profiles.json` 注入该版本的 class 集、type 集、policyvers 与特性条件规则，
12 代 `.ukp` 按版本画像生成，但相邻代际内容可能相同（实测 14 个 ukp 文件只有 7 个不同 MD5：26-28、29-30、31-33、34-36 各同组，37 与 full/prop 变体各异；例：只有 API 31+ 有 `keystore2_key`，只有 API 37 有 `memfd_file`）。
权限池取自「CIL 声明 + 版本规则实际用到的权限」与 AOSP 官方权限表的交集（≤64，uint64 位图）。
`tools/ukp_dump.py` 可把 UKP 还原成 CIL，形成 **编译 → 反编译 → 再编译** 的验证闭环。

## 指令与系统调用（摘要）

| 类别 | 内容 |
|---|---|
| VM 指令 | loadi/mov/add/sub/mul/div/mod/and/or/xor/shl/shr, 立即数版, cmp, jmp/jz/jnz/jg/jl, call/ret, push/pop, load/store/loadw/storew, syscall, halt |
| A64 指令 | MOVZ/MOVK/MOVN、ADD/SUB/ADDS/SUBS/CMP/CMN（立即数/移位/扩展寄存器）、ADC/SBC/NGC/CCMP/CCMN、NEG/MVN 别名、AND/ORR/EOR/ANDS/TST、UBFM/SBFM 别名（LSL/LSR/ASR）、CSEL/CSET/TBZ/CBZ、MADD/MSUB/MUL/UDIV/SDIV、B/BL/B.cond/RET/BR/BLR、LDR/STR 各类寻址与 LDP/STP/LDR literal、ADR/ADRP、SVC/HLT、hint 家族（NOP/YIELD/WFE/WFI/SEV/SEVL/ESB/CSDB/CLREX/SSBB/PSSBB）、DMB/DSB/ISB、PRFM/PRFUM、DC ZVA/CVAU/CVAC/CIVAC/CVAP/CVADP、IC IVAU/IALLU/IALLUIS、MRS/MSR 子集（NZCV/DAIF/FPCR/FPSR 真存储，CurrentEL/CTR_EL0/DCZID_EL0/CNTFRQ_EL0/CNTVCT_EL0 合成只读值）、MOV lane 别名（INS/UMOV） |
| A64 原子 | ARMv8.1 FEAT_LSE：LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP（含 a/l/al 与 ST* 别名、B/H/W/X 尺寸）、LDXR/STXR/LDAXR/STLXR 独占监视器、CAS/CASA/CASL/CASAL |
| Linux ABI | 17 getcwd, 23 dup, 24 dup3, 25 fcntl, 35 unlinkat, 46 ftruncate, 48 faccessat, 56 openat, 57 close, 62 lseek, 63 read, 64 write, 65 readv, 66 writev, 67 pread64, 68 pwrite64, 79 newfstatat, 80 fstat, 93/94 exit, 96 set_tid_address, 101 nanosleep, 113 clock_gettime, 124 sched_yield, 153 times, 160 uname, 166 umask, 167 prctl(PR_SET/GET_NAME), 168 getcpu, 169 gettimeofday, 172 getpid, 173 getppid, 174 getuid, 175 geteuid, 176 getgid, 177 getegid, 178 gettid, 179 sysinfo, 214 brk, 215 munmap, 222 mmap, 226 mprotect, 278 getrandom；29 ioctl/34 mkdirat/61 wait4 明确 `-ENOSYS` 不假成功 |
| 策略/画像 | 1024 GETCTX, 1025 SETCTX, 1026 AVC_QUERY, 1027 SETBOOL, 1028 GETBOOL, 1029 AUDIT, 1030 GETAPI, 1031 POLICYVERS, 1032 ENFORCE, 1033 EXEC, 1034 CHCON, 1035 CLASSID, 1036 PERMID, 1037 GETKVER, 1038 FEATURE, 1039 GETSEPOL |
| 安卓钩子 | 1040 AVC_CHECK, 1041 BINDER_TRANSACTION, 1042 SET_PROP, 1043 KEYSTORE2_USE, 1044 MEMFD_CREATE, 1045 HWSERVICE_FIND, 1046 GET_PROP, 1047 KEYSTORE2_LOOKUP, 1048 BINDER_SET_CONTEXT_MGR, 1049 SERVICE_FIND |
| 扩展权限 | 1050 AVC_XPERM_CHECK(tcontext, class, ioctl_cmd) — `driver<<8|bit` 的 256 位位图决策 + 1400 审计 |
| 属性上下文 | 1051 PROP_CONTEXT(name, buf, cap)、1052 SET_PROP(name, value) — AOSP `property_contexts` 的 exact/最长 prefix/catchall 查找 + 类型/枚举强制校验，再用查到的标签做 `property_service:set` 决策 |
| keystore2 命名空间 | 1053 KS2_CONTEXT(ns, buf, cap)、1054 KEYSTORE2_LOOKUP(ns) — AOSP `keystore2_key_contexts` 的整数命名空间精确查标签，再做 `keystore2_key:get_info` 决策 |
| 文件名转换 | 1055 NAMETRANS(sctx, tctx, cls, name, buf, cap) — 按内核 `filename_compute_type` 的 (ttype,tclass,name)+源类型查表，返回 `otype` 的上下文串 |
| keystore2 派生 | 1056 KS2_KEYDESC(domain, uid, nspace, buf, cap) — 按 `permission.rs` 的 target_context 选择 + UID/AID 派生，返回目标上下文串 |
| 文件上下文 | 1057 FCONTEXT(path, buf, cap) — `label_file` 的 exact/最长 prefix/后缀/真实正则四模式查标签，返回上下文串 |

约定：`r8` = 系统调用号，`r0..r5` = 参数，`r0` = 返回值（负数为 `-errno`），`r14` = 比较标志。

Linux ABI 语义（第二阶段做真）：`brk` 真堆顶管理（增长清零、非法地址返回旧顶）；
`mmap` 仅匿名映射真分配（自客体内存顶向下、页对齐、清零、区域表记录），文件映射明确
`-ENOSYS`，`MAP_FIXED` 须落在空闲区，`munmap` 须整区匹配（部分解除明确 `-EINVAL`），
`mprotect` 记录 prot 但 VM load/store 不强制执行（已知限制）；`fstat/newfstatat` 按
asm-generic `struct stat` 128 字节布局填真实 size/mode/uid/gid（时间戳为宿主实时钟近似，
memfs 不跟踪 mtime）；`clock_gettime` 读宿主真时钟（REALTIME/MONOTONIC/CPU/BOOTTIME，
未知 id `-EINVAL`）；`getrandom` 默认读宿主 `/dev/urandom`，flags 按 man 校验
（未知位与 `GRND_RANDOM|GRND_INSECURE` 组合 `-EINVAL`），仅当宿主显式设置环境变量
`UK_SEED` 时才用确定性 LCG（供测试复现，生产勿设）；`uname` 真 `utsname` 6×65 布局；
`openat` 校验 `O_ACCMODE/O_CREAT|O_EXCL/O_DIRECTORY`、dirfd 相对路径、超长路径
`-ENAMETOOLONG`、失败回滚创建副作用；`read/write` 校验访问模式与 `O_APPEND`。
VM 栈溢出/空 pop 以退出码 125 故障停机，不再静默丢弃。
`.str name "text"` 定义字符串符号，`@name` 取其地址；`.file "path" "ctx" "content"` 预置带标签的 memfs 文件。

### 安卓钩子与 AOSP 语义

| syscall | 实际发生的 AVC 检查 | 典型结果（API 37, untrusted_app） |
|---|---|---|
| SET_PROP | `system_prop:property_service set` | `-EACCES`，1400 审计 |
| GET_PROP | `system_prop:file read/getattr` | 放行（AOSP 读属性不走 property_service） |
| AVC_CHECK | 任意 `(tcontext, class, permission)` | 由策略决定 |
| AVC_XPERM_CHECK | 基础 `ioctl` 权限 + `allowxperm` 扩展位图 | 位图内放行、位图外 `-EACCES`，permissive 放行 |
| SET_PROP | AOSP type 强制校验 → `property_contexts` 标签 → `property_service:set` | 非法值 `-EINVAL`（先于 AVC），合法值 untrusted_app 拒绝、init 放行 |
| KEYSTORE2_LOOKUP | 整数 namespace → `keystore2_key_contexts` 标签 → `keystore2_key:get_info` | 未定义 namespace `-ENOENT`；shell_key 在 init 下放行 |
| KS2_KEYDESC | APP 改写成 caller_uid / SELINUX 查表 / GRANT 不走 check_access | `wifi_key`、`u:r:keystore:s0`；伪造 nspace `-EACCES` |
| FCONTEXT | exact → 最长 prefix → 后缀 → `^...$` 正则（最具体者优先） | `/system/etc/(.*)?` 命中 `system_file`；未命中走 ctx0 兜底 |
| NAMETRANS | `filename_trans` 表 (ttype,tclass,name)+stype → otype 标签 | 命中 `system_data_file`；名字/class/源类型不符 `-ENOENT` |
| BINDER_TRANSACTION | `binder call/transfer` + `fd use` | 放行 |
| BINDER_SET_CONTEXT_MGR | `binder set_context_mgr` | 拒绝（仅 servicemanager） |
| HWSERVICE_FIND | `hwservice_manager find` | 放行 |
| SERVICE_FIND | `service_manager find` | 放行 |
| KEYSTORE2_USE | `keystore2_key use`（条件布尔 `uk_keystore2`） | 布尔关 → `-EACCES`，开 → 0 |
| KEYSTORE2_LOOKUP | `keystore2_key get_info` | 拒绝（仅 coredomain） |
| MEMFD_CREATE | `memfd_file create/map`（条件布尔 `uk_memfd_enabled`） | 布尔关 → `-EACCES`，开 → 0 |

在 API 26 上 `keystore2_key` / `memfd_file` 类不存在，对应钩子直接返回 `-ENOSYS(38)`，
这正是版本画像落到策略决策上的效果。

## libsepol 真机策略探测与导入

`tools/policydb.py` 按官方 `security/selinux/ss/policydb.c` / `libsepol` 源码的字段顺序实现
kernel binary policy 解析；配套三个工具：

| 工具 | 作用 |
|---|---|
| `make_sepolicy_fixture.py` | 按官方 compat 表编码 5 份夹具（policyvers 30~34，1060~1198 字节），覆盖 class default_*、ocon_num 演进、紧凑 filename_trans、各版 ocontext 与 COND_XPERMS 条件扩展权限 |
| `sepolicy_probe.py` | 头部严格探测（`--body` 逐段解析到 `type_attr_map`、`--json` 输出结构化摘要），并把 policyvers 与 12 代画像对照 |
| `property_contexts.py` | AOSP `property_contexts` 文本解析、官方 exact/最长 prefix/catchall 查找、类型/枚举强制校验与 `propertycon` CIL 转换 |
| `keystore2_contexts.py` | AOSP `keystore2_key_contexts` 的整数命名空间解析、UID/AID 派生（`permission.rs`）与 CIL 转换 |
| `file_contexts_bin.py` | libselinux `sefcontext_compile` 二进制格式（magic `0xf97cff8a`、5 个版本宏、stems/regex 数组）解析、PCRE2→POSIX ERE 降级翻译与分类、`filecon` CIL 转换与夹具生成 |
| `import_sepolicy.py` | policydb → CIL → UKP：`avtab datum` 位图还原成 `allow`，`filename_trans` 还原成 `typetransition`，`type_attr_map` 还原成 `typeattributeset`，ocontext/genfs 与可选 `file_contexts.bin` 还原成 `filecon` |

夹具头部与官方格式逐字对应：`8c ff 7c f9` / 长度 7 / `SELinux` / policyvers=30 /
config=0(非 MLS) / sym_num=8 / ocon_num=7。探测输出示例：

```
policyvers  : 30  (XPERMS_IOCTL)
config      : 0x0  non-MLS
policycaps  : 0,1
画像对照    : 本工程 policyvers=30 的代际 API 26, 27, 28
主体解析    : 完成
  te_avtab  : 5 条规则, 1 个条件节点
  逐段      : role_trans=0 role_allow=0 filename_trans=1 genfs=1 range=0
  ocontexts : isid=1 fs=1 port=1 netif=1 node=1 fsuse=1 node6=1 ibpkey=1
  attr_map  : 4 个 ebitmap, 路径标签 5 条, 属性成员 {'3': 2}
  class dflt: dir=(u1,r2,range0,t2) file=(u1,r2,range0,t1)
  消费      : 1237 / 1237 字节 (完整)
```

导入的 UKP 经过 `ukp_dump.py --check`、反汇编→再编译**字节级闭环**，并能被
`ukernel --policy imported.ukp` 直接加载执行；导入的 CIL 也仍通过 AOSP 上游定义校验。
`examples/imported_policy.ukl` 进一步用 `UK_AVC_QUERY` 验证属性展开真正在 AVC 里生效：

```
ATTR_EXPAND(app_data_file -> system_data_file:file read) = 1
DENY(app_data_file -> system_data_file:file write) = 0
```

**诚实边界（详见 `upstream/POLICYDB.md`）**：没有真机 `sepolicy` 文件；但已用官方
`libsepol 3.4` 做**双向交叉验证**（`tools/cross_validate_libsepol.sh`，10 项通过）：
官方 `secilc` 生成的 v33 kernel policy 被本工程解析器完整消费；本工程 v30~v33
夹具被官方 `sepol_policydb_from_image` 接受，官方重新写出的二进制同样被完整消费。
官方源码（3.4 / 3.12.1）逐字段对照后校正了 `POLICYDB_STRING="SE Linux"`(8B)、
kernel policy 各 datum 的字段数、无条件书写的 MLS range/level、compat 表
`ocon_num`、`POLICYDB_VERSION_MAX=35` 与 v35 `NEVERAUDIT` 位图。
**6 个 policyvers 夹具均消费完整**（含官方 v34 `COND_XPERMS`、v35 `NEVERAUDIT`）；
v34/v35 超出系统 libsepol 3.4 的版本上限 33，仅做源码级对照，未做二进制级交叉验证。
本轮补上 `AVTAB_XPERMS` 的 datum 解析与 `allowxperm` 导入，并覆盖 v34
条件扩展权限与 `AVTAB_XPERMS_IOCTLDRIVER`；MLS、constraints、
filename/role/range transitions 的规则内容与 port/node 类 ocontext 仍不导入，
解析器不再中途停止，而是在 `unsupported` 里逐条列出。

## AArch64 解释器

`src/uk_arm64_asm.c` 是两遍文本汇编器，生成的每条指令都是**标准 ARMv8-A A64 编码**（不是自定义字节码），
可用 `objdump -D -b binary -m aarch64` 核对；`src/uk_arm64.c` 逐条解释执行这些指令。
内建自检用 9 条权威编码（`nop`/`ret`/`svc`/`mov x0,#1`/`add x0,x0,#1`/`mov x0,x1`/
`ldr`/`str`/`sub sp,sp,#16`）逐字比对汇编器输出，再跑一段循环+乘除+移位的真实指令流核对解释器。

代码、数据、栈共处调用方提供的 64KB 平坦地址空间，因此 `ADR/ADRP/LDR literal/B/BL` 的 PC 相对语义
与真机一致。`SVC` 前把 `x0..x8` 低 32 位写入 `k->reg[0..8]`，回调 `uk_sys()` 后把结果符号扩展回 `x0`
——**A64 的 `x8` 恰好就是 arm64 Linux 的 syscall 号寄存器**，所以 A64 程序与 `.ukl` 程序共用同一套
Linux ABI、私有 syscall、版本画像、UKP 策略与 `type=1400` 审计，无需任何适配层。

配套选项：`--arm64-emit` 导出 raw 指令镜像、`--arm64-bin --arm64-entry` 装载执行、
`--arm64`/`--arm64-elf` 自动装载 ELF64 AArch64（PT_LOAD 映射、BSS 清零、
PT_DYNAMIC 与 RELA 重定位、dynsym 解析，见 `upstream/A64-ELF.md`）、
`--arm64-dis` 反汇编可执行段、`--arm64-trace` 逐条打印 PC 与反汇编。三个示例：
`arm64_hello.s`（write/私有 syscall/策略拒绝/审计/MOVZ+MOVK/BL 子程序/栈）、
`arm64_alu.s`（栈帧、位运算、条件选择、乘除移位、各类寻址、literal、ADRP、循环，全通过打印 `alu=OK`）、
`arm64_atomics.s`（9 种 LSE opcode、ST* 别名、B/H/W/X 尺寸、acquire/release 变体、
CAS 命中/未命中、LDXR/STXR 监视器成功与被原子写清除后失败，全通过打印 `atomics=OK counter=42`）。
回归里还包含一条针对 `STP/LDP` 的 `imm7` 偏移强断言，曾据此抓出并修正过偏移字段取错位的 bug。

原子类的三组编码位图与 22 条黄金值来自 Arm DDI 0602 位图、LLVM MC
`test/MC/AArch64/armv8.1a-lse.s` 与 ISA Database（逐条列在 `upstream/A64.md`）；
`tests/arm64_lse_golden.s` 与回归脚本逐字比对官方 encoding。解释器用「单 PE 独占监视器 +
读-改-写」近似 `MemAtomic`/`ExclusiveMonitorsPass`， acquire/release 在平坦内存模型下无可见差异，
未实现的 opcode 与 exclusive pair 组明确报错而不静默误执行。

**子集边界**：不含异常级别切换、MMU、可变 VL SVE、exclusive pair（SME/ZA 为教学子集，见下）
（FEAT_SVE 固定 VL=128 教学子集另见 `upstream/A64-SVE.md`）；Advanced SIMD/标量 FP 为按官方
位图落地但语义教学近似的子集（见 `upstream/A64-SIMD-FP.md`）；`wN` 寄存器名可解析且
原子/加载存储按真实位宽处理（其余整数指令仍按 64 位语义）；另支持 ELF64 AArch64 加载（PT_LOAD/PT_DYNAMIC/RELA 子集，DT_NEEDED 仅记录不加载 .so）；无真机 CPU 的时序、缓存、多 PE 内存序与特权行为。

## 上游定义快照带来的修正

把 AOSP 官方定义接入编译期校验后，抓到并修正了两处早期版本的错误：

- `class property_service { set }` —— **只有 `set` 一个权限**。此前策略凭直觉补了 `get`；
  现改为只声明 `set`，读属性改走 `file` 类的 `read/getattr`（对应 AOSP《添加系统属性》里
  `neverallow ... :file no_rw_file_perms` 的语义）。
- **`vndbinder` 不是 SELinux object class**（AOSP `security_classes` 无此项，它是 binder 设备/
  驱动上下文名），已从 12 代画像的 `classes` 中移除。
- `class memfd_file` 的真实定义是 `COMMON_FILE_PERMS + execute_no_trans + entrypoint`
  （内核补丁 `memfd,selinux: call security_inode_init_security_anon`，受 `memfd_class`
  policycap 保护），而非此前硬编码的 5 个权限。
- `keystore2_key` 官方权限集里**没有** `get_state`（那是 `keystore_key`/`keystore2` 的），
  版本规则改用 `get_info`。

编译器现在会在 class/权限名不符合上游定义时直接报错；`# inferred` 类（`binder`、
`service_manager`、`hwservice_manager`）只警告，不伪装成官方原文。

## 目录

```
src/ukernel.c            字节码 VM + 内核 + 策略引擎 + A64 接线（单文件主程序）
src/uk_arm64.h/.c        AArch64 指令解释器（含反汇编）
src/uk_arm64_asm.c       AArch64 文本汇编器 / raw 镜像加载
src/uk_arm64_int.h       两者共用的编码工具（NZCV、位掩码、扩展/移位）
src/uk_profiles.h        由 gen_profiles.py 生成的 12 代版本画像
profiles.json            版本画像源数据
upstream/README.md       上游快照的来源、诚实边界
upstream/POLICYDB.md     libsepol policydb 格式依据、字段顺序与诚实边界
upstream/*.snapshot      AOSP access_vectors / security_classes 片段快照
upstream/access_vectors.json  由 extract_av.py 生成的展开后 class→perms 表
policies/android_base.cil AOSP 风格 CIL 子集策略源
policies/androidNN.ukp    12 个已编译的版本策略
policies/file_contexts.bin  AOSP/libselinux 官方二进制路径标签夹具
tools/extract_av.py      快照解析 / CIL 合规校验
tools/policydb.py        libsepol kernel policydb 二进制解析 + 夹具编码器
tools/sepolicy_probe.py  真机策略头部探测 / 12 代画像对照
tools/import_sepolicy.py policydb → CIL → UKP 导入器
tools/make_sepolicy_fixture.py 按官方格式生成 policydb 回归夹具
tools/ukp_pack.py        CIL → UKP 编译器（按 API 注入版本差异）
tools/ukp_format.py      UKP v1 解析与引用完整性校验模块
tools/ukp_dump.py        UKP → CIL 反汇编器 / 摘要 / --check
tools/ukp_diff.py        两代策略差异与 12 代演进矩阵
tools/property_contexts.py  AOSP property_contexts 解析/官方查找语义/类型校验/CIL 转换
tools/keystore2_contexts.py  AOSP keystore2_key_contexts 命名空间解析/查找/CIL 转换
tools/gen_profiles.py    JSON → C 头文件生成器
examples/*.ukl           17 个字节码 VM 示例（含导入策略/扩展权限/属性上下文/命名空间/文件名转换/UID 派生/正则标签语义验证/能力面 cap_info）
examples/*.s             37 个 AArch64 汇编示例 (含 arm64_sve.s / arm64_sme.s / arm64_int_reduce.s / arm64_int_ops.s)
tests/run_tests.sh       端到端回归（项数随环境工具链而变，SKIP 显式标注）
build/demo_output.txt    全部示例与工具的真实运行输出存档
build_android.sh / jni/  NDK 与 ndk-build 交叉编译脚本
build_jni_arm64.sh      NDK 产出 arm64-v8a 的 libukernel_jni.so (见 upstream/A64-JNI-BRIDGE.md)
tools/setup_qemu_aarch64.sh 可复现 QEMU + 交叉 binutils (见 upstream/A64-QEMU-DIFF.md)
tools/a64_sve_diff.py   SVE 三方差分: 本项目汇编器 / GNU as / QEMU (见 upstream/A64-SVE.md)
tests/arm64_sve_golden.s  30 条 SVE 官方锚点编码夹具
upstream/A64-SVC-TRAP.md  seccomp 式 PC 区间 trap 与 XNU x16 分派 (对照 iDroid 源码)
upstream/RUST-REWRITE-AUDIT.md  Rust 重写适配性全面排查 (分层渐进路线/成本风险/验收裁判)
rust/ + tools/rust_poc_check.py  阶段 0 Rust PoC: staticlib + catch_unwind 契约检查 (16 静态/11 动态断言)
tools/deploy_rust.sh     自行部署 rustc 1.100.1 + cargo + aarch64-linux-android std + cbindgen 0.29.0
tools/crates_mirror_proxy.py  crates 稀疏索引重试代理 (消化镜像偶发 403, 带磁盘缓存)
tools/rust_poc_header.py 无 cbindgen 时的降级/签名校验器 (仓库头由真 cbindgen 生成)
rust/c/poc_probe.c + rust/include/  C+Rust 混合探针与 cbindgen 生成头 (宿主与 QEMU AArch64 双跑)
rust/src/ukp.rs           阶段 1 第一步: Rust 版 UKP v1 解析/引用完整性校验
tools/build_rust_ukp.sh   C 主程序 + Rust UKP 模块混合 CLI (宿主 + NDK AArch64 静态)
tools/rust_ukp_diff.py    UKP v1 三方对拍: Rust / C / Python + 6 类篡改负向对照
tools/rust_avc_diff.py    AVC 决策三方对拍: 327 万组 C/Rust + 768 个 Python 裁判 CASE
tools/rust_ukl_diff.py    AVC 转发后 10 个 .ukl 业务示例与纯 C 逐字对拍
tools/rust_query_diff.py  查询类三方对拍: 2505 个 QCASE + 回退协议专项
rust/src/asm.rs           阶段 1 第四步: Rust 版 ukl 汇编器 (37 OPS / 8 form)
tools/rust_asm_diff.py    汇编器三方对拍: 1435 行 ASM-* + 独立 Python 汇编模型
rust/src/enc.rs           阶段 2 第一步: Rust 版 AArch64 编码内核 (23 个 e_* 位拼装)
rust/src/enc2.rs          阶段 2 第二步: 27 个 SIMD/FP/SVE/SME 编码族 (kind 23..49)
tools/rust_enc_diff.py    编码内核三方对拍: 50 kind / 1934 样本 + 3694 个官方锚点验收
rust/src/parse.rs         阶段 2 第三步: Rust 版汇编前端解析工具集 (7 个函数)
tools/rust_parse_diff.py  前端解析三方对拍: 420 样本 + 独立 Python 解析模型
rust/src/line.rs          阶段 2 第四步: Rust 版行级前端 (注释/标签/数据伪指令)
tools/rust_line_diff.py   行级前端三方对拍: 600 样本 + 独立 Python 行解析模型
rust/src/prep.rs          阶段 2 第五步: Rust 版操作数切分 (prep_ops)
tools/rust_prep_diff.py   操作数切分三方对拍: 435 样本 + 独立 Python 切分模型
rust/src/sym.rs           阶段 2 第六步: Rust 版符号表管理 (sym_add/sym_find)
tools/rust_sym_diff.py    符号表三方对拍: 486 样本 + 独立 Python 符号表模型
rust/src/mnem.rs          阶段 2 第七步: Rust 版助记符查表 (5 张表 + 后缀)
tools/rust_mnem_diff.py   助记符查表三方对拍: 1551 样本 + 独立 Python 表模型
rust/src/instr.rs         阶段 2 第八步: Rust 版指令分派决策第一片 (最终指令字序列)
tools/rust_instr_diff.py  尾部分派三方对拍: 5987 样本 + 独立 Python 决策/编码模型
rust/src/aloop.rs         阶段 2 第十步: Rust 版两遍汇编主循环 (回调式 FFI)
tools/rust_loop_diff.py   主循环三方对拍: 462 文本 + 独立 Python 两遍/行切分模型
rust/src/vparse.rs        阶段 2 第十一步: Rust 版 SIMD 前置组第一片 (perm/tbl/ext/dup)
tools/rust_vprefix_diff.py 前置组三方对拍: 5676 样本 + 独立 Python 解析/编码模型
rust/src/vparse2.rs       阶段 2 第十二步: Rust 版 SIMD 前置组第二片 (abd/fabd/fp3/crypto)
tools/rust_vprefix2_diff.py 前置组第二片三方对拍: 5797 样本 + 独立 Python 解析/编码/格式匹配模型
rust/src/vparse3.rs       阶段 2 第十三步: Rust 版 SIMD 前置组第三片 (3v/misc)
tools/rust_vprefix3_diff.py 前置组第三片三方对拍: 7370 样本 + 独立 Python 表解析/决策模型
rust/src/vparse4.rs       阶段 2 第十四步: Rust 版 SIMD 前置组第四片 (widen/narrow)
tools/rust_vprefix4_diff.py 前置组第四片三方对拍: 7131 样本 + 独立 Python 表/决策/编码模型
rust/src/vparse5.rs       阶段 2 第十五步: Rust 版 SIMD 前置组第五片 (intreduce)
tools/rust_vprefix5_diff.py 前置组第五片三方对拍: 6159 样本 + 独立 Python 表/决策/编码模型
rust/src/vparse6.rs       阶段 2 第十六步: Rust 版 SIMD 前置组第六片 (ldst_lane/ldst_multi)
tools/rust_vprefix6_diff.py 前置组第六片三方对拍: 8089 样本 + 独立 Python 表/决策/编码模型
rust/src/vparse7.rs       阶段 2 第十七步: Rust 版 SVE/SME 前置组
tools/rust_vprefix7_diff.py 前置组第七片三方对拍: 11372 样本 + 独立 Python 表/决策/位拼装模型
rust/src/vparse8.rs       阶段 2 第十八步: Rust 版 SIMD 前置组第八片 (ldst_replicate/intops)
tools/rust_vprefix8_diff.py 前置组第八片三方对拍: 7255 样本 + 独立 Python 表/决策/编码/parse_expr 模型
rust/src/vparse9.rs       阶段 2 第十九步: Rust 版 SIMD 前置组第九片 (modi)
tools/rust_vprefix9_diff.py 前置组第九片三方对拍: 8752 样本 + 独立 Python 决策/编码/浮点展开模型
rust/src/vparse10.rs      阶段 2 第二十步: Rust 版 SIMD 前置组第十片 (asm_simd_fp, 21/21 收官)
tools/rust_vprefix10_diff.py 前置组第十片三方对拍: 17033 样本 + 独立 Python 9 张表/17 个编码公式/决策模型
rust/src/jnijson.rs        阶段 3 第一步: Rust 版 JNI JSON 文本构建层 (10 个 C ABI 入口)
tools/rust_jni_json_diff.py JNI JSON 构建层三方对拍: 2016 样本 + 独立 Python jbuf/转义/字段模型
tools/jni_json_diff_main.c  JNI JSON 层 C/Rust 对拍诊断入口 (按需编译)
rust/src/jnicap.rs          阶段 3 第二步: Rust 版 JNI 输出捕获层 (6 个 C ABI 入口)
tools/rust_jni_capture_diff.py JNI 输出捕获层三方对拍: 794 样本 + 独立 Python 64KB 截断/fread 模型
tools/jni_capture_diff_main.c JNI 捕获层 C/Rust 对拍诊断入口 (按需编译)
rust/src/jnitail.rs         阶段 3 第三步: Rust 版 JNI 返回 JSON 尾部字段编排
tools/rust_jni_tail_diff.py JNI 尾部字段编排三方对拍: 1210 样本 + 独立 Python 字段/数值模型
tools/jni_tail_diff_main.c  JNI 尾部编排 C/Rust 对拍诊断入口 (按需编译)
VERSIONS.md              Android 8~17 内核 / GKI / sepolicy 版本矩阵
```

## 已验证

`make test`（或 `sh tests/run_tests.sh build/ukernel`）：通过/失败/SKIP 数字以当次运行输出为准——缺 QEMU/NDK/Rust 工具链时相关断言显式 SKIP 而非假装通过，历史文档中的 953/972/868 三个数字互不一致，已废弃。除下文字节码/A64/策略侧全部闭环外，
官方位图夹具改为从夹具行尾内联原文锚点读取（3694 个 clang 14 / LLVM MC /
ISA Database / Arm DDI 锚点），另有 clang 14 对拍 4190 条 SME 编码、GNU as + QEMU
的 SVE 与整数 across-lanes/pairwise 三方差分、QEMU 270+540 条正确舍入向量差分，
以及 FEAT_SME ZA 子集端到端。
末尾「目标 ABI 唯一性」段硬校验：NDK `aarch64-linux-android26-clang` 产出的
CLI 与 JNI `.so` 均为 ELF64 AArch64、5 个 JNI 导出符号、QEMU 实跑
A64 解释器/LSE 原子/crypto/UKL+策略与 5 个 native 方法；且构建脚本无其它
目标 ABI。
覆盖自检（含 A64 黄金编码）、12 代画像、
上游定义合规校验（含故意写非法权限被拦截）、UKP 完整性、编译→反编译→再编译闭环、差异矩阵、
解释器/ABI、跨版本 class 差异、AVC 拒绝与 1400 审计、条件布尔、permissive、10 个安卓专属 class 钩子、
**policydb 夹具/魔数/版本/MLS/policycaps/画像对照、坏魔数与 module magic 拒绝、主体逐段解析
（ocontext / genfs / filename_trans / type_attr_map、消费完整）、官方版本宏表校正、
6 个 policyvers 夹具全覆盖与画像代际对照（v34/v35 明确不虚构代际）、官方 libsepol 双向交叉验证、policydb→CIL→UKP
转换统计、位图/属性集/路径标签还原、AVTAB_XPERMS datum→allowxperm→UKP 可选尾段→
AVC_XPERM_CHECK 决策/审计/permissive 端到端验证、COND_XPERMS 条件扩展权限与
IOCTLDRIVER 整 driver 折叠/布尔切换验证、property_contexts
exact/最长 prefix/catchall 查找与 1051/1052 决策、
属性类型/枚举强制校验、keystore2_key_contexts 整数命名空间查找与 1053/1054 决策、
PCRE2 专有构造降级翻译（`(?:`/`\d`/`\w`/`\s`/`\A`/`\z`）→ 规范 ERE 存 UKP、
无等价构造明确拒绝、CIL 引号串反斜杠穿透、官方 `POLICYDB_VERSION_MAX=35`(NEVERAUDIT) 上限与
超上限版本诚实报告、file_contexts.bin 复杂 PCRE → `^...$` 真实正则 (UKP mode=3) →
1057 四模式查找、PCRE 专有语法明确跳过与拒绝、file_contexts.bin 官方 5 版本格式 → filecon → UKP 路径标签、
keystore2 UID/AID 派生与 1056 决策、filename_trans 表 → typetransition → UKP 尾段 4 → 1055 决策、四个可选尾段共存 (flags=31)、
三个可选尾段共存 (flags=15) 与老尾段向后兼容、导入 UKP 字节级闭环、
运行时加载与 AVC 属性展开生效验证**、
**ARMv8.1 LSE 原子/独占/CAS 的 22 条 LLVM MC 官方编码逐字对照、9 种 opcode 与别名/尺寸/
A/R 变体的端到端决策、独占监视器成功与失效、CAS 命中与未命中、反汇编/trace/raw bin 一致性、
非法 opcode 与 exclusive pair 明确拒绝**、**Advanced SIMD/标量 FP 的 39 条 LLVM MC/Arm DDI 0487
官方编码逐字对照（整数/FP three same、INS/SMOV/UMOV、FP 二源/一源、FP↔整数转换）、
向量整数/浮点与标量 FP 端到端语义、反汇编/trace/raw bin 一致性、FP16 与非法 opcode 明确拒绝**、
**AdvSIMD LD1/ST1 多结构与 FP 3-source FMA 的 39 条 LLVM MC/Arm/QEMU 官方 encoding
逐字对照（8 个 LLVM MC 原文锚点）、16B 往返/4S 向量加/1~4 寄存器/三种后索引、
FMA 四变体与 FNMUL/FMAXNM/FMINNM 端到端语义、后索引与非法组合明确拒绝**、
**LD2/3/4·ST2/3/4 交织结构的 26 条 LLVM MC 官方 encoding 逐字对照（18 个原文锚点）、
selem/rpt 交织语义、16B/8B/4S 三种排列的解交织与存回、两种后索引、
1D 交织与非连续列表明确拒绝**、
**LD1-4/ST1-4 single structure / lane 的 27 条官方位图编码逐字对照（7 个 LLVM MC
原文锚点 + 6 个 ISA Database 基值）、Q:S:size lane index 编码、B/H/S/D 四宽度、
单 lane 不影响其它位、立即数与寄存器后索引、索引越界与违反官方 S/size 约束明确拒绝**、
**LD1R..LD4R 广播的 38 条官方位图编码逐字对照（15 个 LLVM MC/ISA 原文锚点）、
4 个结构组 × 8 种 size:Q 排列、Replicate 填满所有 lane、Q=0 清高 64 位、
立即数与寄存器后索引、L==0/S==1 与语法违规明确拒绝**、
**FEAT_FP16 标量 hN 的 34 条官方位图编码逐字对照（15 个 LLVM MC 原文锚点）、
ftype=11 覆盖 7 类标量 FP 位图、IEEE754 binary16 位级转换、VFPExpandImm(N=16)
逆运算与回验、九 opcode/FMA 四变体/FCMP-FCSEL-FCCMP/FP<->整数转换端到端、
ftype=10 与不可编码立即数明确拒绝**、
**FEAT_FP16 向量 4h/8h 的 36 条官方位图编码逐字对照（21 个 rL255010 +
4 个 LLVM MC 原文锚点）、21 个 three-same opcode 与 concat=Vm:Vn 的 pair 组、
4H/8H 两种排列、比较结果全 1/全 0、FMLA/FMLS 与 64 位向量写清高 64 位端到端，
排列不一致与表外 opcode 明确拒绝**、
**FEAT_FP16 by element 的 32 条官方位图编码逐字对照（12 个 r255010 锚点）、
FMLA/FMLS/FMUL/FMULX 四助记符、向量 4H/8H 与标量 hN 变索引、
index=UInt(H:L:M) 0..7 与 idxdsize=128、Vm 限 V0..V15 端到端，
索引越界与表外 opcode 明确拒绝**、
**FEAT_FP16 across lanes 缩减与标量 pairwise 缩减的 18 条官方位图编码逐字对照
（9 个 r255010 锚点）、FMAXV/FMINV/FMAXNMV/FMINNMV 的 4H/8H 归约、
NaN 语义与 faddp hD,vN.2h 端到端，非法排列与表外 opcode 明确拒绝**、
**FP S across lanes 与 S/D 标量 pairwise 缩减的 20 条官方位图编码逐字对照
（6 个原文锚点）、FMAXV/FMINV/FMAXNMV/FMINNMV S,4S 归约、
faddp sD,vN.2s 与 faddp dD,vN.2d 端到端，D across 与表外 opcode 明确拒绝**、
**FP 标量 pairwise max/min 的 37 条官方位图编码逐字对照（3 个 r255010 锚点 +
15 个 ISA Database / 官方位图基值）、FADDP/FMAXP/FMINP/FMAXNMP/FMINNMP
五助记符的 2H/2S/2D 归约、NM 组忽略 NaN 与标量写清零 V 其余位端到端，
未定义 opcode 与 H 变体 sz=1 明确拒绝**、
**FP↔整数转换 12 助记符 / 5 种 FCVT 舍入变体的 103 条官方位图编码逐字对照
（15 个 ISA Database / Arm 基值锚点）、FCVTNS/PS/MS/ZS/AS 及无符号变体、
W/X 目标与 S/D/H 源、FPToFixed 的 NaN→0 与超界饱和端到端，
ftype=10 与 rmode 越界明确拒绝**、
**AdvSIMD 整数乘加/乘/多项式乘 6 助记符的 58 条官方位图编码逐字对照
（20 个 LLVM MC 原文锚点）、MUL mod 截断、MLA/MLS 的 Vd 初值通路、
PMUL 的 GF(2) 按位 XOR 累加、8B~4S 排列与 Q=0 清高 64 位端到端，
size=11 与 PMUL 非法排列明确拒绝**、
**AdvSIMD shift by immediate 14 助记符的 201 条官方位图编码逐字对照
（90 个 LLVM MC neon-simd-shift.s 原文锚点）、算术/逻辑右移与舍入、
SSRA/USRA 累加、SRI/SLI 插入、SQSHL/UQSHL/SQSHLU 饱和、7 种排列与
shift 边界端到端，immh=0000 归 modified immediate 类、官方 RESERVED 明确拒绝**、
**AdvSIMD modified immediate 5 助记符的 177 条位图编码逐字对照
（69 个 LLVM MC neon-mov.s 原文锚点）、AdvSIMDExpandImm 八分支展开、
lsl/msl/每字节/2D 位模式与 float32/float64/half 立即数、ORR/BIC 读 Vd 初值、
Q=0 清高 64 位端到端，不可编码立即数与 o2 约束明确拒绝**、
**AdvSIMD shift right narrow 8 助记符的 336 条位图编码逐字对照
（48 个 LLVM MC neon-simd-shift.s 原文锚点）、128 位源→64 位结果、
非饱和截断/舍入/有符号与无符号饱和、3 种 esize 与 shift 边界、
Q=0 清高位与 Q=1 ("2" 后缀) 保低位端到端，官方 UNDEFINED 组合明确拒绝**、
**AdvSIMD shift left long 5 助记符与 4 个别名的 173 条位图编码逐字对照
（59 个 LLVM MC 原文锚点）、SSHLL/USHLL 与 SHLL 两类官方位图、
符号/零扩展再左移、SXTL/UXTL 别名、Q 只选源半区且目标写满 128 位
端到端，#>=esize 与 size/immh 官方 UNDEFINED 组合明确拒绝**、
**AdvSIMD permute 6 助记符与 TBL/TBX 的 294 条位图编码逐字对照
（62 个 LLVM MC 原文锚点）、8b/16b/4h/8h/2s/4s/2d 排列的奇偶/交错/转置、
1..4 张表与 (Rn+i) MOD 32 环绕、TBL 越界写 0 与 TBX 越界保留目标原值
端到端，官方 UNDEFINED 排列与非法表列表明确拒绝**、
**AdvSIMD EXT/DUP/ABD/FABD 的 212 条位图编码逐字对照
（46 个 LLVM MC 原文锚点）、EXT 拼接窗口提取、SABA/SABD/UABA/UABD
有/无符号绝对差与 Vd 累加、FABD 的 S/D 与 FP16 两类位图、
DUP (element)/(general) 的 8B→2D 复制端到端，官方 UNDEFINED 组合明确拒绝**、
**AdvSIMD three different 26 助记符的 438 条位图编码逐字对照
（142 个 LLVM MC 原文锚点）、SADDW/UADDW 等 widening、ADDHN/RSUBHN
等舍入窄化、SQDMULL 饱和倍乘、PMULL 8B/1Q 多项式乘端到端，
官方 UNDEFINED 组合与排列约束明确拒绝**、
**AdvSIMD two-register misc 60 助记符的 768 条位图编码逐字对照
（260 个 LLVM MC 原文锚点）、XTN/SQXTN/UQXTN/SQXTUN 截断与饱和窄化、
FCVTL/FCVTN/FCVTXN 精度转换、SCVTF/UCVTF 与 FCVT{NS,PS,MS,AS,ZS}
向量转换、FRINT* 舍入、FABS/FSQRT/FRECPE/FRSQRTE 估计、
位操作/REV16-64/pairwise/饱和累加端到端，官方未分配组合与排列约束明确拒绝**、
**seccomp 式 PC 区间 trap：按 iDroid kernel/signals.cpp 的 5 条 BPF 同构地只看
指令地址分流，x16 按 XNU handle_svc 四类应答、PSTATE.C 错误约定、
7 次 trap 分类计数与区间判定负向对照，见 `upstream/A64-SVC-TRAP.md`**、
**FEAT_SVE 固定 VL=128 教学子集：位图表由汇编器/解释器/反汇编共用、
PTRUE pattern 与 WHILE 四变体、谓词 ADD/SUB `/m`、LD1B/ST1B 的
`MUL VL` 偏移与 `/z` 清零、190 条指令与 GNU as 编码 0 分歧、
QEMU `sve128=on` 执行一致、30 条官方锚点夹具与负向对照，
见 `upstream/A64-SVE.md`**、
**QEMU 侧语义差分：qemu-aarch64-static 6.2 + 交叉 binutils 的可复现准备脚本、
自定义汇编→GNU as 转换层（.ascii 标签/入口对齐/movz+movk 展开/+fp16）、
32 条/批把 270 条从 4 分钟降到 15 秒并保留组失败逐条退化、
单条与组内负向对照、270 固定 + 540 随机扩展共 810 条三方一致、
60 条边界组的 15 条分歧定位为 NaN payload/-0/FPProcessNaN 教学边界，
见 `upstream/A64-QEMU-DIFF.md`**、
**JNI 桥：5 个 native 方法（assemble/run/runUkl/runBytes/profiles）的 JSON
协议、可插拔输出 sink 与 tmpfile trace、ndk-build 构建脚本、mock JNIEnv
宿主动态链路与静态契约（签名/模块名/ABI/JSON 字段），见
`upstream/A64-JNI-BRIDGE.md`**、
**IEEE-754 正确舍入校准：FSQRT 牛顿迭代与 FPMulAdd double 中间计算
换成 C99 sqrt/fma 单次舍入、Fraction+isqrt 精确模型与 270 条校准向量
（19 条旧近似会偏离的用例）、--arm64-dump-regs 语义差分框架、
FPDefaultNaN 与 half 次正规舍入 bug 修正，见 `upstream/A64-FP-ROUNDING.md`**、
**ELF64 AArch64 加载器：Ehdr/Phdr/Shdr/DT_*/dynsym/RELA 的 66 项字节级对照
与 readelf 交叉核验、静态 ET_EXEC 的 PT_LOAD 映射/BSS 清零/e_entry、
ET_DYN 的 bias=0/0x4000/0x8000 动态重定位
（RELATIVE/ABS64/GLOB_DAT/JUMP_SLOT/NONE/SHN_ABS）、
DT_NEEDED 与未解析外部符号的明确拒绝、10 类非法 ELF 与对齐/类型/尺寸约束拦截**、
**AdvSIMD crypto 扩展 31 助记符的 103 条位图编码逐字对照
（31 个 LLVM MC 原文锚点）、AES/SHA1/SHA256/SHA512/SHA3/SM3/SM4
轮函数端到端，参考模型用 FIPS-197 与 FIPS 180-4 标准测试向量自校验、
QEMU a64.decode 操作数绑定核对、官方排列/立即数约束明确拒绝
（见 `upstream/A64-CRYPTO.md`）**、
**FMOV (general) 10 种官方形式的 86 条位图编码逐字对照
（7 个 LLVM MC basic-a64-instructions.s 锚点 + 5 个 ISA Database 基值）、
按位搬 vs FCVTZS 数值转换、ZeroExtend、V.D[1] 的 part=1 只改高 64 位、
XZR 搬运端到端，fltsize/intsize 不匹配与 FJCVTZS 明确拒绝**，
**FP 立即数/比较/条件选择/FSQRT 的 21 条 LLVM MC/Arm 官方 encoding 逐字对照（含
`fccmpe`/`fsqrt` 锚点）、VFPExpandImm 逆运算与回验、FPCompare 的 NZCV 与 `b.cond`/`FCSEL`/
`FCCMP` 端到端语义、不可编码立即数与 FP16/nzcv 越界明确拒绝**、
A64 文本汇编→机器码→SVC 链路、指令覆盖自检、
raw bin 导出/装载一致性、反汇编与 trace、非法 A64 指令拦截、UK_EXEC 二级解释、neverallow 违规拦截。
ASan/UBSan 可复现命令：`make asan`（自检+全部示例）与 `make fuzz`（确定性变异模糊+随机 A64 指令字+Python 工具坏输入）；`make security` 跑审计 PoC 安全回归。注意 ASan 全绿不等于内存安全证明，审计曾用构造地址触发 UB，相关问题已修复并纳入 security 回归。

## 边界与未做到（重要）

- **上游源码未全量拉取**：`upstream/` 是依据官方页面与源码检索结果整理的**片段快照**，
  不是 `repo sync` 出的 AOSP 通用内核 / `platform/system/sepolicy` 全量副本；
  `VERSIONS.md` 列出全部来源。
- **不是真内核**：不加载驱动、不调度真实进程、不接管真机 syscall；它是用户态 ABI 仿真 +
  策略解释器，用来在安卓层「执行/验证」内核语义与 SELinux 决策。
- **策略格式是 UKP v1**：由本工程的 CIL 子集编译而成，**不是** `/sys/fs/selinux/policy` 的
  libsepol 原始二进制。已补 `sepolicy_probe.py`（头部可信探测 + 逐段主体解析）与
  `import_sepolicy.py`（TE 规则/属性映射/扩展权限/部分路径标签 → CIL → UKP），已与官方
  libsepol 3.4 做双向交叉验证（v30~v33），但只导入策略子集；完整转换器仍需真机策略复核
  （见 `upstream/POLICYDB.md`）。
- **子集**：CIL 语法、class/perm 集、syscall 集、A64 指令集、neverallow 校验都是可运行的教学/验证子集
  （perm 池上限 64、属性上限 64、扩展权限每 driver 256 位、统一内存 64KB、500 万步上限；
  A64 含按官方位图的 SIMD/FP 教学子集与 ELF64 AArch64 加载器；原子类按官方位图实现，但为单 PE 教学近似）。UKP 的扩展权限放在 `flags & 0x2`、属性上下文放在
  `flags & 0x4`、keystore2 命名空间放在 `flags & 0x8`、filename_trans 放在
  `flags & 0x10` 标记的**四个可选尾段**，
  老策略 `flags=1` 无尾段、字节不变；尾段 2 的类型/enum 是向后兼容扩展（老尾段字节不变）。
  `ioctl`/`nlmsg` 值只做位图决策，不做真实驱动语义；属性类型校验按 AOSP 六类做教学子集，
  不模拟 init 对属性字符串的全部规范化；keystore2 已按 `permission.rs` 做 domain 归一化
  与 UID/AID 派生，但不做真实 `manage_blob` 附加权限、access_vector 判定与密钥操作；
  `file_contexts.bin` 的复杂 PCRE 用 POSIX ERE (`REG_EXTENDED|REG_NOSUB`) 做 `^...$` 锚定近似，
  官方是 PCRE2 + `PCRE2_DOTALL`；有等价写法的专有构造经 `pcre_to_ere()` 降级翻译
  （`(?:`→`(`、`\d`→`[0-9]`、`\w`→`[A-Za-z0-9_]`、`\s`→`[[:space:]]`、锚点去掉），
  前后向断言/原子组/反向引用/懒惰量词等无 POSIX 等价者仍跳过并报告；
  正则优先级按 `compare_regex_spec` 的 prefix_len/长度键做教学近似，未命中走 UKP 既有 ctx0 兜底
  （官方 `selabel_lookup` 是 `ENOENT`）；
  filename_trans 只做 exact（内核 2023-11 提议的
  prefix/suffix 版本 34 与最终合并的 COND_XPERMS=34 冲突，本工程按最终版本），且不把
  规则自动套到 memfs 创建路径，只通过 1055 查询决策。
- 各代 `policyvers` 取典型值（30~33），实际设备以 `/sys/fs/selinux/policyvers` 为准；
  `PLATFORM_SEPOLICY_VERSION` 按 `<SDK>.0` 规则给出。真机 Android 17 设备可能仍使用
  `android16-6.12` KMI（例如 Pixel 11 的 6.12 内核），「android17-6.18」是 GKI 分支代际。

## 下一步可扩展

1. 用真机 `sepolicy` / `checkpolicy` 产物继续扩大交叉验证覆盖面（尤其是 MLS、
   constraints、非空 role/range transition 与 port/node 类 ocontext），把目前只
   解析不导入的结构补完；v34/v35 待更高版本 libsepol 环境做二进制级复核。
2. 把剩余无 POSIX 等价的 PCRE 构造（前后向断言、原子组、反向引用、懒惰量词）纳入
   正则引擎（需引入 PCRE2 或自写引擎，会打破「纯 C99 + 标准库」约束）。
   `POLICYDB_VERSION_COND_XPERMS=34` 是 v6.14 内核的官方上限；用户态
   libsepol 3.12.1 又新增 `POLICYDB_VERSION_NEVERAUDIT=35`（permissive_map 之后
   追加 neveraudit_map 位图），本工程已按官方源码支持。探测对 `policyvers>35`
   标记 `above_max` 并明确报告「下游扩展/未来版本」。
3. ELF64 AArch64 加载器（重定位/动态段/符号解析）已完成，见 `upstream/A64-ELF.md`；
   crypto 扩展（31 助记符）已完成，见 `upstream/A64-CRYPTO.md`；
   FEAT_SVE 固定 VL=128 教学子集已完成（PTRUE/WHILE 四变体/谓词 ADD-SUB/
   LD1B-ST1B，190 条指令编码与 GNU as 0 分歧、解释器与 QEMU 执行一致、
   30 条官方锚点夹具），见 `upstream/A64-SVE.md`；
   借鉴 iDroid 真实源码的「按指令地址分流 + x16 应答」骨架已落地为
   `--arm64-guest-trap` 教学子集（7 次 trap 分类计数、区间判定与负向对照），
   见 `upstream/A64-SVC-TRAP.md`；
   SME 编码子集已落地并与 clang oracle 对拍（4190 条 0 分歧，`tools/a64_sme_diff.py`，可用 `UK_NDK`/`ANDROID_NDK_HOME` 指定 NDK，否则用系统 clang）；ZA 状态为教学模型，非硬件等价；可变 VL SVE 保持未实现，
   `FSQRT`/`FPMulAdd` 已换 C99 libm 正确舍入并以精确有理数模型做 270 条校准、
   语义差分框架已具备（精确模型 ↔ 解释器 ↔ 可选 QEMU），见 `upstream/A64-FP-ROUNDING.md`；
   JNI 桥（5 个 native 方法 + ndk-build 脚本）已完成并做宿主动态链路/
   静态契约验证，见 `upstream/A64-JNI-BRIDGE.md`；NDK r25c 已由
   `tools/deploy_ndk_arm64.sh` 自行部署：`build_android.sh` 产出
   `build/android/ukernel-arm64-v8a`（ELF64 AArch64 静态），`build_jni_arm64.sh` 经
   `ndk-build` 产出 `build/arm64-v8a/libukernel_jni.so`（AArch64 共享库，
   5 个 `Java_org_ukernel_UkBridge_*` 导出），均由 `qemu-aarch64-static` 实跑自检、
   A64 示例、LSE 原子、crypto、UKL+SELinux 策略；另有 ELF64 AArch64 静态 JNI 探针
   在 QEMU 上真实调用 5 个 native 方法（含 `runBytes` 的 ELF 加载路径）；
   QEMU 6.2 AArch64 侧语义差分已落地（QEMU 与精确模型/解释器共 810 条
   校准向量三方一致、15 条边界组分歧精确定位为教学边界、
   工具链可复现准备脚本与负向对照），见 `upstream/A64-QEMU-DIFF.md`；
   SVE 侧三方差分亦已落地（GNU as 编码对拍 + QEMU `sve128=on` 执行对拍 +
   负向对照），见 `upstream/A64-SVE.md`；
   剩余待办是 **可变 VL、SME/ZA 硬件等价与真机硅片差分**（QEMU 仍是软件仿真，本包未做真机 Android 验证）。

## 安全模型与证据边界

- guest 程序默认**不能**改 enforcing/条件布尔：私有控制 syscall 1027 (SETBOOL) / 1032 (ENFORCE)
  需宿主显式 `--allow-control` 授权，或当前上下文类型为 `init`/`su`，否则返回 `-EPERM`。
  教学演示（selinux/hooks/xperm 等）需带 `--allow-control` 运行。
- 显式 `--policy` 加载失败时 **fail-closed**（退出码 2），不回退内置最小策略；
  自动发现的策略缺失/损坏仍回退最小策略并打印警告。UKP 加载拒绝尾部多余字节、未知 flags、
  非法 rule kind、字符串池布局越界与超限计数。
- 本包**不含** Android app/Gradle 工程/APK 构建脚本（旧打包清单曾误列，已更正）；
  JNI `.so` 需 NDK + Rust staticlib 自行构建。包内 arm64/Rust 二进制由第二阶段工具链（NDK r28c/Rust 1.101）从当前源码重建；
  宿主 CLI 请 `make build` 重编。
- 未验证：真机 Android、真机 sepolicy 文件、真硅片 A64/SME 行为。QEMU/NDK/Rust/Capstone 在位时 make test 955 passed/0 failed/0 SKIP（2026-12-27 实测）；
  工具链缺失时相关回归显式 SKIP。seccomp 画像：--seccomp app|system|none（guest 仿真）；宿主真 cBPF 用 --real-seccomp-selftest，矩阵用 --ksp-selftest，guest 仿真 root 用 --root-direct（非宿主真 root），发行版用 --distro debian13|ubuntu|alpine，能力指纹 --cap-info / 私有 syscall 1081..1091。profiles 表含 seccomp(c/a/s) 列；sepolicy 代号 API35+ 为日期式 202404/202504/202604（有意，见 DEVICE-EVIDENCE-phase15.md）。
- 许可证：GPL-3.0-or-later（与 Seltran 同一项目、同声明，岡田 2026-12-28
  拍板）；全文见 `LICENSE`，作用域见 `LICENSE-SCOPE.md`，台账见 `LICENSES.md`。
  Seltran shell 分离合并在 `seltran-shell/`，见 `SELTRAN-SHELL-phase15.md`。

## 第五阶段 F：终端 + Linux 发行版 rootfs（2026-12-28）

岡田要求：“还要能跑终端，Debian 13 Ubuntu，Alpine，Linux，在执行二进制
arm64-v8a，ukernel，AArch64，SELinux 策略决策”；随后纠正：
“SELinux 策略决策不要做拒绝”——策略决策只做放行路径，不做拒绝拦截，
guest 访问不因策略被拒，审计登记 `allow_only=1 policy_would_deny=<0|1>`。

### 终端与 guest shell

- PTY/tty 语义：console PTY（`--tty-input FILE` 脚本化输入、`--console`）、
  `/dev/ptmx` + `/dev/pts/N`、termios（canonical/raw、echo、erase/kill/EOF、
  ISIG ^C/^\/^Z）、winsize、fg pgrp、TIOCSCTTY/TIOCNOTTY。
- 进程/信号/作业控制核心子集：fork（vfork 形载体，父线程阻塞至子退出）、
  execve/execveat（PT_INTERP、shebang、argv/envp/auxv）、wait4、kill/tkill/
  tgkill、rt_sigaction/sigprocmask/sigpending/sigsuspend/sigreturn、
  setpgid/getpgid/getsid/setsid、pipe2、getdents64、chdir/chroot/mount/
  umount2/pivot_root、readlinkat、procfs 生成文件。
- guest userland（`tools/guest/`，`tools/build_guest_userland.sh` 构建到
  `build/guest/rootfs`）：`uksh` shell（内建 cd/pwd/echo/export/env/exit/
  jobs/fg/bg/kill/wait/mount/umount/chroot/pivot_root/exec、管道、重定向、
  后台作业）、`coreutils` 多调用二进制（echo/cat/ls/head/wc/stat/ukpkg 等）、
  最小 libc `libc-uk.so.6`（UKLIBC_1.0 版本化符号）与 PT_INTERP 解释器
  `ld-uk.so.1`。同一动态二进制在 ukernel 与 QEMU linux-user
  （`-L build/guest/rootfs`）下差分对拍一致（pid 归一化）。
- 交互式会话测试脚本化断言在 `tests/terminal_distro_phase5_check.py`
  （进 `make test` 门禁）：shell 会话、管道、重定向、后台 jobs/wait、
  Ctrl-C 中断前台 sleep（状态 130）、mount/procfs、chroot、
  SELinux 放行链路审计、动态 ELF 差分、包数据库查询、发行版场景。

### 发行版 rootfs（Debian 13 / Ubuntu / Alpine，arm64）

- `tools/rootfs_fetch.py --fetch` 从官方源下载并哈希校验 fail-closed：
  Alpine minirootfs aarch64 + 邻接 `.sha256`；Ubuntu Base arm64 +
  `SHA256SUMS`；Debian 13 由官方 pool `.deb` 组装，哈希链
  `dists/trixie/Release` SHA256 → `main/binary-arm64/Packages.gz` →
  每包 SHA256/Filename → `.deb`（HTTPS + 哈希链，**未做 Release GPG
  签名验证**，manifest 如实标注）。缓存 `build/rootfs-cache`，解包
  `build/rootfs/{debian,ubuntu,alpine}`，安全解包（拒绝 `..` 逃逸、
  跳过设备节点、符号链接不跟随）。
- guest 经 rootfs overlay 读取真实发行版文件与包数据库：`ukpkg` 流式
  解析 dpkg `status` / apk `installed`（真实数据库大于 guest 内存，
  不整文件读入），Debian/Ubuntu 查 dpkg、Alpine 查 busybox 均实测通过。
- **如实限制**：guest 地址空间只有 64 KiB，真实发行版 glibc/musl、
  dpkg、busybox 装不下，**不在 ukernel 内执行**；ukernel execve 真实
  发行版二进制 fail-closed 返回 ENOMEM 并在审计中给出镜像 span。
  真实发行版二进制的执行证据来自 QEMU linux-user（Debian/Ubuntu
  `dpkg --version`、Alpine `busybox echo`），不冒充 ukernel 内执行。
- 其它限制：fork 为 vfork 形共享内存（exec 前子进程不得写全局）；
  execve 嵌套串行执行，管道逐级等待（数据经 4 KiB pipe 缓冲，超缓冲
  生产者输出 EAGAIN），后台作业在子进程完成前父 shell 被 vfork 阻塞，
  ^Z 停止/恢复未做真并发；信号只在 syscall 入口投递；pivot_root
  put_old、mount 文件系统驱动为标记/bind 等价语义；rootfs host 文件
  只读（小文件 copy-up ≤2 KiB）；ppoll 超时直接返回 -ETIMEDOUT
  （guest libc poll 已转换）；pipe 满写返回 EAGAIN 由 guest 重试。
