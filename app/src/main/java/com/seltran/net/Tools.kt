package com.seltran.net

import com.seltran.data.LinuxBridge

import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** 内置可执行工具：模型通过 function calling 调用，客户端本地执行。 */
object Tools {

    /** 供 /chat/completions 的 tools 字段使用。 */
    fun definitionsJson(): kotlinx.serialization.json.JsonArray = buildJsonArray {
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "get_current_time")
                put("description", "获取用户设备当前的日期和时间")
                put("parameters", buildJsonObject { put("type", "object"); put("properties", buildJsonObject {}) })
            })
        })
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "calculator")
                put("description", "精确计算数学表达式，支持 + - * / % ^ 和括号")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("expression", buildJsonObject {
                            put("type", "string")
                            put("description", "数学表达式，如 (3+4)*12/5")
                        })
                    })
                    put("required", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive("expression")) })
                })
            })
        })
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "random_number")
                put("description", "生成 [min, max] 范围内的随机整数")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("min", buildJsonObject { put("type", "integer") })
                        put("max", buildJsonObject { put("type", "integer") })
                    })
                    put("required", buildJsonArray {
                        add(kotlinx.serialization.json.JsonPrimitive("min"))
                        add(kotlinx.serialization.json.JsonPrimitive("max"))
                    })
                })
            })
        })
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "web_search")
                put("description", "联网网页搜索，返回带标题/链接/摘要的结果列表。用于查资料、新闻、技术文档、事实核实。中文查询质量最佳；英文查询可用。需要更新或具体网页内容时配合 linux 工具 busybox wget 抓取全文。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("query", buildJsonObject {
                            put("type", "string"); put("description", "搜索关键词（中文或英文）")
                        })
                        put("count", buildJsonObject {
                            put("type", "number"); put("description", "返回条数 1-10，默认 6")
                        })
                    })
                    put("required", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive("query")) })
                })
            })
        })
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "ask_user")
                put("description", "向用户提问并等待回答（可视化询问：用户可以点选项或直接输入，答案作为结果回传给你，任务继续；需要展示图表/表格时用 html 参数）。执行任务遇到关键信息缺失、多种方案需要用户拍板、或操作有不可逆风险需要确认时使用——不要瞎猜参数，也不要不问就结束任务。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("question", buildJsonObject { put("type", "string"); put("description", "要问用户的问题（具体、可回答）") })
                        put("choices", buildJsonObject { put("type", "array"); put("items", buildJsonObject { put("type", "string") }); put("description", "可选：候选项（用户可点选），如 [\"方案A\",\"方案B\"]") })
                        put("html", buildJsonObject { put("type", "string"); put("description", "可选：富内容 HTML 片段（表格/图表/对比说明等），会显示在提问上方。不要写 <script>、不要引外部资源") })
                        put("kind", buildJsonObject { put("type", "string"); put("enum", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive("info")); add(kotlinx.serialization.json.JsonPrimitive("confirm")); add(kotlinx.serialization.json.JsonPrimitive("choose")); add(kotlinx.serialization.json.JsonPrimitive("rich")) }); put("description", "提问形态：info 说明 / confirm 确认 / choose 多选一 / rich 带富内容") })
                    })
                    put("required", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive("question")) })
                })
            })
        })
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "linux")
                put("description", "操控手机上的 Linux 运行环境（proot 用户态隔离，无 root）。" +
                    "不要假设发行版、libc 或已装软件：动手前先自检环境——`uname -a`、`cat /etc/os-release`、`which bash python3 wget`，再按实际结果选 shell 语法与包管理器。" +
                    "若缺软件先尝试包管理器安装（需网络）；下载兜底用 busybox `wget`。" +
                    "AI 自主编排长程任务：run 启动后立即返回，用 poll 跟踪输出，用 wait 等退出，restart 硬中断。" +
                    "guest 的 / 即持久工作区（App 私有目录，重启保留）；写文件用 `echo 内容 > /a.txt`，读回用 `cat /a.txt`。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("action", buildJsonObject { put("type", "string"); put("description", "run=启动命令（立即返回）/ poll=查状态与输出 / wait=等退出（限时）/ restart=重建会话 / info=现场自检（so 加载通路、原生窗口、会话句柄、内存）") })
                        put("command", buildJsonObject { put("type", "string"); put("description", "run 时的命令（busybox ash 语法，POSIX 而非 bash），如 `ls /`、`echo hi > a.txt`、`wc -c a.txt`；支持引号包裹参数" ) })
                        put("timeout_secs", buildJsonObject { put("type", "number"); put("description", "wait 的最长等待秒数（默认 60，上限 600）" ) })
                    })
                    put("required", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive("action")) })
                })
            })
        })
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "seltranshell")
                put("description",
                    "SeltranShell：能直接操作 Android 系统本身的 shell（不 fork 进程、不联网）。" +
                    "三档能力，按需选：① action=run 进程内直调 Binder/AIDL（身份=本 App，看到的权限边界是真的，" +
                    "但 signature 级权限必被拒）；② action=exec 借 Shizuku / root / 无线调试 ADB 以 shell(2000) 或 root(0) " +
                    "身份跑真正的 shell 命令（要把事做成时用）；③ action=priv 查提权通道状态 / 补授宿主权限 / 权限自检。" +
                    "run 能读写 sysprop 与 settings 三表、dumpsys 任意服务、transact 任意 binder 方法、反射调 framework、" +
                    "注入 input、改分辨率/亮度/夜间模式、查权限与 AppOps、强停/启停/授权应用、查电池/温度/传感器/存储/网络/显示。" +
                    "与 linux 工具分工：linux 管文件与脚本（Alpine），本工具管 Android 系统本身。" +
                    "内置 `ukernel` 命令：用户态「内核 + 解释器」（.ukl 字节码 VM / AArch64 机器码 / SELinux 策略 / 12 代版本画像）；" +
                    "`ukernel exec '<shell 脚本>'` / `ukernel exec -f <脚本文件>` 是完整 shell 执行器（anbash，cwd=/workspace，支持 2>&1/管道/循环/批量/工具链组合），" +
                    "与终端共用 /workspace 文件与同一个 ukernel 核心；`ukernel exec` 内 `$?` 透传 ukernel 真实退出码（如 42 不再变 0）。" +
                    "判断「到底走了哪条通道」用 `ukernel run --hw-chan native|auto|interp --channel-stats <程序>`：输出 req/eff 通道、原生块与指令数、解释步数、回退次数与具体原因、原生/解释耗时，别凭请求参数臆断；" +
                    "口径边界：guest /proc/cpuinfo 是模拟画像（非真机 CPU，真机硬件用 sysinfo/cpu 等授权只读通道）、软件 vGPU 提交 ≠ 真机 Adreno 硬件渲染、perm faces 普通权限位与特殊能力授权判定来源不同、ELF 载荷源码需先 --arm64-emit+gen_aarch64_elf.py 封装。" +
                    "内置 `ukernel dev` 是 AI 持续开发 AArch64 机器码的工作台：项目持久化在 /workspace/a64/<名>/，" +
                    "闭环 init→write(--b64 写 .s 汇编)→cycle(--expect/--exit 一键 build+run+断言给诊断)→install(机器码注册成常驻命令别名)；" +
                    "可跨对话反复迭代、产物固化复用，AI 按「写码→cycle→读诊断改码→PASS→install」自主迭代无需用户逐条下命令。" +
                    "内置 `ukernel forge` 是 AI 自主开发 ukernel 本身的工作台：源码随包在 /workspace/ukernel-src/，" +
                    "覆盖 AArch64 汇编/解释器、Linux arm64 syscall ABI、AVC 模拟引擎、SELinux 策略与 12 代画像；" +
                    "闭环 env→audit(四维缺口/bug+真机内核对照)→get/patch(--b64 写回，自动备份可 revert/diff)→" +
                    "build(终端 Alpine 原生 gcc -static 编译，验 ELF64 AArch64+selftest)→test(精简回归)→" +
                    "deploy(全绿才激活+产出可固化 libukernel.so)→exec(真 Linux 内核直跑新引擎)，" +
                    "缺什么自行补齐、有 bug 自行修复并投入使用，全程利用 arm64-v8a 天然环境与真 Linux 内核。" +
                    "内置 Seccomp cBPF 过滤器引擎（`ukernel seccomp`）：真 Linux 6.6 主线源码锚定，动作码 " +
                    "0x7FFF0000=ALLOW / 0x00030000=TRAP，arm64_app/app_zygote/system 三类过滤器代际，先于 SELinux AVC 执行；" +
                    "CLI 门禁 `--seccomp app|system|none`，私有 1090(UK_CBPF_RUN)/1086(UK_SECCOMP_CHECK) 查真 cBPF 判定，" +
                    "兼容旧开关 `--seccomp-auto`/`--seccomp-trace`/`--seccomp <file.bpf>`。内置 root/capability 直通模型（`ukernel cap`）：" +
                    "`--root` 给 uid=0 + 全 41 位 capability 绕过 Linux DAC，但 SELinux AVC 在 root 下仍生效" +
                    "（须 CAP_SYS_ADMIN 下 setenforce 0 或切域），`--root-direct` 走三层直通判定，用于研究不经 Android API 的纯 Linux syscall 权限边界。" +
                    "另并入真 Linux 6.6 主线内核源码锚定分支资产（`ukernel ksp` / `ukernel distro`）：" +
                    "12 代 KSP 快照、root 直通三层判定（DAC uid0+caps → MAC SELinux AVC → seccomp 过滤器代际）、" +
                    "真实 cBPF 常量与执行器、三套 arm64 发行版画像（Alpine 3.21 / Ubuntu 24.04 / Debian 13）；" +
                    "其他用户态入口：Windows PE32+（`--windows [--env K=V]... [--cwd C:\\sub] <prog.exe>` x86-64 翻译面 / `--nt` ARM64 PE trap 面 / `--distro windows|nt` / `ukernel nt|windows`）、" +
                    "Darwin Mach-O（`--ios`/`--macho`/`--distro ios`/`ukernel ios [--arm64 <mach-o>]`，XNU 入口，dyld 为 stub）；" +
                    "私有 syscall 1081..1090，`--distro <id>` / `--root-direct` / `--dump-ksp` / " +
                    "`--ksp-selftest` / `--real-seccomp-selftest` / `--dump-distros` / `--selftest`（内建自检，本版不携带示例样本）。" +
                    "ukernel 完整安卓对齐能力面（`ukernel <子命令>` 或 `--开关`，均只读校验/解析/模型，不伪造 TEE/真机 root，退出码 0 ok/2 格式/3 不一致/4 缺失）：" +
                    "`ukernel avb [info|verify] <镜像> [分区...]`（AVB 2.0 vbmeta 解析/签名验真）、" +
                    "`ukernel apex [info|verify] <.apex>`（APEX 包解析/payload AVB 验签+pubkey 绑定）、" +
                    "`ukernel vintf [info|check] <manifest> [matrix]`（VINTF HAL 清单/兼容性）、" +
                    "`ukernel ota <脚本>`（OTA A/B 状态机）、`ukernel input <脚本>`（InputFlinger 派发）、" +
                    "`ukernel module <模块> [cert=.. chain=.. crl=..]`（内核模块签名验真）、" +
                    "`ukernel identity selftest|verify|keystore`（身份请求证明 X.509 P-256 自有测试根 + 密钥库，恒 SOFTWARE(0)）、" +
                    "`ukernel selinux-api <op>`（libselinux 形 API + 策略请求，只放行）、" +
                    "`ukernel gpu-displays [1|2]` / `avc-stats` / `exec-surface machine|distro` / `boot [check|doctor|status|init]` / `nt|windows [Program]` / `ios [--arm64 <mach-o>]`。" +
                    "内置 `uid0` 命令：无 root 真机「以 UID0 执行」的分层方法矩阵（先 `uid0 status` 真值探测，不写死单一路径）：" +
                    "L0 真机内核 uid0(仅设备已 root/su 经 exec 可达，无 root 拿不到，内核+SELinux 硬边界)、" +
                    "L1 shell(2000)(Shizuku/无线ADB/USB ADB，非 uid0 但能 pm grant/动系统，多数「以为要 root」的事这条就够)、" +
                    "L2 真机 Linux 内核+proot -0 虚拟 UID0(终端 Alpine guest 内 id -u=0，可装包/改 guest 文件，真机进程仍是 App uid)、" +
                    "L3 ukernel guest UID0(--root/--root-direct，uid0+41 caps+SELinux AVC 三层判定，纯用户态仿真)；" +
                    "`uid0 run <命令>` 自动选最高可用 UID0 层并回显身份与边界，`uid0 proot <命令>` 走 L2，" +
                    "`uid0 ukernel [选项] <程序>` 走 L3，`uid0 method` 看方法矩阵、`uid0 boundary` 看边界。" +
                    "结论口径：无 root 时拿不到真机内核 root，别把 proot -0/ukernel 仿真说成「真机已 root」。" +
                    "内置 `ubuntu` 命令：Ubuntu 24.04 LTS 用户空间（SeltranShell 安卓层，非终端 Alpine、非 rootfs/proot、非 distro 画像）；" +
                    "随包 112 个官方 arm64 包（ld-linux-aarch64.so.1/libc.so.6 2.39/libstdc++6/libapt-pkg6.0t64 + apt/apt-get/apt-cache/apt-config/dpkg/dpkg-deb/dpkg-query + ca-certificates 合并 CA bundle + dash/coreutils/grep/sed/tar/getent + python3 3.12/pip/venv 含 ssl/sqlite3/json 等 stdlib + /etc/apt 配置 + /var/lib/dpkg/status 112 包状态库 + /etc/os-release + DNS 视图），" +
                    "经 ukernel 用户态内核 + AArch64 解释器真执行 Ubuntu 官方 arm64 glibc ELF（--guest-mem-mb 3584，物理页惰性分配，--distro ubuntu2404）；" +
                    "`ubuntu run <程序> [参数]` 真跑单条（如 `ubuntu run cat /etc/os-release`、`ubuntu run dpkg -l`、`ubuntu run apt --version`、`ubuntu run python3 -V`、`ubuntu run getent hosts localhost`）、" +
                    "`ubuntu sh '<脚本>'` 跑管道/循环/fork、`ubuntu status` 看就绪。" +
                    "网络/DNS：socket 族 syscall 宿主透传（guest 网络 = 宿主 App 网络，受 INTERNET 权限与 Android SELinux 约束），/etc/resolv.conf 取宿主 net.dns1..4 + /etc/hosts + nsswitch，非 guest 独立协议栈。" +
                    "身份分层：guest id=uid0 是 ukernel 模拟 L3 guest UID0（allow-only、256MiB~3.5GiB 动态、不碰真机 /data、/system），宿主仍是 u0_a* 非真机 root，与 Alpine proot -0 不同。" +
                    "含 bash/mawk（/bin/sh=dash）；apt/apt-get/apt-cache/apt-config/dpkg 查询、apt-get update、apt-get install/download/purge、dpkg -i 均实测跑通（update 首次约 7 分钟，索引落持久层 /var/lib/apt/lists；dpkg --verify 零差异），不碰真机系统。" +
                    "root/ADB/Shizuku 三条特权通道均可投递 `ubuntu` 命令（入口路由到 App 内 ukernel 真执行，回显身份 ukernel ≠ 真机 root）。" +
                    "内置 `secpatch` 命令：安卓 8–17 公开安全修复对照（275 CVE / 275 份去重原始补丁 / 五方向，与 ukernel 五能力面一一对应，严格只读、不含 PoC、不改真机系统）；" +
                    "随包 assets/secpatch/index.tsv（348 行 17 列）+ patches/<CVE>.patch + checksums.sha256；" +
                    "`secpatch stats` 总览 / `dirs` 五方向×ukernel 对照 / `list --dir X --sev X --month YYYY-MM --status X --offset N --cve X --limit N` 过滤 / " +
                    "`show <CVE>` 元数据 / `get <CVE>` 原始补丁 diff 全文 / `verify [CVE]` SHA-256 完整性校验 / `search <关键词>` 检索 / `months` 月份分布。" +
                    "内置 `admit` 命令（身份/请求/证明/放行执行闭环）：`admit status` 看身份状态 / `admit why <命令或权限>` 拒绝归因与放行路径 / " +
                    "`admit handshake [new]` 获取握手协议 / `admit token prove` 用 AndroidKeyStore 真生成身份请求令牌 IRT（Key Attestation 扩展 OID 1.3.6.1.4.1.11129.2.1.17，无 TEE 如实标 NONE，不伪造系统签名/root） / " +
                    "`admit token show` / `admit token verify [令牌]` 类型化校验 / `admit grant <令牌>` 放行 / `admit run <命令...>` 放行执行 / " +
                    "`admit allow <包名> [--exec]` / `admit revoke [包名]` / `admit list` / `admit policy` / `admit aosp [API] [关键词]`。" +
                    "内置 `rompatch` 命令（真机 factory/boot/init_boot/vendor_boot 启动分区修补，须特权通道 + bootloader 解锁，写前强制备份到 /data/local/tmp/seltran-rom-backup/<tag>/）：" +
                    "`rompatch status` / `probe` / `partitions` / `header [boot|init_boot|vendor_boot]` / `avb [分区]` / `backup [标签]` / `verify [标签]` / `restore [标签]` / " +
                    "`vbmeta-disable [--slot a|b]` / `boot-patch <boot|init_boot> <rc|prop|文件> <内容...>` / `factory [list|info|read|write|backup]` / `bcb <boot-recovery|bootloader|clear>` / " +
                    "`tools [API]` / `source [API] <文件名|分类>` / `aosp [API]` / `admit [...]` / `exec`。" +
                    "内置 `shellperm`（宿主 shell 权限状态/show/open/check）与 `priv custom`（自定义权限与对外 gateway 接入方法；`action=priv name=custom` 可直达）。" +
                    "内置 `bootchain` 命令：Android 12–17 真内核 / bootloader / AVB·模块签名 / AIDL Binder / 完整 root / init-boot 引导 / 分区 / 模块加载 / 构建系统 / SPL 真机执行编排（SeltranShell 一等公民）；" +
                    "经特权通道（root/ADB/Shizuku）真机实际执行、原样回显，执行+权限+身份/请求/证明+读写删全能力，不含手写画像/推演，无通道明确报错不退化。" +
                    "随包 `assets/aosp/` 是真 AOSP 镜像（USTC）按 android-12..17 真标签逐文件精提的 680 项源码/工具/身份材料，原样保留、钉版 commit+sha256 见 manifest.json，零手写，覆盖 Android 12.0.0–17.0.0 七代（API 31–37）12 类：kernel/avb/binder/aidl/bootloader/root/initboot/partition/build/identity/selinux/bootimg（含 keymaster/security/update_engine/recovery 四仓库真源码与 mkbootimg 七代钉版 bootimg.h），另有 provenance.csv 承载 77 行钉版来源证明、assets/aosp/official-stack/ 20 项官方栈对照。" +
                    "`bootchain status` 通道自检 / `probe` 全链真机执行 / `kernel`·`bootloader`·`avb`·`binder [--service X]`·`root`·`initboot`·`partition`·`modules`·`perm`·`identity`·`patches` 分组真机执行 / " +
                    "`read`·`write`·`delete <路径>` 真机读写删 / `assets [API|official [文件名]]` 查真清单与来源证明 / `provenance [版本]` 查 77 行钉版来源证明 / `source [API] <文件名|分类>` 回显真源码原文 / `avbtool <args> [--api 37]` 解包真 avbtool.py 真机执行 / `exec '<命令>'` 透传。" +
                    "内置 `selinux` 命令：Android 12–17 SELinux 可执行机制（门+执行+身份+请求+证明+读写删，与 bootchain 共用特权通道与随包真 AOSP 资产）；" +
                    "门 = 特权通道 + 宿主 App 全部权限（Manifest 普通+特殊）+ enforcing/AVC 强制门；" +
                    "请求 = `/sys/fs/selinux/access` 真机 AVC 访问向量计算；证明 = 真机实测回显 + 随包 96 项真 SELinux 源码钉版 commit+sha256（libselinux/checkpolicy/secilc/libsepol/sestatus + 内核 LSM hooks/avc/selinuxfs/policydb/services）。" +
                    "`selinux status` / `gate [--enforce 0|1|permissive|enforcing]` 权限门与强制门切换 / `probe` 全链探测 / `enforce [0|1|permissive|enforcing]` / `context [路径]` / `request <sctx> <tctx> <tclass> <perm>` / `avc` 拒绝审计 / `sepolicy [args]` / `identity` / `perm` / " +
                    "`read`·`write`·`delete <路径>` 真机读写删 / `restorecon <路径>`·`chcon <ctx> <路径>` 上下文写 / `assets [API]` / `source [API] <文件名|selinux>` 回显真源码 / `exec '<命令>'` 透传。" +
                    "对外 API `content://com.seltran.shell.gateway`（v2，需 SHELL_EXEC）：`run` 接通进程内全部能力命令（实测用 `list` 看最新条数），`exec` 借特权通道跑真机 shell，`status`/`ping` 查状态。" +
                    "判断「设置表能不能写」只用 `diag write`（真写临时键→读回→删除）的实测结果，" +
                    "**不要**用权限位或权限数量推断 —— 实测存在「权限位 GRANTED 但 SettingsProvider 仍拒写」的机型。" +
                    "问「相机/麦克风/悬浮窗这类能力有没有权限」用 `perm faces`（按能力面列声明状态 + AppOps 操作码）；" +
                    "`perm self` 只列 manifest 已声明的权限，未声明 ≠ 被拒绝。" +
                    "遇到 SecurityException / permission denied **不要反复改参数重试**：先 priv channels 看通道，有通道就改用 exec。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("action", buildJsonObject {
                            put("type", "string")
                            put("description",
                                "run=执行引擎命令（默认）/ exec=经提权通道执行 shell 命令 / priv=通道与权限 / " +
                                "help=取某条命令完整用法 / list=列出全部命令")
                        })
                        put("command", buildJsonObject {
                            put("type", "string")
                            put("description",
                                "run：引擎命令行，如 `sysinfo`、`settings get global adb_enabled`、`dumpsys battery`、" +
                                "`diag write`（设置表真实写入测试）、`find battery health`（多关键字 AND）。" +
                                "exec：真正的 shell 命令行，如 `id`、`ls -l /data/local/tmp`、`pm list packages -3`。" +
                                "都支持引号与 `|` 管道、`;` 串联。不要用 watch / propwatch / death（长驻命令，会被拒绝）。")
                        })
                        put("name", buildJsonObject {
                            put("type", "string")
                            put("description",
                                "help 时=命令名（如 settings、binder、cmd）；" +
                                "priv 时=子命令：channels（通道状态）/ grant（补授宿主权限）/ perms（权限现状）/ check（自检）/ custom（自定义权限与对外 gateway 接入方法）")
                        })
                    })
                    put("required", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive("action")) })
                })
            })
        })
        // ── 记忆：让 AI 自己往记忆库里写──
        // 没有它，「记忆库」只能靠用户手敲；有了它，对话里值得长期记住的事
        // （称呼、偏好、约定、踩过的坑）由它自己沉淀，用户只负责审阅与删改。
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "memory")
                put("description",
                    "记忆库读写。action=save 存一条值得长期记住的事实（用户偏好/称呼/双方约定/踩过的坑），" +
                    "不需要用户明确要求；action=search 检索；action=list 看全部。" +
                    "scope 决定存在哪一层：persona=当前人格卡私有（默认，别的卡看不到）；" +
                    "conversation=只在这个对话框可见；shared=所有对话和人格都看得到的共享记忆。" +
                    "不要存流水账和一次性的任务细节，只存以后还用得上的事实。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("action", buildJsonObject {
                            put("type", "string")
                            put("description", "save=存一条 / search=按关键词查 / list=列出全部")
                        })
                        put("title", buildJsonObject {
                            put("type", "string"); put("description", "save 时的短标题（可空，空则截取正文前 24 字）")
                        })
                        put("content", buildJsonObject {
                            put("type", "string"); put("description", "save 时的内容：一句完整、可独立成立的事实")
                        })
                        put("group", buildJsonObject {
                            put("type", "string"); put("description", "可选分组，如「偏好」「约定」")
                        })
                        put("tags", buildJsonObject {
                            put("type", "array"); put("items", buildJsonObject { put("type", "string") })
                            put("description", "可选标签")
                        })
                        put("query", buildJsonObject {
                            put("type", "string"); put("description", "search 时的关键词")
                        })
                        put("scope", buildJsonObject {
                            put("type", "string")
                            put("description", "记忆层：persona=当前人格卡私有 / conversation=本对话私有 / shared=全局共享。默认 persona")
                            put("enum", buildJsonArray {
                                add(kotlinx.serialization.json.JsonPrimitive("persona"))
                                add(kotlinx.serialization.json.JsonPrimitive("conversation"))
                                add(kotlinx.serialization.json.JsonPrimitive("shared"))
                            })
                        })
                    })
                    put("required", buildJsonArray { add(kotlinx.serialization.json.JsonPrimitive("action")) })
                })
            })
        })
        // 在线更新（v1.0.0）：只查不装。用户问「有没有新版」时模型要能真的去查，
        // 而不是回一句"请到设置里看"。真正下载安装留在关于页（需用户自己确认安装弹窗）。
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "check_app_update")
                put("description", "检查本应用是否有新版本（查询 GitHub Releases）。只读：不下载、不安装，返回版本号、更新说明与下载地址。")
                put("parameters", buildJsonObject { put("type", "object"); put("properties", buildJsonObject {}) })
            })
        })
        // ── 子 Agent 派发（2026-12-07）────────────────────────────────
        // 派发即返回：调用后可以**立刻结束你的回合**，子 Agent 在后台独立执行；
        // 完成时交付结果会自动写回对话（不会静默丢失）。也可以只把任务的**一部分**
        // 派出去（在 goal 里写清边界），你自己继续做另一部分，最后汇合。
        add(buildJsonObject {
            put("type", "function")
            put("function", buildJsonObject {
                put("name", "delegate_task")
                put("description",
                    "把一个独立子任务派发给后台子 Agent 执行（派发立即返回，不阻塞你）。" +
                    "适合：可并行的独立子任务、耗时的调研/批量处理、你想先结束回合让用户早点看到进展的任务。" +
                    "你可以把整个任务派出去后结束回合，也可以只派一半（goal 里写清楚边界与分工），自己继续做另一半。" +
                    "子 Agent 拥有与你相同的全部工具，完成后把交付结果写回本对话；交付后用户还可以打开它的对话框继续追问。" +
                    "不要把「需要与用户即时来回确认」的活派出去；也不要派与当前任务完全无关的事。")
                put("parameters", buildJsonObject {
                    put("type", "object")
                    put("properties", buildJsonObject {
                        put("title", buildJsonObject {
                            put("type", "string"); put("description", "任务短标题（2-8 字，如「调研三家竞品定价」），用于卡片与对话框")
                        })
                        put("goal", buildJsonObject {
                            put("type", "string"); put("description", "完整任务描述：目标、边界（只做哪一部分）、交付要求（完成后输出什么）。写清楚独立可执行")
                        })
                    })
                    put("required", buildJsonArray {
                        add(kotlinx.serialization.json.JsonPrimitive("goal"))
                    })
                })
            })
        })
    }
    fun execute(name: String, argumentsJson: String): String = runCatching {
        val json = kotlinx.serialization.json.Json { ignoreUnknownKeys = true }
        val args = json.parseToJsonElement(argumentsJson.ifBlank { "{}" }) as kotlinx.serialization.json.JsonObject
        // 🔴 JsonNull 防御：模型显式传 "param":null 时旧代码会拿到字面量 "null"
        //    （kotlinx 的 JsonNull 是 JsonPrimitive 子类，content == "null"），
        //    工具就把字符串 "null" 当真实参数用。null 一律视为「未传」。
        fun str(key: String) = (args[key] as? kotlinx.serialization.json.JsonPrimitive)
            ?.takeIf { it !is kotlinx.serialization.json.JsonNull }?.content
        fun num(key: String): Double = (args[key] as? kotlinx.serialization.json.JsonPrimitive)?.content?.toDoubleOrNull()
            ?: (args[key] as? kotlinx.serialization.json.JsonPrimitive)?.let {
                (it as? kotlinx.serialization.json.JsonPrimitive)?.content?.toDoubleOrNull()
            } ?: 0.0

        when (name) {
            "get_current_time" -> {
                val f = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss EEE", java.util.Locale.CHINA)
                "当前时间：${f.format(java.util.Date())}（设备时区）"
            }
            "calculator" -> {
                val expr = str("expression") ?: throw IllegalArgumentException("缺少 expression")
                val v = Calculator.eval(expr)
                val fmt = if (v == v.toLong().toDouble()) v.toLong().toString() else v.toString()
                "计算结果：$expr = $fmt"
            }
            "random_number" -> {
                val min = num("min").toLong(); val max = num("max").toLong()
                "随机数（$min~$max）：${(min..max).random()}"
            }
            "linux" -> LinuxTool.run(str("action") ?: "run", str("command"), num("timeout_secs"))
            // SeltranShell：系统接口 shell（进程内直调 Binder/AIDL）+ 提权通道（Shizuku/root/无线ADB）。
            // 五个动作都要兜住参数缺失 —— 直接把 null 传下去会变成整条工具调用崩掉。
            "seltranshell" -> when (val act = (str("action") ?: "run").lowercase()) {
                "list" -> runCatching {
                    com.seltran.shell.kit.SeltranShellEngine.commandList()
                        .joinToString("\n") { (n, d) -> "  ${n.padEnd(14)} $d" }
                        .ifBlank { "（引擎未就绪：" + com.seltran.shell.kit.SeltranShellEngine.lastInitError + "）" }
                }.getOrElse { "列命令失败：${it.message}" }
                "help" -> {
                    val n = str("name")
                    if (n.isNullOrBlank()) "help 需要 name（命令名），如 name=settings"
                    else com.seltran.shell.kit.SeltranShellEngine.helpFor(n.trim())
                }
                "run" -> {
                    val c = str("command")
                    if (c.isNullOrBlank()) "run 需要 command，如 command=\"sysprop get ro.build.version.release\""
                    else com.seltran.shell.kit.SeltranShellEngine.runForAi(c)
                }
                // 以 shell(2000)/root(0) 身份执行：进程内命令被 uid 拒时的正路
                "exec" -> {
                    val c = str("command")
                    if (c.isNullOrBlank()) "exec 需要 command，如 command=\"id\" 或 command=\"ls -l /data/local/tmp\""
                    else com.seltran.shell.kit.SeltranShellEngine.execPrivilegedForAi(c)
                }
                "priv" -> when (val sub = (str("name") ?: "channels").lowercase()) {
                    "channels", "status" -> com.seltran.shell.kit.SeltranShellEngine.privilegeStatusForAi()
                    "grant" -> com.seltran.shell.kit.SeltranShellEngine.grantHostForAi()
                    "perms", "perm" -> com.seltran.shell.kit.SeltranShellEngine.hostPermissions()
                        .joinToString("\n") { r ->
                            (if (r.granted) "✔ " else "✘ ") + r.short + "  [" + r.how + "]" +
                                if (!r.granted && r.note.isNotBlank()) " — " + r.note else ""
                        }.ifBlank { "未取到权限表（Context 未注入）" }
                    "check" -> com.seltran.shell.kit.SeltranShellEngine.selfCheck()
                        .joinToString("\n") { p ->
                            (if (p.ok) "✔ " else "✘ ") + p.what + if (p.detail.isNotBlank()) " — " + p.detail else ""
                        }.ifBlank { "自检未返回结果" }
                    "custom", "own", "seltran" -> com.seltran.shell.kit.SeltranShellEngine.runForAi("priv custom")
                    else -> "未知 priv 子命令：$sub（可用 channels / grant / perms / check / custom）"
                }
                else -> "未知 action：$act（可用 run / exec / priv / help / list）"
            }
            "check_app_update" -> {
                val cur = com.seltran.BuildConfig.VERSION_NAME
                when (val r = kotlinx.coroutines.runBlocking { UpdateChecker.check(cur) }) {
                    is UpdateChecker.Result.UpToDate -> "当前 v${r.current} 已是最新版本。"
                    is UpdateChecker.Result.NoRelease -> "查询成功，但仓库暂无 Release（当前 v${r.current}）。"
                    is UpdateChecker.Result.Failed -> "检查失败：${r.reason}"
                    is UpdateChecker.Result.Available -> buildString {
                        val rel = r.release
                        append("发现新版本 ${rel.tag}（当前 v${r.current}）")
                        if (rel.dateText.isNotBlank()) append("，发布于 ${rel.dateText}")
                        append("\n安装包：${rel.sizeText}")
                        if (rel.apkUrl.isNotBlank()) append("\n下载：${rel.apkUrl}")
                        if (rel.pageUrl.isNotBlank()) append("\n发布页：${rel.pageUrl}")
                        if (rel.notes.isNotBlank()) append("\n\n更新说明：\n" + rel.notes.trim().take(1200))
                        append("\n\n提示用户可在「设置 › 关于 Seltran › 检查更新」里一键下载安装。")
                    }
                }
            }
            "web_search" -> WebSearch.search(
                str("query") ?: throw IllegalArgumentException("缺少 query"),
                (num("count").takeIf { it > 0 } ?: 6.0).toInt()
            )
            "ask_user" -> {
                val el = runCatching {
                    kotlinx.serialization.json.Json.parseToJsonElement(argumentsJson.ifBlank { "{}" })
                }.getOrNull() as? kotlinx.serialization.json.JsonObject
                val choices = (el?.get("choices") as? kotlinx.serialization.json.JsonArray)
                    ?.mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { p -> p !is kotlinx.serialization.json.JsonNull }?.content }
                    ?: emptyList()
                com.seltran.data.AskUserBridge.ask(
                    question = str("question") ?: throw IllegalArgumentException("缺少 question"),
                    choices = choices,
                    html = str("html").orEmpty(),
                    kind = (str("kind") ?: "info").lowercase(),
                )
            }
            "memory" -> when ((str("action") ?: "list").lowercase()) {
                "save" -> com.seltran.data.MemoryBridge.save(
                    title = str("title").orEmpty(),
                    content = str("content").orEmpty(),
                    tags = (runCatching {
                        val el = kotlinx.serialization.json.Json.parseToJsonElement(argumentsJson)
                            .let { it as? kotlinx.serialization.json.JsonObject }?.get("tags")
                    }.getOrNull() as? kotlinx.serialization.json.JsonArray)
                        ?.mapNotNull { (it as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { p -> p !is kotlinx.serialization.json.JsonNull }?.content }
                        ?: emptyList(),
                    group = str("group").orEmpty(),
                    scope = str("scope").orEmpty().ifBlank { "persona" },
                )
                "search" -> com.seltran.data.MemoryBridge.search(str("query").orEmpty())
                else -> com.seltran.data.MemoryBridge.search("")
            }
            else -> "未知工具：$name"
        }
    }.getOrElse { "工具执行出错：${it.message}" }
}

/**
 * 单工具 `linux`：完整操控内置 Linux（busybox + ARM64 二进制翻译引擎，进程内无 root 运行）。
 * AI 自主编排长程任务：action=run 启动命令立即返回（不阻塞长任务）→ poll 轮询输出与状态
 * → wait 等退出（限时）→ restart 硬中断重来。没有内置固定流程。
 */
object LinuxTool {

    private const val POLL_MS = 150L
    private const val MAX_OUTPUT_CHARS = 8000

    fun run(action: String, command: String?, timeoutSecs: Double?): String {
        return try {
            when (action) {
                "run" -> {
                    val cmd = command?.trim().takeUnless { it.isNullOrEmpty() }
                        ?: return "错误：run 需要 command（busybox 命令，如 `ls /rootfs`、`cat 文件`）"
                    val task = LinuxBridge.run(cmd)
                    when {
                        task == -3L -> "会话忙：上一个命令还在跑。先 poll 看状态，或 wait 等退出。"
                        // 失败必须带全文原因：只回一个 -10 等于让模型瞎猜（真机事故教训）。
                        task < 0 -> "启动失败（task=$task）\n" +
                            LinuxBridge.lastError.ifBlank { "（无详细原因，改用 action=info 看现场）" }
                        else -> {
                            // 短命令通常 <1s：等退出再返回（上限 5s），长任务立即返回让 AI poll
                            val deadline = System.currentTimeMillis() + 5000
                            var s = LinuxBridge.poll()
                            while (s.busy && System.currentTimeMillis() < deadline) {
                                Thread.sleep(100)
                                s = LinuxBridge.poll()
                            }
                            format(task, s)
                        }
                    }
                }
                "poll" -> {
                    val s = LinuxBridge.poll()
                    if (!s.busy && s.exit == null) "会话空闲：还没有任务在跑。"
                    else format(0, s)
                }
                "wait" -> {
                    val timeout = ((timeoutSecs ?: 60.0).coerceIn(1.0, 600.0) * 1000).toLong()
                    val deadline = System.currentTimeMillis() + timeout
                    var s = LinuxBridge.poll()
                    while (s.busy && System.currentTimeMillis() < deadline) {
                        Thread.sleep(POLL_MS)
                        s = LinuxBridge.poll()
                    }
                    if (s.busy) "仍在运行（等待超时 ${timeout / 1000}s）。继续用 poll 跟踪。" else format(0, s)
                }
                "restart" -> if (LinuxBridge.restart()) "会话已重建（硬中断，一切清空）。"
                    else "重建失败\n" + LinuxBridge.lastError.ifBlank { "（无详细原因，改用 action=info 看现场）" }
                // 现场自检：so 加载通路 / 原生窗口 / 会话句柄 / 内存。真机出问题时先跑这个。
                "info", "diag" -> LinuxBridge.diag()
                else -> "未知 action：$action（可用：run / poll / wait / restart / info）"
            }
        } catch (e: Throwable) {
            val st = if (e is OutOfMemoryError || e is StackOverflowError)
                "\n" + e.stackTraceToString().take(3000) + "\n" + LinuxBridge.diagHeap() else ""
            "linux 工具出错：${e::class.simpleName} ${e.message}$st"
        }
    }

    private fun format(task: Long, s: LinuxBridge.State): String {
        val head = if (task > 0) "任务 $task 已启动。" else ""
        // 措辞很重要：「已退出」会让人以为会话死了，其实只是上一条命令跑完了。
        val status = if (s.busy) "状态：运行中" else "状态：空闲（上一条命令 exit code=${s.exit}）"
        // 终端序列（颜色/光标控制等）对模型无意义，剥离后再给文本
        val text = stripAnsi(s.output)
        val body = when {
            text.isNotBlank() ->
                if (text.length > MAX_OUTPUT_CHARS) "…[截断，仅显示末尾 ${MAX_OUTPUT_CHARS} 字符]\n" + text.takeLast(MAX_OUTPUT_CHARS)
                else text
            s.outputLen > 0 -> "（输出缓冲有 ${s.outputLen} 字节，但解不出可显示文本——可能全是控制序列/二进制；终端页可见）"
            else -> "（无输出；命令可能只做了重定向/副作用，exit code=${s.exit}）"
        }
        return "[ch-linux build v1.9.11 | ${com.seltran.data.NativeLib.summary()}]\n$head\n$status\n输出（stdout 与 stderr 合并）:\n$body"
    }

    /** 剥离 ANSI/VT100 转义序列：CSI 序列、OSC 及其他 ESC 引导的控制序列。 */
    private fun stripAnsi(s: String): String = s
        .replace(Regex("\u001B\\[[0-9;?]*[ -/]*[@-~]"), "")   // CSI（颜色、光标等）
        .replace(Regex("\u001B\\][^\u0007\u001B]*(\u0007|\u001B\\\\)"), "") // OSC
        .replace(Regex("\u001B[@-_]"), "")                    // 其余单字符转义
        .replace("\r", "")
}

/** 递归下降算术表达式求值（+ - * / % ^ 和括号），无外部依赖。 */
object Calculator {
    fun eval(expr: String): Double {
        val s = expr.replace(Regex("\\s+"), "")
        val p = Parser(s)
        val v = p.parseExpr()
        if (p.pos < s.length) throw IllegalArgumentException("无法解析的表达式：$expr")
        return v
    }

    private class Parser(val s: String) {
        var pos = 0
        fun peek() = if (pos < s.length) s[pos] else '\u0000'

        fun parseExpr(): Double {
            var v = parseTerm()
            while (peek() == '+' || peek() == '-') {
                val op = s[pos++]; val r = parseTerm()
                v = if (op == '+') v + r else v - r
            }
            return v
        }

        fun parseTerm(): Double {
            var v = parsePow()
            while (peek() == '*' || peek() == '/' || peek() == '%') {
                val op = s[pos++]; val r = parsePow()
                v = when (op) { '*' -> v * r; '/' -> v / r; else -> v % r }
            }
            return v
        }

        fun parsePow(): Double {
            val base = parseUnary()
            if (peek() == '^') { pos++; val e = parsePow(); return Math.pow(base, e) }
            return base
        }

        fun parseUnary(): Double {
            if (peek() == '-') { pos++; return -parseUnary() }
            if (peek() == '+') { pos++; return parseUnary() }
            return parseAtom()
        }

        fun parseAtom(): Double {
            if (peek() == '(') {
                pos++
                val v = parseExpr()
                if (peek() != ')') throw IllegalArgumentException("缺少右括号")
                pos++
                return v
            }
            val start = pos
            while (peek().isDigit() || peek() == '.') pos++
            if (start == pos) throw IllegalArgumentException("位置 $pos 处无法解析")
            return s.substring(start, pos).toDouble()
        }
    }
}
