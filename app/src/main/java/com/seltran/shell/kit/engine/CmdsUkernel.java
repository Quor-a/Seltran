package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.data.UkernelRunner;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * {@code ukernel} —— 跑在 Android 用户层的「用户态内核 + 解释器」。
 *
 * <h3>它和别的命令不是一路</h3>
 * <ul>
 *   <li>{@code sysprop / dumpsys / service / binder} 看的是<b>这台真机</b>现在的系统状态；</li>
 *   <li>{@code bash} 是 anbash（原创 C11 shell）；{@code linux} 工具是 Alpine + proot 终端；</li>
 *   <li>{@code ukernel} 是<b>不需要 root 的用户态内核原型</b>：.ukl 字节码 VM + 标准
 *       AArch64 (A64) 机器码解释器 + Linux arm64 syscall 仿真 + SELinux 策略解释器
 *       （UKP：属性展开 / AVC / neverallow / enforcing-permissive / 1400 审计）+
 *       Android 8~17 版本画像，用来验证「某代 Android 上这条访问会不会被 SELinux 拦」。</li>
 * </ul>
 *
 * <h3>为什么是一个命令而不是新工具</h3>
 * 它是 SeltranShell 命令表的一员：{@code help} / {@code rga} 能搜到，AI 用
 * {@code seltranshell run} 直接调，anbash 里找不到的命令经引擎桥也会转到这里；
 * 终端里同一个二进制装进 guest（见 {@code UkernelRunner.installIntoGuest}）。
 *
 * <h3>参数</h3>
 * 本类只做三件事：子命令分发、路径补全、输出合并；真正的解释执行全部由原生
 * {@code libukernel.so}（静态 ET_EXEC）完成，不在这里复制任何内核/策略事实。
 */
public final class CmdsUkernel {

    private CmdsUkernel() { }

    public static void register(Shell sh) {
        sh.register(new CmdUkernel());
    }

    private static String usageText() { return USAGE; }

    private static final String USAGE =
        "ukernel —— 用户态「解释器 + 内核」（android-ukernel，不需要 root / 刷机 / 内核模块）\n"
      + "\n"
      + "  三套解释器: .ukl 字节码 VM / 真实 AArch64 (A64) 机器码解释器（汇编成真实 32 位 A64 编码，\n"
      + "              支持反汇编、导出 raw 镜像、装载 raw/ELF64 AArch64）/\n"
      + "              x86-64 ELF 解释器（--x86 把 x86-64 静态 ELF 翻译为 A64 机器码双通道执行）\n"
      + "  虚拟 GPU  : 软件 vGPU（/dev/uk_gpu、GLES/Vulkan HAL、fence/submit、GPU 设备声明与权限门）\n"
      + "  用户态内核: Linux arm64 asm-generic syscall 子集 + memfs + 进程上下文\n"
      + "  SELinux   : UKP 策略加载、属性展开、条件布尔、AVC allow/dontaudit/auditallow、\n"
      + "              neverallow 校验、enforcing/permissive 切换、type=1400 审计\n"
      + "  版本画像  : Android 8.0 (API 26) ~ Android 17 (API 37) 的内核/GKI/sepolicy/policyvers/seccomp\n"
      + "  Seccomp   : 完整 cBPF 过滤器引擎，prctl(PR_SET_SECCOMP)/seccomp(277)，在 syscall 分派前执行（先于 AVC）\n"
      + "  权限直通  : root(uid=0 + 41 位 capability) 绕过 Linux DAC；SELinux AVC 在 root 下仍生效\n"
      + "  真内核锚定: 真 Linux 6.6 主线内核源码锚定的 cBPF 常量 + 12 代 KSP 快照 + 三套发行版画像\n"
      + "               root 直通三层判定（DAC uid0+caps → MAC SELinux AVC → seccomp 过滤器代际）\n"
      + "  私有调用  : 1024..1091（AVC_QUERY / EXEC / FCONTEXT / SECCOMP_STAT / CAP_GET / DAC_QUERY /\n"
      + "              SETENFORCE / UK_zygote / KSP_INFO / ROOT_ENTER / ROOT_DIRECT_EXEC / UK_CBPF_RUN /\n"
      + "              UK_HW_CAPS(1065) / UK_HW_CHAN(1068) / UK_HW_HAL(1066) / DEV_CALL(1091) ...）\n"
      + "  能力指纹  : --cap-info（priv_max=1091、dev-call、kernel-hash-sha256）+ --kernel-hash-selftest\n"
      + "\n"
      + "子命令:\n"
      + "  ukernel profiles                 12 代 Android 版本画像表（内核/GKI/sepolicy/policyvers，= --dump）\n"
      + "  ukernel ksp                      真 Linux 6.6 内核锚定 / 12 代 KSP / root 直通三层模型\n"
      + "  ukernel distro                   三套 Linux 发行版画像（Alpine 3.21 / Ubuntu 24.04 / Debian 13）\n"
      + "  ukernel seccomp [API]            Seccomp cBPF 引擎说明 + 各代默认拦截画像与验证命令\n"
      + "  ukernel cap                      root/capability/DAC vs SELinux 分层模型与验证命令\n"
      + "  ukernel selftest                 内建自检（A64 黄金编码 + VM + 策略，= --selftest）\n"
      + "  ukernel caps                     能力指纹（= --cap-info：priv_max=1091 / dev-call / kernel-hash）\n"
      + "  ukernel gpu                      虚拟 GPU / 硬件能力面（/dev/uk_gpu、GLES/Vulkan HAL、fence、UK_HW_*）\n"
      + "  ukernel x86                      x86-64 ELF 解释器用法（--x86 / --x86-dis / --x86-emit-image）\n"
      + "  ukernel hash                     内核镜像/模块哈希登记校验（--kernel-hash*）\n"
      + "  ukernel persist                  持久 overlay（--persist-dir / --persist-reset）\n"
      + "  ukernel avb [info|verify] <镜像> [分区...]  AVB 2.0 vbmeta 解析/签名验真（--avb-info/--avb-verify）\n"
      + "  ukernel apex [info|verify] <.apex>        APEX 包解析/payload AVB 验签+pubkey 绑定\n"
      + "  ukernel vintf [info|check] <manifest> [matrix]  VINTF HAL 清单/兼容性判定\n"
      + "  ukernel ota <脚本>                OTA A/B 更新状态机（--ota-update）\n"
      + "  ukernel input <脚本>              InputFlinger 派发模型（--input-dispatch）\n"
      + "  ukernel module <内核模块> [cert=.. chain=.. crl=..]  内核模块签名验真（--module-signature）\n"
      + "  ukernel identity selftest|verify|keystore  身份命牌自检/验真/密钥库（TEE 不伪造，恒 SOFTWARE）\n"
      + "  ukernel selinux-api <op> [参数...]  libselinux 形 API（getcon/identity/request 等，只放行）\n"
      + "  ukernel gpu-displays             双显示 GPU 面（--gpu-displays）\n"
      + "  ukernel avc-stats                AVC 缓存命中统计（--avc-stats，allow-only）\n"
      + "  ukernel exec-surface [machine|distro]  执行面切换（--exec-surface）\n"
      + "  ukernel boot [check|doctor|status|init] [目录]  公共存储 rootfs-boot 引导链（--boot-*）\n"
      + "  ukernel examples                 列出内置示例（.ukl / .s）及其调用方式\n"
      + "  ukernel policy [API]             列出策略文件（或某个 API 的策略路径/大小）\n"
      + "  ukernel run [选项] <程序>        运行（.ukl 字节码 / .s 汇编 / .elf / --arm64-bin 的 raw）\n"
      + "  ukernel <程序> [选项]            等价于 ukernel run <程序> [选项]\n"
      + "    <程序> 可写 examples 里的文件名（hello.ukl、arm64_hello.s、arm64_hello 也行），\n"
      + "    也可写终端 /workspace 里的绝对路径（与终端共用同一份工作区文件）\n"
      + "    注意：run 不是完整 shell，别加 2>&1 / | —— 要重定向/管道/循环请用 exec\n"
      + "  ukernel exec <shell 脚本>        完整 shell 执行（anbash）：2>&1 / 管道 / for 循环 /\n"
      + "    批量回归 / 退出码统计 / 工具链组合；cwd=/workspace，产物默认落工作区\n"
      + "  ukernel exec -f <脚本文件>       执行 /workspace 里的脚本文件\n"
      + "    exec 里可直接用 ukernel run ... / sel ... / api / rga 等全部 SeltranShell 命令；\n"
      + "    注入 UKERNEL_HOME / UKERNEL_EXAMPLES / UKERNEL_POLICIES / WORKSPACE 环境变量\n"
      + "  ukernel dev <子命令>             AI 持续开发 AArch64 机器码工作台（ukernel dev help 看全表）\n"
      + "    项目落 /workspace/a64/<名>/，与终端同源；init→write(--b64)→build→cycle→install 闭环，\n"
      + "    cycle 一键 build+run+断言并给诊断，install 把机器码注册成常驻命令别名\n"
      + "  ukernel forge <子命令>           AI 自主开发 ukernel 本身（ukernel forge help 看全表）\n"
      + "    源码落 /workspace/ukernel-src/，产物落 /workspace/ukernel-out/；真机 arm64-v8a + 真 Linux 内核原生编译，\n"
      + "    env→audit→get/patch(--b64)→build→test→deploy→exec 闭环，补齐缺失能力/修 bug 后投入使用\n"
      + "\n"
      + "选项:\n"
      + "  --api N            版本画像 26..37（默认 37）        --permissive    只审计不拒绝\n"
      + "  --policy <x.ukp>   指定策略文件                      --verbose       打印画像/规则数/steps\n"
      + "  --arm64            用 AArch64 解释器（自动识别 \\x7fELF 走 ELF 加载）\n"
      + "  --arm64-dis        反汇编可执行段                    --arm64-trace   逐条打印 PC + 反汇编\n"
      + "  --arm64-emit <f>   导出 raw A64 机器码镜像            --arm64-bin     装载 raw bin\n"
      + "  --arm64-entry <a>  raw bin 入口地址                  --arm64-elf-bias <a>  ET_DYN 基址\n"
      + "  --arm64-dump-regs  结束打印 x0..x30/v0..v31/p0..p15  --arm64-guest-trap LO:HI  SVC 区间用户态替身\n"
      + "  --x86 <prog.elf>   x86-64 静态 ELF 翻译执行（透传退出码） --x86-dis <prog.elf>  反汇编\n"
      + "  --x86-emit-image <out.bin> <prog.elf>  导出翻译镜像（约 256MiB，注意磁盘）\n"
      + "  --hw-chan interp|native|auto  双通道选择（解释模拟 / 机器码直调 / 自动）\n"
      + "  --allow-control   允许 guest 声明设备/控制面（hw_gpu_demo.ukl 需此开关）\n"
      + "  --cap-info        能力指纹                            --kernel-hash-selftest  内核哈希自检\n"
      + "  --terminal --rootfs <dir>   Linux 终端会话（PTY+uksh）  --persist-dir <dir>  持久 overlay\n"
      + "  --guest-mem-mb N  guest 地址空间 0..1024（动态增长）   --android17   Android17 boot 画像\n"
      + "  --root-direct      直接取 uid0+capabilities+SYSTEM 过滤器+init 域（三层判定研究）\n"
      + "  --seccomp app|system|none  启用 AOSP 分代 seccomp 画像门禁（在 syscall 分派前、先于 AVC）\n"
      + "  --distro <id>      Linux 发行版画像 alpine|ubuntu2404|debian13（影响 uname/UK_DISTRO/UK_LIBC）\n"
      + "  --dump-distros / --dump-ksp / --ksp-selftest / --real-seccomp-selftest\n"
      + "  --avb-info|--avb-verify <镜像>  --apex-info|--apex-verify <.apex>  --vintf-info <m>|--vintf-check <m> <matrix>\n"
      + "  --ota-update <脚本>  --input-dispatch <脚本>  --module-signature <模块> [cert=.. chain=.. crl=..]\n"
      + "  --identity-attestation-selftest|--identity-attestation-verify <c> <a> <k> <s>|--identity-keystore <dir> <op>\n"
      + "  --selinux-api <op> [参数...]  --gpu-displays  --avc-stats  --exec-surface machine|distro\n"
      + "  --boot-check|--boot-doctor|--rootfs-boot|--rootfs-status[=<目录>]  --boot-init <目录>  --android17[=scripted|present|absent]\n"
      + "  兼容旧开关（保留以兼容旧脚本/提示词，优先用上面的新能力）：\n"
      + "    --root(uid0+全41caps, 保持原域) / --seccomp-auto(等价 --seccomp app) /\n"
      + "    --seccomp-trace(出口打印决策统计) / --seccomp <f.bpf>(迁移提示+按 app 画像执行)\n"
      + "\n"
      + "常用:\n"
      + "  ukernel run hello.ukl\n"
      + "  ukernel run --api 30 selinux_demo.ukl\n"
      + "  ukernel run --api 37 --arm64 --arm64-dis arm64_hello.s\n"
      + "  ukernel run --arm64 --arm64-emit /workspace/hello.bin arm64_hello.s\n"
      + "  ukernel exec 'for f in \"$UKERNEL_EXAMPLES\"/*.ukl; do ukernel run \"$f\" >/dev/null 2>&1; echo \"$f rc=$?\"; done'\n"
      + "  ukernel exec -f /workspace/regress.sh\n"
      + "  ukernel dev init demo '打印 OK' → dev write demo --b64 <base64> → dev cycle demo --expect 'OK'\n"
      + "  ukernel dev install demo mydemo → 直接敲 mydemo 运行\n"
      + "  ukernel forge env → forge audit → forge patch src/ukernel.c --b64 <base64> → forge build → forge test → forge deploy\n"
      + "  ukernel run examples/real_seccomp.ukl → 真 Linux 6.6 cBPF 过滤器判定（app/read=ALLOW, app/capset=TRAP）\n"
      + "  ukernel run --api 37 examples/root_direct.ukl → root 直通三层判定（DAC/MAC/seccomp）\n"
      + "  ukernel run --distro alpine examples/linux_distro.ukl → 三套发行版画像\n"
      + "  ukernel caps  /  ukernel --kernel-hash-selftest → 能力指纹与内核哈希自检\n"
      + "  ukernel run --allow-control --api 37 examples/hw_gpu_demo.ukl → 虚拟 GPU 设备声明/fence/draws\n"
      + "  ukernel run --x86 /workspace/hi64.elf → x86-64 ELF 翻译执行\n"
      + "  ukernel run --root --api 37 --verbose examples/selinux_demo.ukl → 兼容旧 --root, AVC 在 root 下仍拒绝\n"
      + "\n"
      + "终端里也内置同一个 ukernel（/usr/local/bin/ukernel，策略/示例在 /usr/local/share/ukernel，\n"
      + "同样支持 exec；/workspace 是两端的文件交汇点）。";

    /** 选项里后面还要跟一个值的那几个（做路径补全时不能把它们的值当程序文件）。 */
    private static final List<String> VALUE_OPTS = Arrays.asList(
        "--api", "--policy", "--arm64-emit", "--arm64-entry", "--arm64-elf-bias", "--arm64-guest-trap", "--seccomp", "--distro",
        "--x86-emit-image", "--hw-chan", "--persist-dir", "--persist-reset", "--guest-mem-mb",
        "--kernel-hash", "--kernel-hash-register", "--kernel-hash-verify", "--tty-input",
        "--seed", "--sleep-budget-ms", "--uid", "--gid", "--rootfs", "--finding-export", "--arm64-elf",
        "--avb-info", "--avb-verify", "--apex-info", "--apex-verify", "--vintf-info",
        "--ota-update", "--input-dispatch", "--module-signature", "--identity-keystore",
        "--boot-init", "--exec-surface", "--rootfs-boot", "--rootfs-status", "--boot-doctor"
    );
    /** 常见的 shell 重定向 token：ukernel 原生 CLI 不解析重定向，剥离后由 run() 合并 out/err。 */
    private static final java.util.regex.Pattern REDIRECT =
        java.util.regex.Pattern.compile("(?:[12]?>&[12]|&?>[>/]?[^\\s]*)");

    static class CmdUkernel implements Shell.Command {
        public String name() { return "ukernel"; }

        public String desc() {
            return "用户态「内核 + 解释器」：.ukl VM / AArch64 + x86-64 机器码 / 虚拟 GPU / SELinux 策略 / 12 代版本画像";
        }

        public String usage() { return usageText(); }

        public String exec(String[] argv, Shell sh) {
            Context ctx = sh.context();
            if (!UkernelRunner.available(ctx)) {
                return "✘ " + UkernelRunner.whyUnavailable(ctx);
            }
            if (argv.length == 0) return USAGE;
            String first = argv[0];
            if (first.equals("help") || first.equals("--help") || first.equals("-h") || first.equals("-?")) {
                return USAGE;
            }
            if (first.equals("profiles") || first.equals("dump") || first.equals("--dump")) {
                return run(ctx, listOf("--dump"), sh);
            }
            if (first.equals("ksp") || first.equals("kernel")) {
                return kspInfo(ctx);
            }
            if (first.equals("distro") || first.equals("distros")) {
                return distroInfo(ctx);
            }
            if (first.equals("seccomp")) {
                return seccompInfo(ctx);
            }
            if (first.equals("cap") || first.equals("root")) {
                return capInfo(ctx);
            }
            if (first.equals("selftest") || first.equals("--selftest")) {
                return run(ctx, listOf("--selftest"), sh);
            }
            if (first.equals("caps") || first.equals("--cap-info")) {
                return run(ctx, listOf("--cap-info"), sh);
            }
            if (first.equals("gpu") || first.equals("hw")) {
                return gpuInfo(ctx);
            }
            if (first.equals("x86")) {
                return x86Info(ctx);
            }
            if (first.equals("hash") || first.equals("kernel-hash")) {
                return hashInfo(ctx);
            }
            if (first.equals("persist")) {
                return persistInfo(ctx);
            }
            if (first.equals("avb") || first.equals("apex") || first.equals("vintf") ||
                first.equals("ota") || first.equals("input") || first.equals("module") ||
                first.equals("identity") || first.equals("selinux-api") || first.equals("gpu-displays") ||
                first.equals("avc-stats") || first.equals("exec-surface") || first.equals("boot")) {
                List<String> sw = newAndroidSwitchArgs(ctx, first, argv);
                if (sw == null) return "✘ " + first + " 参数不足或非法\n" + USAGE;
                return run(ctx, sw, sh);
            }
            if (first.equals("examples") || first.equals("example")) {
                return examples(ctx);
            }
            if (first.equals("policy") || first.equals("policies")) {
                return policy(ctx, argv);
            }
            if (first.equals("exec")) {
                return runExec(ctx, argv, sh);
            }
            if (first.equals("dev")) {
                // dev 的参数含 base64 / 项目名 / --expect，不做 examples 路径补全
                String[] devArgv = argv.length <= 1 ? new String[0]
                        : Arrays.copyOfRange(argv, 1, argv.length);
                return A64Dev.exec(ctx, devArgv, sh);
            }
            if (first.equals("forge")) {
                String[] forgeArgv = argv.length <= 1 ? new String[0]
                        : Arrays.copyOfRange(argv, 1, argv.length);
                return UkernelForge.exec(ctx, forgeArgv);
            }
            List<String> rest = new ArrayList<>();
            if (first.equals("run")) {
                rest.addAll(Arrays.asList(argv).subList(1, argv.length));
            } else {
                rest.addAll(Arrays.asList(argv));
            }
            if (rest.isEmpty()) return USAGE;
            return run(ctx, resolveArgs(ctx, rest), sh);
        }
    }

    // ==================================================================
    //  执行 / 输出合并
    // ==================================================================

    private static String run(Context ctx, List<String> args, Shell sh) {
        // python3 stdlib / x86-emit-image / 大 ELF 在纯解释器下可达数十秒，给足 180s（默认 30s 会误杀）
        UkernelRunner.Result r = UkernelRunner.exec(ctx, args, 180_000);
        if (sh != null) sh.setLastExitCode(r.code);
        StringBuilder sb = new StringBuilder();
        String out = r.out;
        String err = r.err;
        if (!out.isEmpty()) sb.append(out);
        if (!err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(err);
        }
        if (sb.length() == 0) {
            sb.append("（无输出，退出码 ").append(r.code).append("）");
        } else if (r.code != 0) {
            if (sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append("[ukernel 退出码 ").append(r.code).append(']');
        }
        return sb.toString();
    }

    private static List<String> listOf(String... a) {
        return Arrays.asList(a);
    }

    // ==================================================================
    //  完整 shell 执行器（ukernel exec）
    // ==================================================================

    /**
     * `ukernel exec`：把一整段 shell 脚本交给 anbash 跑，cwd 定在终端 /workspace 的宿主目录，
     * 注入 UKERNEL_* / WORKSPACE 环境变量。脚本里可自由使用 2>&1 / 管道 / for 循环 /
     * 批量回归 / 退出码统计，以及经引擎桥调用 SeltranShell 全部命令（含 ukernel 自己）做工具链组合。
     *
     * - `ukernel exec -f <脚本文件>`：执行工作区里的脚本文件（guest 路径会映射成宿主路径）。
     * - `ukernel exec <脚本...>`：把参数拼成一行脚本（引擎已剥引号，与 bash -c 的处理一致）。
     */
    private static String runExec(Context ctx, String[] argv, Shell sh) {
        if (argv.length <= 1) {
            return "用法:\n  ukernel exec <shell 脚本>      例：ukernel exec 'for f in \"$UKERNEL_EXAMPLES\"/*.ukl; do ukernel run \"$f\" >/dev/null 2>&1; echo \"$f rc=$?\"; done'\n"
                 + "  ukernel exec -f <脚本文件>     执行 /workspace 里的脚本文件";
        }
        com.seltran.data.AnbashRunner.Result r;
        if (argv[1].equals("-f")) {
            if (argv.length < 3) return "✘ -f 需要一个脚本文件路径";
            String path = UkernelRunner.mapGuestPath(ctx, argv[2]);
            File f = new File(path);
            if (!f.isAbsolute()) f = new File(UkernelRunner.workspaceDir(ctx), path);
            if (!f.isFile()) return "✘ 脚本文件不存在：" + f.getAbsolutePath();
            r = UkernelRunner.execScriptFile(ctx, f);
        } else {
            StringBuilder script = new StringBuilder();
            for (int i = 1; i < argv.length; i++) {
                if (i > 1) script.append(' ');
                script.append(argv[i]);
            }
            r = UkernelRunner.execScript(ctx, script.toString());
        }
        if (sh != null) sh.setLastExitCode(r.code);
        StringBuilder sb = new StringBuilder();
        if (!r.out.isEmpty()) sb.append(r.out);
        if (!r.err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(r.err);
        }
        if (sb.length() == 0) {
            sb.append("（无输出，退出码 ").append(r.code).append("）");
        } else if (r.code != 0) {
            if (sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append("[exec 退出码 ").append(r.code).append(']');
        }
        return sb.toString();
    }

    // ==================================================================
    //  参数路径补全：裸文件名 / examples 名 / 终端 guest 路径 都能跑
    // ==================================================================

    /**
     * 把用户写的程序路径补成 cwd（filesDir/ukernel）下可读的相对路径，
     * 并把终端 guest 的 `/workspace` / `/sdcard` / `/mnt/ext` / `/seltran` 映射到宿主真实路径。
     *
     * 解析顺序：guest 路径映射 → 原样（绝对路径或相对 cwd）→ examples/&lt;原样&gt; →
     * examples/&lt;名&gt;.ukl → examples/&lt;名&gt;.s。
     * 都找不到就原样保留 —— 让原生 CLI 自己报 cannot read，而不是替它编一个错误。
     *
     * 带值选项（如 --arm64-emit / --policy / --arm64-entry）的值也做 guest 路径映射，
     * 这样 `--arm64-emit /workspace/hello.bin` 导出的镜像终端立刻可见。
     */
    /** 供 CmdUid0 复用同一套 examples 短名 / 终端 guest 路径映射（单一事实源）。 */
    static List<String> resolveArgsForUid0(Context ctx, List<String> in) {
        return resolveArgs(ctx, in);
    }

    private static List<String> resolveArgs(Context ctx, List<String> in) {
        File work = UkernelRunner.ensureAssets(ctx);
        if (work == null) return in;
        List<String> out = new ArrayList<>(in.size());
        boolean prevTakesValue = false;
        for (String tok : in) {
            if (prevTakesValue) {
                out.add(UkernelRunner.mapGuestPath(ctx, tok));
                prevTakesValue = false;
                continue;
            }
            // Shell 重定向写法（如 2>&1 / >/dev/null）不是 ukernel 的文件名参数：
            // 直接剥离，避免被 mapGuestPath/resolveOne 当成源码路径打开而报"文件不存在"。
            // CmdsUkernel.run 已把 stdout 与 stderr 合并返回，剥离后语义与 2>&1 一致。
            if (REDIRECT.matcher(tok).matches()) continue;
            if (tok.startsWith("-")) {
                out.add(tok);
                if (VALUE_OPTS.contains(tok)) prevTakesValue = true;
                continue;
            }
            String mapped = UkernelRunner.mapGuestPath(ctx, tok);
            out.add(mapped.equals(tok) ? resolveOne(work, tok) : mapped);
        }
        return out;
    }

    private static String resolveOne(File work, String tok) {
        File direct = new File(tok);
        if (direct.isAbsolute() && direct.isFile()) return tok;
        if (new File(work, tok).isFile()) return tok;
        File ex = new File(work, "examples");
        if (new File(ex, tok).isFile()) return "examples/" + tok;
        if (!tok.contains(".")) {
            if (new File(ex, tok + ".ukl").isFile()) return "examples/" + tok + ".ukl";
            if (new File(ex, tok + ".s").isFile()) return "examples/" + tok + ".s";
        }
        return tok;
    }

    // ==================================================================
    //  examples / policy
    // ==================================================================

    private static String kspInfo(Context ctx) {
        return "ukernel KSP / root 直通 —— 真 Linux 6.6 主线内核源码锚定分支增量\n"
          + "  私有 syscall 1081..1090（主线空闲段，避开 1024..1080）：\n"
          + "    1083 UK_KSP_INFO    1084 UK_ROOT_ENTER   1085 UK_ROOT_CAPS\n"
          + "    1086 UK_SECCOMP_CHECK   1087 UK_ROOT_DOMAIN   1088 UK_ROOT_DIRECT_EXEC   1089 UK_ROOT_RESULT\n"
          + "    1090 UK_CBPF_RUN    1081 UK_DISTRO    1082 UK_LIBC\n"
          + "  root 直通三层判定：DAC(uid0+caps 0x2000C6) → MAC(SELinux AVC, enforcing 对 uid0 仍生效)\n"
          + "                    → seccomp(arm64_app_filter / arm64_app_zygote_filter / arm64_system_filter)\n"
          + "  三层全放行才是 rootdirect=OK，任一层拦下即按该层返回 -EPERM/-EACCES；\n"
          + "  真实 cBPF 常量/指令编码/syscall 号全部锚定 Linux 6.6 源码（非教学常量）。\n"
          + "验证：\n"
          + "  ukernel --dump-ksp                 12 代 KSP 快照表\n"
          + "  ukernel --ksp-selftest             792 行 KSP 代际判定\n"
          + "  ukernel --real-seccomp-selftest    1188 行真实 cBPF 判定\n"
          + "  ukernel run --api 37 --verbose examples/root_direct.ukl\n"
          + "  ukernel run --api 37 --permissive --verbose examples/root_direct.ukl（三层全放行）\n"
          + "  ukernel run examples/real_seccomp.ukl（app/read=2147418112 ALLOW, app/capset=196608 TRAP）";
    }

    private static String distroInfo(Context ctx) {
        return "ukernel Linux 发行版画像 —— 真 Linux 6.6 锚定分支增量（三套 arm64 发行版）\n"
          + "  alpine       Alpine Linux 3.21       musl-1.2.5-r12   6.12.120-0-lts\n"
          + "  ubuntu2404   Ubuntu 24.04 LTS (noble) glibc-2.39       6.8.0-31-generic\n"
          + "  debian13     Debian 13 (trixie)       glibc-2.41       6.12.117+deb13-arm64\n"
          + "  --distro <id> 影响 uname / UK_DISTRO(1081) / UK_LIBC(1082)；不带时仍是 Android 画像串。\n"
          + "验证：\n"
          + "  ukernel --dump-distros\n"
          + "  ukernel run --distro alpine examples/linux_distro.ukl\n"
          + "  ukernel run --distro debian13 examples/linux_distro.ukl";
    }

    private static String seccompInfo(Context ctx) {
        return "ukernel Seccomp —— 真 Linux 6.6 主线源码锚定的 cBPF 过滤器引擎\n"
          + "  cBPF 常量/指令编码/syscall 号全部锚定 linux/seccomp.h / bpf_common.h / filter.h，\n"
          + "  seccomp_data(nr, arch=0xc00000b7, IP, args[6])，动作码：\n"
          + "    0x7FFF0000=SECCOMP_RET_ALLOW  0x00030000=SECCOMP_RET_TRAP(SIGSYS)\n"
          + "  三种过滤器代际：arm64_app_filter / arm64_app_zygote_filter / arm64_system_filter；\n"
          + "  API26 起 seccomp-bpf，API30 起分 APP/APP_ZYGOTE/SYSTEM 三类；在 syscall 分派前、先于 AVC 执行。\n"
          + "  CLI 门禁：--seccomp app|system|none（或兼容旧 --seccomp-auto / --seccomp-trace）\n"
          + "  真 cBPF 判定：私有 1090(UK_CBPF_RUN) / 1086(UK_SECCOMP_CHECK)，见示例 real_seccomp.ukl。\n"
          + "验证（x8=syscall nr, x0..x5=args, x0=ret(-errno)）：\n"
          + "  ukernel run examples/real_seccomp.ukl  (app/read=ALLOW 2147418112, app/capset=TRAP 196608)\n"
          + "  ukernel --real-seccomp-selftest        (12 代 × 17 syscall × app/zygote/system 矩阵)\n"
          + "  ukernel --seccomp app --seccomp-trace examples/hello.ukl  (出口打印决策统计)";
    }

    private static String capInfo(Context ctx) {
        return "ukernel root / capability 直通模型 —— 不经过 Android 系统 API，纯 Linux syscall 权限边界\n"
          + "  --root（兼容旧开关）: uid/euid=0 + 全 41 位 capability（CAP_DAC_OVERRIDE / CAP_SYS_ADMIN / CAP_SETUID ...），\n"
          + "    保持当前 SELinux 域；--root-direct（新路线）三层直通见 `ukernel ksp`。\n"
          + "  Linux syscall: getuid(174)/geteuid(175)/getgid(176)/getegid(177)、\n"
          + "    setuid(146)/setgid(144)/setreuid(145)/setresuid(147)/setfsuid(151)、capget(90)/capset(91)\n"
          + "  核心边界（Android 安全模型）：\n"
          + "    root 绕过的是 Linux DAC 文件权限位；SELinux AVC 在 root 下仍然生效（域未切换时一样拒绝）。\n"
          + "    要放行需 CAP_SYS_ADMIN 下 setenforce 0 或切换 SELinux 域，不是单纯 uid=0。\n"
          + "  私有 syscall 1084(UK_ROOT_ENTER) / 1085(UK_ROOT_CAPS) / 1087(UK_ROOT_DOMAIN) /\n"
          + "    1088(UK_ROOT_DIRECT_EXEC) / 1089(UK_ROOT_RESULT)（root 直通三层判定，见 ukernel ksp）\n"
          + "验证：\n"
          + "  ukernel run --root --api 37 --verbose examples/selinux_demo.ukl\n"
          + "  ukernel run --api 37 examples/root_direct.ukl  (三层判定：DAC uid0+caps → MAC AVC → seccomp)\n"
          + "  ukernel --ksp-selftest  (12 代 KSP 代际判定矩阵)";
    }

    private static String gpuInfo(Context ctx) {
        return "ukernel 虚拟 GPU / 硬件能力面 —— 软件 vGPU（is_real=0，不碰真机 GPU 驱动）\n"
          + "  私有 syscall：1065 UK_HW_CAPS / 1066 UK_HW_HAL / 1068 UK_HW_CHAN / 1091 DEV_CALL；\n"
          + "  设备节点 /dev/uk_gpu、/dev/dri/card0 RenderD128、/dev/kgsl-3d0、/dev/mali0；\n"
          + "  GLES/Vulkan HAL、gpu-recorder、submit fence、stats draws；\n"
          + "  --hw-chan interp|native|auto 选双通道（解释模拟 / 机器码直调 / 自动），guest 可经 UK_HW_CHAN 切换；\n"
          + "  --allow-control 允许 guest 声明设备/控制面（未声明时 open /dev/uk_gpu 被拒 -ENOENT）。\n"
          + "验证：\n"
          + "  ukernel caps  （cap-info 含 dev-call / priv_max=1091）\n"
          + "  ukernel run --allow-control --api 37 --hw-chan native examples/hw_gpu_demo.ukl\n"
          + "    输出 native_present / chan_effective / hal_entries=22 / gpu_declare / submit fence / draws";
    }

    private static String x86Info(Context ctx) {
        return "ukernel x86-64 ELF 解释器 —— 把 x86-64 静态 ELF 翻译为 A64 机器码双通道执行\n"
          + "  真实 syscall 透传、退出码透传；不是逐条 x86 模拟，而是 x86-64 → A64 翻译后由 A64 解释器执行。\n"
          + "  --x86 <prog.elf>                    翻译并执行（透传 stdout 与退出码）\n"
          + "  --x86-dis <prog.elf>                反汇编（从 ELF 偏移 0 线性反汇编）\n"
          + "  --x86-emit-image <out.bin> <elf>    只翻译并导出 guest 镜像（约 256MiB，注意磁盘，可用完即删）\n"
          + "验证：\n"
          + "  ukernel run --x86 /workspace/hi64.elf\n"
          + "  ukernel run --x86 /workspace/exit7.elf  （退出码 7 透传）\n"
          + "  注：x86-64 静态 ELF 需自行编译/放置到 /workspace（与终端共用）。";
    }

    private static String hashInfo(Context ctx) {
        return "ukernel 内核镜像/模块哈希登记校验 —— sha256 / sha512（非签名，仅完整性登记校验）\n"
          + "  --kernel-hash FILE                       计算并打印单个内核文件哈希\n"
          + "  --kernel-hash-register ROOT [MANIFEST]   登记 ROOT 下内核镜像/模块到清单\n"
          + "  --kernel-hash-verify ROOT MANIFEST       按清单校验 ROOT 下文件\n"
          + "  --kernel-hash-selftest                   内建向量自检\n"
          + "验证：\n"
          + "  ukernel --kernel-hash-selftest   （vectors=3 sha256=1 sha512=1 signature=absent）\n"
          + "  ukernel caps                     （含 kernel-hash-sha256 能力位）";
    }

    private static String persistInfo(Context ctx) {
        return "ukernel 持久 overlay —— 重启保留 guest 写过的文件（不碰真机 /data、/system）\n"
          + "  --persist-dir <宿主目录>  持久 overlay 上层宿主目录（或环境 UK_PERSIST_DIR；CLI 优先）\n"
          + "  --persist-reset <宿主目录> 工厂重置：只清持久上层后退出，与重启保留分开\n"
          + "  /workspace 是 SeltranShell 与终端的文件交汇点，持久目录建议放 /workspace/uk-persist\n"
          + "验证：\n"
          + "  ukernel run --persist-dir /workspace/uk-persist --rootfs <dir> <程序>\n"
          + "  ukernel --persist-reset /workspace/uk-persist";
    }

    /**
     * 把新合入的「完整安卓对齐」子命令翻译成原生 CLI 开关。
     * 这些开关全部由 ukernel 二进制直接执行并立即返回，不加载 .ukl/ELF；
     * 文件参数统一经 [UkernelRunner.mapGuestPath] 映射终端 /workspace 路径，
     * 不做 examples 短名补全（它们是镜像/清单/脚本路径，不是示例程序）。
     */
    private static List<String> newAndroidSwitchArgs(Context ctx, String sub, String[] argv) {
        List<String> a = new ArrayList<>();
        int n = argv.length - 1; // 去掉 argv[0]=sub
        switch (sub) {
            case "avb": {
                String mode = n >= 1 ? argv[1] : "info";
                if (mode.equals("verify")) {
                    a.add("--avb-verify");
                    if (n < 2) return null;
                    for (int i = 2; i < argv.length; i++) a.add(UkernelRunner.mapGuestPath(ctx, argv[i]));
                } else {
                    a.add("--avb-info");
                    if (n < 2) return null;
                    a.add(UkernelRunner.mapGuestPath(ctx, argv[2]));
                }
                break;
            }
            case "apex": {
                String mode = n >= 1 ? argv[1] : "info";
                if (!mode.equals("info") && !mode.equals("verify")) return null;
                a.add(mode.equals("verify") ? "--apex-verify" : "--apex-info");
                if (n < 2) return null;
                a.add(UkernelRunner.mapGuestPath(ctx, argv[2]));
                break;
            }
            case "vintf": {
                String mode = n >= 1 ? argv[1] : "info";
                if (mode.equals("check")) {
                    a.add("--vintf-check");
                    if (n < 3) return null;
                    a.add(UkernelRunner.mapGuestPath(ctx, argv[2]));
                    a.add(UkernelRunner.mapGuestPath(ctx, argv[3]));
                } else {
                    a.add("--vintf-info");
                    if (n < 2) return null;
                    a.add(UkernelRunner.mapGuestPath(ctx, argv[2]));
                }
                break;
            }
            case "ota":
                if (n < 1) return null;
                a.add("--ota-update"); a.add(UkernelRunner.mapGuestPath(ctx, argv[1]));
                break;
            case "input":
                if (n < 1) return null;
                a.add("--input-dispatch"); a.add(UkernelRunner.mapGuestPath(ctx, argv[1]));
                break;
            case "module": {
                if (n < 1) return null;
                a.add("--module-signature"); a.add(UkernelRunner.mapGuestPath(ctx, argv[1]));
                for (int i = 2; i < argv.length; i++) {
                    String t = argv[i];
                    int eq = t.indexOf('=');
                    if (eq > 0) {
                        String k = t.substring(0, eq + 1), v = t.substring(eq + 1);
                        if (!k.equals("cert-time=")) v = UkernelRunner.mapGuestPath(ctx, v);
                        a.add(k + v);
                    } else a.add(t);
                }
                break;
            }
            case "identity": {
                String op = n >= 1 ? argv[1] : "selftest";
                if (op.equals("verify")) {
                    if (n < 5) return null;
                    a.add("--identity-attestation-verify");
                    for (int i = 2; i <= 5; i++) a.add(UkernelRunner.mapGuestPath(ctx, argv[i]));
                } else if (op.equals("keystore")) {
                    if (n < 3) return null;
                    a.add("--identity-keystore");
                    a.add(UkernelRunner.mapGuestPath(ctx, argv[2]));
                    for (int i = 3; i < argv.length; i++) a.add(argv[i]);
                } else if (op.equals("selftest")) {
                    a.add("--identity-attestation-selftest");
                    if (n >= 2) a.add(UkernelRunner.mapGuestPath(ctx, argv[2]));
                } else return null;
                break;
            }
            case "selinux-api":
                if (n < 1) return null;
                a.add("--selinux-api");
                for (int i = 1; i < argv.length; i++) a.add(argv[i]);
                break;
            case "gpu-displays":
                a.add("--gpu-displays");
                break;
            case "avc-stats":
                a.add("--avc-stats");
                break;
            case "exec-surface":
                a.add("--exec-surface");
                if (n >= 1) a.add(argv[1]);
                break;
            case "boot": {
                String op = n >= 1 ? argv[1] : "check";
                if (op.equals("check") || op.equals("rootfs")) {
                    a.add("--boot-check");
                } else if (op.equals("doctor")) {
                    a.add(n >= 2 ? "--boot-doctor=" + UkernelRunner.mapGuestPath(ctx, argv[2]) : "--boot-doctor");
                } else if (op.equals("status")) {
                    a.add(n >= 2 ? "--rootfs-status=" + UkernelRunner.mapGuestPath(ctx, argv[2]) : "--rootfs-status");
                } else if (op.equals("init")) {
                    if (n < 2) return null;
                    a.add("--boot-init"); a.add(UkernelRunner.mapGuestPath(ctx, argv[2]));
                } else return null;
                break;
            }
            default:
                return null;
        }
        return a;
    }

    private static String examples(Context ctx) {
        File work = UkernelRunner.ensureAssets(ctx);
        if (work == null) return "✘ ukernel 资产解包失败：" + UkernelRunner.lastError();
        File ex = new File(work, "examples");
        String[] names = ex.list();
        if (names == null || names.length == 0) return "✘ examples 目录为空：" + ex;
        Arrays.sort(names);
        List<String> ukl = new ArrayList<>();
        List<String> asm = new ArrayList<>();
        List<String> other = new ArrayList<>();
        for (String n : names) {
            if (n.endsWith(".ukl")) ukl.add(n);
            else if (n.endsWith(".s")) asm.add(n);
            else other.add(n);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("内置示例目录：").append(ex.getAbsolutePath()).append('\n');
        sb.append("\n· .ukl 字节码 VM（").append(ukl.size()).append(" 个）\n  ");
        sb.append(join(ukl, 4)).append('\n');
        sb.append("\n· .s AArch64 (A64) 汇编（").append(asm.size()).append(" 个）\n  ");
        sb.append(join(asm, 4)).append('\n');
        if (!other.isEmpty()) {
            sb.append("\n· 其它（").append(other.size()).append(" 个）\n  ").append(join(other, 4)).append('\n');
        }
        sb.append("\n用法:\n")
          .append("  ukernel run hello.ukl\n")
          .append("  ukernel run --api 30 selinux_demo.ukl\n")
          .append("  ukernel run --arm64 --arm64-dis arm64_hello.s\n")
          .append("  ukernel run --arm64 arm64_alu.s\n")
          .append("  ukernel run --allow-control --api 37 hw_gpu_demo.ukl   (虚拟 GPU 设备/fence/draws)\n")
          .append("  ukernel caps  /  ukernel --kernel-hash-selftest        (能力指纹 / 内核哈希自检)\n");
        return sb.toString();
    }

    private static String join(List<String> xs, int perLine) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < xs.size(); i++) {
            if (i > 0) sb.append((i % perLine == 0) ? "\n  " : "  ");
            sb.append(xs.get(i));
        }
        return sb.toString();
    }

    private static String policy(Context ctx, String[] argv) {
        File work = UkernelRunner.ensureAssets(ctx);
        if (work == null) return "✘ ukernel 资产解包失败：" + UkernelRunner.lastError();
        File dir = new File(work, "policies");
        if (argv.length >= 2) {
            String a = argv[1];
            if (a.startsWith("--api")) {
                // 容忍 `policy --api 30`
                if (a.startsWith("--api=")) a = a.substring("--api=".length());
                else if (argv.length >= 3) a = argv[2];
                else a = "";
            }
            String api = a.replaceAll("[^0-9]", "");
            if (!api.isEmpty()) {
                File f = new File(dir, "android" + api + ".ukp");
                return f.isFile()
                    ? "策略 android" + api + ".ukp：" + f.getAbsolutePath() + "（" + f.length() + " 字节）"
                    : "✘ 没有 API " + api + " 的策略（可用 26..37；ukernel policy 列全部）";
            }
        }
        File[] fs = dir.listFiles();
        if (fs == null) return "✘ 策略目录不可读：" + dir;
        Arrays.sort(fs, (x, y) -> x.getName().compareTo(y.getName()));
        StringBuilder sb = new StringBuilder();
        sb.append("策略目录：").append(dir.getAbsolutePath()).append('\n');
        for (File f : fs) {
            if (!f.isFile() || !f.getName().endsWith(".ukp")) continue;
            sb.append(String.format("  %-22s %5d 字节%n", f.getName(), f.length()));
        }
        sb.append("\n默认按 --api N 自动选 policies/androidN.ukp（N=26..37，默认 37）。");
        return sb.toString();
    }
}
