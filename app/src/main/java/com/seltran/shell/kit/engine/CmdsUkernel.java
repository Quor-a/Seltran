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
      + "  两套解释器: .ukl 字节码 VM / 真实 AArch64 (A64) 机器码解释器（汇编成真实 32 位 A64 编码，\n"
      + "              支持反汇编、导出 raw 镜像、装载 raw/ELF64 AArch64）\n"
      + "  用户态内核: Linux arm64 asm-generic syscall 子集 + memfs + 进程上下文\n"
      + "  SELinux   : UKP 策略加载、属性展开、条件布尔、AVC allow/dontaudit/auditallow、\n"
      + "              neverallow 校验、enforcing/permissive 切换、type=1400 审计\n"
      + "  版本画像  : Android 8.0 (API 26) ~ Android 17 (API 37) 的内核/GKI/sepolicy/policyvers\n"
      + "  私有调用  : 1024..1057（AVC_QUERY / SETBOOL / GETAPI / EXEC / 属性 / keystore2 / 文件名转换 ...）\n"
      + "\n"
      + "子命令:\n"
      + "  ukernel profiles                 12 代 Android 版本画像表（= --dump）\n"
      + "  ukernel selftest                 内建自检（A64 黄金编码 + VM + 策略，= --selftest）\n"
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
      + "\n"
      + "选项:\n"
      + "  --api N            版本画像 26..37（默认 37）        --permissive    只审计不拒绝\n"
      + "  --policy <x.ukp>   指定策略文件                      --verbose       打印画像/规则数/steps\n"
      + "  --arm64            用 AArch64 解释器（自动识别 \\x7fELF 走 ELF 加载）\n"
      + "  --arm64-dis        反汇编可执行段                    --arm64-trace   逐条打印 PC + 反汇编\n"
      + "  --arm64-emit <f>   导出 raw A64 机器码镜像            --arm64-bin     装载 raw bin\n"
      + "  --arm64-entry <a>  raw bin 入口地址                  --arm64-elf-bias <a>  ET_DYN 基址\n"
      + "  --arm64-dump-regs  结束打印 x0..x30/v0..v31/p0..p15  --arm64-guest-trap LO:HI  SVC 区间用户态替身\n"
      + "\n"
      + "常用:\n"
      + "  ukernel run hello.ukl\n"
      + "  ukernel run --api 30 selinux_demo.ukl\n"
      + "  ukernel run --api 37 --arm64 --arm64-dis arm64_hello.s\n"
      + "  ukernel run --arm64 --arm64-emit /workspace/hello.bin arm64_hello.s\n"
      + "  ukernel exec 'for f in \"$UKERNEL_EXAMPLES\"/*.ukl; do ukernel run \"$f\" >/dev/null 2>&1; echo \"$f rc=$?\"; done'\n"
      + "  ukernel exec -f /workspace/regress.sh\n"
      + "\n"
      + "终端里也内置同一个 ukernel（/usr/local/bin/ukernel，策略/示例在 /usr/local/share/ukernel，\n"
      + "同样支持 exec；/workspace 是两端的文件交汇点）。";

    /** 选项里后面还要跟一个值的那几个（做路径补全时不能把它们的值当程序文件）。 */
    private static final List<String> VALUE_OPTS = Arrays.asList(
        "--api", "--policy", "--arm64-emit", "--arm64-entry", "--arm64-elf-bias", "--arm64-guest-trap"
    );

    static class CmdUkernel implements Shell.Command {
        public String name() { return "ukernel"; }

        public String desc() {
            return "用户态「内核 + 解释器」：.ukl VM / AArch64 机器码 / SELinux 策略 / 12 代版本画像";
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
                return run(ctx, listOf("--dump"));
            }
            if (first.equals("selftest") || first.equals("--selftest")) {
                return run(ctx, listOf("--selftest"));
            }
            if (first.equals("examples") || first.equals("example")) {
                return examples(ctx);
            }
            if (first.equals("policy") || first.equals("policies")) {
                return policy(ctx, argv);
            }
            if (first.equals("exec")) {
                return runExec(ctx, argv);
            }
            List<String> rest = new ArrayList<>();
            if (first.equals("run")) {
                rest.addAll(Arrays.asList(argv).subList(1, argv.length));
            } else {
                rest.addAll(Arrays.asList(argv));
            }
            if (rest.isEmpty()) return USAGE;
            return run(ctx, resolveArgs(ctx, rest));
        }
    }

    // ==================================================================
    //  执行 / 输出合并
    // ==================================================================

    private static String run(Context ctx, List<String> args) {
        UkernelRunner.Result r = UkernelRunner.exec(ctx, args);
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
    private static String runExec(Context ctx, String[] argv) {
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
          .append("  ukernel run --arm64 arm64_alu.s\n");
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
