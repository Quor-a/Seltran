package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.data.UkernelRunner;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code ukernel dev} —— AI 在 SeltranShell 内**持续开发 AArch64 机器码**的工作台后端。
 *
 * <h3>为什么是一个「工作台」而不是一次性命令</h3>
 * {@code libukernel.so} 已内建标准 AArch64 (A64) 汇编器（.s → 真实 32 位 A64 编码）、
 * 反汇编、raw 镜像导出/装载、逐条 trace、寄存器 dump、Linux arm64 syscall 与 SELinux 策略仿真。
 * 但这些原本是零散的 {@code --arm64-*} 选项，AI 每次要自己拼一长串、跑完即弃，
 * 既无法跨轮迭代，也无法把产物固化下来反复使用。本类把它收成一套可持续的开发闭环：
 *
 * <ul>
 *   <li><b>持久化项目</b>：每个项目是 {@code /workspace/a64/<name>/}，含 prog.s（源码）、
 *       prog.bin（raw 机器码）、goal.txt（开发目标）、history.log（迭代日志）、manifest（状态）；
 *       /workspace 是 SeltranShell ↔ 终端的文件交汇点，跨对话、跨两端都在。</li>
 *   <li><b>持续迭代</b>：{@code write --b64} 写码 → {@code build} 汇编 → {@code cycle}
 *       一键 build+run+断言并给诊断，AI 据此改码再跑，直到 PASS。</li>
 *   <li><b>产物固化复用</b>：{@code install <name> <alias>} 把项目注册成常驻命令别名
 *       （持久化到 SharedPreferences），之后敲 {@code <alias>} 一键跑已导出的机器码。</li>
 * </ul>
 *
 * <h3>为什么写码走 base64</h3>
 * Shell 的解析器按引号/分号/换行切语句，A64 汇编里大量 {@code ; # $ " '} 会被拆碎。
 * {@code dev write <name> --b64 <base64>} 让整份源码变成纯 [A-Za-z0-9+/=] 单 token，
 * 彻底绕开引号与换行边界 —— 与终端 {@code sel} 桥同一思路。
 *
 * <p>本类不实现 {@link Shell.Command}（不增加命令总数），由 {@code CmdsUkernel} 分发。
 */
public final class A64Dev {

    private A64Dev() { }

    /** 工作区根（终端 /workspace 的宿主真实目录），与 UkernelRunner.workspaceDir 同一事实源。 */
    private static File wsRoot(Context ctx) {
        return UkernelRunner.workspaceDir(ctx);
    }

    /** 项目根目录：/workspace/a64/<name>。 */
    private static File projDir(Context ctx, String name) {
        return new File(new File(wsRoot(ctx), "a64"), name);
    }

    private static final Pattern NAME_OK = Pattern.compile("[A-Za-z0-9_-]{1,48}");
    private static final Pattern ENTRY_RE = Pattern.compile("entry=0x([0-9a-fA-F]+)");
    private static final Pattern EMITTED_RE = Pattern.compile("emitted (\\d+) bytes");

    private static final String F_SRC = "prog.s";
    private static final String F_BIN = "prog.bin";
    private static final String F_GOAL = "goal.txt";
    private static final String F_LOG = "history.log";
    private static final String F_MAN = "manifest.properties";
    private static final String F_ALIASES = "aliases.txt";

    private static final String USAGE =
        "ukernel dev —— AArch64 机器码持续开发工作台（项目落 /workspace/a64/<name>/，跨对话/终端同源）\n"
      + "\n"
      + "  开发闭环:  init → write(--b64) → build → run/cycle → 看诊断改码 → cycle 直到 PASS → install 固化\n"
      + "\n"
      + "子命令:\n"
      + "  ukernel dev status                     工作台总览（项目数/常驻命令数/工作区路径）\n"
      + "  ukernel dev ls                         列出全部项目及源码/机器码/目标/最近状态\n"
      + "  ukernel dev init <名> [目标]           建项目骨架（含最小可运行 A64 模板）\n"
      + "  ukernel dev write <名> --b64 <base64>  写 .s 源码（强推 base64，规避引号/分号/换行）\n"
      + "  ukernel dev write <名> <单行源码>      直接写单行源码（多行请用 --b64）\n"
      + "  ukernel dev raw <名> <hex 机器码>      直接写 32 位 A64 机器码字（小端，空格/逗号分隔）\n"
      + "  ukernel dev cat <名>                   查看当前 .s 源码\n"
      + "  ukernel dev goal <名> <目标>           记录开发目标，供跨对话恢复上下文\n"
      + "  ukernel dev build <名> [--api N]       汇编 .s → 导出 raw prog.bin，记录 entry/字节数\n"
      + "  ukernel dev dis <名> [--bin]           反汇编（默认 .s；--bin 反汇编已导出镜像）\n"
      + "  ukernel dev run <名> [--bin] [--trace] [--regs] [--api N] [--permissive]\n"
      + "                                        运行（默认跑 .s；--bin 跑已导出/raw 写入的机器码）\n"
      + "  ukernel dev cycle <名> [--expect <子串>] [--exit N] [--trace] [--regs] [--api N]\n"
      + "                                        一键 build+run+断言，PASS/FAIL + 失败诊断（AI 自主迭代用）\n"
      + "  ukernel dev log <名> [N]               查看迭代历史（最近 N 条，默认 20）\n"
      + "  ukernel dev install <名> <别名>        注册为常驻命令别名（持久化，敲别名即跑机器码）\n"
      + "  ukernel dev uninstall <别名>           移除常驻命令别名\n"
      + "  ukernel dev installed                  列出已注册的常驻 A64 命令\n"
      + "\n"
      + "示例:\n"
      + "  ukernel dev init add3 '计算 3+4 并打印结果'\n"
      + "  ukernel dev write add3 --b64 <base64-of-.s>\n"
      + "  ukernel dev cycle add3 --expect '7' --exit 0\n"
      + "  ukernel dev install add3 myadd\n"
      + "  myadd                                   # 之后一键运行，无需再敲 ukernel\n";

    /** 由 CmdsUkernel 分发进来；argv 为 dev 之后的全部 token。 */
    public static String exec(Context ctx, String[] argv, Shell sh) {
        if (argv.length == 0 || argv[0].equals("help") || argv[0].equals("--help")
                || argv[0].equals("-h") || argv[0].equals("-?")) {
            return USAGE;
        }
        String sub = argv[0];
        String[] rest = Arrays.copyOfRange(argv, 1, argv.length);
        switch (sub) {
            case "status":    return cmdStatus(ctx, sh);
            case "ls":        return cmdLs(ctx);
            case "init":      return cmdInit(ctx, rest);
            case "write":
            case "put":       return cmdWrite(ctx, rest);
            case "raw":       return cmdRaw(ctx, rest);
            case "cat":
            case "src":       return cmdCat(ctx, rest);
            case "goal":      return cmdGoal(ctx, rest);
            case "build":     return cmdBuild(ctx, rest);
            case "dis":       return cmdDis(ctx, rest);
            case "run":       return cmdRun(ctx, rest, false);
            case "cycle":     return cmdRun(ctx, rest, true);
            case "log":       return cmdLog(ctx, rest);
            case "install":   return cmdInstall(ctx, rest, sh);
            case "uninstall": return cmdUninstall(ctx, rest, sh);
            case "installed": return cmdInstalled(ctx);
            default:
                return "未知 dev 子命令: " + sub + "\n" + USAGE;
        }
    }

    // ==================================================================
    //  项目骨架 / 列表 / 状态
    // ==================================================================

    private static String cmdStatus(Context ctx, Shell sh) {
        File base = new File(wsRoot(ctx), "a64");
        File[] dirs = base.listFiles(File::isDirectory);
        int n = dirs == null ? 0 : dirs.length;
        List<String> installed = loadAliases(base);
        return "AArch64 机器码持续开发工作台\n"
             + "  工作区   : " + base.getAbsolutePath() + "（终端 /workspace/a64，两端同源）\n"
             + "  项目数   : " + n + "\n"
             + "  常驻命令 : " + installed.size() + (installed.isEmpty() ? "" : "  " + installed) + "\n"
             + "  原生内核 : " + (UkernelRunner.available(ctx) ? "就绪" : "缺失：" + UkernelRunner.whyUnavailable(ctx)) + "\n"
             + "  引擎命令 : " + sh.commandCount() + " 条（dev 不新增顶层命令）\n"
             + "\n闭环: dev init → dev write --b64 → dev build → dev cycle(--expect/--exit) → dev install";
    }

    private static String cmdLs(Context ctx) {
        File base = new File(wsRoot(ctx), "a64");
        File[] dirs = base.listFiles(File::isDirectory);
        if (dirs == null || dirs.length == 0) {
            return "（还没有项目）\n先用 ukernel dev init <名> [目标] 建一个。";
        }
        Arrays.sort(dirs, (a, b) -> a.getName().compareTo(b.getName()));
        StringBuilder sb = new StringBuilder();
        sb.append(String.format("%-16s %8s %8s %-8s %-6s %s%n",
                "项目", "源码B", "机器码B", "entry", "最近rc", "目标"));
        sb.append("──────────────────────────────────────────────────────────────\n");
        for (File d : dirs) {
            if (!NAME_OK.matcher(d.getName()).matches()) continue;
            Properties m = readManifest(d);
            File src = new File(d, F_SRC), bin = new File(d, F_BIN);
            String goal = readOneLine(new File(d, F_GOAL));
            if (goal.length() > 40) goal = goal.substring(0, 39) + "…";
            sb.append(String.format("%-16s %8d %8d %-8s %-6s %s%n",
                    d.getName(), src.isFile() ? src.length() : 0,
                    bin.isFile() ? bin.length() : 0,
                    m.getProperty("entry", "-"), m.getProperty("last_rc", "-"), goal));
        }
        return sb.toString();
    }

    private static String cmdInit(Context ctx, String[] argv) {
        if (argv.length < 1) return "用法: ukernel dev init <名> [目标]";
        String name = argv[0];
        if (!NAME_OK.matcher(name).matches()) return "✘ 项目名只能用字母/数字/_/-（1~48 字符）：" + name;
        File d = projDir(ctx, name);
        if (!d.mkdirs() && !d.isDirectory()) return "✘ 建项目目录失败：" + d;
        File src = new File(d, F_SRC);
        if (!src.exists()) {
            String tpl = "; " + name + ".s —— ukernel dev 生成的 AArch64 (A64) 起点模板\n"
                       + "; 改这段汇编，然后 ukernel dev cycle " + name + " --expect '..." + "' 迭代\n"
                       + ".str msg  \"a64 dev: OK\\n\"\n"
                       + "\n"
                       + "_start:\n"
                       + "    mov x0, #1          ; fd=1 stdout\n"
                       + "    adr x1, msg\n"
                       + "    mov x2, #0          ; len=0 → 内核按 C 串求长\n"
                       + "    mov x8, #64         ; write\n"
                       + "    svc #0\n"
                       + "    mov x8, #93         ; exit_group\n"
                       + "    mov x0, #0\n"
                       + "    svc #0\n";
            writeText(src, tpl);
        }
        if (argv.length >= 2) {
            StringBuilder goal = new StringBuilder();
            for (int i = 1; i < argv.length; i++) {
                if (i > 1) goal.append(' ');
                goal.append(argv[i]);
            }
            writeText(new File(d, F_GOAL), goal.toString());
        }
        Properties m = readManifest(d);
        m.setProperty("name", name);
        m.setProperty("builds", "0");
        writeManifest(d, m);
        appendLog(d, "init", 0, "created " + src.getAbsolutePath());
        return "✔ 项目已就绪：" + d.getAbsolutePath() + "\n"
             + "  源码：" + src.getAbsolutePath() + "\n"
             + "  下一步：ukernel dev cat " + name + " 看模板，或 dev write " + name
             + " --b64 <base64> 写自己的汇编，再 dev cycle " + name + " --expect 'a64 dev: OK'";
    }

    private static String cmdCat(Context ctx, String[] argv) {
        String name = needName(argv, "ukernel dev cat <名>");
        if (name == null) return USAGE;
        File src = new File(projDir(ctx, name), F_SRC);
        if (!src.isFile()) return "✘ 项目 " + name + " 还没有 prog.s（先 dev init / dev write）";
        return readText(src);
    }

    private static String cmdGoal(Context ctx, String[] argv) {
        if (argv.length < 2) return "用法: ukernel dev goal <名> <目标描述>";
        String name = argv[0];
        if (!NAME_OK.matcher(name).matches()) return "✘ 非法项目名：" + name;
        File d = projDir(ctx, name);
        if (!d.isDirectory()) return "✘ 项目不存在：" + name + "（先 dev init）";
        StringBuilder goal = new StringBuilder();
        for (int i = 1; i < argv.length; i++) {
            if (i > 1) goal.append(' ');
            goal.append(argv[i]);
        }
        writeText(new File(d, F_GOAL), goal.toString());
        appendLog(d, "goal", 0, goal.toString());
        return "✔ 已记录目标：" + goal;
    }

    // ==================================================================
    //  写源码（base64 为主）
    // ==================================================================

    private static String cmdWrite(Context ctx, String[] argv) {
        if (argv.length < 2) {
            return "用法:\n  ukernel dev write <名> --b64 <base64>\n  ukernel dev write <名> <单行源码>";
        }
        String name = argv[0];
        if (!NAME_OK.matcher(name).matches()) return "✘ 非法项目名：" + name;
        File d = projDir(ctx, name);
        if (!d.isDirectory()) {
            String e = cmdInit(ctx, new String[]{name});
            if (e.startsWith("✘")) return e;
        }
        String source;
        if (argv[1].equals("--b64") || argv[1].equals("--base64")) {
            if (argv.length < 3) return "✘ --b64 需要一个 base64 字符串";
            String b64 = argv[2].replace('-', '+').replace('_', '/');
            try {
                source = new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                return "✘ base64 解码失败：" + e.getMessage();
            }
        } else {
            StringBuilder sb = new StringBuilder();
            for (int i = 1; i < argv.length; i++) {
                if (i > 1) sb.append(' ');
                sb.append(argv[i]);
            }
            source = sb.toString();
            if (source.contains(";") || source.contains("\n")) {
                return "✘ 源码含 ; 或换行会被 Shell 拆碎，请把整份 .s 做 base64 后用 "
                     + "ukernel dev write " + name + " --b64 <base64> 写入";
            }
        }
        if (source.isEmpty()) return "✘ 源码为空";
        File src = new File(d, F_SRC);
        writeText(src, source);
        Properties m = readManifest(d);
        m.setProperty("name", name);
        m.setProperty("mode", "src");
        m.setProperty("dirty", "1");
        writeManifest(d, m);
        appendLog(d, "write", 0, source.getBytes(StandardCharsets.UTF_8).length + "B");
        return "✔ 已写入 " + src.getAbsolutePath() + "（" + source.getBytes(StandardCharsets.UTF_8).length
             + " 字节，" + source.split("\n", -1).length + " 行）\n"
             + "  下一步：ukernel dev build " + name + " 或 dev cycle " + name + " --expect '...'";
    }

    /** 直接写 A64 机器码字：把 hex 解析成 32 位小端字序列写 prog.bin（entry=0）。 */
    private static String cmdRaw(Context ctx, String[] argv) {
        if (argv.length < 2) return "用法: ukernel dev raw <名> <hex 机器码>（如 'd2800015 d2800020 d2800000'）";
        String name = argv[0];
        if (!NAME_OK.matcher(name).matches()) return "✘ 非法项目名：" + name;
        File d = projDir(ctx, name);
        if (!d.isDirectory()) {
            String e = cmdInit(ctx, new String[]{name});
            if (e.startsWith("✘")) return e;
        }
        StringBuilder hex = new StringBuilder();
        for (int i = 1; i < argv.length; i++) hex.append(argv[i]);
        String clean = hex.toString().replaceAll("[\\s,;_]+", "").replaceFirst("^0[xX]", "");
        if (clean.isEmpty() || (clean.length() & 7) != 0 || !clean.matches("[0-9a-fA-F]+")) {
            return "✘ 机器码须为 8 位十六进制 A64 指令字（空格/逗号分隔，总长是 8 的倍数）";
        }
        int words = clean.length() / 8;
        byte[] bytes = new byte[words * 4];
        for (int i = 0; i < words; i++) {
            long w = Long.parseLong(clean.substring(i * 8, i * 8 + 8), 16);
            for (int b = 0; b < 4; b++) bytes[i * 4 + b] = (byte) ((w >>> (b * 8)) & 0xff);
        }
        File bin = new File(d, F_BIN);
        try {
            java.nio.file.Files.write(bin.toPath(), bytes);
        } catch (IOException e) {
            return "✘ 写镜像失败：" + e.getMessage();
        }
        Properties m = readManifest(d);
        m.setProperty("name", name);
        m.setProperty("mode", "raw");
        m.setProperty("entry", "0x0");
        m.setProperty("bytes", String.valueOf(bytes.length));
        m.setProperty("dirty", "0");
        int builds = parseInt(m.getProperty("builds", "0")) + 1;
        m.setProperty("builds", String.valueOf(builds));
        writeManifest(d, m);
        appendLog(d, "raw", 0, words + " words / " + bytes.length + "B");
        return "✔ 已写入 " + words + " 条 A64 机器码（" + bytes.length + " 字节）→ " + bin.getAbsolutePath()
             + "\n  下一步：ukernel dev run " + name + " --bin --regs  或  dev cycle " + name + " --bin --expect '...'";
    }

    // ==================================================================
    //  build / dis / run / cycle
    // ==================================================================

    private static String cmdBuild(Context ctx, String[] argv) {
        String name = needName(argv, "ukernel dev build <名> [--api N]");
        if (name == null) return USAGE;
        File d = projDir(ctx, name);
        File src = new File(d, F_SRC), bin = new File(d, F_BIN);
        if (!src.isFile()) return "✘ 源码不存在：" + src;
        Opt o = Opt.parse(argv, 1);
        String out = nativeOut(ctx, o, "--arm64", "--arm64-emit", bin.getAbsolutePath(), src.getAbsolutePath());
        // emit 成功返回 0 且不执行程序；失败时 out 里带 "✘ ..." 前缀
        if (out.startsWith("✘")) return "✘ build 失败：" + out.substring(2);
        Properties m = readManifest(d);
        m.setProperty("name", name);
        m.setProperty("mode", "src");
        m.setProperty("api", String.valueOf(o.api));
        m.setProperty("dirty", "0");
        int builds = parseInt(m.getProperty("builds", "0")) + 1;
        m.setProperty("builds", String.valueOf(builds));
        Matcher em = EMITTED_RE.matcher(out);
        if (em.find()) m.setProperty("bytes", em.group(1));
        Matcher en = ENTRY_RE.matcher(out);
        if (en.find()) m.setProperty("entry", "0x" + en.group(1));
        writeManifest(d, m);
        appendLog(d, "build", 0, "emit " + (bin.isFile() ? bin.length() : 0) + "B entry="
                + m.getProperty("entry", "?"));
        return "✔ build 成功 #" + builds + " → " + bin.getAbsolutePath() + "\n"
             + "  " + out.trim() + "\n"
             + "  下一步：ukernel dev run " + name + " --bin  或  dev cycle " + name + " --expect '...'";
    }

    private static String cmdDis(Context ctx, String[] argv) {
        String name = needName(argv, "ukernel dev dis <名> [--bin] [--api N]");
        if (name == null) return USAGE;
        File d = projDir(ctx, name);
        Opt o = Opt.parse(argv, 1);
        File target;
        List<String> args = new ArrayList<>();
        args.add("--api"); args.add(String.valueOf(o.api));
        args.add("--arm64"); args.add("--arm64-dis");
        if (o.useBin) {
            target = new File(d, F_BIN);
            if (!target.isFile()) return "✘ 还没有 prog.bin（先 dev build " + name + "）";
            args.add("--arm64-bin");
            args.add("--arm64-entry");
            args.add(readManifest(d).getProperty("entry", "0x0"));
        } else {
            target = new File(d, F_SRC);
        }
        if (!target.isFile()) return "✘ 目标不存在：" + target;
        args.add(target.getAbsolutePath());
        String out = nativeOut(ctx, o, args.toArray(new String[0]));
        return splitDisassembly(out);
    }

    /**
     * run / cycle 共用的执行器。
     * cycle=true 时先 build 再 run，并按 --expect / --exit 断言，附带失败诊断供 AI 自主迭代。
     */
    private static String cmdRun(Context ctx, String[] argv, boolean cycle) {
        String tag = cycle ? "cycle" : "run";
        if (argv.length < 1) return "用法: ukernel dev " + tag + " <名> "
                + (cycle ? "[--expect <子串>] [--exit N] [--trace] [--regs] [--api N]"
                         : "[--bin] [--trace] [--regs] [--api N] [--permissive]");
        String name = argv[0];
        if (!NAME_OK.matcher(name).matches()) return "✘ 非法项目名：" + name;
        File d = projDir(ctx, name);
        if (!d.isDirectory()) return "✘ 项目不存在：" + name + "（先 dev init）";
        Opt o = Opt.parse(argv, 1);
        File src = new File(d, F_SRC), bin = new File(d, F_BIN);
        if (!o.useBin && !src.isFile()) return "✘ 源码不存在：" + src;

        String buildNote = "";
        if (cycle && !o.useBin) {
            // cycle 默认从 .s 重新汇编；--bin 则跳过 build，直接跑已导出/raw 写入的机器码
            String b = cmdBuild(ctx, new String[]{name, "--api", String.valueOf(o.api)});
            if (b.startsWith("✘")) return "✘ " + tag + "：build 阶段失败\n" + b;
            buildNote = "build ✔\n";
        }
        if (!bin.isFile() && (o.useBin || cycle)) return "✘ 机器码镜像不存在：" + bin + "（先 dev build 或 dev raw）";

        List<String> args = new ArrayList<>();
        args.add("--api"); args.add(String.valueOf(o.api));
        if (o.permissive) args.add("--permissive");
        if (o.useBin) {
            args.add("--arm64-bin");
            args.add("--arm64-entry");
            args.add(readManifest(d).getProperty("entry", "0x0"));
        } else {
            args.add("--arm64");
        }
        if (o.trace) args.add("--arm64-trace");
        if (o.dis) args.add("--arm64-dis");
        if (o.regs) args.add("--arm64-dump-regs");
        args.add((o.useBin ? bin : src).getAbsolutePath());

        UkernelRunner.Result r = UkernelRunner.exec(ctx, args);
        String merged = merge(r);
        Properties m = readManifest(d);
        m.setProperty("last_rc", String.valueOf(r.code));
        m.setProperty("last_api", String.valueOf(o.api));
        writeManifest(d, m);
        appendLog(d, tag, r.code, "rc=" + r.code + " out=" + r.out.replace('\n', ' ').trim().substring(0, Math.min(80, r.out.replace('\n', ' ').trim().length())));

        if (!cycle) {
            return buildNote + merged + (r.code != 0 ? "\n[退出码 " + r.code + "]" : "");
        }

        boolean pass = r.code == o.expectExit;
        if (o.expect != null && !o.expect.isEmpty()) {
            pass = pass && merged.contains(o.expect);
        }
        StringBuilder sb = new StringBuilder();
        sb.append(pass ? "✔ PASS" : "✘ FAIL");
        sb.append("  [").append(name).append("]  rc=").append(r.code)
          .append(" (期望 ").append(o.expectExit).append(')');
        if (o.expect != null && !o.expect.isEmpty()) {
            sb.append("  期望输出含 '").append(o.expect).append("' → ")
              .append(merged.contains(o.expect) ? "命中" : "未命中");
        }
        sb.append('\n').append(buildNote).append(merged);
        if (!pass) {
            sb.append("\n── 诊断提示 ──\n")
              .append("  · ukernel dev cat ").append(name).append("        看当前源码\n")
              .append("  · ukernel dev cycle ").append(name)
              .append(" --trace --regs       逐条执行 + 寄存器现场\n")
              .append("  · 改码：ukernel dev write ").append(name)
              .append(" --b64 <整份.s的base64>，再跑 cycle 直到 PASS");
        } else {
            sb.append("\n  达成目标后可固化：ukernel dev install ").append(name).append(" <别名>");
        }
        return sb.toString();
    }

    private static String cmdLog(Context ctx, String[] argv) {
        String name = needName(argv, "ukernel dev log <名> [N]");
        if (name == null) return USAGE;
        int n = 20;
        if (argv.length >= 2) {
            try { n = Math.max(1, Math.min(200, Integer.parseInt(argv[1]))); } catch (NumberFormatException ignored) { }
        }
        File f = new File(projDir(ctx, name), F_LOG);
        if (!f.isFile()) return "（" + name + " 还没有迭代记录）";
        List<String> lines = readLines(f);
        int from = Math.max(0, lines.size() - n);
        StringBuilder sb = new StringBuilder("迭代历史：" + name + "（共 " + lines.size() + " 条，显示最近 "
                + (lines.size() - from) + " 条）\n");
        for (int i = from; i < lines.size(); i++) sb.append(lines.get(i)).append('\n');
        return sb.toString();
    }

    // ==================================================================
    //  产物固化为常驻命令（alias 持久化）
    // ==================================================================

    private static String cmdInstall(Context ctx, String[] argv, Shell sh) {
        if (argv.length < 2) return "用法: ukernel dev install <名> <别名>";
        String name = argv[0], alias = argv[1];
        if (!NAME_OK.matcher(name).matches()) return "✘ 非法项目名：" + name;
        if (!alias.matches("[A-Za-z_][A-Za-z0-9_-]{0,31}")) {
            return "✘ 别名只能用字母/数字/_/- 且以字母或 _ 开头（≤32 字符）：" + alias;
        }
        File d = projDir(ctx, name);
        File bin = new File(d, F_BIN);
        if (!d.isDirectory()) return "✘ 项目不存在：" + name;
        Properties m = readManifest(d);
        if (!"raw".equals(m.getProperty("mode")) && (!bin.isFile() || "1".equals(m.getProperty("dirty")))) {
            String b = cmdBuild(ctx, new String[]{name});
            if (b.startsWith("✘")) return "✘ install 前 build 失败：" + b;
            m = readManifest(d);
        }
        if (!bin.isFile()) return "✘ 机器码镜像不存在：" + bin;
        if (sh.commands().containsKey(alias.toLowerCase())) {
            return "✘ 别名 " + alias + " 与内置命令重名，换一个（内置命令优先，不会展开别名）";
        }
        String entry = readManifest(d).getProperty("entry", "0x0");
        String expansion = "ukernel run --arm64-bin --arm64-entry " + entry + " " + bin.getAbsolutePath();
        sh.setAlias(alias, expansion);
        File base = new File(wsRoot(ctx), "a64");
        List<String> aliases = loadAliases(base);
        aliases.remove(alias);
        aliases.add(alias);
        saveAliases(base, aliases);
        m.setProperty("alias", alias);
        writeManifest(d, m);
        appendLog(d, "install", 0, "alias=" + alias);
        return "✔ 已注册常驻命令：" + alias + "\n"
             + "  展开：" + expansion + "\n"
             + "  现在直接敲 " + alias + " 即可运行这段 A64 机器码（重启 App 仍在；ukernel dev uninstall "
             + alias + " 移除）";
    }

    private static String cmdUninstall(Context ctx, String[] argv, Shell sh) {
        if (argv.length < 1) return "用法: ukernel dev uninstall <别名>";
        String alias = argv[0];
        sh.removeAlias(alias);
        File base = new File(wsRoot(ctx), "a64");
        List<String> aliases = loadAliases(base);
        aliases.remove(alias);
        saveAliases(base, aliases);
        appendLog(new File(wsRoot(ctx), "a64"), "uninstall", 0, "alias=" + alias);
        return "✔ 已移除常驻命令：" + alias;
    }

    private static String cmdInstalled(Context ctx) {
        List<String> aliases = loadAliases(new File(wsRoot(ctx), "a64"));
        if (aliases.isEmpty()) return "（还没有常驻 A64 命令）\n用 ukernel dev install <名> <别名> 固化机器码。";
        StringBuilder sb = new StringBuilder("常驻 A64 命令（" + aliases.size() + " 条，敲别名即跑）：\n");
        for (String a : aliases) sb.append("  ").append(a).append('\n');
        return sb.toString();
    }

    // ==================================================================
    //  原生调用与输出整理
    // ==================================================================

    /** 调 libukernel.so（cwd=filesDir/ukernel；程序/镜像一律传绝对路径）。 */
    private static UkernelRunner.Result nativeExec(Context ctx, List<String> args) {
        return UkernelRunner.exec(ctx, args);
    }

    private static String nativeOut(Context ctx, Opt o, String... extra) {
        List<String> args = new ArrayList<>();
        args.add("--api"); args.add(String.valueOf(o.api));
        args.addAll(Arrays.asList(extra));
        UkernelRunner.Result r = nativeExec(ctx, args);
        return merge(r);
    }

    private static String merge(UkernelRunner.Result r) {
        StringBuilder sb = new StringBuilder();
        if (!r.out.isEmpty()) sb.append(r.out);
        if (!r.err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(r.err);
        }
        return sb.toString();
    }

    /** 反汇编结果里把 0x....  %08x  助记符 行单独归到「反汇编」段，其余为执行输出。 */
    private static String splitDisassembly(String merged) {
        StringBuilder dis = new StringBuilder(), run = new StringBuilder();
        for (String line : merged.split("\n", -1)) {
            if (line.matches("\\s*0x[0-9a-fA-F]+\\s+[0-9a-fA-F]{8}\\s+.*")) {
                dis.append(line).append('\n');
            } else {
                run.append(line).append('\n');
            }
        }
        StringBuilder sb = new StringBuilder();
        if (dis.length() > 0) sb.append("反汇编：\n").append(dis);
        String rest = run.toString().trim();
        if (!rest.isEmpty()) sb.append("执行输出：\n").append(rest).append('\n');
        return sb.length() == 0 ? "（无输出）" : sb.toString();
    }

    // ==================================================================
    //  参数解析
    // ==================================================================

    private static final class Opt {
        int api = 37, expectExit = 0;
        boolean useBin, trace, dis, regs, permissive;
        String expect;

        static Opt parse(String[] argv, int from) {
            Opt o = new Opt();
            for (int i = from; i < argv.length; i++) {
                String a = argv[i];
                switch (a) {
                    case "--bin": o.useBin = true; break;
                    case "--trace": o.trace = true; break;
                    case "--dis": o.dis = true; break;
                    case "--regs":
                    case "--arm64-dump-regs": o.regs = true; break;
                    case "--permissive": o.permissive = true; break;
                    case "--api":
                        if (i + 1 < argv.length) o.api = clampApi(argv[++i]);
                        break;
                    case "--exit":
                        if (i + 1 < argv.length) {
                            try { o.expectExit = Integer.parseInt(argv[++i]); } catch (NumberFormatException ignored) { }
                        }
                        break;
                    case "--expect":
                        if (i + 1 < argv.length) o.expect = argv[++i];
                        break;
                    default:
                        if (a.startsWith("--api=")) o.api = clampApi(a.substring(6));
                        break;
                }
            }
            return o;
        }

        private static int clampApi(String s) {
            try {
                int v = Integer.parseInt(s.replaceAll("[^0-9]", ""));
                return v >= 26 && v <= 37 ? v : 37;
            } catch (NumberFormatException e) {
                return 37;
            }
        }
    }

    private static String needName(String[] argv, String usage) {
        if (argv.length < 1 || !NAME_OK.matcher(argv[0]).matches()) return null;
        return argv[0];
    }

    // ==================================================================
    //  持久化小工具
    // ==================================================================

    private static void appendLog(File dir, String action, int rc, String detail) {
        if (!dir.isDirectory() && !dir.mkdirs()) return;
        String line = System.currentTimeMillis() + " | " + action + " | rc=" + rc + " | " + detail;
        try {
            java.nio.file.Files.write(new File(dir, F_LOG).toPath(),
                    (line + "\n").getBytes(StandardCharsets.UTF_8),
                    java.nio.file.StandardOpenOption.CREATE,
                    java.nio.file.StandardOpenOption.APPEND);
        } catch (IOException ignored) { }
    }

    private static Properties readManifest(File dir) {
        Properties p = new Properties();
        File f = new File(dir, F_MAN);
        if (f.isFile()) {
            try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
                p.load(in);
            } catch (IOException ignored) { }
        }
        return p;
    }

    private static void writeManifest(File dir, Properties p) {
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(new File(dir, F_MAN))) {
            p.store(out, "ukernel dev project manifest");
        } catch (IOException ignored) { }
    }

    private static List<String> loadAliases(File base) {
        List<String> out = new ArrayList<>();
        File f = new File(base, F_ALIASES);
        if (!f.isFile()) return out;
        for (String s : readLines(f)) {
            s = s.trim();
            if (!s.isEmpty()) out.add(s);
        }
        return out;
    }

    private static void saveAliases(File base, List<String> xs) {
        if (!base.isDirectory() && !base.mkdirs()) return;
        writeText(new File(base, F_ALIASES), String.join("\n", xs) + (xs.isEmpty() ? "" : "\n"));
    }

    private static void writeText(File f, String s) {
        try {
            File parent = f.getParentFile();
            if (parent != null) parent.mkdirs();
            java.nio.file.Files.write(f.toPath(), s.getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) { }
    }

    private static String readText(File f) {
        try {
            return new String(java.nio.file.Files.readAllBytes(f.toPath()), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "✘ 读文件失败：" + e.getMessage();
        }
    }

    private static String readOneLine(File f) {
        if (!f.isFile()) return "";
        List<String> ls = readLines(f);
        return ls.isEmpty() ? "" : ls.get(0).trim();
    }

    private static List<String> readLines(File f) {
        try {
            return java.nio.file.Files.readAllLines(f.toPath(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return Collections.emptyList();
        }
    }

    private static int parseInt(String s) {
        try { return Integer.parseInt(s); } catch (NumberFormatException e) { return 0; }
    }
}
