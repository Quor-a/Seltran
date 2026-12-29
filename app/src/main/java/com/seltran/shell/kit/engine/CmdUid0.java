package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.data.TtyBridge;
import com.seltran.data.UkernelRunner;
import com.seltran.shell.ShellPrivilege;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * {@code uid0} —— 无 root 真机上「以 UID0 执行」的分层方法矩阵（SeltranShell 一等公民）。
 *
 * <h3>为什么要这一条命令</h3>
 * 「真机 UID0」在 Android 上不是一回事，AI 最容易把三层混成一层，探索一半就下错结论：
 * <ol>
 *   <li><b>L0 真机内核 uid=0</b>：只有设备已 root（su / Magisk / KernelSU / APatch）时，
 *       经 [ShellPrivilege] 的 Root 通道执行，真机进程 uid 真的是 0。无 root 时拿不到，
 *       这是 Android 内核 + SELinux 的硬边界，不是 App 的能力问题。</li>
 *   <li><b>L2 真机 Linux 内核 + proot -0 虚拟 UID0</b>：终端 Alpine rootfs 由 proot 以
 *       {@code -0}（ptrace 虚拟化 uid）启动，guest 内 {@code id -u} 真返回 0，可
 *       {@code apk add}、写 guest 的 /etc、跑需要 root 视角的 Linux 命令；<b>跑在真机 Linux
 *       内核上</b>（--bind=/proc /sys 可见真内核），但真机进程仍是 App uid，不是内核 root。</li>
 *   <li><b>L3 ukernel guest UID0</b>：{@code --root}（uid0 + 全 41 位 capability）/ {@code --root-direct}
 *       （DAC→MAC→seccomp 三层判定），纯用户态内核仿真，用于研究 SELinux/seccomp 权限边界，
 *       不接触真机内核状态。</li>
 * </ol>
 * 另有一条 <b>L1 shell(2000)</b>：Shizuku / 无线 ADB / USB ADB，身份 2000 不是 0，
 * 但能 pm grant、读 /data/local/tmp、动系统设置，很多「以为要 root」的事其实这条就够。
 *
 * <h3>「不写死」的含义</h3>
 * 本命令<b>不把某一层写死成唯一答案</b>：先 [status] 真值探测当前设备哪几层可用，
 * 再按目标选层（[run] 自动选最高可用层，[proot] / [ukernel] 指定层），并始终把
 * 「进程视角 uid0」与「真机内核 uid0」的边界讲清楚。目的是让 AI 一眼知道用什么、
 * 什么时候该停，而不是自己一层层试、把 guest 仿真当成真机 root。
 */
public final class CmdUid0 {

    private CmdUid0() { }

    public static void register(Shell sh) {
        sh.register(new CmdUid0Impl());
    }

    private static String usageText() { return USAGE; }

    private static final String USAGE =
        "uid0 —— 无 root 真机上「以 UID0 执行」的分层方法矩阵（不写死单一路径）\n"
      + "\n"
      + "  四层身份，别混为一谈（真值探测用 uid0 status）：\n"
      + "    L0 真机内核 uid=0   设备已 root(su) 经 exec 通道；无 root 时拿不到（内核硬边界）\n"
      + "    L1 shell(2000)      Shizuku / 无线ADB / USB ADB；非 uid0，但能 pm grant / 动系统\n"
      + "    L2 proot -0 虚拟0   真机 Linux 内核 + Alpine guest，id -u=0，可装包/改 guest 文件\n"
      + "                       （真机进程仍是 App uid，不是内核 root）\n"
      + "    L3 ukernel guest 0  --root / --root-direct：uid0+41 caps+SELinux AVC 三层判定（仿真）\n"
      + "\n"
      + "子命令:\n"
      + "  uid0 / uid0 status         逐层真值探测：哪层可用 + 各层 id -u + 边界\n"
      + "  uid0 run <命令...>         自动选最高可用 UID0 层执行，回显实际身份与边界\n"
      + "  uid0 proot <命令...>       明确走 L2 真机内核 + proot -0 guest（id -u=0）\n"
      + "  uid0 ukernel [选项] <程序> 明确走 L3 ukernel guest root（--root / --root-direct）\n"
      + "  uid0 method                方法矩阵：按目标选哪一层、各层能做什么\n"
      + "  uid0 boundary              一句话边界（给 AI 引述，别把仿真说成真机 root）\n"
      + "\n"
      + "常用:\n"
      + "  uid0 status\n"
      + "  uid0 run id\n"
      + "  uid0 proot 'id -u; apk add --no-cache curl; curl -V'\n"
      + "  uid0 ukernel --api 37 --verbose examples/root_direct.ukl\n"
      + "  uid0 ukernel --root --api 37 --verbose examples/selinux_demo.ukl";

    static class CmdUid0Impl implements Shell.Command {
        public String name() { return "uid0"; }

        public String desc() {
            return "无 root 真机以 UID0 执行的分层方法矩阵（真机 root / proot -0 / ukernel guest）";
        }

        public String usage() { return usageText(); }

        public String exec(String[] argv, Shell sh) {
            Context ctx = sh.context();
            if (argv.length == 0) return status(ctx);
            String first = argv[0];
            if (first.equals("status") || first.equals("-s")) return status(ctx);
            if (first.equals("method") || first.equals("help") || first.equals("--help")) return USAGE;
            if (first.equals("boundary")) return BOUNDARY;
            if (first.equals("run")) return run(ctx, argv);
            if (first.equals("proot")) return proot(ctx, argv);
            if (first.equals("ukernel")) return ukernel(ctx, argv);
            return "✘ 未知子命令：" + first + "\n" + USAGE;
        }
    }

    private static final String BOUNDARY =
        "边界：只有 L0(su) 是真机内核 uid=0；L2(proot -0) 是跑在真机 Linux 内核上的 ptrace 虚拟 UID0" +
        "（guest 内 id -u=0、可装包/改 guest 文件，真机进程仍是 App uid）；" +
        "L3(ukernel --root/--root-direct) 是纯用户态内核仿真。无 root 时拿不到真机内核 root，" +
        "这是 Android 内核 + SELinux 的硬边界，不是 App 缺陷；别把 guest 仿真说成「真机已 root」。";

    // ==================================================================
    //  L0 / L1 通道真值
    // ==================================================================

    private static boolean rootReady() {
        for (ShellPrivilege.Channel c : ShellPrivilege.INSTANCE.channels()) {
            if (c.getReady() && c.getLabel() != null && c.getLabel().contains("Root")) return true;
        }
        return false;
    }

    private static List<ShellPrivilege.Channel> shellChannels() {
        List<ShellPrivilege.Channel> out = new ArrayList<>();
        for (ShellPrivilege.Channel c : ShellPrivilege.INSTANCE.channels()) {
            if (c.getReady() && c.getLabel() != null && !c.getLabel().contains("Root")) out.add(c);
        }
        return out;
    }

    // ==================================================================
    //  L2 真机内核 + proot -0
    // ==================================================================

    /** 在 proot -0 guest 里跑一条脚本，返回 "code|out|err" 的简化结构。 */
    private static TtyBridge.GuestResult guest(String script, long timeoutMs) {
        return TtyBridge.runGuestScript(script, "/workspace", timeoutMs);
    }

    private static String l2Probe() {
        try {
            TtyBridge.GuestResult r = guest("id -u", 90_000);
            if (r.code == 0 && r.out.trim().equals("0")) return "可用（guest id -u=0）";
            return "不可用（proot 返回 " + r.code + "：" + trim(r.err, 160) + "）";
        } catch (Throwable t) {
            return "不可用（" + t.getClass().getSimpleName() + ": " + t.getMessage() + "）";
        }
    }

    private static String proot(Context ctx, String[] argv) {
        if (argv.length < 2) {
            return "用法：uid0 proot <命令...>   例：uid0 proot 'id -u; apk add --no-cache curl'\n"
                 + "走 L2 真机 Linux 内核 + proot -0（guest 内 id -u=0，真机进程仍是 App uid）";
        }
        StringBuilder script = new StringBuilder();
        for (int i = 1; i < argv.length; i++) {
            if (i > 1) script.append(' ');
            script.append(argv[i]);
        }
        TtyBridge.GuestResult r = guest(script.toString(), 600_000);
        StringBuilder sb = new StringBuilder();
        sb.append("[L2 真机 Linux 内核 + proot -0 虚拟 UID0；guest 视角 uid=0，真机进程仍是 App uid]\n");
        if (!r.out.isEmpty()) sb.append(r.out);
        if (!r.err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(r.err);
        }
        if (sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
        sb.append("[exit ").append(r.code).append(']');
        return sb.toString();
    }

    // ==================================================================
    //  L3 ukernel guest root
    // ==================================================================

    private static String ukernel(Context ctx, String[] argv) {
        if (!UkernelRunner.available(ctx)) {
            return "✘ " + UkernelRunner.whyUnavailable(ctx);
        }
        List<String> args = new ArrayList<>();
        if (argv.length <= 1) {
            args.add("--root");
            args.add("--verbose");
            args.add("examples/root_direct.ukl");
        } else {
            args.addAll(Arrays.asList(argv).subList(1, argv.length));
        }
        // 复用 CmdsUkernel 的路径映射（examples 短名 / /workspace 绝对路径）
        args = CmdsUkernel.resolveArgsForUid0(ctx, args);
        UkernelRunner.Result r = UkernelRunner.exec(ctx, args);
        StringBuilder sb = new StringBuilder();
        sb.append("[L3 ukernel guest UID0（--root / --root-direct：uid0+41 caps+SELinux AVC 三层判定，纯用户态仿真）]\n");
        if (!r.out.isEmpty()) sb.append(r.out);
        if (!r.err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(r.err);
        }
        if (sb.length() == 0) sb.append("（无输出，退出码 ").append(r.code).append("）");
        else if (r.code != 0) {
            if (sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append("[ukernel 退出码 ").append(r.code).append(']');
        }
        return sb.toString();
    }

    // ==================================================================
    //  status / run
    // ==================================================================

    private static String status(Context ctx) {
        boolean l0 = rootReady();
        List<ShellPrivilege.Channel> l1 = shellChannels();
        String l2 = l2Probe();
        boolean l3 = UkernelRunner.available(ctx);
        StringBuilder sb = new StringBuilder();
        sb.append("UID0 分层真值探测（当前设备）\n");
        sb.append("  L0 真机内核 uid=0  : ").append(l0 ? "✔ 可用（设备已 root，exec 以 uid=0 执行）"
                : "✘ 不可用（无 root；Android 内核 + SELinux 硬边界，非 App 缺陷）").append('\n');
        sb.append("  L1 shell(2000)     : ");
        if (l1.isEmpty()) sb.append("✘ 无通道（Shizuku / 无线ADB / USB ADB 任选其一）");
        else {
            sb.append("✔ ").append(l1.size()).append(" 条：");
            for (int i = 0; i < l1.size(); i++) {
                if (i > 0) sb.append(" + ");
                sb.append(l1.get(i).getLabel());
            }
            sb.append("（身份 2000，非 uid0）");
        }
        sb.append('\n');
        sb.append("  L2 proot -0 虚拟0  : ").append(l2).append('\n');
        sb.append("  L3 ukernel guest 0 : ").append(l3
                ? "✔ 可用（--root / --root-direct，uid0+41 caps+SELinux 三层判定）"
                : "✘ " + UkernelRunner.whyUnavailable(ctx)).append('\n');
        sb.append('\n').append(BOUNDARY).append('\n');
        sb.append("\n怎么选（不写死）：\n");
        sb.append("  · 要真机内核 root 且设备已 root → exec / uid0 run（L0）\n");
        sb.append("  · 无 root 要在真机内核上装包、改 Linux 文件系统、跑 root 视角命令 → uid0 proot（L2）\n");
        sb.append("  · 要研究 SELinux AVC / seccomp / capability 三层权限边界 → uid0 ukernel（L3）\n");
        sb.append("  · 只是 pm grant / 动系统设置 / 读 /data/local/tmp → 多数 L1 shell(2000) 就够，不必找 root\n");
        String s = sb.toString();
        while (s.endsWith("\n")) s = s.substring(0, s.length() - 1);
        return s;
    }

    private static String run(Context ctx, String[] argv) {
        if (argv.length < 2) {
            return "用法：uid0 run <命令...>   例：uid0 run id / uid0 run 'id -u; echo hi'\n"
                 + "自动选最高可用 UID0 层（L0 真机 root → L2 proot -0），并回显实际身份与边界。";
        }
        StringBuilder cmd = new StringBuilder();
        for (int i = 1; i < argv.length; i++) {
            if (i > 1) cmd.append(' ');
            cmd.append(argv[i]);
        }
        if (rootReady()) {
            ShellPrivilege.Exec e = ShellPrivilege.INSTANCE.exec(cmd.toString(), 30_000L);
            StringBuilder sb = new StringBuilder();
            sb.append("[L0 真机内核 uid=0 / su 通道]\n");
            sb.append(e.getOutput());
            if (sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            return sb.toString();
        }
        // 无 root：落 L2 真机内核 + proot -0 虚拟 UID0（这是无 root 真机上唯一可执行 UID0 的路径）
        TtyBridge.GuestResult r = guest(cmd.toString(), 600_000);
        if (r.code == 126 && r.err.contains("终端")) {
            return "✘ 无 root，且 L2 proot 尚未就绪：" + r.err
                 + "\n提示：先打开一次终端页让 rootfs 就绪，再跑 uid0 run；"
                 + "或明确用 uid0 ukernel 走 L3 仿真。\n" + BOUNDARY;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("[无 root → 自动选 L2 真机 Linux 内核 + proot -0 虚拟 UID0；guest 视角 uid=0，真机进程仍是 App uid]\n");
        if (!r.out.isEmpty()) sb.append(r.out);
        if (!r.err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(r.err);
        }
        if (sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
        sb.append("[exit ").append(r.code).append("]\n").append(BOUNDARY);
        return sb.toString();
    }

    private static String trim(String s, int max) {
        if (s == null) return "";
        String t = s.trim().replace('\n', ' ');
        return t.length() <= max ? t : t.substring(0, max) + "…";
    }
}
