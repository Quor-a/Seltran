package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.data.UbuntuUserspace;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * {@code ubuntu} —— SeltranShell 安卓层一等公民：Ubuntu 24.04 LTS 最小用户空间真执行。
 *
 * <h3>定位（别和别的东西混）</h3>
 * 不是终端页 Alpine（{@code linux} 工具），不是 `ukernel --distro ubuntu2404` 字符串画像，
 * 更不是 rootfs / proot。它把 Ubuntu 24.04.5 的官方 arm64 用户态二进制 + glibc 运行库 +
 * 真实包管理器（39.5MiB / 112 个官方 .deb，随包 assets/ukernel/userspace/ubuntu2404.pkg）
 * 解出，经 [UkernelRunner] 的原生静态二进制在 ukernel 用户态内核 + AArch64 解释器里
 * **真执行 Ubuntu 官方 arm64 glibc ELF**：`ld-linux-aarch64.so.1` + `libc.so.6` 2.39 +
 * apt/apt-get/apt-cache/apt-config/dpkg/dpkg-deb/dpkg-query + dash/coreutils/grep/sed/tar +
 * python3 3.12/pip/venv（含 ssl/sqlite3/json 等 stdlib）等，
 * 含 /etc/apt 配置、CA bundle、/var/lib/dpkg/status（112 包状态库）与 --persist-dir 持久 overlay。
 *
 * <h3>网络 / DNS / root 分层（如实标注，别把 guest UID0 当真机 root）</h3>
 * socket 族 syscall 由 uk_net.inc 宿主透传（guest 网络 = 宿主 App 网络，非阻塞 connect +
 * poll(POLLOUT) + SO_ERROR），/etc/resolv.conf 取宿主 net.dns1..4 + /etc/hosts + nsswitch；
 * guest 内 id=uid0(root) 是 ukernel 用户态内核模拟的 L3 guest UID0（SELinux allow-only、
 * 256MiB~3.5GiB 动态 guest、不碰真机 /data、/system），宿主真机仍是 u0_a* / u:r:untrusted_app:s0，
 * 无真机 Android root / L0 root。
 *
 * <h3>边界（如实标注，别冒充完整发行版）</h3>
 * apt/apt-get/apt-cache/apt-config/dpkg 系列的 --version、dpkg -l/-s、apt-config dump 等
 * 经 host ukernel 真实 ELF 实测 exit 0 跑通；apt 走 HTTP + /usr/lib/apt/methods/gpgv 验签
 * （InRelease 对内置 Ubuntu keyring 验签已打通，避开解释器下 gnutls HTTPS 握手卡点），
 * venv 经 ensurepip --no-compile + -B 减负；完整链路仍受 A64 解释器 fork 沙箱性能限制。
 * /bin/sh 由 dash 承担（管道/循环/fork 真跑通）；bash / awk(mawk) 已在 v48+ 恢复可用
 * （旧「glibc FORTIFY exit 134」缺页根因修复，2027-01 真机与体检复验通过）。
 * 真机系统状态仍用 seltranshell 系统命令。
 */
public final class CmdUbuntu {

    private CmdUbuntu() { }

    public static void register(Shell sh) {
        sh.register(new CmdUbuntuImpl());
    }

    private static String usageText() { return USAGE; }

    private static final String USAGE =
        "ubuntu —— Ubuntu 24.04 LTS 用户空间（ukernel 用户态内核 + AArch64 解释器，无 rootfs / 无 proot）\n"
      + "\n"
      + "  真执行 Ubuntu 官方 arm64 glibc ELF（ld-linux-aarch64.so.1 + libc.so.6 2.39），\n"
      + "  /etc/os-release = Ubuntu 24.04.5 LTS、内核画像 6.8.0-31-generic，含真实 apt/dpkg 包管理\n"
      + "  （112 个官方 arm64 包 + CA bundle + /etc/apt 配置 + /var/lib/dpkg/status 状态库 + python3 3.12）。\n"
      + "  与终端 Alpine（linux 工具）和 `ukernel --distro ubuntu2404` 画像都不同：这是真用户态程序。\n"
      + "  网络：socket 族 syscall 宿主透传（guest 网络 = 宿主 App 网络）+ 宿主 DNS 注入（/etc/resolv.conf）。\n"
      + "  root 分层：guest 内 id=uid0 是 ukernel 模拟的 L3 guest UID0（allow-only），宿主仍是 u0_a* 非真机 root。\n"
      + "  持久：--persist-dir 接入主线持久 overlay，guest 写 /tmp、/etc、apt lists 等跨调用保留（reset 同步清空）。\n"
      + "  边界：256MiB~3.5GiB 动态 guest / SELinux allow-only；/bin/sh=dash 承担脚本（bash/awk 可用），\n"
      + "  apt 走 HTTP+gpgv 验签，venv 带 -B/--no-compile 减负，完整链路仍受 A64 fork 性能限制。\n"
      + "\n"
      + "子命令:\n"
      + "  ubuntu / ubuntu doctor            一键自检：逐项真跑（含包管理 + dpkg --verify + bash/awk + python3 -V + uname 精确断言 + DNS/view）\n"
      + "  ubuntu run <程序> [参数...]       真跑单个用户态程序（" + UbuntuUserspace.COMMANDS + "）\n"
      + "  ubuntu sh '<脚本>'                在 /bin/sh(dash) 跑脚本（管道/循环/fork，如 `ubuntu sh 'seq 1 100 | wc -l'`）\n"
      + "  ubuntu bash '<脚本>'              在 bash 5.2 跑脚本（数组/[[ ]]/管道/函数；同 `ubuntu run bash -c ...`）\n"
      + "  ubuntu boot [--rootfs DIR]        公共存储 rootfs-boot 引导（第二套 rootfs，与私有 Ubuntu 独立不劫持；\n"
      + "             [--init PATH] [--check]   默认 /storage/emulated/0/ukernel/rootfs，--check 只校验不 exec）\n"
      + "             [--doctor] [--status]     ukernel 引导链自检/状态（--boot-doctor / --rootfs-status，只读不 exec）\n"
      + "  ubuntu status                     资产/就绪状态 + 可用命令清单 + 网络/root/持久分层\n"
      + "  ubuntu reset                      强制重解用户态资产并清持久 overlay（并刷新宿主 DNS 视图）\n"
      + "  ubuntu help                       本帮助\n"
      + "\n"
      + "常用:\n"
      + "  ubuntu doctor\n"
      + "  ubuntu run echo hello\n"
      + "  ubuntu run cat /etc/os-release\n"
      + "  ubuntu run dpkg -l\n"
      + "  ubuntu run apt --version\n"
      + "  ubuntu run python3 -V\n"
      + "  ubuntu run python3 -c 'import json,sqlite3,ssl; print(json.dumps({\"sqlite\":sqlite3.sqlite_version}))'\n"
      + "  ubuntu run dpkg -s apt\n"
      + "  ubuntu run getent hosts localhost\n"
      + "  ubuntu sh 'echo hi > /tmp/p9; cat /tmp/p9'   （持久层保留，下次 ubuntu run cat /tmp/p9 仍可读）\n"
      + "  ubuntu sh 'echo ok; cat /etc/os-release | head -3; seq 1 100 | wc -l; echo a:b | cut -d: -f2'\n"
      + "  ubuntu bash 'a=(1 2 3); echo ${#a[@]} ${a[1]}'   （bash 5.2 数组/参数展开）";

    /** 统一分发入口：SeltranShell 进程内命令与 root/ADB/Shizuku 特权通道共用同一份语义。 */
    public static String dispatch(Context ctx, List<String> argvList) {
        String[] argv = argvList.toArray(new String[0]);
        if (argv.length == 0) return UbuntuUserspace.doctor(ctx);
        String first = argv[0];
        if (first.equals("doctor") || first.equals("check") || first.equals("selftest")) {
            return UbuntuUserspace.doctor(ctx);
        }
        if (first.equals("status") || first.equals("-s")) return status(ctx);
        if (first.equals("reset")) {
            return UbuntuUserspace.setup(ctx, true)
                ? "✔ Ubuntu 24.04 用户态已重建：" + UbuntuUserspace.root(ctx).getAbsolutePath()
                : "✘ 重建失败：" + UbuntuUserspace.lastErrorText();
        }
        if (first.equals("help") || first.equals("--help") || first.equals("-h")) return USAGE;
        if (first.equals("bash")) {
            String[] rargv = new String[argv.length];
            rargv[0] = "run";
            rargv[1] = "bash";
            System.arraycopy(argv, 1, rargv, 2, argv.length - 1);
            return run(ctx, rargv);
        }
        if (first.equals("run")) return run(ctx, argv);
        if (first.equals("sh")) return script(ctx, argv);
        if (first.equals("boot") || first.equals("public")) return boot(ctx, argv);
        return "✘ 未知子命令：" + first + "\n" + USAGE;
    }

    static class CmdUbuntuImpl implements Shell.Command {
        public String name() { return "ubuntu"; }

        public String desc() {
            return "Ubuntu 24.04 LTS 用户空间真执行（ukernel 用户态内核 + AArch64 解释器，含真实 apt/dpkg 包管理）";
        }

        public String usage() { return usageText(); }

        public String exec(String[] argv, Shell sh) {
            return dispatch(sh.context(), Arrays.asList(argv));
        }
    }

    private static String status(Context ctx) {
        StringBuilder sb = new StringBuilder();
        sb.append("Ubuntu 24.04 LTS 用户空间（SeltranShell 安卓层）\n");
        sb.append("  资产随包 : ").append(UbuntuUserspace.available(ctx) ? "✔" : "✘").append(" (39.5MiB / 112 官方 arm64 包)\n");
        sb.append("  已解包   : ").append(UbuntuUserspace.ready(ctx) ? "✔" : "✘")
          .append(" (").append(UbuntuUserspace.root(ctx).getAbsolutePath()).append(")\n");
        sb.append("  执行核心 : libukernel.so（用户态内核 + AArch64 解释器，--guest-mem-mb 3584 --distro ubuntu2404；物理页惰性分配）\n");
        sb.append("  运行时库 : ld-linux-aarch64.so.1 / libc.so.6 2.39 / libstdc++6 / libapt-pkg6.0t64 / libgnutls30t64\n");
        sb.append("  包管理   : apt/apt-get/apt-cache/apt-config/dpkg/dpkg-deb/dpkg-query + /etc/apt + /var/lib/dpkg/status（112 包）+ CA bundle\n");
        sb.append("  Python   : python3 3.12 / pip3 / venv（json/sqlite3/ssl/zlib/hashlib/urllib 等 stdlib 真跑通）\n");
        sb.append("  持久层   : --persist-dir ").append(UbuntuUserspace.persistDir(ctx).getAbsolutePath()).append("（写时拷贝，跨调用保留；reset 清空）\n");
        sb.append("  可用命令 : ").append(UbuntuUserspace.COMMANDS).append('\n');
        sb.append("  网络/DNS : socket 族 syscall 宿主透传（guest 网络 = 宿主 App 网络）；/etc/resolv.conf 取宿主 net.dns1..4\n");
        sb.append("  身份分层 : guest id=uid0 = ukernel 模拟 L3 guest UID0（allow-only）；宿主真机 = u0_a* 非 root\n");
        sb.append("  已知能力 : bash / awk(mawk) 可用（旧缺页降级已修）；/bin/sh=dash 承担脚本；\n");
        sb.append("             apt 走 HTTP+gpgv 验签、venv 带 -B/--no-compile 减负；完整链路仍受 A64 解释性能限制\n");
        if (!UbuntuUserspace.ready(ctx)) {
            String e = UbuntuUserspace.lastErrorText();
            sb.append("  提示     : 首次使用会自动解包，若失败原因：")
              .append(e == null || e.isEmpty() ? "（无）" : e).append('\n');
        }
        sb.append("  边界     : 256MiB~3.5GiB 动态 guest / SELinux allow-only；真机内核状态仍用 seltranshell 系统命令查询。");
        return sb.toString();
    }

    private static String run(Context ctx, String[] argv) {
        if (argv.length < 2) {
            return "用法：ubuntu run <程序> [参数...]   例：ubuntu run cat /etc/os-release\n"
                 + "可用程序：" + UbuntuUserspace.COMMANDS + "（或写绝对路径如 "
                 + "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1 --version）；bash/awk 已可用";
        }
        String program = argv[1];
        List<String> args = Arrays.asList(argv).subList(2, argv.length);
        UbuntuUserspace.Result r = UbuntuUserspace.run(ctx, program, args, null, 600_000);
        return format(r, program);
    }

    private static String script(Context ctx, String[] argv) {
        StringBuilder script = new StringBuilder();
        for (int i = 1; i < argv.length; i++) {
            if (i > 1) script.append(' ');
            script.append(argv[i]);
        }
        if (script.toString().trim().isEmpty()) {
            return "用法：ubuntu sh '<脚本>'   例：ubuntu sh 'echo ok; seq 1 100 | wc -l'";
        }
        UbuntuUserspace.Result r = UbuntuUserspace.run(ctx, "/bin/sh", new ArrayList<String>(),
            script.toString(), 600_000);
        return format(r, "/bin/sh");
    }

    private static String boot(Context ctx, String[] argv) {
        List<String> rest = new ArrayList<>();
        for (int i = 1; i < argv.length; i++) rest.add(argv[i]);
        UbuntuUserspace.Result r = UbuntuUserspace.bootPublic(ctx, rest);
        StringBuilder sb = new StringBuilder("[公共存储 rootfs-boot 引导 · UK_ROOTFS_BOOT_DIR / --rootfs-boot]\n");
        if (!r.out.isEmpty()) sb.append(r.out);
        if (!r.err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(r.err);
        }
        if (sb.length() == 0 || sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
        sb.append("[exit ").append(r.code).append(']');
        if (!r.stats.isEmpty()) sb.append("\n[stats ").append(r.stats).append(']');
        return sb.toString();
    }

    private static String format(UbuntuUserspace.Result r, String program) {
        StringBuilder sb = new StringBuilder();
        sb.append("[Ubuntu 24.04.5 LTS 用户空间 · ").append(program)
          .append(" · ukernel 用户态内核 + AArch64 解释器]\n");
        if (!r.out.isEmpty()) sb.append(r.out);
        if (!r.err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(r.err);
        }
        if (sb.length() == 0 || sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
        sb.append("[exit ").append(r.code).append(']');
        if (!r.stats.isEmpty()) sb.append("\n[stats ").append(r.stats).append(']');
        return sb.toString();
    }
}
