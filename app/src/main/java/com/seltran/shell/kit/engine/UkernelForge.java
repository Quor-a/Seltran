package com.seltran.shell.kit.engine;

import android.content.Context;
import android.os.Build;

import com.seltran.data.TtyBridge;
import com.seltran.data.UkernelRunner;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Properties;

/**
 * {@code ukernel forge} —— AI 对 **ukernel 本身**做持续源码级开发的工作台后端。
 *
 * <h3>与 {@code ukernel dev} 的分层</h3>
 * <ul>
 *   <li>{@code ukernel dev}：开发「跑在 ukernel 上的」AArch64 机器码程序（/workspace/a64）。</li>
 *   <li>{@code ukernel forge}：开发 <b>ukernel 本身</b> —— AArch64 汇编/解释器、
 *       Linux arm64 syscall ABI、AVC 模拟引擎、SELinux 策略与 12 代画像；
 *       缺什么自行补齐、有什么 bug 自行修复、真机原生编译回归后投入使用。</li>
 * </ul>
 *
 * <h3>为什么能「利用 arm64-v8a 天然环境与真 Linux 内核」</h3>
 * APK 随包携带完整 ukernel 源码与工具链（assets/ukernel-src，解到 /workspace/ukernel-src）。
 * 终端是 Alpine 3.24 aarch64 + proot，{@code --bind=/proc --bind=/sys} 直接可见真 Linux 内核；
 * {@code apk add gcc musl-dev python3 binutils} 后可用真机原生 gcc 编译真 AArch64 代码，
 * 新二进制直接在真 Linux 内核上运行（proot 的 ptrace exec 机制绕过 App 域 W^X）。
 * 本类经 {@link TtyBridge#runGuestScript} 复用同一套 proot 参数，因此在 SeltranShell
 * 里敲 {@code ukernel forge build/test/deploy} 即可完成整条闭环，与终端共用单一事实源。
 *
 * <p>本类不实现 {@link Shell.Command}（不增加命令总数），由 {@code CmdsUkernel} 分发。
 */
public final class UkernelForge {

    private UkernelForge() { }

    /** 源码根：/workspace/ukernel-src（宿主真实目录，与终端 /workspace 同源）。 */
    private static File srcRoot(Context ctx) {
        return new File(UkernelRunner.workspaceDir(ctx), "ukernel-src");
    }

    /** 产物根：/workspace/ukernel-out。 */
    private static File outRoot(Context ctx) {
        return new File(UkernelRunner.workspaceDir(ctx), "ukernel-out");
    }

    private static final String F_NEW = "ukernel.new";
    private static final String F_DELIVER = "libukernel.so";
    private static final String F_ACTIVE = "active.properties";
    private static final String F_LOG = "forge.log";
    private static final String F_BAK = "bak";

    private static final String USAGE =
        "ukernel forge —— AI 自主开发 ukernel 本身（四子系统：A64 汇编/解释器 · Linux arm64 syscall ABI · "
      + "AVC 模拟引擎 · SELinux 策略与画像）\n"
      + "  源码落 /workspace/ukernel-src/，产物落 /workspace/ukernel-out/；真机 arm64-v8a + 真 Linux 内核原生编译。\n"
      + "\n"
      + "闭环: env → src → audit → get/patch(--b64) → build → test → deploy → exec\n"
      + "\n"
      + "子命令:\n"
      + "  ukernel forge env                     真机 arm64/内核/SELinux/工具链/当前引擎体检\n"
      + "  ukernel forge src                     解包源码到 /workspace/ukernel-src/ 并列可改文件\n"
      + "  ukernel forge audit [--json]          四维缺口与 bug 审计 + 真机内核对照\n"
      + "  ukernel forge get <file>              读源码（相对源码根，如 src/ukernel.c）\n"
      + "  ukernel forge patch <file> --b64 <b64> 写回改后的源码（自动备份 + 日志）\n"
      + "  ukernel forge revert [file]           回滚到 .bak（不传 file 回滚全部）\n"
      + "  ukernel forge diff [file]             查看与 .bak 的差异\n"
      + "  ukernel forge build                   真机原生 gcc -static 编译 → ukernel.new（验 ELF64 AArch64 + selftest）\n"
      + "  ukernel forge test                    新二进制 --selftest + 精简回归\n"
      + "  ukernel forge deploy                  验签通过后登记激活引擎，产出可固化 libukernel.so\n"
      + "  ukernel forge exec <参数...>          在真 Linux 内核上直接运行激活的新 ukernel\n"
      + "  ukernel forge status                  源码改动 / 激活引擎 / 产物状态\n"
      + "  ukernel forge protocol                自主开发协议与判据\n"
      + "\n"
      + "示例:\n"
      + "  ukernel forge env\n"
      + "  ukernel forge audit\n"
      + "  ukernel forge get src/ukernel.c\n"
      + "  ukernel forge patch src/ukernel.c --b64 <整份文件 base64>\n"
      + "  ukernel forge build → forge test → forge deploy\n"
      + "  ukernel forge exec --api 37 --arm64 examples/arm64_hello.s\n";

    /** 由 CmdsUkernel 分发进来；argv 为 forge 之后的全部 token。 */
    public static String exec(Context ctx, String[] argv) {
        if (argv.length == 0 || isHelp(argv[0])) return USAGE;
        String sub = argv[0];
        String[] rest = Arrays.copyOfRange(argv, 1, argv.length);
        switch (sub) {
            case "env":      return cmdEnv(ctx);
            case "src":      return cmdSrc(ctx);
            case "audit":    return cmdAudit(ctx, rest);
            case "get":      return cmdGet(ctx, rest);
            case "patch":
            case "write":    return cmdPatch(ctx, rest);
            case "revert":   return cmdRevert(ctx, rest);
            case "diff":     return cmdDiff(ctx, rest);
            case "build":    return cmdBuild(ctx);
            case "test":     return cmdTest(ctx, rest);
            case "deploy":   return cmdDeploy(ctx);
            case "exec":     return cmdExec(ctx, rest);
            case "status":   return cmdStatus(ctx);
            case "protocol": return cmdProtocol(ctx);
            default:
                return "未知 forge 子命令: " + sub + "\n" + USAGE;
        }
    }

    private static boolean isHelp(String s) {
        return s.equals("help") || s.equals("--help") || s.equals("-h") || s.equals("-?");
    }

    // ==================================================================
    //  env / src / status / protocol
    // ==================================================================

    private static String cmdEnv(Context ctx) {
        File bin = UkernelRunner.binary(ctx);
        String sha = bin == null ? "-" : sha256(bin);
        StringBuilder sb = new StringBuilder();
        sb.append("== ukernel forge 环境体检 ==\n");
        sb.append("真机 ABI    : ").append(String.join(", ", Build.SUPPORTED_ABIS)).append('\n');
        sb.append("真机硬件    : ").append(Build.HARDWARE).append('\n');
        sb.append("真机内核    : ").append(readOne("/proc/sys/kernel/osrelease")).append('\n');
        sb.append("真机 SELinux: enforce=").append(readOne("/sys/fs/selinux/enforce"))
          .append(" policyvers=").append(readOne("/sys/fs/selinux/policyvers")).append('\n');
        sb.append("当前引擎    : ").append(bin == null ? "缺失" : bin.getAbsolutePath() + " (" + bin.length() + " B)").append('\n');
        sb.append("引擎 SHA256 : ").append(sha).append('\n');
        sb.append("源码根      : ").append(srcRoot(ctx).getAbsolutePath())
          .append("（").append(srcRoot(ctx).isDirectory() ? "已解包" : "未解包，先 forge src").append("）\n");
        sb.append("产物根      : ").append(outRoot(ctx).getAbsolutePath()).append('\n');

        // 探测终端 Alpine 原生工具链（真 Linux 内核 + arm64-v8a 编译环境）
        TtyBridge.GuestResult g = TtyBridge.runGuestScript(
            "uname -sm; for c in gcc clang python3 make; do command -v $c || true; done", "/workspace", 60_000);
        sb.append("\n终端原生环境（Alpine aarch64 + proot + 真内核）:\n");
        if (g.code != 0 && g.out.trim().isEmpty() && !g.err.trim().isEmpty()) {
            sb.append("  ").append(g.err.trim().replace("\n", "\n  ")).append('\n');
        } else {
            for (String line : (g.out + g.err).split("\n")) {
                if (!line.trim().isEmpty()) sb.append("  ").append(line.trim()).append('\n');
            }
        }
        if (!g.out.contains("gcc") && !g.out.contains("clang")) {
            sb.append("\n  ⚠ 原生编译器未装；在终端执行一次：\n")
              .append("    apk add --no-cache gcc musl-dev python3 binutils\n")
              .append("  然后 ukernel forge build 即可用真机 gcc 编译 ukernel。\n");
        }
        sb.append("\n闭环: forge audit → get/patch → build → test → deploy → exec");
        return sb.toString();
    }

    private static String cmdSrc(Context ctx) {
        File root = UkernelRunner.ensureSource(ctx);
        if (root == null) return "✘ 源码解包失败：" + UkernelRunner.lastError();
        StringBuilder sb = new StringBuilder();
        sb.append("源码已就绪：").append(root.getAbsolutePath()).append('\n');
        sb.append("（与终端 /workspace/ukernel-src 同源；改源码后必须 forge build 重编）\n\n");
        sb.append("可改子系统：\n");
        sb.append("  A64 汇编/解释器 : src/uk_arm64_asm.c, src/uk_arm64.c, src/uk_arm64_int.h\n");
        sb.append("  syscall ABI/内核 : src/ukernel.c (uk_sys), src/uk_profiles.h\n");
        sb.append("  AVC/策略/画像   : tools/ukp_pack.py, policies/android_base.cil, profiles.json, upstream/\n");
        sb.append("  开发套件        : forge/build-native.sh, forge/audit.py, forge/quick-test.sh, forge/PROTOCOL.md\n");
        int[] stat = new int[2];
        countFiles(root, stat);
        sb.append("\n共 ").append(stat[0]).append(" 个文件，").append(stat[1]).append(" 字节。\n");
        sb.append("用 forge get <相对路径> 读，forge patch <相对路径> --b64 <base64> 改。");
        return sb.toString();
    }

    private static void countFiles(File dir, int[] stat) {
        File[] fs = dir.listFiles();
        if (fs == null) return;
        for (File f : fs) {
            if (f.isDirectory()) countFiles(f, stat);
            else if (f.isFile()) { stat[0]++; stat[1] += (int) f.length(); }
        }
    }

    private static String cmdStatus(Context ctx) {
        File src = srcRoot(ctx), out = outRoot(ctx);
        File bak = new File(out, F_BAK);
        File[] changed = bak.isDirectory() ? bak.listFiles(File::isFile) : null;
        int n = changed == null ? 0 : changed.length;
        Properties act = readProps(new File(out, F_ACTIVE));
        File activeBin = new File(out, F_NEW);
        StringBuilder sb = new StringBuilder("ukernel forge 状态\n");
        sb.append("  源码       : ").append(src.isDirectory() ? src.getAbsolutePath() : "未解包（forge src）").append('\n');
        sb.append("  已改文件   : ").append(n).append(" 份备份");
        if (n > 0) {
            sb.append("（");
            for (int i = 0; i < Math.min(n, 5); i++) sb.append(changed[i].getName()).append(i + 1 < Math.min(n, 5) ? ", " : "");
            sb.append(')');
        }
        sb.append('\n');
        sb.append("  新二进制   : ").append(activeBin.isFile()
                ? activeBin.getAbsolutePath() + " (" + activeBin.length() + " B, sha256=" + sha256(activeBin).substring(0, 16) + "…)"
                : "未编译（forge build）").append('\n');
        sb.append("  激活引擎   : ").append(act.getProperty("binary", "未激活")).append('\n');
        sb.append("  最近 selftest: ").append(act.getProperty("selftest", "-")).append('\n');
        sb.append("  交付件     : ").append(new File(out, F_DELIVER).isFile() ? "libukernel.so 已生成" : "未生成（forge deploy）").append('\n');
        return sb.toString();
    }

    private static String cmdProtocol(Context ctx) {
        File root = UkernelRunner.ensureSource(ctx);
        if (root == null) return "✘ 源码解包失败：" + UkernelRunner.lastError();
        File p = new File(root, "forge/PROTOCOL.md");
        return p.isFile() ? readText(p) : "✘ 缺 forge/PROTOCOL.md";
    }

    // ==================================================================
    //  audit / get / patch / revert / diff
    // ==================================================================

    private static String cmdAudit(Context ctx, String[] argv) {
        File root = UkernelRunner.ensureSource(ctx);
        if (root == null) return "✘ 源码解包失败：" + UkernelRunner.lastError();
        boolean json = Arrays.asList(argv).contains("--json");
        String script = "cd /workspace/ukernel-src && python3 forge/audit.py" + (json ? " --json" : "");
        TtyBridge.GuestResult g = TtyBridge.runGuestScript(script, "/workspace", 120_000);
        String merged = merge(g);
        if (g.code != 0) {
            return "✘ 审计失败（终端 python3 是否就绪？终端执行 apk add python3）：\n" + merged;
        }
        return merged;
    }

    private static String cmdGet(Context ctx, String[] argv) {
        if (argv.length < 1) return "用法: ukernel forge get <相对路径>";
        File root = UkernelRunner.ensureSource(ctx);
        if (root == null) return "✘ 源码解包失败：" + UkernelRunner.lastError();
        File f = safeFile(root, argv[0]);
        if (f == null) return "✘ 非法路径（须为源码根内的相对路径，禁止 ..）：" + argv[0];
        if (!f.isFile()) return "✘ 文件不存在：" + argv[0];
        String text = readText(f);
        return "── " + argv[0] + " (" + f.length() + " B) ──\n" + text;
    }

    private static String cmdPatch(Context ctx, String[] argv) {
        if (argv.length < 2) {
            return "用法: ukernel forge patch <相对路径> --b64 <整份文件 base64>\n"
                 + "  （整份文件做 base64：规避引号/分号/换行被 Shell 拆碎；与 dev write --b64 同理）";
        }
        File root = UkernelRunner.ensureSource(ctx);
        if (root == null) return "✘ 源码解包失败：" + UkernelRunner.lastError();
        String rel = argv[0];
        File f = safeFile(root, rel);
        if (f == null) return "✘ 非法路径：" + rel;
        String content;
        if (argv[1].equals("--b64") || argv[1].equals("--base64")) {
            if (argv.length < 3) return "✘ --b64 需要一个 base64 字符串";
            String b64 = argv[2].replace('-', '+').replace('_', '/');
            try {
                content = new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                return "✘ base64 解码失败：" + e.getMessage();
            }
        } else {
            StringBuilder sb = new StringBuilder();
            for (int i = 1; i < argv.length; i++) {
                if (i > 1) sb.append(' ');
                sb.append(argv[i]);
            }
            content = sb.toString();
        }
        if (content.isEmpty()) return "✘ 内容为空，拒绝写入";
        File bak = new File(outRoot(ctx), F_BAK + "/" + rel);
        if (f.isFile() && !bak.isFile()) {
            writeBytes(bak, readBytes(f));
        }
        writeBytes(f, content.getBytes(StandardCharsets.UTF_8));
        appendLog(ctx, "patch " + rel + " " + content.getBytes(StandardCharsets.UTF_8).length + "B");
        return "✔ 已写入 " + f.getAbsolutePath() + "（" + content.getBytes(StandardCharsets.UTF_8).length
             + " B，" + content.split("\n", -1).length + " 行）\n"
             + "  原件备份：" + bak.getAbsolutePath() + "（forge revert " + rel + " 可回滚）\n"
             + "  下一步：forge build → forge test → forge deploy";
    }

    private static String cmdRevert(Context ctx, String[] argv) {
        File root = UkernelRunner.ensureSource(ctx);
        if (root == null) return "✘ 源码解包失败：" + UkernelRunner.lastError();
        File bak = new File(outRoot(ctx), F_BAK);
        if (!bak.isDirectory()) return "（没有可回滚的备份）";
        if (argv.length >= 1) {
            String rel = argv[0];
            File b = safeFile(bak, rel), dst = safeFile(root, rel);
            if (b == null || dst == null) return "✘ 非法路径：" + rel;
            if (!b.isFile()) return "✘ 没有这份文件的备份：" + rel;
            writeBytes(dst, readBytes(b));
            b.delete();
            appendLog(ctx, "revert " + rel);
            return "✔ 已回滚 " + rel;
        }
        int[] n = new int[1];
        revertAll(bak, root, n);
        appendLog(ctx, "revert ALL (" + n[0] + ")");
        return "✔ 已回滚全部 " + n[0] + " 份文件";
    }

    private static void revertAll(File bakDir, File root, int[] n) {
        File[] fs = bakDir.listFiles();
        if (fs == null) return;
        for (File f : fs) {
            if (f.isDirectory()) {
                File sub = new File(root, f.getName());
                revertAll(f, sub, n);
                if (f.list() == null || f.list().length == 0) f.delete();
            } else if (f.isFile()) {
                File dst = new File(root, f.getName());
                writeBytes(dst, readBytes(f));
                f.delete();
                n[0]++;
            }
        }
    }

    private static String cmdDiff(Context ctx, String[] argv) {
        File root = UkernelRunner.ensureSource(ctx);
        if (root == null) return "✘ 源码解包失败：" + UkernelRunner.lastError();
        File bak = new File(outRoot(ctx), F_BAK);
        if (argv.length >= 1) {
            String rel = argv[0];
            File b = safeFile(bak, rel), s = safeFile(root, rel);
            if (b == null || s == null) return "✘ 非法路径：" + rel;
            if (!b.isFile()) return "（" + rel + " 未改动，无备份）";
            TtyBridge.GuestResult g = TtyBridge.runGuestScript(
                "cd /workspace/ukernel-src && diff -u /workspace/ukernel-out/bak/" + shQ(rel) + " " + shQ(rel) + " || true",
                "/workspace", 60_000);
            return merge(g).isEmpty() ? "（内容相同）" : merge(g);
        }
        List<String> diffs = new ArrayList<>();
        collectDiffs(bak, root, "", diffs);
        return diffs.isEmpty() ? "（当前没有源码改动）" : String.join("\n", diffs);
    }

    private static void collectDiffs(File bakDir, File root, String prefix, List<String> out) {
        File[] fs = bakDir.listFiles();
        if (fs == null) return;
        for (File f : fs) {
            String rel = prefix + f.getName();
            if (f.isDirectory()) collectDiffs(f, new File(root, f.getName()), rel + "/", out);
            else out.add("  M " + rel + "  (" + f.length() + " B 原件备份)");
        }
    }

    // ==================================================================
    //  build / test / deploy / exec —— 真机原生编译与投入使用
    // ==================================================================

    private static String cmdBuild(Context ctx) {
        File root = UkernelRunner.ensureSource(ctx);
        if (root == null) return "✘ 源码解包失败：" + UkernelRunner.lastError();
        File out = outRoot(ctx);
        out.mkdirs();
        String script = "cd /workspace/ukernel-src && sh forge/build-native.sh /workspace/ukernel-out/" + F_NEW;
        TtyBridge.GuestResult g = TtyBridge.runGuestScript(script, "/workspace", 600_000);
        String merged = merge(g);
        File bin = new File(out, F_NEW);
        if (g.code != 0 || !bin.isFile()) {
            appendLog(ctx, "build FAIL rc=" + g.code);
            return "✘ build 失败（rc=" + g.code + "）\n" + merged
                 + "\n── 提示 ──\n"
                 + "  · 缺 gcc/python3：终端执行 apk add --no-cache gcc musl-dev python3 binutils\n"
                 + "  · 编译错误：按报错改源码后 forge patch --b64 再 forge build\n"
                 + "  · forge diff / forge revert 可查看与回滚改动";
        }
        String sha = sha256(bin);
        boolean selftestOk = merged.contains("SELFTEST OK");
        appendLog(ctx, "build OK " + bin.length() + "B sha256=" + sha.substring(0, 16) + (selftestOk ? " selftest=OK" : " selftest=MISSING"));
        return "✔ build 成功（真机 arm64-v8a 原生）\n"
             + "  产物   : " + bin.getAbsolutePath() + " (" + bin.length() + " B)\n"
             + "  SHA256 : " + sha + "\n"
             + (selftestOk ? "  selftest: OK\n" : "  ⚠ 自检未确认，请 forge test\n")
             + "  下一步 : forge test → forge deploy\n\n"
             + merged;
    }

    private static String cmdTest(Context ctx, String[] argv) {
        File out = outRoot(ctx);
        File bin = new File(out, F_NEW);
        if (!bin.isFile()) return "✘ 还没有新二进制，先 forge build";
        String script = "cd /workspace/ukernel-src && sh forge/quick-test.sh /workspace/ukernel-out/" + F_NEW;
        TtyBridge.GuestResult g = TtyBridge.runGuestScript(script, "/workspace", 300_000);
        String merged = merge(g);
        boolean ok = g.code == 0 && merged.contains("failed") && merged.contains("0 failed");
        appendLog(ctx, "test " + (ok ? "PASS" : "FAIL") + " rc=" + g.code);
        return (ok ? "✔ test 全绿\n" : "✘ test 存在失败项（按 FAIL 行改码后 forge build 重测）\n") + merged;
    }

    private static String cmdDeploy(Context ctx) {
        File out = outRoot(ctx);
        File bin = new File(out, F_NEW);
        if (!bin.isFile()) return "✘ 还没有新二进制，先 forge build";
        if (!isElf64Aarch64(bin)) return "✘ ukernel.new 不是 ELF64 AArch64，拒绝激活";
        // 部署前强制跑一次精简回归，全绿才允许激活
        String testOut = merge(TtyBridge.runGuestScript(
            "cd /workspace/ukernel-src && sh forge/quick-test.sh /workspace/ukernel-out/" + F_NEW,
            "/workspace", 300_000));
        boolean pass = testOut.contains("0 failed") && testOut.contains("SELFTEST OK");
        if (!pass) {
            return "✘ deploy 被拦截：回归未全绿，修复后再部署\n" + testOut;
        }
        String sha = sha256(bin);
        File deliver = new File(out, F_DELIVER);
        writeBytes(deliver, readBytes(bin));
        Properties p = new Properties();
        p.setProperty("binary", "/workspace/ukernel-out/" + F_NEW);
        p.setProperty("sha256", sha);
        p.setProperty("size", String.valueOf(bin.length()));
        p.setProperty("selftest", "OK");
        p.setProperty("at", String.valueOf(System.currentTimeMillis()));
        writeProps(new File(out, F_ACTIVE), p);
        appendLog(ctx, "deploy sha256=" + sha.substring(0, 16));
        return "✔ 已登记激活新引擎（真机 arm64-v8a 编译，回归全绿）\n"
             + "  激活 : /workspace/ukernel-out/" + F_NEW + "\n"
             + "  SHA256: " + sha + "\n"
             + "  交付 : " + deliver.getAbsolutePath() + "（与 jniLibs/arm64-v8a/libukernel.so 同格式）\n"
             + "\n投入使用：\n"
             + "  · 真机原生即时运行：ukernel forge exec --api 37 --arm64 examples/arm64_hello.s\n"
             + "  · 固化进 APK：把 libukernel.so 同步到项目 app/src/main/jniLibs/arm64-v8a/ 后 assembleRelease\n"
             + "  · 终端里同样可执行 /workspace/ukernel-out/" + F_NEW;
    }

    private static String cmdExec(Context ctx, String[] argv) {
        File out = outRoot(ctx);
        File bin = new File(out, F_NEW);
        if (!bin.isFile()) {
            Properties act = readProps(new File(out, F_ACTIVE));
            String b = act.getProperty("binary");
            bin = b == null ? null : new File(b);
        }
        if (bin == null || !bin.isFile()) return "✘ 没有激活的新引擎，先 forge build → forge deploy";
        StringBuilder cmd = new StringBuilder("/workspace/ukernel-out/" + F_NEW);
        for (String a : argv) cmd.append(' ').append(shQ(a));
        // 给原生二进制补默认策略路径（cwd 落源码根，policies/ 就在其下）
        String script = "cd /workspace/ukernel-src && " + cmd;
        TtyBridge.GuestResult g = TtyBridge.runGuestScript(script, "/workspace", 120_000);
        String merged = merge(g);
        return merged + (g.code != 0 ? "\n[forge exec 退出码 " + g.code + "]" : "");
    }

    // ==================================================================
    //  工具
    // ==================================================================

    /** 相对路径安全解析：必须在 root 内，禁止 .. 逃逸与绝对路径。 */
    private static File safeFile(File root, String rel) {
        if (rel == null || rel.isEmpty() || rel.startsWith("/") || rel.contains("..") || rel.contains("\\")) return null;
        File f = new File(root, rel).getAbsoluteFile();
        String base = root.getAbsolutePath();
        return f.getPath().startsWith(base + File.separator) ? f : null;
    }

    private static String merge(TtyBridge.GuestResult g) {
        StringBuilder sb = new StringBuilder();
        if (g.out != null && !g.out.isEmpty()) sb.append(g.out);
        if (g.err != null && !g.err.isEmpty()) {
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
            sb.append(g.err);
        }
        return sb.toString();
    }

    private static String shQ(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private static String readOne(String path) {
        try {
            byte[] b = Files.readAllBytes(new File(path).toPath());
            return new String(b, StandardCharsets.UTF_8).trim();
        } catch (Throwable t) { return "不可读"; }
    }

    private static byte[] readBytes(File f) {
        try { return Files.readAllBytes(f.toPath()); } catch (IOException e) { return new byte[0]; }
    }

    private static void writeBytes(File f, byte[] b) {
        try {
            File p = f.getParentFile();
            if (p != null) p.mkdirs();
            Files.write(f.toPath(), b);
        } catch (IOException ignored) { }
    }

    private static String readText(File f) {
        return new String(readBytes(f), StandardCharsets.UTF_8);
    }

    private static Properties readProps(File f) {
        Properties p = new Properties();
        if (f.isFile()) {
            try (java.io.FileInputStream in = new java.io.FileInputStream(f)) { p.load(in); } catch (IOException ignored) { }
        }
        return p;
    }

    private static void writeProps(File f, Properties p) {
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(f)) { p.store(out, "ukernel forge active engine"); }
        catch (IOException ignored) { }
    }

    private static void appendLog(Context ctx, String line) {
        if (ctx == null) return;
        File f = new File(outRoot(ctx), F_LOG);
        String s = System.currentTimeMillis() + " | " + line + "\n";
        try {
            Files.write(f.toPath(), s.getBytes(StandardCharsets.UTF_8),
                    java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        } catch (IOException ignored) { }
    }

    private static boolean isElf64Aarch64(File f) {
        byte[] d = readBytes(f);
        if (d.length < 20) return false;
        return d[0] == 0x7f && d[1] == 'E' && d[2] == 'L' && d[3] == 'F' && d[4] == 2
                && (d[18] & 0xff) == 0xb7 && (d[19] & 0xff) == 0;
    }

    private static String sha256(File f) {
        byte[] b = readBytes(f);
        if (b.length == 0) return "-";
        try {
            byte[] h = MessageDigest.getInstance("SHA-256").digest(b);
            StringBuilder sb = new StringBuilder();
            for (byte x : h) sb.append(String.format("%02x", x & 0xff));
            return sb.toString();
        } catch (Exception e) { return "-"; }
    }
}
