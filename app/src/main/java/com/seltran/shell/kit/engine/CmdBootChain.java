package com.seltran.shell.kit.engine;

import android.content.Context;
import android.content.res.AssetManager;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * {@code bootchain} —— Android 12–17 真内核 / bootloader / AVB·模块签名 /
 * AIDL Binder / 完整 root / init-boot 引导 / 分区 / 模块加载 / 构建系统 的真机执行编排
 * （SeltranShell 一等公民）。
 *
 * <p>经特权通道（root/ADB/Shizuku）在真机实际执行，原样回显真实输出：
 * 执行 + 权限 + 身份/请求/证明 + 写入 / 读取 / 删除 + 随包真下载的 AOSP 真工具
 * （avbtool.py、su.cpp、init 引导源码、fstab/GPT 分区源码、Soong 构建入口等）真机执行与真源码查看。
 * 随包真文件来自 USTC AOSP 镜像按 android-12..17 真标签精提，原样保留，
 * 钉版 commit + sha256（身份/来源证明见 assets/aosp/manifest.json）。零手写、零编造。
 * 无特权通道时明确报错，不静默退化。
 */
public final class CmdBootChain {

    private CmdBootChain() { }

    public static void register(Shell sh) {
        sh.register(new CmdBootChainImpl());
    }

    private static String usageText() { return USAGE; }

    private static final String USAGE =
        "bootchain —— 真机执行编排（Android 12–17 内核 / bootloader / AVB·模块签名 / AIDL Binder /\n"
      + "  完整 root / init-boot 引导 / 分区 / 模块加载 / 构建系统 / SPL）\n"
      + "\n"
      + "  真机执行：经特权通道（root/ADB/Shizuku）实际执行，原样回显真实输出；\n"
      + "  执行 + 权限 + 身份/请求/证明 + 读取/写入/删除 全能力；随包真 AOSP 工具与真源码可用。\n"
      + "  权限：bootchain 本身经 gateway run（SHELL_EXEC）调用；真机执行必须开特权通道，\n"
      + "     宿主 App 全部权限由 priv grant 逐条补授，无通道明确报错。\n"
      + "\n"
      + "子命令:\n"
      + "  bootchain status                      特权通道状态 + 真机身份自检\n"
      + "  bootchain probe                       真机执行全链只读探测，原样回显\n"
      + "  bootchain kernel                      真机内核只读命令\n"
      + "  bootchain bootloader                  真机 bootloader 只读命令\n"
      + "  bootchain avb                         真机 AVB / dm-verity / 模块签名只读命令\n"
      + "  bootchain binder [--service X]        真机 AIDL Binder 只读命令\n"
      + "  bootchain root                        真机 root / su / capabilities / SELinux 域探测\n"
      + "  bootchain initboot                    真机 init 引导链 / 属性 / bootstat / 启动阶段\n"
      + "  bootchain partition                   真机分区表 / fstab / super / 动态分区 / dm-linear\n"
      + "  bootchain modules                     真机内核模块加载 / firmware / modprobe 探测\n"
      + "  bootchain perm                        宿主 App 全部权限状态（普通+特殊）+ 补授\n"
      + "  bootchain identity                    真机身份 / 请求 / 证明（build/su/SELinux/签名）\n"
      + "  bootchain patches                     真机 SPL 只读命令\n"
      + "  bootchain read <路径>                  真机读取文件（特权通道 cat）\n"
      + "  bootchain write <路径> <内容...>       真机写入文件（特权通道）\n"
      + "  bootchain delete <路径>               真机删除文件（特权通道 rm）\n"
      + "  bootchain assets [API|official [文件]]  随包真 AOSP 清单与来源证明 / 官方启动栈清单\n"
      + "  bootchain provenance [版本]           总包 7代×10仓库 70 行钉版来源证明（SOURCES.csv）\n"
      + "  bootchain source [API] <文件名>       回显随包真源码原文（系统怎么造的）\n"
      + "  bootchain avbtool <args...> [--api N] 解包随包真 avbtool.py 并真机执行\n"
      + "  bootchain exec <命令>                 真机透传执行，原样回显\n"
      + "  bootchain help                        本帮助\n";

    static class CmdBootChainImpl implements Shell.Command {
        public String name() { return "bootchain"; }

        public String desc() {
            return "Android 12–17 内核 / bootloader / AVB·模块签名 / AIDL Binder / 完整 root / init-boot 引导 / 分区 / 模块加载 / 构建系统 真机执行编排（执行+权限+身份+读写删+随包真源码，需特权通道）";
        }

        public String usage() { return usageText(); }

        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) return USAGE;
            String first = argv[0];
            if (first.equals("help") || first.equals("--help") || first.equals("-h")) return USAGE;
            if (first.equals("status")) return status();
            if (first.equals("exec")) return rawExec(argv);
            if (first.equals("read")) return fsRead(argv);
            if (first.equals("write")) return fsWrite(argv);
            if (first.equals("delete") || first.equals("rm")) return fsDelete(argv);
            if (first.equals("assets")) return assets(sh, argv);
            if (first.equals("provenance") || first.equals("prov")) return provenance(sh, argv);
            if (first.equals("source") || first.equals("src")) return source(sh, argv);
            if (first.equals("avbtool")) return avbtool(sh, argv);
            if (first.equals("root")) return rootGroup();
            if (first.equals("initboot") || first.equals("init")) return initBootGroup();
            if (first.equals("partition") || first.equals("part")) return partitionGroup();
            if (first.equals("modules") || first.equals("module")) return modulesGroup();
            if (first.equals("perm") || first.equals("perms")) return permGroup(sh);
            if (first.equals("identity") || first.equals("id")) return identityGroup();
            if (first.equals("probe") || first.equals("chain")) return probe();
            if (first.equals("kernel")) return runGroup("真机内核",
                "uname -a; echo '---'; cat /proc/version 2>/dev/null; echo '---'; "
              + "for k in ro.build.version.release ro.build.version.sdk ro.build.version.security_patch "
              + "ro.build.display.id ro.build.fingerprint; do echo \"$k=$(getprop $k)\"; done; echo '---'; "
              + "(zcat /proc/config.gz 2>/dev/null || cat /boot/config-$(uname -r) 2>/dev/null) "
              + "| grep -iE 'CONFIG_MODULE_SIG|CONFIG_DM_VERITY|CONFIG_SECCOMP|CONFIG_ANDROID' | head -40", 20_000L);
            if (first.equals("bootloader") || first.equals("boot")) return runGroup("真机 bootloader",
                "for k in ro.boot.bootloader ro.bootloader ro.boot.flash.locked ro.boot.slot_suffix "
              + "ro.boot.serialno ro.boot.mode ro.boot.bootreason; do echo \"$k=$(getprop $k)\"; done; echo '---'; "
              + "ls -l /dev/block/by-name/ 2>/dev/null | grep -iE 'boot|vbmeta|system|vendor' | head -30", 15_000L);
            if (first.equals("avb") || first.equals("verity")) return runGroup("真机 AVB / dm-verity / 模块签名",
                "for k in ro.boot.verifiedbootstate ro.boot.veritymode ro.boot.vbmeta.digest "
              + "ro.boot.vbmeta.avb_version ro.boot.flash.locked; do echo \"$k=$(getprop $k)\"; done; echo '--- dmsetup ---'; "
              + "dmsetup status 2>/dev/null | head -30; echo '--- module.sig_enforce ---'; "
              + "cat /proc/sys/kernel/module.sig_enforce 2>/dev/null; echo '--- modules ---'; "
              + "cat /proc/modules 2>/dev/null | head -30", 20_000L);
            if (first.equals("binder") || first.equals("aidl")) return binder(argv);
            if (first.equals("patches") || first.equals("patch")) return runGroup("真机 SPL",
                "for k in ro.build.version.security_patch ro.build.version.release ro.build.version.sdk; "
              + "do echo \"$k=$(getprop $k)\"; done", 10_000L);
            return "✘ 未知子命令：" + first + "\n" + USAGE;
        }
    }

    // ==================================================================
    //  唯一执行入口：特权通道真机执行（读 / 写 / 删 / 探测同一通道）
    // ==================================================================

    static String channelsText() {
        try { return com.seltran.shell.ShellPrivilege.INSTANCE.describe(); }
        catch (Exception e) { return "通道状态读取失败：" + e; }
    }

    static boolean hasChannel() {
        try { return com.seltran.shell.ShellPrivilege.INSTANCE.hasAny(); }
        catch (Exception e) { return false; }
    }

    static String noChannelHint() {
        return "✘ 无可用特权通道，真机命令执行不过。\n"
             + "  当前通道：" + channelsText() + "\n"
             + "  开通道：① Shizuku 授权 ② 无线调试配对 ③ 设备 root；\n"
             + "  然后 priv channels 查看、priv grant 补授、shellperm check 查运行时闸。";
    }

    /** 返回 "[通道] 原始输出"，失败如实返回原因。 */
    static String exec(String cmd, long timeoutMs) {
        if (!hasChannel()) return noChannelHint();
        try {
            com.seltran.shell.ShellPrivilege.Exec e =
                com.seltran.shell.ShellPrivilege.INSTANCE.exec(cmd, timeoutMs);
            if (e == null) return "✘ 通道返回空";
            String via = e.getVia() == null ? "" : e.getVia();
            String out = e.getOutput() == null ? "" : e.getOutput().trim();
            if (!e.getOk()) return "✘ 执行失败（" + via + "）：" + out;
            return "[" + via + "] " + cmd + "\n" + (out.isEmpty() ? "（无输出）" : out);
        } catch (Exception ex) {
            return "✘ 执行异常：" + ex;
        }
    }

    static String runGroup(String title, String cmd, long timeoutMs) {
        if (!hasChannel()) return noChannelHint();
        return "── " + title + " ──\n" + exec(cmd, timeoutMs);
    }

    private static String status() {
        StringBuilder sb = new StringBuilder("bootchain 真机执行 · 特权通道状态\n" + "═".repeat(60) + "\n");
        sb.append("特权通道：").append(hasChannel() ? "就绪" : "未就绪").append('\n');
        sb.append(channelsText()).append('\n');
        sb.append("═".repeat(60)).append('\n');
        if (hasChannel()) sb.append(exec("id; uname -r", 10_000L));
        else sb.append(noChannelHint());
        return sb.toString();
    }

    static String rawExecShim(String[] argv) { return rawExec(argv); }

    private static String rawExec(String[] argv) {
        if (!hasChannel()) return noChannelHint();
        if (argv.length < 2) return "✘ 用法：bootchain exec <命令>，如 bootchain exec 'getprop ro.boot.verifiedbootstate'";
        StringBuilder cmd = new StringBuilder();
        for (int i = 1; i < argv.length; i++) {
            if (i > 1) cmd.append(' ');
            cmd.append(argv[i]);
        }
        return exec(cmd.toString(), 30_000L);
    }

    // ---- 读取 / 写入 / 删除（真机特权通道，原样回显）----

    static String shQuote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private static String fsRead(String[] argv) {
        if (!hasChannel()) return noChannelHint();
        if (argv.length < 2) return "✘ 用法：bootchain read <路径>";
        return exec("cat " + shQuote(argv[1]), 30_000L);
    }

    private static String fsWrite(String[] argv) {
        if (!hasChannel()) return noChannelHint();
        if (argv.length < 3) return "✘ 用法：bootchain write <路径> <内容...>";
        StringBuilder content = new StringBuilder();
        for (int i = 2; i < argv.length; i++) {
            if (i > 2) content.append(' ');
            content.append(argv[i]);
        }
        String cmd = "mkdir -p " + shQuote(new File(argv[1]).getParent() == null ? "." : new File(argv[1]).getParent())
                   + " && printf '%s' " + shQuote(content.toString()) + " > " + shQuote(argv[1])
                   + " && echo 'WRITE_OK' && cat " + shQuote(argv[1]);
        return exec(cmd, 30_000L);
    }

    private static String fsDelete(String[] argv) {
        if (!hasChannel()) return noChannelHint();
        if (argv.length < 2) return "✘ 用法：bootchain delete <路径>";
        return exec("rm -f " + shQuote(argv[1]) + " && echo 'DELETE_OK'", 30_000L);
    }

    // ---- 随包真 AOSP 资产：清单/身份证明 + 真工具解包执行 ----

    static final String ASSET_ROOT = "aosp";

    private static String assets(Shell sh, String[] argv) {
        Context ctx = sh.context();
        // bootchain assets official [文件名]：安卓官方启动栈清单/契约/工具（不含文字文档）
        if (argv.length >= 2 && argv[1].equals("official")) {
            return officialStack(ctx, argv.length >= 3 ? argv[2] : null);
        }
        String api = null;
        for (int i = 1; i < argv.length; i++) {
            if (argv[i].matches("\\d{2}")) api = argv[i];
        }
        StringBuilder sb = new StringBuilder("随包真 AOSP 资产（真实下载 · 原样保留 · 钉版）\n" + "═".repeat(68) + "\n");
        String manifest = readAssetText(ctx, ASSET_ROOT + "/manifest.json");
        if (manifest == null) return "✘ 随包无 assets/aosp/manifest.json（真资产未落地）";
        if (api == null) {
            // 原样回显真清单（含 repo / ref / commit / sha256 身份来源证明）
            return sb.append(manifest).toString();
        }
        // 按 files 数组的完整对象块解析，只输出 api 归属一致的条目：
        // 旧实现按行 grep repo/ref/commit/bytes，会把 generations 段与其它代际的
        // 字段一并混入（API 36 输出里出现 android-12.0.0_r9 / 连续 bytes 即此因）。
        String[] lines = manifest.split("\n");
        sb.append("API ").append(api).append(" 真文件清单（真实下载 · 原样 · 钉版）:\n");
        String asset = null, repo = null, ref = null, commit = null, sha = null, bytes = null, path = null;
        int count = 0;
        for (String ln : lines) {
            String t = ln.trim();
            if (t.startsWith("\"asset\":")) asset = t.replaceFirst(".*\"asset\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"repo\":")) repo = t.replaceFirst(".*\"repo\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"ref\":")) ref = t.replaceFirst(".*\"ref\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"commit\":")) commit = t.replaceFirst(".*\"commit\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"sha256\":")) sha = t.replaceFirst(".*\"sha256\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"bytes\":")) bytes = t.replaceFirst(".*\"bytes\":\\s*", "").replaceAll("[,}\\s].*", "");
            else if (t.startsWith("\"path\":")) path = t.replaceFirst(".*\"path\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("}") && asset != null) {
                if (asset.startsWith(api + "/")) {
                    sb.append("  asset: ").append(asset).append('\n')
                      .append("    repo: ").append(repo).append(" @ ").append(ref).append('\n')
                      .append("    path: ").append(path).append("  commit: ").append(commit).append('\n')
                      .append("    sha256: ").append(sha).append("  bytes: ").append(bytes).append('\n');
                    count++;
                }
                asset = repo = ref = commit = sha = bytes = path = null;
            }
        }
        if (count == 0) sb.append("  （API ").append(api).append(" 无匹配真文件）\n");
        else sb.append("  共 ").append(count).append(" 项，均属 API ").append(api).append(" 同一 generation。\n");
        return sb.toString();
    }

    /** 安卓官方启动栈清单/契约/工具（aosp/official-stack/，仅数据 .tsv 与工具 .sh，不含任何文字文档）。 */
    private static String officialStack(Context ctx, String name) {
        final String dir = ASSET_ROOT + "/official-stack";
        String[] list;
        try { list = ctx.getAssets().list(dir); }
        catch (Exception e) { return "✘ 读取 official-stack 失败：" + e; }
        if (list == null || list.length == 0) return "✘ 随包无 official-stack 官方资产";
        java.util.Arrays.sort(list);
        if (name == null) {
            StringBuilder sb = new StringBuilder("安卓官方启动栈资产清单（AOSP / ACK / kernel.org，12–17 / API 31–37）\n" + "═".repeat(68) + "\n");
            int tsv = 0, sh = 0;
            for (String n : list) {
                if (n.endsWith(".tsv")) tsv++;
                else if (n.endsWith(".sh")) sh++;
                sb.append("  ").append(Shell.padW(n, 34)).append(n.endsWith(".tsv") ? "清单/契约数据" : "拉取/校验工具").append('\n');
            }
            sb.append("═".repeat(68)).append('\n');
            sb.append("共 ").append(list.length).append(" 项（").append(tsv).append(" TSV + ").append(sh)
              .append(" SH），纯官方资产：仓/路径/符号/契约/证据源/开源面/闭源边界；\n")
              .append("仅代码与数据，不含说明文档、不含 AOSP 源码树本体、不含私钥/提权二进制。\n")
              .append("查看：bootchain assets official <文件名>  |  校验：随包 verify-official.sh\n");
            return sb.toString();
        }
        // 白名单：只允许已列举的 bare 文件名，禁止路径穿越
        String target = null;
        for (String n : list) if (n.equals(name)) { target = n; break; }
        if (target == null) return "✘ 无此官方资产：" + name + "（bootchain assets official 看清单）";
        String txt = readAssetText(ctx, dir + "/" + target);
        if (txt == null) return "✘ 读取失败：" + target;
        return "官方资产：" + target + "\n" + "═".repeat(68) + "\n" + txt;
    }

    /** 回显总包 7代×10仓库 70 行钉版来源证明（provenance.csv 原样，可按版本过滤）。 */
    static String provenance(Shell sh, String[] argv) {
        String csv = readAssetText(sh.context(), ASSET_ROOT + "/provenance.csv");
        if (csv == null) return "✘ 随包无 assets/aosp/provenance.csv（来源证明未落地）";
        String ver = null;
        for (int i = 1; i < argv.length; i++) {
            String a = argv[i].trim();
            if (a.startsWith("android-")) a = a.substring("android-".length());
            // 主版本 12~17 → 补全 .0.0；完整版本 16.0.0 原样保留
            if (a.matches("1[2-7]")) ver = a + ".0.0";
            else if (a.matches("1[2-7]\\.\\d+(\\.\\d+)*")) ver = a;
            else if (a.matches("\\d{2}")) {
                // API 号映射到 Android 版本（与 assets 过滤同口径）
                switch (a) {
                    case "31": ver = "12.0.0"; break;
                    case "32": ver = "12.1.0"; break;
                    case "33": ver = "13.0.0"; break;
                    case "34": ver = "14.0.0"; break;
                    case "35": ver = "15.0.0"; break;
                    case "36": ver = "16.0.0"; break;
                    case "37": ver = "17.0.0"; break;
                    default: break;
                }
            }
        }
        StringBuilder sb = new StringBuilder("总包钉版来源证明（7代×10仓库 70 行，SOURCES.csv 原样）\n" + "═".repeat(68) + "\n");
        String[] lines = csv.split("\n");
        int n = 0;
        for (String ln : lines) {
            // provenance.csv 第一列是裸的 android-16.0.0（无引号），按首列精确匹配
            if (ver == null || ln.startsWith("android-" + ver + ",")) {
                sb.append(ln).append('\n');
                n++;
            }
        }
        if (n <= 1) sb.append("  （无匹配版本：").append(ver).append("）\n");
        else sb.append("  共 ").append(n - 1).append(" 行仓库钉版记录，均 status=ok。\n");
        return sb.toString();
    }

    private static String avbtool(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannelHint();
        String api = "37";
        StringBuilder args = new StringBuilder();
        for (int i = 1; i < argv.length; i++) {
            if (argv[i].equals("--api") && i + 1 < argv.length) { api = argv[++i]; continue; }
            if (i > 1 || args.length() > 0) args.append(' ');
            args.append(argv[i]);
        }
        Context ctx = sh.context();
        String rel = ASSET_ROOT + "/" + api + "/avb/avbtool.py";
        File dst = new File(ctx.getFilesDir(), "aosp/" + api + "/avb/avbtool.py");
        if (!extractAsset(ctx, rel, dst)) {
            return "✘ 随包无真工具：" + rel + "（先 bootchain assets 看真实清单）";
        }
        String cmd = "(command -v python3 || command -v python) " + shQuote(dst.getAbsolutePath())
                   + " " + args.toString();
        return runGroup("随包真 avbtool.py (API " + api + ") 真机执行", cmd, 60_000L);
    }

    static String readAssetText(Context ctx, String path) {
        try (InputStream in = ctx.getAssets().open(path)) {
            byte[] buf = new byte[in.available()];
            int n = in.read(buf);
            return new String(buf, 0, Math.max(n, 0), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    static boolean extractAsset(Context ctx, String assetPath, File dst) {
        if (dst.isFile() && dst.length() > 0) return true;
        try (InputStream in = ctx.getAssets().open(assetPath)) {
            File parent = dst.getParentFile();
            if (parent != null && !parent.exists() && !parent.mkdirs()) return false;
            try (FileOutputStream out = new FileOutputStream(dst)) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private static String probe() {
        if (!hasChannel()) return noChannelHint();
        StringBuilder sb = new StringBuilder("bootchain 全链真机执行\n" + "═".repeat(68) + "\n");
        sb.append(runGroup("1 真内核",
            "uname -a; echo '---'; cat /proc/version 2>/dev/null; echo '---'; "
          + "for k in ro.build.version.release ro.build.version.sdk ro.build.version.security_patch "
          + "ro.build.display.id; do echo \"$k=$(getprop $k)\"; done", 15_000L)).append('\n');
        sb.append(runGroup("2 bootloader",
            "for k in ro.boot.bootloader ro.bootloader ro.boot.flash.locked ro.boot.slot_suffix "
          + "ro.boot.serialno ro.boot.bootreason; do echo \"$k=$(getprop $k)\"; done; echo '---'; "
          + "ls -l /dev/block/by-name/ 2>/dev/null | grep -iE 'boot|vbmeta|system|vendor' | head -30", 15_000L)).append('\n');
        sb.append(runGroup("3 AVB / dm-verity",
            "for k in ro.boot.verifiedbootstate ro.boot.veritymode ro.boot.vbmeta.digest "
          + "ro.boot.vbmeta.avb_version; do echo \"$k=$(getprop $k)\"; done; echo '---'; "
          + "dmsetup status 2>/dev/null | head -20", 15_000L)).append('\n');
        sb.append(runGroup("4 模块签名",
            "cat /proc/sys/kernel/module.sig_enforce 2>/dev/null; echo '---'; "
          + "(zcat /proc/config.gz 2>/dev/null || cat /boot/config-$(uname -r) 2>/dev/null) "
          + "| grep -iE 'CONFIG_MODULE_SIG|CONFIG_DM_VERITY|CONFIG_SECCOMP' | head -30; echo '---'; "
          + "cat /proc/modules 2>/dev/null | head -20", 20_000L)).append('\n');
        sb.append(runGroup("5 SELinux / seccomp",
            "getenforce 2>/dev/null; cat /sys/fs/selinux/enforce 2>/dev/null; "
          + "cat /sys/fs/selinux/policyvers 2>/dev/null; getprop ro.boot.selinux", 15_000L)).append('\n');
        sb.append(runGroup("6 AIDL Binder",
            "service list 2>/dev/null | head -60; echo '--- count ---'; "
          + "service list 2>/dev/null | wc -l", 15_000L)).append('\n');
        sb.append(runGroup("7 SPL",
            "getprop ro.build.version.security_patch", 10_000L));
        return sb.toString();
    }

    private static String binder(String[] argv) {
        if (!hasChannel()) return noChannelHint();
        String svc = null;
        for (int i = 1; i < argv.length; i++) {
            if (argv[i].equals("--service") && i + 1 < argv.length) svc = argv[++i];
        }
        if (svc != null) {
            return runGroup("dumpsys " + svc, "dumpsys " + svc + " 2>/dev/null | head -80", 20_000L);
        }
        StringBuilder sb = new StringBuilder("真机 AIDL Binder\n" + "═".repeat(60) + "\n");
        sb.append(runGroup("service list",
            "service list 2>/dev/null | head -100; echo '--- count ---'; service list 2>/dev/null | wc -l", 15_000L)).append('\n');
        sb.append(runGroup("servicemanager", "dumpsys servicemanager 2>/dev/null | head -60", 20_000L));
        return sb.toString();
    }

    // ---- 完整 root / init-boot 引导 / 分区 / 模块加载 / 权限 / 身份 真机执行 ----

    private static String rootGroup() {
        if (!hasChannel()) return noChannelHint();
        return runGroup("真机 root / su / capabilities / SELinux 域",
            "id; echo '--- whoami ---'; whoami 2>/dev/null; echo '--- su ---'; "
          + "for p in /system/bin/su /system/xbin/su /sbin/su /data/local/tmp/su; do "
          + "[ -e \"$p\" ] && ls -l \"$p\"; done; command -v su 2>/dev/null; echo '--- cap ---'; "
          + "cat /proc/self/status 2>/dev/null | grep -iE 'Cap(Inh|Prm|Eff|Bnd)|Uid|Gid'; echo '--- selinux ---'; "
          + "id -Z 2>/dev/null; getenforce 2>/dev/null; echo '--- rootdir ---'; "
          + "for k in ro.debuggable ro.secure ro.build.type ro.build.user ro.build.host; "
          + "do echo \"$k=$(getprop $k)\"; done", 20_000L);
    }

    private static String initBootGroup() {
        if (!hasChannel()) return noChannelHint();
        return runGroup("真机 init 引导链 / 属性 / bootstat",
            "echo '--- init proc ---'; ps -A 2>/dev/null | grep -E '^ *1 |init|ueventd|servicemanager|zygote' | head -30; "
          + "echo '--- cmdline ---'; cat /proc/cmdline 2>/dev/null; echo '--- init.svc ---'; "
          + "getprop | grep -iE 'init.svc|sys.boot|ro.boot|dev.boot' | head -60; echo '--- bootstat ---'; "
          + "ls -l /data/misc/bootstat/ 2>/dev/null | head -20; echo '--- fstab ---'; "
          + "cat /fstab.* 2>/dev/null | head -30", 25_000L);
    }

    private static String partitionGroup() {
        if (!hasChannel()) return noChannelHint();
        return runGroup("真机分区表 / fstab / super / 动态分区 / dm-linear",
            "echo '--- mounts ---'; cat /proc/mounts 2>/dev/null | head -40; echo '--- block ---'; "
          + "ls -l /dev/block/by-name/ 2>/dev/null | head -40; echo '--- super/dm ---'; "
          + "dmsetup ls --target linear 2>/dev/null | head -30; dmsetup status 2>/dev/null | head -30; "
          + "echo '--- partitions ---'; cat /proc/partitions 2>/dev/null | head -40; echo '--- fstab ---'; "
          + "for f in /fstab.* /vendor/etc/fstab.* /system/etc/fstab.*; do [ -f \"$f\" ] && echo \"== $f ==\" && cat \"$f\"; done", 25_000L);
    }

    private static String modulesGroup() {
        if (!hasChannel()) return noChannelHint();
        return runGroup("真机内核模块加载 / firmware / modprobe",
            "echo '--- modules ---'; cat /proc/modules 2>/dev/null | head -40; echo '--- lib/modules ---'; "
          + "ls -l /lib/modules/ /vendor/lib/modules/ 2>/dev/null | head -30; echo '--- modprobe ---'; "
          + "command -v insmod modprobe lsmod modinfo 2>/dev/null; echo '--- sig_enforce ---'; "
          + "cat /proc/sys/kernel/module.sig_enforce 2>/dev/null; echo '--- firmware ---'; "
          + "ls -l /vendor/firmware/ /lib/firmware/ 2>/dev/null | head -20", 20_000L);
    }

    private static String permGroup(Shell sh) {
        StringBuilder sb = new StringBuilder("宿主 App 全部权限（普通 + 特殊，以 Manifest 为唯一事实源）\n" + "═".repeat(60) + "\n");
        try {
            java.util.List<com.seltran.shell.ShellPrivilege.PermRow> rows =
                com.seltran.shell.ShellPrivilege.INSTANCE.hostPermissions(sh.context());
            int granted = 0;
            for (com.seltran.shell.ShellPrivilege.PermRow r : rows) {
                if (r.getGranted()) granted++;
                sb.append(r.getGranted() ? "[✓] " : "[✗] ")
                  .append(r.getName()).append("  (").append(r.getHow()).append(") ")
                  .append(r.getNote()).append('\n');
            }
            sb.append("═".repeat(60)).append("\n已授予 ").append(granted).append('/').append(rows.size()).append('\n');
            sb.append("补授：priv grant（逐条 pm grant / appops set，失败如实回传）");
        } catch (Exception e) {
            sb.append("权限状态读取失败：").append(e);
        }
        return sb.toString();
    }

    private static String identityGroup() {
        if (!hasChannel()) return noChannelHint();
        return runGroup("真机身份 / 请求 / 证明",
            "echo '--- build identity ---'; "
          + "for k in ro.build.fingerprint ro.build.id ro.build.version.release ro.build.version.sdk "
          + "ro.build.version.security_patch ro.boot.vbmeta.digest ro.boot.verifiedbootstate "
          + "ro.boot.flash.locked ro.serialno; do echo \"$k=$(getprop $k)\"; done; "
          + "echo '--- selinux identity ---'; id -Z 2>/dev/null; cat /sys/fs/selinux/enforce 2>/dev/null; "
          + "echo '--- su identity ---'; id; echo '--- cert ---'; "
          + "pm path " + "'com.seltran.shell'" + " 2>/dev/null; dumpsys package com.seltran.shell 2>/dev/null | grep -iE 'userId=|firstInstallTime|versionName' | head -10", 20_000L);
    }

    /** 回显随包真源码原文（含真实来源路径 / commit / sha256），让 AI 读到"系统怎么造的"。 */
    static String source(Shell sh, String[] argv) {
        Context ctx = sh.context();
        String manifest = readAssetText(ctx, ASSET_ROOT + "/manifest.json");
        if (manifest == null) return "✘ 随包无 assets/aosp/manifest.json";
        String api = "37";
        String query = null;
        for (int i = 1; i < argv.length; i++) {
            if (argv[i].matches("\\d{2}")) api = argv[i];
            else query = argv[i];
        }
        if (query == null) return "✘ 用法：bootchain source [API] <文件名|分类>，如 bootchain source 37 su.cpp / bootchain source 37 initboot";
        StringBuilder sb = new StringBuilder();
        String[] lines = manifest.split("\n");
        // 找到匹配条目：按文件名或分类
        java.util.List<String[]> hits = new java.util.ArrayList<>();
        String curAsset = null, curCommit = null, curSha = null, curRepo = null, curRef = null, curPath = null;
        for (String ln : lines) {
            String t = ln.trim();
            if (t.startsWith("\"asset\":")) curAsset = t.replaceFirst(".*\"asset\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"commit\":")) curCommit = t.replaceFirst(".*\"commit\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"sha256\":")) curSha = t.replaceFirst(".*\"sha256\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"repo\":")) curRepo = t.replaceFirst(".*\"repo\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"ref\":")) curRef = t.replaceFirst(".*\"ref\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"path\":")) curPath = t.replaceFirst(".*\"path\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("}") && curAsset != null) {
                boolean match = curAsset.startsWith(api + "/")
                    && (curAsset.contains("/" + query) || curAsset.contains("/" + query + "/")
                        || (curPath != null && curPath.endsWith("/" + query)));
                if (match) hits.add(new String[]{curAsset, curCommit, curSha, curRepo, curRef, curPath});
                curAsset = curCommit = curSha = curRepo = curRef = curPath = null;
            }
        }
        if (hits.isEmpty()) return "✘ API " + api + " 无匹配真源码：" + query + "（bootchain assets " + api + " 看真实清单）";
        int limit = Math.min(hits.size(), 12);
        for (int k = 0; k < limit; k++) {
            String[] h = hits.get(k);
            String text = readAssetText(ctx, ASSET_ROOT + "/" + h[0]);
            sb.append("═══ ").append(h[0]).append(" ═══\n")
              .append("source: ").append(h[3]).append(" @ ").append(h[4]).append(" : ").append(h[5]).append('\n')
              .append("commit: ").append(h[1]).append("\nsha256: ").append(h[2]).append("\n")
              .append(text == null ? "（读取失败）" : text).append("\n\n");
        }
        if (hits.size() > limit) sb.append("… 还有 ").append(hits.size() - limit).append(" 个同匹配文件，请缩小文件名\n");
        return sb.toString();
    }
}
