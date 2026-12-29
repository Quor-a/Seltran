package com.seltran.shell.kit.engine;

import android.content.Context;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * {@code selinux} —— Android 12–17 SELinux 可执行机制（SeltranShell 一等公民）。
 *
 * <p>经特权通道（root/ADB/Shizuku）在真机实际执行，原样回显真实输出：
 * 门（特权通道 + 宿主 App 全部权限 + enforcing/AVC 门禁）、执行（getenforce/setenforce/
 * ls -Z/id -Z/restorecon/chcon/sepolicy/dmesg avc 真机命令）、身份（真机 context/policyvers/
 * 签名）、请求（/sys/fs/selinux/access 真机 AVC 访问向量计算）、证明（真机实测回显 + 随包真
 * AOSP 源码 commit+sha256 身份来源证明）、读取 / 写入 / 删除、API。
 *
 * <p>随包真文件来自 USTC AOSP 镜像按 android-12..17 真标签精提，原样保留、钉版 commit+sha256，
 * 零手写、零编造；无特权通道时明确报错，不静默退化。
 */
public final class CmdSelinux {

    private CmdSelinux() { }

    public static void register(Shell sh) {
        sh.register(new CmdSelinuxImpl());
    }

    private static String usageText() { return USAGE; }

    private static final String USAGE =
        "selinux —— Android 12–17 SELinux 可执行机制（真机执行，执行+门+身份+请求+证明+读写删）\n"
      + "\n"
      + "  门：特权通道（root/ADB/Shizuku）+ 宿主 App 全部权限（Manifest 普通+特殊）+ enforcing/AVC 门禁；\n"
      + "  执行：真机 SELinux 命令原样回显；身份：真机 context/policyvers/签名；\n"
      + "  请求：/sys/fs/selinux/access 真机 AVC 访问向量计算；证明：真机实测 + 随包真 AOSP commit+sha256；\n"
      + "  随包 selinux 真源码 96 项（libselinux / checkpolicy / secilc / 内核 LSM hooks·avc·selinuxfs）。\n"
      + "\n"
      + "子命令:\n"
      + "  selinux status                             特权通道 + 真机门状态 + 身份自检\n"
      + "  selinux gate [--enforce 0|1|permissive|enforcing]   权限门 + 强制门（可真机切换）\n"
      + "  selinux probe                              真机 SELinux 全链只读探测\n"
      + "  selinux enforce [0|1|permissive|enforcing] 读/写真机 enforcing 门（getenforce/setenforce）\n"
      + "  selinux context [路径]                     真机安全上下文（id -Z / getcon / ls -Z）\n"
      + "  selinux request <sctx> <tctx> <tclass> <perm>  真机 AVC 访问向量计算（请求→允许/拒绝）\n"
      + "  selinux avc                                真机 AVC 拒绝审计（dmesg / logcat type=1400）\n"
      + "  selinux sepolicy [args]                    真机 sepolicy 查询\n"
      + "  selinux perm                               宿主 App 全部权限状态（普通+特殊）+ 补授入口\n"
      + "  selinux identity                           真机身份 / 请求 / 证明\n"
      + "  selinux read <路径>                        真机读取文件（特权通道 cat）\n"
      + "  selinux write <路径> <内容...>             真机写入文件（特权通道）\n"
      + "  selinux delete <路径>                      真机删除文件（特权通道 rm）\n"
      + "  selinux restorecon <路径> / chcon <ctx> <路径>  真机恢复/写入安全上下文\n"
      + "  selinux assets [API]                       随包真 SELinux 资产清单与身份/来源证明\n"
      + "  selinux source [API] <文件名|selinux>      回显随包真源码原文（系统怎么造的）\n"
      + "  selinux exec <命令>                        真机透传执行，原样回显\n"
      + "  selinux help                               本帮助\n";

    static class CmdSelinuxImpl implements Shell.Command {
        public String name() { return "selinux"; }

        public String desc() {
            return "Android 12–17 SELinux 可执行机制（门+执行+身份+请求+证明+读写删+随包真源码，需特权通道）";
        }

        public String usage() { return usageText(); }

        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) return USAGE;
            String first = argv[0];
            if (first.equals("help") || first.equals("--help") || first.equals("-h")) return USAGE;
            if (first.equals("status")) return status();
            if (first.equals("gate")) return gate(sh, argv);
            if (first.equals("probe")) return probe();
            if (first.equals("enforce") || first.equals("enforcing")) return enforce(argv);
            if (first.equals("context") || first.equals("ctx")) return context(argv);
            if (first.equals("request") || first.equals("access")) return request(argv);
            if (first.equals("avc") || first.equals("audit")) return avc();
            if (first.equals("sepolicy")) return sepolicy(argv);
            if (first.equals("perm") || first.equals("perms")) return perm(sh);
            if (first.equals("identity") || first.equals("id")) return identity();
            if (first.equals("read")) return fsRead(argv);
            if (first.equals("write")) return fsWrite(argv);
            if (first.equals("delete") || first.equals("rm")) return fsDelete(argv);
            if (first.equals("restorecon")) return restorecon(argv);
            if (first.equals("chcon")) return chcon(argv);
            if (first.equals("assets")) return assets(sh, argv);
            if (first.equals("source") || first.equals("src")) return source(sh, argv);
            if (first.equals("exec")) return rawExec(argv);
            return "✘ 未知子命令：" + first + "\n" + USAGE;
        }
    }

    // ==================================================================
    //  门 / 执行 / 身份 / 请求 / 证明（与 bootchain 共用同一特权通道）
    // ==================================================================

    private static String status() {
        StringBuilder sb = new StringBuilder("selinux 可执行机制 · 门状态与身份自检\n" + "═".repeat(60) + "\n");
        sb.append("特权通道：").append(CmdBootChain.hasChannel() ? "就绪" : "未就绪").append('\n');
        sb.append(CmdBootChain.channelsText()).append('\n');
        sb.append("═".repeat(60)).append('\n');
        if (CmdBootChain.hasChannel()) {
            sb.append(CmdBootChain.exec(
                "echo '--- enforcing 门 ---'; getenforce 2>/dev/null; "
              + "cat /sys/fs/selinux/enforce 2>/dev/null; echo '--- policyvers ---'; "
              + "cat /sys/fs/selinux/policyvers 2>/dev/null; echo '--- kernel ---'; "
              + "uname -r; echo '--- identity ---'; id; id -Z 2>/dev/null; "
              + "echo '--- selinuxfs ---'; ls -ld /sys/fs/selinux 2>/dev/null", 15_000L));
        } else {
            sb.append(CmdBootChain.noChannelHint());
        }
        return sb.toString();
    }

    /** 权限门：特权通道 + 宿主全部权限 + enforcing/AVC 强制门；--enforce 真机切换。 */
    private static String gate(Shell sh, String[] argv) {
        String set = null;
        for (int i = 1; i < argv.length; i++) {
            if (argv[i].equals("--enforce") && i + 1 < argv.length) set = argv[++i];
        }
        StringBuilder sb = new StringBuilder("selinux 权限门 + 强制门\n" + "═".repeat(60) + "\n");
        sb.append("① 特权通道：").append(CmdBootChain.hasChannel() ? "就绪" : "未就绪").append('\n');
        sb.append(CmdBootChain.channelsText()).append('\n');
        if (!CmdBootChain.hasChannel()) return sb.append(CmdBootChain.noChannelHint()).toString();
        sb.append("② 宿主 App 全部权限（Manifest 普通+特殊）：\n");
        sb.append("   ").append(permStatusLine(sh.context())).append('\n');
        sb.append("   补授：priv grant（逐条 pm grant / appops set）\n");
        sb.append("③ enforcing / AVC 强制门：\n");
        if (set != null) {
            String val = set.equals("enforcing") || set.equals("1") ? "1"
                       : (set.equals("permissive") || set.equals("0") ? "0" : null);
            if (val == null) return sb.append("✘ --enforce 只接受 0|1|permissive|enforcing").toString();
            sb.append(CmdBootChain.exec("setenforce " + val + " 2>&1; echo '--- after ---'; "
                + "getenforce 2>/dev/null; cat /sys/fs/selinux/enforce 2>/dev/null", 20_000L));
        } else {
            sb.append(CmdBootChain.exec("getenforce 2>/dev/null; "
                + "echo 'enforce='$(cat /sys/fs/selinux/enforce 2>/dev/null); "
                + "echo 'policyvers='$(cat /sys/fs/selinux/policyvers 2>/dev/null); "
                + "echo 'deny='$(cat /sys/fs/selinux/deny_unknown 2>/dev/null)", 15_000L));
        }
        return sb.toString();
    }

    private static String permStatusLine(Context ctx) {
        try {
            List<com.seltran.shell.ShellPrivilege.PermRow> rows =
                com.seltran.shell.ShellPrivilege.INSTANCE.hostPermissions(ctx);
            int g = 0;
            for (com.seltran.shell.ShellPrivilege.PermRow r : rows) if (r.getGranted()) g++;
            return "已授予 " + g + '/' + rows.size() + "（priv grant 补授，selinux perm 看全貌）";
        } catch (Exception e) {
            return "权限状态读取失败：" + e;
        }
    }

    private static String probe() {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        StringBuilder sb = new StringBuilder("selinux 全链真机执行\n" + "═".repeat(68) + "\n");
        sb.append(CmdBootChain.runGroup("1 enforcing / policyvers",
            "getenforce 2>/dev/null; echo 'enforce='$(cat /sys/fs/selinux/enforce 2>/dev/null); "
          + "echo 'policyvers='$(cat /sys/fs/selinux/policyvers 2>/dev/null); "
          + "echo 'deny_unknown='$(cat /sys/fs/selinux/deny_unknown 2>/dev/null); "
          + "getprop ro.boot.selinux", 15_000L)).append('\n');
        sb.append(CmdBootChain.runGroup("2 身份 / 上下文",
            "id; echo '--- id -Z ---'; id -Z 2>/dev/null; echo '--- getcon ---'; "
          + "cat /proc/self/attr/current 2>/dev/null; echo '--- ps -Z ---'; "
          + "ps -AZ 2>/dev/null | head -30", 20_000L)).append('\n');
        sb.append(CmdBootChain.runGroup("3 AVC 拒绝审计",
            "dmesg 2>/dev/null | grep -i 'avc:.*denied' | tail -25; echo '--- logcat ---'; "
          + "logcat -d -b kernel 2>/dev/null | grep -i 'avc:.*denied' | tail -25", 20_000L)).append('\n');
        sb.append(CmdBootChain.runGroup("4 sepolicy / booleans",
            "command -v sepolicy sepolicy-analyze getsebool 2>/dev/null; echo '--- booleans ---'; "
          + "ls /sys/fs/selinux/booleans/ 2>/dev/null | head -30; echo '--- sepolicy ---'; "
          + "sepolicy check 2>/dev/null | head -20", 20_000L)).append('\n');
        sb.append(CmdBootChain.runGroup("5 上下文标注",
            "ls -Z /system/bin/sh /init /data/local/tmp 2>/dev/null | head -20; "
          + "echo '--- file_contexts ---'; ls -l /system/etc/selinux/ /vendor/etc/selinux/ 2>/dev/null | head -30", 15_000L));
        return sb.toString();
    }

    /** enforcing 门：无参读、带参真机 setenforce 切换。 */
    private static String enforce(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 2) {
            return CmdBootChain.runGroup("真机 enforcing 门（读）",
                "echo 'getenforce='$(getenforce 2>/dev/null); "
              + "echo '/sys/fs/selinux/enforce='$(cat /sys/fs/selinux/enforce 2>/dev/null); "
              + "echo 'policyvers='$(cat /sys/fs/selinux/policyvers 2>/dev/null)", 10_000L);
        }
        String a = argv[1];
        String val = a.equals("enforcing") || a.equals("1") ? "1"
                   : (a.equals("permissive") || a.equals("0") ? "0" : null);
        if (val == null) return "✘ 用法：selinux enforce [0|1|permissive|enforcing]";
        return CmdBootChain.runGroup("真机 enforcing 门（写：" + a + "）",
            "setenforce " + val + " 2>&1; echo '--- after ---'; getenforce 2>/dev/null; "
          + "echo 'enforce='$(cat /sys/fs/selinux/enforce 2>/dev/null)", 20_000L);
    }

    private static String context(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 2) {
            return CmdBootChain.runGroup("真机安全上下文（进程）",
                "echo '--- id -Z ---'; id -Z 2>/dev/null; echo '--- getcon ---'; "
              + "cat /proc/self/attr/current 2>/dev/null; echo '--- ps -AZ ---'; "
              + "ps -AZ 2>/dev/null | head -30", 20_000L);
        }
        return CmdBootChain.exec("ls -Z " + CmdBootChain.shQuote(argv[1]) + " 2>&1", 20_000L);
    }

    /** 请求：/sys/fs/selinux/access 真机 AVC 访问向量计算，内核真实回答允许/拒绝。 */
    private static String request(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 5) {
            return "✘ 用法：selinux request <sctx> <tctx> <tclass> <perm>\n"
                 + "  例：selinux request u:r:shell:s0 u:r:init:s0 file read\n"
                 + "  经真机 /sys/fs/selinux/access 由内核安全服务器计算访问向量（原样回显允许位/拒绝）";
        }
        String cmd = "echo '--- selinuxfs access ---'; "
          + "printf '%s %s %s %s' " + CmdBootChain.shQuote(argv[1]) + " "
          + CmdBootChain.shQuote(argv[2]) + " " + CmdBootChain.shQuote(argv[3]) + " "
          + CmdBootChain.shQuote(argv[4]) + " > /sys/fs/selinux/access 2>&1 "
          + "&& { echo -n 'allowed_mask='; cat /sys/fs/selinux/access 2>/dev/null; echo; } "
          + "|| echo '✘ /sys/fs/selinux/access 不可写（内核或 SELinux 限制）'; "
          + "echo '--- enforcing ---'; getenforce 2>/dev/null";
        return CmdBootChain.runGroup("真机 SELinux 访问请求（AVC 决策）", cmd, 20_000L);
    }

    private static String avc() {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        return CmdBootChain.runGroup("真机 AVC 拒绝审计（type=1400）",
            "echo '--- dmesg ---'; dmesg 2>/dev/null | grep -i 'avc:.*denied' | tail -40; "
          + "echo '--- logcat kernel ---'; logcat -d -b kernel 2>/dev/null | grep -i 'avc:.*denied' | tail -40; "
          + "echo '--- logcat main ---'; logcat -d -b main 2>/dev/null | grep -i 'avc:.*denied' | tail -20", 25_000L);
    }

    private static String sepolicy(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        StringBuilder args = new StringBuilder();
        for (int i = 1; i < argv.length; i++) {
            if (i > 1) args.append(' ');
            args.append(argv[i]);
        }
        String cmd = "command -v sepolicy sepolicy-analyze 2>/dev/null; echo '--- query ---'; "
                   + (args.length() > 0 ? "sepolicy " + args.toString() + " 2>&1 | head -80"
                                        : "sepolicy check 2>&1 | head -40; echo '--- help ---'; sepolicy --help 2>&1 | head -40");
        return CmdBootChain.runGroup("真机 sepolicy 查询", cmd, 25_000L);
    }

    private static String identity() {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        return CmdBootChain.runGroup("真机身份 / 请求 / 证明",
            "echo '--- selinux identity ---'; id -Z 2>/dev/null; "
          + "cat /proc/self/attr/current 2>/dev/null; echo 'enforce='$(getenforce 2>/dev/null); "
          + "echo 'policyvers='$(cat /sys/fs/selinux/policyvers 2>/dev/null); "
          + "echo '--- build identity ---'; "
          + "for k in ro.build.fingerprint ro.build.id ro.build.version.release ro.build.version.sdk "
          + "ro.build.version.security_patch ro.boot.vbmeta.digest ro.boot.verifiedbootstate "
          + "ro.boot.flash.locked ro.serialno; do echo \"$k=$(getprop $k)\"; done; "
          + "echo '--- su identity ---'; id; echo '--- cert ---'; "
          + "pm path 'com.seltran.shell' 2>/dev/null; "
          + "dumpsys package com.seltran.shell 2>/dev/null | grep -iE 'userId=|firstInstallTime|versionName' | head -10", 20_000L);
    }

    // ---- 读取 / 写入 / 删除 + 上下文写（真机特权通道，原样回显）----

    private static String fsRead(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 2) return "✘ 用法：selinux read <路径>";
        return CmdBootChain.exec("cat " + CmdBootChain.shQuote(argv[1]), 30_000L);
    }

    private static String fsWrite(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 3) return "✘ 用法：selinux write <路径> <内容...>";
        StringBuilder content = new StringBuilder();
        for (int i = 2; i < argv.length; i++) {
            if (i > 2) content.append(' ');
            content.append(argv[i]);
        }
        String parent = new File(argv[1]).getParent();
        String cmd = "mkdir -p " + CmdBootChain.shQuote(parent == null ? "." : parent)
                   + " && printf '%s' " + CmdBootChain.shQuote(content.toString()) + " > " + CmdBootChain.shQuote(argv[1])
                   + " && echo 'WRITE_OK' && cat " + CmdBootChain.shQuote(argv[1]);
        return CmdBootChain.exec(cmd, 30_000L);
    }

    private static String fsDelete(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 2) return "✘ 用法：selinux delete <路径>";
        return CmdBootChain.exec("rm -f " + CmdBootChain.shQuote(argv[1]) + " && echo 'DELETE_OK'", 30_000L);
    }

    private static String restorecon(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 2) return "✘ 用法：selinux restorecon <路径>";
        return CmdBootChain.runGroup("真机 restorecon 恢复安全上下文",
            "restorecon -v " + CmdBootChain.shQuote(argv[1]) + " 2>&1; echo '--- context ---'; "
          + "ls -Z " + CmdBootChain.shQuote(argv[1]) + " 2>&1", 20_000L);
    }

    private static String chcon(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 3) return "✘ 用法：selinux chcon <context> <路径>";
        return CmdBootChain.runGroup("真机 chcon 写入安全上下文",
            "chcon " + CmdBootChain.shQuote(argv[1]) + " " + CmdBootChain.shQuote(argv[2])
          + " 2>&1; echo '--- context ---'; ls -Z " + CmdBootChain.shQuote(argv[2]) + " 2>&1", 20_000L);
    }

    private static String rawExec(String[] argv) {
        if (!CmdBootChain.hasChannel()) return CmdBootChain.noChannelHint();
        if (argv.length < 2) return "✘ 用法：selinux exec <命令>";
        StringBuilder cmd = new StringBuilder();
        for (int i = 1; i < argv.length; i++) {
            if (i > 1) cmd.append(' ');
            cmd.append(argv[i]);
        }
        return CmdBootChain.exec(cmd.toString(), 30_000L);
    }

    // ---- 权限门全貌 + 随包真 AOSP SELinux 资产（身份/来源证明 + 真源码）----

    private static String perm(Shell sh) {
        StringBuilder sb = new StringBuilder("宿主 App 全部权限（普通 + 特殊，以 Manifest 为唯一事实源）\n" + "═".repeat(60) + "\n");
        try {
            List<com.seltran.shell.ShellPrivilege.PermRow> rows =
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

    private static String assets(Shell sh, String[] argv) {
        String api = null;
        for (int i = 1; i < argv.length; i++) if (argv[i].matches("\\d{2}")) api = argv[i];
        String manifest = CmdBootChain.readAssetText(sh.context(), CmdBootChain.ASSET_ROOT + "/manifest.json");
        if (manifest == null) return "✘ 随包无 assets/aosp/manifest.json（真资产未落地）";
        StringBuilder sb = new StringBuilder("随包真 AOSP SELinux 资产（真实下载 · 原样保留 · 钉版）\n" + "═".repeat(68) + "\n");
        // 按清单对象块解析，只输出 cap=selinux 的条目（含 repo / ref / commit / sha256 身份来源证明）
        StringBuilder block = new StringBuilder();
        String curAsset = null;
        for (String ln : manifest.split("\n")) {
            String t = ln.trim();
            if (t.startsWith("{")) { block.setLength(0); curAsset = null; }
            if (t.startsWith("\"asset\":")) curAsset = t.replaceFirst(".*\"asset\":\\s*\"", "").replaceAll("\".*", "");
            if (t.startsWith("\"asset\":") || t.startsWith("\"path\":") || t.startsWith("\"repo\":")
                    || t.startsWith("\"ref\":") || t.startsWith("\"commit\":")
                    || t.startsWith("\"sha256\":") || t.startsWith("\"bytes\":")) {
                block.append(t).append('\n');
            }
            if (t.startsWith("}") && curAsset != null) {
                boolean sel = curAsset.contains("/selinux/");
                boolean apiOk = api == null || curAsset.startsWith(api + "/");
                if (sel && apiOk) sb.append(block);
                block.setLength(0);
                curAsset = null;
            }
        }
        return sb.toString();
    }

    /** 回显随包真 SELinux 源码原文（含真实来源路径 / commit / sha256）。 */
    private static String source(Shell sh, String[] argv) {
        Context ctx = sh.context();
        String manifest = CmdBootChain.readAssetText(ctx, CmdBootChain.ASSET_ROOT + "/manifest.json");
        if (manifest == null) return "✘ 随包无 assets/aosp/manifest.json";
        String api = "37";
        String query = null;
        for (int i = 1; i < argv.length; i++) {
            if (argv[i].matches("\\d{2}")) api = argv[i];
            else query = argv[i];
        }
        if (query == null) query = "selinux";
        List<String[]> hits = new ArrayList<>();
        String curAsset = null, curCommit = null, curSha = null, curRepo = null, curRef = null, curPath = null;
        for (String ln : manifest.split("\n")) {
            String t = ln.trim();
            if (t.startsWith("\"asset\":")) curAsset = t.replaceFirst(".*\"asset\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"commit\":")) curCommit = t.replaceFirst(".*\"commit\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"sha256\":")) curSha = t.replaceFirst(".*\"sha256\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"repo\":")) curRepo = t.replaceFirst(".*\"repo\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"ref\":")) curRef = t.replaceFirst(".*\"ref\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("\"path\":")) curPath = t.replaceFirst(".*\"path\":\\s*\"", "").replaceAll("\".*", "");
            else if (t.startsWith("}") && curAsset != null) {
                boolean match = curAsset.startsWith(api + "/selinux/")
                    && (query.equals("selinux") || curAsset.contains(query)
                        || (curPath != null && curPath.endsWith("/" + query)));
                if (match) hits.add(new String[]{curAsset, curCommit, curSha, curRepo, curRef, curPath});
                curAsset = curCommit = curSha = curRepo = curRef = curPath = null;
            }
        }
        if (hits.isEmpty()) return "✘ API " + api + " 无匹配 SELinux 真源码：" + query
                                  + "（selinux assets " + api + " 看真实清单）";
        int limit = Math.min(hits.size(), 6);
        StringBuilder sb = new StringBuilder();
        for (int k = 0; k < limit; k++) {
            String[] h = hits.get(k);
            String text = CmdBootChain.readAssetText(ctx, CmdBootChain.ASSET_ROOT + "/" + h[0]);
            sb.append("═══ ").append(h[0]).append(" ═══\n")
              .append("source: ").append(h[3]).append(" @ ").append(h[4]).append(" : ").append(h[5]).append('\n')
              .append("commit: ").append(h[1]).append("\nsha256: ").append(h[2]).append("\n")
              .append(text == null ? "（读取失败）" : text).append("\n\n");
        }
        if (hits.size() > limit) sb.append("… 还有 ").append(hits.size() - limit).append(" 个同匹配文件，请缩小文件名\n");
        return sb.toString();
    }
}
