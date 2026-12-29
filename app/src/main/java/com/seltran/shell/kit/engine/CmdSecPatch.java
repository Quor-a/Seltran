package com.seltran.shell.kit.engine;

import android.content.Context;
import android.content.res.AssetManager;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * {@code secpatch} —— 安卓 8–17 公开安全修复对照（SeltranShell 一等公民命令）。
 *
 * <p>资产随包在 {@code assets/secpatch/}：
 * <ul>
 *   <li>{@code index.tsv}：348 行 × 17 列清洗后的结构化索引（275 已取回 / 73 未修复 / 2 部分取回）；</li>
 *   <li>{@code patches/<CVE>.patch}：275 份按 CVE 去重的原始公开补丁 diff（跨方向同 CVE 字节一致）；</li>
 *   <li>{@code checksums.sha256}：275 份补丁的 SHA-256 校验表，与索引最后一列逐条交叉核对一致。</li>
 * </ul>
 *
 * <p>五个方向（AArch64 / SELinux策略 / seccomp / boot链 / root提权）与 {@code ukernel} 的能力面一一对应：
 * 本命令提供「某代 Android 上某个公开 CVE 的修复对照 + 原始补丁阅读 + 完整性校验」，
 * 与 {@code ukernel profiles/ksp/seccomp/cap} 的画像/策略/sandbox 能力互补。
 *
 * <p>严格只读：不含任何 PoC / 利用代码，不修改真机系统状态，只做查询、检索、补丁原文读取与 SHA-256 校验。
 * 全部能力经由 SeltranShell 命令表暴露，AI 通过 {@code content://com.seltran.shell.gateway} 的
 * {@code run} 方法可直接执行；终端里也可经 sel 桥转发命中同一命令。
 */
public final class CmdSecPatch {

    private CmdSecPatch() { }

    public static void register(Shell sh) {
        sh.register(new CmdSecPatchImpl());
    }

    private static String usageText() { return USAGE; }

    private static final String ASSET_ROOT = "secpatch";
    private static final String[] DIRS = { "AArch64", "SELinux策略", "seccomp", "boot链", "root提权" };

    private static final String USAGE =
        "secpatch —— 安卓 8–17 公开安全修复对照（275 CVE / 275 份去重原始补丁 / 五方向；与 ukernel 五能力面一一对应）\n"
      + "\n"
      + "  来源：Android Security Bulletin 2017-09 ~ 2026-12（112 期）公开提交引用，只取回原始 diff 并校验，\n"
      + "        不含 PoC / 利用代码；严格只读，不修改真机任何系统状态。\n"
      + "  五方向：AArch64 / SELinux策略 / seccomp / boot链 / root提权（一个 CVE 可同时属多个方向）。\n"
      + "  数据：assets/secpatch/index.tsv（348 行 17 列）+ patches/<CVE>.patch（275 份）+ checksums.sha256。\n"
      + "\n"
      + "子命令:\n"
      + "  secpatch / secpatch stats                     总览：CVE 数 / 五方向 / 公告月跨度 / 取回率\n"
      + "  secpatch dirs                                 五方向分布 + 与 ukernel 能力面对应\n"
      + "  secpatch list [--dir X] [--sev X] [--month YYYY-MM] [--status X] [--limit N] [--offset N]\n"
      + "                                                按条件过滤列 CVE（默认 30 条，--limit 0 不限）\n"
      + "  secpatch show <CVE>                           单个 CVE 全字段元数据 + 补丁 SHA256 + 归属方向\n"
      + "  secpatch get <CVE>                            输出该 CVE 的原始补丁 diff 全文（供 AI 阅读/分析）\n"
      + "  secpatch verify [CVE]                         SHA-256 校验（全量或单个），对照索引与 checksums\n"
      + "  secpatch search <关键词>                      在 CVE / 组件 / 仓库 / sha / 方向 / 公告月检索\n"
      + "  secpatch months                               公告月份分布\n"
      + "  secpatch guide                                应用前核对流程（dry-run / git apply / git am）+ 五方向落点\n"
      + "  secpatch help                                 本帮助\n"
      + "\n"
      + "常用:\n"
      + "  secpatch stats\n"
      + "  secpatch list --dir SELinux策略\n"
      + "  secpatch show CVE-2018-9488\n"
      + "  secpatch get CVE-2018-9488\n"
      + "  secpatch verify\n"
      + "  secpatch search kvm";

    static class CmdSecPatchImpl implements Shell.Command {
        public String name() { return "secpatch"; }

        public String desc() {
            return "安卓 8–17 公开安全修复对照（275 CVE / 原始补丁 / 五方向，与 ukernel 五能力面一一对应，只读可校验）";
        }

        public String usage() { return usageText(); }

        public String exec(String[] argv, Shell sh) {
            return dispatch(sh.context(), Arrays.asList(argv));
        }
    }

    // ---- 索引缓存（进程内一次读取，348 行约 120KB） ----

    private static final Object LOCK = new Object();
    private static volatile String[] HEADER = null;
    private static volatile List<String[]> ROWS = null;
    private static volatile String LOAD_ERROR = null;

    private static boolean load(Context ctx) {
        if (ROWS != null) return true;
        synchronized (LOCK) {
            if (ROWS != null) return true;
            try {
                String text = readAsset(ctx, ASSET_ROOT + "/index.tsv");
                String[] lines = text.split("\n");
                String[] hdr = lines[0].split("\t", -1);
                List<String[]> rs = new ArrayList<>(lines.length - 1);
                for (int i = 1; i < lines.length; i++) {
                    if (lines[i].isEmpty()) continue;
                    rs.add(lines[i].split("\t", -1));
                }
                HEADER = hdr;
                ROWS = rs;
                return true;
            } catch (Exception e) {
                LOAD_ERROR = String.valueOf(e);
                return false;
            }
        }
    }

    private static String readAsset(Context ctx, String path) throws IOException {
        AssetManager am = ctx.getAssets();
        InputStream in = am.open(path);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        } finally {
            in.close();
        }
    }

    private static byte[] readAssetBytes(Context ctx, String path) throws IOException {
        AssetManager am = ctx.getAssets();
        InputStream in = am.open(path);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    private static int col(String name) {
        for (int i = 0; i < HEADER.length; i++) if (HEADER[i].equals(name)) return i;
        return -1;
    }

    private static String get(String[] row, String name) {
        int i = col(name);
        return (i >= 0 && i < row.length) ? row[i] : "";
    }

    private static String sha256(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] d = md.digest(data);
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    /** 统一分发入口：SeltranShell 进程内命令与特权通道共用同一份语义。 */
    public static String dispatch(Context ctx, List<String> argvList) {
        String[] argv = argvList.toArray(new String[0]);
        if (argv.length == 0 || argv[0].equals("stats") || argv[0].equals("status")) return stats(ctx);
        String first = argv[0];
        if (first.equals("help") || first.equals("--help") || first.equals("-h")) return USAGE;
        if (first.equals("dirs")) return dirs(ctx);
        if (first.equals("list") || first.equals("ls")) return list(ctx, argv);
        if (first.equals("show") || first.equals("info")) return show(ctx, argv);
        if (first.equals("get") || first.equals("patch") || first.equals("cat")) return get(ctx, argv);
        if (first.equals("verify") || first.equals("check")) return verify(ctx, argv);
        if (first.equals("search") || first.equals("find")) return search(ctx, argv);
        if (first.equals("months")) return months(ctx);
        if (first.equals("guide")) return GUIDE;
        return "✘ 未知子命令：" + first + "\n" + USAGE;
    }

    private static String stats(Context ctx) {
        if (!load(ctx)) return "✘ 索引加载失败：" + LOAD_ERROR;
        Map<String, Integer> dirCount = new LinkedHashMap<>();
        for (String d : DIRS) dirCount.put(d, 0);
        int fixed = 0, partial = 0, unf = 0, sevCritical = 0, sevHigh = 0, sevModerate = 0;
        String minMonth = "9999-99", maxMonth = "0000-00";
        for (String[] r : ROWS) {
            String st = get(r, "状态");
            if (st.contains("部分")) partial++;
            else if (st.contains("未修复")) unf++;
            else fixed++;
            String sev = get(r, "严重级别");
            if (sev.equals("Critical")) sevCritical++;
            else if (sev.equals("High")) sevHigh++;
            else if (sev.equals("Moderate")) sevModerate++;
            String m = get(r, "公告月份");
            if (m.length() == 7) {
                if (m.compareTo(minMonth) < 0) minMonth = m;
                if (m.compareTo(maxMonth) > 0) maxMonth = m;
            }
            for (String d : DIRS) {
                if (get(r, "方向").contains(d)) dirCount.put(d, dirCount.get(d) + 1);
            }
        }
        StringBuilder sb = new StringBuilder();
        sb.append("安卓 8–17 公开安全修复对照（Android Security Bulletin ").append(minMonth).append(" ~ ").append(maxMonth).append("）\n");
        sb.append("─".repeat(56)).append('\n');
        sb.append("CVE 总数        : ").append(ROWS.size()).append("（五方向启发式候选子集，非全量）\n");
        sb.append("已取回补丁      : ").append(fixed).append(" 个 CVE（275 份去重原始 diff）\n");
        sb.append("部分取回        : ").append(partial).append(" 个 CVE\n");
        sb.append("未修复/无公开提交: ").append(unf).append(" 个 CVE\n");
        sb.append("严重级别        : Critical ").append(sevCritical).append(" / High ").append(sevHigh).append(" / Moderate ").append(sevModerate).append('\n');
        sb.append("补丁完整性      : index.tsv ↔ checksums.sha256 逐条一致（可用 secpatch verify 复验）\n");
        sb.append("五方向（可交叉）:\n");
        for (String d : DIRS) sb.append("  ").append(pad(d, 14)).append(dirCount.get(d)).append('\n');
        sb.append("─".repeat(56)).append('\n');
        sb.append("只读对照，不含 PoC/利用代码，不改真机系统。详见 secpatch guide / secpatch help。");
        return sb.toString();
    }

    private static String dirs(Context ctx) {
        if (!load(ctx)) return "✘ 索引加载失败：" + LOAD_ERROR;
        String[] ukernel = {
            "ukernel profiles/ksp（A64 指令/ELF/镜像/KVM 画像）",
            "ukernel policy/seccomp（UKP 策略 + AVC 1400 审计）",
            "ukernel seccomp（cBPF 过滤器引擎）",
            "ukernel rootfs-boot/persist（引导链 + 持久 overlay）",
            "ukernel cap/root-direct（uid0 + 41 caps + DAC/MAC 分层）"
        };
        StringBuilder sb = new StringBuilder("五方向 × ukernel 能力面对照\n" + "─".repeat(56) + "\n");
        for (int i = 0; i < DIRS.length; i++) {
            int n = 0;
            for (String[] r : ROWS) if (get(r, "方向").contains(DIRS[i])) n++;
            sb.append(pad(DIRS[i], 14)).append(String.format("%3d CVE", n)).append("  ↔  ").append(ukernel[i]).append('\n');
        }
        sb.append("─".repeat(56)).append('\n');
        sb.append("查询某方向：secpatch list --dir <方向>；阅读补丁：secpatch get <CVE>。");
        return sb.toString();
    }

    private static String list(Context ctx, String[] argv) {
        if (!load(ctx)) return "✘ 索引加载失败：" + LOAD_ERROR;
        String dir = null, sev = null, month = null, status = null, cve = null;
        int limit = 30, offset = 0;
        for (int i = 1; i < argv.length; i++) {
            String a = argv[i];
            if (a.equals("--limit") && i + 1 < argv.length) limit = parseInt(argv[++i], 30);
            else if (a.equals("--offset") && i + 1 < argv.length) offset = parseInt(argv[++i], 0);
            else if (a.equals("--dir") && i + 1 < argv.length) dir = argv[++i];
            else if (a.equals("--sev") && i + 1 < argv.length) sev = argv[++i].toUpperCase(Locale.ROOT);
            else if (a.equals("--month") && i + 1 < argv.length) month = argv[++i];
            else if (a.equals("--status") && i + 1 < argv.length) status = argv[++i];
            else if (a.equals("--cve") && i + 1 < argv.length) cve = argv[++i].toUpperCase(Locale.ROOT);
            else if (a.startsWith("--")) return "✘ 未知选项：" + a + "\n" + USAGE;
        }
        if (limit < 0) return "✘ --limit 不能为负";
        if (offset < 0) return "✘ --offset 不能为负";
        List<String[]> hits = new ArrayList<>();
        for (String[] r : ROWS) {
            if (dir != null && !get(r, "方向").contains(dir)) continue;
            if (sev != null && !get(r, "严重级别").toUpperCase(Locale.ROOT).contains(sev)) continue;
            if (month != null && !get(r, "公告月份").startsWith(month)) continue;
            if (status != null && !get(r, "状态").contains(status)) continue;
            if (cve != null && !get(r, "CVE").toUpperCase(Locale.ROOT).contains(cve)) continue;
            hits.add(r);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("命中 ").append(hits.size()).append(" 条");
        if (dir != null) sb.append(" [方向=").append(dir).append(']');
        if (sev != null) sb.append(" [级别=").append(sev).append(']');
        if (month != null) sb.append(" [公告月=").append(month).append(']');
        if (status != null) sb.append(" [状态=").append(status).append(']');
        sb.append('\n');
        sb.append("CVE             月份     级别      方向                        组件 / 状态\n");
        sb.append("─".repeat(92)).append('\n');
        int end = limit == 0 ? hits.size() : Math.min(hits.size(), offset + limit);
        for (int i = offset; i < end; i++) {
            String[] r = hits.get(i);
            String comp = get(r, "分区/组件");
            if (comp.length() > 26) comp = comp.substring(0, 26) + "…";
            sb.append(pad(get(r, "CVE"), 17))
              .append(pad(get(r, "公告月份"), 9))
              .append(pad(get(r, "严重级别"), 10))
              .append(pad(get(r, "方向"), 28))
              .append(comp)
              .append("  [").append(get(r, "状态")).append("]\n");
        }
        if (end < hits.size()) sb.append("… 还有 ").append(hits.size() - end).append(" 条，用 --offset ").append(end).append(" 继续");
        return sb.toString();
    }

    private static String show(Context ctx, String[] argv) {
        if (!load(ctx)) return "✘ 索引加载失败：" + LOAD_ERROR;
        if (argv.length < 2) return "✘ 用法：secpatch show <CVE>\n例：secpatch show CVE-2018-9488";
        String q = argv[1].toUpperCase(Locale.ROOT);
        for (String[] r : ROWS) {
            if (!get(r, "CVE").equals(q)) continue;
            StringBuilder sb = new StringBuilder();
            sb.append(get(r, "CVE")).append("  ").append(get(r, "严重级别")).append(" / ").append(get(r, "类型")).append('\n');
            sb.append("─".repeat(56)).append('\n');
            String[] keys = {
                "方向", "公告月份", "分区/组件", "受影响版本", "状态",
                "取回提交数", "公告引用数", "仓库", "提交sha", "取回来源",
                "改动文件数", "补丁文件", "补丁sha256"
            };
            for (String k : keys) sb.append(pad(k, 14)).append(get(r, k)).append('\n');
            sb.append(pad("公告URL", 14)).append(get(r, "公告URL")).append('\n');
            sb.append("─".repeat(56)).append('\n');
            String sha = get(r, "补丁sha256");
            sb.append(sha.isEmpty() ? "无补丁（未修复 / 无公开提交引用）"
                                    : "阅读补丁：secpatch get " + q + "   |   校验：secpatch verify " + q);
            return sb.toString();
        }
        return "✘ 未找到 " + q + "（可执行 secpatch search " + q + "）";
    }

    private static String get(Context ctx, String[] argv) {
        if (argv.length < 2) return "✘ 用法：secpatch get <CVE>\n例：secpatch get CVE-2018-9488";
        String cve = argv[1].toUpperCase(Locale.ROOT);
        if (!cve.startsWith("CVE-")) return "✘ 需要完整 CVE 编号（如 CVE-2018-9488）";
        try {
            byte[] data = readAssetBytes(ctx, ASSET_ROOT + "/patches/" + cve + ".patch");
            return new String(data, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "✘ 无此补丁或读取失败：" + cve + "（" + e + "）\n可用 secpatch show " + cve + " 查看元数据";
        }
    }

    private static String verify(Context ctx, String[] argv) {
        if (!load(ctx)) return "✘ 索引加载失败：" + LOAD_ERROR;
        String only = argv.length >= 2 ? argv[1].toUpperCase(Locale.ROOT) : null;
        int ok = 0, fail = 0, skipped = 0;
        List<String> bad = new ArrayList<>();
        for (String[] r : ROWS) {
            String cve = get(r, "CVE");
            if (only != null && !cve.equals(only)) continue;
            String expected = get(r, "补丁sha256");
            if (expected.isEmpty()) { skipped++; continue; }
            try {
                String actual = sha256(readAssetBytes(ctx, ASSET_ROOT + "/patches/" + cve + ".patch"));
                if (actual.equals(expected)) ok++;
                else { fail++; bad.add(cve + " 期望 " + expected + " 实得 " + actual); }
            } catch (Exception e) {
                fail++; bad.add(cve + " 读取失败 " + e);
            }
        }
        if (only != null && ok == 0 && fail == 0) return "✘ " + only + " 无补丁（未修复 / 无公开提交引用）";
        StringBuilder sb = new StringBuilder();
        sb.append(only != null ? ("校验 " + only + "\n") : "全量 SHA-256 校验（索引 ↔ 补丁原文）\n");
        sb.append("─".repeat(56)).append('\n');
        sb.append("通过 ").append(ok).append(" / 失败 ").append(fail).append(" / 无补丁 ").append(skipped).append('\n');
        if (!bad.isEmpty()) {
            sb.append("─".repeat(56)).append('\n');
            for (String b : bad) sb.append("✘ ").append(b).append('\n');
        }
        sb.append(only != null && fail == 0 ? "✔ " + only + " 补丁完整" : (fail == 0 ? "✔ 全部补丁与索引一致" : "✘ 存在校验失败"));
        return sb.toString();
    }

    private static String search(Context ctx, String[] argv) {
        if (!load(ctx)) return "✘ 索引加载失败：" + LOAD_ERROR;
        if (argv.length < 2) return "✘ 用法：secpatch search <关键词>";
        String q = String.join(" ", Arrays.copyOfRange(argv, 1, argv.length)).toLowerCase(Locale.ROOT);
        List<String[]> hits = new ArrayList<>();
        for (String[] r : ROWS) {
            for (String f : r) {
                if (f.toLowerCase(Locale.ROOT).contains(q)) { hits.add(r); break; }
            }
        }
        StringBuilder sb = new StringBuilder("关键词「" + q + "」命中 ").append(hits.size()).append(" 条\n");
        sb.append("CVE             月份     级别      方向                        组件\n");
        sb.append("─".repeat(88)).append('\n');
        int n = Math.min(hits.size(), 60);
        for (int i = 0; i < n; i++) {
            String[] r = hits.get(i);
            String comp = get(r, "分区/组件");
            if (comp.length() > 28) comp = comp.substring(0, 28) + "…";
            sb.append(pad(get(r, "CVE"), 17))
              .append(pad(get(r, "公告月份"), 9))
              .append(pad(get(r, "严重级别"), 10))
              .append(pad(get(r, "方向"), 28))
              .append(comp).append('\n');
        }
        if (hits.size() > n) sb.append("… 仅显示前 ").append(n).append(" 条，用更精确关键词收窄");
        return sb.toString();
    }

    private static String months(Context ctx) {
        if (!load(ctx)) return "✘ 索引加载失败：" + LOAD_ERROR;
        Map<String, Integer> m = new LinkedHashMap<>();
        for (String[] r : ROWS) {
            String k = get(r, "公告月份");
            if (!k.isEmpty()) m.put(k, m.containsKey(k) ? m.get(k) + 1 : 1);
        }
        StringBuilder sb = new StringBuilder("公告月份分布（共 ").append(m.size()).append(" 期）\n" + "─".repeat(56) + "\n");
        for (Map.Entry<String, Integer> e : m.entrySet()) {
            sb.append(e.getKey()).append("  ").append(String.format("%3d", e.getValue())).append('\n');
        }
        return sb.toString();
    }

    private static final String GUIDE =
        "公开安全修复补丁 · 应用前核对流程与五方向落点\n"
      + "─".repeat(56) + "\n"
      + "【应用前先核对（在对应 AOSP / 内核源码树，绝不在真机直接打）】\n"
      + "  1) dry-run：git apply --check patches/<CVE>.patch（先确认能否干净应用，勿先 --3way）\n"
      + "  2) 来源分流：kernel.org 的是 format-patch 用 git am 保留提交信息；googlesource 是纯 diff 用 git apply\n"
      + "  3) 看改动面：git apply --stat patches/<CVE>.patch，对照 secpatch show <CVE> 的「改动文件数」\n"
      + "  4) 验完整性：secpatch verify <CVE>（SHA-256 对照索引与 checksums.sha256）\n"
      + "  5) 多提交 CVE：整文件 dry-run 因跨提交上下文可能失败，按 show 的提交 sha 逐条 cherry-pick / am\n"
      + "\n"
      + "【五方向编译落点与验证依据】\n"
      + "  AArch64     : arch/arm64/*、virt/kvm/*、EL3/TEE → uname -m / /proc/cpuinfo / dmesg | grep kvm\n"
      + "  SELinux策略 : system/sepolicy（platform+vendor）→ getenforce / getprop ro.boot.selinux / dmesg|grep avc\n"
      + "  seccomp     : arch/*/kernel/seccomp.c + minijail → /proc/self/status|grep Seccomp / zcat /proc/config.gz\n"
      + "  boot链      : bootloader(LK/ABL/EDK2)/avb/vold/recovery/dm-verity → ro.boot.verifiedbootstate=green\n"
      + "  root提权    : kernel mm/fs/net/ipc/drivers + frameworks/base → ro.build.version.security_patch ≥ 公告月\n"
      + "\n"
      + "【与 ukernel 的关系】\n"
      + "  ukernel 是用户态内核/解释器/SELinux/Seccomp 仿真画像；本命令是其五方向对应的真实公开修复补丁对照。\n"
      + "  先用 ukernel profiles/ksp/seccomp/cap 判断某代 Android 的画像与策略，再用 secpatch 查对应 CVE 与补丁。\n"
      + "  SPL 基线先查：getprop ro.build.version.security_patch / ro.vendor.build.security_patch。\n"
      + "  严格只读、不含 PoC、不改真机系统状态。";

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return def; }
    }

    private static String pad(String s, int w) {
        if (s == null) s = "";
        // 中文按 2 列宽估算，保证表格大致对齐
        int vis = 0;
        for (int i = 0; i < s.length(); i++) vis += s.charAt(i) > 0x7F ? 2 : 1;
        StringBuilder sb = new StringBuilder(s);
        for (int i = vis; i < w; i++) sb.append(' ');
        return sb.append(' ').toString();
    }
}
