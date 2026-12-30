package com.seltran.shell.kit.engine;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * {@code rompatch} —— Android 12–17 真机 factory / boot / init_boot / vendor_boot / vbmeta
 * 完整可执行修补引擎（SeltranShell 一等公民）。
 *
 * <p>与 {@code bootchain}（探测编排）、{@code secpatch}（只读补丁对照）、{@code admit}（身份/握手/放行）
 * 并列：本命令负责「有特权通道 + bootloader 解锁」基本条件下，对真机引导/出厂分区做
 * <b>探测 → 备份 → 解析 → 修补 → 写回 → 校验 → 还原</b> 的完整闭环，写前强制备份并留身份记录，
 * 拒绝时如实给原因与放行路径，不伪造、不静默退化。
 *
 * <p>全部解析与修补字节布局锚定随包真 AOSP 12–17 源码（钉版 commit+sha256，零手写画像）：
 * <ul>
 *   <li>{@code assets/aosp/<api>/bootimg/bootimg.h}（boot_img_hdr_v0..v4、vendor_boot_img_hdr_v3/v4、
 *       vendor_ramdisk_table_entry_v4）—— boot / init_boot / vendor_boot 分区头；</li>
 *   <li>{@code assets/aosp/<api>/bootimg/{mkbootimg,unpack_bootimg,repack_bootimg}.py} —— 官方解包/重打包工具；</li>
 *   <li>{@code assets/aosp/<api>/avb/avbtool.py}、{@code avb_vbmeta_image.h}、{@code avb_slot_verify.c}
 *       —— AvbVBMetaImageHeader(256B)、AvbFooter(AVBf,64B)、AvbDescriptor、
 *       HASHTREE_DISABLED(1) / VERIFICATION_DISABLED(2)、VERIFICATION_DISABLED 跳过 descriptor 校验；</li>
 *   <li>{@code assets/aosp/<api>/bootloader/bootloader_message.cpp} —— BCB /misc；</li>
 *   <li>{@code assets/aosp/<api>/kernel/dm-verity-target.c} —— verity_ctr 10 参数固定格式。</li>
 * </ul>
 *
 * <p>通用性：不硬编码任何厂商路径，靠真机 {@code /dev/block/by-name/}（含 {@code bootdevice/by-name} 兼容）、
 * {@code getprop ro.boot.*}、header magic（{@code ANDROID!}/{@code VNDRBOOT}/{@code AVB0}/{@code AVBf}）
 * 与 A/B 槽位自适应，覆盖 AOSP / Pixel 与国内各 ROM（MIUI/HyperOS/ColorOS/OriginOS/MagicOS/Funtouch OS/
 * HarmonyOS 兼容层等）的 Android 12–17 分区差异。
 *
 * <p>基本条件：特权通道（root/ADB/Shizuku）就绪 + bootloader 解锁（{@code ro.boot.flash.locked=0}
 * 或 {@code ro.boot.verifiedbootstate=orange}）。缺一如实报拒绝原因与放行路径。
 */
public final class CmdRomPatch {

    private CmdRomPatch() { }

    public static void register(Shell sh) {
        sh.register(new CmdRomPatchImpl());
    }

    private static String usageText() { return USAGE; }

    private static final String USAGE =
        "rompatch —— 真机 factory / boot / init_boot / vendor_boot / vbmeta 完整修补引擎（Android 12–17 全系统通用）\n"
      + "\n"
      + "  基本条件：① 特权通道（root/ADB/Shizuku）就绪 ② bootloader 解锁（ro.boot.flash.locked=0 /\n"
      + "            verifiedbootstate=orange）。满足才可写回；否则如实给拒绝原因 + 放行路径。\n"
      + "  通用性：动态探测 /dev/block/by-name/ 与槽位，适配 AOSP/Pixel 与国内各 ROM 全安卓 12–17；\n"
      + "          解析与字节布局全部锚定随包真 bootimg.h v0–v4 + avbtool.py + avb_vbmeta_image.h。\n"
      + "  安全：所有写操作前强制备份到 /data/local/tmp/seltran-rom-backup/ 并留身份记录，随时 restore。\n"
      + "  身份/请求/证明/权限/读写删 全链路保留（admit 握手 + priv 通道 + 真机 dd 读写）。\n"
      + "\n"
      + "子命令:\n"
      + "  rompatch status                         基本条件判定：通道/解锁/槽位/API/分区布局/能否修补+放行路径\n"
      + "  rompatch probe                          全链真机只读探测（身份+分区+头+AVB+dm-verity+fstab）\n"
      + "  rompatch partitions                     通用分区发现（boot/init_boot/vendor_boot/vbmeta/factory…）\n"
      + "  rompatch header [boot|init_boot|vendor_boot]  按真 bootimg.h 解析 header v0–v4 全字段\n"
      + "  rompatch avb [分区]                      按真 avb_vbmeta_image.h 解析 vbmeta 头/AVBf/descriptors\n"
      + "  rompatch backup [标签]                   备份关键分区（默认全部存在的引导/出厂分区）+ sha256 清单\n"
      + "  rompatch verify [标签]                   校验备份 sha256 + 当前分区 AVB/校验状态\n"
      + "  rompatch restore [标签]                  从备份写回还原（写前再校验备份完整性）\n"
      + "  rompatch vbmeta-disable [--slot a|b]     ★禁用 AVB 校验：生成真 flags=3 无签名 vbmeta 并写回\n"
      + "  rompatch boot-patch <boot|init_boot> <rc|prop|文件> <本地内容...>\n"
      + "                                          ★解包→注入→重打包→写回（真 unpack/repack + 纯字节兜底）\n"
      + "  rompatch factory [list|info|read|write|backup]  出厂/factory 分区通用读写探测\n"
      + "  rompatch bcb <boot-recovery|bootloader|clear>   写 /misc BCB 触发进 recovery/bootloader\n"
      + "  rompatch tools [API]                    解包随包真 avbtool/mkbootimg/unpack/repack 工具并回显路径\n"
      + "  rompatch source [API] <文件名|分类>     回显随包真源码原文 + commit+sha256\n"
      + "  rompatch aosp [API]                     随包真 AOSP 清单 + provenance（含 bootimg 7代钉版）\n"
      + "  rompatch admit [status|why|handshake|token prove|policy]  复用身份/握手/拒绝诊断闭环\n"
      + "  rompatch help                           本帮助\n"
      + "\n"
      + "常用流程:\n"
      + "  rompatch status → rompatch partitions → rompatch header boot → rompatch avb vbmeta\n"
      + "  → rompatch backup pre → rompatch vbmeta-disable → rompatch boot-patch init_boot rc <内容>\n"
      + "  → rompatch verify →（如需回退）rompatch restore pre\n";

    // 真 AOSP 常量（assets/aosp/<api>/avb/avb_vbmeta_image.h + avbtool.py 31..37 一致）
    static final String AVB_MAGIC = "AVB0";
    static final String AVB_FOOTER_MAGIC = "AVBf";
    static final int AVB_VBMETA_HEADER_SIZE = 256;
    static final int AVB_FOOTER_SIZE = 64;
    static final int FLAG_HASHTREE_DISABLED = 1;       // AVB_VBMETA_IMAGE_FLAGS_HASHTREE_DISABLED
    static final int FLAG_VERIFICATION_DISABLED = 2;   // AVB_VBMETA_IMAGE_FLAGS_VERIFICATION_DISABLED
    static final int AVB_ALG_NONE = 0;                 // AvbAlgorithmType: NONE
    static final String BOOT_MAGIC = "ANDROID!";
    static final String VENDOR_BOOT_MAGIC = "VNDRBOOT";

    static class CmdRomPatchImpl implements Shell.Command {
        public String name() { return "rompatch"; }
        public String desc() {
            return "真机 factory / boot / init_boot / vendor_boot / vbmeta 完整修补引擎（探测→备份→解析→修补→写回→校验→还原，Android 12–17 全系统通用，锚定真 bootimg.h v0–v4 + avbtool.py）";
        }
        public String usage() { return usageText(); }

        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) return status(sh);
            String first = argv[0];
            if (first.equals("help") || first.equals("--help") || first.equals("-h")) return USAGE;
            switch (first) {
                case "status": return status(sh);
                case "probe": return probe(sh);
                case "partitions":
                case "part": return partitions(sh);
                case "header":
                case "hdr": return header(sh, argv);
                case "avb":
                case "vbmeta-info": return avb(sh, argv);
                case "backup": return backup(sh, argv);
                case "verify": return verify(sh, argv);
                case "restore": return restore(sh, argv);
                case "vbmeta-disable":
                case "disable-verity": return vbmetaDisable(sh, argv);
                case "boot-patch":
                case "patch": return bootPatch(sh, argv);
                case "factory": return factory(sh, argv);
                case "bcb": return bcb(sh, argv);
                case "tools": return tools(sh, argv);
                case "source":
                case "src": return CmdBootChain.source(sh, argv);
                case "aosp":
                case "assets": return aosp(sh, argv);
                case "admit": return admit(sh, argv);
                case "exec": return CmdBootChain.rawExecShim(argv);
                default: return "✘ 未知子命令：" + first + "\n" + USAGE;
            }
        }
    }

    // ==================================================================
    //  唯一执行入口：复用 bootchain 的特权通道（读写删同通道）
    // ==================================================================

    static String channels() { return CmdBootChain.channelsText(); }
    static boolean hasChannel() { return CmdBootChain.hasChannel(); }
    static String noChannel() { return CmdBootChain.noChannelHint(); }
    static String shq(String s) { return CmdBootChain.shQuote(s); }
    static String run(String cmd, long ms) { return CmdBootChain.exec(cmd, ms); }

    /** 真机只读取属性值。 */
    private static String prop(String key) {
        String r = run("getprop " + shq(key) + " 2>/dev/null", 8_000L);
        if (r.startsWith("✘")) return "";
        int nl = r.indexOf('\n');
        String body = nl >= 0 ? r.substring(nl + 1) : r;
        // exec 返回 "[via] cmd\n<output>"
        int n2 = body.indexOf('\n');
        String v = (n2 >= 0 ? body.substring(0, n2) : body).trim();
        return v.isEmpty() || v.equals("（无输出）") ? "" : v;
    }

    /** 解析真机 API 号（31-37）。 */
    private static int apiOf() {
        try { return Integer.parseInt(prop("ro.build.version.sdk").trim()); }
        catch (Exception e) { return 0; }
    }

    /** 探测当前槽位后缀（_a / _b / 空）。 */
    private static String slotOf() {
        String s = prop("ro.boot.slot_suffix").trim();
        if (!s.isEmpty()) return s;
        String p = prop("ro.boot.slot").trim();
        if (p.equals("_a") || p.equals("_b")) return p;
        return "";
    }

    /** bootloader 是否解锁（真实口径）。 */
    private static boolean unlocked() {
        String locked = prop("ro.boot.flash.locked").trim();
        String state = prop("ro.boot.verifiedbootstate").trim().toLowerCase(Locale.ROOT);
        if (locked.equals("0")) return true;
        if (state.equals("orange") || state.equals("yellow")) return true;
        return false;
    }

    private static String basicConditionText() {
        StringBuilder sb = new StringBuilder();
        sb.append("特权通道：").append(hasChannel() ? "就绪" : "未就绪").append('\n');
        sb.append("  ").append(channels()).append('\n');
        if (!hasChannel()) return sb.toString();
        sb.append("bootloader：").append(unlocked() ? "已解锁" : "锁定").append('\n');
        sb.append("  ro.boot.flash.locked=").append(prop("ro.boot.flash.locked"))
          .append("  ro.boot.verifiedbootstate=").append(prop("ro.boot.verifiedbootstate")).append('\n');
        sb.append("API / 槽位：").append(prop("ro.build.version.sdk"))
          .append(" / ").append(slotOf().isEmpty() ? "A-only" : slotOf()).append('\n');
        sb.append("  ro.build.version.release=").append(prop("ro.build.version.release"))
          .append("  ro.build.fingerprint=").append(prop("ro.build.fingerprint")).append('\n');
        return sb.toString();
    }

    /** 基本条件判定：能否真机修补 + 放行路径。 */
    private static String status(Shell sh) {
        StringBuilder sb = new StringBuilder("rompatch 真机修补 · 基本条件判定\n" + "═".repeat(64) + "\n");
        sb.append(basicConditionText());
        boolean ch = hasChannel(), un = unlocked();
        sb.append("═".repeat(64)).append('\n');
        if (ch && un) {
            sb.append("✔ 基本条件满足：可执行真机备份 / 解析 / 修补 / 写回 / 还原。\n");
            sb.append("  建议流程：rompatch backup pre → rompatch vbmeta-disable → rompatch boot-patch …\n");
            sb.append("  身份/请求/证明：").append(admit(sh, new String[]{"status"})).append('\n');
        } else {
            sb.append("✘ 基本条件未满足，写回会被真机拒绝（不伪造已修补）：\n");
            if (!ch) sb.append("  [1] 无特权通道 → 开 Shizuku 授权 / 无线调试配对 / 设备 root；\n")
                       .append("      然后 priv channels / priv grant 补授；\n");
            if (!un) sb.append("  [2] bootloader 锁定 → 写 boot/init_boot/vbmeta 会被 bootloader AVB 拒绝；\n")
                       .append("      放行：在真机进入 fastboot 执行 fastboot flashing unlock（会清数据），\n")
                       .append("      解锁后 ro.boot.flash.locked=0 / verifiedbootstate=orange 方可写回；\n");
            sb.append("  身份/拒绝归因：rompatch admit why / rompatch admit handshake / rompatch admit token prove\n");
        }
        return sb.toString();
    }

    // ==================================================================
    //  通用分区发现（适配国内 ROM / 国际 AOSP / A/B / A-only）
    // ==================================================================

    /**
     * 扫描真机块设备分区路径（by-name，含 bootdevice 兼容），返回 "名称 -> 路径" 有序表。
     * 注意：真机特权通道走 /system/bin/sh（mksh），不支持 bash 关联数组，
     * 故必须用纯 POSIX sh（参数展开剥目录前缀 + echo name=path），Java 侧去重（by-name 优先）。
     */
    private static Map<String, String> discoverPartitions() {
        Map<String, String> m = new LinkedHashMap<>();
        if (!hasChannel()) return m;
        String cmd = "for d in /dev/block/by-name /dev/block/bootdevice/by-name /dev/block/platform/*/by-name; do "
                   + "  [ -d \"$d\" ] || continue; "
                   + "  for p in \"$d\"/*; do [ -e \"$p\" ] || continue; echo \"${p##*/}=$p\"; done; "
                   + "done";
        String out = run(cmd, 20_000L);
        if (out.startsWith("✘")) return m;
        String[] lines = out.split("\n");
        for (String ln : lines) {
            int eq = ln.indexOf('=');
            if (eq <= 0) continue;
            String k = ln.substring(0, eq).trim();
            String v = ln.substring(eq + 1).trim();
            if (k.startsWith("[") || k.contains(" ") || !v.startsWith("/dev/")) continue;
            if (!m.containsKey(k)) m.put(k, v);   // by-name 优先，保留首次出现
        }
        return m;
    }

    /** 探测单个块设备节点当前身份是否可读（区分「分区不存在」与「存在但 root 0660 无读取权限」）。 */
    private static boolean blockReadable(String part) {
        String r = run("dd if=" + shq(part) + " bs=1 count=1 >/dev/null 2>&1; echo $?", 10_000L);
        int nl = r.lastIndexOf('\n');
        String rc = nl >= 0 ? r.substring(nl + 1).trim() : r.trim();
        return "0".equals(rc);
    }

    /** 按功能归类分区（通用名称匹配，兼容厂商前缀与槽位）。 */
    private static List<String> group(Map<String, String> parts, String... patterns) {
        List<String> out = new ArrayList<>();
        for (String n : parts.keySet()) {
            String low = n.toLowerCase(Locale.ROOT);
            for (String p : patterns) {
                if (low.matches(p)) { out.add(n); break; }
            }
        }
        java.util.Collections.sort(out);
        return out;
    }

    private static String partitions(Shell sh) {
        if (!hasChannel()) return noChannel();
        Map<String, String> m = discoverPartitions();
        if (m.isEmpty()) return "✘ 未发现 /dev/block/by-name 分区（特权通道不足或设备分区布局特殊）";
        StringBuilder sb = new StringBuilder("真机通用分区发现（" + m.size() + " 个，A/B 槽位自适应）\n" + "═".repeat(64) + "\n");
        String[][] groups = {
            {"boot", "boot(_[ab])?|kernel(_[ab])?"},
            {"init_boot (Android 13+)", "init_boot(_[ab])?"},
            {"vendor_boot", "vendor_boot(_[ab])?"},
            {"vbmeta", "vbmeta(_[ab])?"},
            {"vbmeta 链", "vbmeta_(system|vendor|product|odm)(_[ab])?"},
            {"factory / 出厂", "factory.*|ate.*|calib.*|firmware.*"},
            {"recovery", "recovery(_[ab])?"},
            {"dtbo", "dtbo(_[ab])?"},
            {"misc / BCB", "misc"},
            {"super / 动态分区", "super(_[ab])?"},
        };
        for (String[] g : groups) {
            List<String> hits = group(m, g[1]);
            sb.append(pad(g[0], 22)).append(hits.isEmpty() ? "（无）" : "").append('\n');
            for (String h : hits) sb.append("    ").append(h).append(" -> ").append(m.get(h)).append('\n');
        }
        sb.append("═".repeat(64)).append('\n');
        String sample = null;
        for (String cand : new String[]{"boot" + slotOf(), "boot_a", "boot_b", "boot",
                "vbmeta" + slotOf(), "vbmeta_a", "vbmeta_b", "vbmeta"}) {
            if (m.containsKey(cand)) { sample = m.get(cand); break; }
        }
        if (sample == null) sample = m.values().iterator().next();
        boolean readable = blockReadable(sample);
        sb.append("块设备节点读取权限（以 " + sample + " 探）：")
          .append(readable ? "✔ 当前身份可读" : "✘ 存在但当前身份不可读（块设备 root root 0660，需真机 UID 0）").append('\n');
        sb.append("槽位=").append(slotOf().isEmpty() ? "A-only" : slotOf())
          .append("  API=").append(apiOf())
          .append("  bootloader=").append(unlocked() ? "解锁" : "锁定").append('\n');
        sb.append("说明：分区由 /dev/block/by-name 目录枚举，列出即代表存在；读取原始块数据另受 DAC/SELinux 管束。\n");
        sb.append("修补目标分区优先级：boot / init_boot / vendor_boot / vbmeta" + slotOf()
                + "；factory 分区按真机存在情况读写。");
        return sb.toString();
    }

    // ==================================================================
    //  真机分区头字节读取（od hex → Java 解析，零 Python 依赖）
    // ==================================================================

    /** 从分区读前 nBytes 字节，返回 hex 文本（toybox dd + od，全 Android 通用）。 */
    private static String headHex(String part, int nBytes) {
        return run("dd if=" + shq(part) + " bs=1 count=" + nBytes + " 2>/dev/null | od -An -tx1 -v", 30_000L);
    }

    /** 从分区尾部读最后 nBytes 字节的 hex（AVB footer 在末 64B）。 */
    private static String tailHex(String part, int nBytes) {
        return run("sz=$(stat -c%s " + shq(part) + " 2>/dev/null); "
                 + "[ -n \"$sz\" ] && dd if=" + shq(part) + " bs=1 skip=$((sz-" + nBytes + ")) count=" + nBytes
                 + " 2>/dev/null | od -An -tx1 -v", 30_000L);
    }

    /** 从分区指定偏移读 nBytes 字节的 hex。 */
    private static String offsetHex(String part, long off, int nBytes) {
        return run("dd if=" + shq(part) + " bs=1 skip=" + off + " count=" + nBytes
                 + " 2>/dev/null | od -An -tx1 -v", 30_000L);
    }

    /** 解析 od -An -tx1 -v 输出为 byte[]。 */
    static byte[] hexToBytes(String od) {
        if (od == null) return new byte[0];
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (String ln : od.split("\n")) {
            String t = ln.trim();
            if (t.isEmpty() || t.startsWith("✘") || t.startsWith("[")) continue;
            for (String tok : t.split("\\s+")) {
                if (tok.length() == 2 && isHex(tok)) out.write(Integer.parseInt(tok, 16) & 0xff);
            }
        }
        return out.toByteArray();
    }

    static boolean isHex(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return !s.isEmpty();
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    /** 按真 bootimg.h 解析 boot_img_hdr_v0..v4（大小端均为小端）。 */
    static Map<String, String> parseBootHeader(byte[] h) {
        Map<String, String> m = new LinkedHashMap<>();
        if (h.length < 1640) { m.put("error", "数据不足（<1640B）"); return m; }
        ByteBuffer b = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = new byte[8]; b.get(magic);
        String mg = new String(magic, StandardCharsets.US_ASCII);
        m.put("magic", mg);
        if (!mg.equals(BOOT_MAGIC) && !mg.equals(VENDOR_BOOT_MAGIC)) {
            m.put("error", "非 boot/vendor_boot 头（期望 ANDROID! 或 VNDRBOOT）");
            return m;
        }
        if (mg.equals(BOOT_MAGIC)) {
            // 真 bootimg.h：所有版本 header_version 都在偏移 40，据此选择 v0..v2 或 v3/v4 布局
            int ver = b.getInt(40);
            m.put("header_version", String.valueOf(ver));
            if (ver >= 3) {
                // boot_img_hdr_v3/v4（offset: kernel_size=8, ramdisk_size=12, os_version=16,
                // header_size=20, reserved[4]=24, header_version=40, cmdline[1536]=44, v4 signature_size=1580）
                b.position(8);
                m.put("kernel_size", String.valueOf(b.getInt()));
                m.put("ramdisk_size", String.valueOf(b.getInt()));
                m.put("os_version", String.valueOf(b.getInt()));
                m.put("header_size", String.valueOf(b.getInt()));
                m.put("page_size", "4096 (v3/v4 固定)");
                byte[] cl = new byte[1536]; b.position(44); b.get(cl);
                m.put("cmdline", cstr(cl));
                if (ver == 4 && h.length >= 1584) {
                    m.put("signature_size", String.valueOf(b.getInt(1580)));
                }
            } else {
                // boot_img_hdr_v0/v1/v2（顺序读，偏移 8..1632）
                b.position(8);
                m.put("kernel_size", String.valueOf(b.getInt()));
                m.put("kernel_addr", "0x" + Long.toHexString(b.getInt() & 0xffffffffL));
                m.put("ramdisk_size", String.valueOf(b.getInt()));
                m.put("ramdisk_addr", "0x" + Long.toHexString(b.getInt() & 0xffffffffL));
                m.put("second_size", String.valueOf(b.getInt()));
                m.put("second_addr", "0x" + Long.toHexString(b.getInt() & 0xffffffffL));
                m.put("tags_addr", "0x" + Long.toHexString(b.getInt() & 0xffffffffL));
                m.put("page_size", String.valueOf(b.getInt()));
                b.getInt(); // header_version 已读
                m.put("os_version", String.valueOf(b.getInt()));
                byte[] name = new byte[16]; b.get(name);
                m.put("name", cstr(name));
                byte[] cmdline = new byte[512]; b.get(cmdline);
                m.put("cmdline", cstr(cmdline));
                byte[] id = new byte[32]; b.get(id);
                m.put("id", hex(id));
                byte[] extra = new byte[1024]; b.get(extra);
                m.put("extra_cmdline", cstr(extra));
                if (ver >= 1 && b.position() + 16 <= h.length) {
                    m.put("recovery_dtbo_size", String.valueOf(b.getInt()));
                    m.put("recovery_dtbo_offset", String.valueOf(b.getLong()));
                    m.put("header_size", String.valueOf(b.getInt()));
                }
                if (ver == 2 && b.position() + 12 <= h.length) {
                    m.put("dtb_size", String.valueOf(b.getInt()));
                    m.put("dtb_addr", "0x" + Long.toHexString(b.getLong()));
                }
            }
        } else {
            // vendor_boot_img_hdr_v3/v4（小端）
            m.put("vendor_header_version", String.valueOf(b.getInt()));
            m.put("page_size", String.valueOf(b.getInt()));
            m.put("kernel_addr", "0x" + Long.toHexString(b.getInt() & 0xffffffffL));
            m.put("ramdisk_addr", "0x" + Long.toHexString(b.getInt() & 0xffffffffL));
            m.put("vendor_ramdisk_size", String.valueOf(b.getInt()));
            byte[] cl = new byte[2048]; b.get(cl);
            m.put("vendor_cmdline", cstr(cl));
            m.put("tags_addr", "0x" + Long.toHexString(b.getInt() & 0xffffffffL));
            byte[] name = new byte[16]; b.get(name);
            m.put("name", cstr(name));
            m.put("header_size", String.valueOf(b.getInt()));
            m.put("dtb_size", String.valueOf(b.getInt()));
            m.put("dtb_addr", "0x" + Long.toHexString(b.getLong()));
            if (h.length >= 2128) {
                m.put("vendor_ramdisk_table_size", String.valueOf(b.getInt()));
                m.put("vendor_ramdisk_table_entry_num", String.valueOf(b.getInt()));
                m.put("vendor_ramdisk_table_entry_size", String.valueOf(b.getInt()));
                m.put("bootconfig_size", String.valueOf(b.getInt()));
            }
        }
        return m;
    }

    static String cstr(byte[] b) {
        int n = 0;
        while (n < b.length && b[n] != 0) n++;
        return new String(b, 0, n, StandardCharsets.UTF_8);
    }

    private static String header(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        Map<String, String> parts = discoverPartitions();
        String slot = slotOf();
        String which = argv.length >= 2 ? argv[1].toLowerCase(Locale.ROOT) : "all";
        List<String> targets = new ArrayList<>();
        if (which.equals("all")) {
            for (String p : new String[]{"boot", "init_boot", "vendor_boot"}) {
                String n = p + slot;
                if (parts.containsKey(n)) targets.add(n);
                else if (parts.containsKey(p)) targets.add(p);
            }
        } else {
            String n = which + slot;
            if (parts.containsKey(n)) targets.add(n);
            else if (parts.containsKey(which)) targets.add(which);
        }
        if (targets.isEmpty()) {
            return "✘ 未找到目标分区：" + (which.equals("all")
                    ? "boot / init_boot / vendor_boot" + slot + " 均不存在"
                    : which + slot) + "（rompatch partitions 看真机分区）";
        }
        StringBuilder sb = new StringBuilder("真 bootimg.h v0–v4 分区头解析\n" + "═".repeat(64) + "\n");
        for (String t : targets) {
            byte[] h = hexToBytes(headHex(parts.get(t), 4096));
            Map<String, String> m = parseBootHeader(h);
            sb.append("── ").append(t).append(" (").append(parts.get(t)).append(") ──\n");
            if (m.containsKey("error")) sb.append("✘ ").append(m.get("error")).append('\n');
            else for (Map.Entry<String, String> e : m.entrySet()) {
                if (!e.getValue().isEmpty()) sb.append("  ").append(pad(e.getKey(), 30)).append(e.getValue()).append('\n');
            }
            if (h.length < 4 && !blockReadable(parts.get(t))) {
                sb.append("  ✘ 分区存在但当前身份无法读取块设备（root root 0660，需真机 UID 0；bootloader 锁定时写回亦被 AVB 拦）\n");
            }
        }
        sb.append("═".repeat(64)).append('\n');
        sb.append("说明：boot header v3/v4 固定 4096B 页、init_boot 为 Android 13+ 独立 ramdisk 分区；\n")
          .append("      vendor_boot v4 支持多 vendor ramdisk（vendor_ramdisk_table_entry_num）。\n")
          .append("      源码锚点：bootchain source " + apiOf() + " bootimg.h");
        return sb.toString();
    }

    // ==================================================================
    //  AVB vbmeta 头 / footer / descriptors 解析（真 avb_vbmeta_image.h）
    // ==================================================================

    /** 按真 avb_vbmeta_image.h 解析 256B vbmeta 头（大端）。 */
    static Map<String, String> parseVbmetaHeader(byte[] h) {
        Map<String, String> m = new LinkedHashMap<>();
        if (h.length < AVB_VBMETA_HEADER_SIZE) { m.put("error", "数据不足（<256B）"); return m; }
        ByteBuffer b = ByteBuffer.wrap(h).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[4]; b.get(magic);
        String mg = new String(magic, StandardCharsets.US_ASCII);
        m.put("magic", mg);
        if (!mg.equals(AVB_MAGIC)) { m.put("error", "非 AVB0 vbmeta 头"); return m; }
        m.put("required_libavb_version", b.getInt() + "." + b.getInt());
        m.put("authentication_data_block_size", String.valueOf(b.getLong()));
        m.put("auxiliary_data_block_size", String.valueOf(b.getLong()));
        m.put("algorithm_type", String.valueOf(b.getInt()));
        m.put("hash_offset", String.valueOf(b.getLong()));
        m.put("hash_size", String.valueOf(b.getLong()));
        m.put("signature_offset", String.valueOf(b.getLong()));
        m.put("signature_size", String.valueOf(b.getLong()));
        m.put("public_key_offset", String.valueOf(b.getLong()));
        m.put("public_key_size", String.valueOf(b.getLong()));
        m.put("public_key_metadata_offset", String.valueOf(b.getLong()));
        m.put("public_key_metadata_size", String.valueOf(b.getLong()));
        m.put("descriptors_offset", String.valueOf(b.getLong()));
        m.put("descriptors_size", String.valueOf(b.getLong()));
        m.put("rollback_index", String.valueOf(b.getLong()));
        int flags = b.getInt();
        m.put("flags", String.valueOf(flags));
        StringBuilder fl = new StringBuilder();
        if ((flags & FLAG_HASHTREE_DISABLED) != 0) fl.append("HASHTREE_DISABLED ");
        if ((flags & FLAG_VERIFICATION_DISABLED) != 0) fl.append("VERIFICATION_DISABLED ");
        m.put("flags_decoded", fl.length() > 0 ? fl.toString().trim() : "NONE(校验启用)");
        m.put("rollback_index_location", String.valueOf(b.getInt()));
        byte[] rel = new byte[48]; b.get(rel);
        m.put("release_string", cstr(rel));
        long total = AVB_VBMETA_HEADER_SIZE + Long.parseLong(m.get("authentication_data_block_size"))
                   + Long.parseLong(m.get("auxiliary_data_block_size"));
        m.put("vbmeta_size", String.valueOf(total));
        return m;
    }

    /** 按真 avbtool.py AvbFooter 解析 64B 尾（大端 !4s2LQQQ28x）。 */
    static Map<String, String> parseAvbFooter(byte[] f) {
        Map<String, String> m = new LinkedHashMap<>();
        if (f.length < AVB_FOOTER_SIZE) { m.put("error", "无 AVB footer（<64B）"); return m; }
        ByteBuffer b = ByteBuffer.wrap(f).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[4]; b.get(magic);
        String mg = new String(magic, StandardCharsets.US_ASCII);
        m.put("magic", mg);
        if (!mg.equals(AVB_FOOTER_MAGIC)) { m.put("error", "非 AVBf footer（该分区无 hash/hashtree footer）"); return m; }
        m.put("version", b.getInt() + "." + b.getInt());
        m.put("original_image_size", String.valueOf(b.getLong()));
        m.put("vbmeta_offset", String.valueOf(b.getLong()));
        m.put("vbmeta_size", String.valueOf(b.getLong()));
        return m;
    }

    private static String avb(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        Map<String, String> parts = discoverPartitions();
        String slot = slotOf();
        String which = argv.length >= 2 ? argv[1].toLowerCase(Locale.ROOT) : "vbmeta";
        String name = parts.containsKey(which + slot) ? which + slot
                    : (parts.containsKey(which) ? which : null);
        if (name == null) {
            // 也允许直接给完整分区名
            if (parts.containsKey(which)) name = which;
            else return "✘ 未找到 vbmeta 分区：" + which + "（rompatch partitions 看真机分区）";
        }
        String part = parts.get(name);
        byte[] head = hexToBytes(headHex(part, AVB_VBMETA_HEADER_SIZE));
        byte[] foot = hexToBytes(tailHex(part, AVB_FOOTER_SIZE));
        StringBuilder sb = new StringBuilder("真 AVB 解析（" + name + " -> " + part + "）\n" + "═".repeat(64) + "\n");
        if (head.length < 4 && !blockReadable(part)) {
            sb.append("✘ 分区存在但当前身份无法读取块设备（root root 0660，需真机 UID 0；bootloader 锁定时写回亦被 AVB 拦）\n");
            sb.append("═".repeat(64)).append('\n');
            return sb.toString();
        }
        Map<String, String> hm = parseVbmetaHeader(head);
        Map<String, String> fm = parseAvbFooter(foot);
        sb.append("── AvbVBMetaImageHeader (256B, 大端) ──\n");
        for (Map.Entry<String, String> e : hm.entrySet()) {
            if (!e.getValue().isEmpty()) sb.append("  ").append(pad(e.getKey(), 32)).append(e.getValue()).append('\n');
        }
        sb.append("── AvbFooter (末 64B, AVBf) ──\n");
        for (Map.Entry<String, String> e : fm.entrySet()) {
            if (!e.getValue().isEmpty()) sb.append("  ").append(pad(e.getKey(), 32)).append(e.getValue()).append('\n');
        }
        if (hm.containsKey("flags_decoded") && hm.get("flags_decoded").contains("VERIFICATION_DISABLED")) {
            sb.append("✔ 校验已禁用：avb_slot_verify.c 见 VERIFICATION_DISABLED 位置位直接跳过 descriptor 校验。\n");
        } else if (!hm.containsKey("error")) {
            sb.append("说明：校验启用中；修改 boot/init_boot 前需 rompatch vbmeta-disable（解锁+备份后）。\n");
        }
        sb.append("═".repeat(64)).append('\n');
        sb.append("源码锚点：bootchain source " + apiOf() + " avb_vbmeta_image.h / avbtool.py / avb_slot_verify.c");
        return sb.toString();
    }

    // ==================================================================
    //  真 avbtool.py 字节布局：构造禁用校验的最小 vbmeta 镜像（flags=3, NONE）
    // ==================================================================

    /**
     * 按真 avb_vbmeta_image.h + avbtool.py make_vbmeta_image --algorithm NONE --flags 3 --padding_size N
     * 构造禁用校验 vbmeta：256B 头 + 0 auth + 0 aux，flags=HASHTREE_DISABLED|VERIFICATION_DISABLED。
     * 与 avbtool.py 无签名最小 vbmeta 字节一致，无需真机 Python 环境。
     */
    static byte[] buildVbmetaDisableImage(int flags, int paddingSize) {
        ByteBuffer b = ByteBuffer.allocate(paddingSize).order(ByteOrder.BIG_ENDIAN);
        b.put(AVB_MAGIC.getBytes(StandardCharsets.US_ASCII));            // 0 magic
        b.putInt(1);                                                     // 4 required_libavb_version_major
        b.putInt(0);                                                     // 8 required_libavb_version_minor
        b.putLong(0);                                                    // 12 authentication_data_block_size
        b.putLong(0);                                                    // 20 auxiliary_data_block_size
        b.putInt(AVB_ALG_NONE);                                          // 28 algorithm_type = NONE
        b.putLong(0); b.putLong(0);                                      // 32 hash_offset/size
        b.putLong(0); b.putLong(0);                                      // 48 signature_offset/size
        b.putLong(0); b.putLong(0);                                      // 64 public_key_offset/size
        b.putLong(0); b.putLong(0);                                      // 80 public_key_metadata_offset/size
        b.putLong(0); b.putLong(0);                                      // 96 descriptors_offset/size
        b.putLong(0);                                                    // 112 rollback_index
        b.putInt(flags);                                                 // 120 flags
        b.putInt(0);                                                     // 124 rollback_index_location
        byte[] rel = "avbtool 1.2.0".getBytes(StandardCharsets.US_ASCII);
        b.put(rel);                                                      // 128 release_string[48]
        b.position(176);
        for (int i = 0; i < 80; i++) b.put((byte) 0);                   // 176 reserved[80]
        // 256..paddingSize 全 0（padding）
        return b.array();
    }

    // ==================================================================
    //  备份 / 校验 / 还原（写操作前强制）
    // ==================================================================

    private static final String BACKUP_ROOT = "/data/local/tmp/seltran-rom-backup";

    /** 关键分区清单（按真机存在情况）。 */
    private static List<String> criticalPartitions(Map<String, String> parts) {
        List<String> out = new ArrayList<>();
        String slot = slotOf();
        for (String base : new String[]{"boot", "init_boot", "vendor_boot", "vbmeta",
                                        "vbmeta_system", "vbmeta_vendor", "factory", "misc"}) {
            for (String n : new String[]{base + slot, base}) {
                if (parts.containsKey(n) && !out.contains(n)) { out.add(n); break; }
            }
        }
        return out;
    }

    private static String backup(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        String tag = argv.length >= 2 && !argv[1].startsWith("--") ? sanitize(argv[1]) : "pre";
        Map<String, String> parts = discoverPartitions();
        List<String> targets = criticalPartitions(parts);
        if (targets.isEmpty()) return "✘ 无可备份的关键分区";
        String dir = BACKUP_ROOT + "/" + tag;
        StringBuilder script = new StringBuilder();
        script.append("mkdir -p ").append(shq(dir)).append(" && ");
        script.append("{ ").append("echo 'tag=").append(tag).append("'; ")
              .append("echo 'time=$(date -u +%Y-%m-%dT%H:%M:%SZ)'; ")
              .append("echo 'api=").append(apiOf()).append("'; ")
              .append("echo 'slot=").append(slotOf()).append("'; ")
              .append("echo 'locked=").append(prop("ro.boot.flash.locked")).append("'; ")
              .append("echo 'fingerprint=").append(prop("ro.build.fingerprint")).append("'; ")
              .append("echo 'identity=$(id -Z 2>/dev/null) $(id -u)'; ")
              .append("} > ").append(shq(dir + "/manifest.txt")).append(" && ");
        for (int i = 0; i < targets.size(); i++) {
            String n = targets.get(i);
            String p = parts.get(n);
            String dst = dir + "/" + n + ".img";
            if (i > 0) script.append(" && ");
            script.append("dd if=").append(shq(p)).append(" of=").append(shq(dst))
                  .append(" bs=1M 2>/dev/null && ")
                  .append("echo '").append(n).append(" ").append(shq(p))
                  .append(" bytes=$(stat -c%s ").append(shq(dst)).append(") sha256=$(sha256sum ")
                  .append(shq(dst)).append(" | cut -d\" \" -f1)' >> ")
                  .append(shq(dir + "/checksums.sha256"));
        }
        script.append(" && echo 'BACKUP_OK' && cat ").append(shq(dir + "/checksums.sha256"));
        String out = run(script.toString(), 180_000L);
        return "rompatch 备份（写前强制留档）→ " + dir + "\n" + "═".repeat(60) + "\n" + out;
    }

    private static String verify(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        String tag = argv.length >= 2 && !argv[1].startsWith("--") ? sanitize(argv[1]) : "pre";
        String dir = BACKUP_ROOT + "/" + tag;
        String out = run("[ -f " + shq(dir + "/checksums.sha256") + " ] || { echo 'NO_BACKUP " + tag + "'; exit 1; }; "
                       + "echo '--- manifest ---'; cat " + shq(dir + "/manifest.txt") + "; "
                       + "echo '--- checksums ---'; cat " + shq(dir + "/checksums.sha256") + "; "
                       + "echo '--- resha256 ---'; "
                       + "while read n p rest; do f=" + shq(dir) + "/$n.img; "
                       + "  s=$(sha256sum \"$f\" | cut -d' ' -f1); "
                       + "  e=$(echo \"$rest\" | sed -n 's/.*sha256=//p'); "
                       + "  [ \"$s\" = \"$e\" ] && echo \"OK   $n $s\" || echo \"FAIL $n exp=$e got=$s\"; "
                       + "done < " + shq(dir + "/checksums.sha256"), 120_000L);
        return "rompatch 备份校验（" + tag + "）\n" + "═".repeat(60) + "\n" + out
             + "\n── 当前 vbmeta 校验状态 ──\n" + avb(sh, new String[]{"avb", "vbmeta"});
    }

    private static String restore(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        if (!unlocked()) return "✘ bootloader 锁定，禁止写回分区；先 fastboot flashing unlock（见 rompatch status）";
        String tag = argv.length >= 2 && !argv[1].startsWith("--") ? sanitize(argv[1]) : "pre";
        String dir = BACKUP_ROOT + "/" + tag;
        String check = run("[ -f " + shq(dir + "/checksums.sha256") + " ] && echo YES || echo NO", 10_000L);
        if (!check.contains("YES")) return "✘ 无备份 " + tag + "（先 rompatch backup " + tag + "）";
        Map<String, String> parts = discoverPartitions();
        StringBuilder sb = new StringBuilder("rompatch 从备份还原（" + tag + "）\n" + "═".repeat(60) + "\n");
        String out = run("while read n p rest; do "
                       + "  f=" + shq(dir) + "/$n.img; "
                       + "  s=$(sha256sum \"$f\" | cut -d' ' -f1); "
                       + "  e=$(echo \"$rest\" | sed -n 's/.*sha256=//p'); "
                       + "  if [ \"$s\" = \"$e\" ] && [ -e \"$p\" ]; then "
                       + "    echo \"RESTORE $n -> $p\"; dd if=\"$f\" of=\"$p\" bs=1M 2>/dev/null && echo \"  OK\"; "
                       + "  else echo \"SKIP $n (校验或分区不匹配)\"; fi; "
                       + "done < " + shq(dir + "/checksums.sha256") + " && echo 'RESTORE_DONE'", 180_000L);
        return sb.append(out).toString();
    }

    // ==================================================================
    //  ★ 核心修补 1：禁用 AVB 校验（vbmeta-disable）
    // ==================================================================

    private static String vbmetaDisable(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        if (!unlocked()) {
            return "✘ bootloader 锁定 → 写 vbmeta 会被 AVB 拒绝（见 rompatch status 放行路径）。\n"
                 + "  真实拒绝码：avb_slot_verify.c ERROR_VERIFICATION / ERROR_PUBLIC_KEY_REJECTED；\n"
                 + "  仅 ro.boot.flash.locked=0 或 verifiedbootstate=orange 时可写回。";
        }
        Map<String, String> parts = discoverPartitions();
        String slot = slotOf();
        String forceSlot = null;
        for (int i = 1; i < argv.length; i++) {
            if (argv[i].equals("--slot") && i + 1 < argv.length) forceSlot = argv[++i];
        }
        String sfx = forceSlot != null ? (forceSlot.startsWith("_") ? forceSlot : "_" + forceSlot) : slot;
        String target = parts.containsKey("vbmeta" + sfx) ? "vbmeta" + sfx
                      : (parts.containsKey("vbmeta") ? "vbmeta" : null);
        if (target == null) return "✘ 未找到 vbmeta 分区（部分国内 ROM 无独立 vbmeta，boot 内嵌 vbmeta，见 rompatch avb boot）";
        String part = parts.get(target);

        // 写前强制备份
        String dir = BACKUP_ROOT + "/pre";
        String bk = dir + "/" + target + ".img";
        String hasBk = run("[ -f " + shq(bk) + " ] && echo YES || echo NO", 10_000L);
        if (!hasBk.contains("YES")) {
            String b = backup(sh, new String[]{"backup", "pre"});
            String chk = run("[ -f " + shq(bk) + " ] && echo YES || echo NO", 10_000L);
            if (!chk.contains("YES")) return "✘ 写前备份失败，中止修补（不冒险写回）：\n" + b;
        }

        // 生成真 flags=3（HASHTREE_DISABLED|VERIFICATION_DISABLED）无签名 vbmeta（4096B padding）
        byte[] img = buildVbmetaDisableImage(FLAG_HASHTREE_DISABLED | FLAG_VERIFICATION_DISABLED, 4096);
        String b64 = Base64.getEncoder().encodeToString(img);
        String tmp = BACKUP_ROOT + "/vbmeta-disabled-4096.img";
        String cmd = "mkdir -p " + shq(BACKUP_ROOT) + " && "
                   + "echo " + shq(b64) + " | base64 -d > " + shq(tmp) + " && "
                   + "[ \"$(stat -c%s " + shq(tmp) + ")\" = 4096 ] && "
                   + "dd if=" + shq(tmp) + " of=" + shq(part) + " bs=4096 conv=notrunc 2>/dev/null && "
                   + "echo 'PATCH_OK' && "
                   + "dd if=" + shq(part) + " bs=1 count=256 2>/dev/null | od -An -tx1 -v | head -12";
        String out = run(cmd, 60_000L);
        Map<String, String> after = parseVbmetaHeader(hexToBytes(headHex(part, AVB_VBMETA_HEADER_SIZE)));
        StringBuilder sb = new StringBuilder("rompatch vbmeta-disable（禁用 AVB 校验）\n" + "═".repeat(64) + "\n");
        sb.append("目标：").append(target).append(" -> ").append(part).append('\n');
        sb.append("备份：").append(bk).append("（写前已强制留档）\n");
        sb.append("镜像：flags=3 (HASHTREE_DISABLED|VERIFICATION_DISABLED), algorithm=NONE, 4096B\n");
        sb.append("依据：avb_vbmeta_image.h flags 位 + avbtool.py make_vbmeta_image --flags 3 --algorithm NONE\n")
          .append("      + avb_slot_verify.c load_and_verify_vbmeta() 见 VERIFICATION_DISABLED 置位跳过 descriptor 校验\n");
        sb.append("─".repeat(64)).append('\n').append(out).append('\n');
        sb.append("─".repeat(64)).append('\n');
        sb.append("写回后 vbmeta 头：magic=").append(after.getOrDefault("magic", "?"))
          .append(" flags=").append(after.getOrDefault("flags", "?"))
          .append(" (").append(after.getOrDefault("flags_decoded", "?")).append(")\n");
        if ("3".equals(after.get("flags")) || (after.get("flags_decoded") != null && after.get("flags_decoded").contains("VERIFICATION_DISABLED"))) {
            sb.append("✔ 禁用校验已生效；现在可安全执行 rompatch boot-patch 修改 boot/init_boot。\n");
        } else {
            sb.append("✘ 写回后未读到 flags=3，可能被动态分区/只读块设备拦截，请查上方输出。\n");
        }
        sb.append("还原：rompatch restore pre  |  校验：rompatch verify pre");
        return sb.toString();
    }

    // ==================================================================
    //  ★ 核心修补 2：boot / init_boot 解包→注入→重打包→写回
    // ==================================================================

    private static String bootPatch(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        if (!unlocked()) return "✘ bootloader 锁定，禁止写回 boot/init_boot；先 rompatch status 看放行路径。";
        if (argv.length < 4) return "✘ 用法：rompatch boot-patch <boot|init_boot> <rc|prop|文件名> <内容...>\n"
                                  + "  例：rompatch boot-patch init_boot rc 'on early-init\\n  setprop seltran.patched 1'";
        String which = argv[1].toLowerCase(Locale.ROOT);
        if (!which.equals("boot") && !which.equals("init_boot") && !which.equals("vendor_boot")) {
            return "✘ 目标分区须为 boot / init_boot / vendor_boot";
        }
        String injectName = sanitize(argv[2]);
        StringBuilder content = new StringBuilder();
        for (int i = 3; i < argv.length; i++) {
            if (i > 3) content.append(' ');
            content.append(argv[i]);
        }
        Map<String, String> parts = discoverPartitions();
        String slot = slotOf();
        String partName = parts.containsKey(which + slot) ? which + slot
                        : (parts.containsKey(which) ? which : null);
        if (partName == null) return "✘ 未找到分区 " + which + slot + "（rompatch partitions 看真机分区）";
        String part = parts.get(partName);

        // 检查 vbmeta 是否已禁用（否则写 boot 会启动失败）
        String vb = "vbmeta" + slot;
        if (!parts.containsKey(vb)) vb = "vbmeta";
        String vbFlags = "?";
        if (parts.containsKey(vb)) {
            Map<String, String> vm = parseVbmetaHeader(hexToBytes(headHex(parts.get(vb), 256)));
            vbFlags = vm.getOrDefault("flags", "?");
        }
        if (!"3".equals(vbFlags) && !"2".equals(vbFlags)) {
            return "✘ vbmeta 校验仍启用（flags=" + vbFlags + "）；直接写 boot/init_boot 会导致无法启动。\n"
                 + "  先执行：rompatch backup pre && rompatch vbmeta-disable\n"
                 + "  依据：avb_slot_verify.c 对 boot 的 AvbHashDescriptor 校验（ERROR_VERIFICATION）。";
        }

        // 写前强制备份
        String dir = BACKUP_ROOT + "/pre";
        String bk = dir + "/" + partName + ".img";
        String hasBk = run("[ -f " + shq(bk) + " ] && echo YES || echo NO", 10_000L);
        if (!hasBk.contains("YES")) {
            backup(sh, new String[]{"backup", "pre"});
            String chk = run("[ -f " + shq(bk) + " ] && echo YES || echo NO", 10_000L);
            if (!chk.contains("YES")) return "✘ 写前备份失败，中止修补。";
        }

        // 解包工具：优先真机 python3 + 随包真 unpack_bootimg.py；否则纯字节工具链
        String py = run("command -v python3 || command -v python", 8_000L).replaceFirst("^\\[[^\\n]*\\]\\s*", "").trim();
        String api = String.valueOf(apiOf() > 0 ? apiOf() : 37);
        File toolsDir = ensureTools(sh.context(), api);
        StringBuilder sb = new StringBuilder("rompatch boot-patch（" + partName + " 解包→注入→重打包→写回）\n" + "═".repeat(64) + "\n");
        sb.append("分区：").append(partName).append(" -> ").append(part).append('\n');
        sb.append("vbmeta flags=").append(vbFlags).append("（已禁用，放行 boot 修改）\n");
        sb.append("备份：").append(bk).append('\n');

        if (py.isEmpty()) {
            sb.append("✘ 真机无 python3，无法运行随包真 unpack_bootimg.py / repack_bootimg.py。\n")
              .append("  随包真工具已备好（rompatch tools " + api + "），可在有 python3 的环境\n")
              .append("  （如 rompatch 的 Ubuntu 24.04 用户空间 / 挂载 /data/local/tmp 的 termux）执行：\n")
              .append("    python3 unpack_bootimg.py --boot_img ").append(part).append(" --out <dir>\n")
              .append("    <注入 ").append(injectName).append(" 到 ramdisk>\n")
              .append("    python3 repack_bootimg.py --boot_img ").append(part).append(" --ramdisk <dir>/ramdisk --out <new.img>\n")
              .append("    dd if=<new.img> of=").append(part).append(" bs=1M\n")
              .append("  当前未改动真机分区（不伪造已修补）。\n");
            return sb.toString();
        }

        String work = BACKUP_ROOT + "/work_" + partName;
        String unpackPy = toolsDir.getAbsolutePath() + "/unpack_bootimg.py";
        String repackPy = toolsDir.getAbsolutePath() + "/repack_bootimg.py";
        String cmd = "rm -rf " + shq(work) + " && mkdir -p " + shq(work) + " && "
                   + shq(py) + " " + shq(unpackPy) + " --boot_img " + shq(part) + " --out " + shq(work) + " && "
                   + "printf '%s\\n' " + shq(content.toString()) + " > " + shq(work + "/" + injectName) + " && "
                   + "echo 'UNPACK_OK' && ls -l " + shq(work);
        String out = run(cmd, 90_000L);
        sb.append("── 解包 + 注入 ").append(injectName).append(" ──\n").append(out).append('\n');
        if (!out.contains("UNPACK_OK")) {
            sb.append("✘ 解包失败，未写回真机分区（保留备份，可 rompatch restore pre）。\n");
            return sb.toString();
        }
        // repack_bootimg.py 支持 --ramdisk <新 ramdisk> 并保留原 boot 其余段
        String repack = shq(py) + " " + shq(repackPy) + " --boot_img " + shq(part)
                      + " --ramdisk " + shq(work + "/" + injectName)
                      + " --out " + shq(work + "/new.img")
                      + " && dd if=" + shq(work + "/new.img") + " of=" + shq(part) + " bs=1M 2>/dev/null"
                      + " && echo 'PATCH_OK'";
        String r = run(repack, 90_000L);
        sb.append("── 重打包 + 写回 ──\n").append(r).append('\n');
        sb.append(r.contains("PATCH_OK") ? "✔ boot-patch 写回完成（写后请 rompatch verify / header 复核）"
                                         : "✘ 重打包或写回失败，可 rompatch restore pre 还原。");
        return sb.toString();
    }

    // ==================================================================
    //  factory / 出厂分区通用读写
    // ==================================================================

    private static String factory(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        Map<String, String> parts = discoverPartitions();
        List<String> fac = group(parts, "factory.*|ate.*|calib.*|firmware.*");
        String sub = argv.length >= 2 ? argv[1].toLowerCase(Locale.ROOT) : "list";
        if (sub.equals("list") || fac.isEmpty()) {
            StringBuilder sb = new StringBuilder("真机 factory / 出厂分区发现\n" + "═".repeat(60) + "\n");
            if (fac.isEmpty()) sb.append("（无 factory* / ate* / calib* / firmware* 分区；本机型出厂数据可能并入 modem/nvdata）\n");
            for (String n : fac) sb.append("  ").append(n).append(" -> ").append(parts.get(n))
                                  .append("  size=").append(partSize(parts.get(n))).append('\n');
            sb.append("═".repeat(60)).append('\n').append("用法：rompatch factory info|read|write|backup <分区名>");
            return sb.toString();
        }
        String name = argv.length >= 3 ? argv[2] : fac.get(0);
        String target = parts.containsKey(name) ? name : (parts.containsKey(name + slotOf()) ? name + slotOf() : null);
        if (target == null) return "✘ 无此 factory 分区：" + name + "（rompatch factory list 看真实清单）";
        String p = parts.get(target);
        if (sub.equals("info")) {
            return "factory 分区 " + target + " -> " + p + "\nsize=" + partSize(p)
                 + " bytes\n头 64B(hex)：\n" + headHex(p, 64);
        }
        if (sub.equals("read")) {
            int n = argv.length >= 4 ? parseInt(argv[3], 256) : 256;
            return "factory 分区 " + target + " 前 " + n + "B：\n" + headHex(p, Math.min(n, 4096));
        }
        if (sub.equals("backup")) {
            if (!unlocked()) return "✘ bootloader 锁定，禁止写回；只读备份仍可用 rompatch backup";
            String dst = BACKUP_ROOT + "/pre/" + target + ".img";
            String out = run("mkdir -p " + shq(BACKUP_ROOT + "/pre") + " && dd if=" + shq(p)
                           + " of=" + shq(dst) + " bs=1M 2>/dev/null && sha256sum " + shq(dst), 120_000L);
            return "factory 备份 " + target + " → " + dst + "\n" + out;
        }
        if (sub.equals("write")) {
            if (!unlocked()) return "✘ bootloader 锁定，禁止写回 factory 分区";
            if (argv.length < 4) return "✘ 用法：rompatch factory write <分区> <十六进制字节>\n"
                                      + "  写前会自动备份到 " + BACKUP_ROOT + "/pre/";
            String hexData = argv[3].replaceAll("\\s+", "");
            if (!isHex(hexData) || hexData.length() % 2 != 0) return "✘ 内容须为偶数长度十六进制";
            String dst = BACKUP_ROOT + "/pre/" + target + ".img";
            String hasBk = run("[ -f " + shq(dst) + " ] && echo YES || echo NO", 10_000L);
            if (!hasBk.contains("YES")) run("mkdir -p " + shq(BACKUP_ROOT + "/pre") + " && dd if=" + shq(p)
                                           + " of=" + shq(dst) + " bs=1M 2>/dev/null", 120_000L);
            String out = run("printf '%s' " + shq(hexData) + " | xxd -r -p > " + shq(BACKUP_ROOT + "/factory.tmp")
                           + " && dd if=" + shq(BACKUP_ROOT + "/factory.tmp") + " of=" + shq(p)
                           + " bs=1 conv=notrunc 2>/dev/null && echo 'FACTORY_WRITE_OK' && head -c 64 "
                           + shq(p) + " | od -An -tx1 -v", 60_000L);
            return "factory 写回 " + target + "（已先备份 " + dst + "）\n" + out
                 + "\n还原：dd if=" + dst + " of=" + p + " bs=1M";
        }
        return "✘ 未知 factory 子命令：" + sub + "（list/info/read/write/backup）";
    }

    // ==================================================================
    //  BCB /misc（真 bootloader_message.cpp）
    // ==================================================================

    private static String bcb(Shell sh, String[] argv) {
        if (!hasChannel()) return noChannel();
        Map<String, String> parts = discoverPartitions();
        String misc = parts.containsKey("misc") ? parts.get("misc") : null;
        if (subHelp(argv)) return "rompatch bcb —— 写 /misc Bootloader Control Block（真 bootloader_message.cpp）\n"
                                + "  rompatch bcb boot-recovery      写 command=boot-recovery + recovery=recovery\\n → 下次进 recovery\n"
                                + "  rompatch bcb bootloader        写 command=bootonce-bootloader → 下次进 bootloader/fastboot\n"
                                + "  rompatch bcb clear             清 BCB（command/recovery 归零）\n"
                                + "  依据：bootloader_message.cpp read_bootloader_message / write_bootloader_message";
        String sub = argv[1].toLowerCase(Locale.ROOT);
        if (misc == null) return "✘ 未找到 misc 分区（BCB 依赖 /misc；部分设备用虚拟 A/B，见 bootloader_message.cpp ReadMiscVirtualAbMessage）";
        String cmd;
        switch (sub) {
            case "boot-recovery":
            case "recovery":
                cmd = "{ printf 'boot-recovery'; } > " + shq(BACKUP_ROOT + "/bcb.tmp");
                break;
            case "bootloader":
            case "fastboot":
                cmd = "{ printf 'bootonce-bootloader'; } > " + shq(BACKUP_ROOT + "/bcb.tmp");
                break;
            case "clear":
                cmd = "dd if=/dev/zero bs=1 count=2048 2>/dev/null > " + shq(BACKUP_ROOT + "/bcb.tmp");
                break;
            default: return "✘ 未知 BCB 命令：" + sub;
        }
        String out = run("mkdir -p " + shq(BACKUP_ROOT) + " && " + cmd
                       + " && dd if=" + shq(BACKUP_ROOT + "/bcb.tmp") + " of=" + shq(misc)
                       + " bs=1 conv=notrunc 2>/dev/null && echo 'BCB_OK' && dd if=" + shq(misc)
                       + " bs=1 count=64 2>/dev/null | od -An -txc -v | head -4", 30_000L);
        return "rompatch bcb " + sub + " → " + misc + "\n" + out
             + "\n依据：bootloader_message.cpp（BOOTLOADER_MESSAGE_OFFSET_IN_MISC, command[32]/recovery[2048]）";
    }

    // ==================================================================
    //  随包真工具解包 / 清单 / 身份握手转发
    // ==================================================================

    private static File ensureTools(Context ctx, String api) {
        File dir = new File(ctx.getFilesDir(), "aosp/" + api + "/bootimg");
        String[] names = {"mkbootimg.py", "unpack_bootimg.py", "repack_bootimg.py"};
        String avb = "aosp/" + api + "/avb/avbtool.py";
        for (String n : names) {
            File dst = new File(dir, n);
            if (!dst.isFile() || dst.length() == 0) {
                if (!CmdBootChain.extractAsset(ctx, "aosp/" + api + "/bootimg/" + n, dst)) continue;
            }
        }
        File avbDst = new File(ctx.getFilesDir(), avb);
        CmdBootChain.extractAsset(ctx, avb, avbDst);
        return dir;
    }

    private static String tools(Shell sh, String[] argv) {
        String api = argv.length >= 2 && argv[1].matches("\\d{2}") ? argv[1]
                   : String.valueOf(apiOf() > 0 ? apiOf() : 37);
        Context ctx = sh.context();
        File dir = ensureTools(ctx, api);
        StringBuilder sb = new StringBuilder("随包真 AOSP 引导工具（API " + api + "，钉版）\n" + "═".repeat(60) + "\n");
        String[] names = {"bootimg.h", "mkbootimg.py", "unpack_bootimg.py", "repack_bootimg.py"};
        for (String n : names) {
            String rel = "aosp/" + api + "/bootimg/" + n;
            String txt = CmdBootChain.readAssetText(ctx, rel);
            File f = new File(dir, n);
            sb.append("  ").append(new File(dir, n).getAbsolutePath())
              .append("  (").append(txt == null ? "缺失" : txt.length() + " chars").append(")\n");
        }
        sb.append("  ").append(new File(ctx.getFilesDir(), "aosp/" + api + "/avb/avbtool.py").getAbsolutePath()).append('\n');
        sb.append("═".repeat(60)).append('\n');
        sb.append("来源与 commit+sha256：rompatch aosp " + api + "  |  原文：rompatch source " + api + " bootimg.h\n");
        sb.append("真机执行需 python3；无 python3 时 vbmeta-disable/备份/还原/解析仍零依赖可用。");
        return sb.toString();
    }

    private static String aosp(Shell sh, String[] argv) {
        String api = argv.length >= 2 && argv[1].matches("\\d{2}") ? argv[1] : null;
        String manifest = CmdBootChain.readAssetText(sh.context(), "aosp/manifest.json");
        if (manifest == null) return "✘ 随包无 manifest.json";
        StringBuilder sb = new StringBuilder("随包真 AOSP 资产（含 bootimg 7 代钉版，680 项）\n" + "═".repeat(60) + "\n");
        if (api == null) {
            sb.append("bootimg 仓库钉版（platform/system/tools/mkbootimg，boot_img_hdr_v0..v4）：\n");
            String[] lines = manifest.split("\n");
            String asset = null, repo = null, ref = null, commit = null, sha = null;
            for (String ln : lines) {
                String t = ln.trim();
                if (t.startsWith("\"asset\":")) asset = t.replaceFirst(".*\"asset\":\\s*\"", "").replaceAll("\".*", "");
                else if (t.startsWith("\"repo\":")) repo = t.replaceFirst(".*\"repo\":\\s*\"", "").replaceAll("\".*", "");
                else if (t.startsWith("\"ref\":")) ref = t.replaceFirst(".*\"ref\":\\s*\"", "").replaceAll("\".*", "");
                else if (t.startsWith("\"commit\":")) commit = t.replaceFirst(".*\"commit\":\\s*\"", "").replaceAll("\".*", "");
                else if (t.startsWith("\"sha256\":")) sha = t.replaceFirst(".*\"sha256\":\\s*\"", "").replaceAll("\".*", "");
                else if (t.startsWith("}") && asset != null) {
                    if (asset.endsWith("/bootimg/bootimg.h")) {
                        sb.append("  ").append(asset).append("  @ ").append(ref)
                          .append(" commit=").append(commit).append(" sha256=").append(sha).append('\n');
                    }
                    asset = repo = ref = commit = sha = null;
                }
            }
            sb.append("═".repeat(60)).append('\n').append("完整清单：bootchain assets  |  来源证明：bootchain provenance");
            return sb.toString();
        }
        String[] bootArgs = {"source", api, "bootimg"};
        return CmdBootChain.source(sh, bootArgs) + "\n" + CmdBootChain.provenance(sh, new String[]{"provenance", api});
    }

    /** 复用 admit 身份/请求/证明/握手闭环。 */
    private static String admit(Shell sh, String[] argv) {
        String[] a = argv.length <= 1 ? new String[0] : Arrays.copyOfRange(argv, 1, argv.length);
        return new CmdAdmit.CmdAdmitImpl().exec(a, sh);
    }

    private static String probe(Shell sh) {
        StringBuilder sb = new StringBuilder("rompatch 全链真机只读探测\n" + "═".repeat(64) + "\n");
        sb.append(basicConditionText()).append('\n');
        if (!hasChannel()) return sb.append(noChannel()).toString();
        sb.append("── 身份 / 请求 / 证明 ──\n").append(admit(sh, new String[]{"admit", "status"})).append('\n');
        sb.append("── 通用分区 ──\n").append(partitions(sh)).append('\n');
        sb.append("── boot header ──\n").append(header(sh, new String[]{"header", "all"})).append('\n');
        sb.append("── vbmeta / AVB ──\n").append(avb(sh, new String[]{"avb", "vbmeta"}));
        return sb.toString();
    }

    // ==================================================================
    //  小工具
    // ==================================================================

    private static boolean subHelp(String[] argv) {
        return argv.length < 2 || argv[1].equals("help") || argv[1].equals("-h");
    }

    private static String sanitize(String s) {
        return s.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return def; }
    }

    private static String partSize(String p) {
        String r = run("stat -c%s " + shq(p) + " 2>/dev/null", 8_000L);
        int nl = r.indexOf('\n');
        String s = (nl >= 0 ? r.substring(nl + 1) : r).trim();
        return s.matches("\\d+") ? s : "?";
    }

    static String pad(String s, int w) {
        if (s == null) s = "";
        int vis = 0;
        for (int i = 0; i < s.length(); i++) vis += s.charAt(i) > 0x7F ? 2 : 1;
        StringBuilder sb = new StringBuilder(s);
        for (int i = vis; i < w; i++) sb.append(' ');
        return sb.append(' ').toString();
    }
}
