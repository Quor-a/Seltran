package com.seltran.shell.kit.engine;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * keys —— 在设备上直接查常量表，不用翻文档。
 *
 * 常量表是从 AOSP 官方源码程序化提取的（tools/gen_constants.py），
 * 所以这里查到的和源码里定义的完全一致，不会是手抄错的版本。
 */
public final class CmdKeys implements Shell.Command {

    /**
     * 表名分组别名。
     *
     * 为什么需要：用户脑子里 Settings 是一张表，实际是 global / secure /
     * system 三张。以前 `keys settings` 直接报「未知常量表」，等于把
     * 一个合理的直觉判成错误。这里把 settings 当分组名，一次查三张。
     */
    private static final String[][] GROUPS = {
            {"settings", "global", "secure", "system"},
    };

    public String name() { return "keys"; }
    public String desc() { return "查源码提取的常量表：settings / am / um / pm"; }
    public String usage() {
        return "keys tables                    列出可查的常量表\n"
             + "keys <表名> [前缀]              列出常量（可按前缀过滤）\n"
             + "keys <表名> find <关键字>        按名字或值搜索\n"
             + "\n"
             + "可用表名:\n"
             + "  global / secure / system   Settings 三张表的常量\n"
             + "  settings                   上面三张一起查（分组别名）\n"
             + "  am                         ActivityManager（进程/启动结果码等）\n"
             + "  am.proc                    RunningAppProcessInfo 的进程状态常量\n"
             + "  um                         UserManager（用户限制类常量）\n"
             + "  pm                         PackageManager（安装/权限/MATCH 标志等）\n"
             + "  intent                     Intent 标准 action / extra 名\n"
             + "\n"
             + "例:\n"
             + "  keys global ADB            # 只看 ADB 开头的\n"
             + "  keys settings ADB          # 三张表里所有 ADB 开头的\n"
             + "  keys am START_             # 所有启动结果码\n"
             + "  keys pm find SIGNATURE     # 搜名字含 SIGNATURE 的\n"
             + "  keys intent find PACKAGE   # 搜 action/extra 名\n"
             + "\n"
             + "数据来源: AOSP android16-release 官方源码程序化提取，\n"
             + "          由 tools/gen_constants.py 生成，共 800+ 个常量。\n"
             + "          升级源码后重跑脚本即可同步。";
    }

    @Override
    public String exec(String[] argv, Shell sh) {
        String table = Shell.need(argv, 0, usage()).toLowerCase();

        if (table.equals("tables")) return tables();

        String[] targets = resolve(table);
        if (targets == null) return unknown(table);

        // keys <表> find <关键字>
        if (argv.length > 1 && argv[1].equals("find")) {
            String kw = Shell.need(argv, 2, usage()).toUpperCase();
            return search(targets, kw);
        }

        // keys <表> [前缀]
        String prefix = argv.length > 1 ? argv[1].toUpperCase() : null;
        return list(targets, prefix);
    }

    /** 表名 → 一组真实表名；分组别名展开成多张。未知返回 null。 */
    private static String[] resolve(String name) {
        for (String[] g : GROUPS) {
            if (g[0].equals(name)) {
                String[] out = new String[g.length - 1];
                System.arraycopy(g, 1, out, 0, out.length);
                return out;
            }
        }
        for (String t : ConstTables.tableNames()) {
            if (t.equals(name)) return new String[]{t};
        }
        return null;
    }

    private static String tables() {
        StringBuilder sb = new StringBuilder("可查的常量表:\n");
        sb.append(String.format("  %-10s %-34s %s%n", "表名", "来源类", "常量数"));
        for (String t : ConstTables.tableNames()) {
            sb.append(String.format("  %-10s %-34s %d%n",
                    t, ConstTables.displayName(t), ConstTables.countOf(t)));
        }
        sb.append(String.format("  %-10s %-34s %d%n",
                "settings", "（分组：global + secure + system）",
                ConstTables.countOf("global") + ConstTables.countOf("secure")
                        + ConstTables.countOf("system")));
        return sb.toString();
    }

    /** 未知表名：别只说「错」，把最像的那个指出来。 */
    private static String unknown(String name) {
        List<String> cands = new ArrayList<>();
        for (String[] g : GROUPS) cands.add(g[0]);
        for (String t : ConstTables.tableNames()) cands.add(t);

        // 1) 前缀 / 包含关系；2) 编辑距离 ≤ 2
        List<String> hit = new ArrayList<>();
        for (String c : cands) {
            if (c.startsWith(name) || name.startsWith(c) || c.contains(name)) hit.add(c);
        }
        if (hit.isEmpty()) {
            for (String c : cands) {
                if (ed(name, c) <= 2) hit.add(c);
            }
        }
        StringBuilder sb = new StringBuilder("✘ 未知常量表: " + name + "\n");
        if (!hit.isEmpty()) {
            sb.append("  你是不是想查: ");
            for (int i = 0; i < hit.size(); i++) {
                if (i > 0) sb.append(" / ");
                sb.append(hit.get(i));
            }
            sb.append("\n");
        }
        List<String> all = new ArrayList<>();
        for (String[] g : GROUPS) all.add(g[0]);
        for (String t : ConstTables.tableNames()) all.add(t);
        StringBuilder names = new StringBuilder();
        for (int i = 0; i < all.size(); i++) {
            if (i > 0) names.append("  ");
            names.append(all.get(i));
        }
        sb.append("  可用: ").append(names).append("\n");
        sb.append("  看各表常量数: keys tables");
        return sb.toString();
    }

    /** 编辑距离，只用于给建议，小字符串够用。 */
    private static int ed(String a, String b) {
        int[] prev = new int[b.length() + 1];
        int[] cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] t = prev; prev = cur; cur = t;
        }
        return prev[b.length()];
    }

    private static Class<?> cls(String table) {
        try {
            return Class.forName("com.seltran.shell.kit." + ConstTables.displayName(table));
        } catch (Throwable t) {
            return null;
        }
    }

    private static String list(String[] targets, String prefix) {
        boolean multi = targets.length > 1;
        StringBuilder sb = new StringBuilder();
        int total = 0;
        int blocks = 0;
        for (String t : targets) {
            Class<?> c = cls(t);
            if (c == null) {
                if (!multi) return "✘ 找不到常量类: " + ConstTables.displayName(t);
                continue;
            }
            List<Field> fs = new ArrayList<>();
            for (Field f : c.getDeclaredFields()) {
                if (!Modifier.isStatic(f.getModifiers())) continue;
                if (prefix != null && !f.getName().toUpperCase().startsWith(prefix)) continue;
                fs.add(f);
            }
            fs.sort(Comparator.comparing(Field::getName));
            if (fs.isEmpty()) continue;
            blocks++;
            total += fs.size();
            sb.append("── ").append(t).append("（").append(fs.size()).append(" 个）──\n");
            for (Field f : fs) {
                sb.append(String.format("  %-44s %s%n", f.getName(), read(f)));
            }
        }
        if (blocks == 0) {
            String scope = multi ? join(targets) : targets[0];
            return prefix == null ? "（" + scope + " 没有常量）"
                                  : "无匹配: " + prefix + "\n  用 keys " + scope + " 看全部";
        }
        if (multi) {
            return "── " + join(targets) + " 共 " + total + " 个 ──\n" + sb;
        }
        return sb.toString();
    }

    private static String search(String[] targets, String kw) {
        boolean multi = targets.length > 1;
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (String t : targets) {
            Class<?> c = cls(t);
            if (c == null) continue;
            List<Field> fs = new ArrayList<>();
            for (Field f : c.getDeclaredFields()) fs.add(f);
            fs.sort(Comparator.comparing(Field::getName));
            List<String> lines = new ArrayList<>();
            for (Field f : fs) {
                if (!Modifier.isStatic(f.getModifiers())) continue;
                String val = read(f);
                if (f.getName().toUpperCase().contains(kw)
                        || val.toUpperCase().contains(kw)) {
                    lines.add(String.format("  %-44s %s%n", f.getName(), val));
                }
            }
            if (lines.isEmpty()) continue;
            if (multi) sb.append("── ").append(t).append(" ──\n");
            for (String l : lines) sb.append(l);
            n += lines.size();
        }
        if (n == 0) {
            return "无匹配: " + kw + "\n  换个关键字，或用 keys " + join(targets) + " 看全部";
        }
        return "匹配 " + n + " 个:\n" + sb;
    }

    private static String join(String[] a) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < a.length; i++) {
            if (i > 0) sb.append("+");
            sb.append(a[i]);
        }
        return sb.toString();
    }

    /** 读出静态常量值；String 直接读，基本类型直接读 */
    private static String read(Field f) {
        try {
            f.setAccessible(true);
            Object v = f.get(null);
            return String.valueOf(v);
        } catch (Throwable t) {
            return "<读取失败>";
        }
    }
}
