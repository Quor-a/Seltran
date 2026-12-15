package com.seltran.shell.kit.engine;

import java.util.List;

/**
 * hide —— 查隐藏 API 索引。
 *
 * ── 和 hidden 命令的区别 ──
 *
 *   hidden   看"隐藏限制解除了没有"（运行时状态）
 *   hide     查"有哪些隐藏 API 可以调"（源码清单）
 *
 * ── 数据来源 ──
 *
 * 从官方 framework 源码全量扫描 @hide / @UnsupportedAppUsage 标记得到。
 * 这些正是 SDK android.jar 里被删掉、普通 App 编译期看不见的那部分。
 *
 * 目前覆盖 43 个外层类、6049 个隐藏成员（方法 2230、字段 3717、嵌套类 102）。
 * 嵌套类不单独立键，成员挂在宿主类上、用 owner 区分 ——
 * 所以 `hide Settings.Secure` 会先解析成 owner=Settings$Secure 再过滤。
 */
public final class CmdHide implements Shell.Command {

    public String name() { return "hide"; }
    public String desc() { return "★ 查隐藏 API 索引（@hide / @UnsupportedAppUsage 全量扫描）"; }
    public String usage() {
        return "hide classes                    列出收录的类（含各类的隐藏成员数）\n"
             + "hide <类名> [关键字]              列出该类的隐藏成员\n"
             + "hide <外层类>.<嵌套类> [关键字]    只列嵌套类的（同 Settings$Secure）\n"
             + "hide static <类名>               只列静态的（可直接调，不用先造对象）\n"
             + "hide find <关键字> [m|f|c]        全库搜索（m=方法 f=字段 c=类）\n"
             + "hide stat                        统计\n"
             + "\n"
             + "── 类名怎么写都行 ──\n"
             + "  Settings / Settings.Secure / Settings$Secure\n"
             + "  android.provider.Settings.Secure  ← 全限定名也认\n"
             + "\n"
             + "── 和 hidden 的区别 ──\n"
             + "  hidden   看隐藏限制解除了没有（运行时状态）\n"
             + "  hide     查有哪些隐藏 API 可以调（源码清单）\n"
             + "\n"
             + "── 找到了怎么用 ──\n"
             + "  字段/无参方法:  reflect get <类名> <成员名>\n"
             + "  带参方法:      reflect call <类名> <方法> i:1 s:abc\n"
             + "  走接口对象:    iface bind <服务> ; iface methods <服务> <关键字>\n"
             + "\n"
             + "例:\n"
             + "  hide PowerManager brightness\n"
             + "  hide Settings.Secure DEFAULT_INPUT_METHOD\n"
             + "  hide find wake\n"
             + "  hide find brightness f        # 只找字段\n"
             + "\n"
             + "注意: 这里只是清单。能否调成功取决于两件事 ——\n"
             + "      1. hidden 限制是否已解除（hidden status）\n"
             + "      2. 服务端是否按 UID 放行（signature / privileged 档）\n"
             + "\n"
             + "数据来源: AOSP android16-release 官方源码，\n"
             + "          由 tools/gen_hidden_api.py 全量扫描生成。";
    }

    @Override
    public String exec(String[] argv, Shell sh) {
        String first = Shell.need(argv, 0, usage());

        if (first.equals("stat")) {
            StringBuilder sb = new StringBuilder("── 隐藏 API 索引 ──\n");
            sb.append(Shell.kv("收录类数", HiddenApiIndex.classCount()));
            sb.append(Shell.kv("隐藏成员总数", HiddenApiIndex.total()));
            int m = 0, f = 0, c = 0;
            for (String cls : HiddenApiIndex.classes()) {
                List<HiddenApiIndex.Entry> es = HiddenApiIndex.of(cls);
                if (es == null) continue;
                for (HiddenApiIndex.Entry e : es) {
                    switch (e.kind) {
                        case METHOD: m++; break;
                        case FIELD: f++; break;
                        case CLASS: c++; break;
                    }
                }
            }
            sb.append(Shell.kv("方法", m));
            sb.append(Shell.kv("字段", f));
            sb.append(Shell.kv("嵌套类", c));
            return sb.toString();
        }

        if (first.equals("classes")) {
            List<String> cls = HiddenApiIndex.classes();
            StringBuilder sb = new StringBuilder(
                    "收录 " + cls.size() + " 个类:\n\n");
            for (String c : cls) {
                List<HiddenApiIndex.Entry> es = HiddenApiIndex.of(c);
                sb.append(String.format("  %-26s %4d 个隐藏成员%n",
                        c, es == null ? 0 : es.size()));
            }
            sb.append("\n  查某类: hide <类名>\n  全库搜: hide find <关键字>");
            return sb.toString();
        }

        if (first.equals("find")) {
            String kw = Shell.need(argv, 1, usage());
            HiddenApiIndex.Kind filter = null;
            if (argv.length > 2) {
                String t = argv[2].toLowerCase();
                if (t.startsWith("m")) filter = HiddenApiIndex.Kind.METHOD;
                else if (t.startsWith("f")) filter = HiddenApiIndex.Kind.FIELD;
                else if (t.startsWith("c")) filter = HiddenApiIndex.Kind.CLASS;
                else throw new Shell.CmdException("过滤只支持 m / f / c");
            }
            List<String> hits = HiddenApiIndex.search(kw, filter);
            if (hits.isEmpty()) {
                return "无匹配: " + kw + "\n  试试更短的关键字，或去掉类型过滤。";
            }
            StringBuilder sb = new StringBuilder("匹配 " + hits.size() + " 个:\n\n");
            int n = 0;
            for (String h : hits) {
                if (n++ >= 40) {
                    sb.append("  … 其余 ").append(hits.size() - n + 1).append(" 个\n");
                    break;
                }
                sb.append("  ").append(h).append("\n");
            }
            return sb.toString();
        }

        // hide static <类名>
        if (first.equals("static")) {
            String cls2 = Shell.need(argv, 1, usage());
            return listStatic(cls2);
        }

        // hide <类名> [关键字]
        String cls = first;
        Target t = resolve(cls);
        if (t == null) {
            // 报错要把「收录的是短名」讲明白，否则每次都得先跑 hide classes 才知道口径
            StringBuilder sb = new StringBuilder("✘ 未收录类: " + first + "\n\n");
            sb.append("  ⚠ 索引收录的是**类短名**（如 ActivityManager），不是全限定名。\n")
              .append("    嵌套类两种写法都认：Settings$Secure 或 Settings.Secure。\n")
              .append("    全限定名（android.provider.Settings）也能识别。\n\n");
            String simple = shortName(first).toLowerCase();
            StringBuilder near = new StringBuilder();
            for (String c : HiddenApiIndex.classes()) {
                if (c.toLowerCase().contains(simple) || simple.contains(c.toLowerCase())) {
                    near.append(" ").append(c);
                }
            }
            if (near.length() > 0) sb.append("名字相近的:").append(near).append("\n\n");
            sb.append("全部收录:\n  ").append(String.join(" ", HiddenApiIndex.classes()));
            return sb.toString();
        }

        List<HiddenApiIndex.Entry> es = scoped(t);
        String kw = argv.length > 1 ? argv[1].toLowerCase() : null;
        StringBuilder sb = new StringBuilder();
        int shown = 0;
        boolean hasNested = false;
        for (HiddenApiIndex.Entry e : es) {
            if (kw != null && !e.name.toLowerCase().contains(kw)
                    && !e.detail.toLowerCase().contains(kw)) continue;
            if (shown >= 50) {
                sb.append("  … 其余省略，加关键字过滤\n");
                break;
            }
            sb.append("  ").append(e.toString()).append("\n");
            hasNested |= (e.owner != null && e.owner.contains("$"));
            shown++;
        }
        String title = "── " + t.label() + " 的隐藏成员";
        if (kw != null) title += "（含 \"" + kw + "\"）";
        title += " " + shown + " 个 ──\n\n";
        sb.insert(0, title);
        if (shown == 0) {
            sb.append("（无匹配，去掉关键字看全部）");
        } else {
            sb.append("\n  用 reflect get/call 调用，或 iface 走接口对象。");
            if (hasNested) {
                sb.append("\n\n  ⚠ 有些成员属于嵌套类（标了 ← 的那个）。\n")
                  .append("    反射时要把宿主类名里的 $ 换成 . 的位置写法：\n")
                  .append("      android.app.ActivityManager$TaskDescription\n")
                  .append("    而不是顶层类名。");
            }
        }
        return sb.toString();
    }

    /**
     * `hide static <类名>` —— 只列静态成员。
     *
     * 为什么要单独一条：静态成员可以 `reflect call` 直接调，不需要实例；
     * 非静态的必须先有对象（`reflect get` / `new`）。探一个陌生类时，
     * 先看静态那批往往就能拿到想要的值（如 ProcessStateEnum、各种 MODE 常量）。
     */
    private static String listStatic(String clsName) {
        Target t = resolve(clsName);
        if (t == null) {
            return "✘ 未收录类: " + clsName + "\n  收录的是短类名（如 ActivityManager），嵌套类写 Settings$Secure\n"
                    + "  全部收录:\n  " + String.join(" ", HiddenApiIndex.classes());
        }
        List<HiddenApiIndex.Entry> es = scoped(t);
        StringBuilder sb = new StringBuilder();
        int n = 0;
        for (HiddenApiIndex.Entry e : es) {
            if (!e.isStatic) continue;
            n++;
            sb.append("  ").append(e.toString()).append("\n");
        }
        String title = "── " + t.label() + " 的静态隐藏成员 " + n + " 个 ──\n\n";
        if (n == 0) {
            return title + "（这个类没有收录到静态成员；去掉 static 看全部）";
        }
        return title + sb + "\n  这些可以直接 reflect call / get，不需要先造对象。";
    }

    /* ---------------- 类名解析 ---------------- */

    /**
     * 一次解析的结果。
     *
     * owner != null 表示用户给的是**嵌套类**（Settings.Secure / Settings$Secure），
     * 这类在索引里没有自己的键，成员挂在外层类的表里，靠 owner
     * 字段区分。以前只认短类名，`hide Settings.Secure` 会落到
     * 最后一段 "Secure" 上，然后查不到 —— 明明索引里有 559 条。
     */
    private static final class Target {
        final String cls;
        final String owner;

        Target(String cls, String owner) { this.cls = cls; this.owner = owner; }

        String label() { return owner != null ? owner : cls; }
    }

    /** 输入 → 类（可选带 owner 限定）；解析不出来返回 null。 */
    private static Target resolve(String raw) {
        if (raw == null || raw.isEmpty()) return null;

        // 1) 直接命中（大小写不敏感）
        for (String c : HiddenApiIndex.classes()) {
            if (c.equalsIgnoreCase(raw)) return new Target(c, null);
        }

        // 2) 规整：去包名前缀，$ 与 . 都当分隔符
        String s = raw;
        if (s.startsWith("android.")) s = s.substring("android.".length());
        else if (s.startsWith("com.android.")) s = s.substring("com.android.".length());
        else if (s.startsWith("java.lang.")) s = s.substring("java.lang.".length());
        String dotted = s.replace('$', '.');
        String dollar = s.replace('.', '$');

        // 2a) 嵌套类：按 owner 精确匹配（Settings.Secure → Settings$Secure）
        Target byOwner = byOwner(dollar);
        if (byOwner == null) byOwner = byOwner(s);
        if (byOwner != null) return byOwner;

        // 2b) 外层类就是输入的前缀（Settings.Secure.X → Settings）
        String lower = dotted.toLowerCase();
        String best = null;
        for (String c : HiddenApiIndex.classes()) {
            String cl = c.toLowerCase();
            if (lower.startsWith(cl + ".") && (best == null || c.length() > best.length())) best = c;
        }
        if (best != null) return new Target(best, null);

        // 2c) 最后一段当类短名
        String last = shortName(dotted);
        for (String c : HiddenApiIndex.classes()) {
            if (c.equalsIgnoreCase(last)) return new Target(c, null);
        }

        // 2d) owner 后缀匹配（Secure → Settings$Secure）
        String suffix = "$" + last.toLowerCase();
        for (String c : HiddenApiIndex.classes()) {
            List<HiddenApiIndex.Entry> es = HiddenApiIndex.of(c);
            if (es == null) continue;
            for (HiddenApiIndex.Entry e : es) {
                if (e.owner != null && e.owner.toLowerCase().endsWith(suffix)) {
                    return new Target(c, e.owner);
                }
            }
        }
        return null;
    }

    /** 在全部索引里找 owner 等于给定串的那个类。 */
    private static Target byOwner(String ownerName) {
        if (ownerName == null || ownerName.isEmpty()) return null;
        for (String c : HiddenApiIndex.classes()) {
            List<HiddenApiIndex.Entry> es = HiddenApiIndex.of(c);
            if (es == null) continue;
            for (HiddenApiIndex.Entry e : es) {
                if (e.owner != null && e.owner.equalsIgnoreCase(ownerName)) {
                    return new Target(c, e.owner);
                }
            }
        }
        return null;
    }

    /** 取该类全部成员；有 owner 限定时只留该嵌套类的。 */
    private static List<HiddenApiIndex.Entry> scoped(Target t) {
        List<HiddenApiIndex.Entry> all = HiddenApiIndex.of(t.cls);
        if (all == null) return new java.util.ArrayList<>();
        if (t.owner == null) return all;
        List<HiddenApiIndex.Entry> out = new java.util.ArrayList<>();
        for (HiddenApiIndex.Entry e : all) {
            if (t.owner.equalsIgnoreCase(e.owner)) out.add(e);
        }
        return out;
    }

    /** `android.app.ActivityManager` → `ActivityManager` */
    private static String shortName(String cls) {
        if (cls == null) return "";
        String s = cls;
        int dot = s.lastIndexOf('.');
        if (dot >= 0 && dot < s.length() - 1) s = s.substring(dot + 1);
        return s;
    }
}
