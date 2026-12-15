package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.data.SelapiAssets;

/**
 * `api` —— AOSP public API 面查询（Seltranshell 索引）。
 *
 * <h3>为什么会这条命令</h3>
 * 上一轮两次编译返工都是同一个原因：**凭记忆写 API**。
 * 例如 `Settings.Secure.INPUT_METHOD`（真名 DEFAULT_INPUT_METHOD）、
 * `CameraManager.getTorchMode`（根本不在任何签名层）、
 * `AlarmManager.ACTION_REQUEST_SCHEDULE_EXACT_ALARM`（在 Settings 里）。
 * 索引里躺着 132,572 条唯一 API 的层归属与 API level 区间 ——
 * 不查它而靠记性，就是拿编译时间当验证手段。
 *
 * <h3>判定口径</h3>
 * `api check <名字>` 只认 **public 层**：命中才算「能编译」。
 * 只在 system / module-lib 层有记录时，如实说「能查到名字但 public 编译不到」——
 * 这正是「签名层 ≠ 实现层」的边界，不能说成「系统不给」。
 */
public final class CmdsApi {

    private CmdsApi() { }

    public static void register(Shell sh) {
        sh.register(new CmdApi());
    }

    static class CmdApi implements Shell.Command {
        public String name() { return "api"; }

        public String desc() {
            return "查 AOSP public API 面（132k 条唯一 API / API 24-36 / 五层签名归属）";
        }

        public String usage() {
            return "api stats                          索引规模与层分布\n"
                 + "api class <关键词> [--layer L] [--api N]   查类（按类聚合成员数、层并集、API 区间）\n"
                 + "api sig <关键词>   [--layer L] [--api N]   查成员签名\n"
                 + "api check <名字>                     ★ 写代码前必跑：public 层能不能编译\n"
                 + "api limits [关键词] [--tier T1..T6]   45 个权限面归因（缺命令 / 保护级别 / @hide / 行为限制）\n"
                 + "api tiers                           六层归因定义\n"
                 + "api bash [关键词] [--kind K]         anbash 自身源码面（34 内建 / 语法 / 展开）\n"
                 + "api dir                             索引目录（诊断用）\n"
                 + "\n"
                 + "layer: public system module-lib system-server test removed\n"
                 + "      不给 layer 就是全层；check 只看 public\n"
                 + "\n"
                 + "为什么要用它: 索引是从 AOSP 五层签名抽出来的 132,572 条唯一 API。\n"
                 + "凭记忆写 API 名会编译报错（本项目真实踩过 4 次），先 check 再写。\n"
                 + "退 0 = public 可编译；退 1 = public 不可编译（另有说明）。";
        }

        public String exec(String[] argv, Shell sh) {
            Context ctx = sh.context();
            java.io.File dir = SelapiAssets.ensure(ctx);
            if (dir == null) {
                return "✘ 索引资产没解出来（assets/seltranshell 缺失或被截断）\n"
                     + Shell.kv("失败原因", com.seltran.data.SelapiAssets.INSTANCE.getLastError())
                     + Shell.kv("APK 内实际资产", SelapiAssets.packaged(ctx))
                     + "  重新出包先跑 scripts/build-seltranshell-index.py";
            }
            SelapiIndex idx = new SelapiIndex(dir);
            if (!idx.ready()) {
                return "✘ 索引不完整：" + dir + " 缺 api.idx 或 api.meta";
            }
            String sub = argv.length > 0 ? argv[0] : "stats";
            if (sub.equals("dir")) {
                StringBuilder sb = new StringBuilder();
                sb.append(Shell.kv("索引目录", dir.getAbsolutePath()));
                for (String f : new String[]{"api.idx", "api.meta", "limits.tsv",
                                             "tiers.tsv", "bash.tsv"}) {
                    java.io.File x = new java.io.File(dir, f);
                    sb.append(Shell.kv(f, x.isFile() ? x.length() + " B" : "缺失"));
                }
                sb.append(Shell.kv("anbash", com.seltran.data.AnbashRunner.available(ctx)
                        ? "可用" : com.seltran.data.AnbashRunner.whyUnavailable(ctx)));
                return sb.toString();
            }
            if (sub.equals("check")) {
                String kw = Shell.need(argv, 1, usage());
                return check(idx, kw);
            }
            switch (sub) {
                case "stats":
                case "meta":
                    return idx.stats();
                case "class":
                case "cls":
                    return idx.cls(arg(argv, 1), opt(argv, "--layer"), opt(argv, "--api"),
                            intOpt(argv, "--limit", 100));
                case "sig":
                case "member":
                    return idx.sig(arg(argv, 1), opt(argv, "--layer"), opt(argv, "--api"),
                            intOpt(argv, "--limit", 100));
                case "limits":
                    return idx.limits(arg(argv, 1), opt(argv, "--tier"));
                case "tiers":
                    return idx.tiers();
                case "bash":
                    return idx.bash(arg(argv, 1), opt(argv, "--kind"));
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        /**
         * `api check <名字>` 的完整判定。
         *
         * <h3>为什么不能只查一次</h3>
         * 索引里 fqcn 是 `android.provider.Settings.Secure`，sig 是
         * `field public static final String DEFAULT_INPUT_METHOD = ...`。
         * 人和模型习惯写 `Settings.Secure.DEFAULT_INPUT_METHOD` —— 容器 + 成员连写。
         * 这个词在 fqcn 和 sig 里都不连续出现（check 用的是词边界匹配，
         * 不是子串），于是明明存在的字段被判成「名字记错」。
         * 实测 `Settings.Secure.DEFAULT_INPUT_METHOD` 就是这么被冤的。
         *
         * <h3>兜底顺序</h3>
         *   1. 原样查
         *   2. 逐级剥掉前面的包/类段（`Secure.DEFAULT_INPUT_METHOD` →
         *      `DEFAULT_INPUT_METHOD`），第一个命中的就是答案
         *   3. 全败 → 按成员名给近似候选 + 说明可接受的写法
         */
        private static String check(SelapiIndex idx, String raw) {
            SelapiIndex.CheckResult r = idx.check(raw);
            if (r.compilable) return r.text;

            String used = null;
            SelapiIndex.CheckResult ok = null;
            for (String v : variants(raw)) {
                SelapiIndex.CheckResult r2 = idx.check(v);
                if (r2.compilable) { used = v; ok = r2; break; }
            }
            if (ok != null) {
                return ok.text
                        + "  · 原样 `" + raw + "` 不直接命中（容器+成员连写的复合名）\n"
                        + "    按 `" + used + "` 判定：public 可编译。\n";
            }

            StringBuilder sb = new StringBuilder(r.text);
            if (r.hits == 0) {
                sb.append("  ⚠ 名字本身 0 命中 —— 是写法/记错，不是权限问题。\n");
                String member = lastSeg(raw);
                if (!member.equals(raw) && member.length() >= 4) {
                    String near = idx.sig(member, "public", null, 5);
                    StringBuilder lines = new StringBuilder();
                    int shown = 0;
                    for (String ln : near.split("\n")) {
                        if (ln.indexOf('|') < 0) continue;
                        if (shown++ >= 5) break;
                        lines.append("    ").append(ln).append('\n');
                    }
                    if (lines.length() > 0) {
                        sb.append("  按成员名 `").append(member).append("` 在 public 层找到的近似项:\n")
                          .append(lines);
                    }
                }
                sb.append("  可接受的写法: Settings / Settings.Secure / Settings.Secure.<成员> / 全限定名\n");
            }
            throw new Shell.CmdException("public 层不可编译：\n" + sb
                    + "  → 换成 public 层存在的等价 API，或改用反射/公开替代方案");
        }

        /** 复合名字的候选写法：逐级剥掉前段，外加 $ 形式的容器。 */
        private static java.util.List<String> variants(String raw) {
            java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
            String s = raw.trim().replace('$', '.');
            String[] seg = s.split("\\.");
            if (seg.length <= 1) return new java.util.ArrayList<>(out);
            for (int i = 1; i < seg.length; i++) {
                StringBuilder sb = new StringBuilder();
                for (int j = i; j < seg.length; j++) {
                    if (j > i) sb.append('.');
                    sb.append(seg[j]);
                }
                out.add(sb.toString());
            }
            // 容器写成 a$b 的形态（旧索引/嵌套类写法）
            if (seg.length > 2) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < seg.length - 1; i++) {
                    if (i > 0) sb.append('$');
                    sb.append(seg[i]);
                }
                out.add(sb.toString());
            }
            return new java.util.ArrayList<>(out);
        }

        private static String lastSeg(String raw) {
            int dot = Math.max(raw.lastIndexOf('.'), raw.lastIndexOf('$'));
            return dot >= 0 && dot < raw.length() - 1 ? raw.substring(dot + 1) : raw;
        }

        /** 子命令之后第一个非选项参数。 */
        private static String arg(String[] a, int from) {
            for (int i = from; i < a.length; i++) {
                if (a[i].startsWith("--")) { i++; continue; }
                return a[i];
            }
            return null;
        }

        private static String opt(String[] a, String key) {
            for (int i = 0; i + 1 < a.length; i++) {
                if (a[i].equals(key)) return a[i + 1];
            }
            return null;
        }

        private static int intOpt(String[] a, String key, int def) {
            String v = opt(a, key);
            if (v == null) return def;
            try {
                int n = Integer.parseInt(v);
                return n > 0 ? n : def;
            } catch (NumberFormatException e) {
                return def;
            }
        }
    }
}
