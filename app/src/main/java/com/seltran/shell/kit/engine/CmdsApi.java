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
                SelapiIndex.CheckResult r = idx.check(kw);
                // 不可编译时用异常把非零退出码带进工具循环：AI 必须看见「编译不了」
                if (!r.compilable) {
                    throw new Shell.CmdException("public 层不可编译：\n" + r.text
                            + "  → 换成 public 层存在的等价 API，或改用反射/公开替代方案");
                }
                return r.text;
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
