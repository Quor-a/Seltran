package com.seltran.shell.kit.engine;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * {@code web} —— 把内置浏览器的**完整自动化**接进 SeltranShell。
 *
 * <h3>不是重写一套 op</h3>
 * {@code BrowserAutomation.run} 已经是完整批量引擎：open / back / forward / reload /
 * wait / click / type / press / scroll / extract / links / forms / info / tab /
 * cert / tls / cookie / cache / ua / auth / download / net / console / crawl …
 * 而且它每一步动手前都会 resync 到当前活动标签的内核 —— 新建/切换标签后旧引擎会失效，
 * 「tab new 后紧跟 open 却开在旧标签」那个真机 bug 就是这么来的。
 * 这里只做两件事：把便捷命令翻成 actions JSON，把 JSON 原样交给它执行。
 * op 语义只有一份事实，命令层不复制。
 *
 * <h3>线程</h3>
 * run 内部 withContext(Dispatchers.Main)，主线程直接 runBlocking 会死锁 ——
 * 固定走 {@link BrowserBridge} 的 daemon 线程 + 90 秒上限。
 */
public final class CmdsWeb {

    private CmdsWeb() { }

    public static void register(Shell sh) {
        sh.register(new CmdWeb());
    }

    static class CmdWeb implements Shell.Command {
        public String name() { return "web"; }

        public String desc() { return "★ 浏览器完整自动化：打开/JS/点击/输入/滚动/标签/正文/网络/控制台/抓取"; }

        public String usage() {
            return "web <网址|搜索词>                 打开（不是网址就当搜索词）\n"
                 + "web open <网址|搜索词>           同上行\n"
                 + "web js <脚本>                   在当前活动标签执行 JS\n"
                 + "web click <选择器|文本>          点击（带选择器优先按选择器）\n"
                 + "web type <选择器> <文本> [enter] 输入；末尾 enter 表示回车提交\n"
                 + "web scroll <像素|选择器> [dy]    滚动（给选择器则滚到该元素）\n"
                 + "web text [选择器] [字数]         提取正文/元素文本\n"
                 + "web links|forms|info             页面链接 / 表单 / 结构信息\n"
                 + "web tab new [网址]|next|prev|close|list   标签管理\n"
                 + "web back|forward|reload|stop     导航\n"
                 + "web wait <毫秒>                  等待页面稳定\n"
                 + "web console [clear]              浏览器控制台日志\n"
                 + "web net [detail|har|clear]       网络请求与 HAR\n"
                 + "web crawl <抓取参数JSON>         结构化抓取（item/fields/next/pages）\n"
                 + "web raw <actionsJson>            ★ 完整透传：一次跑整批动作\n"
                 + "\n"
                 + "批量示例:\n"
                 + "  web raw '{\"actions\":[{\"op\":\"open\",\"url\":\"example.com\"},\n"
                 + "    {\"op\":\"wait\",\"ms\":1500},{\"op\":\"text\",\"chars\":2000}]}'\n"
                 + "\n"
                 + "返回是 BrowserAutomation 的 JSON：每步一个 {\"i\",\"op\",\"ok\",\"result\"}，\n"
                 + "单步失败只回 ok:false，不会废掉整批。截图 base64 在这里省略（避免灌满上下文）。\n"
                 + "一次调用尽量把相关步骤放进 web raw —— 比多次单步更稳、也更少往返。";
        }

        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) return usage();
            String sub = argv[0];
            try {
                JSONArray actions = new JSONArray();
                switch (sub) {
                    case "help":
                        return usage();

                    // 直接给网址/搜索词 = open
                    case "open": {
                        String target = joined(argv, 1);
                        if (target.isEmpty()) throw new Shell.CmdException("缺少网址或搜索词");
                        actions.put(op("open").put("url", target));
                        break;
                    }
                    case "js":
                    case "eval": {
                        String script = joined(argv, 1);
                        if (script.isEmpty()) throw new Shell.CmdException("缺少 JS 脚本");
                        actions.put(op("js").put("script", script));
                        break;
                    }
                    case "click": {
                        String target = joined(argv, 1);
                        if (target.isEmpty()) throw new Shell.CmdException("缺少选择器或文本");
                        JSONObject a = op("click");
                        // 看起来像 CSS 选择器就走 selector，否则当可见文本点
                        if (target.startsWith("#") || target.startsWith(".")
                                || target.startsWith("[") || target.matches("^[a-zA-Z][\\w-]*$")) {
                            a.put("selector", target);
                        } else {
                            a.put("text", target);
                        }
                        actions.put(a);
                        break;
                    }
                    case "type": {
                        String selector = Shell.need(argv, 1, usage());
                        String text = Shell.need(argv, 2, usage());
                        JSONObject a = op("type").put("selector", selector).put("value", text);
                        for (int i = 3; i < argv.length; i++) {
                            if (argv[i].equals("enter")) a.put("enter", true);
                        }
                        actions.put(a);
                        break;
                    }
                    case "scroll": {
                        String first = Shell.need(argv, 1, usage());
                        JSONObject a = op("scroll");
                        if (argv.length > 2) {
                            a.put("selector", first);
                            a.put("dy", parseInt(argv[2]));
                        } else {
                            a.put("dy", parseInt(first));
                        }
                        actions.put(a);
                        break;
                    }
                    case "text":
                    case "extract": {
                        JSONObject a = op("extract");
                        if (argv.length > 1 && !isInt(argv[1])) a.put("selector", argv[1]);
                        int from = argv.length > 1 && !isInt(argv[1]) ? 2 : 1;
                        if (argv.length > from) a.put("chars", parseInt(argv[from]));
                        actions.put(a);
                        break;
                    }
                    case "links":
                    case "forms":
                        actions.put(op(sub));
                        break;
                    case "info":
                        actions.put(op("info").put("detail",
                                argv.length > 1 ? argv[1] : "info"));
                        break;
                    case "tab": {
                        String what = argv.length > 1 ? argv[1] : "list";
                        JSONObject a = op("tab").put("tab", what);
                        if (what.equals("new") && argv.length > 2) a.put("url", joined(argv, 2));
                        actions.put(a);
                        break;
                    }
                    case "back": case "forward": case "reload": case "stop": case "wait":
                    case "console": case "net": {
                        JSONObject a = op(sub);
                        if (sub.equals("wait")) {
                            a.put("ms", argv.length > 1 ? parseInt(argv[1]) : 1200);
                        } else if (argv.length > 1) {
                            // 子命令必须放 do 字段：BrowserAutomation 只认 do/sub。
                            // 旧实现塞 detail，`web console clear`/`web net har` 被当 list 执行 —— 命令静默失效。
                            a.put("do", argv[1]);
                        }
                        actions.put(a);
                        break;
                    }
                    case "crawl": {
                        String json = joined(argv, 1);
                        if (json.isEmpty()) throw new Shell.CmdException("缺少抓取参数 JSON（item/fields/next/pages）");
                        JSONObject a = new JSONObject(json);
                        a.put("op", "crawl");
                        actions.put(a);
                        break;
                    }
                    case "raw": {
                        String json = joined(argv, 1);
                        if (json.isEmpty()) throw new Shell.CmdException("缺少 actions JSON");
                        JSONObject root = new JSONObject(json);
                        JSONArray raw = root.optJSONArray("actions");
                        if (raw == null || raw.length() == 0) {
                            throw new Shell.CmdException("actions 必须是非空数组");
                        }
                        actions = raw;
                        break;
                    }
                    default:
                        // 没写子命令且第一个 token 看着像网址/搜索词 → 打开
                        if (sub.startsWith("http") || sub.contains(".") || sub.contains(" ")) {
                            actions.put(op("open").put("url", joined(argv, 0)));
                            break;
                        }
                        throw new Shell.CmdException("未知浏览器动作: " + sub + "\n" + usage());
                }
                return clean(BrowserBridge.run(new JSONObject().put("actions", actions).toString()));
            } catch (JSONException e) {
                throw new Shell.CmdException("参数 JSON 写错了：" + e.getMessage()
                        + "\n用 web raw '{\"actions\":[...]}' 时整段要是一个合法 JSON 对象");
            }
        }

        private static JSONObject op(String name) throws JSONException {
            return new JSONObject().put("op", name);
        }

        private static String joined(String[] a, int from) {
            StringBuilder sb = new StringBuilder();
            for (int i = from; i < a.length; i++) {
                if (i > from) sb.append(' ');
                sb.append(a[i]);
            }
            return sb.toString();
        }

        private static boolean isInt(String s) {
            try { Integer.parseInt(s); return true; } catch (NumberFormatException e) { return false; }
        }

        private static int parseInt(String s) {
            try { return Integer.parseInt(s); }
            catch (NumberFormatException e) { throw new Shell.CmdException("参数必须是整数，收到: " + s); }
        }

        /**
         * 截图 base64 会灌满上下文（一张图几十万字符），在这里换成长度说明。
         * 想真拿图请用对话里的 browser 工具——它走 ToolOutcome.imageBase64 图片通道。
         */
        private static String clean(String json) {
            try {
                JSONObject o = new JSONObject(json);
                if (o.has("screenshot")) {
                    String s = String.valueOf(o.get("screenshot"));
                    if (s.length() > 200) {
                        o.put("screenshot", "[PNG base64 " + s.length() + " 字符，已省略；用 browser 工具取图]");
                    }
                }
                json = o.toString();
            } catch (Exception ignored) {
                // 不是 JSON 就原样回，不吞 BrowserAutomation 的错误文本
            }
            if (json.length() > 20_000) {
                return json.substring(0, 20_000) + "\n…[输出已截断 " + (json.length() - 20_000) + " 字符]";
            }
            return json;
        }
    }
}
