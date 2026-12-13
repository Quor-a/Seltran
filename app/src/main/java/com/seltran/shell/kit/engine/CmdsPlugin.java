package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.data.OfficialPluginManager;
import com.seltran.data.PluginManager;

import java.io.File;
import java.util.List;

/**
 * {@code plugin} —— 通过插件自己的 API 与签名，在 shell 里直接操控两类插件。
 *
 * <h3>两条通道，不合并</h3>
 * <ul>
 *   <li><b>APK 插件</b>：独立安装的普通 APK，靠 manifest 里的
 *       {@code com.seltran.plugin} 被 {@link PluginManager} 认领，能力走 ContentProvider，
 *       工具名带 {@code plugin_} 前缀。</li>
 *   <li><b>官方插件</b>：与 Seltran <b>同签名</b>、装进应用私有目录，
 *       由 {@link OfficialPluginManager} 按签名指纹 + 入口声明预检后安装。</li>
 * </ul>
 * 用户已经明确裁定过「这是两种模式」—— 不能以任何名义把一条说成另一条。
 *
 * <h3>为什么命令层不自己存插件状态</h3>
 * 列表、启用位、工具表、签名指纹全部现场从两个 Manager 读。命令层一旦缓存，
 * 用户在设置页刚关掉的插件在这里还显示启用 —— 那就是「同一份事实写两遍」的老毛病。
 *
 * <h3>线程</h3>
 * {@code call / exec / tools / install / official probe} 都是跨进程或文件 IO，
 * 会阻塞。SeltranShellEngine 已把整条工具链串行化并放在工作线程；
 * 交互终端里的长调用由引擎的超时护栏兜着。
 */
public final class CmdsPlugin {

    private CmdsPlugin() { }

    public static void register(Shell sh) {
        sh.register(new CmdPlugin());
    }

    static class CmdPlugin implements Shell.Command {
        public String name() { return "plugin"; }

        public String desc() { return "★ 查/调 APK 插件与同签名官方插件（两条通道分开）"; }

        public String usage() {
            return "plugin list [--tools]                已安装的 APK 插件（默认不拉工具表）\n"
                 + "plugin enabled                       只看启用中的插件\n"
                 + "plugin tools [包名]                   能力 Provider 声明的工具；给包名只看一个\n"
                 + "plugin call <包名> <工具> <argsJson>   直调插件工具（跨进程，同步）\n"
                 + "plugin exec <全名> <argsJson>         按 AI 工具全名调用（plugin_ 前缀那条路）\n"
                 + "plugin on|off <包名>                  启用 / 停用（写的是设置页同一份开关）\n"
                 + "plugin install <apk路径>              按普通 APK 插件交给系统安装器\n"
                 + "plugin uninstall <包名>               打开系统卸载确认\n"
                 + "plugin launch <包名>                  拉起插件入口 Activity\n"
                 + "plugin defs                           全部启用插件的 OpenAI function 定义 JSON\n"
                 + "plugin contract                       插件契约原文（给开发者）\n"
                 + "\n"
                 + "官方插件（同签名，装进应用私有目录，另一条通道）:\n"
                 + "plugin official                       已装官方插件\n"
                 + "plugin official probe <apk路径>        装前预检：签名/入口/元数据\n"
                 + "plugin official install <apk路径>     签名通过才原子安装\n"
                 + "plugin official uninstall <包名>      移除记录与私有目录\n"
                 + "plugin sig                            本机签名指纹（预检的「钥匙」）\n"
                 + "\n"
                 + "例:\n"
                 + "  plugin list --tools\n"
                 + "  plugin call com.xxx.weather get_weather '{\"city\":\"北京\"}'\n"
                 + "  plugin official probe /sdcard/Download/foo.apk\n"
                 + "\n"
                 + "注: 签名不符不是「非法包」—— probe 会标 legacy，让它走普通 APK 插件那条路。";
        }

        public String exec(String[] argv, Shell sh) {
            Context ctx = sh.context();
            if (argv.length == 0) return usage();
            String sub = argv[0];

            switch (sub) {
                case "list":
                    return listApk(ctx, has(argv, "--tools"));
                case "enabled":
                    return listEnabled(ctx);
                case "tools":
                    return tools(ctx, firstAfter(argv, 0));
                case "call": {
                    String pkg = Shell.need(argv, 1, usage());
                    String tool = Shell.need(argv, 2, usage());
                    String args = joinFrom(argv, 3);
                    if (args.isEmpty()) args = "{}";
                    return PluginManager.INSTANCE.callTool(ctx, pkg, tool, args);
                }
                case "exec": {
                    String full = Shell.need(argv, 1, usage());
                    String args = joinFrom(argv, 2);
                    if (args.isEmpty()) args = "{}";
                    return PluginManager.INSTANCE.execute(ctx, full, args);
                }
                case "on":
                case "off": {
                    String pkg = Shell.need(argv, 1, usage());
                    PluginManager.INSTANCE.setEnabled(ctx, pkg, sub.equals("on"));
                    // 回读，不报「我刚写了什么」—— 写的和生效的可能是两回事
                    return "✔ " + pkg + " 启用=" + PluginManager.INSTANCE.isEnabled(ctx, pkg);
                }
                case "install": {
                    String path = Shell.need(argv, 1, usage());
                    File f = new File(path);
                    if (!f.isFile()) throw new Shell.CmdException("文件不存在: " + path);
                    return PluginManager.INSTANCE.installFile(ctx, f.getAbsolutePath());
                }
                case "uninstall":
                    return PluginManager.INSTANCE.uninstall(ctx, Shell.need(argv, 1, usage()));
                case "launch":
                    return PluginManager.INSTANCE.launch(ctx, Shell.need(argv, 1, usage()));
                case "defs": {
                    String json = PluginManager.INSTANCE.definitionsJson(ctx).toString();
                    return json.isEmpty() ? "（没有启用中的插件工具）" : json;
                }
                case "contract":
                    return PluginManager.INSTANCE.contractDoc();
                case "official":
                    return official(ctx, argv);
                case "sig":
                    return signatures(ctx);
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        // ── APK 插件 ──

        private String listApk(Context ctx, boolean loadTools) {
            List<PluginManager.Plugin> ps = PluginManager.INSTANCE.list(ctx, loadTools);
            if (ps.isEmpty()) {
                return "（没有 APK 插件）\n认领条件：manifest 里声明 com.seltran.plugin。\n"
                     + "看契约: plugin contract";
            }
            StringBuilder sb = new StringBuilder();
            sb.append("APK 插件 ").append(ps.size()).append(" 个");
            if (!loadTools) sb.append("（未拉工具表；加 --tools 才会跨进程读取）");
            sb.append('\n');
            for (PluginManager.Plugin p : ps) {
                sb.append("  ").append(Shell.padW(p.getPkg(), 34))
                  .append(Shell.padW(p.getEnabled() ? "启用" : "停用", 6))
                  .append(p.getVersion()).append(" · ").append(p.getName()).append('\n');
                if (!p.getDesc().isEmpty()) {
                    sb.append("    ").append(p.getDesc()).append('\n');
                }
                sb.append("    桥接=").append(p.getHasBridge() ? p.getAuthority() : "无")
                  .append(" · 工具=").append(p.getToolCount());
                if (!p.getError().isEmpty()) sb.append(" · ").append(p.getError());
                sb.append('\n');
                if (loadTools) {
                    for (PluginManager.Tool t : p.getTools()) {
                        sb.append("      · ").append(t.getName())
                          .append(" — ").append(t.getDescription()).append('\n');
                    }
                }
            }
            return trimTail(sb.toString());
        }

        private String listEnabled(Context ctx) {
            List<PluginManager.Plugin> ps = PluginManager.INSTANCE.listEnabled(ctx);
            if (ps.isEmpty()) return "（没有启用中的 APK 插件）";
            StringBuilder sb = new StringBuilder("启用中的 APK 插件 ").append(ps.size()).append(" 个：\n");
            for (PluginManager.Plugin p : ps) {
                sb.append("  ").append(p.getPkg()).append(" · ").append(p.getName())
                  .append(" · ").append(p.getToolCount()).append(" 个工具\n");
            }
            return trimTail(sb.toString());
        }

        private String tools(Context ctx, String pkg) {
            List<PluginManager.Plugin> ps = PluginManager.INSTANCE.list(ctx, true);
            StringBuilder sb = new StringBuilder();
            int shown = 0;
            for (PluginManager.Plugin p : ps) {
                if (pkg != null && !pkg.isEmpty() && !p.getPkg().equals(pkg)) continue;
                sb.append("【").append(p.getName()).append(" · ").append(p.getPkg()).append("】");
                if (!p.getError().isEmpty()) sb.append(" — ").append(p.getError());
                sb.append('\n');
                for (PluginManager.Tool t : p.getTools()) {
                    sb.append("  ").append(Shell.padW(t.getName(), 28)).append(t.getDescription()).append('\n');
                    shown++;
                }
            }
            if (shown == 0) {
                return pkg == null ? "（插件没有声明任何工具）"
                        : "没找到插件 " + pkg + "，或它没有工具（plugin list --tools 看原因）";
            }
            sb.append("共 ").append(shown).append(" 个工具；调用: plugin call <包名> <工具> '<argsJson>'\n");
            return sb.toString();
        }

        // ── 同签名官方插件 ──

        private String official(Context ctx, String[] argv) {
            String op = argv.length > 1 ? argv[1] : "list";
            switch (op) {
                case "list":
                    return officialList(ctx);
                case "probe": {
                    String path = Shell.need(argv, 2, usage());
                    OfficialPluginManager.Probe p = OfficialPluginManager.INSTANCE.probe(ctx, path);
                    StringBuilder sb = new StringBuilder();
                    sb.append(p.getOk() ? "✔ 可装为官方插件" : "✘ 不是官方插件")
                      .append("\n").append(p.getReason().isEmpty() ? "" : (p.getReason() + "\n"));
                    if (!p.getPkg().isEmpty()) sb.append(Shell.kv("包名", p.getPkg()));
                    if (!p.getName().isEmpty()) sb.append(Shell.kv("名称", p.getName()));
                    if (!p.getVersion().isEmpty()) sb.append(Shell.kv("版本", p.getVersion()));
                    if (!p.getEntry().isEmpty()) sb.append(Shell.kv("入口", p.getEntry()));
                    if (p.getLegacy()) {
                        sb.append("→ 另一种模式：普通 APK 插件，路径 plugin install <apk>\n");
                    }
                    return trimTail(sb.toString());
                }
                case "install": {
                    String path = Shell.need(argv, 2, usage());
                    File f = new File(path);
                    if (!f.isFile()) throw new Shell.CmdException("文件不存在: " + path);
                    OfficialPluginManager.Probe p =
                            OfficialPluginManager.INSTANCE.install(ctx, f.getAbsolutePath());
                    StringBuilder sb = new StringBuilder();
                    sb.append(p.getOk() ? "✔ 已安装官方插件" : "✘ 安装未完成");
                    if (!p.getReason().isEmpty()) sb.append("：").append(p.getReason());
                    sb.append('\n');
                    if (!p.getPkg().isEmpty()) sb.append(Shell.kv("包名", p.getPkg()));
                    if (p.getLegacy()) sb.append("→ 签名不符，请走 plugin install（普通 APK 插件通道）\n");
                    return trimTail(sb.toString());
                }
                case "uninstall": {
                    String pkg = Shell.need(argv, 2, usage());
                    OfficialPluginManager.INSTANCE.uninstall(ctx, pkg);
                    return "✔ 已移除官方插件 " + pkg + "（记录与私有目录）";
                }
                default:
                    throw new Shell.CmdException("未知官方插件子命令: " + op + "\n" + usage());
            }
        }

        private String officialList(Context ctx) {
            List<OfficialPluginManager.Plugin> ps = OfficialPluginManager.INSTANCE.list(ctx);
            if (ps.isEmpty()) {
                return "（没有同签名官方插件）\n装前先 plugin official probe <apk> 看签名与入口。";
            }
            StringBuilder sb = new StringBuilder("同签名官方插件 ").append(ps.size()).append(" 个：\n");
            for (OfficialPluginManager.Plugin p : ps) {
                sb.append("  ").append(Shell.padW(p.getPkg(), 30))
                  .append(p.getVersion()).append(" · ").append(p.getName())
                  .append(p.getExists() ? "" : "  ⚠ APK 文件已不在").append('\n');
                sb.append("    入口=").append(p.getEntry()).append(" · 安装于 ")
                  .append(new java.util.Date(p.getInstalledAt())).append('\n');
                sb.append("    sha256=").append(p.getApkSha256()).append('\n');
                if (!p.getDesc().isEmpty()) sb.append("    ").append(p.getDesc()).append('\n');
            }
            return trimTail(sb.toString());
        }

        private String signatures(Context ctx) {
            java.util.Set<String> sigs = OfficialPluginManager.INSTANCE.hostSignatures(ctx);
            if (sigs.isEmpty()) return "✘ 读不到本机签名（官方插件预检会因此拒绝安装）";
            StringBuilder sb = new StringBuilder("本机签名指纹 ").append(sigs.size()).append(" 枚：\n");
            for (String s : sigs) sb.append("  ").append(s).append('\n');
            sb.append("→ 只有这些签名能装成官方插件；其它签名走普通 APK 插件通道。\n");
            return sb.toString();
        }

        // ── 参数小工具 ──

        /** String.trimEnd() 是 Java 11 API，Android 低版本没有 —— 自己裁。 */
        private static String trimTail(String s) {
            int n = s.length();
            while (n > 0 && Character.isWhitespace(s.charAt(n - 1))) n--;
            return s.substring(0, n);
        }

        private static boolean has(String[] a, String key) {
            for (String s : a) if (s.equals(key)) return true;
            return false;
        }

        private static String firstAfter(String[] a, int from) {
            return a.length > from + 1 ? a[from + 1] : null;
        }

        /** 从下标起拼回一个参数；argsJson 里的空格靠引号在 tokenize 阶段保住。 */
        private static String joinFrom(String[] a, int from) {
            StringBuilder sb = new StringBuilder();
            for (int i = from; i < a.length; i++) {
                if (i > from) sb.append(' ');
                sb.append(a[i]);
            }
            return sb.toString();
        }
    }
}
