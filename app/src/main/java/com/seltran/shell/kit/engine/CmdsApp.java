package com.seltran.shell.kit.engine;

import com.seltran.data.OfficialPluginManager;
import com.seltran.net.ToolCatalog;
import com.seltran.net.ToolDispatch;

import java.util.List;

/**
 * {@code app} —— 从 shell 里看 Seltran 自己，并按同一套分发调它自己的工具。
 *
 * <h3>这不等于把 shell 变成另一个工具系统</h3>
 * 工具定义、来源分组、授权状态全部现读 {@link ToolCatalog}，
 * 执行走 {@link ToolDispatch#executeForShell} —— 与 AI、语音、自动化走的是同一个
 * 分发入口，因此「AI 能调的工具，shell 不经过 AI 也能调」。这里不另建工具表，
 * 也不复制一份「我觉得用户开了哪些工具」。
 *
 * <h3>递归闸</h3>
 * 明确拒绝 {@code app call seltranshell …}：否则会形成
 * Tools → SeltranShellEngine → Shell → app call → Tools 的无限套娃。
 * 要在 shell 里跑 shell 命令，直接写下一条命令就行，不需要绕一圈。
 */
public final class CmdsApp {

    private CmdsApp() { }

    public static void register(Shell sh) {
        sh.register(new CmdApp());
    }

    static class CmdApp implements Shell.Command {
        public String name() { return "app"; }

        public String desc() { return "★ 看 Seltran 自身：构建身份/工具来源/授权，调它自己的工具"; }

        public String usage() {
            return "app info                       包名/版本/构建戳/ABI/SDK/签名指纹\n"
                 + "app sources                    工具来源面板的同款列表（含未就绪原因）\n"
                 + "app tools [源id]               某来源的工具名；不给就列全部来源的工具数\n"
                 + "app call <工具名> <argsJson>    经统一分发执行工具（与 AI 同一套：13 工具族全部可达）\n"
                 + "\n"
                 + "覆盖: 内置(builtin) + 手机(phone) + 多媒体(media) + 浏览器(browser) + 语音(speak)\n"
                 + "      + 提醒/文档/自动化/KaleidoBox/SeltranBox/MCP/连接器/插件 + 子任务(delegate_task)。\n"
                 + "      即 app tools 里列得出的工具，app call 都能调，不依赖 AI 会话。\n"
                 + "注: app call 不接受 seltranshell 自身工具 —— 那会形成工具调用死循环。\n"
                 + "    看本机插件用 plugin；看虚拟屏用 screen；跑 shell 命令直接写命令。";
        }

        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) return usage();
            String sub = argv[0];
            switch (sub) {
                case "info":
                    return info(sh);
                case "sources":
                    return sources(sh);
                case "tools":
                    return tools(sh, argv.length > 1 ? argv[1] : null);
                case "call": {
                    String name = Shell.need(argv, 1, usage());
                    if (name.equals("seltranshell")) {
                        throw new Shell.CmdException(
                                "拒绝递归调用 seltranshell 工具\n"
                                + "  要跑 shell 命令就直接写（如 settings get global adb_enabled），"
                                + "不必套一层 app call");
                    }
                    String args = joinFrom(argv, 2);
                    if (args.isEmpty()) args = "{}";
                    return ToolDispatch.INSTANCE.executeForShell(sh.context(), name, args);
                }
                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        private String info(Shell sh) {
            StringBuilder sb = new StringBuilder("Seltran 自身：\n");
            sb.append(Shell.kv("包名", com.seltran.BuildConfig.APPLICATION_ID));
            sb.append(Shell.kv("版本", com.seltran.BuildConfig.VERSION_NAME
                    + " (" + com.seltran.BuildConfig.VERSION_CODE + ")"));
            sb.append(Shell.kv("构建戳", com.seltran.BuildConfig.BUILD_STAMP));
            sb.append(Shell.kv("Android", android.os.Build.VERSION.RELEASE
                    + " / API " + android.os.Build.VERSION.SDK_INT));
            sb.append(Shell.kv("ABI", String.join(",", android.os.Build.SUPPORTED_ABIS)));
            java.util.Set<String> sigs =
                    OfficialPluginManager.INSTANCE.hostSignatures(sh.context());
            sb.append(Shell.kv("自身签名", sigs.isEmpty() ? "读不到"
                    : String.join(",", sigs)));
            // 口径唯一：SeltranShellEngine.commandStats 同时给出总数与 AI 可调数，
            // 免得这里报 115、priv check 报 109，看着像少了一半命令。
            sb.append(Shell.kv("已注册命令",
                    com.seltran.shell.kit.SeltranShellEngine.INSTANCE.commandStats(sh)));
            sb.append("→ 构建戳可与 APK 内 BuildConfig.BUILD_STAMP 对照，确认装的是哪一版。\n");
            return sb.toString().trim();
        }

        private String sources(Shell sh) {
            List<ToolCatalog.SourceInfo> ss = ToolCatalog.INSTANCE.sources(sh.context());
            if (ss.isEmpty()) return "（没有可用的工具来源）";
            StringBuilder sb = new StringBuilder("工具来源 ").append(ss.size()).append(" 组：\n");
            for (ToolCatalog.SourceInfo s : ss) {
                sb.append("  ").append(Shell.padW(s.getId(), 22))
                  .append(Shell.padW(s.getGroup(), 10))
                  .append(s.getReady() ? "就绪" : "未就绪")
                  .append(" · ").append(s.getCount()).append(" 个工具 — ").append(s.getName())
                  .append('\n');
                if (!s.getDetail().isEmpty()) sb.append("    ").append(s.getDetail()).append('\n');
            }
            sb.append("→ 这是设置页「工具授权」的同款分组；app tools <源id> 看具体工具名。\n");
            return sb.toString().trim();
        }

        private String tools(Shell sh, String sourceId) {
            List<ToolCatalog.SourceInfo> ss = ToolCatalog.INSTANCE.sources(sh.context());
            StringBuilder sb = new StringBuilder();
            int total = 0;
            for (ToolCatalog.SourceInfo s : ss) {
                if (sourceId != null && !sourceId.isEmpty() && !s.getId().equals(sourceId)) continue;
                sb.append("【").append(s.getId()).append(" · ").append(s.getName()).append("】")
                  .append(s.getReady() ? "" : "（未就绪）").append('\n');
                for (String n : s.getToolNames()) {
                    sb.append("  ").append(n).append('\n');
                    total++;
                }
            }
            if (total == 0) {
                return sourceId == null ? "（没有工具）"
                        : "没找到来源 " + sourceId + "（app sources 看可用 id）";
            }
            sb.append("共 ").append(total).append(" 个工具；调用: app call <工具名> '<argsJson>'\n");
            return sb.toString();
        }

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
