package com.seltran.shell.kit.engine;

import android.content.Context;

import com.seltran.auto.schedule.AutomationTask;
import com.seltran.auto.schedule.AutomationTaskStore;
import com.seltran.auto.wf.data.WorkflowRepository;
import com.seltran.auto.wf.executor.WorkflowEngine;
import com.seltran.browser.BrowserHub;
import com.seltran.core.model.SeltranFunctionModelConfigRepository;
import com.seltran.core.model.SeltranFunctionModelBinding;
import com.seltran.core.model.SeltranFunctionType;
import com.seltran.core.model.SeltranModelConfig;
import com.seltran.core.model.SeltranModelConfigRepository;
import com.seltran.data.Proactive;
import com.seltran.data.SkillManager;
import com.seltran.data.SubAgentManager;
import com.seltran.net.McpManager;
import com.seltran.net.ToolCatalog;
import com.seltran.net.VoiceTools;
import com.seltran.net.connector.ConnectorCatalog;
import com.seltran.net.connector.ConnectorCategory;
import com.seltran.seltranbox.SeltranBoxRuntime;
import com.seltran.shell.ShellPrivilege;

import org.json.JSONObject;

import java.io.File;
import java.util.List;
import java.util.Map;

/**
 * {@code hub} —— SeltranShell 与 Seltran 各子系统的统一接线。
 *
 * <h3>为什么是一个命令族而不是十条独立命令</h3>
 * 这些都是「Seltran 自己的子系统」同一个主题，用 {@code hub <子系统> <动作>}
 * 一层就能枚举全貌：忘了子系统叫什么也能直接敲 {@code hub} 看目录。
 * 已有独立命令的（screen / plugin / app / perm）不在这里重做，只在 help 末尾指路 ——
 * 同一份能力不写两遍。
 *
 * <h3>事实源纪律</h3>
 * 每条都现场读持有者：WorkflowRepository、McpManager、SkillManager、PackageStore……
 * 命令层不缓存任何状态。suspend 的（子代理、灵魂）走 {@link HubBridge} 的限时桥。
 *
 * <h3>密钥红线</h3>
 * apiKey / headerValue / OAuth token 一律只报「已配置 / 未配置」，绝不回显。
 * 终端输出会进对话历史 —— 一旦回显就等于把密钥写进会话记录。
 */
public final class CmdsHub {

    private CmdsHub() { }

    public static void register(Shell sh) {
        sh.register(new CmdHub());
    }

    static class CmdHub implements Shell.Command {
        public String name() { return "hub"; }

        public String desc() { return "★ Seltran 全子系统接线：浏览器/脚本匣/工作流/定时/ADB/MCP/技能/工具包/模型/子代理/远程/主动/语音/灵魂"; }

        public String usage() {
            return "hub                                  列出全部子系统\n"
                 + "hub browser [tabs]                    内置浏览器标签页与当前地址\n"
                 + "hub box [list]                        脚本匣运行时与已装脚本包\n"
                 + "hub flow [list|run <id>|export]       工作流\n"
                 + "hub task [list|rm <id>]               定时任务\n"
                 + "hub adb                               ADB/提权通道现状\n"
                 + "hub mcp [list]                        MCP 连接器（不回显鉴权头）\n"
                 + "hub skill [list|rm <id>]              技能\n"
                 + "hub kaleido [list]                    工具包运行时与已装包\n"
                 + "hub model                             主模型配置（密钥只报是否配置）\n"
                 + "hub fmodel                            功能模型配置（同上）\n"
                 + "hub agent [list|stop <id>|kill <id>]  子代理管理\n"
                 + "hub domain [list]                     官方连接器目录 + 已连域名\n"
                 + "hub proactive [status|log]            主动能力\n"
                 + "hub voice say <文本>                  语音播报（悬浮宠物共用 TTS）\n"
                 + "hub soul                              灵魂注入状态（不回显整段提示词）\n"
                 + "hub tools [list]                      全部工具来源与数量\n"
                 + "\n"
                 + "独立命令（这里不重复）：screen 虚拟屏 · plugin 插件 · app 自身与工具分发 ·\n"
                 + "perm 权限面 · bash 原生 shell · rga 全语料检索。\n"
                 + "调任何工具统一走: app call <工具名> '<argsJson>'";
        }

        public String exec(String[] argv, Shell sh) {
            Context ctx = sh.context();
            if (argv.length == 0) return index();
            if (argv[0].equals("help")) return usage();
            String sub = argv[0];
            switch (sub) {
                case "browser": return browser();
                case "box": return box(ctx);
                case "flow": return flow(argv);
                case "task": return task(ctx, argv);
                case "adb": return adb();
                case "mcp": return mcp(ctx);
                case "skill": return skill(ctx, argv);
                case "kaleido": return kaleido(ctx);
                case "model": return model(ctx);
                case "fmodel": return fmodel(ctx);
                case "agent": return agent(ctx, argv);
                case "domain": return domain(ctx);
                case "proactive": return proactive(ctx, argv);
                case "voice": return voice(ctx, argv);
                case "soul": return HubBridge.soul(ctx);
                case "tools": return tools(ctx);
                default:
                    throw new Shell.CmdException("未知子系统: " + sub + "\n" + usage());
            }
        }

        private String index() {
            return "Seltran 子系统接线（hub <子系统> [动作]）：\n"
                 + "  browser  box  flow  task  adb  mcp  skill  kaleido\n"
                 + "  model  fmodel  agent  domain  proactive  voice  soul  tools\n"
                 + "\n"
                 + "另有独立命令：screen（虚拟屏）plugin（插件）app（自身/工具分发）\n"
                 + "              perm（权限）bash（原生 shell）rga（全语料检索）\n"
                 + "全部工具调用统一入口：app call <工具名> '<argsJson>'\n"
                 + "详细用法：help hub";
        }

        // ── 浏览器 ──
        private String browser() {
            StringBuilder sb = new StringBuilder("内置浏览器：\n");
            sb.append(Shell.kv("标签数", BrowserHub.INSTANCE.getTabs().size()));
            sb.append(Shell.kv("当前索引", BrowserHub.INSTANCE.getActiveIndex()));
            com.seltran.browser.BrowserTab tab = BrowserHub.INSTANCE.getActiveTab();
            if (tab != null) {
                sb.append(Shell.kv("标题", tab.getTitle()));
                com.seltran.browser.BrowserEngine e = BrowserHub.INSTANCE.getActiveEngine();
                if (e != null) {
                    sb.append(Shell.kv("地址", e.getUrl()));
                    sb.append(Shell.kv("加载中", e.getLoading()));
                }
            }
            sb.append("→ 浏览/抓取走工具: app call browser '{\"actions\":[{\"op\":\"open\",\"url\":\"...\"},{\"op\":\"read\"}]}'\n");
            return trimTail(sb.toString());
        }

        // ── 脚本匣 ──
        private String box(Context ctx) {
            StringBuilder sb = new StringBuilder("脚本匣运行时：\n");
            sb.append(Shell.kv("引擎", SeltranBoxRuntime.ENGINE_NAME + " " + SeltranBoxRuntime.ENGINE_VERSION));
            sb.append(Shell.kv("运行时版本", SeltranBoxRuntime.RUNTIME_VERSION));
            sb.append(Shell.kv("schema", SeltranBoxRuntime.SCHEMA));
            sb.append(Shell.kv("包目录", SeltranBoxRuntime.INSTANCE.packagesDir(ctx).getAbsolutePath()));
            sb.append("已装清单：\n").append(SeltranBoxRuntime.INSTANCE.list(ctx).toString()).append('\n');
            sb.append("→ 运行脚本走工具: app call seltranbox '{\"action\":\"run\",\"name\":\"...\"}'\n");
            return trimTail(sb.toString());
        }

        // ── 工作流 ──
        private String flow(String[] argv) {
            if (argv.length > 1 && argv[1].equals("run")) {
                return "▶ " + WorkflowEngine.INSTANCE.run(Shell.need(argv, 2, usage()), java.util.Collections.emptyMap());
            }
            if (argv.length > 1 && argv[1].equals("export")) return WorkflowRepository.INSTANCE.exportAll();
            var all = WorkflowRepository.INSTANCE.getAll();
            if (all.isEmpty()) return "（没有工作流）";
            StringBuilder sb = new StringBuilder("工作流 ").append(all.size()).append(" 个：\n");
            for (var w : all) {
                sb.append("  ").append(Shell.padW(w.getId(), 30))
                  .append(Shell.padW(w.getLastStatus(), 10)).append(w.getName()).append('\n');
            }
            sb.append("运行: hub flow run <id> · 导出: hub flow export\n");
            return trimTail(sb.toString());
        }

        // ── 定时任务 ──
        private String task(Context ctx, String[] argv) {
            if (argv.length > 1 && (argv[1].equals("rm") || argv[1].equals("remove"))) {
                AutomationTaskStore.INSTANCE.remove(ctx, Shell.need(argv, 2, usage()));
                return "✔ 已删除定时任务";
            }
            List<AutomationTask> all = AutomationTaskStore.INSTANCE.load(ctx);
            if (all.isEmpty()) return "（没有定时任务）";
            StringBuilder sb = new StringBuilder("定时任务 ").append(all.size()).append(" 个：\n");
            for (AutomationTask t : all) {
                sb.append("  ").append(Shell.padW(t.getId(), 32))
                  .append(t.getEnabled() ? "启用" : "停用")
                  .append(" · ").append(t.getScheduleType())
                  .append(" · ").append(t.getTitle()).append('\n');
            }
            sb.append("删除: hub task rm <id> · 新建用自动化工具（app call）\n");
            return trimTail(sb.toString());
        }

        // ── ADB / 提权通道 ──
        private String adb() {
            StringBuilder sb = new StringBuilder(ShellPrivilege.INSTANCE.describe()).append('\n');
            for (ShellPrivilege.Channel c : ShellPrivilege.INSTANCE.channels()) {
                sb.append("  ").append(c.getReady() ? "✔" : "·")
                  .append(' ').append(c.getLabel()).append("：")
                  .append(c.getDetail()).append('\n');
            }
            sb.append("→ 以 shell/root 身份跑真命令走 seltranshell 的 exec 动作；\n")
              .append("  进程内直调与提权通道的 uid 边界不同，转述时别省略实际通道。\n");
            return trimTail(sb.toString());
        }

        // ── MCP（鉴权头不回显）──
        private String mcp(Context ctx) {
            List<McpManager.Connector> all = McpManager.INSTANCE.loadAll(ctx);
            if (all.isEmpty()) return "（没有 MCP 连接器）";
            StringBuilder sb = new StringBuilder("MCP 连接器 ").append(all.size()).append(" 个：\n");
            for (McpManager.Connector c : all) {
                sb.append("  ").append(Shell.padW(c.getId(), 26))
                  .append(c.getEnabled() ? "启用" : "停用")
                  .append(" · ").append(c.getName()).append('\n');
                sb.append("    url=").append(c.getUrl())
                  .append(" · 工具=").append(c.getToolsJson())
                  .append(" · 鉴权头=").append(c.getHeaderName().isEmpty() ? "无" : "已配置(不回显)")
                  .append('\n');
                if (!c.getLastError().isEmpty()) sb.append("    错误=").append(c.getLastError()).append('\n');
            }
            return trimTail(sb.toString());
        }

        // ── 技能 ──
        private String skill(Context ctx, String[] argv) {
            if (argv.length > 1 && (argv[1].equals("rm") || argv[1].equals("delete"))) {
                String id = Shell.need(argv, 2, usage());
                return SkillManager.INSTANCE.delete(ctx, id) ? "✔ 已删除技能 " + id : "✘ 没找到技能 " + id;
            }
            List<SkillManager.Skill> all = SkillManager.INSTANCE.list(ctx);
            if (all.isEmpty()) return "（没有技能）";
            StringBuilder sb = new StringBuilder("技能 ").append(all.size()).append(" 个：\n");
            for (SkillManager.Skill s : all) {
                sb.append("  ").append(Shell.padW(s.getId(), 26))
                  .append(s.getEnabled() ? "启用" : "停用")
                  .append(s.getHasScripts() ? " ·带脚本" : "")
                  .append(" · ").append(s.getName()).append(" — ").append(s.getDesc()).append('\n');
            }
            sb.append("删除: hub skill rm <id> · 组装后的提示词由 SkillEngine 注入对话\n");
            return trimTail(sb.toString());
        }

        // ── 工具包运行时 ──
        private String kaleido(Context ctx) {
            StringBuilder sb = new StringBuilder("KaleidoBox 工具包运行时：\n");
            List<kotlin.Triple<String, String, File>> ps =
                    com.seltran.kaleidobox.android.PackageStore.INSTANCE.scan(ctx);
            sb.append(Shell.kv("已装包", ps.size()));
            for (kotlin.Triple<String, String, File> p : ps) {
                sb.append("  ").append(p.getFirst()).append(' ').append(p.getSecond())
                  .append(" · ").append(p.getThird().getAbsolutePath()).append('\n');
            }
            sb.append("→ 包内工具经 ToolCatalog 暴露；调用仍走 app call。\n");
            return trimTail(sb.toString());
        }

        // ── 主模型配置（密钥遮蔽）──
        private String model(Context ctx) {
            SeltranModelConfig c = new SeltranModelConfigRepository(ctx).load();
            return "主模型配置：\n"
                 + Shell.kv("provider", c.getProvider())
                 + Shell.kv("model", c.getModel())
                 + Shell.kv("baseUrl", c.getBaseUrl())
                 + Shell.kv("apiKey", keyState(c.getApiKey()))
                 + Shell.kv("temperature", c.getTemperature())
                 + Shell.kv("maxTokens", c.getMaxTokens())
                 + Shell.kv("工具调用", c.getEnableTools())
                 + Shell.kv("完整工具集", c.getUseFullTools())
                 + Shell.kv("技能工具", c.getSkillToolsEnabled())
                 + Shell.kv("最大技能工具", c.getMaxSkillTools())
                 + Shell.kv("上下文窗口", c.getContextWindow())
                 + "→ 修改在「设置 › 模型与服务商」；这里只读，不回显密钥。";
        }

        // ── 功能模型配置（密钥遮蔽）──
        private String fmodel(Context ctx) {
            Map<SeltranFunctionType, SeltranFunctionModelBinding> m =
                    new SeltranFunctionModelConfigRepository(ctx).load();
            StringBuilder sb = new StringBuilder("功能模型配置：\n");
            for (Map.Entry<SeltranFunctionType, SeltranFunctionModelBinding> e : m.entrySet()) {
                SeltranFunctionModelBinding b = e.getValue();
                sb.append("  ").append(Shell.padW(e.getKey().name(), 24))
                  .append(b.getUseGlobal() ? "跟随主模型" : ("独立: " + b.getModel()))
                  .append(" · ").append(keyState(b.getApiKey())).append('\n');
            }
            sb.append("→ 独立模型可带自己的 baseUrl/key，这里一律只报是否配置。\n");
            return trimTail(sb.toString());
        }

        private static String keyState(String key) {
            return key == null || key.isEmpty() ? "未配置" : "已配置(不回显)";
        }

        // ── 子代理 ──
        private String agent(Context ctx, String[] argv) {
            if (argv.length > 1 && argv[1].equals("stop")) {
                SubAgentManager.INSTANCE.stop(Long.parseLong(Shell.need(argv, 2, usage())));
                return "✔ 已请求停止子代理";
            }
            if (argv.length > 1 && argv[1].equals("kill")) {
                SubAgentManager.INSTANCE.delete(ctx, Long.parseLong(Shell.need(argv, 2, usage())));
                return "✔ 已删除子代理任务";
            }
            return HubBridge.subAgents(ctx);
        }

        // ── 域名与远程连接 ──
        private String domain(Context ctx) {
            StringBuilder sb = new StringBuilder("域名与远程连接：\n");
            for (ConnectorCategory cat : ConnectorCatalog.INSTANCE.getCategories()) {
                sb.append("  分类 ").append(cat.getId()).append(" — ").append(cat.getLabel()).append('\n');
            }
            sb.append("  官方连接器候选 ").append(ConnectorCatalog.INSTANCE.getConnectors().size()).append(" 个\n");
            List<McpManager.Connector> live = McpManager.INSTANCE.loadAll(ctx);
            sb.append("  已配置远程 MCP ").append(live.size()).append(" 个：\n");
            for (McpManager.Connector c : live) {
                sb.append("    ").append(c.getId()).append(" — ").append(c.getUrl()).append('\n');
            }
            sb.append("→ 鉴权头/令牌一律不回显；连接动作走设置页或 connector 工具。\n");
            return trimTail(sb.toString());
        }

        // ── 主动能力 ──
        private String proactive(Context ctx, String[] argv) {
            if (argv.length > 1 && argv[1].equals("log")) {
                List<String> log = Proactive.INSTANCE.recentLog();
                if (log.isEmpty()) return "（主动能力还没有日志）";
                StringBuilder sb = new StringBuilder("主动能力最近日志：\n");
                for (String l : log) sb.append("  ").append(l).append('\n');
                return trimTail(sb.toString());
            }
            return Proactive.INSTANCE.statusText(ctx);
        }

        // ── 语音 / 悬浮宠物共用 TTS ──
        private String voice(Context ctx, String[] argv) {
            if (argv.length > 1 && argv[1].equals("say")) {
                String text = joinFrom(argv, 2);
                if (text.isEmpty()) throw new Shell.CmdException("缺少要播报的文本");
                try {
                    JSONObject args = new JSONObject();
                    args.put("action", "say");
                    args.put("text", text);
                    return String.valueOf(VoiceTools.INSTANCE.execute(
                            ctx, VoiceTools.SPEAK, args.toString()));
                } catch (Exception e) {
                    throw new Shell.CmdException("播报参数构造失败：" + e.getMessage());
                }
            }
            return "语音（悬浮宠物共用 TTS）：\n"
                 + "  hub voice say <文本>    播报一句话\n"
                 + "→ TTS 音源与宠物开关在「设置 › 语音与宠物」；宠物浮层是 UI 状态，"
                 + "这里不回显其视觉参数（没有公开查询 API）。";
        }

        // ── 全工具清单 ──
        private String tools(Context ctx) {
            List<ToolCatalog.SourceInfo> ss = ToolCatalog.INSTANCE.sources(ctx);
            StringBuilder sb = new StringBuilder("全部工具来源 ").append(ss.size()).append(" 组：\n");
            int total = 0;
            for (ToolCatalog.SourceInfo s : ss) {
                total += s.getCount();
                sb.append("  ").append(Shell.padW(s.getId(), 24))
                  .append(s.getReady() ? "就绪" : "未就绪")
                  .append(" · ").append(s.getCount()).append(" 个 · ").append(s.getName()).append('\n');
            }
            sb.append("合计 ").append(total).append(" 个工具。\n")
              .append("统一分发入口: app call <工具名> '<argsJson>'\n")
              .append("插件工具另有 plugin defs；MCP 工具见 hub mcp。\n");
            return trimTail(sb.toString());
        }

        /** String.trimEnd() 是 Java 11 API，Android 低版本没有。 */
        private static String trimTail(String s) {
            int n = s.length();
            while (n > 0 && Character.isWhitespace(s.charAt(n - 1))) n--;
            return s.substring(0, n);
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
