package com.seltran.shell.kit.engine;

import com.seltran.lib.core.tools.agent.ShowerShellBridge;

/**
 * {@code screen} —— 在工具循环里操控 Shower 后台虚拟屏。
 *
 * <h3>为什么要有这条命令</h3>
 * 虚拟屏之前只从「虚拟屏页面」和 PhoneAgent 的专用工具进得去，
 * SeltranShell 看不到它 —— 于是模型本来有能力用，却因为不熟悉那条独立通道而不用。
 * 这里把它的真实状态与操控接进同一条命令表。
 *
 * <h3>只转发，不另存状态</h3>
 * displayId / 画面尺寸 / 服务端错误全部现场从 {@link ShowerShellBridge} 读；
 * 命令层不维护「我以为屏幕开着」这种二手事实。
 *
 * <h3>同步问题的处理在桥里</h3>
 * Shower 的 suspend API 由 ShowerShellBridge 丢到专用线程 + 限时等待，
 * 这里只管解析参数与排版。别在这里开线程 —— 那会和引擎自己的串行锁打架。
 */
public final class CmdsScreen {

    private CmdsScreen() { }

    public static void register(Shell sh) {
        sh.register(new CmdScreen());
    }

    static class CmdScreen implements Shell.Command {
        public String name() { return "screen"; }

        public String desc() { return "★ 后台虚拟屏：状态/启停/分辨率/启动 App/点击滑动按键/截图"; }

        public String usage() {
            return "screen status                       现状（服务端错误 / displayId / 画面尺寸）\n"
                 + "screen start [宽 高 dpi]             起服务端 + 建屏（默认 720x1280 / 320）\n"
                 + "screen server on|off                 只启停服务端，不动屏幕\n"
                 + "screen display [宽 高 dpi]           只建屏（服务端已起时）\n"
                 + "screen launch <包名>                 在虚拟屏里启动 App\n"
                 + "screen tap <x> <y>                   点击\n"
                 + "screen swipe <x1> <y1> <x2> <y2> [毫秒]   滑动（默认 300ms）\n"
                 + "screen key <键码|名字>               按键（back/home/recent/enter/up/down/left/right/del/power）\n"
                 + "screen shot [文件名]                 截图存到 filesDir/shots（默认带时间戳）\n"
                 + "\n"
                 + "注: 显示与输入只在虚拟屏浮层里生效；输入前先 screen status 确认画面已就绪。\n"
                 + "    截图是虚拟屏的画面，不是物理屏幕截图。";
        }

        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) return usage();
            String sub = argv[0];
            switch (sub) {
                case "status":
                    if (argv.length > 1 && argv[1].equals("help")) return usage();
                    return ShowerShellBridge.status(sh.context());

                case "start": {
                    String s = ShowerShellBridge.serverStart(sh.context());
                    if (!s.startsWith("✔")) return s;
                    return s + "\n" + display(sh, argv, 1);
                }

                case "server": {
                    String op = Shell.need(argv, 1, usage());
                    if (op.equals("on")) return ShowerShellBridge.serverStart(sh.context());
                    if (op.equals("off")) return ShowerShellBridge.serverStop();
                    throw new Shell.CmdException("server 只认 on / off，收到: " + op);
                }

                case "display":
                    return display(sh, argv, 1);

                case "launch":
                    return ShowerShellBridge.launch(Shell.need(argv, 1, usage()));

                case "tap":
                    return ShowerShellBridge.tap(
                            Shell.needInt(argv, 1, usage()), Shell.needInt(argv, 2, usage()));

                case "swipe": {
                    int x1 = Shell.needInt(argv, 1, usage());
                    int y1 = Shell.needInt(argv, 2, usage());
                    int x2 = Shell.needInt(argv, 3, usage());
                    int y2 = Shell.needInt(argv, 4, usage());
                    long ms = argv.length > 5 ? parseLong(argv[5]) : 300L;
                    if (ms < 0 || ms > 10_000) throw new Shell.CmdException("时长应在 0~10000 毫秒");
                    return ShowerShellBridge.swipe(x1, y1, x2, y2, ms);
                }

                case "key": {
                    String k = Shell.need(argv, 1, usage());
                    Integer code = keyCode(k);
                    if (code == null) {
                        throw new Shell.CmdException("不认识的键名: " + k
                                + "\n可用: back/home/recent/enter/up/down/left/right/del/power，或直接给数字键码");
                    }
                    return ShowerShellBridge.key(code);
                }

                case "shot": {
                    String name = argv.length > 1 ? argv[1]
                            : ("screen-" + System.currentTimeMillis());
                    return ShowerShellBridge.screenshot(sh.context(), name);
                }

                default:
                    throw new Shell.CmdException("未知子命令: " + sub + "\n" + usage());
            }
        }

        /** display 的三个可选参数从 from 起取；不传就用安全默认。 */
        private static String display(Shell sh, String[] argv, int from) {
            int w = argvInt(argv, from, 720, 240, 4096);
            int h = argvInt(argv, from + 1, 1280, 240, 4096);
            int dpi = argvInt(argv, from + 2, 320, 96, 640);
            return ShowerShellBridge.display(sh.context(), w, h, dpi);
        }

        private static int argvInt(String[] argv, int idx, int def, int min, int max) {
            if (argv.length <= idx) return def;
            try {
                int v = Integer.parseInt(argv[idx]);
                if (v < min || v > max) throw new Shell.CmdException("参数应在 " + min + "~" + max + "，收到: " + v);
                return v;
            } catch (NumberFormatException e) {
                throw new Shell.CmdException("参数必须是整数，收到: " + argv[idx]);
            }
        }

        private static long parseLong(String s) {
            try {
                return Long.parseLong(s);
            } catch (NumberFormatException e) {
                throw new Shell.CmdException("参数必须是整数，收到: " + s);
            }
        }

        /** 常用键名 → Android KeyEvent 键码；其余给数字让调用方自己定。 */
        private static Integer keyCode(String name) {
            switch (name.toLowerCase(java.util.Locale.ROOT)) {
                case "home": return 3;
                case "back": return 4;
                case "recent": case "apps": return 187;
                case "enter": case "ok": return 66;
                case "up": return 19;
                case "down": return 20;
                case "left": return 21;
                case "right": return 22;
                case "del": case "delete": return 67;
                case "power": return 26;
                default:
                    try {
                        return Integer.valueOf(name);
                    } catch (NumberFormatException e) {
                        return null;
                    }
            }
        }
    }
}
