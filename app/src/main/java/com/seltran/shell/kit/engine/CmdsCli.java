package com.seltran.shell.kit.engine;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 标准 CLI 基础命令组（把 shell 从「一堆系统查询」补成「完整命令行」）。
 *
 * 全部基于 Shell 已有状态，不碰系统、不 fork 进程：
 *   env / export / unset  → Shell.vars()（持久化在 Prefs）
 *   which / man           → Shell.find() / helpFor()
 *   jobs                  → 当前后台任务（watch）
 *   history               → Shell.history()（已有，这里只增强）
 */
public final class CmdsCli {

    public static void register(Shell sh) {
        sh.register(new CmdEnv());
        sh.register(new CmdExport());
        sh.register(new CmdUnset());
        sh.register(new CmdWhich());
        sh.register(new CmdMan());
        sh.register(new CmdJobs());
    }

    // ==================================================================
    //  env — 查看环境变量
    // ==================================================================

    static class CmdEnv implements Shell.Command {
        public String name() { return "env"; }
        public String desc() { return "查看/筛选 shell 环境变量"; }
        public String usage() {
            return "env                列出全部变量（KEY=VALUE）\n"
                 + "env <前缀>          只列以该前缀开头的变量\n"
                 + "\n"
                 + "例:\n"
                 + "  env\n"
                 + "  export DEV=test\n"
                 + "  env DEV\n"
                 + "\n"
                 + "变量由 export 设置、unset 删除，重启 App 后仍在。";
        }
        public String exec(String[] argv, Shell sh) {
            Map<String, String> vars = sh.vars();
            String filter = argv.length > 0 ? argv[0] : "";
            StringBuilder sb = new StringBuilder();
            int n = 0;
            for (Map.Entry<String, String> e : vars.entrySet()) {
                if (!filter.isEmpty() && !e.getKey().startsWith(filter)) continue;
                sb.append(e.getKey()).append('=').append(e.getValue()).append('\n');
                n++;
            }
            if (n == 0) {
                return filter.isEmpty()
                        ? "（无变量）\n  用 export KEY=VALUE 设置，如 export DEV=test"
                        : "（没有以 " + filter + " 开头的变量）";
            }
            return sb.append("共 ").append(n).append(" 项").toString();
        }
    }

    // ==================================================================
    //  export — 设置环境变量
    // ==================================================================

    static class CmdExport implements Shell.Command {
        public String name() { return "export"; }
        public String desc() { return "设置 shell 环境变量（持久化）"; }
        public String usage() {
            return "export <KEY>=<VALUE>      设置变量\n"
                 + "export <KEY>             查看单个变量\n"
                 + "export                   列出全部变量（同 env）\n"
                 + "\n"
                 + "例:\n"
                 + "  export TARGET=wifi\n"
                 + "  export KEY=ro.build.version.release\n"
                 + "  sysprop get $KEY\n"
                 + "\n"
                 + "变量名须以字母或下划线开头，只含字母/数字/下划线。";
        }
        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) return new CmdEnv().exec(new String[0], sh);
            String arg = argv[0];
            int eq = arg.indexOf('=');
            if (eq < 0) {
                String v = sh.var(arg);
                return v == null ? "（未设置 " + arg + "）" : arg + "=" + v;
            }
            String key = arg.substring(0, eq);
            String val = arg.substring(eq + 1);
            // 支持把后续 token 拼进值（export MSG=hello world）
            for (int i = 1; i < argv.length; i++) val += " " + argv[i];
            if (!key.matches("[A-Za-z_][A-Za-z0-9_]*")) {
                throw new Shell.CmdException("变量名不合法: " + key + "\n用法: " + usage());
            }
            sh.setVar(key, val);
            return "✔ " + key + "=" + val;
        }
    }

    // ==================================================================
    //  unset — 删除环境变量
    // ==================================================================

    static class CmdUnset implements Shell.Command {
        public String name() { return "unset"; }
        public String desc() { return "删除 shell 环境变量"; }
        public String usage() {
            return "unset <KEY> [KEY2 ...]      删除一个或多个变量\n"
                 + "\n"
                 + "例:\n"
                 + "  unset TARGET\n"
                 + "  unset A B C";
        }
        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) throw new Shell.CmdException("缺少变量名\n用法: " + usage());
            StringBuilder sb = new StringBuilder();
            for (String key : argv) {
                String prev = sh.removeVar(key);
                sb.append(prev == null ? "· " + key + "（本就不存在）" : "✔ 已删除 " + key + "（原值 " + prev + "）").append('\n');
            }
            return sb.toString().replaceAll("\\s+$", "");
        }
    }

    // ==================================================================
    //  which — 定位命令
    // ==================================================================

    static class CmdWhich implements Shell.Command {
        public String name() { return "which"; }
        public String desc() { return "查命令是否存在、是不是别名、用法摘要"; }
        public String usage() {
            return "which <命令> [命令2 ...]      定位命令\n"
                 + "which -a                     列出全部内置命令\n"
                 + "\n"
                 + "例:\n"
                 + "  which sysprop\n"
                 + "  which dp                   # 查别名\n"
                 + "  which -a";
        }
        public String exec(String[] argv, Shell sh) {
            if (argv.length == 0) throw new Shell.CmdException("缺少命令名\n用法: " + usage());
            if (argv[0].equals("-a") || argv[0].equals("--all")) {
                StringBuilder sb = new StringBuilder("内置命令（" + sh.commandCount() + " 条）:\n");
                for (String n : sh.commands().keySet()) sb.append("  ").append(n).append('\n');
                if (!sh.aliases().isEmpty()) {
                    sb.append("别名（").append(sh.aliases().size()).append(" 条）:\n");
                    for (Map.Entry<String, String> e : sh.aliases().entrySet()) {
                        sb.append("  ").append(e.getKey()).append(" -> ").append(e.getValue()).append('\n');
                    }
                }
                return sb.toString().replaceAll("\\s+$", "");
            }
            StringBuilder sb = new StringBuilder();
            for (String name : argv) {
                String low = name.toLowerCase();
                Shell.Command c = sh.find(low);
                if (c != null) {
                    sb.append(low).append(": 内置命令 — ").append(c.desc()).append('\n');
                } else if (sh.aliases().containsKey(name)) {
                    sb.append(name).append(": 别名 -> ").append(sh.aliases().get(name)).append('\n');
                } else {
                    String guess = nearest(low, sh.commands().keySet());
                    sb.append(name).append(": 未找到");
                    if (guess != null) sb.append("（是不是 ").append(guess).append("？）");
                    sb.append('\n');
                }
            }
            return sb.toString().replaceAll("\\s+$", "");
        }
        private static String nearest(String input, java.util.Set<String> cands) {
            int best = Integer.MAX_VALUE; String guess = null;
            for (String c : cands) {
                int d = edit(input, c);
                if (d < best) { best = d; guess = c; }
            }
            return best <= Math.max(2, input.length() / 3) ? guess : null;
        }
        private static int edit(String a, String b) {
            int[][] dp = new int[a.length() + 1][b.length() + 1];
            for (int i = 0; i <= a.length(); i++) dp[i][0] = i;
            for (int j = 0; j <= b.length(); j++) dp[0][j] = j;
            for (int i = 1; i <= a.length(); i++) for (int j = 1; j <= b.length(); j++)
                dp[i][j] = Math.min(dp[i-1][j-1] + (a.charAt(i-1) == b.charAt(j-1) ? 0 : 1),
                        Math.min(dp[i-1][j] + 1, dp[i][j-1] + 1));
            return dp[a.length()][b.length()];
        }
    }

    // ==================================================================
    //  man — 命令手册（help 的 POSIX 别名 + 分类列表）
    // ==================================================================

    static class CmdMan implements Shell.Command {
        public String name() { return "man"; }
        public String desc() { return "命令手册：按分类浏览 / 查单条完整用法"; }
        public String usage() {
            return "man                列出命令并说明\n"
                 + "man -l             按分类列出全部命令\n"
                 + "man <命令>         查看单条完整用法（同 help <命令>）\n"
                 + "\n"
                 + "例:\n"
                 + "  man -l\n"
                 + "  man settings\n"
                 + "  man bash";
        }
        public String exec(String[] argv, Shell sh) {
            if (argv.length > 0 && !argv[0].equals("-l") && !argv[0].equals("--list")) {
                return sh.helpFor(argv[0]);
            }
            // 按命令名前缀/关键词做粗分类，便于一屏览全
            StringBuilder sb = new StringBuilder();
            sb.append("SeltranShell 命令手册（共 ").append(sh.commandCount()).append(" 条，")
              .append(sh.aliases().size()).append(" 个别名）\n");
            sb.append("─".repeat(56)).append('\n');
            List<String> names = new ArrayList<>(sh.commands().keySet());
            java.util.Collections.sort(names);
            Map<String, String> descMap = new java.util.LinkedHashMap<>();
            for (String n : names) descMap.put(n, sh.commands().get(n).desc());
            for (Map.Entry<String, String> e : descMap.entrySet()) {
                sb.append(String.format("  %-12s %s%n", e.getKey(), e.getValue()));
            }
            sb.append("─".repeat(56)).append('\n');
            sb.append("man <命令> 看完整用法；rga <关键词> 按功能找；Tab 补全。");
            return sb.toString();
        }
    }

    // ==================================================================
    //  jobs — 后台任务
    // ==================================================================

    static class CmdJobs implements Shell.Command {
        public String name() { return "jobs"; }
        public String desc() { return "查看后台任务（watch / propwatch）"; }
        public String usage() {
            return "jobs              列出当前后台任务\n"
                 + "\n"
                 + "后台任务来自 watch / propwatch；执行任意新命令会自动停掉 watch。\n"
                 + "watch stop 可手动停。";
        }
        public String exec(String[] argv, Shell sh) {
            List<String> rows = new ArrayList<>();
            if (CmdsMeta.CmdWatch.isRunning()) rows.add("[1] 运行中  watch（循环观察，watch stop 可停）");
            if (CmdPropWatch.isWatching()) rows.add("[2] 运行中  propwatch（属性轮询）");
            if (rows.isEmpty()) return "（当前没有后台任务）";
            return "后台任务:\n" + String.join("\n", rows);
        }
    }
}
