package com.seltran.shell.kit.engine;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/**
 * CLI 补全引擎（纯字符串计算，不碰系统、不 fork 进程，可在 UI 线程直接跑）。
 *
 * 上下文感知五级：
 *  1. 命令位置（首个 token / `;` 之后）→ 命令名 + 别名
 *  2. 管道 `|` 之后的首个 token → 管道过滤器名（Pipeline.all()）
 *  3. `help` 的第一个参数 → 命令名
 *  4. 命令的第一个参数 → 从该命令 usage() 动态解析子命令，叠加 ENUMS 枚举
 *  5. 其它 → 空（不瞎猜参数值）
 *
 * 子命令从 usage() 动态抽取，跟着帮助文本走，不另抄一份表 —— 避免两处漂移。
 */
public final class CliComplete {

    /** 补全结果：把 [start, end) 替换成选中的 candidate 即得完整行。 */
    public static final class Result {
        public final int start;
        public final int end;
        public final String prefix;
        public final List<String> candidates;

        Result(int start, int end, String prefix, List<String> candidates) {
            this.start = start;
            this.end = end;
            this.prefix = prefix;
            this.candidates = candidates;
        }
    }

    /** usage 里抓不到的枚举值（如 `settings get <global|secure|system>` 的第二参数）。 */
    private static final Map<String, String[]> ENUMS = new java.util.HashMap<>();
    static {
        ENUMS.put("settings", new String[]{"global", "secure", "system", "snapshot", "list", "get", "put", "keys", "delete", "reset"});
        ENUMS.put("sysprop", new String[]{"get", "set", "list", "find", "clear", "reset"});
        ENUMS.put("service", new String[]{"list", "check", "find", "call"});
        ENUMS.put("help", new String[]{"help", "pipe", "watch", "priv", "env", "export", "unset", "which", "man", "jobs", "alias", "script", "init", "save"});
        ENUMS.put("priv", new String[]{"status", "channels", "grant", "perms", "check", "custom", "own", "seltran"});
        ENUMS.put("shellperm", new String[]{"status", "show", "open", "check"});
        ENUMS.put("alias", new String[]{"list", "set", "rm", "clear"});
        ENUMS.put("script", new String[]{"list", "show", "run", "add", "rm", "exec"});
        ENUMS.put("init", new String[]{"show", "set", "clear", "run"});
        ENUMS.put("bash", new String[]{"-c", "help", "version", "selapi"});
        ENUMS.put("ukernel", new String[]{"profiles", "ksp", "distro", "selftest", "caps", "gpu", "x86", "hash", "persist", "examples", "policy", "run", "exec", "dev", "forge", "seccomp", "cap", "help"});
        ENUMS.put("uid0", new String[]{"status", "run", "proot", "ukernel", "method", "boundary", "help"});
        ENUMS.put("ubuntu", new String[]{"doctor", "run", "sh", "bash", "status", "reset", "help"});
        ENUMS.put("dev", new String[]{"status", "ls", "init", "write", "cat", "goal", "build", "dis", "run", "cycle", "log", "install", "uninstall", "installed", "help"});
        ENUMS.put("forge", new String[]{"env", "src", "audit", "get", "patch", "revert", "diff", "build", "test", "deploy", "exec", "status", "protocol", "help"});
        ENUMS.put("rga", new String[]{"--src", "--path", "--re", "--case", "--ctx", "--limit", "--count", "--flat", "--full", "list"});
        ENUMS.put("find", new String[]{"all", "cmd", "svc", "iface", "method", "const", "prop", "pkg", "hidden"});
        ENUMS.put("fn", new String[]{"list", "probe", "call", "all", "find"});
        ENUMS.put("watch", new String[]{"stop"});
        ENUMS.put("store", new String[]{"list", "get", "set", "rm", "clear"});
        ENUMS.put("env", new String[]{"-p", "--help"});
        ENUMS.put("export", new String[]{"--help"});
        ENUMS.put("unset", new String[]{"--help"});
        ENUMS.put("which", new String[]{"-a", "--help"});
        ENUMS.put("man", new String[]{"-l", "--list"});
        ENUMS.put("jobs", new String[]{"-l", "--help"});
    }

    private CliComplete() {}

    /**
     * 对整行做补全。line 是光标在行尾时的完整输入。
     * 返回候选（可能为空）；调用方把 [start, end) 替换成候选项即可。
     */
    public static Result complete(Shell sh, String line) {
        if (line == null) line = "";

        // 取最后一条语句（按 ; 切，忽略引号内的 ; 简单处理）
        int stmtStart = lastOutsideQuotes(line, ';');
        stmtStart++;
        String stmt = line.substring(stmtStart);

        // 取最后一个管道段（按 | 切）
        int pipePos = lastOutsideQuotes(stmt, '|');
        boolean afterPipe = pipePos >= 0;
        String seg = afterPipe ? stmt.substring(pipePos + 1) : stmt;
        int segBase = stmtStart + (afterPipe ? pipePos + 1 : 0);

        // 计算最后一个 token 的起止（引号内不切）
        int tokStart = seg.length();
        char quote = 0;
        for (int i = 0; i < seg.length(); i++) {
            char c = seg.charAt(i);
            if (quote != 0) {
                if (c == quote) quote = 0;
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (Character.isWhitespace(c)) {
                tokStart = i + 1;
            }
        }
        String prefix = seg.substring(tokStart);
        // 去掉前缀里的引号，便于匹配
        String cleanPrefix = prefix.replace("\"", "").replace("'", "");
        int start = segBase + tokStart;
        int end = line.length();

        String before = seg.substring(0, tokStart).trim();
        String[] prev = before.isEmpty() ? new String[0] : Shell.tokenize(before);

        LinkedHashSet<String> pool = new LinkedHashSet<>();
        if (prev.length == 0) {
            if (afterPipe) {
                for (Pipeline.Filter f : Pipeline.all()) pool.add(f.name());
            } else {
                for (String name : sh.commands().keySet()) pool.add(name);
                pool.addAll(sh.aliases().keySet());
            }
        } else {
            String head = prev[0].toLowerCase();
            if (head.equals("help") && prev.length == 1) {
                pool.addAll(sh.commands().keySet());
            } else if (afterPipe && prev.length == 1) {
                for (Pipeline.Filter f : Pipeline.all()) pool.add(f.name());
            } else {
                // 别名先展开为真实命令名，再查子命令
                String exp = sh.aliases().get(head);
                if (exp != null) {
                    String[] et = Shell.tokenize(exp);
                    if (et.length > 0) head = et[0].toLowerCase();
                }
                pool.addAll(subCommands(sh, head));
                String[] en = ENUMS.get(head);
                if (en != null) Collections.addAll(pool, en);
            }
        }

        List<String> out = new ArrayList<>();
        for (String c : pool) {
            if (cleanPrefix.isEmpty() || c.startsWith(cleanPrefix)) out.add(c);
        }
        Collections.sort(out);
        return new Result(start, end, cleanPrefix, out);
    }

    /** 从命令 usage() 动态抽取第一层子命令（裸词，跳过 <占位符>）。 */
    private static List<String> subCommands(Shell sh, String name) {
        Shell.Command c = sh.find(name);
        if (c == null) return Collections.emptyList();
        String usage = c.usage();
        if (usage == null) return Collections.emptyList();
        LinkedHashSet<String> out = new LinkedHashSet<>();
        for (String raw : usage.split("\n")) {
            String t = raw.trim();
            if (!t.startsWith(name + " ")) continue;
            String rest = t.substring(name.length() + 1).trim();
            String[] tok = rest.split("\\s+");
            if (tok.length == 0) continue;
            String w = tok[0];
            if (w.matches("[a-zA-Z][a-zA-Z0-9_-]*")) out.add(w);
            // 抓 <a|b|c> 形式的枚举
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("<([a-zA-Z][a-zA-Z0-9_-]*(?:\\|[a-zA-Z][a-zA-Z0-9_-]*)+)>").matcher(rest);
            while (m.find()) {
                for (String e : m.group(1).split("\\|")) out.add(e);
            }
        }
        return new ArrayList<>(out);
    }

    private static int lastOutsideQuotes(String s, char ch) {
        char quote = 0;
        int last = -1;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (quote != 0) {
                if (c == quote) quote = 0;
            } else if (c == '"' || c == '\'') {
                quote = c;
            } else if (c == ch) {
                last = i;
            }
        }
        return last;
    }
}
