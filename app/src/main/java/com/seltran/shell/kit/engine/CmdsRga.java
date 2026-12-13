package com.seltran.shell.kit.engine;

import com.seltran.data.SelapiAssets;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * {@code rga} —— 在「说给人听的那层文本」里找东西。
 *
 * <h3>它和 find / api 的分工（三者别混）</h3>
 * <ul>
 *   <li>{@code find} 找<b>结构化数据</b>：某个服务名、AIDL 方法名、常量名、属性名、包名
 *       在不在。AND 语义、按域分组、不打分。</li>
 *   <li>{@code api} 找 <b>API 面</b>：类/签名/编译可行性（退 0/1 的判定），面向写代码。</li>
 *   <li>{@code rga} 找<b>文本</b>：我记得功能但忘了命令叫什么、系统提示词对某件事怎么规定、
 *       某个能力面为什么受限、文件里哪一行写了某个词。**有相关度排序、有正则、能跨文件**。</li>
 * </ul>
 *
 * <h3>为什么必须有它</h3>
 * 命令表已经一百多条，索引十几万行。缺一个入口时，人和模型都只能靠
 * {@code help} 翻全表或凭记忆猜名字 —— 猜错的那一轮就是一次白跑的编译/执行。
 * rga 把「按功能描述反查入口」变成一条命令。
 *
 * <h3>为什么用注册制收集语料</h3>
 * 见 {@link Shell.DocSource} 的注释：每份语料只由持有它的那层交出视图，
 * rga 不复制任何事实，只做打分、排序、排版。这一条是它不会漂移的根本。
 *
 * <h3>布句即权重</h3>
 * 打分不靠「字段权重配置」，而靠源自己决定文本布局 —— 越重要的东西放越前：
 * 命令是 {@code 名字 · 描述}（名字精确命中自然拿到 startsWith 高分），
 * 提示词是 {@code 正文 · L行号}（正文在前，行号只是出处）。少一套配置，就少一处漂移。
 */
public final class CmdsRga {

    private CmdsRga() { }

    public static void register(Shell sh) {
        sh.register(new CmdRga());
        installSources(sh);
    }

    // ==================================================================
    //  调参（都在这里，别散落到实现里）
    // ==================================================================

    /** 每个源默认显示几条。 */
    private static final int DEF_LIMIT = 5;
    /** --limit 上限。 */
    private static final int MAX_LIMIT = 50;
    /** 单行显示宽度上限（全角算 2）。超出截断。 */
    private static final int DEF_WIDTH = 160;
    /** 索引候选收集上限：搜 "a" 会把 7016 个类全命中，不能全塞内存。 */
    private static final int API_CAP = 600;

    private static final String ID_PATH = "path";

    // ==================================================================
    //  语料源
    // ==================================================================

    /**
     * 装源。顺序即默认分组顺序 —— 命令排第一，因为「找命令」是最高频诉求。
     *
     * 🔴 这里只装**本层能自证**的语料。系统提示词那一份由 kit 包的
     * SeltranShellEngine 注册（它是那份文本的唯一持有者）；没注册时
     * {@code rga --src list} 会明确少一行，而不是静默空着 —— 缺接线要看得见。
     */
    private static void installSources(final Shell sh) {
        // ── 命令表：事实源就是 sh.commands()，这里只换一种排版 ──
        sh.registerDocSource(new Src("cmd", "命令表", "看用法: help <命令名>") {
            @Override public String size() { return sh.commands().size() + " 条"; }

            @Override public void each(String kw, Shell.RowFn fn) {
                int no = 0;
                for (Map.Entry<String, Shell.Command> e : sh.commands().entrySet()) {
                    no++;
                    fn.on(no, e.getKey() + " · " + e.getValue().desc());
                }
            }
        });

        // ── 命令历史：记住「我上次是怎么写的」，比记命令名更常见 ──
        sh.registerDocSource(new Src("history", "命令历史", "直接输入即可重跑") {
            @Override public String size() { return sh.history().size() + " 条"; }

            @Override public void each(String kw, Shell.RowFn fn) {
                List<String> h = sh.history();
                for (int i = 0; i < h.size(); i++) fn.on(i + 1, h.get(i));
            }
        });

        // ── 索引里的三张表 + 元信息：直接读资产目录里的 TSV，不另存一份 ──
        installTsv(sh, "limits", "权限面归因", "limits.tsv", "看整面: perm faces");
        installTsv(sh, "tiers", "归因分层定义", "tiers.tsv", "六层含义: api tiers");
        installTsv(sh, "bash", "anbash 源码面", "bash.tsv", "看内建: bash help");
        installTsv(sh, "meta", "索引元信息", "api.meta", "规模统计: api stats");

        // ── API 索引：13 万行，靠 each 的 kw 做无损失预筛 ──
        sh.registerDocSource(new Src("api", "API 索引", "写代码前验: api check <名字>") {
            @Override public String size() {
                File dir = SelapiAssets.ensure(sh.context());
                if (dir == null) return "索引不可用";
                String rows = metaValue(dir, "rows"), cls = metaValue(dir, "classes");
                if (rows == null) return "索引不可读";
                return rows + " 行 / " + (cls == null ? "?" : cls) + " 类";
            }

            @Override public void each(String kw, Shell.RowFn fn) {
                File dir = SelapiAssets.ensure(sh.context());
                if (dir == null) {
                    // 用一条「看起来就不像结果」的行把故障交给调用方，不假装没命中
                    fn.on(0, "✘ 索引资产没解出来（" + SelapiAssets.INSTANCE.getLastError() + "）");
                    return;
                }
                SelapiIndex idx = new SelapiIndex(dir);
                if (!idx.ready()) {
                    fn.on(0, "✘ 索引不完整：" + dir + " 缺 api.idx 或 api.meta");
                    return;
                }
                if (kw == null || kw.isEmpty()) {
                    // 正则模式没有可用的子串预筛 → 不扫。宁可少一个源，也不给错结果。
                    return;
                }
                List<SelapiIndex.Cand> cs = idx.candidates(kw, API_CAP);
                if (cs == null) {
                    fn.on(0, "✘ 读不到 api.idx（" + dir + "）");
                    return;
                }
                int no = 0;
                for (SelapiIndex.Cand c : cs) {
                    no++;
                    fn.on(no, c.sample == null ? c.head : (c.head + "\n" + c.sample));
                }
            }
        });
    }

    /** 装一个「读资产目录里某张表」的源。TAB 换成 ' · ' 只为一行读完，不改任何字段。 */
    private static void installTsv(final Shell sh, final String id, final String label,
                                   final String file, final String hint) {
        sh.registerDocSource(new Src(id, label, hint) {
            @Override public String size() {
                File dir = SelapiAssets.ensure(sh.context());
                if (dir == null) return "索引不可用";
                File f = new File(dir, file);
                return f.isFile() ? (countLines(f) + " 条") : "缺失";
            }

            @Override public void each(String kw, Shell.RowFn fn) {
                File dir = SelapiAssets.ensure(sh.context());
                if (dir == null) {
                    fn.on(0, "✘ 索引资产没解出来（" + SelapiAssets.INSTANCE.getLastError() + "）");
                    return;
                }
                File f = new File(dir, file);
                if (!f.isFile()) {
                    fn.on(0, "✘ 缺 " + file + "（" + dir + "）");
                    return;
                }
                BufferedReader r = null;
                try {
                    r = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"), 1 << 14);
                    String line;
                    int no = 0;
                    while ((line = r.readLine()) != null) {
                        no++;
                        if (line.isEmpty()) continue;
                        // TAB → " · "：一行读完、又不丢字段边界。
                        // 两端（anbash rga）用的是同一个分隔，--flat 输出才能直接对照。
                        fn.on(no, line.replace("\t", " · "));
                    }
                } catch (IOException e) {
                    fn.on(0, "✘ 读不到 " + file + "：" + e.getMessage());
                } finally {
                    if (r != null) try { r.close(); } catch (IOException ignored) { }
                }
            }
        });
    }

    /** 源基类：把 id/label/hint 收成字段，子类只实现 size 与 each。 */
    private abstract static class Src implements Shell.DocSource {
        private final String id, label, hint;

        Src(String id, String label, String hint) {
            this.id = id;
            this.label = label;
            this.hint = hint;
        }

        public final String id() { return id; }
        public final String label() { return label; }
        public final String hint() { return hint; }
    }

    // ==================================================================
    //  命令
    // ==================================================================

    static class CmdRga implements Shell.Command {
        public String name() { return "rga"; }

        public String desc() { return "★ 按功能/描述找命令、找提示词口径、找索引条目、在文件里 grep"; }

        public String usage() {
            return "rga <关键词…>                  全语料按相关度找（默认每源 5 条）\n"
                 + "rga --src cmd,prompt <关键词>   只搜指定源（--src list 列全部源）\n"
                 + "rga --path <目录> <关键词>      另外递归搜该目录下的文本文件（跳过二进制）\n"
                 + "rga --re <正则>                正则模式（所有词拼成一条 Java 正则）\n"
                 + "rga --case                     区分大小写（默认忽略）\n"
                 + "rga --ctx N                    文件搜索时显示前后各 N 行（1~5）\n"
                 + "rga --limit N                  每个源最多列几条（默认 5，上限 50）\n"
                 + "rga --count                    只给每源命中数，不列条目\n"
                 + "rga --flat                     只出命中行（源:行号: 文本），便于接 grep/wc\n"
                 + "rga --full                     不截断长行\n"
                 + "rga --src list                 列出语料源与规模\n"
                 + "\n"
                 + "与 find 的分工（别混）:\n"
                 + "  rga   找「文本」—— 记得功能忘了命令名、想看提示词怎么规定、想 grep 文件。\n"
                 + "        有相关度排序、有正则、能跨文件。\n"
                 + "  find  找「数据」—— 某服务名 / AIDL 方法名 / 常量名 / 属性名 / 包名在不在。\n"
                 + "        多词 AND，按域分组。\n"
                 + "\n"
                 + "例:\n"
                 + "  rga 短信                 命令 + 提示词口径 + 权限面一起命中\n"
                 + "  rga keyguard dismiss     不确定是 keyguard 还是 pip，两个词都试\n"
                 + "  rga --src limits 相机     45 个能力面里相机为什么受限\n"
                 + "  rga --path /data/local/tmp error    在目录里递归 grep\n"
                 + "  rga --re 'get[A-Z]\\w*Mode' --src cmd  正则找命令名\n"
                 + "\n"
                 + "注: 正则模式不搜 api 源（13 万行没法用子串预筛，硬扫会拖慢整条调用链）；\n"
                 + "    查 API 面请用 api class / api sig / api check。";
        }

        public String exec(String[] argv, Shell sh) {
            Opt o = Opt.parse(argv, usage());
            if (o.help) return usage();
            if (o.listSrc) return listSources(sh);
            if (o.words.isEmpty()) {
                throw new Shell.CmdException("缺少关键词\n" + usage());
            }
            Q q = Q.of(o);
            List<String> sel = resolveSrcs(o, sh);
            // 分组顺序固定，不跟注册顺序走 —— 注册顺序是「代码里谁先 register」，
            // 是偶然；而「命令第一、提示词第二」是产品判断，不该被一次无关的
            // 重构悄悄改掉。未列出的源排最后（按注册序）。
            sortByDisplayOrder(sel);
            // --src path 却没给 --path：直接说清楚，别下去拿 null 当目录（会 NPE）
            if (sel.contains(ID_PATH) && (o.path == null || o.path.trim().isEmpty())) {
                throw new Shell.CmdException(
                        "选了 path 语料但没给目录\n  用法: rga --path <目录> <关键词>");
            }

            List<Hit> all = new ArrayList<>();
            // 与 selIds 平行：第 i 项是该源的命中总数（含未显示的）
            List<Integer> counts = new ArrayList<>();
            List<String> selIds = new ArrayList<>();
            String pathIssue = null;

            for (String id : sel) {
                if (ID_PATH.equals(id)) {
                    List<Hit> hs = new ArrayList<>();
                    pathIssue = searchPath(o, q, hs);
                    Collections.sort(hs, BY_SCORE);
                    all.addAll(hs);
                    selIds.add(id);
                    counts.add(hs.size());
                    continue;
                }
                Shell.DocSource src = sh.docSources().get(id);
                if (src == null) continue;
                List<Hit> hs = collect(src, q);
                Collections.sort(hs, BY_SCORE);
                all.addAll(hs);
                selIds.add(id);
                counts.add(hs.size());
            }

            return render(o, q, sh, all, selIds, counts, pathIssue);
        }
    }

    // ==================================================================
    //  收集
    // ==================================================================

    /** 从一个 DocSource 收集命中，按分数排序（未截断）。 */
    private static List<Hit> collect(Shell.DocSource src, final Q q) {
        final List<Hit> hs = new ArrayList<>();
        // api 源是唯一会产生「子项」的源：一行是类聚合、下一行是签名样本。
        // 其余源一条文本就是一条命中，多行只可能来自文件源的上下文（同级）。
        final boolean subIndent = "api".equals(src.id());
        src.each(q.primary(), new Shell.RowFn() {
            @Override public void on(int no, String text) {
                if (text == null || text.isEmpty()) return;
                int sc = q.score(text);
                if (sc > 0) {
                    hs.add(new Hit(src.id(), src.label(), src.hint(), text, sc, hs.size(), no, subIndent));
                }
            }
        });
        return hs;
    }

    // ==================================================================
    //  文件系统源（真正的 grep）
    // ==================================================================

    private static final int P_MAX_DEPTH = 8;
    private static final int P_MAX_FILES = 3000;
    private static final long P_MAX_FILE_BYTES = 2L * 1024 * 1024;
    private static final long P_MAX_TOTAL_BYTES = 48L * 1024 * 1024;
    /** 收集到这么多命中就停止扫描：再扫下去只是浪费，用户该收窄范围了。 */
    private static final int P_MAX_HITS = 4000;

    private static final Set<String> P_SKIP_DIRS = new LinkedHashSet<>();

    static {
        Collections.addAll(P_SKIP_DIRS, ".git", ".svn", ".hg", "node_modules", "__pycache__",
                "build", ".gradle", ".idea", ".cache", "dist", "target", ".dart_tool",
                "venv", ".venv", "obj", "bin", "out");
    }

    private static final Set<String> P_SKIP_EXT = new LinkedHashSet<>();

    static {
        Collections.addAll(P_SKIP_EXT, ".so", ".apk", ".apks", ".jar", ".dex", ".zip", ".gz",
                ".xz", ".bz2", ".7z", ".rar", ".png", ".jpg", ".jpeg", ".gif", ".webp",
                ".mp3", ".mp4", ".mkv", ".wav", ".ogg", ".ttf", ".otf", ".woff", ".woff2",
                ".class", ".o", ".a", ".elf", ".pack", ".img", ".db", ".sqlite", ".keystore");
    }

    /** 文件搜索的统计与状态。扫描结束后要如实报告跳过了什么。 */
    private static final class PStat {
        int files, skippedBinary, skippedBig, skippedExt, denied;
        long bytes;
        boolean hitCap, fileCap, byteCap;
    }

    /**
     * 递归 grep。返回 null 表示参数没问题；返回字符串表示「提前结束的原因」。
     *
     * 判据一律是 {@link Q#score} > 0，和内存语料完全同一条路径 ——
     * 文件搜索不该有第二套匹配语义。
     */
    private static String searchPath(Opt o, Q q, List<Hit> out) {
        File root = new File(o.path);
        if (!root.exists()) return "路径不存在：" + o.path;
        if (!root.isDirectory()) return "不是目录：" + o.path;
        PStat st = new PStat();
        walk(root, 0, o, q, out, st);
        StringBuilder why = new StringBuilder();
        if (st.fileCap) why.append("· 文件数已达上限 ").append(P_MAX_FILES).append("，更大范围请收窄目录\n");
        if (st.byteCap) why.append("· 累计读取已达 ").append(P_MAX_TOTAL_BYTES / 1048576).append(" MB 上限\n");
        if (st.hitCap) why.append("· 命中数已达上限 ").append(P_MAX_HITS).append("，请加关键词收窄\n");
        if (st.denied > 0) why.append("· ").append(st.denied).append(" 个目录/文件读不了（权限），不是「没有匹配」\n");
        if (st.skippedBinary + st.skippedExt + st.skippedBig > 0) {
            why.append("· 跳过二进制 ").append(st.skippedBinary)
               .append(" / 已知非文本 ").append(st.skippedExt)
               .append(" / 超 ").append(P_MAX_FILE_BYTES / 1048576).append("MB ").append(st.skippedBig)
               .append(" 个文件；共读 ").append(st.files).append(" 个文本文件\n");
        }
        return why.length() == 0 ? null : why.toString();
    }

    private static void walk(File dir, int depth, Opt o, Q q, List<Hit> out, PStat st) {
        if (st.hitCap || st.fileCap || st.byteCap) return;
        File[] fs = dir.listFiles();
        if (fs == null) { st.denied++; return; }
        // 目录名排序：同样的搜索每次结果顺序一致，便于对照与复现
        java.util.Arrays.sort(fs, (a, b) -> a.getName().compareToIgnoreCase(b.getName()));
        for (File f : fs) {
            if (st.hitCap || st.fileCap || st.byteCap) return;
            String n = f.getName();
            if (f.isDirectory()) {
                if (P_SKIP_DIRS.contains(n)) continue;
                if (n.startsWith(".") && depth > 0) continue;
                if (depth + 1 > P_MAX_DEPTH) continue;
                walk(f, depth + 1, o, q, out, st);
            } else {
                if (st.files >= P_MAX_FILES) { st.fileCap = true; return; }
                if (P_SKIP_EXT.contains(extOf(n))) { st.skippedExt++; continue; }
                long len = f.length();
                if (len > P_MAX_FILE_BYTES) { st.skippedBig++; continue; }
                if (st.bytes + len > P_MAX_TOTAL_BYTES) { st.byteCap = true; return; }
                if (!looksText(f)) { st.skippedBinary++; continue; }
                st.files++;
                st.bytes += len;
                grepFile(f, o, q, out, st);
            }
        }
    }

    private static String extOf(String name) {
        int d = name.lastIndexOf('.');
        return d < 0 ? "" : name.substring(d).toLowerCase(Locale.ROOT);
    }

    /** 前 4 KB 里有 NUL 就当二进制。比查扩展名可靠（很多脚本没有扩展名）。 */
    private static boolean looksText(File f) {
        InputStream in = null;
        try {
            in = new FileInputStream(f);
            byte[] buf = new byte[4096];
            int n = in.read(buf);
            // 空文件算「文本但没内容」，不算二进制 —— 统计里要如实区分
            if (n <= 0) return true;
            for (int i = 0; i < n; i++) if (buf[i] == 0) return false;
            return true;
        } catch (IOException e) {
            return false;
        } finally {
            if (in != null) try { in.close(); } catch (IOException ignored) { }
        }
    }

    private static void grepFile(File f, Opt o, Q q, List<Hit> out, PStat st) {
        BufferedReader r = null;
        try {
            r = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"));
            // --ctx：环形缓冲保存命中行之前的 N 行
            int ctx = o.ctx;
            String[] ring = ctx > 0 ? new String[ctx] : null;
            int ringAt = 0, ringFill = 0;
            int no = 0;
            int lastHitLine = -1;
            boolean listed = false;
            String line;
            while ((line = r.readLine()) != null) {
                no++;
                if (line.length() > 8192) line = line.substring(0, 8192);   // 单行超长（压缩/JSON 一行）截断
                boolean hit = q.score(line) > 0;
                if (hit) {
                    if (out.size() >= P_MAX_HITS) { st.hitCap = true; return; }
                    if (o.listOnly) {
                        if (!listed) {
                            out.add(new Hit(ID_PATH, "文件", null, f.getAbsolutePath(),
                                    q.score(line), out.size(), no));
                            listed = true;
                        }
                        continue;
                    }
                    StringBuilder ctxOut = new StringBuilder();
                    if (ring != null && ringFill > 0) {
                        int from = ringFill < ctx ? 0 : ringAt;
                        for (int i = 0; i < ringFill; i++) {
                            String prev = ring[(from + i) % ctx];
                            if (prev != null) {
                                int pn = no - ringFill + i;
                                if (pn > lastHitLine) {   // 已作为上一条命中输出过就不再重复
                                    ctxOut.append(f.getAbsolutePath()).append(':').append(pn)
                                          .append("- ").append(prev).append('\n');
                                }
                            }
                        }
                    }
                    ctxOut.append(f.getAbsolutePath()).append(':').append(no)
                          .append(": ").append(line);
                    out.add(new Hit(ID_PATH, "文件", null, ctxOut.toString(),
                            q.score(line), out.size(), no));
                    lastHitLine = no;
                }
                if (ring != null) {
                    ring[ringAt] = hit ? null : line;   // 命中行不回填，避免自己当上下文
                    ringAt = (ringAt + 1) % ctx;
                    if (ringFill < ctx) ringFill++;
                }
            }
        } catch (IOException e) {
            st.denied++;
        } finally {
            if (r != null) try { r.close(); } catch (IOException ignored) { }
        }
    }

    // ==================================================================
    //  语料源解析
    // ==================================================================

    private static final Map<String, String> SRC_ALIAS = new java.util.LinkedHashMap<>();

    static {
        SRC_ALIAS.put("命令", "cmd");
        SRC_ALIAS.put("命令表", "cmd");
        SRC_ALIAS.put("提示词", "prompt");
        SRC_ALIAS.put("系统提示词", "prompt");
        SRC_ALIAS.put("索引", "api");
        SRC_ALIAS.put("api索引", "api");
        SRC_ALIAS.put("面", "limits");
        SRC_ALIAS.put("权限面", "limits");
        SRC_ALIAS.put("分层", "tiers");
        SRC_ALIAS.put("shell", "bash");
        SRC_ALIAS.put("历史", "history");
        SRC_ALIAS.put("文件", "path");
        SRC_ALIAS.put("全部", "all");
    }

    private static String normSrc(String s, Shell sh) {        String k = s.trim().toLowerCase(Locale.ROOT);
        if (k.isEmpty()) return null;
        if (k.equals("all") || k.equals("*") || k.equals("全部")) return "all";
        if (k.equals(ID_PATH)) return ID_PATH;
        String alias = SRC_ALIAS.get(k);
        if (alias != null) k = alias;
        if (k.equals("all") || k.equals(ID_PATH)) return k;
        return sh.docSources().containsKey(k) ? k : null;
    }

    private static List<String> resolveSrcs(Opt o, Shell sh) {
        List<String> out = new ArrayList<>();
        if (o.srcs.isEmpty()) {
            out.addAll(sh.docSources().keySet());
            if (o.path != null) out.add(ID_PATH);
            return out;
        }
        List<String> bad = new ArrayList<>();
        for (String raw : o.srcs) {
            for (String piece : raw.split(",")) {
                if (piece.trim().isEmpty()) continue;
                String k = normSrc(piece, sh);
                if (k == null) { bad.add(piece.trim()); continue; }
                if (k.equals("all")) {
                    for (String id : sh.docSources().keySet()) if (!out.contains(id)) out.add(id);
                    if (o.path != null && !out.contains(ID_PATH)) out.add(ID_PATH);
                } else if (!out.contains(k)) {
                    out.add(k);
                }
            }
        }
        if (!bad.isEmpty()) {
            throw new Shell.CmdException("未知语料源: " + String.join(", ", bad)
                    + "\n可用: " + String.join(" ", sh.docSources().keySet()) + " " + ID_PATH
                    + " all\n用 rga --src list 看每个源是什么");
        }
        return out;
    }

    /** 分组显示顺序：命令第一（最高频），提示词第二，其余按「越靠近写代码越靠后」。 */
    private static final String[] DISPLAY_ORDER = {
            "cmd", "prompt", "api", "limits", "tiers", "bash", "meta", "history", ID_PATH
    };

    private static void sortByDisplayOrder(List<String> ids) {
        Collections.sort(ids, new Comparator<String>() {
            @Override public int compare(String a, String b) {
                return Integer.compare(rank(a), rank(b));
            }
        });
    }

    private static int rank(String id) {
        for (int i = 0; i < DISPLAY_ORDER.length; i++) if (DISPLAY_ORDER[i].equals(id)) return i;
        return DISPLAY_ORDER.length;
    }

    private static String listSources(Shell sh) {
        StringBuilder sb = new StringBuilder();
        List<String> ids = new ArrayList<>(sh.docSources().keySet());
        sortByDisplayOrder(ids);
        int total = ids.size() + 1;
        sb.append("rga 可检索的语料源（共 ").append(total)
          .append(" 个；--src 可逗号分隔多个，不给就是全部）\n");
        for (String id : ids) {
            Shell.DocSource s = sh.docSources().get(id);
            if (s == null) continue;
            sb.append("  ").append(Shell.padW(s.id(), 9))
              .append(Shell.padW(s.label(), 18))
              .append(Shell.padW(s.size(), 22));
            if (s.hint() != null) sb.append(s.hint());
            sb.append('\n');
        }
        sb.append("  ").append(Shell.padW(ID_PATH, 9))
          .append(Shell.padW("任意目录文本文件", 18))
          .append(Shell.padW("看目录", 22))
          .append("需 --path <目录>\n");
        if (!ids.contains("prompt")) {
            // 缺接线必须显形：否则「搜不到提示词」会被当成「提示词里没写」。
            sb.append("\n⚠ 没有 prompt 源：系统提示词还没注册（SeltranShellEngine 未初始化）。\n")
              .append("  此时本清单少了那份文本，不是它没有内容。\n");
        }
        return sb.toString();
    }

    // ==================================================================
    //  排版
    // ==================================================================

    private static String render(Opt o, Q q, Shell sh, List<Hit> all, List<String> selIds,
                                 List<Integer> counts, String pathIssue) {
        StringBuilder sb = new StringBuilder();
        // --flat：只出命中行，不要标题、缩进、统计、建议。
        // 它是给管道和两端对照测试用的；人看的默认格式在下面。
        if (o.flat) {
            for (Hit h : all) sb.append(h.flat()).append('\n');
            return sb.toString();
        }
        if (all.isEmpty()) {
            sb.append("无匹配：「").append(q.raw).append("」\n");
            if (!selIds.isEmpty()) sb.append("  搜过的源: ").append(String.join(" ", selIds)).append('\n');
            sb.append("  换个关键词 / 减少关键词个数（现在要全部出现才算命中）");
            if (!q.reMode) sb.append("；或用 --re 试正则");
            sb.append("\n  只搜一个源: rga --src cmd ").append(q.raw)
              .append("\n  列表里搜数据（服务/常量/方法/属性/包）: find ").append(q.raw);
            if (pathIssue != null) sb.append('\n').append(indent(pathIssue));
            return sb.toString();
        }

        int totalHit = 0;
        boolean cmdHit = false;
        for (int i = 0; i < selIds.size(); i++) {
            String id = selIds.get(i);
            int hit = counts.get(i);
            totalHit += hit;
            if (hit == 0) continue;
            if ("cmd".equals(id)) cmdHit = true;
            Shell.DocSource src = sh.docSources().get(id);
            String label = src != null ? src.label() : (ID_PATH.equals(id) ? "文件" : id);
            String hint = src != null ? src.hint() : null;
            sb.append("\n── ").append(label).append(' ').append(hit).append(" 条");
            if (hint != null) sb.append(" ── ").append(hint);
            sb.append('\n');
            if (o.countOnly) continue;
            int shown = 0;
            for (Hit h : all) {
                if (!h.srcId.equals(id)) continue;
                if (shown++ >= o.limit) break;
                appendHit(sb, h, o.width);
            }
            if (hit > shown) sb.append("  … 还有 ").append(hit - shown).append(" 条（--limit 调大）\n");
        }

        if (o.countOnly) {
            sb.insert(0, "命中 " + totalHit + " 条\n");
            return sb.toString();
        }

        sb.append("\n共 ").append(totalHit).append(" 条");
        if (cmdHit) sb.append(" · 看用法 help <命令名>");
        sb.append(" · 找数据结构（服务/方法/常量/属性/包）用 find");
        if (pathIssue != null) sb.append('\n').append(indent(pathIssue));
        return sb.toString();
    }

    private static void appendHit(StringBuilder sb, Hit h, int width) {
        // text 可能带换行：
        //   · API 源是「类 · 层 · API · N 条」+ 一条签名样本 → 样本缩进 4 格，表明是子项
        //   · 文件源是「上下文行」+「命中行」 → 都是同级，一律缩进 2 格
        // 判断反了会把上下文行顶格、命中行缩进，读起来正好相反。
        String[] lines = h.text.split("\n", -1);
        sb.append("  ").append(clip(lines[0], width)).append('\n');
        for (int i = 1; i < lines.length; i++) {
            if (lines[i].isEmpty()) continue;
            sb.append(h.subIndent ? "    " : "  ").append(clip(lines[i], width)).append('\n');
        }
    }

    /** 按显示宽度截断（全角占 2）。不截断的结构靠 --full 关掉。 */
    private static String clip(String s, int width) {
        if (s == null) return "";
        int w = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            w += (c >= 0x1100 && c <= 0xFF60) ? 2 : 1;
            if (w > width) return s.substring(0, i) + "…";
        }
        return s;
    }

    private static String indent(String block) {
        StringBuilder sb = new StringBuilder();
        for (String line : block.split("\n", -1)) {
            if (line.isEmpty()) continue;
            sb.append("  ").append(line).append('\n');
        }
        // 只去尾部换行，不能用 trim() —— 那会把每行开头的缩进也一起削掉
        int end = sb.length();
        while (end > 0 && (sb.charAt(end - 1) == '\n' || sb.charAt(end - 1) == ' ')) end--;
        return sb.substring(0, end);
    }

    // ==================================================================
    //  命中与打分
    // ==================================================================

    private static final class Hit {
        final String srcId, label, hint, text;
        final int score, order, no;
        /** text 的第二行起是否是「子项」（API 源的签名样本）。文件源的上下文行是同级。 */
        final boolean subIndent;

        Hit(String srcId, String label, String hint, String text, int score, int order, int no) {
            this(srcId, label, hint, text, score, order, no, false);
        }

        Hit(String srcId, String label, String hint, String text, int score, int order, int no,
            boolean subIndent) {
            this.srcId = srcId;
            this.label = label;
            this.hint = hint;
            this.text = text;
            this.score = score;
            this.order = order;
            this.no = no;
            this.subIndent = subIndent;
        }

        /**
         * --flat 的一行：非文件源是「源:行号: 文本」，文件源本身就带「路径:行号: 内容」。
         *
         * 这个格式存在的唯一理由：让它和 anbash 的 rga 输出逐字节可比
         * （scripts/check-rga-parity.sh），顺带让 `| grep`、`| wc -l` 这类管道好用。
         */
        String flat() {
            if (ID_PATH.equals(srcId)) return text;
            return srcId + ":" + no + ": " + text.replace('\n', ' ');
        }
    }

    private static final Comparator<Hit> BY_SCORE = new Comparator<Hit>() {
        @Override public int compare(Hit a, Hit b) {
            if (a.score != b.score) return Integer.compare(b.score, a.score);
            return Integer.compare(a.order, b.order);   // 同分保持语料原序 → 结果可复现
        }
    };

    /**
     * 查询：固定串（多词 AND）或正则，二选一。
     *
     * 打分只决定**顺序**，不决定**是否命中** —— 命中判据永远是「出现了没有」。
     * 这两件事分开，才不会被分数阈值偷偷吃掉本来该出来的结果。
     */
    private static final class Q {
        final String raw;
        final boolean reMode;
        private final boolean cs;
        private final String[] words;
        private final Pattern re;

        private Q(String raw, boolean reMode, boolean cs, String[] words, Pattern re) {
            this.raw = raw;
            this.reMode = reMode;
            this.cs = cs;
            this.words = words;
            this.re = re;
        }

        static Q of(Opt o) {
            String raw = String.join(" ", o.words).trim();
            if (o.reMode) {
                Pattern p;
                try {
                    p = Pattern.compile(raw, o.caseSensitive
                            ? Pattern.UNICODE_CASE
                            : (Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE));
                } catch (PatternSyntaxException e) {
                    throw new Shell.CmdException("正则写错了：" + e.getDescription()
                            + "\n  问题片段: " + e.getPattern());
                }
                return new Q(raw, true, o.caseSensitive, null, p);
            }
            // 不区分大小写时自己折一次，而不是逐字符 toLowerCase：
            // 折换后的字符串与折换后的关键词直接 indexOf，行为和 anbash 侧
            // 的 nb_icontains 一致（纯 ASCII 折叠），两端命中集合才对得上。
            List<String> keep = new ArrayList<>();
            for (String s : raw.split("\\s+")) {
                if (s.isEmpty()) continue;
                keep.add(o.caseSensitive ? s : fold(s));
            }
            return new Q(raw, false, o.caseSensitive, keep.toArray(new String[0]), null);
        }

        /** ASCII 折叠（与 anbash 的 nb_icontains 同一规则，不做 Unicode 折叠）。 */
        private static String fold(String s) {
            StringBuilder sb = new StringBuilder(s.length());
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                sb.append(c >= 'A' && c <= 'Z' ? (char) (c + 32) : c);
            }
            return sb.toString();
        }

        /** 供源做无损失预筛的关键词：取最长的一个（最长最不可能误判为「可能命中」）。 */
        String primary() {
            if (reMode || words == null || words.length == 0) return null;
            String best = words[0];
            for (String w : words) if (w.length() > best.length()) best = w;
            return best;
        }

        /** 0 = 不命中。 */
        int score(String text) {
            if (text == null || text.isEmpty()) return 0;
            if (reMode) {
                Matcher m = re.matcher(text);
                if (!m.find()) return 0;
                if (m.start() == 0 && m.end() == text.length()) return 1000;
                if (m.start() == 0) return 860;
                return 700;
            }
            int worst = Integer.MAX_VALUE;
            for (String w : words) {
                int s = one(text, w);
                if (s == 0) return 0;           // AND：任一词没出现就不算
                if (s < worst) worst = s;
            }
            return worst == Integer.MAX_VALUE ? 0 : worst;
        }

        private int one(String text, String w) {
            String t = cs ? text : fold(text);
            String n = w;
            if (n.length() == 0) return 0;
            if (t.equals(n)) return 1000;
            if (t.startsWith(n)) return 900;
            int at = t.indexOf(n);
            if (at < 0) return 0;
            int e = at + n.length();
            boolean leftOk = at == 0 || !SelapiIndex.ident(t.charAt(at - 1));
            boolean rightOk = e >= t.length() || !SelapiIndex.ident(t.charAt(e));
            int base = (leftOk && rightOk) ? 760 : 620;
            // 覆盖率微调：同一个关键词，出现在更短的条目里更像是「这条就是要找的」。
            // 搜「短信」时 sms（描述短）应当压过 content（描述一长串别名）。
            int cov = (int) Math.min(40L, (long) n.length() * 400L / Math.max(1, t.length()));
            return base + cov;
        }
    }

    // ==================================================================
    //  参数
    // ==================================================================

    private static final class Opt {
        final List<String> words = new ArrayList<>();
        final List<String> srcs = new ArrayList<>();
        String path;
        boolean listSrc, reMode, caseSensitive, countOnly, full, help, endOfOpts, flat, listOnly;
        int ctx, limit = DEF_LIMIT, width = DEF_WIDTH;

        static Opt parse(String[] argv, String usage) {
            Opt o = new Opt();
            for (int i = 0; i < argv.length; i++) {
                String a = argv[i];
                // `--` 之后一律当关键词：这样 `rga -- --layer` 能搜到字面量 --layer
                if (o.endOfOpts || !a.startsWith("-")) {
                    o.words.add(a);
                    continue;
                }
                if (a.equals("--")) {
                    o.endOfOpts = true;
                    continue;
                }
                String key = a;
                String val = null;
                int eq = a.indexOf('=');
                if (eq > 0) {
                    key = a.substring(0, eq);
                    val = a.substring(eq + 1);
                }
                switch (key) {
                    case "--help": case "-h":
                        o.help = true;
                        break;
                    case "--src-list":
                        o.listSrc = true;
                        break;
                    case "--src": {
                        String v = val != null ? val : next(argv, ++i, key, usage);
                        if (v.equalsIgnoreCase("list")) { o.listSrc = true; break; }
                        o.srcs.add(v);
                        break;
                    }
                    case "--path": case "-p": {
                        String v = val != null ? val : next(argv, ++i, key, usage);
                        o.path = v;
                        break;
                    }
                    case "--re": o.reMode = true; break;
                    case "--case": case "-s": o.caseSensitive = true; break;
                    case "--count": case "-c": o.countOnly = true; break;
                    case "--list": case "--list-file": case "-l": o.listOnly = true; break;
                    case "--flat": o.flat = true; break;
                    case "--full": o.full = true; o.width = Integer.MAX_VALUE; break;
                    case "--ctx": case "-C": {
                        String v = val != null ? val : next(argv, ++i, key, usage);
                        o.ctx = intOf(v, 0);
                        if (o.ctx < 0) o.ctx = 0;
                        if (o.ctx > 5) o.ctx = 5;
                        break;
                    }
                    case "--limit": case "-n": {
                        String v = val != null ? val : next(argv, ++i, key, usage);
                        o.limit = intOf(v, DEF_LIMIT);
                        if (o.limit <= 0) o.limit = DEF_LIMIT;
                        if (o.limit > MAX_LIMIT) o.limit = MAX_LIMIT;
                        break;
                    }
                    default:
                        throw new Shell.CmdException("未知选项: " + key
                                + "\n可用: --src --path|-p --re --case|-s --ctx|-C --limit|-n\n"
                                + "      --count|-c --list-file|-l --full --flat\n"
                                + "用 rga --src list 看有哪些源");
                }
            }
            return o;
        }

        private static String next(String[] argv, int i, String key, String usage) {
            if (i >= argv.length) throw new Shell.CmdException(key + " 缺少值\n" + usage);
            return argv[i];
        }

        private static int intOf(String s, int def) {
            try {
                return Integer.parseInt(s.trim());
            } catch (NumberFormatException e) {
                throw new Shell.CmdException("参数必须是整数，收到: " + s);
            }
        }
    }

    // ==================================================================
    //  小工具
    // ==================================================================

    /** 读 api.meta 的某个计数（没有就返回 null，不编数字）。 */
    private static String metaValue(File dir, String key) {
        BufferedReader r = null;
        try {
            File f = new File(dir, "api.meta");
            if (!f.isFile()) return null;
            r = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"));
            String line;
            while ((line = r.readLine()) != null) {
                int tab = line.indexOf('\t');
                if (tab > 0 && line.substring(0, tab).equals(key)) return line.substring(tab + 1);
            }
        } catch (IOException ignored) {
        } finally {
            if (r != null) try { r.close(); } catch (IOException ignored) { }
        }
        return null;
    }

    private static int countLines(File f) {
        BufferedReader r = null;
        int n = 0;
        try {
            r = new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"));
            while (r.readLine() != null) n++;
        } catch (IOException ignored) {
        } finally {
            if (r != null) try { r.close(); } catch (IOException ignored) { }
        }
        return n;
    }
}
