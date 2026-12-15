package com.seltran.shell.kit.engine;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;

/**
 * Seltranshell 设备侧索引查询核心（纯 Java，不引用 Android 类）。
 *
 * <h3>为什么不用 python</h3>
 * 上游 Seltranshell 的查询入口是 {@code tools/query.py}，安卓运行时没有 python3，
 * 那套接线在设备上等于没有。这里直接读前缀压缩索引，进程内完成。
 *
 * <h3>为什么是纯 Java</h3>
 * 索引格式与 {@code app/src/main/cpp/anbash/src/selapi.c} 共用同一份文件、
 * 同一套语义。这个类不 import 任何 android.*，因此可以在桌面用 javac 编译、
 * 用 java 跑，和 C 实现拿同一个索引做「输出逐字节一致」的对照测试
 * （scripts/check-selapi-parity.sh）。要改格式或语义，两端必须同时改，
 * 测试会拦住只改一边。
 *
 * <h3>索引格式</h3>
 * 每行 {@code <共享前缀长度>\t<该行剩余部分>}，还原后为
 * {@code fqcn \t kind \t layers \t apis \t removed_in \t signature}。
 * 整行按字节序排序 → 同一类的成员连续 → 可边扫边聚合。
 */
public final class SelapiIndex {

    /** 索引目录（含 api.idx / api.meta / limits.tsv / tiers.tsv / bash.tsv）。 */
    private final File dir;

    public SelapiIndex(File dir) { this.dir = dir; }

    public boolean ready() {
        return new File(dir, "api.idx").isFile() && new File(dir, "api.meta").isFile();
    }

    public File dir() { return dir; }

    // ───────────────────────── 基础工具 ─────────────────────────

    private static String readLine(BufferedReader r) throws IOException { return r.readLine(); }

    private BufferedReader open(String name) throws IOException {
        File f = new File(dir, name);
        return new BufferedReader(new InputStreamReader(new FileInputStream(f), "UTF-8"), 1 << 16);
    }

    /** 一条已解码的索引行。字段只在需要时切分，避免 13 万行反复 split。 */
    private static final class Row {
        final String fqcn, kind, layers, apis, removedIn, sig;

        Row(String[] f) {
            fqcn = f.length > 0 ? f[0] : "";
            kind = f.length > 1 ? f[1] : "";
            layers = f.length > 2 ? f[2] : "";
            apis = f.length > 3 ? f[3] : "";
            removedIn = f.length > 4 ? f[4] : "";
            sig = f.length > 5 ? f[5] : "";
        }
    }

    /** 逐行解码并回调。回调返回 true 表示提前结束。 */
    private interface RowFn { boolean on(Row r); }

    private void scan(RowFn fn) throws IOException {
        BufferedReader r = open("api.idx");
        try {
            StringBuilder prev = new StringBuilder(512);
            String raw;
            while ((raw = readLine(r)) != null) {
                int tab = raw.indexOf('\t');
                if (tab < 0) continue;
                int plen;
                try {
                    plen = Integer.parseInt(raw.substring(0, tab));
                } catch (NumberFormatException e) {
                    continue;
                }
                if (plen < 0 || plen > prev.length()) continue;
                String full = prev.substring(0, plen) + raw.substring(tab + 1);
                prev.setLength(0);
                prev.append(full);
                if (fn.on(new Row(full.split("\t", -1)))) return;
            }
        } finally {
            close(r);
        }
    }

    private static void close(BufferedReader r) {
        try { r.close(); } catch (IOException ignored) { }
    }

    /** ASCII 大小写不敏感子串包含（与 C 端 tolower 行为一致）。 */
    static boolean iContains(String hay, String needle) {
        if (needle == null || needle.isEmpty()) return true;
        int nl = needle.length();
        int end = hay.length() - nl;
        outer:
        for (int i = 0; i <= end; i++) {
            for (int j = 0; j < nl; j++) {
                if (lower(hay.charAt(i + j)) != lower(needle.charAt(j))) continue outer;
            }
            return true;
        }
        return false;
    }

    private static char lower(char c) {
        return (c >= 'A' && c <= 'Z') ? (char) (c + 32) : c;
    }

    /** 词边界包含：check 专用。子串匹配会把 check glob 变成一堆 GLOBAL_SEARCH。 */
    static boolean iWord(String hay, String needle) {
        if (needle == null || needle.isEmpty()) return true;
        int nl = needle.length();
        int end = hay.length() - nl;
        outer:
        for (int i = 0; i <= end; i++) {
            if (i > 0 && ident(hay.charAt(i - 1))) continue;
            for (int j = 0; j < nl; j++) {
                if (lower(hay.charAt(i + j)) != lower(needle.charAt(j))) continue outer;
            }
            if (i + nl < hay.length() && ident(hay.charAt(i + nl))) continue;
            return true;
        }
        return false;
    }

    /**
     * 标识符字符。包级可见：rga 的「词边界」判据与 check 用的是同一个定义。
     *
     * 🔴 只认 ASCII 字母数字下划线/`$`，**汉字不算**。
     * 用 Character.isLetterOrDigit 会把汉字也算成标识符字符，于是「发短信」里的
     * 「短信」被判成「不在词边界」—— 中文没有大小写、也没有标识符边界这回事，
     * 拿英文的判据套中文，结果就是搜「短信」时 `sms` 命令莫名其妙排在
     * 描述更长的命令后面。英文侧的行为不变（`glob` 仍不会命中 GlobalSearch）。
     */
    static boolean ident(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                || (c >= '0' && c <= '9') || c == '_' || c == '$';
    }    /** layers 是 '|' 分隔；整段相等，避免 system 命中 system-server。 */
    static boolean hasLayer(String layers, String want) {
        if (want == null || want.isEmpty()) return false;
        int from = 0;
        while (true) {
            int bar = layers.indexOf('|', from);
            String seg = bar < 0 ? layers.substring(from) : layers.substring(from, bar);
            if (seg.equals(want)) return true;
            if (bar < 0) return false;
            from = bar + 1;
        }
    }

    /** "24-36" / "24,26-30" / "-" → 更新 [min,max]。 */
    private static final class ApiSpan {
        int min, max; boolean has;

        void union(String apis) {
            if (apis == null || apis.isEmpty() || apis.equals("-")) return;
            int i = 0;
            int n = apis.length();
            while (i < n) {
                while (i < n && (apis.charAt(i) == ',' || apis.charAt(i) == ' ')) i++;
                if (i >= n || !Character.isDigit(apis.charAt(i))) return;
                int j = i;
                while (j < n && Character.isDigit(apis.charAt(j))) j++;
                int a = Integer.parseInt(apis.substring(i, j));
                int b = a;
                if (j < n && apis.charAt(j) == '-') {
                    int k = j + 1;
                    while (k < n && Character.isDigit(apis.charAt(k))) k++;
                    if (k > j + 1) b = Integer.parseInt(apis.substring(j + 1, k));
                    j = k;
                }
                if (!has || a < min) min = a;
                if (!has || b > max) max = b;
                has = true;
                i = j;
                while (i < n && apis.charAt(i) != ',') i++;
            }
        }

        String text() {
            if (!has) return "API 仅 main 快照";
            return min == max ? ("API " + min) : ("API " + min + "-" + max);
        }
    }

    private static final String[] LAYER_ORDER =
            {"public", "system", "module-lib", "system-server"};

    // ───────────────────────── stats ─────────────────────────

    /** 原样输出 api.meta —— 计数只有一处定义，Java 端不再算第二遍。 */
    public String stats() {
        StringBuilder sb = new StringBuilder();
        BufferedReader r = null;
        try {
            r = open("api.meta");
            String line;
            while ((line = readLine(r)) != null) {
                int tab = line.indexOf('\t');
                String k = tab < 0 ? line : line.substring(0, tab);
                String v = tab < 0 ? "" : line.substring(tab + 1);
                sb.append(padRight(k, 19)).append(' ').append(v).append('\n');
            }
        } catch (IOException e) {
            return "✘ 读不到 api.meta（" + dir + "）：" + e.getMessage() + "\n";
        } finally {
            if (r != null) close(r);
        }
        return sb.toString();
    }

    private static String padRight(String s, int w) {
        if (s.length() >= w) return s;
        StringBuilder b = new StringBuilder(w);
        b.append(s);
        for (int i = s.length(); i < w; i++) b.append(' ');
        return b.toString();
    }

    // ───────────────────────── class ─────────────────────────

    /**
     * 按类聚合：层的取值是**成员并集**，API 范围取成员最小区间。
     * 只看首行会把类说成只在某一层（首行恰好是 system 的情况很常见）。
     */
    public String cls(String kw, String layer, String api, final int limit) {
        final String k = kw == null ? "" : kw;
        final int lim = limit > 0 ? limit : 100;
        final StringBuilder sb = new StringBuilder();
        final String[] curFqcn = {null};
        final String[] curLayers = {""};
        final int[] curMembers = {0};
        final ApiSpan span = new ApiSpan();
        final int[] printed = {0}, rows = {0};

        try {
            scan(new RowFn() {
                @Override public boolean on(Row r) {
                    boolean match = iContains(r.fqcn, k)
                            && (layer == null || layer.isEmpty() || hasLayer(r.layers, layer))
                            && (api == null || api.isEmpty() || iContains(r.apis, api));
                    if (!match) return false;
                    if (r.fqcn.equals(curFqcn[0])) {
                        curMembers[0]++;
                        rows[0]++;
                        span.union(r.apis);
                        for (String L : LAYER_ORDER) {
                            if (hasLayer(r.layers, L) && !hasLayer(curLayers[0], L)) {
                                curLayers[0] = curLayers[0].isEmpty()
                                        ? L : (curLayers[0] + "|" + L);
                            }
                        }
                        return false;
                    }
                    flush(sb, curFqcn, curLayers, curMembers, span, printed, lim);
                    curFqcn[0] = r.fqcn;
                    curLayers[0] = r.layers;
                    curMembers[0] = 1;
                    rows[0]++;
                    span.has = false;
                    span.union(r.apis);
                    return false;
                }
            });
            flush(sb, curFqcn, curLayers, curMembers, span, printed, lim);
        } catch (IOException e) {
            return "✘ 读不到 api.idx（" + dir + "）：" + e.getMessage() + "\n";
        }
        sb.append("命中 ").append(printed[0]).append(" 类 / ").append(rows[0]).append(" 条\n");
        return sb.toString();
    }

    private static void flush(StringBuilder sb, String[] fqcn, String[] layers,
                              int[] members, ApiSpan span, int[] printed, int lim) {
        if (members[0] <= 0) return;
        if (printed[0] < lim) {
            sb.append(fqcn[0]).append(" | ").append(layers[0]).append(" | ")
              .append(span.text()).append(" | ").append(members[0]).append(" 成员\n");
        }
        printed[0]++;
    }

    // ───────────────────────── sig ─────────────────────────

    public String sig(String kw, final String layer, final String api, final int limit) {
        final String k = kw == null ? "" : kw;
        final int lim = limit > 0 ? limit : 100;
        final StringBuilder sb = new StringBuilder();
        final int[] hit = {0};
        try {
            scan(new RowFn() {
                @Override public boolean on(Row r) {
                    if (!iContains(r.sig, k) && !iContains(r.fqcn, k)) return false;
                    if (layer != null && !layer.isEmpty() && !hasLayer(r.layers, layer)) return false;
                    if (api != null && !api.isEmpty() && !iContains(r.apis, api)) return false;
                    hit[0]++;
                    if (hit[0] <= lim) {
                        sb.append(r.fqcn).append(" | ").append(r.kind).append(" | ")
                          .append(r.layers).append(" | API ").append(r.apis).append(" | ")
                          .append(r.sig).append('\n');
                    }
                    return false;
                }
            });
        } catch (IOException e) {
            return "✘ 读不到 api.idx（" + dir + "）：" + e.getMessage() + "\n";
        }
        if (hit[0] > lim) {
            sb.append("… 已达 ").append(lim).append(" 条上限（加 --api / --layer 收窄）\n");
        }
        sb.append("命中 ").append(hit[0]).append(" 条\n");
        return sb.toString();
    }

    // ───────────────────────── check ─────────────────────────

    /** check 的结果：文本 + 是否 public 可编译 + 命中条数。调用方决定怎么报给模型。 */
    public static final class CheckResult {
        public final String text;
        public final boolean compilable;
        /** 全层命中条数。0 表示名字本身没命中 —— 这和「命中了但只在 @hide 层」是两种错，纠错动作不同。 */
        public final int hits;

        CheckResult(String text, boolean compilable) {
            this(text, compilable, compilable ? 1 : 0);
        }

        CheckResult(String text, boolean compilable, int hits) {
            this.text = text;
            this.compilable = compilable;
            this.hits = hits;
        }
    }

    public CheckResult check(String kw) {
        final String k = kw == null ? "" : kw;
        final StringBuilder sb = new StringBuilder();
        final int[] pub = {0}, sysOnly = {0}, other = {0};
        try {
            scan(new RowFn() {
                @Override public boolean on(Row r) {
                    if (!iWord(r.sig, k) && !iWord(r.fqcn, k)) return false;
                    if (hasLayer(r.layers, "public")) {
                        pub[0]++;
                        if (pub[0] <= 3) {
                            sb.append("  ").append(r.fqcn).append(" | ").append(r.kind)
                              .append(" | API ").append(r.apis).append(" | ")
                              .append(r.sig).append('\n');
                        }
                    } else if (hasLayer(r.layers, "system")
                            || hasLayer(r.layers, "module-lib")
                            || hasLayer(r.layers, "system-server")) {
                        sysOnly[0]++;
                        if (sysOnly[0] <= 3) {
                            sb.append("  ").append(r.fqcn).append(" | ").append(r.kind)
                              .append(" | ").append(r.layers).append(" | API ")
                              .append(r.apis).append(" | ").append(r.sig).append('\n');
                        }
                    } else {
                        other[0]++;
                    }
                    return false;
                }
            });
        } catch (IOException e) {
            return new CheckResult("✘ 读不到 api.idx（" + dir + "）：" + e.getMessage() + "\n",
                    false);
        }
        if (pub[0] > 0) {
            sb.append("✔ public 层命中 ").append(pub[0])
              .append(" 条：可以 public 编译（示例 ≤3 条）\n");
            return new CheckResult(sb.toString(), true, pub[0] + sysOnly[0] + other[0]);
        }
        if (sysOnly[0] > 0) {
            sb.append("✘ public 层 0 命中；system/module-lib 层有 ").append(sysOnly[0])
              .append(" 条 —— 能查到名字但 public 编译不到（@hide/@SystemApi）\n");
            return new CheckResult(sb.toString(), false, sysOnly[0] + other[0]);
        }
        sb.append("✘ 全层 0 命中（").append(other[0])
          .append(" 条其它层记录）：名字或签名大概率记错\n");
        return new CheckResult(sb.toString(), false, other[0]);
    }

    // ───────────────────────── rga 候选（一次扫描聚合到类） ─────────────────────────

    /**
     * rga 的 API 候选：一个类 + 该类命中行数 + 一条成员签名样本。
     *
     * <h3>为什么不复用 cls / sig</h3>
     * 那两个各自扫一遍索引（7 MB），而且 {@link #cls} 只匹配 fqcn ——
     * 「我记得方法名、不记得类名」这种最真实的情况它查不到。
     * rga 要的是「fqcn 或签名命中都算」，且**一次扫描同时出类归属与签名样本**，
     * 所以单独给一条候选通道，聚合规则与 cls 保持一致（层取命中行并集、API 取最小区间）。
     */
    public static final class Cand {
        /** 首行：类名 · 层 · API 区间 · N 条命中。 */
        public final String head;
        /** 成员签名样本，可为 null。 */
        public final String sample;
        /** 该类命中行数。 */
        public final int hits;

        Cand(String head, String sample, int hits) {
            this.head = head;
            this.sample = sample;
            this.hits = hits;
        }

        /** 参与打分的整段文本（head 里没有方法名，样本必须一并参与，否则搜方法名 0 分）。 */
        public String text() {
            return sample == null ? head : head + " · " + sample;
        }
    }

    /**
     * 一次扫描产出命中类的候选列表。
     *
     * @param kw     关键词（空串表示全命中）
     * @param maxOut 最多收集多少个类（防止「搜 a」把 7016 个类全塞进内存）
     * @return 候选；索引读不到返回 <b>null</b>（让调用方如实报「查不了」，而不是空结果）
     */
    public List<Cand> candidates(String kw, final int maxOut) {
        final String k = kw == null ? "" : kw;
        final int cap = maxOut > 0 ? maxOut : 800;
        final List<Cand> out = new ArrayList<>();
        final String[] curFqcn = {null};
        final String[] curLayers = {""};
        final String[] curSample = {null};
        // 样本优先取「能调用的东西」：搜类名时整类都命中，第一个成员常常是个常量，
        // 而人真正想看到的是方法签名。
        final boolean[] curSampleStrong = {false};
        final int[] curHits = {0};
        final ApiSpan span = new ApiSpan();
        try {
            scan(new RowFn() {
                @Override public boolean on(Row r) {
                    boolean fq = iContains(r.fqcn, k);
                    // fq 命中说明整个类都相关，签名行自然也算命中
                    if (!fq && !iContains(r.sig, k)) return false;
                    if (!r.fqcn.equals(curFqcn[0])) {
                        closeCand(out, curFqcn[0], curLayers[0], span, curHits[0], curSample[0], cap);
                        curFqcn[0] = r.fqcn;
                        // 从空开始走并集：直接抄首行的 layers 会让层顺序随索引行变，
                        // 同一份事实在输出里出现两种写法。
                        curLayers[0] = "";
                        curSample[0] = null;
                        curSampleStrong[0] = false;
                        curHits[0] = 0;
                        span.has = false;
                    }
                    curHits[0]++;
                    for (String L : LAYER_ORDER) {
                        if (hasLayer(r.layers, L) && !hasLayer(curLayers[0], L)) {
                            curLayers[0] = curLayers[0].isEmpty() ? L : (curLayers[0] + "|" + L);
                        }
                    }
                    span.union(r.apis);
                    boolean strong = isCallable(r.kind);
                    if (curSample[0] == null || (strong && !curSampleStrong[0])) {
                        // sig 字段本身已带 kind 前缀（"method public void foo()"），
                        // 再拼一次 kind 就会出现 "field field ..."。
                        curSample[0] = r.sig.isEmpty() ? r.kind : r.sig;
                        curSampleStrong[0] = strong;
                    }
                    return false;
                }
            });
        } catch (IOException e) {
            return null;
        }
        closeCand(out, curFqcn[0], curLayers[0], span, curHits[0], curSample[0], cap);
        return out;
    }

    /** 能直接调用的成员类型（方法/构造器/类本身），优先作为签名样本。 */
    private static boolean isCallable(String kind) {
        return "method".equals(kind) || "ctor".equals(kind) || "class".equals(kind)
                || "interface".equals(kind) || "enum".equals(kind);
    }

    private static void closeCand(List<Cand> out, String fqcn, String layers, ApiSpan span,
                                  int hits, String sample, int cap) {
        if (fqcn == null || hits <= 0 || out.size() >= cap) return;
        out.add(new Cand(fqcn + " · " + (layers.isEmpty() ? "-" : orderLayers(layers))
                + " · " + span.text() + " · " + hits + " 条命中",
                sample == null || sample.isEmpty() ? null : sample, hits));
    }

    /**
     * 把层按固定顺序重排（public → system → module-lib → system-server）。
     *
     * 并集是按命中顺序累加的，同一个类可能出 "system|public" 也可能出
     * "public|system" —— 同一份事实两种写法，读的人会以为不同。这里统一。
     */
    private static String orderLayers(String layers) {
        StringBuilder sb = new StringBuilder();
        for (String L : LAYER_ORDER) {
            if (hasLayer(layers, L)) {
                if (sb.length() > 0) sb.append('|');
                sb.append(L);
            }
        }
        return sb.length() == 0 ? layers : sb.toString();
    }

    // ───────────────────────── limits / tiers / bash ─────────────────────────

    private static final int[] LIMITS_ORDER = {0, 1, 2, 4, 5, 6, 7};
    private static final int[] TIERS_ORDER = {0, 1, 2, 3};
    private static final int[] BASH_ORDER = {0, 1, 2, 3, 4};

    public String limits(String kw, String tier) {
        return tsv("limits.tsv", kw, tier, true, new int[]{0, 1, 3, 7}, LIMITS_ORDER,
                "%s | %s | %s | public %s / 其它层 %s | %s | %s");
    }

    public String tiers() {
        return tsv("tiers.tsv", null, null, false, null, TIERS_ORDER,
                "%s %s | %s 面 | %s");
    }

    public String bash(String kw, String kind) {
        return tsv("bash.tsv", kw, kind, false, new int[]{0, 1, 2, 4}, BASH_ORDER,
                "%s | %s | %s:%s | %s");
    }

    /**
     * 通用 TSV 扫描。order[] 决定字段取值顺序——不是 0,1,2,3 顺序填充。
     * limits.tsv 要跳过 primary 之类的列，顺序填充会整段错位。
     */
    private String tsv(String name, String kw, String filterVal, boolean filterExactList,
                       int[] kwCols, int[] order, String fmt) {
        StringBuilder sb = new StringBuilder();
        BufferedReader r = null;
        int hit = 0;
        try {
            r = open(name);
            String line;
            while ((line = readLine(r)) != null) {
                String[] f = line.split("\t", -1);
                if (filterVal != null && !filterVal.isEmpty()) {
                    int fc = filterExactList ? 2 : 0;
                    String fv = fc < f.length ? f[fc] : "";
                    if (filterExactList ? !hasLayer(fv, filterVal) : !iContains(fv, filterVal)) {
                        continue;
                    }
                }
                if (kw != null && !kw.isEmpty()) {
                    boolean ok = false;
                    for (int c : kwCols) {
                        if (c < f.length && iContains(f[c], kw)) { ok = true; break; }
                    }
                    if (!ok) continue;
                }
                int oi = 0;
                for (int i = 0; i < fmt.length(); i++) {
                    char ch = fmt.charAt(i);
                    if (ch == '%' && i + 1 < fmt.length() && fmt.charAt(i + 1) == 's') {
                        int c = oi < order.length ? order[oi] : oi;
                        oi++;
                        sb.append(c < f.length ? f[c] : "");
                        i++;
                    } else {
                        sb.append(ch);
                    }
                }
                sb.append('\n');
                hit++;
            }
        } catch (IOException e) {
            return "✘ 读不到 " + name + "（" + dir + "）：" + e.getMessage() + "\n";
        } finally {
            if (r != null) close(r);
        }
        sb.append("命中 ").append(hit).append(" 条\n");
        return sb.toString();
    }

    // ───────────────────────── 命令行入口（宿主对照测试用） ─────────────────────────

    /**
     * 与 {@code selapi} 内建同参数语义的入口，供桌面 javac/java 对照测试调用。
     * 不参与 App 运行路径（App 走 {@link CmdsApi}）。
     */
    public static int run(String[] argv, File dir, java.io.PrintStream out) {
        if (argv.length < 2) {
            out.println("selapi <stats|class|sig|check|limits|tiers|bash> ...");
            return 0;
        }
        SelapiIndex idx = new SelapiIndex(dir);
        String sub = argv[1];
        String first = null;
        String layer = null, api = null, tier = null, kind = null;
        int limit = 100;
        for (int i = 2; i < argv.length; i++) {
            if (argv[i].startsWith("--")) {
                String name = argv[i];
                String val = (i + 1 < argv.length) ? argv[++i] : "";
                if (name.equals("--layer")) layer = val;
                else if (name.equals("--api")) api = val;
                else if (name.equals("--tier")) tier = val;
                else if (name.equals("--kind")) kind = val;
                else if (name.equals("--limit")) {
                    try { limit = Integer.parseInt(val); } catch (NumberFormatException ignored) { }
                }
            } else if (first == null) {
                first = argv[i];
            }
        }
        switch (sub) {
            case "stats":
            case "meta":
                out.print(idx.stats());
                return 0;
            case "class":
            case "cls":
                out.print(idx.cls(first, layer, api, limit));
                return 0;
            case "sig":
            case "member":
                out.print(idx.sig(first, layer, api, limit));
                return 0;
            case "check": {
                if (first == null) { out.println("用法: selapi check <关键词>"); return 2; }
                CheckResult cr = idx.check(first);
                out.print(cr.text);
                return cr.compilable ? 0 : 1;
            }
            case "limits":
                out.print(idx.limits(first, tier));
                return 0;
            case "tiers":
                out.print(idx.tiers());
                return 0;
            case "bash":
                out.print(idx.bash(first, kind));
                return 0;
            default:
                out.println("anbash: selapi: 未知子命令 " + sub);
                return 2;
        }
    }

    /** 宿主对照测试的 main：{@code java com.seltran.shell.kit.engine.SelapiIndex <dir> <args...>} */
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("用法: SelapiIndex <索引目录> <selapi 子命令...>");
            System.exit(2);
        }
        File d = new File(args[0]);
        // rest = ["selapi"] + args[1..] → 长度与 args 相同（不是 args.length-1）
        String[] rest = new String[args.length];
        rest[0] = "selapi";
        System.arraycopy(args, 1, rest, 1, args.length - 1);
        System.exit(run(rest, d, System.out));
    }
}
