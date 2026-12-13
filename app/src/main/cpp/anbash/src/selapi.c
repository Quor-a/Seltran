/* selapi —— 设备侧 Seltranshell 索引查询（Anbash 内建实现层）
 *
 * 为什么单独成文件：上一版的 selapi 是 fork+exec `python3 tools/query.py`，
 * 而安卓运行时**没有 python3**，所以那套接线在设备上等于没有。这里改成
 * 直接读前缀压缩索引文件，进程内完成，不 fork、不 exec、不依赖解释器。
 *
 * 索引格式（scripts/build-seltranshell-index.py 生成，C 与 Kotlin 共用同一份）：
 *   每行 `<共享前缀长度>\t<该行剩余部分>`，还原后整行为
 *   `fqcn \t kind \t layers \t apis \t removed_in \t signature`
 *   整行按字节序排序 → 同一类的成员连续 → 能边扫边聚合。
 *
 * 只依赖 stdio/stdlib/string/ctype：这样宿主编译器也能编，才能在桌面用同一份
 * 索引做「C 与 Java 输出逐字节一致」的对照测试（见 .wb-tmp/selapi-parity）。
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SEL_MAXLINE (16 * 1024)
#define SEL_DEF_LIMIT 100

/* ── 动态行缓冲 ── */
typedef struct { char *s; size_t cap; } Line;

static void line_init(Line *l) {
    l->cap = 256;
    l->s = (char *)malloc(l->cap);
    if (l->s) l->s[0] = 0;
}

static void line_free(Line *l) { free(l->s); l->s = NULL; }

/* 读一行（不含换行），返回长度；EOF 返回 -1。不用 getline：mingw 目标不一定有。 */
static long rd_line(FILE *f, Line *l) {
    size_t n = 0;
    if (!l->s) return -1;
    for (;;) {
        if (!fgets(l->s + n, (int)(l->cap - n), f)) {
            if (n == 0) return -1;
            break;
        }
        n += strlen(l->s + n);
        if (n > 0 && l->s[n - 1] == '\n') { l->s[--n] = 0; break; }
        if (n + 2 < l->cap) break;
        if (l->cap >= SEL_MAXLINE) break;
        l->cap *= 2;
        {
            char *p = (char *)realloc(l->s, l->cap);
            if (!p) return -1;
            l->s = p;
        }
    }
    return (long)n;
}

/* 取第 idx 个 TAB 分隔字段（0 基） */
static int field(const char *line, int idx, const char **out, size_t *len) {
    const char *p = line;
    for (int i = 0; i < idx; i++) {
        p = strchr(p, '\t');
        if (!p) return 0;
        p++;
    }
    const char *e = strchr(p, '\t');
    if (!e) e = p + strlen(p);
    *out = p;
    *len = (size_t)(e - p);
    return 1;
}

static void fcopy(const char *line, int idx, char *out, size_t cap) {
    const char *p;
    size_t n;
    if (!cap) return;
    if (!field(line, idx, &p, &n)) { out[0] = 0; return; }
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n);
    out[n] = 0;
}

static int icontains(const char *hay, const char *needle) {
    if (!needle || !*needle) return 1;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i]
               && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == nl) return 1;
    }
    return 0;
}

/* 词边界包含：check 必须用这个，不能用裸子串。
 *
 * 裸子串匹配下 `check glob` 会命中 285 条含 GLOBAL_SEARCH 的无关记录，
 * 「能不能编译」这种判定一旦有噪声就等于没有。这里要求匹配两侧不是
 * 标识符字符——`getTorchMode(` 命中，`includeInGlobalSearch` 不命中。 */
static int ident_char(char c) {
    return isalnum((unsigned char)c) || c == '_' || c == '$';
}

static int iword(const char *hay, const char *needle) {
    if (!needle || !*needle) return 1;
    size_t nl = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (p != hay && ident_char(p[-1])) continue;
        size_t i = 0;
        while (i < nl && p[i]
               && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i != nl) continue;
        if (ident_char(p[nl])) continue;   /* 还有后续标识符字符 → 不是同一词 */
        return 1;
    }
    return 0;
}

/* layers 用 '|' 分隔；按整段匹配，避免 system 误命中 system-server */
static int has_layer(const char *layers, const char *want) {
    const char *p = layers;
    size_t wl = strlen(want);
    while (*p) {
        const char *e = strchr(p, '|');
        if (!e) e = p + strlen(p);
        if ((size_t)(e - p) == wl && !strncmp(p, want, wl)) return 1;
        if (!*e) break;
        p = e + 1;
    }
    return 0;
}

/* ── 索引扫描骨架：解码一行交回调，回调返回非 0 提前结束 ── */
typedef int (*row_cb)(const char *full, void *ud);

static int scan_idx(const char *root, row_cb cb, void *ud) {
    char path[SEL_MAXLINE];
    snprintf(path, sizeof path, "%s/api.idx", root);
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "anbash: selapi: 打不开 %s（SELAPI_ROOT 设了吗）\n", path);
        return -1;
    }
    Line raw, cur;
    line_init(&raw);
    line_init(&cur);
    char prev[SEL_MAXLINE];
    prev[0] = 0;
    int stop = 0;
    while (!stop && rd_line(f, &raw) > 0) {
        char plen_s[16];
        fcopy(raw.s, 0, plen_s, sizeof plen_s);
        long plen = atol(plen_s);
        const char *rest = strchr(raw.s, '\t');
        if (!rest) continue;
        rest++;
        if (plen < 0 || plen >= SEL_MAXLINE) continue;
        size_t restn = strlen(rest);
        size_t need = (size_t)plen + restn + 1;
        if (need > cur.cap) {
            size_t nc = cur.cap;
            while (nc < need) nc *= 2;
            char *p = (char *)realloc(cur.s, nc);
            if (!p) break;
            cur.s = p;
            cur.cap = nc;
        }
        memcpy(cur.s, prev, (size_t)plen);
        memcpy(cur.s + plen, rest, restn + 1);
        memcpy(prev, cur.s, need);
        stop = cb(cur.s, ud);
    }
    line_free(&raw);
    line_free(&cur);
    fclose(f);
    return 0;
}

/* ── meta：原样输出 api.meta（两端同一份事实，不各自再算一遍） ── */
static int cmd_meta(const char *root, FILE *o) {
    char path[SEL_MAXLINE];
    snprintf(path, sizeof path, "%s/api.meta", root);
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(o, "✘ 读不到 api.meta（SELAPI_ROOT=%s）\n", root); return 1; }
    Line l;
    line_init(&l);
    while (rd_line(f, &l) > 0) {
        char k[64], *v;
        fcopy(l.s, 0, k, sizeof k);
        v = strchr(l.s, '\t');
        fprintf(o, "%-19s %s\n", k, v ? v + 1 : "");
    }
    line_free(&l);
    fclose(f);
    return 0;
}

/* ── class：同一个 fqcn 的连续行聚合成一行 ──
 *
 * 层的取值是**成员并集**，不是首行：同一类里有的方法只在 public、有的在
 * system，只看首行会把类说成只在某一层。API 范围同理取成员的最小区间。 */
typedef struct {
    const char *kw, *layer, *api;
    int limit, printed, rows;
    char cur_fqcn[SEL_MAXLINE];
    char cur_layers[256];
    int amin, amax, ahas;
    int cur_members;
    FILE *o;
} ClsU;

/* 解析 "24-36" / "24,26-30" / "-" → 更新 min/max。'has' 表示有真实 API level。 */
static void api_union(const char *apis, ClsU *s) {
    const char *p = apis;
    if (!*p || !strcmp(p, "-")) return;
    while (*p) {
        while (*p && (*p == ',' || *p == ' ')) p++;
        if (!*p) break;
        if (!isdigit((unsigned char)*p)) break;
        int a = (int)strtol(p, (char **)&p, 10);
        int b = a;
        if (*p == '-') { p++; b = (int)strtol(p, (char **)&p, 10); }
        if (!s->ahas || a < s->amin) s->amin = a;
        if (!s->ahas || b > s->amax) s->amax = b;
        s->ahas = 1;
        while (*p && *p != ',') p++;
    }
}

static void cls_flush(ClsU *s) {
    if (!s->cur_members) return;
    if (s->printed < s->limit) {
        if (s->ahas) {
            if (s->amin == s->amax) {
                fprintf(s->o, "%s | %s | API %d | %d 成员\n",
                        s->cur_fqcn, s->cur_layers, s->amin, s->cur_members);
            } else {
                fprintf(s->o, "%s | %s | API %d-%d | %d 成员\n",
                        s->cur_fqcn, s->cur_layers, s->amin, s->amax, s->cur_members);
            }
        } else {
            fprintf(s->o, "%s | %s | API 仅 main 快照 | %d 成员\n",
                    s->cur_fqcn, s->cur_layers, s->cur_members);
        }
    }
    s->printed++;
}

static int cls_cb(const char *full, void *ud) {
    ClsU *s = (ClsU *)ud;
    char fqcn[SEL_MAXLINE], layers[256], apis[128];
    fcopy(full, 0, fqcn, sizeof fqcn);
    fcopy(full, 2, layers, sizeof layers);
    fcopy(full, 3, apis, sizeof apis);

    int match = icontains(fqcn, s->kw)
                && (!s->layer || !*s->layer || has_layer(layers, s->layer))
                && (!s->api || !*s->api || icontains(apis, s->api));
    if (!match) return 0;

    if (!strcmp(fqcn, s->cur_fqcn)) {
        s->cur_members++;
        s->rows++;
        api_union(apis, s);
        /* 层并集 */
        static const char *ORD[] = {"public", "system", "module-lib", "system-server"};
        for (int i = 0; i < 4; i++) {
            if (has_layer(layers, ORD[i]) && !has_layer(s->cur_layers, ORD[i])) {
                if (s->cur_layers[0]) strncat(s->cur_layers, "|",
                                              sizeof s->cur_layers - strlen(s->cur_layers) - 1);
                strncat(s->cur_layers, ORD[i],
                        sizeof s->cur_layers - strlen(s->cur_layers) - 1);
            }
        }
        return 0;
    }
    cls_flush(s);
    strcpy(s->cur_fqcn, fqcn);
    strcpy(s->cur_layers, layers);
    s->cur_members = 1;
    s->rows++;
    s->ahas = 0;
    api_union(apis, s);
    return 0;
}

static int cmd_class(const char *root, const char *kw, const char *layer,
                     const char *api, int limit, FILE *o) {
    ClsU s;
    memset(&s, 0, sizeof s);
    s.kw = kw ? kw : "";
    s.layer = layer;
    s.api = api;
    s.limit = limit > 0 ? limit : SEL_DEF_LIMIT;
    s.o = o;
    if (scan_idx(root, cls_cb, &s) < 0) return 1;
    cls_flush(&s);
    fprintf(o, "命中 %d 类 / %d 条\n", s.printed, s.rows);
    return 0;
}

/* ── sig / member：成员签名检索 ── */
typedef struct {
    const char *kw, *layer, *api;
    int limit, hit;
    FILE *o;
} SigU;

static int sig_cb(const char *full, void *ud) {
    SigU *s = (SigU *)ud;
    char fqcn[SEL_MAXLINE], kind[32], layers[256], apis[128], sig[SEL_MAXLINE];
    fcopy(full, 0, fqcn, sizeof fqcn);
    fcopy(full, 1, kind, sizeof kind);
    fcopy(full, 2, layers, sizeof layers);
    fcopy(full, 3, apis, sizeof apis);
    fcopy(full, 5, sig, sizeof sig);
    if (!icontains(sig, s->kw) && !icontains(fqcn, s->kw)) return 0;
    if (s->layer && *s->layer && !has_layer(layers, s->layer)) return 0;
    if (s->api && *s->api && !icontains(apis, s->api)) return 0;
    s->hit++;
    if (s->hit <= s->limit) {
        fprintf(s->o, "%s | %s | %s | API %s | %s\n",
                fqcn, kind, layers, apis, sig);
    }
    return 0;
}

static int cmd_sig(const char *root, const char *kw, const char *layer,
                   const char *api, int limit, FILE *o) {
    SigU s;
    memset(&s, 0, sizeof s);
    s.kw = kw ? kw : "";
    s.layer = layer;
    s.api = api;
    s.limit = limit > 0 ? limit : SEL_DEF_LIMIT;
    s.o = o;
    if (scan_idx(root, sig_cb, &s) < 0) return 1;
    if (s.hit > s.limit) fprintf(o, "… 已达 %d 条上限（加 --api / --layer 收窄）\n", s.limit);
    fprintf(o, "命中 %d 条\n", s.hit);
    return 0;
}

/* ── check：编译可行性判定（本轮接线的目的就在这条） ── */
typedef struct {
    const char *kw;
    int pub, sys_only, none, shown;
    FILE *o;
} ChkU;

static int chk_cb(const char *full, void *ud) {
    ChkU *s = (ChkU *)ud;
    char fqcn[SEL_MAXLINE], kind[32], layers[256], apis[128], sig[SEL_MAXLINE];
    fcopy(full, 0, fqcn, sizeof fqcn);
    fcopy(full, 1, kind, sizeof kind);
    fcopy(full, 2, layers, sizeof layers);
    fcopy(full, 3, apis, sizeof apis);
    fcopy(full, 5, sig, sizeof sig);
    /* check 用词边界匹配：这是「能不能 public 编译」的判定，不能有子串噪声 */
    if (!iword(sig, s->kw) && !iword(fqcn, s->kw)) return 0;
    if (has_layer(layers, "public")) {
        s->pub++;
        if (s->pub <= 3) {
            fprintf(s->o, "  %s | %s | API %s | %s\n", fqcn, kind, apis, sig);
        }
    } else if (has_layer(layers, "system") || has_layer(layers, "module-lib")
               || has_layer(layers, "system-server")) {
        s->sys_only++;
        if (s->sys_only <= 3) {
            fprintf(s->o, "  %s | %s | %s | API %s | %s\n",
                    fqcn, kind, layers, apis, sig);
        }
    } else {
        s->none++;
    }
    s->shown++;
    return 0;
}

static int cmd_check(const char *root, const char *kw, FILE *o) {
    ChkU s;
    memset(&s, 0, sizeof s);
    s.kw = kw ? kw : "";
    s.o = o;
    if (scan_idx(root, chk_cb, &s) < 0) return 1;
    if (s.pub > 0) {
        fprintf(o, "✔ public 层命中 %d 条：可以 public 编译（示例 ≤3 条）\n", s.pub);
        return 0;
    }
    if (s.sys_only > 0) {
        fprintf(o, "✘ public 层 0 命中；system/module-lib 层有 %d 条 —— "
                   "能查到名字但 public 编译不到（@hide/@SystemApi）\n", s.sys_only);
        return 1;
    }
    fprintf(o, "✘ 全层 0 命中（%d 条其它层记录）：名字或签名大概率记错\n", s.none);
    return 1;
}

/* ── 通用 TSV 扫描 ──
 *
 * order[] 是「按什么顺序取字段」——不是 0,1,2,3 顺序填充。
 * limits.tsv 要跳过 tiers 之外的列（face perm primary public other aosp note），
 * 顺序填充会把 perm 之后整段错位，正是本项目反复踩的「同一事实写两遍」同类问题：
 * 布局只有一处定义（order），显示格式里不再隐含列号。 */
static int ts_scan(const char *root, const char *file, const char *kw,
                   int filter_col, const char *filter_val, int filter_exact_list,
                   int kw_cols[], int ncols, const int *order, int norder,
                   const char *fmt, FILE *o) {
    char path[SEL_MAXLINE];
    snprintf(path, sizeof path, "%s/%s", root, file);
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(o, "✘ 读不到 %s\n", file); return 1; }
    Line l;
    line_init(&l);
    int hit = 0;
    /* 表头单独一行，让人知道列含义（两个实现都打，保证输出一致） */
    while (rd_line(f, &l) > 0) {
        if (filter_col >= 0 && filter_val && *filter_val) {
            char fv[256];
            fcopy(l.s, filter_col, fv, sizeof fv);
            /* tiers 列是 '|' 分隔列表：--tier T1 必须整段相等，
             * 不能用子串（否则将来出现 T10 就会误命中 T1）。 */
            if (filter_exact_list ? !has_layer(fv, filter_val)
                                  : !icontains(fv, filter_val)) continue;
        }
        int ok = (kw && *kw) ? 0 : 1;
        for (int i = 0; i < ncols && !ok; i++) {
            char fv[SEL_MAXLINE];
            fcopy(l.s, kw_cols[i], fv, sizeof fv);
            if (icontains(fv, kw)) ok = 1;
        }
        if (!ok) continue;
        const char *p = fmt;
        int oi = 0;
        while (*p) {
            const char *pc = strchr(p, '%');
            if (!pc) { fputs(p, o); break; }
            fwrite(p, 1, (size_t)(pc - p), o);
            if (pc[1] == 's') {
                char fv[SEL_MAXLINE];
                fcopy(l.s, oi < norder ? order[oi] : oi, fv, sizeof fv);
                oi++;
                fputs(fv, o);
                p = pc + 2;
            } else if (pc[1] == '%') {
                fputc('%', o);
                p = pc + 2;
            } else {
                fputc('%', o);
                p = pc + 1;
            }
        }
        fputc('\n', o);
        hit++;
    }
    line_free(&l);
    fclose(f);
    fprintf(o, "命中 %d 条\n", hit);
    return 0;
}

/* ── 帮助 ── */
static void usage(FILE *o) {
    fputs(
        "selapi —— Seltranshell 索引查询（进程内直读索引，不需要 python3）\n"
        "\n"
        "  selapi stats                            索引规模与层分布\n"
        "  selapi class <关键词> [--layer L] [--api N]   查类（按类聚合成员数）\n"
        "  selapi sig <关键词>   [--layer L] [--api N]   查成员签名\n"
        "  selapi member <关键词>                       同 sig\n"
        "  selapi check <关键词>                        public 层能否编译（写代码前先跑）\n"
        "  selapi limits [关键词] [--tier T1..T6]       45 个权限面归因\n"
        "  selapi tiers                               六层归因定义\n"
        "  selapi bash [关键词] [--kind K]             anbash 自身源码面\n"
        "  selapi meta                                 原始 api.meta\n"
        "\n"
        "环境: SELAPI_ROOT 指向索引目录（含 api.idx / api.meta / limits.tsv / bash.tsv）\n",
        o);
}

/* 解析 `--opt val`，返回该选项的值；缺省 NULL */
static const char *optval(char **a, int argc, const char *name) {
    for (int i = 1; i + 1 < argc; i++) {
        if (!strcmp(a[i], name)) return a[i + 1];
    }
    return NULL;
}

/* 收集子命令之后第一个非选项参数（跳过选项及其值）。
 * 必须从 i=2 起：a[1] 是子命令本身，从 1 起会把 "class" / "check" 当成关键词，
 * 于是任何查询都变成「查含 class 的行」——首版就是这样错的，输出全对不上。 */
static const char *first_arg(char **a, int argc) {
    for (int i = 2; i < argc; i++) {
        if (!strncmp(a[i], "--", 2)) { i++; continue; }
        return a[i];
    }
    return NULL;
}

static int optint(char **a, int argc, const char *name, int def) {
    const char *v = optval(a, argc, name);
    if (!v) return def;
    int n = atoi(v);
    return n > 0 ? n : def;
}

int selapi_run(int argc, char **argv, FILE *out) {
    char rootbuf[SEL_MAXLINE];
    const char *root;
    if (argc < 2) { usage(out); return 0; }
    root = getenv("SELAPI_ROOT");
    if (!root || !*root) {
        fputs("anbash: selapi: 未设置 SELAPI_ROOT（应指向 api.idx 所在目录）\n", out);
        return 1;
    }
    snprintf(rootbuf, sizeof rootbuf, "%s", root);
    root = rootbuf;

    const char *sub = argv[1];
    if (!strcmp(sub, "help") || !strcmp(sub, "--help") || !strcmp(sub, "-h")) {
        usage(out);
        return 0;
    }
    if (!strcmp(sub, "stats") || !strcmp(sub, "meta")) return cmd_meta(root, out);
    if (!strcmp(sub, "class") || !strcmp(sub, "cls")) {
        return cmd_class(root, first_arg(argv, argc), optval(argv, argc, "--layer"),
                         optval(argv, argc, "--api"),
                         optint(argv, argc, "--limit", SEL_DEF_LIMIT), out);
    }
    if (!strcmp(sub, "sig") || !strcmp(sub, "member")) {
        return cmd_sig(root, first_arg(argv, argc), optval(argv, argc, "--layer"),
                       optval(argv, argc, "--api"),
                       optint(argv, argc, "--limit", SEL_DEF_LIMIT), out);
    }
    if (!strcmp(sub, "check")) {
        const char *kw = first_arg(argv, argc);
        if (!kw) { fputs("用法: selapi check <关键词>\n", out); return 2; }
        return cmd_check(root, kw, out);
    }
    if (!strcmp(sub, "limits")) {
        /* limits.tsv: 0 face 1 perm 2 tiers 3 primary 4 public 5 other 6 aosp 7 note */
        int kw_cols[] = {0, 1, 3, 7};
        int order[] = {0, 1, 2, 4, 5, 6, 7};
        const char *tier = optval(argv, argc, "--tier");
        return ts_scan(root, "limits.tsv", first_arg(argv, argc),
                       2, tier, 1, kw_cols, 4, order, 7,
                       "%s | %s | %s | public %s / 其它层 %s | %s | %s", out);
    }
    if (!strcmp(sub, "tiers")) {
        /* tiers.tsv: 0 id 1 name 2 face_count 3 desc */
        int order[] = {0, 1, 2, 3};
        return ts_scan(root, "tiers.tsv", NULL, -1, NULL, 0, NULL, 0, order, 4,
                       "%s %s | %s 面 | %s", out);
    }
    if (!strcmp(sub, "bash")) {
        /* bash.tsv: 0 kind 1 name 2 file 3 line 4 help */
        int kw_cols[] = {0, 1, 2, 4};
        int order[] = {0, 1, 2, 3, 4};
        const char *kind = optval(argv, argc, "--kind");
        return ts_scan(root, "bash.tsv", first_arg(argv, argc),
                       kind ? 0 : -1, kind, 0, kw_cols, 4, order, 5,
                       "%s | %s | %s:%s | %s", out);
    }
    fprintf(out, "anbash: selapi: 未知子命令 %s\n", sub);
    usage(out);
    return 2;
}
