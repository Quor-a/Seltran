/* rga —— 文本检索（Anbash 内建实现层）
 *
 * 名字取自 ripgrep-all，语义是「在一堆语料里找那一行」。
 *
 * ── 与 App 侧 CmdsRga 的关系：同名、两套实现、语料范围**有意不同** ──
 *   App 侧：命令表 / 系统提示词 / 权限面 / 源码面 / 元信息 / API 索引（结构化聚合）
 *           / 命令历史 / 任意目录文件
 *   这里  ：索引目录里的纯文本表（limits.tsv / tiers.tsv / bash.tsv / api.meta）
 *           + 任意目录的文件
 * 共同的那部分（这几张表的文本检索 + 文件检索）由 scripts/check-rga-parity.sh
 * 逐条比对**命中集合**：谁改了匹配语义，脚本立刻红。
 *
 * ── 为什么不在这里检索 api.idx ──
 * 它是前缀压缩格式（`<共享前缀长度>\t<残余>`），grep 出来的行是压缩态，
 * 对人没有意义。结构化查询走 `selapi` 内建（同目录另一份实现）。
 *
 * ── 为什么不支持正则 ──
 * 安卓 bionic 有 regex.h，但宿主编译环境（zig/mingw）没有 —— 一旦写进来，
 * 桌面就编不过，这套两端对照测试也就没法跑。宁可少一个开关，也不要一个
 * 「只在某些环境能验证」的实现。正则请用 App 侧 `rga --re`。
 *
 * ── 输出格式 ──
 * 一律 `出处:行号: 内容`（上下文行为 `出处:行号- 内容`），与 App 侧 `rga --flat`
 * 完全一致，方便管道（`| grep`、`| wc -l`）和对照测试。统计与提示一律写 stderr，
 * 保证 stdout 干净。
 */
#include "anbash.h"
#include "rga.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define RGA_MAXLINE       (32 * 1024)
#define RGA_MAX_FILES     3000
#define RGA_MAX_DEPTH     8
#define RGA_MAX_HITS      4000
#define RGA_MAX_FILE_LEN  (2L * 1024 * 1024)
#define RGA_MAX_TOTAL_LEN (48L * 1024 * 1024)
#define RGA_DEF_LIMIT     5

/* 与 App 侧 CmdsRga 保持同名的跳过名单本可以共享，但那是 Java；
 * 这里只对「明显的非文本 / 明显的依赖目录」做同样判断，宁可多搜不要漏搜。 */
static const char *SKIP_DIRS[] = {
    ".git", ".svn", ".hg", "node_modules", "__pycache__", "build", ".gradle",
    ".idea", ".cache", "dist", "target", ".dart_tool", "venv", ".venv",
    "obj", "bin", "out", NULL
};
static const char *SKIP_EXT[] = {
    ".so", ".apk", ".apks", ".jar", ".dex", ".zip", ".gz", ".xz", ".bz2", ".7z",
    ".rar", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp3", ".mp4", ".mkv",
    ".wav", ".ogg", ".ttf", ".otf", ".woff", ".woff2", ".class", ".o", ".a",
    ".elf", ".pack", ".img", ".db", ".sqlite", ".keystore", NULL
};

typedef struct {
    const char **kws;      /* 全部关键词，AND 语义 */
    int    nkw;
    int    icase;          /* 1 = 忽略大小写（默认） */
    int    ctx;
    int    limit;          /* 每个语料最多显示几条 */
    int    count_only;
    int    list_only;
    int    hits;           /* 跨语料命中总数 */
    FILE  *out;
    /* 文件搜索状态 */
    int    files, skipped_bin, skipped_big, skipped_ext, denied;
    long   bytes;
    int    file_cap, byte_cap, hit_cap;
} Rga;

/* ── 匹配：所有关键词都出现才算命中（与 App 侧 AND 语义一致） ── */
static int rga_hit(const Rga *r, const char *line) {
    for (int i = 0; i < r->nkw; i++) {
        if (r->icase) {
            if (!nb_icontains(line, r->kws[i])) return 0;
        } else if (!strstr(line, r->kws[i])) {
            return 0;
        }
    }
    return 1;
}

/* TAB → " · "（U+00B7 = C2 B7）：一行读完、又不丢字段边界。
 * App 侧同一处用的是同一个分隔串，两端输出才能逐字节对上。 */
static void tab_dots(char *dst, size_t cap, const char *src) {
    size_t o = 0;
    for (const char *p = src; *p; p++) {
        if (o + 6 >= cap) break;
        if (*p == '\t') {
            dst[o++] = ' ';
            dst[o++] = (char)0xC2;
            dst[o++] = (char)0xB7;
            dst[o++] = ' ';
        } else {
            dst[o++] = *p;
        }
    }
    dst[o] = 0;
}

static void chomp(char *s) {
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = 0;
}

/* ── 索引目录里的纯文本表 ── */
static int scan_tsv(Rga *r, const char *root, const char *file, const char *srcid) {
    char path[2048];
    snprintf(path, sizeof path, "%s/%s", root, file);
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "anbash: rga: 打不开 %s（SELAPI_ROOT 设了吗）\n", path);
        return 1;
    }
    char buf[RGA_MAXLINE];
    char dotted[RGA_MAXLINE * 2];
    int no = 0, shown = 0;
    while (fgets(buf, sizeof buf, f)) {
        no++;
        chomp(buf);
        if (!buf[0]) continue;
        if (!rga_hit(r, buf)) continue;
        r->hits++;
        shown++;
        if (r->count_only) continue;
        if (shown > r->limit) continue;
        tab_dots(dotted, sizeof dotted, buf);
        fprintf(r->out, "%s:%d: %s\n", srcid, no, dotted);
    }
    fclose(f);
    if (!r->count_only && shown > r->limit) {
        fprintf(stderr, "anbash: rga: %s 还有 %d 条（-n 调大）\n",
                srcid, shown - r->limit);
    }
    return 0;
}

/* ── 文件 ── */

static const char *ext_of(const char *name) {
    const char *d = strrchr(name, '.');
    return d ? d : "";
}

static int ext_skipped(const char *name) {
    const char *e = ext_of(name);
    if (!*e) return 0;
    char low[32];
    size_t n = strlen(e);
    if (n >= sizeof low) return 0;
    for (size_t i = 0; i <= n; i++) low[i] = (char)tolower((unsigned char)e[i]);
    for (int i = 0; SKIP_EXT[i]; i++) if (!strcmp(low, SKIP_EXT[i])) return 1;
    return 0;
}

static int dir_skipped(const char *name, int depth) {
    /* 根目录自身即使叫 .xxx 也要搜（用户显式指定的） */
    if (depth > 0 && name[0] == '.') return 1;
    for (int i = 0; SKIP_DIRS[i]; i++) if (!strcmp(name, SKIP_DIRS[i])) return 1;
    return 0;
}

/* 前 4 KB 有 NUL 就当二进制。比查扩展名可靠（很多脚本没扩展名）。 */
static int looks_text(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    unsigned char buf[4096];
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    if (n == 0) return 1;      /* 空文件算文本但没内容，不计入「二进制」 */
    for (size_t i = 0; i < n; i++) if (buf[i] == 0) return 0;
    return 1;
}

static void grep_file(Rga *r, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { r->denied++; return; }
    char **ring = NULL;
    if (r->ctx > 0) {
        ring = (char **)xmalloc(sizeof(char *) * (size_t)r->ctx);
        for (int i = 0; i < r->ctx; i++) ring[i] = NULL;
    }
    int ring_at = 0, ring_fill = 0, no = 0, last_hit = -1, listed = 0;
    char *buf = (char *)xmalloc(RGA_MAXLINE);
    while (fgets(buf, RGA_MAXLINE, f)) {
        no++;
        chomp(buf);
        int hit = rga_hit(r, buf);
        if (hit) {
            if (r->hits >= RGA_MAX_HITS) { r->hit_cap = 1; break; }
            r->hits++;
            if (r->list_only) {
                if (!listed) { fprintf(r->out, "%s\n", path); listed = 1; }
            } else if (!r->count_only) {
                if (ring) {
                    int from = ring_fill < r->ctx ? 0 : ring_at;
                    for (int i = 0; i < ring_fill; i++) {
                        const char *pv = ring[(from + i) % r->ctx];
                        int pn = no - ring_fill + i;
                        if (pv && pn > last_hit)
                            fprintf(r->out, "%s:%d- %s\n", path, pn, pv);
                    }
                }
                fprintf(r->out, "%s:%d: %s\n", path, no, buf);
                last_hit = no;
            }
        }
        if (ring) {
            free(ring[ring_at]);
            ring[ring_at] = hit ? NULL : xstrdup(buf);   /* 命中行不当自己的上下文 */
            ring_at = (ring_at + 1) % r->ctx;
            if (ring_fill < r->ctx) ring_fill++;
        }
    }
    free(buf);
    if (ring) {
        for (int i = 0; i < r->ctx; i++) free(ring[i]);
        free(ring);
    }
    fclose(f);
}

static int cmp_name(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static void walk(Rga *r, const char *dir, int depth) {
    if (r->hit_cap || r->file_cap || r->byte_cap) return;
    DIR *d = opendir(dir);
    if (!d) { r->denied++; return; }
    char **names = NULL;
    int n = 0, cap = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 32;
            names = (char **)xrealloc(names, sizeof(char *) * (size_t)cap);
        }
        names[n++] = xstrdup(e->d_name);
    }
    closedir(d);
    /* 排序：readdir 顺序不保证，排完同样的搜索每次结果一致，对照测试才有意义 */
    if (n > 1) qsort(names, (size_t)n, sizeof(char *), cmp_name);

    for (int i = 0; i < n; i++) {
        if (r->hit_cap || r->file_cap || r->byte_cap) { free(names[i]); continue; }
        char path[4096];
        snprintf(path, sizeof path, "%s/%s", dir, names[i]);
        struct stat st;
        if (stat(path, &st) != 0) { r->denied++; free(names[i]); continue; }
        if (S_ISDIR(st.st_mode)) {
            if (!dir_skipped(names[i], depth) && depth + 1 <= RGA_MAX_DEPTH)
                walk(r, path, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            if (r->files >= RGA_MAX_FILES) { r->file_cap = 1; free(names[i]); break; }
            if (ext_skipped(names[i])) {
                r->skipped_ext++;
            } else if ((long)st.st_size > RGA_MAX_FILE_LEN) {
                r->skipped_big++;
            } else if (r->bytes + (long)st.st_size > RGA_MAX_TOTAL_LEN) {
                r->byte_cap = 1;
            } else if (!looks_text(path)) {
                r->skipped_bin++;
            } else {
                r->files++;
                r->bytes += (long)st.st_size;
                grep_file(r, path);
            }
        }
        free(names[i]);
    }
    free(names);
}

/* ── 帮助 ── */
static void usage(FILE *o) {
    fputs(
        "rga —— 文本检索（Anbash 内建；同一套语义在 App 侧是 rga 命令）\n"
        "\n"
        "  rga <关键词…>               搜索引目录里的表（limits/tiers/bash/meta）\n"
        "  rga -p <目录> <关键词…>      另外递归搜该目录下的文本文件（跳二进制）\n"
        "\n"
        "  -s, --case      区分大小写（默认忽略）\n"
        "  -n, --limit N   每处最多显示 N 条（默认 5）\n"
        "  -c, --count     只给命中条数\n"
        "  -l, --list      只列命中的文件名（配合 -p）\n"
        "  -C, --ctx N     文件搜索时显示前后各 N 行（0~5）\n"
        "  --src a,b       只搜指定语料（limits,tiers,bash,meta；默认全选）\n"
        "\n"
        "短拼写与 App 侧的 --path / --limit / --ctx / --case 都收：\n"
        "同一个人在两处敲同一件事，不该有两种记法。\n"
        "\n"
        "输出一律 `出处:行号: 内容`，可直接接管道：\n"
        "  rga -p /data/local/tmp error | wc -l\n"
        "  rga camera | grep T1\n"
        "\n"
        "环境: SELAPI_ROOT 指向索引目录（App 启动 shell 时自动设好）\n"
        "不搜 api.idx（前缀压缩格式，grep 出来对人无意义）→ 用 selapi 查；\n"
        "不支持正则（桌面对照环境没有 regex.h）→ 正则用 App 侧 rga --re。\n",
        o);
}

static const char *opt_val(char **a, int argc, const char *name) {
    for (int i = 1; i + 1 < argc; i++) if (!strcmp(a[i], name)) return a[i + 1];
    return NULL;
}

/* 每个选项都同时认短拼写与 App 侧的长拼写。
 * 理由很实际：同一个人在终端里敲 `rga`、在 AI 工具里敲 `rga`，
 * 手机上也只该有一种记法。长短都收，就不用背「这个 -p 那个 --path」。 */
static const char *opt_any(char **a, int argc, const char *shrt, const char *lng) {
    const char *v = opt_val(a, argc, shrt);
    return v ? v : opt_val(a, argc, lng);
}

static int opt_takes_value(const char *a) {
    return !strcmp(a, "-p") || !strcmp(a, "--path")
        || !strcmp(a, "-n") || !strcmp(a, "--limit")
        || !strcmp(a, "-C") || !strcmp(a, "--ctx")
        || !strcmp(a, "--src");
}

int rga_run(int argc, char **argv, FILE *out) {
    Rga r;
    memset(&r, 0, sizeof r);
    r.out = out;
    r.icase = 1;
    r.limit = RGA_DEF_LIMIT;

    if (argc < 2) { usage(out); return 0; }

    const char *srcs[4];
    int nsrc = 0;
    const char *srcopt = opt_val(argv, argc, "--src");
    if (srcopt) {
        /* --src 支持逗号分隔；只认四张表，别的一律按未知处理 */
        static char buf[128];
        snprintf(buf, sizeof buf, "%s", srcopt);
        char *p = buf;
        while (*p && nsrc < 4) {
            char *comma = strchr(p, ',');
            if (comma) *comma = 0;
            if (*p) srcs[nsrc++] = p;
            if (!comma) break;
            p = comma + 1;
        }
    }

    const char *path = opt_any(argv, argc, "-p", "--path");
    const char *ctxs = opt_any(argv, argc, "-C", "--ctx");
    const char *lims = opt_any(argv, argc, "-n", "--limit");

    /* 关键词：非选项参数，且跳过选项的值 */
    const char **kws = (const char **)xmalloc(sizeof(char *) * (size_t)argc);
    int nkw = 0;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-s") || !strcmp(a, "--case")) { r.icase = 0; continue; }
        if (!strcmp(a, "-c") || !strcmp(a, "--count")) { r.count_only = 1; continue; }
        if (!strcmp(a, "-l") || !strcmp(a, "--list")) { r.list_only = 1; continue; }
        if (!strcmp(a, "--flat")) continue;             /* 默认就是平铺，兼容 App 侧写法 */
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(out); free(kws); return 0; }
        if (opt_takes_value(a)) {
            i++;                                        /* 跳过选项值 */
            continue;
        }
        if (a[0] == '-' && a[1]) {
            fprintf(out, "anbash: rga: 未知选项 %s\n", a);
            usage(out);
            free(kws);
            return 2;
        }
        kws[nkw++] = a;
    }
    if (nkw == 0) { usage(out); free(kws); return 0; }
    r.kws = kws;
    r.nkw = nkw;
    if (ctxs) { r.ctx = atoi(ctxs); if (r.ctx < 0) r.ctx = 0; if (r.ctx > 5) r.ctx = 5; }
    if (lims) { r.limit = atoi(lims); if (r.limit <= 0) r.limit = RGA_DEF_LIMIT; }

    const char *root = getenv("SELAPI_ROOT");
    int rc = 0;

    /* ── 1) 索引目录里的表 ── */
    int want_tsv = (nsrc > 0) ? 0 : 1;
    for (int i = 0; i < nsrc; i++) {
        if (!strcmp(srcs[i], "limits") || !strcmp(srcs[i], "tiers")
            || !strcmp(srcs[i], "bash") || !strcmp(srcs[i], "meta")) {
            want_tsv = 1;
        } else {
            fprintf(out, "anbash: rga: 未知语料 %s（可用 limits,tiers,bash,meta）\n", srcs[i]);
            free(kws);
            return 2;
        }
    }
    if (want_tsv) {
        if (!root || !*root) {
            if (!path) {
                fputs("anbash: rga: 未设置 SELAPI_ROOT（应指向索引目录），\n"
                      "            或用 -p <目录> 直接搜文件\n", out);
                free(kws);
                return 1;
            }
        } else {
            struct { const char *id, *file; } T[] = {
                {"limits", "limits.tsv"}, {"tiers", "tiers.tsv"},
                {"bash", "bash.tsv"}, {"meta", "api.meta"}
            };
            for (int i = 0; i < 4; i++) {
                int sel = (nsrc == 0);
                for (int j = 0; j < nsrc; j++) if (!strcmp(srcs[j], T[i].id)) sel = 1;
                if (!sel) continue;
                if (scan_tsv(&r, root, T[i].file, T[i].id) != 0) rc = 1;
            }
        }
    }

    /* ── 2) 文件 ── */
    if (path) {
        struct stat st;
        if (stat(path, &st) != 0) {
            fprintf(out, "anbash: rga: 路径不存在 %s\n", path);
            rc = 1;
        } else if (!S_ISDIR(st.st_mode)) {
            fprintf(out, "anbash: rga: 不是目录 %s\n", path);
            rc = 1;
        } else {
            walk(&r, path, 0);
            if (r.file_cap) fprintf(stderr, "anbash: rga: 文件数已达上限 %d，请收窄目录\n", RGA_MAX_FILES);
            if (r.byte_cap) fprintf(stderr, "anbash: rga: 累计读取已达 %ld MB 上限\n", RGA_MAX_TOTAL_LEN / (1024 * 1024));
            if (r.hit_cap) fprintf(stderr, "anbash: rga: 命中数已达上限 %d，请加关键词\n", RGA_MAX_HITS);
            if (r.denied) fprintf(stderr, "anbash: rga: %d 个目录/文件读不了（权限），不是「没有匹配」\n", r.denied);
            if (r.skipped_bin || r.skipped_ext || r.skipped_big) {
                fprintf(stderr, "anbash: rga: 跳过二进制 %d / 已知非文本 %d / 超 %ldMB %d 个文件；共读 %d 个文本文件\n",
                        r.skipped_bin, r.skipped_ext, RGA_MAX_FILE_LEN / (1024 * 1024),
                        r.skipped_big, r.files);
            }
        }
    }

    if (r.count_only) fprintf(stderr, "anbash: rga: 命中 %d 条\n", r.hits);
    free(kws);
    return rc;
}
