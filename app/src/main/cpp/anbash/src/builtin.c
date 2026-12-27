/* Anbash 内建命令：全部在 shell 自身进程内实现，不调用外部程序。 */
#include "anbash.h"
#include "rga.h"
#include "selapi.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <poll.h>
#include <regex.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

typedef struct { const char *name; int (*fn)(Ctx *, char **); const char *help; } Bi;

static int bi_cd(Ctx *, char **), bi_pwd(Ctx *, char **), bi_echo(Ctx *, char **),
       bi_export(Ctx *, char **), bi_unset(Ctx *, char **), bi_set(Ctx *, char **),
       bi_read(Ctx *, char **), bi_test(Ctx *, char **), bi_true(Ctx *, char **),
       bi_false(Ctx *, char **), bi_type(Ctx *, char **), bi_help(Ctx *, char **),
       bi_command(Ctx *, char **),
       bi_exit(Ctx *, char **), bi_eval(Ctx *, char **), bi_exec(Ctx *, char **),
       bi_source(Ctx *, char **), bi_wait(Ctx *, char **), bi_umask(Ctx *, char **),
       bi_shift(Ctx *, char **), bi_break(Ctx *, char **), bi_continue(Ctx *, char **),
       bi_return(Ctx *, char **), bi_history(Ctx *, char **),
       bi_alias(Ctx *, char **), bi_unalias(Ctx *, char **),
       bi_getprop(Ctx *, char **), bi_setprop(Ctx *, char **),
       bi_selapi(Ctx *, char **), bi_rga(Ctx *, char **), bi_trap(Ctx *, char **),
       bi_colon(Ctx *, char **), bi_local(Ctx *, char **), bi_let(Ctx *, char **),
       bi_getopts(Ctx *, char **),
       bi_printf(Ctx *, char **), bi_jobs_wrap(Ctx *, char **),
       bi_fg_wrap(Ctx *, char **), bi_bg_wrap(Ctx *, char **),
       bi_sel(Ctx *, char **), bi_declare(Ctx *, char **), bi_expr(Ctx *, char **),
       bi_mapfile(Ctx *, char **);

static Bi BIS[] = {
    {"cd", bi_cd, "cd [dir] — 切换工作目录（~ / - 支持）"},
    {"pwd", bi_pwd, "pwd — 输出当前目录"},
    {"echo", bi_echo, "echo [-n] [-e] [args] — 输出参数"},
    {"printf", bi_printf, "printf fmt [args] — 格式化输出（%s %d %%）"},
    {"export", bi_export, "export NAME[=VAL] — 设置导出变量"},
    {"declare", bi_declare, "declare [-A|-a|-i|-x|-r|-p] NAME[=VAL]… — 声明变量/数组"},
    {"typeset", bi_declare, "typeset — 同 declare"},
    {"unset", bi_unset, "unset NAME… — 删除变量或数组元素 unset 'a[i]'"},
    {"set", bi_set, "set [-e|-u|-x] [-- args] / set -o [pipefail] — 选项与位置参数"},
    {"read", bi_read, "read [-r] [-a ARR] [-n N] [-N N] [-d CH] [-u FD] [-p MSG] [NAME...] — 读一行/字段；无名字进 REPLY"},
    {"mapfile", bi_mapfile, "mapfile [-t] [-n N] [-s N] [-O N] [-u FD] [-d CH] [ARRAY] — 按行读入数组（默认 MAPFILE）"},
    {"readarray", bi_mapfile, "readarray — 同 mapfile"},
    {"test", bi_test, "test EXPR — 条件判断"},
    {"[", bi_test, "[ EXPR ] — 条件判断"},
    {":", bi_colon, ": [args] — 恒真、无副作用（while :; do 的占位）"},
    {"local", bi_local, "local NAME[=VAL]… — 函数内局部变量"},
    {"let", bi_let, "let EXPR… — 算术求值，末值为 0 则退 1"},
    {"expr", bi_expr, "expr EXPR — 表达式求值（算术/比较/字符串/length/正则）"},
    {"getopts", bi_getopts, "getopts optstring name [args…] — 解析 -abc 选项"}, 
    {"true", bi_true, "true — 返回 0"},
    {"false", bi_false, "false — 返回 1"},
    {"type", bi_type, "type NAME — 报告内建/函数/文件"},
    {"command", bi_command, "command [-v|-V] NAME… — 查命令位置；command NAME 运行时跳过函数/别名"},
    {"help", bi_help, "help — 列出内建命令"},
    {"exit", bi_exit, "exit [n] — 退出 shell"},
    {"eval", bi_eval, "eval [args] — 拼接后由本 shell 重新解析执行"},
    {"exec", bi_exec, "exec cmd [args] — 用命令替换本进程"},
    {"source", bi_source, "source file — 在当前 shell 读文件执行"},
    {".", bi_source, ". file — 同 source"},
    {"jobs", bi_jobs_wrap, "jobs — 列出后台作业"},
    {"fg", bi_fg_wrap, "fg — 把最近作业调回前台"},
    {"bg", bi_bg_wrap, "bg — 继续最近作业"},
    {"wait", bi_wait, "wait [pid] — 等待子进程"},
    {"umask", bi_umask, "umask [mask] — 显示或设置 umask"},
    {"shift", bi_shift, "shift [n] — 移动位置参数"},
    {"break", bi_break, "break [n] — 跳出循环"},
    {"continue", bi_continue, "continue [n] — 继续下一轮"},
    {"return", bi_return, "return [n] — 从函数返回"},
    {"history", bi_history, "history — 显示命令历史"},
    {"alias", bi_alias, "alias [NAME=VAL] — 定义/列出别名"},
    {"unalias", bi_unalias, "unalias NAME — 删除别名"},
    {"getprop", bi_getprop, "getprop KEY — 安卓系统属性（Android 专有内建）"},
    {"setprop", bi_setprop, "setprop KEY VAL — 设置安卓系统属性"},
    {"selapi", bi_selapi, "selapi <stats|class|sig|check|limits|tiers|bash> [args] — 查 AOSP public API 面（进程内直读索引）"},
    {"rga", bi_rga, "rga [-s] [-n N] [-p DIR] [-C N] <关键词…> — 在索引表/目录里找那一行（App 侧同名命令的 shell 版）"},
    {"sel", bi_sel, "sel <引擎命令> [参数…] — 把命令交给 SeltranShell 引擎（app/settings/dumpsys/sysprop…），支持管道/替换"},
    {"trap", bi_trap, "trap ['命令'|''|-] 信号… — 信号到达/退出时执行（EXIT INT TERM HUP QUIT USR1 USR2）"},
    {NULL, NULL, NULL}
};
static int NBI = (int)(sizeof(BIS) / sizeof(BIS[0])) - 1;

int is_builtin(const char *n) {
    for (int i = 0; i < NBI; i++) if (!strcmp(BIS[i].name, n)) return 1;
    return 0;
}
void builtin_list(FILE *out) {
    for (int i = 0; i < NBI; i++) fprintf(out, "  %s\n", BIS[i].help);
}
int call_builtin(Ctx *c, char **argv) {
    for (int i = 0; i < NBI; i++)
        if (!strcmp(BIS[i].name, argv[0])) return BIS[i].fn(c, argv);
    return 127;
}

/* ── 别名表（自研，替换首个词一次） ── */
typedef struct { char *name, *val; } Alias;
static Alias ALIASES[128]; static int NALIAS = 0;
static const char *alias_get(const char *n) {
    for (int i = 0; i < NALIAS; i++) if (!strcmp(ALIASES[i].name, n)) return ALIASES[i].val;
    return NULL;
}
char **alias_expand(char **argv) {
    if (!argv[0]) return NULL;
    const char *v = alias_get(argv[0]);
    if (!v) return NULL;
    char **out = strvec_new();
    /* 别名值按空白切成若干字段（值里不能含管道/重定向，符合 shell 惯例） */
    const char *p = v;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        char *t = xmalloc((size_t)(p - s) + 1);
        memcpy(t, s, (size_t)(p - s)); t[p - s] = 0;
        strvec_push(&out, t);
    }
    for (int i = 1; argv[i]; i++) strvec_push(&out, xstrdup(argv[i]));
    return out;
}

static int bi_cd(Ctx *c, char **a) {
    const char *d = a[1];
    if (!d || !strcmp(d, "~")) d = ctx_var_get(c, "HOME");
    if (!d) d = ".";
    char *target = xstrdup(d);
    if (!strcmp(d, "-")) {
        const char *old = ctx_var_get(c, "OLDPWD");
        if (!old) { fputs("anbash: cd: OLDPWD not set\n", stderr); free(target); return 1; }
        free(target); target = xstrdup(old);
    }
    char cwd[4096];
    if (!getcwd(cwd, sizeof(cwd))) cwd[0] = 0;
    if (chdir(target)) { fprintf(stderr, "anbash: cd: %s: %s\n", target, strerror(errno)); free(target); return 1; }
    ctx_var_set(c, "OLDPWD", cwd, -1);
    if (!getcwd(cwd, sizeof(cwd))) cwd[0] = 0;
    ctx_var_set(c, "PWD", cwd, 1);
    if (!strcmp(d, "-")) printf("%s\n", cwd);
    free(target);
    return 0;
}
static int bi_pwd(Ctx *c, char **a) {
    (void)a;
    char b[4096];
    if (getcwd(b, sizeof(b))) puts(b);
    else { const char *p = ctx_var_get(c, "PWD"); puts(p ? p : ""); }
    return 0;
}
static int bi_echo(Ctx *c, char **a) {
    (void)c;
    int i = 1, nflag = 0, eflag = 0;
    while (a[i] && a[i][0] == '-' && a[i][1] && !strpbrk(a[i] + 1, "ne")) break;
    while (a[i] && !strcmp(a[i], "-n")) { nflag = 1; i++; }
    while (a[i] && !strcmp(a[i], "-e")) { eflag = 1; i++; }
    int first = 1;
    for (; a[i]; i++) {
        if (!first) fputc(' ', stdout);
        first = 0;
        if (eflag) {
            for (const char *p = a[i]; *p; p++) {
                if (*p == '\\' && p[1]) {
                    p++;
                    switch (*p) { case 'n': fputc('\n', stdout); break;
                        case 't': fputc('\t', stdout); break;
                        case '\\': fputc('\\', stdout); break;
                        default: fputc('\\', stdout); fputc(*p, stdout); }
                } else fputc(*p, stdout);
            }
        } else fputs(a[i], stdout);
    }
    if (!nflag) fputc('\n', stdout);
    return 0;
}
/* 解码一个反斜杠转义：p 指向 '\'，返回其后位置；写出的字节放 ob/on。
 * 格式串与 %b 共用同一份解码，避免两边转义集越改越不一样。 */
static const char *esc_decode(const char *p, char *ob, int *on) {
    p++;
    *on = 1;
    switch (*p) {
    case 'n': ob[0] = '\n'; break;
    case 't': ob[0] = '\t'; break;
    case 'r': ob[0] = '\r'; break;
    case 'a': ob[0] = '\a'; break;
    case 'b': ob[0] = '\b'; break;
    case 'f': ob[0] = '\f'; break;
    case 'v': ob[0] = '\v'; break;
    case '\\': ob[0] = '\\'; break;
    case '\'': ob[0] = '\''; break;
    case '"': ob[0] = '"'; break;
    case '0': {                       /* \0nnn 八进制 */
        unsigned v = 0; int k = 0;
        p++;
        while (k < 3 && *p >= '0' && *p <= '7') { v = v * 8 + (unsigned)(*p - '0'); p++; k++; }
        ob[0] = (char)(v & 255); return p;
    }
    case 'x': {                       /* \xHH 十六进制 */
        unsigned v = 0; int k = 0;
        p++;
        while (k < 2 && isxdigit((unsigned char)*p)) {
            char d = *p;
            int h = isdigit((unsigned char)d) ? d - '0' : (tolower((unsigned char)d) - 'a' + 10);
            v = v * 16 + (unsigned)h; p++; k++;
        }
        if (!k) { ob[0] = '\\'; ob[1] = 'x'; *on = 2; return p; }
        ob[0] = (char)(v & 255); return p;
    }
    case 0: ob[0] = '\\'; *on = 0; return p;
    default: ob[0] = '\\'; ob[1] = *p; *on = 2; break;
    }
    return p + 1;
}

static int bi_printf(Ctx *c, char **a) {
    (void)c;
    if (!a[1]) { fputs("anbash: printf: format required\n", stderr); return 2; }
    const char *f = a[1];
    int ai = 2;
    /* POSIX：格式里的转换用完后，若还有参数就把格式整段重来一遍，
     * 直到参数耗尽或这一遍没有吃掉任何参数为止。旧的「只扫一遍」会
     * 让 printf "%s\n" a b 丢掉 b，进程替换里的多行输出就跟着缺行。 */
    for (;;) {
        int used = 0;
        for (const char *p = f; *p; p++) {
            if (*p == '\\') {
                char ob[4]; int on = 0;
                p = esc_decode(p, ob, &on);
                for (int k = 0; k < on; k++) fputc(ob[k], stdout);
                p--;                    /* 抵消 for 的 p++ */
                continue;
            }
            if (*p != '%') { fputc(*p, stdout); continue; }
            p++;
            if (!*p) { fputc('%', stdout); break; }
            if (*p == '%') { fputc('%', stdout); continue; }

            char spec[48]; int sn = 0, nd = 0;
            spec[sn++] = '%';
            while (*p && strchr("-+ #0", *p)) { if (sn < 30) spec[sn++] = *p; p++; }
            while (*p && isdigit((unsigned char)*p) && nd++ < 8) { if (sn < 34) spec[sn++] = *p; p++; }
            if (*p == '.') {
                if (sn < 34) spec[sn++] = *p;
                p++; nd = 0;
                while (*p && isdigit((unsigned char)*p) && nd++ < 8) { if (sn < 38) spec[sn++] = *p; p++; }
            }
            while (*p && strchr("lhLjzt", *p)) p++;   /* 长度修饰统一按 ll / double */
            char cv = *p;
            if (!cv) { fputc('%', stdout); break; }
            /* 不在这里 p++：外层 for 的 p++ 就是用来越过转换字符的，
             * 再加一次会把转换符后面的那个字符吞掉（"%s=%d" 的 '=' 就没了）。 */

            const char *v = a[ai] ? a[ai++] : "";
            used++;
            char out[1024];
            switch (cv) {
            case 's':
                spec[sn++] = 's'; spec[sn] = 0;
                snprintf(out, sizeof out, spec, v); fputs(out, stdout); break;
            case 'c':
                spec[sn++] = 'c'; spec[sn] = 0;
                snprintf(out, sizeof out, spec, v[0] ? (unsigned char)v[0] : 0);
                fputs(out, stdout); break;
            case 'd': case 'i':
                spec[sn++] = 'l'; spec[sn++] = 'l'; spec[sn++] = cv; spec[sn] = 0;
                snprintf(out, sizeof out, spec, (long long)strtoll(v, NULL, 10));
                fputs(out, stdout); break;
            case 'u': case 'o': case 'x': case 'X':
                spec[sn++] = 'l'; spec[sn++] = 'l'; spec[sn++] = cv; spec[sn] = 0;
                snprintf(out, sizeof out, spec, (unsigned long long)strtoull(v, NULL, 0));
                fputs(out, stdout); break;
            case 'f': case 'F': case 'e': case 'E': case 'g': case 'G':
                spec[sn++] = cv; spec[sn] = 0;
                snprintf(out, sizeof out, spec, strtod(v, NULL));
                fputs(out, stdout); break;
            case 'b': {
                const char *q = v;
                while (*q) {
                    if (*q == '\\') { char ob[4]; int on = 0; q = esc_decode(q, ob, &on);
                                      for (int k = 0; k < on; k++) fputc(ob[k], stdout); }
                    else fputc(*q++, stdout);
                }
                break;
            }
            default:
                fputc('%', stdout); fputc(cv, stdout);
                break;
            }
        }
        if (!a[ai] || !used) break;
    }
    return 0;
}
static int bi_export(Ctx *c, char **a) {
    if (!a[1]) {
        for (int i = 0; i <= c->fun_depth; i++) {
            for (Var *v = c->scopes[i].head; v; v = v->next)
                if (v->exported) printf("export %s=%s\n", v->name, v->val);
        }
        return 0;
    }
    for (int i = 1; a[i]; i++) {
        const char *e = strchr(a[i], '=');
        if (e) {
            char *n = xmalloc((size_t)(e - a[i]) + 1);
            memcpy(n, a[i], (size_t)(e - a[i])); n[e - a[i]] = 0;
            ctx_var_set(c, n, e + 1, 1); free(n);
        } else {
            const char *v = ctx_var_get(c, a[i]);
            ctx_var_set(c, a[i], v ? v : "", 1);
        }
    }
    return 0;
}
/* declare / typeset：-A 关联、-a 索引、-i 整数、-x 导出、-r 只读、-p 打印。
 * 无参数时列出全部变量（仅全局层，与 bash 的「当前作用域」近似）。 */
static int bi_declare(Ctx *c, char **a) {
    int optA = 0, opta = 0, opti = 0, optx = 0, optr = 0, optp = 0;
    int i = 1;
    for (; a[i] && a[i][0] == '-' && a[i][1]; i++) {
        for (const char *q = a[i] + 1; *q; q++) {
            switch (*q) {
            case 'A': optA = 1; break;
            case 'a': opta = 1; break;
            case 'i': opti = 1; break;
            case 'x': optx = 1; break;
            case 'r': optr = 1; break;
            case 'p': optp = 1; break;
            default:
                fprintf(stderr, "anbash: declare: 不支持 -%c\n", *q);
                return 2;
            }
        }
    }
    if (optp) {
        if (a[i]) {                       /* declare -p NAME：只打指定变量 */
            for (; a[i]; i++) {
                int found = 0;
                for (int k = c->fun_depth; k >= 0; k--) {
                    if (scope_get(&c->scopes[k], a[i])
                        || scope_arr_exists(&c->scopes[k], a[i])) {
                        scope_dump_var(&c->scopes[k], a[i], stdout);
                        found = 1; break;
                    }
                }
                if (!found) { fprintf(stderr, "anbash: declare: %s: 未定义\n", a[i]); return 1; }
            }
        } else scope_dump(&c->scopes[0], stdout);
        return 0;
    }
    if (!a[i]) { scope_dump(&c->scopes[0], stdout); return 0; }
    int mask = (optx ? 1 : 0) | (optr ? 2 : 0) | (opti ? 4 : 0);
    for (; a[i]; i++) {
        char *asg = strchr(a[i], '=');
        char *name = asg ? xmalloc((size_t)(asg - a[i]) + 1) : xstrdup(a[i]);
        if (asg) { memcpy(name, a[i], (size_t)(asg - a[i])); name[asg - a[i]] = 0; }
        Scope *dst = &c->scopes[0];
        if (!name[0] || !(isalpha((unsigned char)name[0]) || name[0] == '_')) {
            fprintf(stderr, "anbash: declare: `%s': 不是合法标识符\n", name);
            free(name); return 1;
        }
        if (optA) scope_arr_make_assoc(dst, name);
        else if (opta && !scope_arr_exists(dst, name)) scope_set_arr(dst, name, NULL, 0);
        if (mask) scope_set_attr(dst, name, mask, mask);
        if (asg) {
            if (opti) {
                char *end = NULL; long v = strtol(asg + 1, &end, 10);
                char buf[32]; snprintf(buf, sizeof(buf), "%ld", end && !*end ? v : 0);
                ctx_var_set(c, name, buf, optx ? 1 : -1);
            } else ctx_var_set(c, name, asg + 1, optx ? 1 : -1);
        }
        free(name);
    }
    return 0;
}
static int bi_unset(Ctx *c, char **a) {
    for (int i = 1; a[i]; i++) {
        char *br = strchr(a[i], '[');
        if (br && br[1] && strchr(br + 1, ']')) {
            /* unset 'a[3]' / 'm[k]'：只删一个元素，不删整个变量 */
            char *name = xmalloc((size_t)(br - a[i]) + 1);
            memcpy(name, a[i], (size_t)(br - a[i])); name[br - a[i]] = 0;
            char *key = xstrdup(br + 1);
            char *rb = strchr(key, ']'); if (rb) *rb = 0;
            for (int k = c->fun_depth; k >= 0; k--) {
                if (scope_map_get(&c->scopes[k], name, key) || scope_arr_exists(&c->scopes[k], name)) {
                    scope_map_unset(&c->scopes[k], name, key);
                    break;
                }
            }
            free(name); free(key);
            continue;
        }
        for (int k = 0; k <= c->fun_depth; k++) scope_unset(&c->scopes[k], a[i]);
    }
    return 0;
}
static int bi_set(Ctx *c, char **a) {
    if (!strcmp(a[1] ? a[1] : "", "--")) {
        /* ★ 不能指向内建调用的临时 argv：内建返回后它会被释放。 */
        const char *zero = (c->argv0 && c->argv0[0]) ? c->argv0[0] : ANBASH_NAME;
        char *z = xstrdup(zero);
        if (c->argv0_owned) { strvec_free(c->argv0_base); c->argv0_owned = 0; }
        char **v = strvec_new();
        strvec_push(&v, z);       /* $0 保留 */
        for (int i = 2; a[i]; i++) strvec_push(&v, xstrdup(a[i]));
        c->argv0 = v; c->argv0_base = v;
        c->argc0 = strvec_len(v); c->argv0_owned = 1;
        return 0;
    }
    /* ★ set -o pipefail / set +o pipefail / set -o（列选项）。
     * 旧实现只有单字母开关（-e/-u/-x），`set -o pipefail` 落进「忽略」分支，
     * 之后 `false | true` 的 $? 还是 0 —— 管道失败被静默吞掉。 */
    if (a[1] && (!strcmp(a[1], "-o") || !strcmp(a[1], "+o"))) {
        int on = a[1][0] == '-';
        if (!a[2]) {
            printf("errexit        \t%s\n", c->opt_errexit ? "on" : "off");
            printf("nounset        \t%s\n", c->opt_nounset ? "on" : "off");
            printf("pipefail       \t%s\n", c->opt_pipefail ? "on" : "off");
            printf("xtrace         \t%s\n", c->opt_xtrace ? "on" : "off");
            return 0;
        }
        if (!strcmp(a[2], "pipefail")) c->opt_pipefail = on;
        else if (!strcmp(a[2], "errexit")) c->opt_errexit = on;
        else if (!strcmp(a[2], "nounset")) c->opt_nounset = on;
        else if (!strcmp(a[2], "xtrace")) c->opt_xtrace = on;
        else return 0;
        return 0;
    }
    /* 选项簇：`set -e` / `set -eu` / `set -eo pipefail`（末尾 o 表示后面跟选项名） */
    if (a[1] && (a[1][0] == '-' || a[1][0] == '+') && a[1][1]) {
        char sign = a[1][0];
        for (const char *q = a[1] + 1; *q; q++) {
            char o = *q;
            if (o == 'e') c->opt_errexit = (sign == '-');
            else if (o == 'u') c->opt_nounset = (sign == '-');
            else if (o == 'x') c->opt_xtrace = (sign == '-');
            else if (o == 'o' && !q[1] && a[2]) {
                int on = (sign == '-');
                if (!strcmp(a[2], "pipefail")) c->opt_pipefail = on;
                else if (!strcmp(a[2], "errexit")) c->opt_errexit = on;
                else if (!strcmp(a[2], "nounset")) c->opt_nounset = on;
                else if (!strcmp(a[2], "xtrace")) c->opt_xtrace = on;
            }
            /* 其余单字母选项仍按旧行为忽略，写在边界里 */
        }
        return 0;
    }
    for (Var *v = c->scopes[0].head; v; v = v->next)
        printf("%s=%s\n", v->name, v->val);
    return 0;
}
/* 按 IFS 把一行切成字段。IFS 的默认空白（空格/tab）连续算一个且忽略首尾；
 * 非空白分隔符（如 ';'）连续算两个（中间是空字段），与 bash 一致。 */
static char **split_ifs(const char *line, const char *ifs) {
    char **f = strvec_new();
    if (!ifs) ifs = " \t\n";
    /* isws[c]：0 非分隔符；1 IFS 空白（空格/tab，连续算一个、忽略首尾）；
     * 2 IFS 非空白（如 ';'，每个分隔符切一次，连续两个中间是空字段）。 */
    int isws[256]; memset(isws, 0, sizeof(isws));
    for (const unsigned char *p = (const unsigned char *)ifs; *p; p++)
        isws[*p] = (*p == ' ' || *p == '\t' || *p == '\n') ? 1 : 2;
    const char *p = line;
    const char *start = p;
    int last_was_sep = 0;             /* 末尾紧跟非空白分隔符 → 末字段为空也要切 */
    while (*p) {
        int w = isws[(unsigned char)*p];
        if (!w) { p++; last_was_sep = 0; continue; }
        if (w == 1) {
            /* 空白：先把累积的字段切出（非空才切），再吃掉连续空白 */
            if (p > start) {
                size_t l = (size_t)(p - start);
                char *v = xmalloc(l + 1); memcpy(v, start, l); v[l] = 0;
                strvec_push(&f, v);
            }
            while (*p && isws[(unsigned char)*p] == 1) p++;
            start = p; last_was_sep = 0;
        } else {
            /* 非空白：分隔符处切出字段（哪怕空），推进一个分隔符 */
            size_t l = (size_t)(p - start);
            char *v = xmalloc(l + 1); memcpy(v, start, l); v[l] = 0;
            strvec_push(&f, v);
            p++; start = p; last_was_sep = 1;
        }
    }
    /* 收尾：有内容，或末尾是非空白分隔符（"a;" 的末字段为空） */
    if (p > start || last_was_sep) {
        size_t l = (size_t)(p - start);
        char *v = xmalloc(l + 1); memcpy(v, start, l); v[l] = 0;
        strvec_push(&f, v);
    }
    return f;
}
/* 数组类内建（read -a / mapfile）写哪一层：最近的存在同名变量的局部层，否则全局。 */
static Scope *target_scope(Ctx *c, const char *name) {
    for (int i = c->fun_depth; i >= 1; i--)
        if (scope_get(&c->scopes[i], name) || scope_arr_exists(&c->scopes[i], name))
            return &c->scopes[i];
    return &c->scopes[0];
}
/* 从 fd 逐字节读一行/一段（裸 read(2)：管道、exec 3<文件、read -r -u 3 都走它）。
 *  - delim：分隔符（默认 '\n'），遇到即停且不放回结果
 *  - nmax>0：读够 nmax 个字符就停（-n）；exact=1（-N）时不把 delim 当分隔符
 *  - raw=0：反斜杠转义下一个字符（\ 后接换行 = 续行）；raw=1 原样
 *  - timeout_ms>=0：整段读取的总时限（read -t），poll 等待，超时返回 3
 * 返回 0=读到完整行/段、1=EOF 但读到了部分内容、2=EOF 且无内容、3=超时、-1=错误；
 * *outp 由调用方 free。 */
static int read_fd_piece(int fd, char delim, long nmax, int exact, int raw,
                         long timeout_ms, char **outp) {
    size_t cap = 128, n = 0; char *buf = xmalloc(cap);
    long count = 0;
    int got_delim = 0, eof = 0, timed_out = 0, cont = 0;
    struct timespec dl = {0, 0};
    *outp = NULL;
    if (fd < 0) { free(buf); return -1; }
    if (timeout_ms >= 0) {
        clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_sec += timeout_ms / 1000;
        dl.tv_nsec += (timeout_ms % 1000) * 1000000L;
        if (dl.tv_nsec >= 1000000000L) { dl.tv_sec++; dl.tv_nsec -= 1000000000L; }
    }
    for (;;) {
        /* -n/-N 按字符计：一个 UTF-8 多字节字符的续字节要读完整再停 */
        if (nmax > 0 && count >= nmax && cont == 0) break;
        if (timeout_ms >= 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            long rem = (dl.tv_sec - now.tv_sec) * 1000
                     + (dl.tv_nsec - now.tv_nsec) / 1000000;
            if (rem < 0) rem = 0;
            struct pollfd pf = { fd, POLLIN, 0 };
            int pr = poll(&pf, 1, (int)rem);
            if (pr == 0) { timed_out = 1; break; }
            if (pr < 0 && errno != EINTR) { eof = 1; break; }
            /* 数据可读（含 EOF/HUP）→ 交给下面的 read 判定 */
        }
        char ch;
        ssize_t r = read(fd, &ch, 1);
        if (r < 0) { if (errno == EINTR) continue; eof = 1; break; }
        if (r == 0) { eof = 1; break; }
        if (!exact && ch == delim) { got_delim = 1; break; }
        if (!raw && ch == '\\') {
            char nxt;
            ssize_t r2 = read(fd, &nxt, 1);
            if (r2 < 0) { if (errno == EINTR) continue; eof = 1; break; }
            if (r2 == 0) { eof = 1; break; }
            if (nxt == '\n') continue;              /* 行继续：这一对都吃掉 */
            ch = nxt;
        }
        if (n + 2 > cap) { cap *= 2; buf = xrealloc(buf, cap); }
        buf[n++] = ch;
        if (nmax > 0) {
            if (cont > 0) {
                cont--;                                  /* 多字节字符的续字节不计数 */
            } else {
                unsigned char uc = (unsigned char)ch;
                count++;
                if ((uc & 0xE0) == 0xC0) cont = 1;
                else if ((uc & 0xF0) == 0xE0) cont = 2;
                else if ((uc & 0xF8) == 0xF0) cont = 3;
            }
        }
    }
    buf[n] = 0;
    if (timed_out) { free(buf); return 3; }
    if (eof && n == 0 && !got_delim) { free(buf); return 2; }
    *outp = buf;
    return (eof && !got_delim && cont == 0 && !(nmax > 0 && count >= nmax)) ? 1 : 0;
}
/* read 给具名变量按 IFS 赋值（bash 语义）：
 *  - 先去掉行首/行尾的 IFS 空白；
 *  - 前 n-1 个变量各取一个字段；字段后的分隔：跳过 IFS 空白，若紧跟一个
 *    非空白 IFS 分隔符也吃掉再跳过其后的空白；
 *  - 最后一个变量收下剩余整段（保留内部空格与分隔符，`read a b <<< "x  y  z"`
 *    的 b 是 "y  z" 不是 "y z"）；
 *  - 行提前扫完时，其余变量置空串。 */
static void assign_read_vars(Ctx *c, const char *buf, const char *ifs,
                             char **names, int nvars) {
    if (!ifs) ifs = " \t\n";
    int isws[256]; memset(isws, 0, sizeof(isws));
    for (const unsigned char *q = (const unsigned char *)ifs; *q; q++)
        isws[*q] = (*q == ' ' || *q == '\t' || *q == '\n') ? 1 : 2;
    const char *p = buf, *end = buf + strlen(buf);
    while (p < end && isws[(unsigned char)*p] == 1) p++;
    while (end > p && isws[(unsigned char)end[-1]] == 1) end--;
    for (int k = 0; k < nvars; k++) {
        if (p >= end) { ctx_var_set(c, names[k], "", -1); continue; }
        if (k == nvars - 1) {
            size_t l = (size_t)(end - p);
            char *v = xmalloc(l + 1); memcpy(v, p, l); v[l] = 0;
            ctx_var_set(c, names[k], v, -1); free(v);
            break;
        }
        const char *s = p;
        while (p < end && !isws[(unsigned char)*p]) p++;
        size_t l = (size_t)(p - s);
        char *v = xmalloc(l + 1); memcpy(v, s, l); v[l] = 0;
        ctx_var_set(c, names[k], v, -1); free(v);
        if (p >= end) continue;
        if (isws[(unsigned char)*p] == 1) {
            while (p < end && isws[(unsigned char)*p] == 1) p++;
            if (p < end && isws[(unsigned char)*p] == 2) {
                p++;
                while (p < end && isws[(unsigned char)*p] == 1) p++;
            }
        } else {
            p++;
            while (p < end && isws[(unsigned char)*p] == 1) p++;
        }
    }
}
static int bi_read(Ctx *c, char **a) {
    int raw = 0, fd = 0, i = 1, opts_done = 0;
    long nmax = 0, timeout_ms = -1; int exact = 0;
    char delim = '\n';
    const char *arrname = NULL, *prompt = NULL;
    while (a[i] && !opts_done && a[i][0] == '-' && a[i][1]) {
        if (!strcmp(a[i], "--")) { i++; break; }
        const char *q = a[i] + 1;
        while (*q) {
            char o = *q++;
            if (o == 'r') { raw = 1; continue; }
            if (o == 's') continue;                /* 静音：本实现不回显，接受该开关 */
            if (o != 'a' && o != 'n' && o != 'N' && o != 'd' && o != 'u'
                && o != 'p' && o != 't') {
                fprintf(stderr, "anbash: read: 不支持 -%c\n", o);
                return 2;
            }
            const char *val;
            if (*q) { val = q; q += strlen(q); }
            else if (a[i + 1]) { val = a[++i]; }
            else { fprintf(stderr, "anbash: read: -%c 需要参数\n", o); return 2; }
            if (o == 'a') arrname = val;
            else if (o == 'n' || o == 'N') { nmax = strtol(val, NULL, 10); exact = (o == 'N'); }
            else if (o == 'd') delim = val[0];     /* -d '' → NUL 分隔 */
            else if (o == 'u') fd = (int)strtol(val, NULL, 10);
            else if (o == 'p') prompt = val;
            else if (o == 't') {
                double sec = strtod(val, NULL);
                timeout_ms = sec <= 0 ? 0 : (long)(sec * 1000.0 + 0.5);
            }
        }
        i++;
    }
    (void)opts_done;
    if (prompt) { fputs(prompt, stderr); fflush(stderr); }
    /* 没给变量名 → 整行（去掉分隔符，不做 IFS 拆分）进 REPLY（bash 语义） */
    int nvars = 0;
    while (a[i + nvars]) nvars++;
    int to_reply = (!arrname && nvars == 0);
    char *buf = NULL;
    int rr = read_fd_piece(fd, delim, nmax, exact, raw, timeout_ms, &buf);
    if (rr < 0) { if (buf) free(buf); return 1; }
    if (rr == 2 || rr == 3) {                       /* EOF 无内容 / -t 超时：变量置空 */
        if (arrname) {
            scope_set_arr(target_scope(c, arrname), arrname, NULL, 0);
        } else if (nvars) {
            for (int k = 0; k < nvars; k++) ctx_var_set(c, a[i + k], "", -1);
        } else ctx_var_set(c, "REPLY", "", -1);
        return rr == 3 ? 142 : 1;                   /* bash 超时退出码 >128（142） */
    }
    int incomplete = (rr == 1);                     /* EOF 前没吃满一行：值照赋，返回 1 */
    const char *ifs = ctx_var_get(c, "IFS");        /* 前缀 IFS=";" 在此已生效 */
    if (arrname) {
        char **fields = split_ifs(buf, ifs);
        int nf = strvec_len(fields);
        /* bash：行尾的分隔符不额外造一个空元素（":a::b:" → 4 个）；
         * split_ifs 对非空白 IFS 的收尾会给一个空字段，这里去掉那一个。 */
        size_t blen = strlen(buf);
        if (nf > 0 && fields[nf - 1][0] == 0 && blen > 0 && ifs && *ifs
            && strchr(ifs, buf[blen - 1])) {
            fields[nf - 1][0] = 0;      /* 留指针给 strvec_free，不能先 free（会二次释放） */
            nf--;
        }
        scope_set_arr(target_scope(c, arrname), arrname, fields, nf);
        strvec_free(fields);
    } else if (to_reply) {
        ctx_var_set(c, "REPLY", buf, -1);
    } else {
        assign_read_vars(c, buf, ifs, a + i, nvars);
    }
    free(buf);
    return incomplete ? 1 : 0;
}
/* mapfile / readarray [-t] [-n count] [-O origin] [-s skip] [-u fd] [-d delim] [ARRAY]
 * 默认数组名 MAPFILE；-t 去掉行尾分隔符；-n 最多读 count 行；-s 跳过前 skip 行；
 * -O 从下标 origin 起存；-u 指定输入 fd；-d 指定行分隔符。
 * 旧实现没有这个内建：设备上 mapfile 找不到 → 掉进引擎桥 → 挂到 20s 超时（rc 124）。 */
static int bi_mapfile(Ctx *c, char **a) {
    int strip = 0, fd = 0, skip = 0, count = -1, origin = 0, i = 1;
    char delim = '\n';
    const char *arr = "MAPFILE";
    while (a[i] && a[i][0] == '-' && a[i][1]) {
        if (!strcmp(a[i], "--")) { i++; break; }
        const char *q = a[i] + 1;
        while (*q) {
            char o = *q++;
            if (o == 't') { strip = 1; continue; }
            if (o != 'n' && o != 's' && o != 'O' && o != 'u' && o != 'd') {
                fprintf(stderr, "anbash: mapfile: 不支持 -%c\n", o);
                return 2;
            }
            const char *val;
            if (*q) { val = q; q += strlen(q); }
            else if (a[i + 1]) { val = a[++i]; }
            else { fprintf(stderr, "anbash: mapfile: -%c 需要参数\n", o); return 2; }
            if (o == 'n') count = (int)strtol(val, NULL, 10);
            else if (o == 's') skip = (int)strtol(val, NULL, 10);
            else if (o == 'O') origin = (int)strtol(val, NULL, 10);
            else if (o == 'u') fd = (int)strtol(val, NULL, 10);
            else if (o == 'd') delim = val[0];
        }
        i++;
    }
    if (a[i]) arr = a[i];
    if (count == 0) count = -1;      /* bash：-n 0 表示不限制（读全部行） */
    if (origin < 0) origin = 0;
    char **vals = strvec_new();
    int skipped = 0;
    for (;;) {
        if (count >= 0 && strvec_len(vals) >= count) break;
        size_t cap = 128, n = 0; char *buf = xmalloc(cap);
        int saw = 0; char ch;
        for (;;) {
            ssize_t r = read(fd, &ch, 1);
            if (r < 0) { if (errno == EINTR) continue; break; }
            if (r == 0) break;
            saw = 1;
            if (n + 2 > cap) { cap *= 2; buf = xrealloc(buf, cap); }
            buf[n++] = ch;
            if (ch == delim) break;
        }
        buf[n] = 0;
        if (!saw) { free(buf); break; }
        if (skipped < skip) { skipped++; free(buf); continue; }
        if (strip && n && buf[n - 1] == delim) buf[--n] = 0;
        strvec_push(&vals, buf);
    }
    int nv = strvec_len(vals);
    Scope *sc = target_scope(c, arr);
    if (origin == 0) {
        if (nv == 0) scope_set_arr(sc, arr, NULL, 0);
        else scope_set_arr(sc, arr, vals, nv);
    } else {
        /* -O origin：从 origin 起覆盖写，原有 [0..origin-1] 及尾部元素保留
         * （与 bash 实测一致：a=(x y z w); mapfile -t -O 1 a <<< $'p\nq' → x p q w） */
        if (!scope_arr_exists(sc, arr)) scope_set_arr(sc, arr, NULL, 0);
        for (int k = 0; k < nv; k++) scope_arr_set_at(sc, arr, origin + k, vals[k]);
    }
    strvec_free(vals);
    return 0;
}
static int bi_test(Ctx *c, char **a) {
    (void)c;
    int bracket = !strcmp(a[0], "[");
    int n = strvec_len(a) - 1;
    if (bracket) { if (!a[n] || strcmp(a[n], "]")) { fputs("anbash: [: missing ']'\n", stderr); return 2; } n--; }
    if (n <= 0) return 1;
    const char *x = a[1];
    if (n == 1) return x[0] ? 0 : 1;
    if (n == 2) {
        if (!strcmp(x, "-z")) return a[2][0] ? 1 : 0;
        if (!strcmp(x, "-n")) return a[2][0] ? 0 : 1;
        if (!strcmp(x, "-f")) { struct stat s; return stat(a[2], &s) == 0 && S_ISREG(s.st_mode) ? 0 : 1; }
        if (!strcmp(x, "-d")) { struct stat s; return stat(a[2], &s) == 0 && S_ISDIR(s.st_mode) ? 0 : 1; }
        if (!strcmp(x, "-e")) { struct stat s; return stat(a[2], &s) == 0 ? 0 : 1; }
        if (!strcmp(x, "-s")) { struct stat s; return stat(a[2], &s) == 0 && s.st_size > 0 ? 0 : 1; }
        if (!strcmp(x, "-r")) return access(a[2], R_OK) == 0 ? 0 : 1;
        if (!strcmp(x, "-w")) return access(a[2], W_OK) == 0 ? 0 : 1;
        if (!strcmp(x, "-x")) return access(a[2], X_OK) == 0 ? 0 : 1;
        return 2;
    }
    if (n == 3) {
        const char *op = a[2], *y = a[3];
        if (!strcmp(op, "=") || !strcmp(op, "==")) return strcmp(x, y) ? 1 : 0;
        if (!strcmp(op, "!=")) return strcmp(x, y) ? 0 : 1;
        long p = strtol(x, NULL, 10), q = strtol(y, NULL, 10);
        if (!strcmp(op, "-eq")) return p == q ? 0 : 1;
        if (!strcmp(op, "-ne")) return p != q ? 0 : 1;
        if (!strcmp(op, "-lt")) return p < q ? 0 : 1;
        if (!strcmp(op, "-gt")) return p > q ? 0 : 1;
        if (!strcmp(op, "-le")) return p <= q ? 0 : 1;
        if (!strcmp(op, "-ge")) return p >= q ? 0 : 1;
        return 2;
    }
    return 2;
}
static int bi_true(Ctx *c, char **a) { (void)c; (void)a; return 0; }
static int bi_false(Ctx *c, char **a) { (void)c; (void)a; return 1; }

/* ══════════════════════════════════════════════════════════════════
 *  [[ ... ]] —— 条件表达式
 *
 *  与 test / [ 的区别不是"多几个操作符"，是三条语义：
 *    ① 不做字段拆分：`[[ $x == a b ]]` 不会因为空格变成三个词；
 *    ② 右边是**模式**：`==` / `=` 走 fnmatch，`a*` 是通配；
 *    ③ 有 `&&` `||` `!` `( )`，不用套 `-a` `-o`。
 *
 *  这三条在 parser 层就已经保证（整段收成一个节点、展开时关掉拆分与
 *  glob，见 parse_dbracket / run_command），所以这里拿到的 argv 是
 *  「已经展开但没拆分、没 glob」的干净操作数。
 *
 *  `=~` 命中时把整段和捕获组写进全局数组 BASH_REMATCH；未命中清空。
 *  暂不支持 `<` `>` 的本地化排序（按字节比，与 bash 的 strcoll 在中文环境下会不同）。
 * ══════════════════════════════════════════════════════════════════ */

typedef struct { Ctx *c; char **v; int n, i; int err; } Db;

static int db_or(Db *d);
static int db_and(Db *d);

static const char *db_peek(Db *d) { return d->i < d->n ? d->v[d->i] : NULL; }
static const char *db_next(Db *d) { const char *s = db_peek(d); if (s) d->i++; return s; }

static int is_unop(const char *s) {
    static const char *OPS[] = {"-z","-n","-f","-d","-e","-s","-r","-w","-x",
                                "-L","-h","-p","-S","-b","-c", NULL};
    for (int i = 0; OPS[i]; i++) if (!strcmp(s, OPS[i])) return 1;
    return 0;
}
static int is_binop(const char *s) {
    static const char *OPS[] = {"=","==","!=","<",">","=~","-eq","-ne","-lt",
                                "-le","-gt","-ge","-nt","-ot","-ef", NULL};
    for (int i = 0; OPS[i]; i++) if (!strcmp(s, OPS[i])) return 1;
    return 0;
}

/** 单目测试：-f -d -e … 与 -z -n；认不出就报语法错（bash 也报）。 */
static int db_unary_test(const char *op, const char *arg) {
    struct stat s;
    if (!strcmp(op, "-z")) return arg[0] ? 1 : 0;
    if (!strcmp(op, "-n")) return arg[0] ? 0 : 1;
    if (!strcmp(op, "-f")) return (stat(arg, &s) == 0 && S_ISREG(s.st_mode)) ? 0 : 1;
    if (!strcmp(op, "-d")) return (stat(arg, &s) == 0 && S_ISDIR(s.st_mode)) ? 0 : 1;
    if (!strcmp(op, "-e")) return stat(arg, &s) == 0 ? 0 : 1;
    if (!strcmp(op, "-s")) return (stat(arg, &s) == 0 && s.st_size > 0) ? 0 : 1;
    if (!strcmp(op, "-r")) return access(arg, R_OK) == 0 ? 0 : 1;
    if (!strcmp(op, "-w")) return access(arg, W_OK) == 0 ? 0 : 1;
    if (!strcmp(op, "-x")) return access(arg, X_OK) == 0 ? 0 : 1;
    if (!strcmp(op, "-L") || !strcmp(op, "-h")) {
        struct stat ls;
        return (lstat(arg, &ls) == 0 && S_ISLNK(ls.st_mode)) ? 0 : 1;
    }
    if (!strcmp(op, "-p")) return (stat(arg, &s) == 0 && S_ISFIFO(s.st_mode)) ? 0 : 1;
    if (!strcmp(op, "-S")) return (stat(arg, &s) == 0 && S_ISSOCK(s.st_mode)) ? 0 : 1;
    if (!strcmp(op, "-b")) return (stat(arg, &s) == 0 && S_ISBLK(s.st_mode)) ? 0 : 1;
    if (!strcmp(op, "-c")) return (stat(arg, &s) == 0 && S_ISCHR(s.st_mode)) ? 0 : 1;
    return -1;      /* 不认识 */
}

/** 双目比较：字符串 / 模式 / 数值 / 时间戳。返回 0 真 1 假 -1 不认识。 */
static int db_binary_test(Ctx *c, const char *x, const char *op, const char *y) {
    if (!strcmp(op, "=") || !strcmp(op, "==")) return fnmatch(y, x, 0) == 0 ? 0 : 1;
    if (!strcmp(op, "!=")) return fnmatch(y, x, 0) == 0 ? 1 : 0;
    if (!strcmp(op, "<")) return strcmp(x, y) < 0 ? 0 : 1;
    if (!strcmp(op, ">")) return strcmp(x, y) > 0 ? 0 : 1;
    if (!strcmp(op, "=~")) {
        regex_t re;
        if (regcomp(&re, y, REG_EXTENDED) != 0) {
            fputs("anbash: [[: 正则语法错误\n", stderr);
            return 2;
        }
        size_t nm = re.re_nsub + 1;              /* [0] 是整段匹配 */
        regmatch_t *mm = xmalloc(sizeof(regmatch_t) * nm);
        int hit = regexec(&re, x, nm, mm, 0) == 0;
        if (hit) {
            char **gv = xmalloc(sizeof(char *) * nm);
            for (size_t i = 0; i < nm; i++) {
                if (mm[i].rm_so >= 0 && mm[i].rm_eo >= mm[i].rm_so) {
                    size_t len = (size_t)(mm[i].rm_eo - mm[i].rm_so);
                    gv[i] = xmalloc(len + 1);
                    memcpy(gv[i], x + mm[i].rm_so, len);
                    gv[i][len] = 0;
                } else gv[i] = xstrdup("");       /* 没参与的分支组是空串 */
            }
            /* BASH_REMATCH 在 bash 里是全局数组，函数里匹配也写全局 */
            scope_set_arr(&c->scopes[0], "BASH_REMATCH", gv, (int)nm);
            for (size_t i = 0; i < nm; i++) free(gv[i]);
            free(gv);
        } else {
            char *empty[1] = { (char *)"" };
            scope_set_arr(&c->scopes[0], "BASH_REMATCH", empty, 1);
        }
        free(mm);
        regfree(&re);
        return hit ? 0 : 1;
    }
    if (!strcmp(op, "-eq") || !strcmp(op, "-ne") || !strcmp(op, "-lt")
        || !strcmp(op, "-le") || !strcmp(op, "-gt") || !strcmp(op, "-ge")) {
        /* bash 的 [[ ]] 用算术求值，`[[ 1+1 -eq 2 ]]` 成立；test 只能比整数。 */
        int ok1 = 1, ok2 = 1;
        long p = eval_arith(c, x, &ok1), q = eval_arith(c, y, &ok2);
        if (!ok1 || !ok2) { fputs("anbash: [[: 需要算术表达式\n", stderr); return 2; }
        if (!strcmp(op, "-eq")) return p == q ? 0 : 1;
        if (!strcmp(op, "-ne")) return p != q ? 0 : 1;
        if (!strcmp(op, "-lt")) return p < q ? 0 : 1;
        if (!strcmp(op, "-le")) return p <= q ? 0 : 1;
        if (!strcmp(op, "-gt")) return p > q ? 0 : 1;
        return p >= q ? 0 : 1;
    }
    if (!strcmp(op, "-nt") || !strcmp(op, "-ot") || !strcmp(op, "-ef")) {
        struct stat a, b;
        int ha = stat(x, &a) == 0, hb = stat(y, &b) == 0;
        if (!strcmp(op, "-ef")) return (ha && hb && a.st_dev == b.st_dev && a.st_ino == b.st_ino) ? 0 : 1;
        if (!strcmp(op, "-nt")) {
            if (ha && !hb) return 0;
            if (!ha) return 1;
            return (a.st_mtime > b.st_mtime) ? 0 : 1;
        }
        if (!ha && hb) return 0;
        if (!hb) return 1;
        return (a.st_mtime < b.st_mtime) ? 0 : 1;
    }
    return -1;
}

static int db_primary(Db *d) {
    const char *x = db_next(d);
    if (!x) { d->err = 1; return 2; }
    /* 单目测试 */
    if (is_unop(x)) {
        const char *arg = db_next(d);
        if (!arg) { fputs("anbash: [[: 单目运算符缺操作数\n", stderr); d->err = 1; return 2; }
        int r = db_unary_test(x, arg);
        return r < 0 ? 2 : r;
    }
    /* 双目比较 */
    const char *op = db_peek(d);
    if (op && is_binop(op)) {
        d->i++;
        const char *y = db_next(d);
        if (!y) { fputs("anbash: [[: 双目运算符缺右操作数\n", stderr); d->err = 1; return 2; }
        int r = db_binary_test(d->c, x, op, y);
        if (r == 2) d->err = 1;
        return r < 0 ? 2 : r;
    }
    return x[0] ? 0 : 1;         /* 裸词：非空为真（bash 同） */
}

static int db_unary(Db *d) {
    const char *t = db_peek(d);
    if (t && !strcmp(t, "!")) { d->i++; int r = db_unary(d); return r == 2 ? 2 : !r; }
    if (t && !strcmp(t, "(")) {
        d->i++;
        int r = db_or(d);
        if (d->err) return 2;
        const char *c2 = db_peek(d);
        if (!c2 || strcmp(c2, ")")) { fputs("anbash: [[: 缺 )\n", stderr); d->err = 1; return 2; }
        d->i++;
        return r;
    }
    return db_primary(d);
}

static int db_and(Db *d) {
    int r = db_unary(d);
    while (!d->err) {
        const char *t = db_peek(d);
        if (!t || strcmp(t, "&&")) break;
        d->i++;
        int r2 = db_unary(d);
        r = (r == 0 && r2 == 0) ? 0 : 1;
    }
    return r;
}

static int db_or(Db *d) {
    int r = db_and(d);
    while (!d->err) {
        const char *t = db_peek(d);
        if (!t || strcmp(t, "||")) break;
        d->i++;
        int r2 = db_and(d);
        r = (r == 0 || r2 == 0) ? 0 : 1;
    }
    return r;
}

int dbracket_eval(Ctx *c, char **argv, int argc) {
    if (argc > 0 && argv[argc - 1] && !strcmp(argv[argc - 1], "]]")) argc--;
    if (argc <= 0) return 2;
    Db d = { c, argv, argc, 0, 0 };
    int r = db_or(&d);
    if (d.err) return 2;
    if (d.i < d.n) {                 /* 还有剩余 token = 表达式写错了 */
        fprintf(stderr, "anbash: [[: 多余的参数 %s\n", d.v[d.i]);
        return 2;
    }
    return r;
}


/* `:` —— 恒真、无副作用。看着没用，实际是脚本里出现频率最高的占位命令
 * （`while :; do`、`${x:=默认}` 的显式分支、函数占位）。缺了它，
 * 大量现成脚本第一行就报 not found。 */
static int bi_colon(Ctx *c, char **a) { (void)c; (void)a; return 0; }

/**
 * `local NAME[=VAL] ...` —— 只在函数内声明局部变量。
 *
 * 关键点：必须**绕开 ctx_var_set 的「已存在就写在原地」逻辑**，
 * 直接写进当前函数层 scopes[fun_depth]。否则 `local exec` 这类
 * 与全局同名的变量会被写回全局，函数一退出就把外面污染了。
 *
 * 顶层（fun_depth==0）调用按 bash 的宽容处理：不报错、当普通赋值，
 * 因为 APK 里跑的多是「粘过来的一段脚本」，为这个报错没有收益。
 */
static int bi_local(Ctx *c, char **a) {
    int i = 1, optA = 0, opta = 0, mask = 0;
    /* 支持 local -a arr / local -A map / local -i n / local -x v（与 declare 同套选项） */
    for (; a[i] && a[i][0] == '-' && a[i][1]; i++) {
        if (!strcmp(a[i], "--")) { i++; break; }
        for (const char *q = a[i] + 1; *q; q++) {
            switch (*q) {
            case 'A': optA = 1; break;
            case 'a': opta = 1; break;
            case 'i': mask |= 4; break;
            case 'x': mask |= 1; break;
            case 'r': mask |= 2; break;
            default: break;
            }
        }
    }
    Scope *cur = &c->scopes[c->fun_depth];
    for (; a[i]; i++) {
        char *eq = strchr(a[i], '=');
        char *name = eq ? xmalloc((size_t)(eq - a[i]) + 1) : xstrdup(a[i]);
        if (eq) { memcpy(name, a[i], (size_t)(eq - a[i])); name[eq - a[i]] = 0; }
        if (optA) scope_arr_make_assoc(cur, name);
        else if (opta && !scope_arr_exists(cur, name)) scope_set_arr(cur, name, NULL, 0);
        if (mask) scope_set_attr(cur, name, mask, mask);
        if (eq) {
            scope_set(cur, name, eq + 1, 0);
        } else if (!optA && !opta && !scope_get(cur, name)) {
            scope_set(cur, name, "", 0);
        }
        free(name);
    }
    return 0;
}

/* `let EXPR...` —— 算术求值，结果非 0 则退 0、为 0 则退 1（与 bash 一致）。
 *
 * 三件事必须都支持，否则 `let` 等于没有：
 *   let i=0      赋值（`=` 左侧是变量名，右侧是算术表达式）
 *   let i+=1     复合赋值
 *   let i++      自增/自减（前后缀都认）
 * eval_arith 本身只做「求值」，不会写回变量 —— 写回的语义在这里补。 */
static char *ar_lval(const char *expr, const char **rest, int *op) {
    const char *p = expr;
    while (*p == ' ' || *p == '\t') p++;
    const char *n0 = p;
    while ((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z')
           || (*p >= '0' && *p <= '9') || *p == '_') p++;
    if (p == n0) return NULL;
    char *name = xmalloc((size_t)(p - n0) + 1);
    memcpy(name, n0, (size_t)(p - n0));
    name[p - n0] = 0;
    while (*p == ' ' || *p == '\t') p++;
    *op = 0;                        /* 0 赋值 1 += 2 -= 3 ++ 4 -- */
    if (p[0] == '+' && p[1] == '=') { *op = 1; p += 2; }
    else if (p[0] == '-' && p[1] == '=') { *op = 2; p += 2; }
    else if (p[0] == '+' && p[1] == '+') { *op = 3; p += 2; }
    else if (p[0] == '-' && p[1] == '-') { *op = 4; p += 2; }
    else if (p[0] == '=' && p[1] != '=') { *op = 0; p += 1; }
    else { free(name); return NULL; }
    *rest = p;
    return name;
}

static long var_as_long(Ctx *c, const char *name) {
    const char *s = ctx_var_get(c, name);
    return s ? strtol(s, NULL, 10) : 0;
}

static int bi_let(Ctx *c, char **a) {
    if (!a[1]) return 1;
    long last = 0;
    int ok = 1;
    for (int i = 1; a[i]; i++) {
        const char *rest = NULL;
        int op = 0;
        char *name = ar_lval(a[i], &rest, &op);
        if (name && rest) {
            long v;
            if (op == 3) v = var_as_long(c, name) + 1;
            else if (op == 4) v = var_as_long(c, name) - 1;
            else {
                long r = eval_arith(c, rest, &ok);
                if (!ok) { free(name); goto bad; }
                if (op == 1) v = var_as_long(c, name) + r;
                else if (op == 2) v = var_as_long(c, name) - r;
                else v = r;
            }
            char *txt = xasprintf("%ld", v);
            ctx_var_set(c, name, txt, -1);
            free(txt);
            free(name);
            last = v;
            continue;
        }
        free(name);
        last = eval_arith(c, a[i], &ok);
        if (!ok) goto bad;
    }
    return last ? 0 : 1;
bad:
    fputs("anbash: let: 算术表达式语法错误\n", stderr);
    return 1;
}

/* ── expr 内建（原创，POSIX 优先级递归下降） ──
 * 值区分整数/字符串：=`!=` 两边都能转整数就按数值比，否则按字符串比；
 * 算术运算符要求两边是整数，否则报非整数。运算符都是独立 argv（expr 6 \* 7）。 */
typedef struct { char *s; int isint; long n; } EV;
static EV ev_str(char *s) {
    EV v; v.s = s; char *end = NULL;
    if (s && *s) { v.n = strtol(s, &end, 10); v.isint = (end && !*end); }
    else { v.n = 0; v.isint = 0; }
    if (!v.isint) v.n = 0;
    return v;
}
static EV ev_int(long n) { EV v; v.s = xasprintf("%ld", n); v.isint = 1; v.n = n; return v; }

typedef struct { char **a; int i, n; Ctx *c; } EX;
static EV ex_or(EX *e);
static int ex_is(EX *e, const char *op) {
    return e->i < e->n && !strcmp(e->a[e->i], op);
}
static EV ex_atom(EX *e) {
    if (e->i >= e->n) return ev_str(xstrdup(""));
    char *w = e->a[e->i++];
    if (!strcmp(w, "(")) {                       /* 括号分组 */
        EV v = ex_or(e);
        if (ex_is(e, ")")) e->i++;
        return v;
    }
    if (!strcmp(w, "length") && e->i < e->n) {   /* length STR */
        char *s = e->a[e->i++];
        return ev_int((long)strlen(s));
    }
    return ev_str(xstrdup(w));
}
static EV ex_match(EX *e) {                      /* STR : REGEX */
    EV v = ex_atom(e);
    while (ex_is(e, ":")) {
        e->i++;
        if (e->i >= e->n) break;
        const char *re = e->a[e->i++];
        regex_t rg;
        if (regcomp(&rg, re, REG_EXTENDED) != 0) { v = ev_int(0); continue; }
        regmatch_t m[1];
        if (regexec(&rg, v.s, 1, m, 0) == 0 && m[0].rm_so == 0) {
            size_t slen = (size_t)(m[0].rm_eo > 0 ? m[0].rm_eo : 1);
            char *sub = xmalloc(slen + 1);
            memcpy(sub, v.s, slen); sub[slen] = 0;
            regfree(&rg); v = ev_str(sub);
        } else { regfree(&rg); v = ev_str(xstrdup("")); }
    }
    return v;
}
static EV ex_mul(EX *e) {
    EV v = ex_match(e);
    while (ex_is(e, "*") || ex_is(e, "/") || ex_is(e, "%")) {
        char *op = e->a[e->i++];
        EV r = ex_match(e);
        if (!v.isint || !r.isint) {
            fputs("anbash: expr: 非整数操作数\n", stderr);
            return ev_int(0);
        }
        if (!strcmp(op, "*")) v = ev_int(v.n * r.n);
        else if (r.n == 0) { fputs("anbash: expr: 除零\n", stderr); return ev_int(0); }
        else if (!strcmp(op, "/")) v = ev_int(v.n / r.n);
        else v = ev_int(v.n % r.n);
    }
    return v;
}
static EV ex_add(EX *e) {
    EV v = ex_mul(e);
    while (ex_is(e, "+") || ex_is(e, "-")) {
        char *op = e->a[e->i++];
        EV r = ex_mul(e);
        if (!v.isint || !r.isint) {
            fputs("anbash: expr: 非整数操作数\n", stderr);
            return ev_int(0);
        }
        v = ev_int(!strcmp(op, "+") ? v.n + r.n : v.n - r.n);
    }
    return v;
}
static EV ex_cmp(EX *e) {
    EV v = ex_add(e);
    while (ex_is(e, "=") || ex_is(e, "==") || ex_is(e, "!=") ||
           ex_is(e, "<") || ex_is(e, "<=") || ex_is(e, ">") || ex_is(e, ">=")) {
        char *op = e->a[e->i++];
        EV r = ex_add(e);
        int c;
        if (v.isint && r.isint) c = (v.n > r.n) - (v.n < r.n);
        else c = strcmp(v.s, r.s);
        int res;
        if (!strcmp(op, "=") || !strcmp(op, "==")) res = (c == 0);
        else if (!strcmp(op, "!=")) res = (c != 0);
        else if (!strcmp(op, "<")) res = (c < 0);
        else if (!strcmp(op, "<=")) res = (c <= 0);
        else if (!strcmp(op, ">")) res = (c > 0);
        else res = (c >= 0);
        v = ev_int(res);
    }
    return v;
}
static EV ex_and(EX *e) {
    EV v = ex_cmp(e);
    while (ex_is(e, "&")) {
        e->i++; EV r = ex_cmp(e);
        v = (v.isint && v.n != 0 && r.isint && r.n != 0) ? ev_int(1) : ev_int(0);
    }
    return v;
}
static EV ex_or(EX *e) {
    EV v = ex_and(e);
    while (ex_is(e, "|")) {
        e->i++; EV r = ex_and(e);
        int t = (v.isint && v.n != 0) || (r.isint && r.n != 0);
        v = ev_int(t);
    }
    return v;
}
static int bi_expr(Ctx *c, char **a) {
    (void)c;
    if (!a[1]) return 1;
    EX e = { a, 1, strvec_len(a), c };
    EV v = ex_or(&e);
    fputs(v.s, stdout); fputc('\n', stdout);
    /* expr 的退出码：值非 0/非空为 0，否则为 1（GNU expr 的约定） */
    int truth = (v.isint && v.n != 0) || (!v.isint && v.s[0] != 0);
    return truth ? 0 : 1;
}

/**
 * `getopts optstring name [args...]` —— 选项解析。
 *
 * 状态全放在 OPTIND / OPTARG 两个真变量里（bash 也是这么做的），
 * 额外只需要记住「当前这个选项簇解析到第几个字符」。
 * 那个位置放在静态变量里：anbash 单线程、一次只跑一条命令，
 * 不需要像 bash 那样挂在 shell 环境里。
 */
static int getopts_off = 1;     /* 当前 argv 元素内的字符下标（1 起，0 是 '-'） */
static int bi_getopts(Ctx *c, char **a) {
    if (!a[1] || !a[2]) {
        fputs("anbash: getopts: 用法 getopts optstring name [args...]\n", stderr);
        return 2;
    }
    const char *spec = a[1];
    const char *name = a[2];
    char **args;
    int nargs;
    int base;
    if (a[3]) { args = a + 3; nargs = strvec_len(args); base = 0; }
    else {                       /* 默认用位置参数：argv0[1..argc0-1] */
        args = c->argv0 ? c->argv0 + 1 : NULL;
        nargs = c->argc0 > 0 ? c->argc0 - 1 : 0;
        base = 0;
    }
    const char *ov = ctx_var_get(c, "OPTIND");
    int optind = ov ? atoi(ov) : 1;
    if (optind < 1) optind = 1;

    char out[2] = {0, 0};
    if (optind - 1 - base >= nargs) {          /* 走完了 */
        ctx_var_set(c, name, "?", -1);
        return 1;
    }
    char *cur = args[optind - 1];              /* 减 1 是因为 OPTIND 从 1 数 */
    if (!cur || cur[0] != '-' || cur[1] == 0) { ctx_var_set(c, name, "?", -1); return 1; }
    if (!strcmp(cur, "--")) { ctx_var_set(c, "OPTIND", xasprintf("%d", optind + 1), -1); ctx_var_set(c, name, "?", -1); return 1; }
    if (getopts_off == 1 && cur[1] == '-') { getopts_off = 1; ctx_var_set(c, name, "?", -1); return 1; }

    char ch = cur[getopts_off];
    if (!ch) {                                  /* 这个簇已经用完，下一个词 */
        getopts_off = 1;
        optind++;
        ctx_var_set(c, "OPTIND", xasprintf("%d", optind), -1);
        return bi_getopts(c, a);
    }
    const char *found = strchr(spec, ch);
    int silent = (spec[0] == ':');
    if (!found || ch == ':') {                  /* 未知选项 */
        out[0] = '?';
        ctx_var_set(c, name, out, -1);
        ctx_var_set(c, "OPTARG", xasprintf("%c", ch), -1);
        if (!silent) fprintf(stderr, "anbash: getopts: 非法选项 -- %c\n", ch);
        getopts_off++;
        if (cur[getopts_off] == 0) { getopts_off = 1; optind++; }
        ctx_var_set(c, "OPTIND", xasprintf("%d", optind), -1);
        return 0;
    }
    out[0] = ch;
    ctx_var_set(c, name, out, -1);
    int wants_arg = (found[1] == ':');
    if (wants_arg) {
        if (cur[getopts_off + 1]) {              /* -ovalue：同一簇的后面就是值 */
            ctx_var_set(c, "OPTARG", cur + getopts_off + 1, -1);
            getopts_off = 1;
            optind++;
        } else if (optind < nargs) {             /* 值是下一个词 */
            ctx_var_set(c, "OPTARG", args[optind], -1);
            getopts_off = 1;
            optind += 2;
        } else {                                 /* 缺参数 */
            if (silent) { ctx_var_set(c, name, ":", -1); ctx_var_set(c, "OPTARG", xasprintf("%c", ch), -1); }
            else { ctx_var_set(c, name, "?", -1); fprintf(stderr, "anbash: getopts: 选项 -- %c 需要参数\n", ch); }
            getopts_off = 1;
            optind++;
        }
    } else {
        getopts_off++;
        if (!cur[getopts_off]) { getopts_off = 1; optind++; }
    }
    ctx_var_set(c, "OPTIND", xasprintf("%d", optind), -1);
    return 0;
}

static int bi_type(Ctx *c, char **a) {
    (void)c;
    int rc = 0;
    for (int i = 1; a[i]; i++) {
        if (is_builtin(a[i])) printf("%s is an anbash builtin\n", a[i]);
        else if (alias_get(a[i])) printf("%s is aliased to `%s'\n", a[i], alias_get(a[i]));
        else {
            const char *path = getenv("PATH");
            char *found = NULL;
            if (path) {
                char *cp = xstrdup(path);
                for (char *t = strtok(cp, ":"); t; t = strtok(NULL, ":")) {
                    char *f = xasprintf("%s/%s", t, a[i]);
                    if (access(f, X_OK) == 0) { found = f; break; }
                    free(f);
                }
                free(cp);
            }
            if (found) { printf("%s is %s\n", a[i], found); free(found); }
            else { printf("anbash: type: %s: not found\n", a[i]); rc = 1; }
        }
    }
    return rc;
}
static int bi_command(Ctx *c, char **a) {
    int i = 1, vflag = 0, Vflag = 0;
    for (; a[i]; i++) {
        if (!strcmp(a[i], "-v")) { vflag = 1; continue; }
        if (!strcmp(a[i], "-V")) { Vflag = 1; continue; }
        if (!strcmp(a[i], "-p") || !strcmp(a[i], "-V") || !strcmp(a[i], "--")) {
            if (!strcmp(a[i], "--")) { i++; }
            continue;
        }
        if (a[i][0] == '-' && a[i][1]) continue;   /* 其它选项先忽略 */
        break;
    }
    if (!a[i]) return 0;
    const char *name = a[i];
    if (vflag || Vflag) {
        /* 查命令位置：内建 → 别名 → PATH。报告形式尽量贴近 bash 的 -v/-V，
         * 关键是「绝不再落回外部/引擎桥」，从根上杜绝挂死。 */
        if (is_builtin(name)) { printf("%s\n", name); return 0; }
        const char *al = alias_get(name);
        if (al) { if (Vflag) printf("%s is aliased to `%s'\n", name, al); else printf("%s\n", name); return 0; }
        const char *path = getenv("PATH");
        if (path) {
            char *cp = xstrdup(path);
            for (char *t = strtok(cp, ":"); t; t = strtok(NULL, ":")) {
                char *f = xasprintf("%s/%s", t, name);
                if (access(f, X_OK) == 0) {
                    if (Vflag) printf("%s is %s\n", name, f); else printf("%s\n", f);
                    free(f); free(cp); return 0;
                }
                free(f);
            }
            free(cp);
        }
        return 1;
    }
    /* 执行：内建走内建，否则走外部（exec_external 直接 fork+execvp，跳过函数/别名） */
    if (is_builtin(name)) return call_builtin(c, a + i);
    return exec_external(c, a + i);
}
static int bi_help(Ctx *c, char **a) {
    (void)c; (void)a;
    printf("Anbash %s — 安卓自研 shell（非 GNU bash 移植、非兼容层）\n\n", ANBASH_VERSION);
    puts("内建命令："); builtin_list(stdout);
    puts("\n语法：管道 | 重定向 > >> < 2> &> <<< 后台 & && || ; 分组 { } 子shell ( )");
    puts("      if/then/elif/else/fi  for/in/do/done  while/until  case/esac  函数");
    puts("展开：$VAR ${VAR:-w} ${#VAR} $(cmd) `cmd` $((算术)) ~ * ? [ ] 引号 转义");
    return 0;
}
static int bi_exit(Ctx *c, char **a) {
    c->exit_requested = 1;
    return a[1] ? (int)(strtol(a[1], NULL, 10) & 255) : c->last_status;
}
static int bi_eval(Ctx *c, char **a) {
    size_t n = 1;
    for (int i = 1; a[i]; i++) n += strlen(a[i]) + 1;
    char *s = xmalloc(n); s[0] = 0;
    for (int i = 1; a[i]; i++) { strcat(s, a[i]); if (a[i + 1]) strcat(s, " "); }
    int r = run_source(c, s);
    free(s);
    return r;
}
static int bi_exec(Ctx *c, char **a) {
    if (!a[1]) return 0;
    environ = scope_env(&c->scopes[0]);
    execvp(a[1], a + 1);
    fprintf(stderr, "anbash: exec: %s: %s\n", a[1], strerror(errno));
    return 127;
}
static int bi_source(Ctx *c, char **a) {
    if (!a[1]) { fputs("anbash: source: filename required\n", stderr); return 2; }
    FILE *f = fopen(a[1], "r");
    if (!f) { fprintf(stderr, "anbash: source: %s: %s\n", a[1], strerror(errno)); return 1; }
    size_t cap = 4096, n = 0; char *buf = xmalloc(cap);
    int ch;
    while ((ch = fgetc(f)) != EOF) {
        if (n + 2 > cap) { cap *= 2; buf = xrealloc(buf, cap); }
        buf[n++] = (char)ch;
    }
    buf[n] = 0; fclose(f);
    int r = run_source(c, buf);
    free(buf);
    return r;
}
static int bi_jobs_wrap(Ctx *c, char **a) { (void)c; return builtin_jobs(a); }
static int bi_fg_wrap(Ctx *c, char **a) { (void)c; return builtin_fg(a); }
static int bi_bg_wrap(Ctx *c, char **a) { (void)c; return builtin_bg(a); }
static int bi_wait(Ctx *c, char **a) {
    /* ★ 第 26 轮：wait 只等**作业表**里的后台任务，绝不能裸 wait()。
     * 裸 wait(&st) 会等一切子进程 —— 包括卡死的 cat/引擎协程/僵尸读者，
     * 一个不动的子进程就让 wait 永久挂死（真机「wait 挂死」的真凶）。
     * bash 的 wait 语义本来就是「等自己放进作业表的后台作业」。 */
    (void)c;
    if (a[1]) {
        pid_t p = (pid_t)strtol(a[1], NULL, 10);
        return jobs_wait_pid(p);
    }
    return jobs_wait_all();
}
static int bi_umask(Ctx *c, char **a) {
    (void)c;
    if (a[1]) { mode_t m = (mode_t)strtol(a[1], NULL, 8); umask(m); return 0; }
    mode_t m = umask(0); umask(m); printf("%04o\n", (unsigned)m); return 0;
}
static int bi_shift(Ctx *c, char **a) {
    int n = a[1] ? (int)strtol(a[1], NULL, 10) : 1;
    if (n < 0 || n >= c->argc0) return 1;
    c->argv0 += n; c->argc0 -= n;
    return 0;
}
static int bi_break(Ctx *c, char **a) {
    if (!c->loop_depth) { fputs("anbash: break: only in loop\n", stderr); return 1; }
    c->break_n = a[1] ? (int)strtol(a[1], NULL, 10) : 1; return 0;
}
static int bi_continue(Ctx *c, char **a) {
    if (!c->loop_depth) { fputs("anbash: continue: only in loop\n", stderr); return 1; }
    c->continue_n = a[1] ? (int)strtol(a[1], NULL, 10) : 1; return 0;
}
static int bi_return(Ctx *c, char **a) {
    if (!c->fun_depth) return 1;
    c->return_n = 1;
    return a[1] ? (int)(strtol(a[1], NULL, 10) & 255) : c->last_status;
}
static int bi_history(Ctx *c, char **a) { (void)c; (void)a; history_dump(stdout); return 0; }
static int bi_alias(Ctx *c, char **a) {
    (void)c;
    if (!a[1]) { for (int i = 0; i < NALIAS; i++) printf("alias %s='%s'\n", ALIASES[i].name, ALIASES[i].val); return 0; }
    for (int i = 1; a[i]; i++) {
        const char *e = strchr(a[i], '=');
        if (!e) { const char *v = alias_get(a[i]); if (v) printf("alias %s='%s'\n", a[i], v); continue; }
        char *n = xmalloc((size_t)(e - a[i]) + 1);
        memcpy(n, a[i], (size_t)(e - a[i])); n[e - a[i]] = 0;
        int found = -1;
        for (int k = 0; k < NALIAS; k++) if (!strcmp(ALIASES[k].name, n)) found = k;
        if (found >= 0) { free(ALIASES[found].val); ALIASES[found].val = xstrdup(e + 1); free(n); }
        else if (NALIAS < 128) { ALIASES[NALIAS].name = n; ALIASES[NALIAS].val = xstrdup(e + 1); NALIAS++; }
        else free(n);
    }
    return 0;
}
static int bi_unalias(Ctx *c, char **a) {
    (void)c;
    for (int i = 1; a[i]; i++) {
        for (int k = 0; k < NALIAS; k++)
            if (!strcmp(ALIASES[k].name, a[i])) {
                free(ALIASES[k].name); free(ALIASES[k].val);
                ALIASES[k] = ALIASES[NALIAS - 1]; NALIAS--; break;
            }
    }
    return 0;
}
static int bi_getprop(Ctx *c, char **a) {
    (void)c;
    if (!a[1]) { fputs("anbash: getprop: KEY required\n", stderr); return 2; }
    char out[512] = {0};
    int r = an_prop_get(a[1], out, sizeof(out));
    if (r > 0) puts(out);
    return r > 0 ? 0 : 1;
}
static int bi_setprop(Ctx *c, char **a) {
    (void)c;
    if (!a[1] || !a[2]) { fputs("anbash: setprop: KEY VAL required\n", stderr); return 2; }
    return an_prop_set(a[1], a[2]) == 0 ? 0 : 1;
}

static int bi_trap(Ctx *c, char **a) {
    /* 原创实现：信号处理器只置标志，命令在命令之间的安全点执行。
     * 信号号用 <signal.h> 宏取，不硬编码 —— 不同架构上编号可能不同。 */
    /* ★ 第 27 轮：补齐 POSIX 全信号名（旧表只有 7 个，ALRM/WINCH 等
     * 「不认识的信号」报错的真凶）。信号号一律用 <signal.h> 宏，不硬编码。
     * KILL/STOP 无法真正 trap（signal() 会失败），但名字要认识 —— bash 同样
     * 认识这两个名字。trap 的名字查找同时接受带 SIG 前缀写法（trap 'x' SIGINT）。 */
    static const struct { const char *name; int sig; } SIGS[] = {
        {"EXIT", 0},
        {"HUP", SIGHUP}, {"INT", SIGINT}, {"QUIT", SIGQUIT}, {"ILL", SIGILL},
        {"TRAP", SIGTRAP}, {"ABRT", SIGABRT}, {"BUS", SIGBUS}, {"FPE", SIGFPE},
        {"KILL", SIGKILL}, {"USR1", SIGUSR1}, {"SEGV", SIGSEGV}, {"USR2", SIGUSR2},
        {"PIPE", SIGPIPE}, {"ALRM", SIGALRM}, {"TERM", SIGTERM},
#ifdef SIGSTKFLT
        {"STKFLT", SIGSTKFLT},
#endif
        {"CHLD", SIGCHLD}, {"CONT", SIGCONT}, {"STOP", SIGSTOP}, {"TSTP", SIGTSTP},
        {"TTIN", SIGTTIN}, {"TTOU", SIGTTOU}, {"URG", SIGURG}, {"XCPU", SIGXCPU},
        {"XFSZ", SIGXFSZ}, {"VTALRM", SIGVTALRM}, {"PROF", SIGPROF},
        {"WINCH", SIGWINCH}, {"IO", SIGIO},
#ifdef SIGPWR
        {"PWR", SIGPWR},
#endif
#ifdef SIGSYS
        {"SYS", SIGSYS},
#endif
        {NULL, 0}
    };
    /* 名字匹配：接受 "ALRM" 与 "SIGALRM" 两种写法（bash 都认）。 */
#define SIG_MATCH(req, rec) \
    (!strcmp((req), (rec)) || \
     ((req)[0] == 'S' && (req)[1] == 'I' && (req)[2] == 'G' && !strcmp((req) + 3, (rec))))
    /* trap / trap -p [SIG…]：打印当前陷阱（bash 两者等价） */
    if (!a[1] || !strcmp(a[1], "-p")) {
        int only = 0, only_sig = -1;
        if (a[1] && a[2]) {
            only = 1;
            for (int k = 0; SIGS[k].name; k++) if (SIG_MATCH(a[2], SIGS[k].name)) only_sig = SIGS[k].sig;
            if (only_sig < 0 && isdigit((unsigned char)a[2][0])) only_sig = atoi(a[2]);
        }
        for (int i = 0; i < 32; i++) {
            if (!c->traps[i]) continue;
            if (only && i != only_sig) continue;
            const char *nm = "?";
            for (int k = 0; SIGS[k].name; k++) if (SIGS[k].sig == i) nm = SIGS[k].name;
            fprintf(stdout, "trap -- '%s' %s\n", *c->traps[i] ? c->traps[i] : "(忽略)", nm);
        }
        return 0;
    }
    if (!strcmp(a[1], "-l")) {
        for (int k = 0; SIGS[k].name; k++) printf("%2d %s\n", SIGS[k].sig, SIGS[k].name);
        return 0;
    }
    const char *cmd = a[1];
    int reset = !strcmp(cmd, "-");
    int ignore = !*cmd;
    if (!a[2]) { fputs("anbash: trap: 缺少信号名\n", stderr); return 2; }
    for (int i = 2; a[i]; i++) {
        int sig = -1;
        for (int k = 0; SIGS[k].name; k++) if (SIG_MATCH(a[i], SIGS[k].name)) sig = SIGS[k].sig;
        if (sig < 0 && isdigit((unsigned char)a[i][0])) sig = atoi(a[i]);
        if (sig < 0 || sig >= 32) {
            fprintf(stderr, "anbash: trap: 不认识的信号 %s\n", a[i]);
            return 2;
        }
        free(c->traps[sig]);
        c->traps[sig] = NULL;
        if (reset) {
            if (sig != 0) signal(sig, SIG_DFL);
        } else if (ignore) {
            if (sig != 0) signal(sig, SIG_IGN);
        } else {
            c->traps[sig] = xstrdup(cmd);
            if (sig != 0) {
                /* ★ 第 26 轮：安装 handler 时显式解除该信号的阻塞。
                 * 真机上父进程（App 的 ProcessBuilder 线程）可能把 USR1 等
                 * 信号留在继承的 sigprocmask 里，handler 装了也永远收不到
                 * （「USR1 的 handler 依旧不触发」的真凶）。
                 * signal() 只改 disposition，不动掩码 —— 必须自己解。 */
                signal(sig, nb_trap_handler);
                sigset_t ss;
                sigemptyset(&ss);
                sigaddset(&ss, sig);
                sigprocmask(SIG_UNBLOCK, &ss, NULL);
            }
        }
    }
    return 0;
}

static int bi_rga(Ctx *c, char **a) {
    /* App 侧同名命令的 shell 版：只搜索引目录里的纯文本表 + 用户指定目录的文件。
     * 与 selapi 一样原样透传 argv —— argv 里带空格的路径/关键词才不会被二次切词。 */
    (void)c;
    return rga_run(strvec_len(a), a, stdout);
}

/* 把已经展开好的 argv 重新引用成一行命令行，交给引擎侧 tokenize 时不再二次切词。
 * 规则：只含 [A-Za-z0-9_./:=@%+,^-] 的词原样写；其余用单引号包裹，内部的单引号
 * 用 '\'' 转义（POSIX 惯例）。这是 anbash 侧的「再序列化」，不是把命令交给 sh。 */
typedef struct { char *s; size_t n, cap; } QLine;
static void ql_reserve(QLine *q, size_t need) {
    if (q->n + need + 1 <= q->cap) return;
    size_t cap = q->cap ? q->cap * 2 : 256;
    while (cap < q->n + need + 1) cap *= 2;
    q->s = (char *)xrealloc(q->s, cap);
    q->cap = cap;
}
static void ql_putc(QLine *q, char ch) {
    ql_reserve(q, 1);
    q->s[q->n++] = ch;
    q->s[q->n] = 0;
}
static void ql_puts(QLine *q, const char *s) {
    size_t n = strlen(s);
    ql_reserve(q, n);
    memcpy(q->s + q->n, s, n);
    q->n += n;
    q->s[q->n] = 0;
}
static char *quote_argv_line(char **a, int from) {
    QLine q = {0};
    ql_reserve(&q, 0);
    for (int i = from; a[i]; i++) {
        if (i > from) ql_putc(&q, ' ');
        const char *s = a[i];
        int safe = *s != 0;
        for (const char *p = s; *p; p++) {
            unsigned char ch = (unsigned char)*p;
            if (!(isalnum(ch) || strchr("_./:=@%+,^-", ch))) { safe = 0; break; }
        }
        if (safe) {
            ql_puts(&q, s);
        } else {
            ql_putc(&q, '\'');
            for (const char *p = s; *p; p++) {
                if (*p == '\'') ql_puts(&q, "'\\''");
                else ql_putc(&q, *p);
            }
            ql_putc(&q, '\'');
        }
    }
    return q.s ? q.s : xstrdup("");
}

static int bi_sel(Ctx *c, char **a) {
    (void)c;
    if (!a[1]) {
        fprintf(stderr, "sel: 用法 sel <引擎命令> [参数…]（如 sel settings get global adb_enabled）\n");
        return 2;
    }
    if (!bridge_configured()) {
        fprintf(stderr, "sel: 引擎桥未配置（这不是在 SeltranShell 里启动的 anbash）\n");
        return 125;
    }
    char *line = quote_argv_line(a, 1);
    int rc = bridge_exec(line, 1);   /* 写 stdout：管道/命令替换/重定向都生效 */
    free(line);
    if (rc < 0) {
        fprintf(stderr, "sel: 引擎桥无响应（App 进程可能未运行引擎桥）\n");
        return 125;
    }
    return rc;
}

static int bi_selapi(Ctx *c, char **a) {
    /* 设备侧实现：进程内直读前缀压缩索引（src/selapi.c）。
     *
     * 与上游 Seltranshell 版的差别只在这里：上游 fork + exec
     * `python3 tools/query.py`，安卓上既没有 python3 也不该为一次查询起进程。
     * 索引目录由 SELAPI_ROOT 给出（宿主 App 在启动 shell 前设好）。
     *
     * 参数个数用 strvec_len，argv 原样透传——不做任何二次切词，
     * 这样 `selapi sig "public void onCreate"` 里的空格才不会被拆开。
     */
    (void)c;
    int argc = strvec_len(a);
    return selapi_run(argc, a, stdout);
}
