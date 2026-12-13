/* Anbash 内建命令：全部在 shell 自身进程内实现，不调用外部程序。 */
#include "anbash.h"
#include "rga.h"
#include "selapi.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

typedef struct { const char *name; int (*fn)(Ctx *, char **); const char *help; } Bi;

static int bi_cd(Ctx *, char **), bi_pwd(Ctx *, char **), bi_echo(Ctx *, char **),
       bi_export(Ctx *, char **), bi_unset(Ctx *, char **), bi_set(Ctx *, char **),
       bi_read(Ctx *, char **), bi_test(Ctx *, char **), bi_true(Ctx *, char **),
       bi_false(Ctx *, char **), bi_type(Ctx *, char **), bi_help(Ctx *, char **),
       bi_exit(Ctx *, char **), bi_eval(Ctx *, char **), bi_exec(Ctx *, char **),
       bi_source(Ctx *, char **), bi_wait(Ctx *, char **), bi_umask(Ctx *, char **),
       bi_shift(Ctx *, char **), bi_break(Ctx *, char **), bi_continue(Ctx *, char **),
       bi_return(Ctx *, char **), bi_history(Ctx *, char **),
       bi_alias(Ctx *, char **), bi_unalias(Ctx *, char **),
       bi_getprop(Ctx *, char **), bi_setprop(Ctx *, char **),
       bi_selapi(Ctx *, char **), bi_rga(Ctx *, char **), bi_trap(Ctx *, char **),
       bi_printf(Ctx *, char **), bi_jobs_wrap(Ctx *, char **),
       bi_fg_wrap(Ctx *, char **), bi_bg_wrap(Ctx *, char **);

static Bi BIS[] = {
    {"cd", bi_cd, "cd [dir] — 切换工作目录（~ / - 支持）"},
    {"pwd", bi_pwd, "pwd — 输出当前目录"},
    {"echo", bi_echo, "echo [-n] [-e] [args] — 输出参数"},
    {"printf", bi_printf, "printf fmt [args] — 格式化输出（%s %d %%）"},
    {"export", bi_export, "export NAME[=VAL] — 设置导出变量"},
    {"unset", bi_unset, "unset NAME... — 删除变量"},
    {"set", bi_set, "set [-- args] — 显示变量或设置位置参数"},
    {"read", bi_read, "read [-r] NAME... — 读一行到变量"},
    {"test", bi_test, "test EXPR — 条件判断"},
    {"[", bi_test, "[ EXPR ] — 条件判断"},
    {"true", bi_true, "true — 返回 0"},
    {"false", bi_false, "false — 返回 1"},
    {"type", bi_type, "type NAME — 报告内建/函数/文件"},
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
static int bi_printf(Ctx *c, char **a) {
    (void)c;
    if (!a[1]) { fputs("anbash: printf: format required\n", stderr); return 2; }
    const char *f = a[1]; int ai = 2;
    for (const char *p = f; *p; p++) {
        if (*p == '\\' && p[1]) {
            p++;
            switch (*p) {
            case 'n': fputc('\n', stdout); break;
            case 't': fputc('\t', stdout); break;
            case 'r': fputc('\r', stdout); break;
            case '\\': fputc('\\', stdout); break;
            default: fputc('\\', stdout); fputc(*p, stdout);
            }
            continue;
        }
        if (*p != '%') { fputc(*p, stdout); continue; }
        p++;
        if (*p == '%') { fputc('%', stdout); continue; }
        const char *v = a[ai] ? a[ai++] : "";
        if (*p == 's') fputs(v, stdout);
        else if (*p == 'd') printf("%ld", strtol(v, NULL, 10));
        else { fputc('%', stdout); fputc(*p, stdout); }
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
static int bi_unset(Ctx *c, char **a) {
    for (int i = 1; a[i]; i++)
        for (int k = 0; k <= c->fun_depth; k++) scope_unset(&c->scopes[k], a[i]);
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
    /* ★ 第 15 轮：set -e / -u / +e / +u 真开关（不再是「忽略」）。 */
    if (a[1] && (a[1][0] == '-' || a[1][0] == '+')
        && a[1][1] && !a[1][2]) {
        char sign = a[1][0], o = a[1][1];
        if (o == 'e') { c->opt_errexit = (sign == '-'); return 0; }
        if (o == 'u') { c->opt_nounset = (sign == '-'); return 0; }
        /* 第 16 轮：set -x / +x —— 在命令真正执行前把展开结果打到 stderr。
         * 写在这里而不是 parser 里：parser 看到的是未展开的 $VAR，跟踪不到真值。 */
        if (o == 'x') { c->opt_xtrace = (sign == '-'); return 0; }
        return 0;   /* 其余单字母选项仍按旧行为忽略，写在边界里 */
    }
    for (Var *v = c->scopes[0].head; v; v = v->next)
        printf("%s=%s\n", v->name, v->val);
    return 0;
}
static int bi_read(Ctx *c, char **a) {
    int i = 1; int raw = 0;
    if (a[i] && !strcmp(a[i], "-r")) { raw = 1; i++; }
    (void)raw;
    if (!a[i]) { fputs("anbash: read: variable name required\n", stderr); return 2; }
    size_t cap = 256, n = 0; char *buf = xmalloc(cap);
    int ch;
    while ((ch = fgetc(stdin)) != EOF) {
        if (ch == '\n') break;
        if (n + 2 > cap) { cap *= 2; buf = xrealloc(buf, cap); }
        buf[n++] = (char)ch;
    }
    buf[n] = 0;
    if (ch == EOF && n == 0) { free(buf); return 1; }
    ctx_var_set(c, a[i], buf, -1);
    free(buf);
    return 0;
}
static int bi_test(Ctx *c, char **a) {
    (void)c;
    int i = 1, bracket = !strcmp(a[0], "[");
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
    (void)c;
    if (a[1]) { int st; pid_t p = (pid_t)strtol(a[1], NULL, 10); waitpid(p, &st, 0); return 0; }
    int st; while (wait(&st) > 0) {}
    return 0;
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
    /* 原创实现：信号处理器只置标志，命令在命令之间的安全点执行。 */
    static const struct { const char *name; int sig; } SIGS[] = {
        {"EXIT", 0}, {"HUP", 1}, {"INT", 2}, {"QUIT", 3},
        {"USR1", 10}, {"USR2", 12}, {"TERM", 15}, {NULL, 0}
    };
    if (!a[1]) {
        for (int i = 0; i < 32; i++) {
            if (!c->traps[i]) continue;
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
        for (int k = 0; SIGS[k].name; k++) if (!strcmp(a[i], SIGS[k].name)) sig = SIGS[k].sig;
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
            if (sig != 0) signal(sig, nb_trap_handler);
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
