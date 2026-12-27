/* Anbash 入口 */
#include "anbash.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

static char *ANBASH_ARGV0[] = {"anbash", NULL};

static void init_ctx(int argc, char **argv) {
    memset(&CTX, 0, sizeof(CTX));
    CTX.scopes = xmalloc(sizeof(Scope) * 64);
    for (int i = 0; i < 64; i++) scope_init(&CTX.scopes[i]);
    CTX.shell_pid = getpid();
    CTX.argv0 = argv;
    CTX.argc0 = argc;
    /* 继承环境 */
    for (char **e = environ; e && *e; e++) {
        const char *eq = strchr(*e, '=');
        if (!eq || eq == *e) continue;
        size_t n = (size_t)(eq - *e);
        char *k = xmalloc(n + 1);
        memcpy(k, *e, n); k[n] = 0;
        scope_set(&CTX.scopes[0], k, eq + 1, 1);
        free(k);
    }
    if (!ctx_var_get(&CTX, "PWD")) {
        char cwd[4096];
        if (getcwd(cwd, sizeof(cwd))) ctx_var_set(&CTX, "PWD", cwd, 1);
    }
    if (!ctx_var_get(&CTX, "HOME")) ctx_var_set(&CTX, "HOME", "/data/local/tmp", 1);
    if (!ctx_var_get(&CTX, "PATH"))
        ctx_var_set(&CTX, "PATH", "/system/bin:/system/xbin:/vendor/bin:/sbin", 1);
    jobs_init();
}

static void interactive_signals(void) {
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGTSTP, SIG_IGN);
    signal(SIGTTIN, SIG_IGN);
    signal(SIGTTOU, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
}

static char *read_file(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    size_t cap = 8192, n = 0;
    char *b = xmalloc(cap);
    int c;
    while ((c = fgetc(f)) != EOF) {
        if (n + 2 > cap) { cap *= 2; b = xrealloc(b, cap); }
        b[n++] = (char)c;
    }
    b[n] = 0;
    fclose(f);
    return b;
}

static void print_help(void) {
    printf("anbash %s — 安卓原生 shell（原创 C11 实现，非 GNU bash 移植/兼容层）\n\n"
           "用法：\n"
           "  anbash -c <脚本> [名字 [参数...]]   执行一段脚本（$0/$1… 取后面的参数）\n"
           "  anbash <脚本文件> [参数...]          执行脚本文件\n"
           "  anbash                             交互式 shell；或从 stdin 读整段脚本\n"
           "  anbash --version                   打印版本\n"
           "  anbash --help | -h                 本帮助\n\n"
           "内建命令：\n", ANBASH_VERSION);
    builtin_list(stdout);
}

/* 退出前跑 EXIT trap。和其它 trap 一样在安全点执行，不在信号上下文里跑。 */
static int finish(int s) {
    if (CTX.traps[0] && *CTX.traps[0]) {
        char *cmd = xstrdup(CTX.traps[0]);
        run_source(&CTX, cmd);
        free(cmd);
    }
    return s & 255;
}

int main(int argc, char **argv) {
    /* 行缓冲而不是全缓冲：内建的 echo/printf 走 stdio，外部命令直接 write(2)，
     * 全缓冲时 `echo A; cat file; echo B` 的输出会乱序（echo 的 A 要等缓冲区满才落盘），
     * 看起来像"命令顺序错了"。行缓冲让每条内建输出立刻可见。 */
    setvbuf(stdout, NULL, _IOLBF, 0);
    init_ctx(argc, argv);
    int status = 0;

    /* -c 'command' [name [args...]] */
    if (argc > 1 && !strcmp(argv[1], "-c")) {
        if (argc <= 2) {
            fprintf(stderr, "anbash: -c 需要一个脚本参数\n");
            return 2;
        }
        CTX.argv0 = ANBASH_ARGV0; CTX.argc0 = 1;
        char *src = xstrdup(argv[2]);
        if (argc > 3) { CTX.argv0 = argv + 3; CTX.argc0 = argc - 3; }
        status = run_source(&CTX, src);
        free(src);
        return finish(status);
    }
    if (argc > 1 && (!strcmp(argv[1], "--version") || !strcmp(argv[1], "-V"))) {
        printf("%s %s (Android native shell, own implementation)\n", ANBASH_NAME, ANBASH_VERSION);
        return 0;
    }
    /* 🔴 2026-12-26：--help / -h 以前落到「读 stdin」分支 —— 从终端跑时 stdin 是 tty
     * 不关，直接挂死在等输入（外部 20s 超时强杀 124）。未知选项同样明确报错退出。 */
    if (argc > 1 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h")
                     || !strcmp(argv[1], "-?"))) {
        print_help();
        return 0;
    }
    if (argc > 1 && argv[1][0] == '-' && argv[1][1] && strcmp(argv[1], "-")) {
        fprintf(stderr, "anbash: %s: 未知选项（可用：-c <脚本> / <脚本文件> / --version / --help）\n",
                argv[1]);
        return 2;
    }

    /* 脚本文件 */
    if (argc > 1 && argv[1][0] != '-') {
        char *src = read_file(argv[1]);
        if (!src) { fprintf(stderr, "anbash: %s: cannot open\n", argv[1]); return 127; }
        CTX.argv0 = argv + 1; CTX.argc0 = argc - 1;
        status = run_source(&CTX, src);
        free(src);
        return finish(status);
    }

    /* REPL 或 stdin */
    CTX.argv0 = ANBASH_ARGV0; CTX.argc0 = 1;
    CTX.interactive = isatty(0) && argc == 1;
    if (CTX.interactive) interactive_signals();
    const char *home = ctx_var_get(&CTX, "HOME");
    if (home) {
        char *rc = xasprintf("%s/.anbashrc", home);
        char *s = read_file(rc);
        if (s) { run_source(&CTX, s); free(s); }
        free(rc);
    }

    /* 🔴 2026-12-15 修复「脚本 heredoc 真机挂死」的最后一环。
     *
     * 旧实现不管 stdin 是不是 tty，都走「逐行读 + 探查 parse + 执行一段 + 回到循环
     * 顶部等下一行」。批处理场景（真机 ProcessBuilder 把脚本喂 stdin、管道
     * `cat f.sh | anbash`）脚本跑完（DONE 都输出了）后又卡在 lineedit_read 等下一行，
     * 而调用方不关 stdin → 读不到 EOF → 20s 超时强杀。现象就是「脚本文件形式
     * heredoc 挂死、-c 内联脚本却正常」（-c 走上面的分支跑完直接 finish 退出）。
     *
     * 分两条路，语义更干净也更健壮：
     *  - **非交互 stdin（管道/重定向/App 喂入）**：一次性读到 EOF，攒成整段
     *    run_source 后退出。跨行构造体（heredoc / if / 函数）本来就要求在完整
     *    文本上 parse，整段喂反而是最正确的形态，且读到 EOF 必然退出，不会挂。
     *  - **交互 tty**：保留逐行 REPL（用户敲一行跑一行，需要等下一行）。
     */
    if (!CTX.interactive) {
        size_t cap = 8192, n = 0;
        char *src = (char *)xmalloc(cap);
        src[0] = 0;
        int c;
        while ((c = fgetc(stdin)) != EOF) {
            if (n + 2 > cap) { while (n + 2 > cap) cap *= 2; src = (char *)xrealloc(src, cap); }
            src[n++] = (char)c;
        }
        src[n] = 0;
        const char *q = src;
        while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
        if (*q) status = run_source(&CTX, src);   /* 空 stdin 不动 $?，直接退出 */
        free(src);
        return finish(status);
    }

    /* 交互 tty：逐行 REPL。heredoc/复合命令靠探查 parse 判「不完整」续读，
     * 凑完整了一次性执行（敲一行就跑会把跨行构造体拆碎）。 */
    char *acc = NULL;
    for (;;) {
        char *line = lineedit_read(acc ? "> " : "anbash$ ");
        if (!line) {
            /* EOF：缓冲里还剩半截就照 bash 一样执行（heredoc 缺结束行只告警）。 */
            if (acc) { status = run_source(&CTX, acc); free(acc); acc = NULL; }
            break;
        }
        {
            size_t la = acc ? strlen(acc) : 0, ll = strlen(line);
            acc = xrealloc(acc, la + ll + 2);
            if (la) acc[la++] = '\n';
            memcpy(acc + la, line, ll + 1);
        }
        free(line);
        {
            const char *p = acc;
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
            if (!*p) { free(acc); acc = NULL; continue; }
        }
        {
            Node *probe = parse_source(acc);
            int incomplete = parser_incomplete();
            if (probe) node_free(probe);
            if (incomplete) continue;
        }
        status = run_source(&CTX, acc);
        lineedit_history_add(acc);
        free(acc); acc = NULL;
        if (CTX.exit_requested) break;
    }
    return finish(status);
}
