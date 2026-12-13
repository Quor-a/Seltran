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
    init_ctx(argc, argv);
    int status = 0;

    /* -c 'command' [name [args...]] */
    if (argc > 2 && !strcmp(argv[1], "-c")) {
        CTX.argv0 = ANBASH_ARGV0; CTX.argc0 = 1;
        char *src = xstrdup(argv[2]);
        if (argc > 3) { CTX.argv0 = argv + 3; CTX.argc0 = argc - 3; }
        status = run_source(&CTX, src);
        free(src);
        return finish(status);
    }
    if (argc > 1 && !strcmp(argv[1], "--version")) {
        printf("%s %s (Android native shell, own implementation)\n", ANBASH_NAME, ANBASH_VERSION);
        return 0;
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
    for (;;) {
        char *line = lineedit_read(CTX.interactive ? "anbash$ " : "");
        if (!line) break;
        if (*line) {
            int s = run_source(&CTX, line);
            status = s;
            lineedit_history_add(line);
        }
        free(line);
        if (CTX.exit_requested) break;
    }
    return finish(status);
}
