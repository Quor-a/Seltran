/* Anbash 执行引擎：fork/exec、管道、重定向、作业控制、复合命令、函数。
 * 全部自研；不把命令转发给任何外部 shell。
 */
#include "anbash.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* ── 函数表 ── */
typedef struct { char *name; Node *body; } Func;
static Func FUNCS[256];
static int NFUNC = 0;
static Node *find_func(const char *n) {
    for (int i = 0; i < NFUNC; i++)
        if (!strcmp(FUNCS[i].name, n)) return FUNCS[i].body;
    return NULL;
}
static void def_func(const char *n, Node *body) {
    for (int i = 0; i < NFUNC; i++)
        if (!strcmp(FUNCS[i].name, n)) { node_free(FUNCS[i].body); FUNCS[i].body = body; return; }
    if (NFUNC < 256) { FUNCS[NFUNC].name = xstrdup(n); FUNCS[NFUNC].body = body; NFUNC++; }
    else node_free(body);
}

/* ── 作业表 ── */
typedef struct { pid_t pid; char *cmd; int done; int status; } Job;
static Job JOBS[128];
static int NJOB = 0;
void jobs_init(void) { memset(JOBS, 0, sizeof(JOBS)); NJOB = 0; }
void jobs_add(pid_t pid, const char *cmd, int bg) {
    (void)bg;
    if (NJOB < 128) {
        JOBS[NJOB].pid = pid; JOBS[NJOB].cmd = xstrdup(cmd ? cmd : "");
        JOBS[NJOB].done = 0; JOBS[NJOB].status = 0; NJOB++;
    }
}
void jobs_reap(void) {
    for (int i = 0; i < NJOB; i++) {
        if (JOBS[i].done) continue;
        int st; pid_t r = waitpid(JOBS[i].pid, &st, WNOHANG);
        if (r == JOBS[i].pid)
            JOBS[i].done = 1,
            JOBS[i].status = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + (WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    }
}
int builtin_jobs(char **argv) {
    (void)argv; jobs_reap();
    for (int i = 0; i < NJOB; i++)
        printf("[%d] %c %ld %s\n", i + 1, JOBS[i].done ? 'D' : 'R',
               (long)JOBS[i].pid, JOBS[i].cmd);
    return 0;
}
int builtin_fg(char **argv) {
    (void)argv;
    int idx = NJOB ? NJOB - 1 : -1;
    if (idx < 0) { fputs("anbash: fg: no jobs\n", stderr); return 1; }
    pid_t p = JOBS[idx].pid;
    if (CTX.interactive) { signal(SIGTTOU, SIG_IGN); tcsetpgrp(0, p); signal(SIGTTOU, SIG_DFL); }
    int st; waitpid(p, &st, 0);
    if (CTX.interactive) { signal(SIGTTOU, SIG_IGN); tcsetpgrp(0, getpgrp()); signal(SIGTTOU, SIG_DFL); }
    JOBS[idx].done = 1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 128;
}
int builtin_bg(char **argv) {
    (void)argv;
    if (!NJOB) { fputs("anbash: bg: no jobs\n", stderr); return 1; }
    kill(JOBS[NJOB - 1].pid, SIGCONT);
    return 0;
}

/* ── 重定向 ── */
typedef struct { int fd, saved; } SavedFD;
typedef struct { SavedFD v[32]; int n; } Saved;
static void restore_fds(Saved *s) {
    for (int i = s->n - 1; i >= 0; i--) {
        if (s->v[i].saved >= 0) { dup2(s->v[i].saved, s->v[i].fd); close(s->v[i].saved); }
    }
    s->n = 0;
}
static char *expand_plain(Ctx *c, const char *s) {
    size_t n = strlen(s);
    Word w; w.text = xstrdup(s); w.quoted = xmalloc(n + 1);
    memset(w.quoted, 0, n + 1);
    char *r = expand_to_string(c, &w);
    free(w.text); free(w.quoted);
    return r;
}
static int apply_redirs(Ctx *c, Node *n, Saved *sv) {
    sv->n = 0;
    for (int i = 0; i < n->redirs.n; i++) {
        Redir *r = &n->redirs.v[i];
        if (r->op == 3) continue;
        if (sv->n >= 30) break;
        char *f = r->file ? expand_plain(c, r->file) : NULL;
        int fd = r->fd;
        if (r->op == 5) {            /* &> */
            int o = open(f, O_WRONLY | O_CREAT | O_TRUNC, 0666);
            if (o < 0) { fprintf(stderr, "anbash: %s: %s\n", f, strerror(errno)); free(f); return -1; }
            sv->v[sv->n].fd = 1; sv->v[sv->n++].saved = dup(1);
            sv->v[sv->n].fd = 2; sv->v[sv->n++].saved = dup(2);
            dup2(o, 1); dup2(o, 2); close(o);
            free(f); continue;
        }
        if (r->op == 4 || r->op == 6) {   /* <<< / << （here-string 语义） */
            char *text = r->heredoc ? expand_plain(c, r->heredoc) : xstrdup("");
            int p[2]; if (pipe(p)) { free(text); free(f); return -1; }
            size_t len = strlen(text);
            if (len) { ssize_t w = write(p[1], text, len); (void)w; }
            ssize_t w2 = write(p[1], "\n", 1); (void)w2;
            close(p[1]);
            sv->v[sv->n].fd = 0; sv->v[sv->n++].saved = dup(0);
            dup2(p[0], 0); close(p[0]);
            free(text); free(f); continue;
        }
        int flags = r->op == 2 ? O_RDONLY
                  : r->op == 1 ? (O_WRONLY | O_CREAT | O_APPEND)
                               : (O_WRONLY | O_CREAT | O_TRUNC);
        int o = open(f, flags, 0666);
        if (o < 0) { fprintf(stderr, "anbash: %s: %s\n", f, strerror(errno)); free(f); return -1; }
        sv->v[sv->n].fd = fd; sv->v[sv->n++].saved = dup(fd);
        dup2(o, fd);
        if (o != fd) close(o);
        free(f);
    }
    return 0;
}

static void child_signals(void) {
    signal(SIGINT, SIG_DFL); signal(SIGQUIT, SIG_DFL);
    signal(SIGTSTP, SIG_DFL); signal(SIGTTIN, SIG_DFL);
    signal(SIGTTOU, SIG_DFL); signal(SIGPIPE, SIG_DFL);
}
static void child_env(void) { environ = scope_env(&CTX.scopes[0]); }
static int wait_status(pid_t pid) {
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) { if (errno != EINTR) return 127; }
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return 127;
}

/* ── 赋值前缀 ── */
typedef struct { char *name, *old; int had; } AssignSave;
static int is_assign_text(const char *s) {
    const char *e = strchr(s, '=');
    if (!e || e == s) return 0;
    for (const char *p = s; p < e; p++)
        if (!(isalnum((unsigned char)*p) || *p == '_')) return 0;
    if (isdigit((unsigned char)*s)) return 0;
    return 1;
}
static AssignSave *apply_assigns(Ctx *c, char **argv, int *na) {
    AssignSave *sv = NULL; int n = 0;
    for (int i = 0; argv[i] && is_assign_text(argv[i]); i++) {
        sv = xrealloc(sv, sizeof(AssignSave) * (size_t)(n + 1));
        const char *e = strchr(argv[i], '=');
        char *name = xmalloc((size_t)(e - argv[i]) + 1);
        memcpy(name, argv[i], (size_t)(e - argv[i])); name[e - argv[i]] = 0;
        const char *old = ctx_var_get(c, name);
        sv[n].name = name; sv[n].had = old != NULL;
        sv[n].old = old ? xstrdup(old) : NULL;
        ctx_var_set(c, name, e + 1, 1);
        n++;
    }
    *na = n;
    return sv;
}
static void restore_assigns(Ctx *c, AssignSave *sv, int n) {
    for (int i = n - 1; i >= 0; i--) {
        if (sv[i].had) ctx_var_set(c, sv[i].name, sv[i].old, 1);
        else scope_unset(&c->scopes[0], sv[i].name);
        free(sv[i].old); free(sv[i].name);
    }
    free(sv);
}

/* ── 前向声明 ── */
static int run_func(Ctx *c, Node *body, char **argv, int argc);

static int exec_external(Ctx *c, char **cmd) {
    pid_t pid = fork();
    if (pid < 0) { perror("anbash: fork"); return 127; }
    if (pid == 0) {
        child_signals(); child_env();
        execvp(cmd[0], cmd);
        fprintf(stderr, "anbash: %s: %s\n", cmd[0], strerror(errno));
        _exit(errno == ENOENT ? 127 : 126);
    }
    return wait_status(pid);
}

static int run_command(Ctx *c, Node *n) {
    int argc = 0;
    char **argv = expand_words(c, &n->words, &argc);
    if (argc == 0) {
        Saved sv;
        if (apply_redirs(c, n, &sv) == 0) restore_fds(&sv);
        strvec_free(argv);
        return c->last_status;
    }
    /* 别名：只替换首个词一次，替换后重新计算 argc */
    char **ax = alias_expand(argv);
    if (ax) { strvec_free(argv); argv = ax; argc = strvec_len(argv); }
    int na = 0;
    AssignSave *asv = apply_assigns(c, argv, &na);
    char **cmd = argv + na;
    int nc = argc - na;
    int status = 0;
    Saved sv;
    if (apply_redirs(c, n, &sv) != 0) { restore_assigns(c, asv, na); strvec_free(argv); return 1; }
    /* set -x：在重定向生效之后打，和 bash 一样会跟着 2> 走进目标文件。
     * cmd/nc 是别名展开 + 剥离前置赋值之后的最终命令，才是真正要跑的东西。 */
    if (c->opt_xtrace && nc > 0) {
        fputc('+', stderr);
        for (int ti = 0; ti < nc; ti++) fprintf(stderr, " %s", cmd[ti]);
        fputc('\n', stderr);
    }
    if (nc == 0) {
        status = 0;                        /* 纯赋值：保留 */
        free(asv); asv = NULL;
    } else {
        Node *fbody = find_func(cmd[0]);
        if (fbody) status = run_func(c, fbody, cmd, nc);
        else if (is_builtin(cmd[0])) status = call_builtin(c, cmd);
        else status = exec_external(c, cmd);
    }
    restore_fds(&sv);
    if (nc != 0) restore_assigns(c, asv, na);
    strvec_free(argv);
    c->last_status = status;
    return status;
}

static int run_assign(Ctx *c, Node *n) {
    int argc = 0;
    char **argv = expand_words(c, &n->words, &argc);
    int na = 0;
    AssignSave *sv = apply_assigns(c, argv, &na);
    free(sv);    /* 纯赋值不恢复 */
    strvec_free(argv);
    c->last_status = 0;
    return 0;
}

static int run_pipe(Ctx *c, Node *n) {
    int m = n->nchild;
    pid_t *pids = xmalloc(sizeof(pid_t) * (size_t)m);
    int prev = -1;
    for (int i = 0; i < m; i++) {
        int pf[2] = {-1, -1};
        if (i < m - 1 && pipe(pf)) { perror("anbash: pipe"); return 127; }
        pid_t pid = fork();
        if (pid == 0) {
            child_signals(); child_env();
            if (prev != -1) { dup2(prev, 0); close(prev); }
            if (i < m - 1) { close(pf[0]); dup2(pf[1], 1); close(pf[1]); }
            int s = run_node(c, n->children[i]);
            fflush(NULL);
            _exit(s & 255);
        }
        pids[i] = pid;
        if (prev != -1) close(prev);
        if (i < m - 1) { close(pf[1]); prev = pf[0]; }
    }
    if (prev != -1) close(prev);
    int last = 0;
    for (int i = 0; i < m; i++) last = wait_status(pids[i]);
    free(pids);
    c->last_status = last;
    return last;
}

static int run_func(Ctx *c, Node *body, char **argv, int argc) {
    if (c->fun_depth >= 62) return 1;
    char **old_argv = c->argv0; int old_argc = c->argc0;
    c->fun_depth++;
    scope_init(&c->scopes[c->fun_depth]);
    c->argv0 = argv; c->argc0 = argc;
    int s = run_node(c, body);
    c->argv0 = old_argv; c->argc0 = old_argc;
    c->fun_depth--;
    if (c->return_n > 0) { c->return_n--; }
    return s;
}

/* 信号处理函数：只置标志，绝不在这里跑 shell 代码（malloc/stdio 不可重入）。 */
void nb_trap_handler(int sig) {
    if (sig >= 0 && sig < 32) CTX.pending_sig = sig;
}

/** 在命令之间的安全点执行待处理的 trap。返回是否真的执行了。 */
static int run_pending_trap(Ctx *c) {
    if (!c->pending_sig) return 0;
    int sig = c->pending_sig;
    c->pending_sig = 0;
    if (sig <= 0 || sig >= 32 || !c->traps[sig] || !*c->traps[sig]) return 0;
    char *cmd = xstrdup(c->traps[sig]);
    int st = run_source(c, cmd);
    free(cmd);
    c->last_status = st;
    return 1;
}

static int run_node_inner(Ctx *c, Node *n) {
    switch (n->kind) {
    case N_LIST: {
        int s = c->last_status;
        for (int i = 0; i < n->nchild; i++) {
            run_pending_trap(c);
            jobs_reap();
            /* ★ break/continue/return 必须中断当前命令列表，
             *   否则 if 之后的命令还会继续执行。 */
            if (c->exit_requested || c->break_n || c->continue_n || c->return_n) break;
            s = run_node(c, n->children[i]);
            /* ★ 第 15 轮 set -e：非条件上下文里命令失败即请求退出。
             * N_ANDOR 整体在此豁免（左侧失败不该触发），改由 N_ANDOR
             * 分支只检查「真正执行了的右侧」——与 bash 一致。 */
            if (c->opt_errexit && !c->in_cond && s != 0
                && n->children[i]->kind != N_ANDOR) {
                c->exit_requested = 1;
                break;
            }
        }
        return s;
    }
    case N_ANDOR: {
        int l = run_node(c, n->children[0]);
        if (n->op == 0 && l != 0) return l;      /* 短路：右侧没执行 */
        if (n->op == 1 && l == 0) return l;
        int r = run_node(c, n->children[1]);
        if (c->opt_errexit && !c->in_cond && r != 0) c->exit_requested = 1;
        return r;
    }
    case N_PIPE: return run_pipe(c, n);
    case N_CMD:  return run_command(c, n);
    case N_ASSIGN: return run_assign(c, n);
    case N_IF: {
        int pairs = (n->nchild - (n->op ? 1 : 0)) / 2;
        for (int i = 0; i < pairs; i++) {
            /* ★ 条件是 -e 豁免区：if false; 不该触发 errexit。 */
            c->in_cond++;
            int cond = run_node(c, n->children[2 * i]);
            c->in_cond--;
            if (cond == 0) return run_node(c, n->children[2 * i + 1]);
        }
        if (n->op && n->nchild > 2 * pairs) return run_node(c, n->children[2 * pairs]);
        return 0;
    }
    case N_FOR: {
        int nn = 0;
        char **vals = expand_words(c, &n->words, &nn);
        if (nn == 0) {  /* 无 in 列表 → 位置参数 */
            for (int i = 1; i < c->argc0; i++) strvec_push(&vals, xstrdup(c->argv0[i]));
            nn = strvec_len(vals);
        }
        c->loop_depth++;
        int s = 0;
        for (int i = 0; i < nn; i++) {
            ctx_var_set(c, n->name, vals[i], -1);
            s = run_node(c, n->nchild ? n->children[0] : NULL);
            if (c->break_n > 0) { c->break_n--; break; }
            if (c->continue_n > 0) { c->continue_n--; continue; }
            if (c->return_n) break;
        }
        c->loop_depth--;
        strvec_free(vals);
        return s;
    }
    case N_WHILE: {
        c->loop_depth++;
        int s = 0, guard = 0;
        while (guard++ < 1000000) {
            /* ★ 循环条件同样是 -e 豁免区。 */
            c->in_cond++;
            int cond = run_node(c, n->children[0]);
            c->in_cond--;
            if (n->op == 0 ? cond != 0 : cond == 0) break;
            s = run_node(c, n->children[1]);
            if (c->break_n > 0) { c->break_n--; break; }
            if (c->continue_n > 0) { c->continue_n--; continue; }
            if (c->return_n || c->exit_requested) break;
        }
        c->loop_depth--;
        return s;
    }
    case N_CASE: {
        char *subj = n->name ? expand_plain(c, n->name) : xstrdup("");
        int off = 0;
        for (int i = 0; i < n->nchild; i++) {
            int cnt = (i < n->redirs.n) ? n->redirs.v[i].fd : 0;
            int hit = 0;
            for (int k = 0; k < cnt && off + k < n->patterns.n; k++) {
                Word *w = &n->patterns.v[off + k];
                char *pat = expand_plain(c, w->text);
                if (fnmatch(pat, subj, 0) == 0) hit = 1;
                free(pat);
                if (hit) break;
            }
            off += cnt;
            if (hit) { free(subj); return run_node(c, n->children[i]); }
        }
        free(subj);
        return 0;
    }
    case N_FUNC:
        if (n->nchild) {
            Node *body = n->children[0];
            n->children[0] = NULL; n->nchild = 0;   /* 摘出，避免随 AST 释放 */
            def_func(n->name, body);
        }
        return 0;
    case N_GROUP: {
        Saved sv;
        if (apply_redirs(c, n, &sv) != 0) return 1;
        int s = run_node(c, n->children[0]);
        restore_fds(&sv);
        return s;
    }
    case N_SUBSHELL: {
        pid_t pid = fork();
        if (pid == 0) {
            child_signals();
            Saved sv;
            if (apply_redirs(c, n, &sv) != 0) _exit(1);
            int s = run_node(c, n->children[0]);
            fflush(NULL); _exit(s & 255);
        }
        return wait_status(pid);
    }
    }
    return 1;
}

int run_node(Ctx *c, Node *n) {
    if (!n) return 0;
    if (n->background) {
        int bg = n->background;
        n->background = 0;
        pid_t pid = fork();
        if (pid == 0) {
            child_signals();
            int s = run_node_inner(c, n);
            fflush(NULL); _exit(s & 255);
        }
        n->background = bg;
        jobs_add(pid, "background", 1);
        c->last_bg = pid;
        return 0;
    }
    return run_node_inner(c, n);
}

int run_source(Ctx *c, const char *src) {
    Node *n = parse_source(src);
    if (!n) { fprintf(stderr, "anbash: %s\n", parser_error()); return 2; }
    int s = run_node(c, n);
    node_free(n);
    /* ★ 第 15 轮：-u 命中时最后一条命令可能仍是 echo 成功，
     * 必须显式给非 0 退出码，否则「报了 unbound 却 rc=0」。 */
    return c->nounset_hit ? 1 : s;
}

char *capture_source(Ctx *c, const char *src, int *status) {
    int p[2];
    if (pipe(p)) { if (status) *status = 1; return xstrdup(""); }
    pid_t pid = fork();
    if (pid == 0) {
        child_signals();
        dup2(p[1], 1); close(p[0]); close(p[1]);
        int s = run_source(c, src);
        fflush(NULL); _exit(s & 255);
    }
    close(p[1]);
    size_t cap = 1024, n = 0;
    char *buf = xmalloc(cap);
    for (;;) {
        if (n + 1 >= cap) { cap *= 2; buf = xrealloc(buf, cap); }
        ssize_t r = read(p[0], buf + n, cap - n - 1);
        if (r <= 0) break;
        n += (size_t)r;
    }
    close(p[0]);
    buf[n] = 0;
    while (n && buf[n - 1] == '\n') buf[--n] = 0;
    int st = wait_status(pid);
    if (status) *status = st;
    return buf;
}
