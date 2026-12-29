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
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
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
        else close(s->v[i].fd);      /* 重定向前该 fd 本来就是关的 → 恢复成关闭 */
    }
    s->n = 0;
}
/* 不恢复、只把备份 fd 关掉：`exec >file` 的持久重定向用（旧 fd 不需要留着）。 */
static void discard_saved(Saved *s) {
    for (int i = 0; i < s->n; i++)
        if (s->v[i].saved >= 0) close(s->v[i].saved);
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
/* 全部词按「不拆分/不 glob」展开（`[[ ... ]]` 的操作数用）。 */
static char **expand_words_ns(Ctx *c, Words *ws, int *n) {
    char **v = strvec_new();
    for (int i = 0; i < ws->n; i++) {
        int m = 0;
        char **p = expand_word_nosplit(c, &ws->v[i], &m);
        for (int k = 0; k < m; k++) strvec_push(&v, xstrdup(p[k]));
        strvec_free(p);
    }
    *n = strvec_len(v);
    return v;
}
/* 赋值上下文的词展开：前导赋值词（NAME= / NAME[k]=）的右值不做字段拆分、不 glob
 * （POSIX 2.6.2）—— `x=$v` 里 v="a b" 时 x 必须是 "a b" 整个值，而不是拆成
 * x=a 再把 b 当命令。首个非赋值词之后恢复普通展开：`echo v=$v` 的 v=$v 是参数，
 * 照旧拆。分流靠 word_is_assign 逐词判断，不动 Ctx.expand_flags（那会漏进
 * 命令替换 fork 出来的子进程）。 */
static char **expand_words_assign(Ctx *c, Words *ws, int *n) {
    char **v = strvec_new();
    int leading = 1;
    /* 每条简单/赋值命令重置命令替换状态：capture_source 会在展开 $(...) 时
     * 记录真实退出码，纯赋值语句据此把状态传给 $?（bash: o=$(false); echo $? = 1）。 */
    c->subst_seen = 0;
    c->subst_status = 0;
    for (int i = 0; i < ws->n; i++) {
        int isas = word_is_assign(&ws->v[i]);
        int m = 0;
        char **p = (leading && isas) ? expand_word_nosplit(c, &ws->v[i], &m)
                                     : expand_word(c, &ws->v[i], &m);
        if (leading && !isas) leading = 0;
        for (int k = 0; k < m; k++) strvec_push(&v, xstrdup(p[k]));
        strvec_free(p);
    }
    *n = strvec_len(v);
    return v;
}
static int apply_redirs(Ctx *c, Node *n, Saved *sv) {
    sv->n = 0;
    for (int i = 0; i < n->redirs.n; i++) {
        Redir *r = &n->redirs.v[i];
        /* N_CASE 把 clause 元数据（模式数/结束方式）借放在 redirs 里，条目没有
         * file/heredoc；这类占位项不是真重定向，跳过（否则会拿 NULL 去 open）。 */
        if (!r->file && !r->heredoc) continue;
        if (sv->n >= 30) break;
        char *f = r->file ? expand_plain(c, r->file) : NULL;
        int fd = r->fd;
        if (r->op == 3) {            /* >&N / 2>&N / >&- / >&file */
            if (!f) continue;
            if (sv->n >= 29) { free(f); break; }
            if (!strcmp(f, "-")) {       /* 关闭 fd：对已关闭的 fd，bash 报 Bad file descriptor */
                if (fcntl(fd, F_GETFD) < 0) {
                    fprintf(stderr, "anbash: %d: Bad file descriptor\n", fd);
                    free(f); restore_fds(sv); return -1;
                }
                sv->v[sv->n].fd = fd; sv->v[sv->n++].saved = dup(fd);
                close(fd); free(f); continue;
            }
            int allnum = *f != 0;
            for (const char *q = f; *q; q++) if (!isdigit((unsigned char)*q)) { allnum = 0; break; }
            if (allnum) {
                /* 先确认来源 fd 开着，再做备份 dup：否则来源若是刚被关掉的 3，
                 * 给目标 fd（stdout=1）做备份的 dup(1) 恰好会抢到 3 号，
                 * dup2(3,1) 就变成"把备份的 stdout 复制回 stdout"，重定向静默失效。 */
                int from = atoi(f);
                if (from < 0 || fcntl(from, F_GETFD) < 0) {
                    fprintf(stderr, "anbash: %d: Bad file descriptor\n", from);
                    free(f); restore_fds(sv); return -1;
                }
                sv->v[sv->n].fd = fd; sv->v[sv->n++].saved = dup(fd);
                if (dup2(from, fd) < 0) {
                    fprintf(stderr, "anbash: %s: bad file descriptor\n", f);
                    free(f); restore_fds(sv); return -1;
                }
            } else {
                /* bash 的 `>&file`（目标不是数字）= `&>file`：两个流一起去那儿 */
                int s1 = dup(1), s2 = dup(2);
                int o = open(f, O_WRONLY | O_CREAT | O_TRUNC, 0666);
                if (o < 0) {
                    if (s1 >= 0) close(s1);
                    if (s2 >= 0) close(s2);
                    fprintf(stderr, "anbash: %s: %s\n", f, strerror(errno));
                    free(f); restore_fds(sv); return -1;
                }
                if (sv->n >= 29) { close(o); free(f); break; }
                sv->v[sv->n].fd = 1; sv->v[sv->n++].saved = s1;
                sv->v[sv->n].fd = 2; sv->v[sv->n++].saved = s2;
                dup2(o, 1); dup2(o, 2); close(o);
            }
            free(f); continue;
        }
        if (r->op == 5) {            /* &> */
            int s1 = dup(1), s2 = dup(2);
            int o = open(f, O_WRONLY | O_CREAT | O_TRUNC, 0666);
            if (o < 0) {
                if (s1 >= 0) close(s1);
                if (s2 >= 0) close(s2);
                fprintf(stderr, "anbash: %s: %s\n", f, strerror(errno));
                free(f); restore_fds(sv); return -1;
            }
            sv->v[sv->n].fd = 1; sv->v[sv->n++].saved = s1;
            sv->v[sv->n].fd = 2; sv->v[sv->n++].saved = s2;
            dup2(o, 1); dup2(o, 2); close(o);
            free(f); continue;
        }
        if (r->op == 4 || r->op == 6) {   /* <<< / <<（正文：换行是内容不是分隔符） */
            char *text = !r->heredoc ? xstrdup("")
                       : (r->noexpand ? xstrdup(r->heredoc)
                                      : expand_text_nosplit(c, r->heredoc));
            /* ★ 不能用管道：apply_redirs 在父进程里先写完再 fork 读者，
             * 内容超过管道缓冲（~64KB）就会写满阻塞、而唯一读者还没创建 →
             * 永久死锁（真机上 here-doc 卡到超时被强杀就是这个）。
             * 改用 tmpfile：先完整落盘再 dup2，读写不再有先后依赖。
             * tmpfile 走 TMPDIR（App 里是 cacheDir），fclose 即消失，不污染用户目录。 */
            /* 保存目标 fd 要在 tmpfile() 之前：若目标 fd 本来就关着（`exec 3<<<x`
             * 是典型），tmpfile 会拿到同一个 fd 号 3，之后 dup(3) 备份到的其实是
             * 临时文件，fclose 又把刚装好的 3 关掉 → 读/写 fd 3 全空。 */
            int saved_fd = dup(r->fd);
            FILE *tf = tmpfile();
            if (!tf) {
                if (saved_fd >= 0) close(saved_fd);
                fprintf(stderr, "anbash: here-doc: 无法创建临时文件 (%s)\n", strerror(errno));
                free(text); free(f); restore_fds(sv); return -1;
            }
            size_t len = strlen(text);
            if (len) fwrite(text, 1, len, tf);
            /* here-string 一律补一个换行（bash 语义）；here-doc 正文逐行自带
             * 换行（read_heredoc 收行时就补了），只兜底最后一行缺换行的极端
             * 情况。从前无条件补一个，是给「展开把换行拆没了」做的补偿——
             * 现在换行保留了，再补就平白多出一空行。 */
            if (r->op == 4 || (len && text[len - 1] != '\n')) fputc('\n', tf);
            fflush(tf);
            rewind(tf);
            int tf_fd = fileno(tf);
            int temp_copy = -1;
            if (tf_fd == r->fd) {             /* 同上：tmpfile 抢到了目标 fd 号 */
                temp_copy = dup(tf_fd);
                if (temp_copy >= 0) tf_fd = temp_copy;
            }
            sv->v[sv->n].fd = r->fd; sv->v[sv->n++].saved = saved_fd;
            if (temp_copy >= 0) {
                fclose(tf);                   /* 先关 tf（它占着 r->fd 原名），副本还在 */
                dup2(tf_fd, r->fd);
                close(tf_fd);
            } else {
                dup2(tf_fd, r->fd);
                fclose(tf);                   /* fd r->fd 是独立副本，关 tf_fd 不影响 */
            }
            free(text); free(f); continue;
        }
        int flags = r->op == 2 ? O_RDONLY
                  : r->op == 1 ? (O_WRONLY | O_CREAT | O_APPEND)
                               : (O_WRONLY | O_CREAT | O_TRUNC);
        int saved_fd = dup(fd);       /* 先备份：若 fd 本来就关着，open 可能抢到同一 fd 号 */
        int o = open(f, flags, 0666);
        if (o < 0) {
            if (saved_fd >= 0) close(saved_fd);
            fprintf(stderr, "anbash: %s: %s\n", f, strerror(errno));
            free(f); restore_fds(sv); return -1;
        }
        sv->v[sv->n].fd = fd; sv->v[sv->n++].saved = saved_fd;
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
    if (pid <= 0) return 127;   /* fork 失败传进来的 -1 绝不能进 waitpid(-1)：
                                 * 那会等任意子进程，把跟本命令无关的（卡住的 cat、
                                 * 协程）一起等进来，永久挂死。 */
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) { if (errno != EINTR) return 127; }
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    if (WIFSIGNALED(st)) return 128 + WTERMSIG(st);
    return 127;
}

/* ── 赋值前缀 ── */
typedef struct { char *name, *old; int had, old_exp; } AssignSave;  /* had<0 = 下标赋值，不恢复 */
static Var *find_var(Ctx *c, const char *name) {
    for (int i = c->fun_depth; i >= 0; i--)
        for (Var *p = c->scopes[i].head; p; p = p->next)
            if (!strcmp(p->name, name)) return p;
    return NULL;
}
/* 识别 NAME=value 与 NAME[key]=value（key 已由词法展开成字面，可含数字/关联键） */
static int is_assign_text(const char *s) {
    const char *e = strchr(s, '=');
    if (!e || e == s) return 0;
    const char *p = s;
    if (!(isalpha((unsigned char)*p) || *p == '_')) return 0;
    p++;
    while (isalnum((unsigned char)*p) || *p == '_') p++;
    if (p == e) return 1;                       /* 普通 NAME= */
    if (*p == '+' && p + 1 == e) return 1;      /* NAME+= 追加赋值 */
    if (*p == '[') {                             /* NAME[key]= */
        const char *q = strchr(p + 1, ']');
        if (q && q == e - 1 && q > p + 1) return 1;
    }
    return 0;
}
/* 下标赋值写到哪一层：最近的存在该变量的局部层，否则全局 */
static Scope *assign_scope(Ctx *c, const char *name) {
    for (int i = c->fun_depth; i >= 1; i--)
        if (scope_get(&c->scopes[i], name) || scope_arr_exists(&c->scopes[i], name))
            return &c->scopes[i];
    return &c->scopes[0];
}
/* prefix=1：命令前缀赋值（`FOO=1 cmd`）临时导出，让子进程 environ 拿得到；
 * prefix=0：纯赋值（`FOO=1`）不改导出属性 —— bash 里普通赋值不进 environ，
 * 只有 export 过的（或本来就是环境继承的）才导出。2026-12-26 修：旧实现一律
 * 传 1，于是 `x=hello; declare -p x` 显示成 declare -x（且子进程莫名拿到 x）。 */
static AssignSave *apply_assigns(Ctx *c, char **argv, int *na, int prefix) {
    AssignSave *sv = NULL; int n = 0;
    for (int i = 0; argv[i] && is_assign_text(argv[i]); i++) {
        sv = xrealloc(sv, sizeof(AssignSave) * (size_t)(n + 1));
        const char *e = strchr(argv[i], '=');
        char *lhs = xmalloc((size_t)(e - argv[i]) + 1);
        memcpy(lhs, argv[i], (size_t)(e - argv[i])); lhs[e - argv[i]] = 0;
        char *br = strchr(lhs, '[');
        if (br) {
            /* a[3]=x / m[k]=v：拆出下标，走数组/映射写入，不进恢复栈 */
            *br = 0;
            char *key = xstrdup(br + 1);
            key[strlen(key) - 1] = 0;            /* 去掉结尾 ']' */
            scope_map_set(assign_scope(c, lhs), lhs, key, e + 1);
            free(key);
            sv[n].name = lhs; sv[n].old = NULL; sv[n].had = -1; sv[n].old_exp = 0;
        } else {
            size_t ll = strlen(lhs);
            int append_eq = (ll >= 1 && lhs[ll - 1] == '+');
            if (append_eq) lhs[--ll] = 0;        /* NAME+=val → lhs 去掉 '+' */
            Var *fv = find_var(c, lhs);
            const char *old = fv ? fv->val : NULL;
            sv[n].name = lhs; sv[n].had = old != NULL;
            sv[n].old = old ? xstrdup(old) : NULL;
            sv[n].old_exp = fv ? fv->exported : 0;
            int expflag = prefix ? 1 : -1;
            if (append_eq) {
                /* declare -i 的变量 += 是算术加（bash：n=5; n+=3 → 8），不是字符串拼接 */
                char *nv = (fv && fv->integer)
                    ? xasprintf("%s + (%s)", old ? old : "0", e + 1)
                    : xasprintf("%s%s", old ? old : "", e + 1);
                ctx_var_set(c, lhs, nv, expflag);
                free(nv);
            } else {
                ctx_var_set(c, lhs, e + 1, expflag);
            }
        }
        n++;
    }
    *na = n;
    return sv;
}
static void restore_assigns(Ctx *c, AssignSave *sv, int n) {
    for (int i = n - 1; i >= 0; i--) {
        if (sv[i].had < 0) { free(sv[i].name); continue; }   /* 下标赋值持久生效 */
        if (sv[i].had) {
            ctx_var_set(c, sv[i].name, sv[i].old, -1);
            Var *p = find_var(c, sv[i].name);
            if (p) p->exported = sv[i].old_exp;
        } else scope_unset(&c->scopes[0], sv[i].name);
        free(sv[i].old); free(sv[i].name);
    }
    free(sv);
}

/* ── 前向声明 ── */
static int run_func(Ctx *c, Node *body, char **argv, int argc);
static void apply_array_assign(Ctx *c, const char *name, Words *ws, int append);

/* ══ 进程替换 <(...) / >(...) ══
 * 原创实现，没有照搬 bash 的内部做法。要点：
 *   ① 主路用 /dev/fd/N（Android 与 Linux 上都指向 /proc/self/fd）：父进程留着
 *      fd，fork 出来的下游进程天然继承同一份 file description，路径直接可用；
 *   ② /dev/fd 不存在时退到命名管道（FIFO），路径换成管道文件名；
 *   ③ 生命周期集中在 procsubst_reap()：一条命令结束时关句柄 + 非阻塞收尸。
 *      关句柄会让对端立刻拿到 EOF / EPIPE，所以收尸几乎瞬时完成 ——
 *      不需要像别的实现那样在命令中途做复杂的等待。
 *   ④ 备路可用 ANBASH_PSUB=fifo 强制打开，这样两条路都能被测试覆盖。
 */
#define PS_MAX 32
static struct { int fd; pid_t pid; char *fifo; unsigned long seq; } PS[PS_MAX];
static unsigned long PS_SEQ = 0;   /* 单调递增的水位号，回收按它划界 */
static int ps_mode = -1;           /* -1 未定 / 0 走 /dev/fd / 1 走 FIFO */

static int ps_use_fifo(void) {
    if (ps_mode >= 0) return ps_mode;
    const char *e = getenv("ANBASH_PSUB");
    if (e && !strcmp(e, "fifo")) ps_mode = 1;
    else ps_mode = (access("/dev/fd", F_OK) == 0) ? 0 : 1;
    return ps_mode;
}

/* 取一个空槽（fd/pid/fifo 都空即空闲）。没有就返回 -1。 */
static int ps_slot(void) {
    for (int i = 0; i < PS_MAX; i++)
        /* seq==0 是从没用过的槽（静态初始化 fd 是 0，不能拿 fd<0 判断）；
         * 用过的槽则要求 fd/pid/fifo 都已清空才算空闲。 */
        if (PS[i].seq == 0 || (PS[i].pid == 0 && PS[i].fd < 0 && !PS[i].fifo)) return i;
    return -1;
}

unsigned long procsubst_mark(void) { return PS_SEQ; }

char *procsubst_start(Ctx *c, const char *body, int want_read) {
    if (!body || !*body) return NULL;
    int slot = ps_slot();
    if (slot < 0) { fprintf(stderr, "anbash: 进程替换过多（上限 %d）\n", PS_MAX); return NULL; }

    if (!ps_use_fifo()) {
        int p[2];
        if (pipe(p) != 0) { perror("anbash: pipe"); return NULL; }
        pid_t pid = fork();
        if (pid < 0) { close(p[0]); close(p[1]); perror("anbash: fork"); return NULL; }
        if (pid == 0) {
            child_signals(); child_env();
            /* <( ) → 子进程 stdout 接写端；>( ) → 子进程 stdin 接读端 */
            if (want_read) { dup2(p[1], 1); close(p[0]); close(p[1]); }
            else           { dup2(p[0], 0); close(p[1]); close(p[0]); }
            int s = run_source(c, body);
            fflush(NULL);
            _exit(s & 255);
        }
        int keep = want_read ? p[0] : p[1];
        close(want_read ? p[1] : p[0]);
        PS[slot].fd = keep; PS[slot].pid = pid; PS[slot].fifo = NULL;
        PS[slot].seq = ++PS_SEQ;
        return xasprintf("/dev/fd/%d", keep);
    }

    /* ── 备路：命名管道 ── */
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = (access("/data/local/tmp", W_OK) == 0) ? "/data/local/tmp" : "/tmp";
    char *path = xasprintf("%s/.anbash-ps-%ld-%d", dir, (long)getpid(), slot);
    unlink(path);
    if (mkfifo(path, 0600) != 0) { perror("anbash: mkfifo"); free(path); return NULL; }
    pid_t pid = fork();
    if (pid < 0) { unlink(path); free(path); return NULL; }
    if (pid == 0) {
        child_signals(); child_env();
        int f = open(path, want_read ? O_WRONLY : O_RDONLY);
        if (f < 0) _exit(1);
        dup2(f, want_read ? 1 : 0);
        close(f);
        int s = run_source(c, body);
        fflush(NULL);
        _exit(s & 255);
    }
    PS[slot].fd = -1; PS[slot].pid = pid; PS[slot].fifo = path;
    PS[slot].seq = ++PS_SEQ;
    return xstrdup(path);
}

/* 收掉水位 >= mark 的那一批。
 * mark 的用处：`for f in <(a) <(b); do cat "$f"; done` 里两个替换是在
 * **for 语句**展开时建的，循环体里的 `cat` 只该回收它自己那份 ——
 * 一刀切地「命令结束就全关」，第二个元素就成了 EBADF/ENOENT。 */
void procsubst_reap_from(unsigned long mark) {
    int any = 0;
    for (int i = 0; i < PS_MAX; i++)
        if (PS[i].seq > mark && (PS[i].fd >= 0 || PS[i].pid > 0)) any = 1;
    if (!any) return;

    for (int i = 0; i < PS_MAX; i++) {
        if (PS[i].seq <= mark) continue;
        if (PS[i].fd >= 0) { close(PS[i].fd); PS[i].fd = -1; }
    }
    /* FIFO 的管道名一律立刻删掉：已经打开它的 fd 不受影响；
     * 还没来得及打开的子进程会拿到 ENOENT 直接退出 —— 既不留垃圾文件，
     * 也不会像「留着等一个不会来的读者」那样永久卡住。 */
    for (int i = 0; i < PS_MAX; i++) {
        if (PS[i].seq <= mark || !PS[i].fifo) continue;
        unlink(PS[i].fifo); free(PS[i].fifo); PS[i].fifo = NULL;
    }
    /* 关句柄后对端必然收尾（EOF / EPIPE），所以只要一个很短的预算；
     * 真碰上卡住的（例如 <(read x) 在等终端），超时就留着下轮再收，绝不挂死。 */
    for (int round = 0; round < 200; round++) {
        int alive = 0;
        for (int i = 0; i < PS_MAX; i++) {
            if (PS[i].seq <= mark || PS[i].pid <= 0) continue;
            int st;
            if (waitpid(PS[i].pid, &st, WNOHANG) == PS[i].pid) PS[i].pid = 0;
            else alive++;
        }
        if (!alive) break;
        struct timespec ts = { 0, 1000000L };   /* 1ms */
        nanosleep(&ts, NULL);
    }
}
void procsubst_reap(void) { procsubst_reap_from(0); }



/* 把 argv 重新引用成命令行交给引擎桥（与 builtin.c 的 sel 同一套规则）。
 * 只在 exec_external 的 ENOENT 分支用：PATH 里没有的命令，交给 SeltranShell
 * 的命令表再试一次——于是 anbash 里敲 `settings get …` / `dumpsys …` 就跟本地
 * 命令一样，这就是「不分彼此」。引擎桥没配或引擎里也没有该命令时，仍按 127 报。 */
static char *argv_to_line(char **cmd) {
    size_t cap = 256, n = 0;
    char *s = (char *)xmalloc(cap);
    s[0] = 0;
    for (int i = 0; cmd[i]; i++) {
        const char *w = cmd[i];
        int need = (int)strlen(w) + 4 + (i ? 1 : 0);
        if (n + need + 1 > cap) {
            while (n + need + 1 > cap) cap *= 2;
            s = (char *)xrealloc(s, cap);
        }
        if (i) s[n++] = ' ';
        int safe = *w != 0;
        for (const char *p = w; *p; p++)
            if (!(isalnum((unsigned char)*p) || strchr("_./:=@%+,^-", *p))) { safe = 0; break; }
        if (safe) {
            size_t l = strlen(w); memcpy(s + n, w, l); n += l;
        } else {
            s[n++] = '\'';
            for (const char *p = w; *p; p++) {
                if (*p == '\'') { memcpy(s + n, "'\\''", 4); n += 4; }
                else s[n++] = *p;
            }
            s[n++] = '\'';
        }
        s[n] = 0;
    }
    return s;
}

int exec_external(Ctx *c, char **cmd) {
    pid_t pid = fork();
    if (pid < 0) { perror("anbash: fork"); return 127; }
    if (pid == 0) {
        child_signals(); child_env();
        execvp(cmd[0], cmd);
        /* ── 嵌套调用自己：在 anbash 里再调 `bash -c …` / `bash script.sh` ──
         * 设备上 PATH 里没有 bash（只有 mksh）；旧路径会掉进引擎桥 →
         * App 进程 SeltranEngineBridge → runLine 拿引擎锁，而外层 bash 命令正
         * 持有这把锁等这个 anbash 退出 → 互等到 20s 超时（实测 124）。
         * 直接 exec /proc/self/exe（同一份 anbash 可执行文件）既不需要桥也不碰锁，
         * 脚本文件/位置参数/嵌套任意层都照常工作。2026-12-26 修。 */
        if (errno == ENOENT) {
            const char *base = strrchr(cmd[0], '/');
            base = base ? base + 1 : cmd[0];
            if (!strchr(cmd[0], '/') && (!strcmp(base, "bash") || !strcmp(base, "anbash"))) {
                execv("/proc/self/exe", cmd);
            }
        }
        /* PATH 里没有：若引擎桥可用，转给 SeltranShell 命令表（不分彼此）。 */
        if (errno == ENOENT && bridge_configured()) {
            char *line = argv_to_line(cmd);
            int brc = bridge_exec(line, 1);   /* 写 fd 1：管道/替换/重定向照常生效 */
            free(line);
            if (brc >= 0) _exit(brc & 255);   /* 引擎给了明确答复（成功或命令级失败） */
            /* brc < 0：桥连不上，落回下面的命令未找到 */
        }
        fprintf(stderr, "anbash: %s: %s\n", cmd[0], strerror(errno));
        _exit(errno == ENOENT ? 127 : 126);
    }
    return wait_status(pid);
}

static int run_command(Ctx *c, Node *n) {
    /* `[[ ... ]]`：parser 把它整段收成了一个 N_CMD，首个词是 "[[”。
     * 这里的两个特殊处理都不能省：
     *   ① 展开时关掉字段拆分与 glob —— `[[ $x == a* ]]` 的 a* 是模式，
     *      拿去 glob 目录，只要有同名文件就会判成别的结论；
     *   ② 不 fork、不查别名/函数，直接交给 dbracket_eval。
     */
    if (n->words.n > 0 && !strcmp(n->words.v[0].text, "[[")) {
        unsigned long pm = procsubst_mark();
        /* 「不拆分/不 glob」逐词走 API，不写 Ctx.expand_flags —— 写 Ctx 会漏进
         * `$(...)` fork 出来的子进程，把里面 `ls *.txt` 的 glob 也一起关掉。 */
        int argc = 0;
        char **argv = expand_words_ns(c, &n->words, &argc);
        Saved sv;
        if (apply_redirs(c, n, &sv) != 0) {
            strvec_free(argv); procsubst_reap_from(pm);
            c->last_status = 1; return 1;
        }
        int st = dbracket_eval(c, argv + 1, argc - 1);
        restore_fds(&sv);
        strvec_free(argv);
        procsubst_reap_from(pm);
        c->last_status = st;
        return st;
    }
    unsigned long pm = procsubst_mark();
    int argc = 0;
    char **argv = expand_words_assign(c, &n->words, &argc);
    /* ★ 第 27 轮：算术展开出错（如 $((1/0))）时 param_expand 已报错并置
     * exit_requested/nounset_hit；这里必须**不执行**这条命令就返回非 0，
     * 否则会拿 0 继续跑 echo，打印出 "0" 且 rc=0（静默算错的典型）。 */
    if (c->exit_requested && c->nounset_hit) {
        strvec_free(argv);
        procsubst_reap_from(pm);
        c->last_status = 1;
        return 1;
    }
    if (argc == 0) {
        Saved sv;
        if (apply_redirs(c, n, &sv) == 0) restore_fds(&sv);
        strvec_free(argv);
        procsubst_reap_from(pm);
        return c->last_status;
    }
    /* 别名：只替换首个词一次，替换后重新计算 argc */
    char **ax = alias_expand(argv);
    if (ax) { strvec_free(argv); argv = ax; argc = strvec_len(argv); }
    int na = 0;
    AssignSave *asv = apply_assigns(c, argv, &na, 1);
    char **cmd = argv + na;
    int nc = argc - na;
    int status = 0;
    Saved sv;
    if (apply_redirs(c, n, &sv) != 0) {
        restore_assigns(c, asv, na); strvec_free(argv);
        c->last_status = 1; return 1;      /* 重定向失败也算命令失败：$? 必须是 1 */
    }
    /* `exec >file` / `exec 3>file`（无命令）：重定向永久生效，不恢复。
     * 旧实现照常 restore_fds，重定向随命令结束就消失 → `exec 3>f` 之后
     * `echo >&3` 无处可写（还报 exec: 3: No such file）。 */
    int persist_fd = (nc == 1 && !strcmp(cmd[0], "exec"));
    /* set -x：在重定向生效之后打，和 bash 一样会跟着 2> 走进目标文件。
     * cmd/nc 是别名展开 + 剥离前置赋值之后的最终命令，才是真正要跑的东西。 */
    if (c->opt_xtrace && nc > 0) {
        fputc('+', stderr);
        for (int ti = 0; ti < nc; ti++) fprintf(stderr, " %s", cmd[ti]);
        fputc('\n', stderr);
    }
    if (nc == 0) {
        /* 纯赋值：bash 语义取右侧命令替换的退出码（o=$(false) -> $?=1），
         * 无命令替换时保留 0。 */
        status = c->subst_seen ? c->subst_status : 0;
        free(asv); asv = NULL;
    } else {
        Node *fbody = find_func(cmd[0]);
        if (fbody) status = run_func(c, fbody, cmd, nc);
        else if (is_builtin(cmd[0])) status = call_builtin(c, cmd);
        else status = exec_external(c, cmd);
    }
    /* 声明类复合数组赋值：declare -A m=(...) / local a=(...) —— 内建先设属性/建局部，
     * 再按目标变量当前是不是 -A 写入对应数组内容。 */
    if (n->arr_name && status == 0)
        apply_array_assign(c, n->arr_name, &n->arr_words, n->arr_append);
    if (persist_fd) discard_saved(&sv);   /* exec 无命令：重定向保留 */
    else restore_fds(&sv);
    if (nc != 0) restore_assigns(c, asv, na);
    strvec_free(argv);
    /* 命令已经跑完，本命令展开出的替换句柄不会再被读/写 → 按水位回收。 */
    procsubst_reap_from(pm);
    c->last_status = status;
    return status;
}

/* ── 复合数组赋值：a=(x y) / m=([k]=v ...) / a+=(z) ── */
/* 解析 `[key]=value` 形式的一个元素；成功返回 1（key 与 val 为新分配字符串） */
static int split_subscript_elem(const char *s, char **key, char **val) {
    if (!s || s[0] != '[') return 0;
    const char *rb = strstr(s + 1, "]=");
    if (!rb || rb == s + 1) return 0;
    size_t kl = (size_t)(rb - (s + 1));
    *key = xmalloc(kl + 1);
    memcpy(*key, s + 1, kl);
    (*key)[kl] = 0;
    *val = xstrdup(rb + 2);
    return 1;
}

/* 把展开后的元素写进数组：
 *  - 目标已声明 -A（关联）：元素形如 `[k]=v` → map 写入；无下标元素跳过（bash 会报错）
 *  - 否则索引数组：`[i]=v` 的 i 走算术求值；其余按顺序追加到末尾
 *  - append=1 时不清空旧内容（a+=(...) / m+=([k]=v)） */
static void apply_array_assign(Ctx *c, const char *name, Words *ws, int append) {
    int argc = 0;
    char **argv = expand_words(c, ws, &argc);
    Scope *sc = &c->scopes[0];
    for (int i = c->fun_depth; i >= 1; i--)
        if (scope_get(&c->scopes[i], name) || scope_arr_exists(&c->scopes[i], name)) {
            sc = &c->scopes[i];
            break;
        }
    int assoc = scope_arr_is_assoc(sc, name);
    if (assoc) {
        if (!append) scope_map_clear(sc, name);
        for (int i = 0; i < argc; i++) {
            char *k = NULL, *v = NULL;
            if (split_subscript_elem(argv[i], &k, &v)) {
                scope_map_set(sc, name, k, v);
                free(k); free(v);
            }
        }
    } else {
        if (!append || !scope_arr_exists(sc, name)) scope_set_arr(sc, name, NULL, 0);
        int base = 0;
        if (append) scope_arr_get(sc, name, &base);
        int next = base;
        for (int i = 0; i < argc; i++) {
            char *k = NULL, *v = NULL;
            if (split_subscript_elem(argv[i], &k, &v)) {
                int ok = 0;
                long idx = eval_arith(c, k, &ok);
                if (!ok) { char *ep = NULL; idx = strtol(k, &ep, 10); }
                if (idx >= 0) {
                    scope_arr_set_at(sc, name, (int)idx, v);
                    if (idx >= next) next = (int)idx + 1;
                }
                free(k); free(v);
            } else {
                scope_arr_set_at(sc, name, next++, argv[i]);
            }
        }
    }
    strvec_free(argv);
}

static int run_assign(Ctx *c, Node *n) {
    if (n->arrassign) {
        /* name=(a b c) / name=([k]=v ...) / name+=(...) */
        apply_array_assign(c, n->name, &n->words, n->op == 1);
        c->last_status = 0;
        return 0;
    }
    int argc = 0;
    char **argv = expand_words_assign(c, &n->words, &argc);
    if (c->exit_requested && c->nounset_hit) {   /* 算术展开出错：不赋值、退 1 */
        strvec_free(argv);
        c->last_status = 1;
        return 1;
    }
    int na = 0;
    AssignSave *sv = apply_assigns(c, argv, &na, 0);
    for (int i = 0; i < na; i++) { free(sv[i].name); free(sv[i].old); }
    free(sv);    /* 纯赋值不恢复 */
    strvec_free(argv);
    /* 纯赋值语句的 $? = 右侧命令替换退出码（bash：o=$(false); echo $? = 1）。 */
    int st = c->subst_seen ? c->subst_status : 0;
    c->last_status = st;
    return st;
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
    /* ★ 第 27 轮 set -o pipefail：默认取最后一个命令的状态；开了 pipefail 后
     * 取最右一个非 0 状态（bash 语义：`false | true` → 1）。旧实现只取末段。 */
    int last = 0, pfail = 0;
    for (int i = 0; i < m; i++) {
        int st = wait_status(pids[i]);
        last = st;
        if (st != 0) pfail = st;
    }
    if (c->opt_pipefail && pfail != 0) last = pfail;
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

static int run_node_core(Ctx *c, Node *n) {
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
    case N_ARITH: {
        /* (( expr ))：结果非 0 → 状态 0；为 0 或语法错 → 状态 1（bash 同）。 */
        int ok = 1;
        long v = eval_arith(c, n->name ? n->name : "", &ok);
        if (!ok)
            fprintf(stderr, "anbash: ((...)): 算术表达式错误: %s\n", n->name ? n->name : "");
        int st = (ok && v != 0) ? 0 : 1;
        c->last_status = st;
        return st;
    }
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
        /* ★ for ((init;cond;inc))：三段表达式在 patterns。
         * cond 为 0/语法错/空（空=恒真）控制离场；continue 也必须跑 inc。 */
        if (n->op == 3) {
            const char *ini = n->patterns.n > 0 ? n->patterns.v[0].text : "";
            const char *cond = n->patterns.n > 1 ? n->patterns.v[1].text : "";
            const char *inc = n->patterns.n > 2 ? n->patterns.v[2].text : "";
            if (ini && *ini) eval_arith(c, ini, NULL);
            c->loop_depth++;
            int s = 0, guard = 0;
            while (guard++ < 10000000) {
                if (cond && *cond) {
                    int ok = 1;
                    long v = eval_arith(c, cond, &ok);
                    if (!ok || v == 0) break;
                }
                s = run_node(c, n->nchild ? n->children[0] : NULL);
                if (c->break_n > 0) { c->break_n--; break; }
                if (c->return_n || c->exit_requested) break;
                if (c->continue_n > 0) c->continue_n--;
                if (inc && *inc) eval_arith(c, inc, NULL);
            }
            c->loop_depth--;
            return s;
        }
        /* in 列表里的 <(...) 属于整个 for 语句：不能在循环体第一条命令结束时
         * 就被回收，否则第二个元素拿到的是已经关掉的 /dev/fd/N。 */
        unsigned long pm = procsubst_mark();
        int nn = 0;
        char **vals = expand_words(c, &n->words, &nn);
        if (nn == 0) {  /* 无 in 列表 → 位置参数 */
            for (int i = 1; i < c->argc0; i++) strvec_push(&vals, xstrdup(c->argv0[i]));
            nn = strvec_len(vals);
        }
        if (n->op == 2) {
            /* select NAME in list：菜单写到 stderr，PS3 作提示，读行到 REPLY；
             * 空行/越界重显菜单，选中项赋给 NAME，EOF 结束循环。 */
            const char *ps3 = ctx_var_get(c, "PS3");
            if (!ps3 || !*ps3) ps3 = "#? ";
            c->loop_depth++;
            int s = 0;
            for (;;) {
                for (int i = 0; i < nn; i++)
                    fprintf(stderr, "%d) %s\n", i + 1, vals[i]);
                fputs(ps3, stderr); fflush(stderr);
                char line[512];
                if (!fgets(line, sizeof(line), stdin)) break;   /* EOF */
                size_t ln = strlen(line);
                if (ln && line[ln - 1] == '\n') line[--ln] = 0;
                ctx_var_set(c, "REPLY", line, -1);
                char *end = NULL; long pick = strtol(line, &end, 10);
                if (end == line || *end) continue;               /* 非数字：重显 */
                if (pick < 1 || pick > nn) {                     /* 越界：NAME 置空 */
                    ctx_var_set(c, n->name, "", -1);
                } else {
                    ctx_var_set(c, n->name, vals[pick - 1], -1);
                }
                s = run_node(c, n->nchild ? n->children[0] : NULL);
                if (c->break_n > 0) { c->break_n--; break; }
                if (c->continue_n > 0) { c->continue_n--; continue; }
                if (c->return_n) break;
            }
            c->loop_depth--;
            strvec_free(vals);
            procsubst_reap_from(pm);
            return s;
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
        procsubst_reap_from(pm);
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
        unsigned long pm = procsubst_mark();
        /* 主语/模式：换行空格是内容（不拆分）、`*?[` 是模式字符不是路径（不 glob）。
         * 走 nosplit API 逐词展开，不动 Ctx.expand_flags。 */
        char *subj = n->name ? expand_text_nosplit(c, n->name) : xstrdup("");
        int off = 0, s = 0, force = 0;
        for (int i = 0; i < n->nchild; i++) {
            int cnt = (i < n->redirs.n) ? n->redirs.v[i].fd : 0;
            int hit = force;                 /* ;& 落穿：不再看模式，直接跑下一段 */
            if (!force) {
                /* ★ case 的模式是**模式**，不是路径：绝不 glob。
                 * 否则在 cwd 里有 a* 同名文件时，`case ab in a*)` 会把
                 * 模式悄悄换成文件名，匹配结果完全跟着目录内容变。 */
                for (int k = 0; k < cnt && off + k < n->patterns.n; k++) {
                    Word *w = &n->patterns.v[off + k];
                    int m = 0;
                    char **pf = expand_word_nosplit(c, w, &m);
                    const char *pat = m > 0 ? pf[0] : "";
                    if (fnmatch(pat, subj, 0) == 0) hit = 1;
                    strvec_free(pf);
                    if (hit) break;
                }
            }
            off += cnt;
            if (hit) {
                s = run_node(c, n->children[i]);
                int term = (i < n->redirs.n) ? n->redirs.v[i].op : 0;
                if (c->break_n || c->return_n || c->exit_requested) break;
                if (term == 0) break;        /* ;; 退出 */
                force = (term == 1);         /* ;& 继续落穿；;;& 继续匹配 */
            } else force = 0;
        }
        free(subj);
        procsubst_reap_from(pm);
        return s;
    }
    case N_FUNC:
        if (n->nchild) {
            Node *body = n->children[0];
            n->children[0] = NULL; n->nchild = 0;   /* 摘出，避免随 AST 释放 */
            def_func(n->name, body);
        }
        return 0;
    case N_COPROC: {
        /* 原创实现：两对管道 + 后台子进程。父留 out[0]（读协程输出）
         * 与 in[1]（写协程输入），分别存进 NAME[0]/NAME[1]；NAME 默认 COPROC。 */
        int to_co[2], from_co[2];
        if (pipe(to_co) != 0) { perror("anbash: coproc pipe"); return 1; }
        if (pipe(from_co) != 0) { perror("anbash: coproc pipe"); close(to_co[0]); close(to_co[1]); return 1; }
        pid_t pid = fork();
        if (pid < 0) {
            perror("anbash: coproc fork");
            close(to_co[0]); close(to_co[1]); close(from_co[0]); close(from_co[1]);
            return 1;
        }
        if (pid == 0) {
            child_signals();
            dup2(to_co[0], 0);      /* 协程 stdin ← 父写的管道 */
            dup2(from_co[1], 1);    /* 协程 stdout → 父读的管道 */
            close(to_co[0]); close(to_co[1]);
            close(from_co[0]); close(from_co[1]);
            int s = run_node(c, n->nchild ? n->children[0] : NULL);
            fflush(NULL); _exit(s & 255);
        }
        close(to_co[0]); close(from_co[1]);
        Scope *dst = &c->scopes[0];
        char buf[32];
        snprintf(buf, sizeof(buf), "%d", from_co[0]);
        scope_arr_set_at(dst, n->name, 0, buf);   /* NAME[0]：读 */
        snprintf(buf, sizeof(buf), "%d", to_co[1]);
        scope_arr_set_at(dst, n->name, 1, buf);   /* NAME[1]：写 */
        jobs_add(pid, "coproc", 1);
        c->last_bg = pid;
        c->last_status = 0;
        return 0;
    }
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

/* ★ 第 27 轮：复合命令（while/for/if/case）后面的重定向。
 * parser 把 `while read l; do …; done < file` 的 `< file` 正确挂在了 N_WHILE
 * 节点上，但旧 run_node_inner 只对 N_CMD / N_GROUP / N_SUBSHELL 调 apply_redirs ——
 * N_WHILE/N_FOR/N_IF 上的 redirs 被静默忽略：循环体里的 read 读的还是原 stdin
 * （tty / EOF），`while read < 文件` 直接一次都不进循环，`for … < 文件` 同理。
 * 这里统一在进入这些节点前生效、退出后恢复（N_CASE 的占位项由 apply_redirs 跳过）。 */
static int run_node_inner(Ctx *c, Node *n) {
    int need = (n->kind == N_WHILE || n->kind == N_FOR
                || n->kind == N_IF || n->kind == N_CASE) && n->redirs.n > 0;
    if (!need) {
        int s = run_node_core(c, n);
        /* ★ 复合/循环命令的退出码必须落到 $?：while/for/if/case 直接返回结果
         *   却不写 c->last_status，导致 `while read … done < f; echo $?` 把
         *   最后一次条件 read 遇 EOF 的 1 漏给 $?（bash：循环体末条状态或 0）。 */
        c->last_status = s;
        return s;
    }
    unsigned long pm = procsubst_mark();
    Saved sv;
    if (apply_redirs(c, n, &sv) != 0) {
        c->last_status = 1;
        procsubst_reap_from(pm);
        return 1;
    }
    int s = run_node_core(c, n);
    restore_fds(&sv);
    procsubst_reap_from(pm);       /* `< <(cmd)` 的替换体归这个循环语句所有 */
    c->last_status = s;
    return s;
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
    /* here-doc 缺结束行之类的非致命告警：在真正执行前打（探查性 parse 不打）。 */
    const char *warn = parser_warning();
    if (warn) fprintf(stderr, "anbash: %s\n", warn);
    int s = run_node(c, n);
    node_free(n);
    /* ★ 末条命令后到达的信号也要派发：trap 之前只在 N_LIST 的「下一条命令前」
     * 跑，`trap 'echo x' USR1; kill -USR1 $$` 这种 kill 收尾的写法就永远不触发。
     * 这里补一个安全点 —— 真机上 USR1 的 handler 不触发就是这个洞。 */
    run_pending_trap(c);
    /* ★ 第 15 轮：-u 命中时最后一条命令可能仍是 echo 成功，
     * 必须显式给非 0 退出码，否则「报了 unbound 却 rc=0」。 */
    return c->nounset_hit ? 1 : s;
}

char *capture_source(Ctx *c, const char *src, int *status) {
    int p[2];
    if (pipe(p)) { if (status) *status = 1; return xstrdup(""); }
    pid_t pid = fork();
    if (pid < 0) {
        /* fork 失败绝不能落到 wait_status(-1)：那会等任意子进程（挂死）。
         * 关掉管道按「命令失败、输出为空」处理。 */
        close(p[0]); close(p[1]);
        if (status) *status = 127;
        return xstrdup("");
    }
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
    /* 命令替换的真实退出码记入 Ctx，供纯赋值语句（o=$(false)）透传 $?。
     * 子进程里的 fork 走 _exit，不会污染父进程；这里只在父进程写。 */
    if (c) { c->subst_status = st; c->subst_seen = 1; }
    return buf;
}

/* ── wait 内建的腿：只等作业表（bash 语义）──
 * 绝不用裸 wait()：那会把任何滞留子进程（卡住的 cat、协程、进程替换残余）
 * 一起等进来，有一个不退出就永久挂死 —— 真机上 `wait` 挂死就是这个。
 * bash 的 wait 也只认它自己记账的作业；不是作业的 pid 返回 127。 */
int jobs_wait_all(void) {
    int last = 0;
    for (int i = 0; i < NJOB; i++) {
        if (JOBS[i].done) { last = JOBS[i].status; continue; }
        int st = 0;
        for (;;) {
            pid_t r = waitpid(JOBS[i].pid, &st, 0);
            if (r == JOBS[i].pid) break;
            if (r < 0 && errno == EINTR) { run_pending_trap(&CTX); continue; }
            st = 0; break;                /* ECHILD：已被人收走，视同完成 */
        }
        JOBS[i].done = 1;
        JOBS[i].status = WIFEXITED(st) ? WEXITSTATUS(st)
                       : WIFSIGNALED(st) ? 128 + WTERMSIG(st) : 0;
        last = JOBS[i].status;
    }
    return last;
}
int jobs_wait_pid(pid_t pid) {
    if (pid <= 0) return 127;
    for (int i = 0; i < NJOB; i++) {
        if (JOBS[i].pid != pid) continue;
        if (JOBS[i].done) return JOBS[i].status;
        int st = 0;
        for (;;) {
            pid_t r = waitpid(pid, &st, 0);
            if (r == pid) break;
            if (r < 0 && errno == EINTR) { run_pending_trap(&CTX); continue; }
            JOBS[i].done = 1; JOBS[i].status = 0;
            return 0;                     /* ECHILD */
        }
        JOBS[i].done = 1;
        JOBS[i].status = WIFEXITED(st) ? WEXITSTATUS(st)
                       : WIFSIGNALED(st) ? 128 + WTERMSIG(st) : 0;
        return JOBS[i].status;
    }
    return 127;                           /* 不是作业表里的任务 */
}
