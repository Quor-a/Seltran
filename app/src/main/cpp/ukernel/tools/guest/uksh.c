/* uksh — ukernel guest shell: 终端/信号/作业控制核心子集。
 * 管道/重定向/后台/前台进程组 (tcsetpgrp)/jobs/fg/bg/kill/wait,
 * 内建 cd/pwd/echo/export/env/exit/mount/umount/chroot/pivot_root,
 * 命令替换 $(...)/`...` (赋值独占命令时 $? = 最后一次替换状态,
 * POSIX 口径; 此前无替换面, o=$(false) 字面赋值且 $? 假成功 0)。
 * fork 后子进程立即进 exec 路径 (ukernel fork 为 vfork 形载体,
 * exec 前共享内存, 故子进程不写全局)。命令替换在父进程内把
 * fd1 重定向到临时文件后递归 run_command 捕获 (子进程仍走
 * fork+exec), cwd/environ 快照恢复模拟子 shell 隔离, exit 在
 * 替换内只结束替换不结束 shell。 */
#include "uklibc.h"

#define MAXTOK 32
#define MAXSTAGE 4
#define MAXJOB 16
static int last_status;
/* 命令替换状态面: subst_seen/subst_last_status 为当前命令内
 * 最后一次替换 (run_command 入口保存/清零、出口恢复, 嵌套不串);
 * subst_depth>0 表示正在捕获, exit 只结束替换。 */
static int subst_seen, subst_last_status, subst_depth;
static int subst_exit_pending, subst_exit_status;
static unsigned subst_seq;
static pid_t shell_pgid;
static volatile int got_sigchld;
typedef struct { int used; pid_t pid, pgid; int stopped; char cmd[64]; } job_t;
static job_t jobs[MAXJOB];

static void on_sigchld(int s) { (void)s; got_sigchld = 1; }

typedef struct {
    char **argv; int argc;
    char *in, *out; int append, err_to_out;
} stage_t;

static void run_command(char **tok, int ntok, const char *cmdline);
static int tokenize(char *line, char **tok, char (*ops)[3], char *pool);

/* 动态展开缓冲 (旧静态 256 截断, 替换输出可超) */
typedef struct { char *s; size_t len, cap; } buf_t;
static void buf_putn(buf_t *b, const char *s, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 128;
        while (nc < b->len + n + 1) nc *= 2;
        /* guest libc 无 realloc/calloc/fflush/memmove 实现面, 自行拼 */
        { char *ns = malloc(nc);
          if (!ns) { fprintf(stderr, "uksh: out of memory\n"); _exit(1); }
          if (b->s) { memcpy(ns, b->s, b->len + 1); free(b->s); }
          b->s = ns; }
        b->cap = nc;
    }
    memcpy(b->s + b->len, s, n);
    b->len += n;
    b->s[b->len] = 0;
}
static void buf_putc(buf_t *b, char c) { buf_putn(b, &c, 1); }
static void buf_puts(buf_t *b, const char *s) { buf_putn(b, s, strlen(s)); }

/* s 指向 "$(" 之后; 返回匹配 ')' 下标, 无匹配 -1。
 * 跟踪嵌套括号/单双引号/反引号/转义, 引号内括号不计数。 */
static int subst_close(const char *s) {
    int depth = 1, i;
    for (i = 0; s[i]; i++) {
        char c = s[i];
        if (c == '\\' && s[i + 1]) { i++; continue; }
        if (c == '\'' || c == '"' || c == '`') {
            char q = c;
            for (i++; s[i] && s[i] != q; i++)
                if (q != '\'' && s[i] == '\\' && s[i + 1]) i++;
            if (!s[i]) return -1;
            continue;
        }
        if (c == '(') depth++;
        else if (c == ')' && --depth == 0) return i;
    }
    return -1;
}

/* 词内替换语法预检: 未闭合 $( / 反引号、算术 $(( )) 不支持。
 * 在任何展开/执行前整命令拒绝 (状态 2), 不半执行不假成功。 */
static int word_subst_bad(const char *w) {
    int i;
    for (i = 0; w[i]; i++) {
        if (w[i] == '$' && w[i + 1] == '(') {
            int close;
            if (w[i + 2] == '(') return 2;
            close = subst_close(w + i + 2);
            if (close < 0) return 1;
            i += 2 + close;
        } else if (w[i] == '`') {
            const char *e = strchr(w + i + 1, '`');
            if (!e) return 1;
            i = (int)(e - w);
        }
    }
    return 0;
}

/* 执行 inner 并捕获 stdout (尾随换行剥除), 返回其退出状态。
 * fd1 临时文件重定向 + 递归 run_command; cwd/environ 快照恢复
 * (子 shell 隔离面), exit 经 subst_exit_pending 只结束替换。 */
static __attribute__((noinline)) int capture_subst(const char *inner, char **out) {
    char path[128], cwd[256];
    char **env_snap = NULL;
    int fd, saved, status, ran = 0, prev_exit_pending, prev_exit_status;
    buf_t b;
    memset(&b, 0, sizeof(b));
    *out = NULL;
    if (subst_depth >= 8) {
        fprintf(stderr, "uksh: command substitution nested too deep\n");
        *out = strdup("");
        return 2;
    }
    if (!getcwd(cwd, sizeof(cwd))) snprintf(cwd, sizeof(cwd), "/");
    { int n = 0, i;
      while (environ && environ[n]) n++;
      env_snap = malloc(sizeof(char *) * (n + 1));
      for (i = 0; i < n; i++) env_snap[i] = environ[i];
      env_snap[n] = NULL; }
    snprintf(path, sizeof(path), "/tmp/.uksh-subst-%d-%u",
             (int)getpid(), subst_seq++);
    fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        snprintf(path, sizeof(path), ".uksh-subst-%d-%u",
                 (int)getpid(), subst_seq++);
        fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    }
    if (fd < 0) {
        fprintf(stderr, "uksh: command substitution: %s\n", strerror(errno));
        free(env_snap);
        *out = strdup("");
        return 1;
    }
    saved = dup(1);
    if (saved < 0 || dup2(fd, 1) < 0) {
        fprintf(stderr, "uksh: command substitution: %s\n", strerror(errno));
        if (saved >= 0) close(saved);
        close(fd); unlink(path); free(env_snap);
        *out = strdup("");
        return 1;
    }
    prev_exit_pending = subst_exit_pending;
    prev_exit_status = subst_exit_status;
    subst_exit_pending = 0;
    subst_depth++;
    if (*inner) {
        char *work = strdup(inner);
        char **tok = malloc(sizeof(char *) * MAXTOK);
        char (*ops)[3] = malloc(sizeof(char[3]) * 64);
        char *pool = malloc(strlen(work) + 64);
        int ntok = tokenize(work, tok, ops, pool), start = 0, i;
        for (i = 0; i <= ntok; i++) {
            if (i == ntok || !strcmp(tok[i], ";")) {
                if (i > start) {
                    run_command(tok + start, i - start, inner);
                    ran = 1;
                    if (subst_exit_pending) break;
                }
                start = i + 1;
            }
        }
        free(work); free(tok); free(ops); free(pool);
    }
    status = subst_exit_pending ? subst_exit_status
             : (ran ? last_status : 0);
    subst_exit_pending = prev_exit_pending;
    subst_exit_status = prev_exit_status;
    subst_depth--;
    /* guest printf 直写 fd1 无缓冲, 无需 fflush */
    dup2(saved, 1);
    close(saved);
    chdir(cwd);
    environ = env_snap; /* 内层 setenv/unsetenv 不外泄 (快照数组) */
    lseek(fd, 0, SEEK_SET);
    for (;;) {
        char chunk[1024];
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r <= 0) break;
        if (b.len + (size_t)r > (size_t)1024 * 1024) {
            fprintf(stderr, "uksh: command substitution output "
                            "truncated at 1MiB\n");
            buf_putn(&b, chunk, (size_t)1024 * 1024 - b.len);
            break;
        }
        buf_putn(&b, chunk, (size_t)r);
    }
    close(fd);
    unlink(path);
    while (b.len && b.s[b.len - 1] == '\n') b.s[--b.len] = 0;
    *out = b.s ? b.s : strdup("");
    return status;
}

static __attribute__((noinline)) char *expand(const char *w) {
    /* $?, $$, $VAR, ${VAR}, $(...), `...` 展开; \001/\002 为
     * 分词期单引号/转义保护的字面 $ / 反引号哨兵。替换执行后
     * last_status 即替换状态 (同命令后续 $? 可见, bash 口径)。 */
    buf_t b;
    memset(&b, 0, sizeof(b));
    while (*w) {
        if (*w == '\001') { buf_putc(&b, '$'); w++; }
        else if (*w == '\002') { buf_putc(&b, '`'); w++; }
        else if (*w == '$' && w[1] == '(') {
            int close = subst_close(w + 2);
            char *inner, *captured = NULL;
            int status;
            if (close < 0) { /* 预检已拒, 此处兜底不假成功 */
                subst_seen = 1; subst_last_status = 2; last_status = 2;
                break;
            }
            inner = malloc(close + 1);
            memcpy(inner, w + 2, close);
            inner[close] = 0;
            status = capture_subst(inner, &captured);
            free(inner);
            if (captured) { buf_puts(&b, captured); free(captured); }
            subst_seen = 1;
            subst_last_status = status;
            last_status = status;
            w += 2 + close + 1;
        } else if (*w == '`') {
            const char *e = strchr(w + 1, '`');
            char *inner, *captured = NULL;
            int status;
            if (!e) {
                subst_seen = 1; subst_last_status = 2; last_status = 2;
                break;
            }
            inner = malloc(e - w);
            memcpy(inner, w + 1, e - w - 1);
            inner[e - w - 1] = 0;
            status = capture_subst(inner, &captured);
            free(inner);
            if (captured) { buf_puts(&b, captured); free(captured); }
            subst_seen = 1;
            subst_last_status = status;
            last_status = status;
            w = e + 1;
        } else if (*w == '$' && w[1] == '?') {
            char num[16];
            snprintf(num, sizeof(num), "%d", last_status);
            buf_puts(&b, num);
            w += 2;
        } else if (*w == '$' && w[1] == '$') {
            char num[16];
            snprintf(num, sizeof(num), "%d", (int)getpid());
            buf_puts(&b, num);
            w += 2;
        } else if (*w == '$' && w[1] == '{') {
            const char *e = strchr(w + 2, '}');
            if (!e) { buf_putc(&b, *w++); continue; }
            { char name[64]; size_t n = (size_t)(e - (w + 2));
              if (n >= sizeof(name)) n = sizeof(name) - 1;
              memcpy(name, w + 2, n); name[n] = 0;
              if (!strcmp(name, "?")) {
                  char num[16];
                  snprintf(num, sizeof(num), "%d", last_status);
                  buf_puts(&b, num);
              } else if (!strcmp(name, "$")) {
                  char num[16];
                  snprintf(num, sizeof(num), "%d", (int)getpid());
                  buf_puts(&b, num);
              } else {
                  const char *v = getenv(name);
                  if (v) buf_puts(&b, v);
              } }
            w = e + 1;
        } else if (*w == '$' &&
                   (isalpha((unsigned char)w[1]) || w[1] == '_')) {
            char name[64]; int n = 0; const char *v;
            w++;
            while ((isalpha((unsigned char)*w) || isdigit((unsigned char)*w) ||
                    *w == '_') && n < 63) name[n++] = *w++;
            name[n] = 0;
            v = getenv(name);
            if (v) buf_puts(&b, v);
        } else buf_putc(&b, *w++);
    }
    return b.s ? b.s : strdup("");
}

/* 把 $(...) / `...` 整段原样拷入词内 (含空格与操作符, 不切词);
 * p 指向段首, 返回段后指针。未闭合时拷到行尾, 预检负责拒绝。 */
static char *copy_subst_span(char *o, char *p) {
    if (p[0] == '$' && p[1] == '(') {
        int close = subst_close(p + 2);
        int len = close < 0 ? (int)strlen(p) : 2 + close + 1;
        { int i; for (i = 0; i < len; i++) o[i] = p[i]; }
        return p + len;
    }
    { const char *e = strchr(p + 1, '`');
      int len = e ? (int)(e - p) + 1 : (int)strlen(p);
      { int i; for (i = 0; i < len; i++) o[i] = p[i]; }
      return p + len; }
}

/* 分词: 引号/转义, 操作符 ; & | > >> < 2> 单独成词。
 * ops 为调用方缓冲 (命令替换递归分词不覆盖外层操作符词)。
 * 单引号内 $/反引号与转义 \$ \` 写哨兵 \001/\002, 展开期还原
 * 字面, 不误展开。 */
static __attribute__((noinline)) int tokenize(char *line, char **tok,
                                              char (*ops)[3], char *pool) {
    int n = 0, oi = 0;
    char *p = line;
    while (*p && n < MAXTOK - 1) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') break;
        if (*p == ';' || *p == '|' || *p == '<') {
            char *o = ops[oi++ & 63];
            o[0] = *p; o[1] = 0;
            tok[n++] = o; p++;
            continue;
        }
        if (*p == '&') {
            static char op[] = "&";
            tok[n++] = op; p++; continue;
        }
        if (*p == '>') {
            static char op1[] = ">", op2[] = ">>";
            if (p[1] == '>') { tok[n++] = op2; p += 2; }
            else { tok[n++] = op1; p++; }
            continue;
        }
        if (p[0] == '2' && p[1] == '>') {
            static char op[] = "2>";
            tok[n++] = op; p += 2; continue;
        }
        { char *w = p, *o = p;
          while (*p && *p != ' ' && *p != '\t' && *p != ';' && *p != '|' &&
                 *p != '<' && *p != '>' && *p != '&') {
              if ((p[0] == '$' && p[1] == '(') || *p == '`') {
                  char *np = copy_subst_span(o, p);
                  o += np - p; p = np;
              } else if (*p == '\'' || *p == '"') {
                  char q = *p++;
                  while (*p && *p != q) {
                      if (q == '\'' && *p == '$') { *o++ = '\001'; p++; }
                      else if (q == '\'' && *p == '`') { *o++ = '\002'; p++; }
                      else if (q == '"' &&
                               ((p[0] == '$' && p[1] == '(') || *p == '`')) {
                          char *np = copy_subst_span(o, p);
                          o += np - p; p = np;
                      } else if (q == '"' && *p == '\\' &&
                                 (p[1] == '$' || p[1] == '`')) {
                          *o++ = p[1] == '$' ? '\001' : '\002'; p += 2;
                      } else *o++ = *p++;
                  }
                  if (*p == q) p++;
              } else if (*p == '\\' && p[1]) {
                  p++;
                  if (*p == '$') { *o++ = '\001'; p++; }
                  else if (*p == '`') { *o++ = '\002'; p++; }
                  else *o++ = *p++;
              } else *o++ = *p++;
          }
          /* 只吞空白终止符: ; | & < > 留给下一轮成操作符词。
           * EXEC-EXITCODE: 无引号/转义压缩时 o==p, *o=0 会把
           * 操作符本身抹成 NUL, 其后整段命令被吞 (prog; echo $?
           * 的 echo 永不执行, 自动化读到假成功); 此形把词拷入
           * 调用方 pool 终止, 操作符留给下一轮。pool 容量
           * strlen(line)+64, 每词至多拷一次不溢出。 */
          if (*p == ' ' || *p == '\t') { p++; *o = 0; tok[n++] = w; }
          else if (*p && o == p) {
              size_t wl = (size_t)(o - w);
              memcpy(pool, w, wl); pool[wl] = 0;
              tok[n++] = pool; pool += wl + 1;
          } else { *o = 0; tok[n++] = w; } }
    }
    tok[n] = NULL;
    return n;
}

static int sig_by_name(const char *s) {
    static const struct { const char *n; int v; } tab[] = {
        {"HUP",1},{"INT",2},{"QUIT",3},{"ILL",4},{"TRAP",5},{"ABRT",6},
        {"BUS",7},{"FPE",8},{"KILL",9},{"USR1",10},{"SEGV",11},{"USR2",12},
        {"PIPE",13},{"ALRM",14},{"TERM",15},{"CHLD",17},{"CONT",18},
        {"STOP",19},{"TSTP",20},{"TTIN",21},{"TTOU",22},{"WINCH",28},
        {NULL,0}
    };
    int i;
    if (isdigit((unsigned char)*s)) return atoi(s);
    if (!strncmp(s, "SIG", 3)) s += 3;
    for (i = 0; tab[i].n; i++) if (!strcmp(s, tab[i].n)) return tab[i].v;
    return -1;
}

static job_t *job_add(pid_t pid, pid_t pgid, const char *cmd, int stopped) {
    int i;
    for (i = 0; i < MAXJOB; i++) if (!jobs[i].used) {
        jobs[i].used = 1; jobs[i].pid = pid; jobs[i].pgid = pgid;
        jobs[i].stopped = stopped;
        snprintf(jobs[i].cmd, sizeof(jobs[i].cmd), "%s", cmd);
        return &jobs[i];
    }
    return NULL;
}
static void reap_bg(int verbose) {
    int st; pid_t pid;
    while ((pid = waitpid(-1, &st, WNOHANG | WUNTRACED | WCONTINUED)) > 0) {
        int i;
        for (i = 0; i < MAXJOB; i++)
            if (jobs[i].used && jobs[i].pid == pid) {
                if (WIFSTOPPED(st)) {
                    jobs[i].stopped = 1;
                    if (verbose) printf("[%d] Stopped %s\n", i + 1, jobs[i].cmd);
                } else if (WIFEXITED(st) || WIFSIGNALED(st)) {
                    if (verbose)
                        printf("[%d] Done(%d) %s\n", i + 1,
                               WIFEXITED(st) ? WEXITSTATUS(st)
                                             : 128 + WTERMSIG(st),
                               jobs[i].cmd);
                    jobs[i].used = 0;
                } else jobs[i].stopped = 0;
            }
    }
    got_sigchld = 0;
}
static int wait_fg(pid_t pgid, const char *cmd) {
    int st = 0, remaining = 1;
    pid_t pid;
    while (remaining) {
        pid = waitpid(-pgid, &st, WUNTRACED);
        if (pid < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (WIFSTOPPED(st)) {
            job_t *j = job_add(pid, pgid, cmd, 1);
            printf("[%d] Stopped %s\n", j ? (int)(j - jobs) + 1 : 0, cmd);
            last_status = 128 + WSTOPSIG(st);
            tcsetpgrp(0, shell_pgid);
            return last_status;
        }
        if (WIFEXITED(st)) last_status = WEXITSTATUS(st);
        else if (WIFSIGNALED(st)) {
            last_status = 128 + WTERMSIG(st);
            if (WTERMSIG(st) == SIGINT) write(1, "\n", 1);
        }
        /* 管道多进程: 继续等到 ECHILD */
        { int st2; pid_t p2 = waitpid(-pgid, &st2, WNOHANG | WUNTRACED);
          if (p2 < 0 && errno == ECHILD) remaining = 0; }
    }
    tcsetpgrp(0, shell_pgid);
    return last_status;
}

/* 子进程 exec 路径: 只用栈与 syscall 包装, 不写全局 (vfork 形载体) */
static __attribute__((noinline)) void child_exec(stage_t *st, int in_fd, int out_fd, pid_t pgid,
                       int foreground) {
    signal(SIGINT, SIG_DFL);
    signal(SIGQUIT, SIG_DFL);
    signal(SIGTSTP, SIG_DFL);
    signal(SIGTTIN, SIG_DFL);
    signal(SIGTTOU, SIG_DFL);
    signal(SIGCHLD, SIG_DFL);
    setpgid(0, pgid);
    if (foreground) tcsetpgrp(0, pgid);
    if (st->in) {
        int fd = open(st->in, O_RDONLY);
        if (fd < 0) { perror(st->in); _exit(1); }
        dup2(fd, 0); close(fd);
    } else if (in_fd >= 0) { dup2(in_fd, 0); close(in_fd); }
    if (st->out) {
        int fd = open(st->out, O_WRONLY | O_CREAT |
                      (st->append ? O_APPEND : O_TRUNC), 0666);
        if (fd < 0) { perror(st->out); _exit(1); }
        dup2(fd, 1); close(fd);
    } else if (out_fd >= 0) { dup2(out_fd, 1); close(out_fd); }
    if (st->err_to_out) dup2(1, 2);
    execvp(st->argv[0], st->argv);
    fprintf(stderr, "uksh: %s: %s\n", st->argv[0], strerror(errno));
    _exit(errno == ENOENT ? 127 : 126);
}

static __attribute__((noinline)) int run_pipeline(stage_t *stages, int nstage, int background,
                        const char *cmdline) {
    int i, prev_read = -1;
    pid_t pgid = 0, last_pid = 0;
    for (i = 0; i < nstage; i++) {
        int pfd[2] = {-1, -1};
        pid_t pid;
        if (i + 1 < nstage) pipe(pfd);
        pid = fork();
        if (pid == 0) {
            if (pfd[0] >= 0) close(pfd[0]);
            /* 逐级管道每级自成进程组: 前级 leader 已回收后,
             * 沿用旧 pgid 会被 setpgid 以 EINVAL 拒绝。 */
            child_exec(&stages[i], prev_read, pfd[1],
                       nstage > 1 ? 0 : (pgid ? pgid : getpid()),
                       !background);
            _exit(127);
        }
        if (pid < 0) { perror("fork"); last_status = 1; return 1; }
        if (nstage > 1 || !pgid) pgid = pid;
        setpgid(pid, pgid);
        last_pid = pid;
        if (prev_read >= 0) close(prev_read);
        if (pfd[1] >= 0) close(pfd[1]);
        prev_read = pfd[0];
        if (nstage > 1) {
            /* ukernel execve 为嵌套串行执行: 消费者先 exec 会在 pipe
             * 读上死锁 (生产者是外层线程)。管道逐级等待, 数据经
             * 4KiB pipe 缓冲传递; 超过缓冲的生产者输出会 EAGAIN,
             * 登记为限制, 不冒充并发管道。 */
            int st;
            if (!background) tcsetpgrp(0, pgid);
            st = wait_fg(pgid, cmdline);
            if (st >= 128 && st < 160) return st; /* stopped 等 */
            last_status = st;
        }
    }
    if (background) {
        job_t *j = job_add(last_pid, pgid, cmdline, 0);
        printf("[%d] %d\n", j ? (int)(j - jobs) + 1 : 0, (int)last_pid);
        last_status = 0;
        return 0;
    }
    tcsetpgrp(0, pgid);
    return wait_fg(pgid, cmdline);
}

static __attribute__((noinline)) int builtin(stage_t *st) {
    char **a = st->argv;
    int n = st->argc, i;
    if (!strcmp(a[0], "exit")) {
        int code = n > 1 ? atoi(a[1]) : last_status;
        if (subst_depth > 0) { /* 子 shell 语义: 只结束替换 */
            subst_exit_pending = 1;
            subst_exit_status = code;
            last_status = code;
            return 1;
        }
        exit(code);
    }
    if (!strcmp(a[0], "cd")) {
        const char *dir = n > 1 ? a[1] : getenv("HOME");
        if (!dir) dir = "/";
        if (chdir(dir)) { perror(dir); last_status = 1; }
        else last_status = 0;
        return 1;
    }
    if (!strcmp(a[0], "pwd")) {
        char buf[256];
        if (getcwd(buf, sizeof(buf))) printf("%s\n", buf);
        last_status = 0; return 1;
    }
    if (!strcmp(a[0], "echo")) {
        int nl = 1, start = 1;
        if (n > 1 && !strcmp(a[1], "-n")) { nl = 0; start = 2; }
        for (i = start; i < n; i++)
            printf("%s%s", a[i], i + 1 < n ? " " : "");
        if (nl) printf("\n");
        last_status = 0; return 1;
    }
    if (!strcmp(a[0], "export")) {
        for (i = 1; i < n; i++) {
            char *eq = strchr(a[i], '=');
            if (eq) { *eq = 0; setenv(a[i], eq + 1, 1); }
        }
        last_status = 0; return 1;
    }
    if (!strcmp(a[0], "unset")) {
        for (i = 1; i < n; i++) unsetenv(a[i]);
        last_status = 0; return 1;
    }
    if (!strcmp(a[0], "env")) {
        for (i = 0; environ[i]; i++) printf("%s\n", environ[i]);
        last_status = 0; return 1;
    }
    if (!strcmp(a[0], "jobs")) {
        reap_bg(0);
        for (i = 0; i < MAXJOB; i++)
            if (jobs[i].used)
                printf("[%d] %s %s\n", i + 1,
                       jobs[i].stopped ? "Stopped" : "Running", jobs[i].cmd);
        last_status = 0; return 1;
    }
    if (!strcmp(a[0], "fg") || !strcmp(a[0], "bg")) {
        int idx = -1, fg = a[0][0] == 'f';
        if (n > 1) {
            const char *s = a[1][0] == '%' ? a[1] + 1 : a[1];
            idx = atoi(s) - 1;
        } else {
            for (i = MAXJOB - 1; i >= 0; i--)
                if (jobs[i].used) { idx = i; break; }
        }
        if (idx < 0 || idx >= MAXJOB || !jobs[idx].used) {
            fprintf(stderr, "uksh: %s: no such job\n", a[0]);
            last_status = 1; return 1;
        }
        printf("%s\n", jobs[idx].cmd);
        kill(-jobs[idx].pgid, SIGCONT);
        jobs[idx].stopped = 0;
        if (fg) {
            pid_t pgid = jobs[idx].pgid;
            char cmd[64];
            snprintf(cmd, sizeof(cmd), "%s", jobs[idx].cmd);
            jobs[idx].used = 0;
            tcsetpgrp(0, pgid);
            wait_fg(pgid, cmd);
        } else last_status = 0;
        return 1;
    }
    if (!strcmp(a[0], "kill")) {
        int sig = SIGTERM, start = 1;
        if (n > 1 && a[1][0] == '-') { sig = sig_by_name(a[1] + 1); start = 2; }
        last_status = 0;
        for (i = start; i < n; i++) {
            pid_t target;
            if (a[i][0] == '%') {
                int idx = atoi(a[i] + 1) - 1;
                if (idx < 0 || idx >= MAXJOB || !jobs[idx].used) {
                    last_status = 1; continue;
                }
                target = -jobs[idx].pgid;
            } else target = atoi(a[i]);
            if (kill(target, sig)) { perror("kill"); last_status = 1; }
        }
        return 1;
    }
    if (!strcmp(a[0], "wait")) {
        if (n > 1 && a[1][0] == '%') {
            int idx = atoi(a[1] + 1) - 1;
            if (idx >= 0 && idx < MAXJOB && jobs[idx].used) {
                int st;
                while (waitpid(jobs[idx].pid, &st, WUNTRACED) > 0) {
                    if (WIFEXITED(st)) { last_status = WEXITSTATUS(st); break; }
                    if (WIFSIGNALED(st)) {
                        last_status = 128 + WTERMSIG(st); break;
                    }
                }
                jobs[idx].used = 0;
            }
        } else {
            int st; pid_t pid;
            while ((pid = waitpid(-1, &st, 0)) > 0) {
                if (WIFEXITED(st)) last_status = WEXITSTATUS(st);
                else if (WIFSIGNALED(st)) last_status = 128 + WTERMSIG(st);
                for (i = 0; i < MAXJOB; i++)
                    if (jobs[i].used && jobs[i].pid == pid) jobs[i].used = 0;
            }
        }
        return 1;
    }
    if (!strcmp(a[0], "mount")) {
        if (n == 1) {
            int fd = open("/proc/mounts", O_RDONLY);
            char buf[512]; ssize_t r;
            if (fd >= 0) {
                while ((r = read(fd, buf, sizeof(buf))) > 0)
                    write(1, buf, (size_t)r);
                close(fd);
            }
            last_status = 0;
        } else if (n >= 4) {
            last_status = mount(a[1], a[2], a[3], 0, NULL) ? 1 : 0;
            if (last_status) perror("mount");
        } else { fprintf(stderr, "usage: mount src tgt fstype\n"); last_status = 1; }
        return 1;
    }
    if (!strcmp(a[0], "umount")) {
        last_status = n > 1 && !umount(a[1]) ? 0 : 1;
        if (last_status) perror("umount");
        return 1;
    }
    if (!strcmp(a[0], "chroot")) {
        if (n > 1 && !chroot(a[1])) { chdir("/"); last_status = 0; }
        else { perror("chroot"); last_status = 1; }
        return 1;
    }
    if (!strcmp(a[0], "pivot_root")) {
        if (n > 2 && !pivot_root(a[1], a[2])) { chdir("/"); last_status = 0; }
        else { perror("pivot_root"); last_status = 1; }
        return 1;
    }
    if (!strcmp(a[0], "exec")) {
        if (subst_depth > 0 && n > 1) {
            /* 替换内 exec 只应替换子 shell: 降为子进程执行捕获,
             * 不替换 shell 本体。 */
            stage_t tmp = *st;
            tmp.argv = a + 1;
            tmp.argc = n - 1;
            run_pipeline(&tmp, 1, 0, "exec");
            return 1;
        }
        if (n > 1) { execvp(a[1], a + 1); perror(a[1]); }
        last_status = 127; return 1;
    }
    if (!strcmp(a[0], "true")) { last_status = 0; return 1; }
    if (!strcmp(a[0], "false")) { last_status = 1; return 1; }
    if (!strcmp(a[0], ":")) { last_status = 0; return 1; }
    return 0;
}

/* 合法赋值词 NAME=value (NAME=[A-Za-z_][A-Za-z0-9_]*) */
static int is_assign(const char *w) {
    int i;
    if (!isalpha((unsigned char)w[0]) && w[0] != '_') return 0;
    for (i = 1; w[i] && w[i] != '='; i++)
        if (!isalpha((unsigned char)w[i]) &&
            !isdigit((unsigned char)w[i]) && w[i] != '_') return 0;
    return w[i] == '=';
}

static __attribute__((noinline)) void run_command(char **tok, int ntok, const char *cmdline) {
    /* stages 每调用堆分配: 命令替换递归 run_command 不覆盖外层 */
    stage_t *stages = malloc(sizeof(stage_t) * MAXSTAGE);
    int nstage = 0, background = 0, i, si, ai;
    int prev_seen = subst_seen, prev_subst_status = subst_last_status;
    subst_seen = 0;
    memset(stages, 0, sizeof(stage_t) * MAXSTAGE);
    for (si = 0; si < MAXSTAGE; si++) {
        stages[si].argv = malloc(sizeof(char *) * MAXTOK);
        memset(stages[si].argv, 0, sizeof(char *) * MAXTOK);
    }
    /* 替换语法预检: 未闭合/算术整命令拒绝, 不半执行不假成功 */
    for (i = 0; i < ntok; i++) {
        int bad = word_subst_bad(tok[i]);
        if (bad) {
            fprintf(stderr, bad == 2
                ? "uksh: arithmetic expansion $(( )) not supported\n"
                : "uksh: unterminated command substitution\n");
            last_status = 2;
            goto done;
        }
    }
    for (i = 0; i < ntok; i++) {
        char *t = tok[i];
        if (!strcmp(t, "&")) { background = 1; continue; }
        if (!strcmp(t, "|")) {
            stages[nstage].argv[stages[nstage].argc] = NULL;
            nstage++;
            if (nstage >= MAXSTAGE) {
                fprintf(stderr, "uksh: pipe too long\n");
                last_status = 2;
                goto done;
            }
            continue;
        }
        if (!strcmp(t, ">") || !strcmp(t, ">>")) {
            if (i + 1 >= ntok) {
                fprintf(stderr, "uksh: syntax error near >\n");
                last_status = 2; goto done;
            }
            free(stages[nstage].out);
            stages[nstage].out = expand(tok[++i]);
            stages[nstage].append = t[1] == '>';
            continue;
        }
        if (!strcmp(t, "2>")) {
            /* 简化: 2>file 与 > 同目标时合并; 独立目标走 err 重定向登记 */
            stages[nstage].err_to_out = 1;
            if (i + 1 < ntok && !strcmp(tok[i + 1], "&1")) i++;
            else if (i + 1 < ntok) {
                free(stages[nstage].out);
                stages[nstage].out = expand(tok[++i]);
            }
            continue;
        }
        if (!strcmp(t, "<")) {
            if (i + 1 >= ntok) {
                fprintf(stderr, "uksh: syntax error near <\n");
                last_status = 2; goto done;
            }
            free(stages[nstage].in);
            stages[nstage].in = expand(tok[++i]);
            continue;
        }
        { char *ex = expand(t);
          if (stages[nstage].argc < MAXTOK - 1)
              stages[nstage].argv[stages[nstage].argc++] = ex;
          else free(ex); }
    }
    stages[nstage].argv[stages[nstage].argc] = NULL;
    nstage++;
    if (!stages[0].argc) goto done;
    /* 空命令词只剩替换结果为空: 状态即替换状态 (bash: $(false)) */
    if (nstage == 1 && stages[0].argc == 1 && !stages[0].argv[0][0] &&
        subst_seen && !stages[0].in && !stages[0].out) {
        last_status = subst_last_status;
        goto done;
    }
    if (nstage == 1 && stages[0].argc >= 1) {
        int nassign = 0;
        while (nassign < stages[0].argc &&
               is_assign(stages[0].argv[nassign])) nassign++;
        if (nassign == stages[0].argc) {
            /* 赋值独占命令: $? = 最后一次命令替换状态, 无替换 0
             * (POSIX; 旧面恒 0 假成功, o=$(false) 后 $? 误报 0)。
             * 后台赋值在子 shell 执行, 本 shell 状态 0。 */
            if (!background) {
                for (i = 0; i < nassign; i++) {
                    char *eq = strchr(stages[0].argv[i], '=');
                    *eq = 0;
                    setenv(stages[0].argv[i], eq + 1, 1);
                }
                last_status = subst_seen ? subst_last_status : 0;
            } else last_status = 0;
            goto done;
        }
        if (nassign > 0 && !background) {
            /* 前缀赋值 VAR=value cmd: 只进该命令环境, 状态归命令;
             * environ 快照恢复, 不外泄到 shell。 */
            char **env_snap;
            int n = 0;
            stage_t cmd = stages[0];
            while (environ && environ[n]) n++;
            env_snap = malloc(sizeof(char *) * (n + 1));
            for (i = 0; i < n; i++) env_snap[i] = environ[i];
            env_snap[n] = NULL;
            for (i = 0; i < nassign; i++) {
                char *eq = strchr(stages[0].argv[i], '=');
                *eq = 0;
                setenv(stages[0].argv[i], eq + 1, 1);
            }
            cmd.argv = stages[0].argv + nassign;
            cmd.argc = stages[0].argc - nassign;
            if (!(!cmd.in && !cmd.out && builtin(&cmd)))
                run_pipeline(&cmd, 1, 0, cmdline);
            environ = env_snap;
            goto done;
        }
    }
    if (!(nstage == 1 && !background && !stages[0].in && !stages[0].out &&
          builtin(&stages[0])))
        run_pipeline(stages, nstage, background, cmdline);
done:
    for (si = 0; si < MAXSTAGE; si++) {
        for (ai = 0; ai < stages[si].argc; ai++)
            free(stages[si].argv[ai]);
        free(stages[si].argv);
        free(stages[si].in);
        free(stages[si].out);
    }
    free(stages);
    subst_seen = prev_seen;
    subst_last_status = prev_subst_status;
}

int main(int argc, char **argv) {
    char *line = malloc(512);
    int interactive = isatty(0);
    (void)argc; (void)argv;
    shell_pgid = getpid();
    setpgid(0, shell_pgid);
    if (interactive) tcsetpgrp(0, shell_pgid);
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGTSTP, SIG_IGN);
    signal(SIGTTIN, SIG_IGN);
    signal(SIGTTOU, SIG_IGN);
    { struct sigaction sa; memset(&sa, 0, sizeof(sa));
      sa.sa_handler = on_sigchld; sa.sa_flags = SA_RESTART;
      sigaction(SIGCHLD, &sa, NULL); }
    if (!getenv("PATH")) setenv("PATH", "/bin:/usr/bin:/sbin:/usr/sbin", 1);
    for (;;) {
        int n = 0;
        reap_bg(1);
        if (interactive) { write(1, "uksh$ ", 6); }
        for (;;) {
            char c; ssize_t r = read(0, &c, 1);
            if (r == 0) { if (n == 0) { if (interactive) write(1, "exit\n", 5); return last_status; } break; }
            if (r < 0) { if (errno == EINTR) continue; return last_status; }
            if (c == '\n') break;
            if (n < 511) line[n++] = c;
        }
        line[n] = 0;
        if (!n) continue;
        { static char *work, *cmdline, *pool;
          static char **tok; static char (*ops)[3];
          int ntok, start, i;
          if (!work) { work = malloc(512); cmdline = malloc(64);
                       pool = malloc(512 + 64);
                       tok = malloc(sizeof(char *) * MAXTOK);
                       ops = malloc(sizeof(char[3]) * 64); }
          snprintf(work, 512, "%s", line);
          snprintf(cmdline, 64, "%s", line);
          ntok = tokenize(work, tok, ops, pool);
          start = 0;
          for (i = 0; i <= ntok; i++) {
              if (i == ntok || !strcmp(tok[i], ";")) {
                  if (i > start) run_command(tok + start, i - start, cmdline);
                  start = i + 1;
              }
          } }
    }
}
