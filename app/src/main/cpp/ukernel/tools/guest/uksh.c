/* uksh — ukernel guest shell: 终端/信号/作业控制核心子集。
 * 管道/重定向/后台/前台进程组 (tcsetpgrp)/jobs/fg/bg/kill/wait,
 * 内建 cd/pwd/echo/export/env/exit/mount/umount/chroot/pivot_root。
 * fork 后子进程立即进 exec 路径 (ukernel fork 为 vfork 形载体,
 * exec 前共享内存, 故子进程不写全局)。 */
#include "uklibc.h"

#define MAXTOK 32
#define MAXSTAGE 4
#define MAXJOB 16
static int last_status;
static pid_t shell_pgid;
static volatile int got_sigchld;
typedef struct { int used; pid_t pid, pgid; int stopped; char cmd[64]; } job_t;
static job_t jobs[MAXJOB];

static void on_sigchld(int s) { (void)s; got_sigchld = 1; }

typedef struct {
    char *argv[MAXTOK]; int argc;
    char *in, *out; int append, err_to_out;
} stage_t;

static __attribute__((noinline)) char *expand(const char *w) {
    /* $?, $VAR, ${VAR} 简单展开 */
    static char buf[256];
    int o = 0;
    while (*w && o < 250) {
        if (*w == '$' && w[1] == '?') {
            o += snprintf(buf + o, sizeof(buf) - o, "%d", last_status);
            w += 2;
        } else if (*w == '$' && (isalpha((unsigned char)w[1]) || w[1] == '_')) {
            char name[64]; int n = 0; const char *v;
            w++;
            while ((isalpha((unsigned char)*w) || isdigit((unsigned char)*w) ||
                    *w == '_') && n < 63) name[n++] = *w++;
            name[n] = 0;
            v = getenv(name);
            if (v) while (*v && o < 250) buf[o++] = *v++;
        } else buf[o++] = *w++;
    }
    buf[o] = 0;
    return buf;
}

/* 分词: 引号/转义, 操作符 ; & | > >> < 2> 单独成词 */
static __attribute__((noinline)) int tokenize(char *line, char **tok) {
    int n = 0;
    char *p = line;
    while (*p && n < MAXTOK - 1) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '#') break;
        if (*p == ';' || *p == '|' || *p == '<') {
            tok[n++] = p; p++;
            if (*p) { /* 终止符单独存放: 用静态表 */ }
            /* 把操作符与后续断开: 借下一字符位 */
            { static char ops[64][3]; static int oi;
              char *o = ops[oi++ & 63];
              o[0] = tok[n - 1][0]; o[1] = 0;
              tok[n - 1] = o; }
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
              if (*p == '\'' || *p == '"') {
                  char q = *p++;
                  while (*p && *p != q) *o++ = *p++;
                  if (*p == q) p++;
              } else if (*p == '\\' && p[1]) {
                  p++; *o++ = *p++;
              } else *o++ = *p++;
          }
          if (*p) p++;
          *o = 0;
          tok[n++] = w; }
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
    if (!strcmp(a[0], "exit")) exit(n > 1 ? atoi(a[1]) : last_status);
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
        if (n > 1) { execvp(a[1], a + 1); perror(a[1]); }
        last_status = 127; return 1;
    }
    if (!strcmp(a[0], "true")) { last_status = 0; return 1; }
    if (!strcmp(a[0], "false")) { last_status = 1; return 1; }
    if (!strcmp(a[0], ":")) { last_status = 0; return 1; }
    return 0;
}

static __attribute__((noinline)) void run_command(char **tok, int ntok, const char *cmdline) {
    static stage_t stages_buf[MAXSTAGE];
    stage_t *stages = stages_buf;
    int nstage = 0, background = 0, i;
    memset(stages, 0, sizeof(stage_t) * MAXSTAGE);
    for (i = 0; i < ntok; i++) {
        char *t = tok[i];
        if (!strcmp(t, "&")) { background = 1; continue; }
        if (!strcmp(t, "|")) {
            stages[nstage].argv[stages[nstage].argc] = NULL;
            nstage++;
            if (nstage >= MAXSTAGE) { fprintf(stderr, "uksh: pipe too long\n"); return; }
            continue;
        }
        if (!strcmp(t, ">") || !strcmp(t, ">>")) {
            stages[nstage].out = tok[++i];
            stages[nstage].append = t[1] == '>';
            continue;
        }
        if (!strcmp(t, "2>")) {
            /* 简化: 2>file 与 > 同目标时合并; 独立目标走 err 重定向登记 */
            stages[nstage].err_to_out = 1;
            if (tok[i + 1] && !strcmp(tok[i + 1], "&1")) i++;
            else if (tok[i + 1]) { stages[nstage].out = tok[++i]; }
            continue;
        }
        if (!strcmp(t, "<")) { stages[nstage].in = tok[++i]; continue; }
        { char *ex = expand(t);
          char *copy = malloc(strlen(ex) + 1);
          strcpy(copy, ex);
          if (stages[nstage].argc < MAXTOK - 1)
              stages[nstage].argv[stages[nstage].argc++] = copy; }
    }
    stages[nstage].argv[stages[nstage].argc] = NULL;
    nstage++;
    if (!stages[0].argc) return;
    /* VAR=value 前置赋值 (无命令时设 shell 环境) */
    if (nstage == 1 && stages[0].argc >= 1 &&
        strchr(stages[0].argv[0], '=') &&
        stages[0].argv[0][0] != '=') {
        int all_assign = 1;
        for (i = 0; i < stages[0].argc; i++)
            if (!strchr(stages[0].argv[i], '=')) all_assign = 0;
        if (all_assign && !background) {
            for (i = 0; i < stages[0].argc; i++) {
                char *eq = strchr(stages[0].argv[i], '=');
                *eq = 0; setenv(stages[0].argv[i], eq + 1, 1);
            }
            last_status = 0;
            return;
        }
    }
    if (!(nstage == 1 && !background && !stages[0].in && !stages[0].out &&
          builtin(&stages[0])))
        run_pipeline(stages, nstage, background, cmdline);
    { int si, ai;
      for (si = 0; si < nstage; si++)
          for (ai = 0; ai < stages[si].argc; ai++)
              free(stages[si].argv[ai]); }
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
        { static char *work, *cmdline;
          static char **tok; int ntok, start, i;
          if (!work) { work = malloc(512); cmdline = malloc(64);
                       tok = malloc(sizeof(char *) * MAXTOK); }
          snprintf(work, 512, "%s", line);
          snprintf(cmdline, 64, "%s", line);
          ntok = tokenize(work, tok);
          start = 0;
          for (i = 0; i <= ntok; i++) {
              if (i == ntok || !strcmp(tok[i], ";")) {
                  if (i > start) run_command(tok + start, i - start, cmdline);
                  start = i + 1;
              }
          } }
    }
}
