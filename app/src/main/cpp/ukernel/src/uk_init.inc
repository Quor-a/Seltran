/* uk_init.inc — init/服务完整面 (第十九阶段, 岡田 2026-12-29)。
 *
 * 模拟 PID1: guest 进程树的根。主进程 (pid1000, 终端 shell) 的
 * getppid=1、/proc/1/* 生成面、孤儿收养 (父退出子进程过继 init,
 * adopted 标记) 与自动回收 (adopted 进程退出不留 zombie, 同真
 * init wait 循环; shell 对非亲子 waitpid 得 ECHILD 同真语义)。
 * PID1 本体不占进程槽: 既有 ppid!=0 判子进程的路径不变, init
 * 是内核侧状态机而非 guest 线程, 如实登记不冒充 guest init 二进制。
 *
 * 服务面: 注册表 + 状态机 (inactive/active/failed) + 日志。
 * systemctl/service/rc-service/rc-update/journalctl 经 execve
 * dispatcher 自答 (batch-035/046 口径: 包管理/init 命令面在模拟
 * 内 dispatcher 分类, 不借宿主 systemd)。unit 文件真读 guest
 * /etc/systemd/system、/lib/systemd/system、/usr/lib/systemd/
 * system 的 *.service (ExecStart/Type/Restart/RemainAfterExit/
 * Description) 与 /etc/init.d/* 脚本。start 真 spawn: 新进程槽
 * (ppid=1, 独立 session/pgid, adopted) + 宿主线程跑 /bin/sh -c
 * ExecStart, stdout/stderr 入 memfs /var/log/<name>.log; stop 发
 * SIGTERM (ExecStop 有则先跑), restart=stop+start, Restart=
 * on-failure/always 退出后自动拉起 (上限 5 次防风暴)。enable/
 * disable 落 memfs /run/uk-init/enabled/<name> 标记 (persist
 * overlay 开启时随上层持久)。phase21: ExecStartPost/
 * ExecStopPost/ExecReload 真执行, Conflicts 启动前停冲突单元,
 * Before 登记排序。phase22: ExecCondition (1..254 跳过非失败,
 * >=255 失败) 与 ExecStartPre 多行顺序真跑, OnFailure= 失败后
 * 拉起 (另起线程等锁), reset-failed/try-restart/
 * reload-or-restart 动词。phase23: OnSuccess= 成功退出后拉起,
 * ExecStartPost/ExecStop/ExecStopPost 多行顺序真跑 (Stop/
 * StopPost 失败也跑完余行), 多行/列表空赋值重置 (同 systemd),
 * FailureAction=/SuccessAction= 只登记明说不执行 (ukernel 内
 * 无宿主 reboot/poweroff, 不假成功)。phase24: ExecReload 多行
 * 顺序真跑 ('-' 逐行忽略, 失败即停), ExecStart 多行仅
 * Type=oneshot 顺序真跑 (逐行 '-' 忽略, 非 '-' 失败停余行),
 * 非 oneshot 多条 ExecStart 按 systemd 拒绝启动 (空赋值重置
 * 可清表覆盖)。phase25: 单行 ExecStart '-' 失败忽略 (判成功,
 * 不触发 on-failure 重启/OnFailure), SuccessExitStatus= 成功
 * 退出码表, Restart=on-success + RestartSec= 重启延迟 (默认
 * 100ms 同 systemd, 延迟中 stop 可取消), KillSignal= 停服信号
 * + TimeoutStopSec= 超时升级 SIGKILL (SendSIGKILL=no 不升级;
 * 未设 TimeoutStopSec 保持旧有界等待不升级, 如实登记),
 * KillSignal/时间/SuccessExitStatus 非法值拒绝启动不假成功。
 * 未知服务确定失败 (systemctl 5/
 * status 4), 不假成功。SELinux 只放行不变。
 */
#define UK_NSVC 32
#define UK_INIT_LOG_LINES 128
typedef struct {
    int used, state; /* 0 inactive 1 active 2 failed */
    int enabled, remain, stopping, restarts, starting;
    /* 多行命令 '-' 逐行判定; 单行 ExecStart '-' 存 start_ignore */
    int onfailure_fired, onsuccess_fired, start_ignore;
    int kill_signal, timeout_stop_ms, send_sigkill, restart_ms;
    char success_exit[128], config_invalid[96];
    uint32_t main_pid, helper_pid;
    int exit_status, helper_exit, helper_done;
    char name[64], desc[128], exec_start[512], exec_stop[512];
    char exec_pre[512], wants[256], requires[256], after[256];
    char exec_post[512], exec_stop_post[512], exec_reload[512];
    char exec_cond[512], on_failure[256], on_success[256];
    char failure_action[32], success_action[32];
    char conflicts[256], before[256];
    char type[16], restart[16], unit_path[160];
} uk_svc;
static uk_svc uk_svcs[UK_NSVC];
static char uk_init_log[UK_INIT_LOG_LINES][192];
static int uk_init_log_head, uk_init_log_len;
static int uk_init_adopted_total, uk_init_reaped_total;

static void uk_init_reset(void) {
    memset(uk_svcs, 0, sizeof(uk_svcs));
    memset(uk_init_log, 0, sizeof(uk_init_log));
    uk_init_log_head = uk_init_log_len = 0;
    uk_init_adopted_total = uk_init_reaped_total = 0;
}
static void uk_init_logf(const char *fmt, ...) {
    char buf[192]; va_list ap; struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    snprintf(uk_init_log[uk_init_log_head], 192, "[%lld.%03lld] init: %s",
             (long long)ts.tv_sec, (long long)(ts.tv_nsec / 1000000), buf);
    uk_init_log_head = (uk_init_log_head + 1) % UK_INIT_LOG_LINES;
    if (uk_init_log_len < UK_INIT_LOG_LINES) uk_init_log_len++;
}

/* 孤儿进程组判定 (POSIX): 组内无成员的父进程在同 session 的
 * 其它进程组。孤儿组读/写控制终端、tcsetpgrp 回 EIO 不发信号,
 * 停止成员在成孤儿时收 SIGHUP+SIGCONT (uk_init_on_proc_exit)。 */
static int uk_pgrp_orphaned(uk_kernel *k, uint32_t pgid) {
    int i;
    for (i = 0; i < UK_NPROC; i++) {
        uk_proc *m = &k->procs[i], *par;
        if (!m->used || m->pgid != pgid || m->state == 3) continue;
        par = uk_proc_find(k, m->ppid);
        if (par && par->state != 3 && par->sid == m->sid &&
            par->pgid != pgid)
            return 0;
    }
    return 1;
}

/* uk_proc_exit 钩子: 会话首领退出 SIGHUP 前台组; 子进程过继
 * init (adopted); 过继时已 zombie 者立即回收; 新成孤儿的停止
 * 进程组 SIGHUP+SIGCONT; adopted 进程退出自动回收不留 zombie。
 * 调用点在 p 置 zombie 后、关 fd 前 (uk_f_slice.inc)。 */
static void uk_init_on_proc_exit(uk_kernel *k, uk_proc *p) {
    int i;
    if (p->sid == p->pid && p->ctty >= 0 && p->ctty < UK_NTTY) {
        uk_tty *t = &k->ttys[p->ctty];
        if (t->session == (int)p->sid) {
            if (t->fg_pgrp > 0 && (uint32_t)t->fg_pgrp != p->pgid) {
                uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, 1);
                uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, 18);
            }
            t->session = -1; t->fg_pgrp = -1;
            for (i = 0; i < UK_NPROC; i++)
                if (k->procs[i].used && k->procs[i].sid == p->sid)
                    k->procs[i].ctty = -1;
            uk_init_logf("session leader %u exited, SIGHUP fg pgrp", p->pid);
        }
    }
    for (i = 0; i < UK_NPROC; i++) {
        uk_proc *c = &k->procs[i];
        if (!c->used || c->ppid != p->pid || c == p) continue;
        c->ppid = 1000; c->adopted = 1; uk_init_adopted_total++;
        uk_init_logf("adopted orphan pid=%u comm=%s", c->pid, c->comm);
        if (c->state == 3) { /* 过继时已 zombie: init 立即回收 */
            c->used = 0; uk_init_reaped_total++;
            uk_init_logf("reaped zombie pid=%u status=%d",
                         c->pid, c->exit_status);
        } else if (c->state == 2 && uk_pgrp_orphaned(k, c->pgid)) {
            uk_sig_send_pgrp(k, c->pgid, 1);  /* SIGHUP */
            uk_sig_send_pgrp(k, c->pgid, 18); /* SIGCONT */
            uk_init_logf("orphaned pgrp %u stopped: SIGHUP+SIGCONT",
                         c->pgid);
        }
    }
    if (p->adopted) { /* init 自动回收, 不留 zombie */
        uk_init_reaped_total++;
        uk_init_logf("reaped pid=%u comm=%s status=%d",
                     p->pid, p->comm, p->exit_status);
        p->used = 0;
    }
}

/* ---- dispatcher 输出: 写当前进程 fd1 真对象 (pipe/tty/memfs) ---- */
static void uk_init_out(uk_kernel *k, const char *s) {
    uk_fd *f; size_t n = strlen(s);
    if (!n) return;
    f = &k->fds[1];
    if (f->used && f->kind == UK_FD_PIPE && f->obj >= 0 &&
        f->obj < UK_NPIPE) {
        uk_pipe *pp = &k->pipes[f->obj];
        uk_ring_put(pp->buf, UK_PIPE_CAP, &pp->head, &pp->len,
                    (const uint8_t *)s, (uint32_t)n);
        uk_service_waiters(k);
    } else if (f->used && f->kind == UK_FD_PTY_SLAVE && f->obj >= 0 &&
               f->obj < UK_NTTY) {
        uk_tty_slave_write(k, &k->ttys[f->obj], (const uint8_t *)s,
                           (uint32_t)n);
    } else if (f->used && f->kind == UK_FD_FILE && f->file < UK_NFILE) {
        uk_file *mf = &k->files[f->file];
        if ((f->flags & 0x400u)) f->off = mf->len;
        if (!uk_file_ensure(mf, f->off + (uint32_t)n)) {
            memcpy(mf->data + f->off, s, n);
            f->off += (uint32_t)n;
            if (f->off > mf->len) mf->len = f->off;
        }
    } else if (f->used && f->kind == UK_FD_DEVNULL) {
        /* /dev/null 吞 */
    } else {
        if (uk_out_sink) uk_out_sink(uk_out_opaque, 1, s, n);
        else { fwrite(s, 1, n, stdout); fflush(stdout); }
    }
}
static void uk_init_outf(uk_kernel *k, const char *fmt, ...) {
    char buf[1024]; va_list ap;
    va_start(ap, fmt); vsnprintf(buf, sizeof(buf), fmt, ap); va_end(ap);
    uk_init_out(k, buf);
}

/* ---- unit 文件真读 (memfs 上层优先, 否则 rootfs 下层) ---- */
static int uk_init_read_guest(uk_kernel *k, const char *guest,
                              char *out, size_t cap) {
    char mpath[192], host[512]; int32_t fi; FILE *fp; size_t n;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0 && k->files[fi].data) {
        n = k->files[fi].len; if (n >= cap) n = cap - 1;
        memcpy(out, k->files[fi].data, n); out[n] = 0;
        return 0;
    }
    if (uk_host_resolve(k, guest, host, sizeof(host), 1) != 0) return -1;
    fp = fopen(host, "rb");
    if (!fp) return -1;
    n = fread(out, 1, cap - 1, fp); fclose(fp); out[n] = 0;
    return 0;
}
static void uk_svc_append_list(char *dst, size_t cap, const char *add) {
    size_t n;
    if (!add[0]) { dst[0] = 0; return; } /* 空赋值重置列表 (systemd) */
    n = strlen(dst);
    if (n && n + 1 < cap) { dst[n] = ' '; dst[n + 1] = 0; }
    snprintf(dst + strlen(dst), cap - strlen(dst), "%s", add);
}
/* 多行命令追加 (换行分隔); 空赋值重置整表 (systemd) */
static void uk_svc_append_cmd(char *dst, size_t cap, const char *add) {
    size_t n;
    if (!add[0]) { dst[0] = 0; return; }
    n = strlen(dst);
    if (n && n + 1 < cap) { dst[n] = '\n'; dst[n + 1] = 0; }
    snprintf(dst + strlen(dst), cap - strlen(dst), "%s", add);
}
static int uk_svc_strip_prefix(char *cmd) {
    int ignore = 0;
    while (cmd[0] == '-' || cmd[0] == '@' || cmd[0] == '+' ||
           cmd[0] == '!') {
        if (cmd[0] == '-') ignore = 1;
        memmove(cmd, cmd + 1, strlen(cmd));
    }
    return ignore;
}
/* 信号名/号解析 (KillSignal=/SuccessExitStatus=): SIG 前缀可省,
 * 返回 1..31, 非法 -1 不猜。 */
static int uk_svc_parse_signal(const char *v) {
    static const struct { const char *n; int s; } tab[] = {
        {"HUP",1},{"INT",2},{"QUIT",3},{"ILL",4},{"TRAP",5},
        {"ABRT",6},{"BUS",7},{"FPE",8},{"KILL",9},{"USR1",10},
        {"SEGV",11},{"USR2",12},{"PIPE",13},{"ALRM",14},
        {"TERM",15},{"STKFLT",16},{"CHLD",17},{"CONT",18},
        {"STOP",19},{"TSTP",20},{"TTIN",21},{"TTOU",22},
        {"URG",23},{"XCPU",24},{"XFSZ",25},{"VTALRM",26},
        {"PROF",27},{"WINCH",28},{"IO",29},{"PWR",30},{"SYS",31},
        {NULL,0} };
    int i; char *end; long n;
    if (!strncmp(v, "SIG", 3)) v += 3;
    for (i = 0; tab[i].n; i++) if (!strcmp(v, tab[i].n)) return tab[i].s;
    n = strtol(v, &end, 10);
    if (end != v && !*end && n >= 1 && n <= 31) return (int)n;
    return -1;
}
/* systemd 时间跨度子集: 纯数字=秒, 后缀 ms/s/min/h,
 * infinity/0 返回 -1 (禁用超时); 非法 -2。 */
static int uk_svc_parse_time_ms(const char *v) {
    char *end; double d; double mult = 1000.0;
    if (!strcmp(v, "infinity")) return -1;
    d = strtod(v, &end);
    if (end == v || d < 0) return -2;
    while (*end == ' ') end++;
    if (!*end || !strcmp(end, "s") || !strcmp(end, "sec"))
        mult = 1000.0;
    else if (!strcmp(end, "ms")) mult = 1.0;
    else if (!strcmp(end, "min")) mult = 60000.0;
    else if (!strcmp(end, "h")) mult = 3600000.0;
    else return -2;
    if (d == 0) return -1;
    if (d * mult > 3600000.0) return 3600000; /* 上限 1h 登记 */
    return (int)(d * mult + 0.5);
}
static void uk_svc_config_bad(uk_svc *s, const char *what,
                              const char *val) {
    if (!s->config_invalid[0])
        snprintf(s->config_invalid, sizeof(s->config_invalid),
                 "%s=%s", what, val);
}
/* 退出成功判定: 0 / 单行 '-' 忽略 / SuccessExitStatus 表
 * (数字码, 或信号名按 shell 口径 128+sig)。 */
static int uk_svc_exit_success(uk_svc *s, int ec) {
    char buf[128], *save = NULL, *tok;
    if (ec == 0 || s->start_ignore) return 1;
    snprintf(buf, sizeof(buf), "%s", s->success_exit);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        char *end; long n = strtol(tok, &end, 10);
        if (end != tok && !*end) { if (n == ec) return 1; continue; }
        n = uk_svc_parse_signal(tok);
        if (n > 0 && 128 + n == ec) return 1;
    }
    return 0;
}
static void uk_svc_parse(uk_svc *s, const char *text) {
    const char *p = text;
    while (*p) {
        char line[320]; size_t ln = 0;
        while (p[ln] && p[ln] != '\n' && ln < sizeof(line) - 1) ln++;
        memcpy(line, p, ln); line[ln] = 0;
        p += ln + (p[ln] == '\n' ? 1 : 0);
        if (!strncmp(line, "ExecStart=", 10))
            uk_svc_append_cmd(s->exec_start, sizeof(s->exec_start),
                              line + 10);
        else if (!strncmp(line, "ExecStop=", 9))
            uk_svc_append_cmd(s->exec_stop, sizeof(s->exec_stop),
                              line + 9);
        else if (!strncmp(line, "ExecStartPost=", 14))
            uk_svc_append_cmd(s->exec_post, sizeof(s->exec_post),
                              line + 14);
        else if (!strncmp(line, "ExecStopPost=", 13))
            uk_svc_append_cmd(s->exec_stop_post,
                              sizeof(s->exec_stop_post), line + 13);
        else if (!strncmp(line, "ExecReload=", 11))
            uk_svc_append_cmd(s->exec_reload, sizeof(s->exec_reload),
                              line + 11);
        else if (!strncmp(line, "Description=", 12))
            snprintf(s->desc, sizeof(s->desc), "%s", line + 12);
        else if (!strncmp(line, "Type=", 5))
            snprintf(s->type, sizeof(s->type), "%s", line + 5);
        else if (!strncmp(line, "Restart=", 8))
            snprintf(s->restart, sizeof(s->restart), "%s", line + 8);
        else if (!strncmp(line, "ExecStartPre=", 13))
            uk_svc_append_cmd(s->exec_pre, sizeof(s->exec_pre),
                              line + 13);
        else if (!strncmp(line, "ExecCondition=", 14))
            uk_svc_append_cmd(s->exec_cond, sizeof(s->exec_cond),
                              line + 14);
        else if (!strncmp(line, "OnFailure=", 10))
            uk_svc_append_list(s->on_failure, sizeof(s->on_failure),
                               line + 10);
        else if (!strncmp(line, "OnSuccess=", 10))
            uk_svc_append_list(s->on_success, sizeof(s->on_success),
                               line + 10);
        else if (!strncmp(line, "FailureAction=", 14))
            snprintf(s->failure_action, sizeof(s->failure_action),
                     "%s", line + 14);
        else if (!strncmp(line, "SuccessAction=", 14))
            snprintf(s->success_action, sizeof(s->success_action),
                     "%s", line + 14);
        else if (!strncmp(line, "Wants=", 6))
            uk_svc_append_list(s->wants, sizeof(s->wants), line + 6);
        else if (!strncmp(line, "Requires=", 9))
            uk_svc_append_list(s->requires, sizeof(s->requires), line + 9);
        else if (!strncmp(line, "After=", 6))
            uk_svc_append_list(s->after, sizeof(s->after), line + 6);
        else if (!strncmp(line, "Conflicts=", 10))
            uk_svc_append_list(s->conflicts, sizeof(s->conflicts),
                               line + 10);
        else if (!strncmp(line, "Before=", 7))
            uk_svc_append_list(s->before, sizeof(s->before), line + 7);
        else if (!strncmp(line, "SuccessExitStatus=", 18)) {
            uk_svc_append_list(s->success_exit,
                               sizeof(s->success_exit), line + 18);
            if (line[18]) { /* 逐 token 校验, 非法拒绝启动 */
                char buf[128], *save = NULL, *tok;
                snprintf(buf, sizeof(buf), "%s", line + 18);
                for (tok = strtok_r(buf, " \t", &save); tok;
                     tok = strtok_r(NULL, " \t", &save)) {
                    char *end; long n = strtol(tok, &end, 10);
                    if (end != tok && !*end && n >= 0 && n <= 255)
                        continue;
                    if (uk_svc_parse_signal(tok) > 0) continue;
                    uk_svc_config_bad(s, "SuccessExitStatus", tok);
                }
            }
        }
        else if (!strncmp(line, "KillSignal=", 11)) {
            int sig = uk_svc_parse_signal(line + 11);
            if (sig > 0) s->kill_signal = sig;
            else uk_svc_config_bad(s, "KillSignal", line + 11);
        }
        else if (!strncmp(line, "TimeoutStopSec=", 15)) {
            int ms = uk_svc_parse_time_ms(line + 15);
            if (ms != -2) s->timeout_stop_ms = ms;
            else uk_svc_config_bad(s, "TimeoutStopSec", line + 15);
        }
        else if (!strncmp(line, "SendSIGKILL=", 12))
            s->send_sigkill = strcmp(line + 12, "no") &&
                              strcmp(line + 12, "false");
        else if (!strncmp(line, "RestartSec=", 11)) {
            int ms = uk_svc_parse_time_ms(line + 11);
            if (ms == -1) s->restart_ms = 0;
            else if (ms > 0) s->restart_ms = ms;
            else uk_svc_config_bad(s, "RestartSec", line + 11);
        }
        else if (!strncmp(line, "RemainAfterExit=", 16))
            s->remain = !strcmp(line + 16, "yes") ||
                        !strcmp(line + 16, "true");
    }
    /* 多行命令 '-' 前缀逐行判定 (uk_svc_run_multi / 服务线程),
     * 解析期不剥首行前缀 (phase22 首行 '-' 误剥口径已修) */
}
static uk_svc *uk_svc_find(uk_kernel *k, const char *name, int create) {
    char base[64]; int i; uk_svc *s = NULL;
    snprintf(base, sizeof(base), "%s", name);
    { char *dot = strstr(base, ".service"); if (dot) *dot = 0; }
    for (i = 0; i < UK_NSVC; i++)
        if (uk_svcs[i].used && !strcmp(uk_svcs[i].name, base))
            return &uk_svcs[i];
    if (!create) return NULL;
    for (i = 0; i < UK_NSVC; i++)
        if (!uk_svcs[i].used) { s = &uk_svcs[i]; break; }
    if (!s) return NULL;
    memset(s, 0, sizeof(*s));
    s->used = 1; snprintf(s->name, sizeof(s->name), "%s", base);
    snprintf(s->type, sizeof(s->type), "simple");
    snprintf(s->restart, sizeof(s->restart), "no");
    s->kill_signal = 15; s->send_sigkill = 1;
    s->timeout_stop_ms = 0; /* 0=未设: 旧有界等待不升级 */
    s->restart_ms = 100; /* systemd 默认 RestartSec=100ms */
    { static const char *dirs[] = { "/etc/systemd/system",
          "/lib/systemd/system", "/usr/lib/systemd/system", NULL };
      char path[192], text[4096]; int d;
      for (d = 0; dirs[d]; d++) {
          snprintf(path, sizeof(path), "%s/%s.service", dirs[d], base);
          if (uk_init_read_guest(k, path, text, sizeof(text)) == 0) {
              snprintf(s->unit_path, sizeof(s->unit_path), "%s", path);
              uk_svc_parse(s, text);
              break;
          }
      }
      if (!s->unit_path[0]) {
          snprintf(path, sizeof(path), "/etc/init.d/%s", base);
          if (uk_init_read_guest(k, path, text, sizeof(text)) == 0) {
              snprintf(s->unit_path, sizeof(s->unit_path), "%s", path);
              snprintf(s->exec_start, sizeof(s->exec_start),
                       "/bin/sh %s start", path);
              snprintf(s->exec_stop, sizeof(s->exec_stop),
                       "/bin/sh %s stop", path);
              snprintf(s->type, sizeof(s->type), "oneshot");
              s->remain = 1;
          }
      } }
    { char path[160], text[64];
      snprintf(path, sizeof(path), "/run/uk-init/enabled/%s", base);
      if (uk_init_read_guest(k, path, text, sizeof(text)) == 0)
          s->enabled = 1; }
    return s;
}
static int uk_svc_known(uk_svc *s) { return s && s->unit_path[0]; }

/* memfs 文件创建/追加 (服务日志/enable 标记) */
static int32_t uk_init_memfs_file(uk_kernel *k, const char *guest,
                                  int trunc) {
    char mpath[192]; int32_t fi; int i;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0) { if (trunc) k->files[fi].len = 0; return fi; }
    for (i = 0; i < UK_NFILE; i++) if (!k->files[i].used) {
        uk_file *mf = &k->files[i];
        memset(mf, 0, sizeof(*mf));
        mf->used = 1; mf->mode = 0100644u; mf->gen = 1;
        snprintf(mf->path, sizeof(mf->path), "%s", mpath);
        mf->data = (uint8_t *)calloc(1, UK_FILESZ);
        mf->cap = mf->data ? UK_FILESZ : 0;
        return i;
    }
    return -1;
}
static void uk_init_memfs_write(uk_kernel *k, const char *guest,
                                const char *text) {
    int32_t fi = uk_init_memfs_file(k, guest, 0);
    uk_file *mf; size_t n = strlen(text);
    if (fi < 0) return;
    mf = &k->files[fi];
    if (!uk_file_ensure(mf, mf->len + (uint32_t)n)) {
        memcpy(mf->data + mf->len, text, n);
        mf->len += (uint32_t)n;
    }
}

/* ---- 服务真 spawn: 宿主线程跑 ExecStart ---- */
static int32_t uk_execve_argv(uk_kernel *k, const char *guest,
                              char **argv, char **envp);
typedef struct { uk_kernel *k; int svc; uint32_t pid; int kind; /*0 main 1 helper*/ char cmd[2048]; } uk_svc_arg;
static void uk_svc_fire_onfailure(uk_kernel *k, uk_svc *s);
static void uk_svc_fire_onsuccess(uk_kernel *k, uk_svc *s);
static int uk_svc_start(uk_kernel *k, uk_svc *s);
static void *uk_svc_thread(void *op) {
    uk_svc_arg *a = (uk_svc_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    uk_cur_kernel = k; uk_tls_pid = a->pid;
    for (;;) {
        char **argv = (char **)xmalloc(sizeof(char *) * 4);
        int32_t rc; int ec;
        argv[0] = xstrdup("/bin/sh"); argv[1] = xstrdup("-c");
        argv[2] = xstrdup(a->cmd); argv[3] = NULL;
        uk_kern_acquire();
        uk_proc_switch(k, a->pid);
        rc = uk_execve_argv(k, "/bin/sh", argv, NULL);
        ec = uk_tls_exec_done ? uk_tls_exec_exit : (rc ? 127 : 0);
        uk_tls_exec_done = 0;
        if (a->kind == 0) s->exit_status = ec;
        uk_init_logf("service %s pid=%u exited status=%d",
                     s->name, a->pid, ec);
        { char line[192], path[160];
          snprintf(line, sizeof(line),
                   "init: %s exited status=%d\n", s->name, ec);
          snprintf(path, sizeof(path), "/var/log/%s.log", s->name);
          uk_init_memfs_write(k, path, line); }
        if (a->kind == 1) { /* ExecStartPre/ExecStop helper */
            s->helper_exit = ec; s->helper_done = 1;
            { uk_proc *pr = uk_proc_find(k, a->pid);
              if (pr && pr->state != 3)
                  uk_proc_exit(k, pr, (ec & 0xff) << 8);
              if (pr) { pr->host_thr_done = 1;
                        if (pr->adopted && pr->state == 3) pr->used = 0; }
              if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
            uk_kern_broadcast(); uk_kern_release(); break;
        }
        { int success = uk_svc_exit_success(s, ec);
          if (ec != 0 && success)
              uk_init_logf("service %s exit %d treated as success "
                           "(%s)", s->name, ec,
                           s->start_ignore ? "ExecStart '-' prefix"
                                           : "SuccessExitStatus");
          if (!s->stopping && s->restarts < 5 &&
              (!strcmp(s->restart, "always") ||
               (!strcmp(s->restart, "on-failure") && !success) ||
               (!strcmp(s->restart, "on-success") && success))) {
              int waited = 0;
              s->restarts++;
              uk_init_logf("service %s restart %d (%s) after %dms",
                           s->name, s->restarts, s->restart,
                           s->restart_ms);
              uk_kern_release();
              /* RestartSec 延迟: 切片等, stop 可取消 */
              while (waited < s->restart_ms && !s->stopping) {
                  struct timespec sl = {0, 10000000L};
                  nanosleep(&sl, NULL); waited += 10;
              }
              uk_kern_acquire();
              /* 清理旧进程槽: 同槽二次 execve 实测损坏 guest
               * 镜像 (phase24), 重启必须换新槽走完整 start
               * (ExecCondition/Pre/Post 随每次启动重跑) */
              { uk_proc *pr = uk_proc_find(k, a->pid);
                if (pr && pr->state != 3)
                    uk_proc_exit(k, pr, (ec & 0xff) << 8);
                if (pr) { pr->host_thr_done = 1;
                          if (pr->adopted && pr->state == 3)
                              pr->used = 0; }
                if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
              if (s->stopping) {
                  s->state = 0; s->main_pid = 0; s->stopping = 0;
                  uk_init_logf("service %s restart cancelled "
                               "by stop", s->name);
              } else {
                  s->state = 0; s->main_pid = 0;
                  uk_tls_pid = 1000;
                  uk_proc_switch(k, 1000);
                  if (uk_svc_start(k, s) != 0)
                      uk_init_logf("service %s restart start "
                                   "failed", s->name);
              }
              uk_kern_broadcast(); uk_kern_release();
              break;
          }
          if (strcmp(s->restart, "no") &&
              strcmp(s->restart, "always") &&
              strcmp(s->restart, "on-failure") &&
              strcmp(s->restart, "on-success") && !s->stopping)
              uk_init_logf("service %s Restart=%s unsupported, "
                           "treated as no", s->name, s->restart);
          { int was_stopping = s->stopping;
            s->state = success ? (s->remain ? 1 : 0) : 2;
            if (was_stopping) s->state = 0;
            s->main_pid = 0; s->stopping = 0;
            if (s->state == 2) uk_svc_fire_onfailure(k, s);
            /* OnSuccess: 主进程成功退出 (含 '-' 忽略/
             * SuccessExitStatus/oneshot RemainAfterExit) 且非
             * stop 主动停; Restart 重试中不触发 (上面已回环) */
            else if (success && !was_stopping)
                uk_svc_fire_onsuccess(k, s); } }
        { uk_proc *pr = uk_proc_find(k, a->pid);
          if (pr && pr->state != 3)
              uk_proc_exit(k, pr, (ec & 0xff) << 8);
          if (pr) { pr->host_thr_done = 1;
                    if (pr->adopted && pr->state == 3) pr->used = 0; }
          if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
        uk_kern_broadcast();
        uk_kern_release();
        break;
    }
    free(a);
    return NULL;
}
static int uk_svc_spawn(uk_kernel *k, uk_svc *s, const char *cmd,
                        int kind) {
    uk_proc *ch = NULL, *main_p = &k->procs[0];
    uk_svc_arg *a; pthread_t thr; int i; int32_t logfi;
    char logpath[160];
    if (!cmd[0]) return -1;
    for (i = 0; i < UK_NPROC; i++)
        if (!k->procs[i].used) { ch = &k->procs[i]; break; }
    if (!ch) return -1;
    snprintf(logpath, sizeof(logpath), "/var/log/%s.log", s->name);
    logfi = uk_init_memfs_file(k, logpath, 0);
    { uk_proc saved = *main_p; *ch = saved; }
    ch->used = 1; ch->state = 1; ch->pid = k->next_tid++;
    ch->ppid = 1; ch->pgid = ch->pid; ch->sid = ch->pid; ch->ctty = -1;
    ch->adopted = 1; ch->pending = 0; ch->frame_depth = 0;
    memset(ch->frames, 0, sizeof(ch->frames));
    memset(ch->handler, 0, sizeof(ch->handler));
    ch->stop_reported = 0; ch->cont_reported = 1; ch->execed = 0;
    ch->host_thr_valid = 1; ch->host_thr_done = 0;
    ch->clear_tid_addr = 0;
    /* 独立 mm 快照 (同 fork 子进程载体): exec core 换新 mem 与
     * mm_switch 保存/载入对称, 不与 shell 共享 maps/pg/mem */
    { uint8_t *cmem = (uint8_t *)mmap(NULL, UK_MEM_MAX + UK_PG,
          PROT_READ | PROT_WRITE | PROT_EXEC,
          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (cmem == MAP_FAILED) { ch->used = 0; return -1; }
      /* 依赖/helper 等待后调用方 mem 受限页 host prot 已恢复
       * (PROT_NONE), sparse copy 直读 segfault (实测): 拷贝前
       * lift 受限段, 拷贝后 apply 恢复。 */
      uk_mem_lift(k);
      uk_mm_sparse_copy(cmem, k->mem);
      uk_mem_apply_prot(k);
      ch->mem = cmem; ch->mm_mem = cmem; }
    ch->mm_maps = (uk_mmap_region *)xmalloc(sizeof(k->maps));
    memcpy(ch->mm_maps, k->maps, sizeof(k->maps));
    ch->mm_pg = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
    ch->mm_pgprot = (uint8_t *)calloc(1, UK_MEM_MAX / UK_PG);
    if (ch->mm_pg) memcpy(ch->mm_pg, k->pg_state, UK_NPG);
    if (ch->mm_pgprot) memcpy(ch->mm_pgprot, k->pg_prot, UK_NPG);
    ch->mm_heap = k->heap_base; ch->mm_brk = k->brk_cur;
    ch->mm_used = k->memused; ch->mm_dirty = 1;
    ch->mm_lifted = 0; ch->mm_applied = 0;
    { int gi; for (gi = 0; gi < 64; gi++)
        if (!k->gthr[gi].used || !k->gthr[gi].alive) {
            k->gthr[gi].used = 1; k->gthr[gi].alive = 1;
            k->gthr[gi].tid = ch->pid; k->gthr[gi].pid = ch->pid;
            k->gthr[gi].clear_addr = 0;
            k->gthr[gi].robust_head = 0; k->gthr[gi].robust_off = 0;
            break;
        } }
    snprintf(ch->comm, sizeof(ch->comm), "%.15s", s->name);
    snprintf(ch->cwd, sizeof(ch->cwd), "/");
    for (i = 0; i < UK_NFD; i++) memset(&ch->fds[i], 0, sizeof(uk_fd));
    ch->fds[0].used = 1; ch->fds[0].kind = UK_FD_DEVNULL;
    ch->fds[0].ofd = -1; ch->fds[0].flags = 0;
    for (i = 1; i <= 2; i++) {
        ch->fds[i].used = 1; ch->fds[i].ofd = -1;
        ch->fds[i].flags = 1u | 0x400u; /* O_WRONLY|O_APPEND */
        if (logfi >= 0) { ch->fds[i].kind = UK_FD_FILE;
                          ch->fds[i].file = (uint32_t)logfi; }
        else ch->fds[i].kind = UK_FD_DEVNULL;
    }
    if (kind == 0) {
        s->state = 1; s->main_pid = ch->pid; s->stopping = 0;
        s->exit_status = 0;
    } else {
        s->helper_pid = ch->pid; s->helper_done = 0; s->helper_exit = 0;
    }
    uk_init_logf("service %s %s pid=%u exec=%s", s->name,
                 kind ? "helper" : "started", ch->pid, cmd);
    { char line[320];
      snprintf(line, sizeof(line), "init: %s %s pid=%u\n",
               kind ? "helper" : "started", s->name, ch->pid);
      uk_init_memfs_write(k, logpath, line); }
    a = (uk_svc_arg *)xmalloc(sizeof(*a));
    a->k = k; a->svc = (int)(s - uk_svcs); a->pid = ch->pid;
    a->kind = kind; snprintf(a->cmd, sizeof(a->cmd), "%s", cmd);
    if (pthread_create(&thr, NULL, uk_svc_thread, a) != 0) {
        free(a);
        if (kind == 0) { s->state = 2; s->main_pid = 0; }
        else s->helper_done = 1, s->helper_exit = 127;
        ch->used = 0;
        return -1;
    }
    ch->host_thr = thr;
    pthread_detach(thr);
    return 0;
}

/* helper 有界等待: 调用方持 kern 锁 (dispatcher 口径), 释放让
 * helper 线程跑, 超时不假成功返回 -1。 */
static void uk_svc_yield_ms(uk_kernel *k) {
    /* dispatcher 在 syscall 嵌套内持多层递归锁: 全释放 helper
     * 线程才能进内核, 醒后重获并切回本进程 mm/fd 上下文。 */
    int depth = uk_kern_drop_all();
    struct timespec sl = {0, 10000000L};
    nanosleep(&sl, NULL);
    if (depth > 0) uk_kern_resume_all(k, depth, uk_tls_pid);
    else { uk_kern_acquire(); uk_mm_switch(k, uk_tls_pid);
           uk_proc_switch(k, uk_tls_pid); uk_kern_release(); }
}
static int uk_svc_wait_helper(uk_kernel *k, uk_svc *s) {
    int w;
    for (w = 0; w < 1000 && !s->helper_done; w++) uk_svc_yield_ms(k);
    return s->helper_done ? s->helper_exit : -1;
}
static int uk_svc_start(uk_kernel *k, uk_svc *s);
static int uk_svc_stop2(uk_kernel *k, uk_svc *s, int run_execstop);
/* helper 真跑并有界等待, 返回退出码 (-1 spawn/超时). */
static int uk_svc_run_helper(uk_kernel *k, uk_svc *s, const char *cmd,
                             const char *what) {
    int rc;
    if (uk_svc_spawn(k, s, cmd, 1) != 0) {
        uk_init_logf("service %s %s spawn failed", s->name, what);
        return -1;
    }
    rc = uk_svc_wait_helper(k, s);
    uk_init_logf("service %s %s rc=%d", s->name, what, rc);
    return rc;
}
/* 多命令 helper 顺序真跑 (ExecStartPre/Post/Stop/StopPost/
 * ExecCondition 多行). mode: 0 失败即停 (Pre/Post); 1 条件
 * (退出 1..254 跳过非失败, >=255 失败, 同 systemd); 2 跑完
 * 余行 (Stop/StopPost: 单行失败不吞后续清理命令).
 * 返回 0 全过; 1 条件跳过; -1 有非 '-' 前缀失败. */
static int uk_svc_run_multi(uk_kernel *k, uk_svc *s, const char *list,
                            const char *what, int mode) {
    char buf[512], *save = NULL, *line; int failed = 0;
    snprintf(buf, sizeof(buf), "%s", list);
    for (line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        char cmd[512]; int ignore, rc;
        snprintf(cmd, sizeof(cmd), "%s", line);
        ignore = uk_svc_strip_prefix(cmd);
        if (!cmd[0]) continue;
        rc = uk_svc_run_helper(k, s, cmd, what);
        if (rc == 0) continue;
        if (mode == 1) {
            if (rc >= 1 && rc <= 254) {
                uk_init_logf("service %s ExecCondition rc=%d: skipped",
                             s->name, rc);
                return 1;
            }
            return -1;
        }
        if (ignore) {
            uk_init_logf("service %s %s failure ignored", s->name, what);
            continue;
        }
        failed = 1;
        if (mode == 0) return -1;
    }
    return failed ? -1 : 0;
}
/* OnFailure 执行面 (phase22): 单元进入 failed 后拉起 OnFailure=
 * 单元. 触发点持 kern 锁 (dispatcher/服务线程), 故另起宿主线程
 * 等锁后 start, 不在退出线程内嵌套 start (mm 切换竞态面).
 * 每失败回合只触发一次 (onfailure_fired, start 时清). */
typedef struct { uk_kernel *k; char list[256]; char name[64];
                 char label[16]; } uk_onfail_arg;
static void *uk_svc_onexit_thread(void *op) {
    uk_onfail_arg *a = (uk_onfail_arg *)op;
    char buf[256], *save = NULL, *tok;
    uk_cur_kernel = a->k; uk_tls_pid = 1000;
    uk_kern_acquire();
    uk_proc_switch(a->k, 1000);
    snprintf(buf, sizeof(buf), "%s", a->list);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        uk_svc *d = uk_svc_find(a->k, tok, 1);
        if (!uk_svc_known(d)) {
            uk_init_logf("service %s %s %s not found",
                         a->name, a->label, tok);
            continue;
        }
        uk_init_logf("service %s: %s starting %s",
                     a->name, a->label, d->name);
        if (uk_svc_start(a->k, d) != 0)
            uk_init_logf("service %s %s %s start failed",
                         a->name, a->label, d->name);
    }
    uk_kern_broadcast(); uk_kern_release();
    free(a);
    return NULL;
}
/* FailureAction=/SuccessAction= 只登记不执行: ukernel 是用户态
 * 执行环境, 无宿主 reboot/poweroff/kexec 权限面, 明说不假成功.
 * 未知值同样登记为 invalid 不执行. */
static void uk_svc_log_action(uk_svc *s, const char *what,
                              const char *action) {
    static const char *known[] = { "none", "reboot", "reboot-force",
        "reboot-immediate", "poweroff", "poweroff-force",
        "poweroff-immediate", "exit", "exit-force", "kexec",
        "kexec-force", "halt", "halt-force", "halt-immediate", NULL };
    int i;
    if (!action[0] || !strcmp(action, "none")) return;
    for (i = 0; known[i]; i++) if (!strcmp(action, known[i])) break;
    uk_init_logf("service %s %s=%s %s: registered only, not executed "
                 "(no host power action in ukernel)", s->name, what,
                 action, known[i] ? "known" : "invalid");
}
static void uk_svc_fire_onexit(uk_kernel *k, uk_svc *s,
                               const char *list, const char *label,
                               int *fired) {
    uk_onfail_arg *a; pthread_t thr;
    if (!list[0] || *fired) return;
    *fired = 1;
    a = (uk_onfail_arg *)xmalloc(sizeof(*a));
    a->k = k;
    snprintf(a->list, sizeof(a->list), "%s", list);
    snprintf(a->name, sizeof(a->name), "%s", s->name);
    snprintf(a->label, sizeof(a->label), "%s", label);
    if (pthread_create(&thr, NULL, uk_svc_onexit_thread, a) != 0) {
        uk_init_logf("service %s %s spawn failed", s->name, label);
        free(a);
        return;
    }
    pthread_detach(thr);
}
static void uk_svc_fire_onfailure(uk_kernel *k, uk_svc *s) {
    uk_svc_log_action(s, "FailureAction", s->failure_action);
    uk_svc_fire_onexit(k, s, s->on_failure, "OnFailure",
                       &s->onfailure_fired);
}
static void uk_svc_fire_onsuccess(uk_kernel *k, uk_svc *s) {
    uk_svc_log_action(s, "SuccessAction", s->success_action);
    uk_svc_fire_onexit(k, s, s->on_success, "OnSuccess",
                       &s->onsuccess_fired);
}
/* 有界等主进程退出 (main_pid 清零), 超时返回 -1 不假成功. */
static int uk_svc_wait_main_ms(uk_kernel *k, uk_svc *s, int ms) {
    int w, n = ms / 10;
    if (n < 1) n = 1;
    for (w = 0; w < n && s->main_pid; w++) uk_svc_yield_ms(k);
    return s->main_pid ? -1 : 0;
}
static int uk_svc_wait_main_exit(uk_kernel *k, uk_svc *s) {
    return uk_svc_wait_main_ms(k, s, 10000);
}
static int uk_svc_list_has(const char *list, const char *name) {
    char buf[256], *save = NULL, *tok; size_t nl = strlen(name);
    snprintf(buf, sizeof(buf), "%s", list);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        size_t tl = strlen(tok);
        if (tl > 8 && !strcmp(tok + tl - 8, ".service")) tl -= 8;
        if (tl == nl && !strncmp(tok, name, nl)) return 1;
    }
    return 0;
}
/* Conflicts 执行面: 启动前停掉冲突的 active 单元 (双向: 本单元
 * 声明或对方声明均生效, 同 systemd 事务语义), 含其 ExecStop/
 * ExecStopPost; 未知冲突名只登记不冒充. */
static void uk_svc_stop_conflicts(uk_kernel *k, uk_svc *s) {
    int i;
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *o = &uk_svcs[i];
        if (!o->used || o == s || o->state != 1) continue;
        if (!uk_svc_list_has(s->conflicts, o->name) &&
            !uk_svc_list_has(o->conflicts, s->name)) continue;
        uk_init_logf("service %s conflicts %s: stopping %s",
                     s->name, o->name, o->name);
        uk_svc_stop2(k, o, 1);
    }
}
static int uk_svc_start_deps(uk_kernel *k, uk_svc *s, const char *list,
                             int required) {
    char buf[256], *save = NULL, *tok;
    snprintf(buf, sizeof(buf), "%s", list);
    for (tok = strtok_r(buf, " \t", &save); tok;
         tok = strtok_r(NULL, " \t", &save)) {
        uk_svc *d;
        if (!strcmp(tok, "multi-user.target") ||
            !strcmp(tok, "network.target") ||
            !strcmp(tok, "basic.target") ||
            !strcmp(tok, "sysinit.target") ||
            !strcmp(tok, "local-fs.target") ||
            !strcmp(tok, "remote-fs.target"))
            continue; /* target 节点无进程, 登记不冒充服务 */
        d = uk_svc_find(k, tok, 1);
        if (!uk_svc_known(d)) {
            uk_init_logf("service %s dep %s not found (%s)", s->name,
                         tok, required ? "Requires" : "Wants");
            if (required) return -1;
            continue;
        }
        if (uk_svc_start(k, d) != 0) {
            uk_init_logf("service %s dep %s failed (%s)", s->name,
                         d->name, required ? "Requires" : "Wants");
            if (required) return -1;
            continue;
        }
        if (!strcmp(d->type, "oneshot") && d->main_pid) {
            int w;
            for (w = 0; w < 1000 && d->main_pid; w++)
                uk_svc_yield_ms(k);
            if (d->exit_status != 0 && required) return -1;
        }
    }
    return 0;
}
static int uk_svc_start(uk_kernel *k, uk_svc *s) {
    int rc;
    if (s->state == 1 && s->main_pid) return 0;
    if (s->starting) {
        uk_init_logf("service %s dependency cycle", s->name);
        return -1;
    }
    if (!s->exec_start[0]) return -1;
    if (s->config_invalid[0]) {
        s->state = 2;
        uk_init_logf("service %s invalid config %s: refusing",
                     s->name, s->config_invalid);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    if (strchr(s->exec_start, '\n') && strcmp(s->type, "oneshot")) {
        /* systemd: 多条 ExecStart 仅 Type=oneshot 允许, 余者
         * 拒绝启动; ExecStart= 空赋值清表后可覆盖 */
        s->state = 2;
        uk_init_logf("service %s has more than one ExecStart= "
                     "setting, only allowed for Type=oneshot: "
                     "refusing", s->name);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    s->starting = 1; s->onfailure_fired = 0; s->onsuccess_fired = 0;
    uk_svc_stop_conflicts(k, s);
    if (uk_svc_start_deps(k, s, s->requires, 1) != 0 ||
        uk_svc_start_deps(k, s, s->wants, 0) != 0) {
        s->starting = 0; s->state = 2;
        uk_init_logf("service %s start aborted: dependency", s->name);
        uk_svc_fire_onfailure(k, s);
        return -1;
    }
    if (s->exec_cond[0]) {
        rc = uk_svc_run_multi(k, s, s->exec_cond, "ExecCondition", 1);
        if (rc == 1) { /* 条件不满足: 跳过, 非失败 (systemd) */
            s->starting = 0; s->state = 0;
            uk_init_logf("service %s skipped: ExecCondition", s->name);
            return 0;
        }
        if (rc != 0) {
            s->starting = 0; s->state = 2;
            uk_init_logf("service %s ExecCondition failed", s->name);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
    }
    if (s->exec_pre[0]) {
        if (uk_svc_run_multi(k, s, s->exec_pre, "ExecStartPre", 0)
                != 0) {
            s->starting = 0; s->state = 2;
            uk_init_logf("service %s ExecStartPre failed rc=%d",
                         s->name, s->helper_exit);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
        uk_init_logf("service %s ExecStartPre ok", s->name);
    }
    { char start_cmd[2048];
      if (strchr(s->exec_start, '\n')) {
          /* oneshot 多行 ExecStart 顺序真跑: 拼单个 sh 脚本
           * (同进程槽二次 execve 实测损坏 guest 镜像, 不用);
           * 逐行子 shell, '-' 忽略, 非 '-' 失败 exit 停余行 */
          char list[512], *save = NULL, *line; size_t off = 0;
          int overflow = 0;
          start_cmd[0] = 0;
          snprintf(list, sizeof(list), "%s", s->exec_start);
          for (line = strtok_r(list, "\n", &save); line;
               line = strtok_r(NULL, "\n", &save)) {
              char cmd[512]; int ignore, n;
              snprintf(cmd, sizeof(cmd), "%s", line);
              ignore = uk_svc_strip_prefix(cmd);
              if (!cmd[0]) continue;
              n = snprintf(start_cmd + off, sizeof(start_cmd) - off,
                           ignore ? "(%s) || true; "
                                  : "(%s); rc=$?; "
                                    "if [ $rc -ne 0 ]; then "
                                    "exit $rc; fi; ", cmd);
              if (n < 0 || off + (size_t)n >= sizeof(start_cmd)) {
                  overflow = 1; break;
              }
              off += (size_t)n;
          }
          if (overflow) {
              s->starting = 0; s->state = 2;
              uk_init_logf("service %s ExecStart list too long",
                           s->name);
              uk_svc_fire_onfailure(k, s);
              return -1;
          }
      } else {
          snprintf(start_cmd, sizeof(start_cmd), "%s", s->exec_start);
          /* 单行 '-' 前缀: 失败忽略判成功 (phase25) */
          s->start_ignore = uk_svc_strip_prefix(start_cmd);
      }
      if (strchr(s->exec_start, '\n')) s->start_ignore = 0;
      rc = uk_svc_spawn(k, s, start_cmd, 0);
    }
    if (rc == 0 && s->exec_post[0]) {
        int prc = uk_svc_run_multi(k, s, s->exec_post,
                                   "ExecStartPost", 0);
        if (prc != 0) {
            uk_proc *pr = s->main_pid ? uk_proc_find(k, s->main_pid)
                                       : NULL;
            s->stopping = 1;
            if (pr && pr->state != 3) uk_sig_send(k, pr, s->kill_signal);
            uk_svc_wait_main_exit(k, s);
            s->state = 2; s->stopping = 0; s->starting = 0;
            uk_init_logf("service %s start failed: ExecStartPost",
                         s->name);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
    }
    s->starting = 0;
    return rc;
}
static int uk_svc_stop2(uk_kernel *k, uk_svc *s, int run_execstop) {
    uk_proc *pr;
    if (s->state != 1) { s->state = 0; return 0; }
    s->stopping = 1;
    uk_init_logf("service %s stopping pid=%u", s->name, s->main_pid);
    if (run_execstop && s->exec_stop[0]) {
        /* 多行 ExecStop 跑完余行 (mode=2), 失败不阻断 SIGTERM */
        if (uk_svc_run_multi(k, s, s->exec_stop, "ExecStop", 2) != 0)
            uk_init_logf("service %s ExecStop had failures", s->name);
    }
    pr = s->main_pid ? uk_proc_find(k, s->main_pid) : NULL;
    if (pr && pr->state != 3) {
        uk_sig_send(k, pr, s->kill_signal); /* KillSignal= 默认 TERM */
        uk_init_logf("service %s sent signal %d", s->name,
                     s->kill_signal);
    } else if (!s->main_pid) {
        s->state = 0; s->stopping = 0;
    }
    /* RestartSec 延迟中 main_pid 仍在但进程已退: 线程回环顶
     * 见 stopping 取消重启并清 main_pid, 下面等待覆盖 */
    if (run_execstop) {
        /* TimeoutStopSec 显式设置: 超时升级 SIGKILL
         * (SendSIGKILL=no 不升级); 未设/infinity 保持旧
         * 10s 有界等待不升级, 如实登记 */
        if (s->timeout_stop_ms > 0) {
            if (uk_svc_wait_main_ms(k, s, s->timeout_stop_ms) != 0) {
                if (s->send_sigkill && s->kill_signal != 9) {
                    pr = s->main_pid ? uk_proc_find(k, s->main_pid)
                                     : NULL;
                    uk_init_logf("service %s stop timeout %dms: "
                                 "sending SIGKILL", s->name,
                                 s->timeout_stop_ms);
                    if (pr && pr->state != 3) uk_sig_send(k, pr, 9);
                    if (uk_svc_wait_main_ms(k, s, 5000) != 0)
                        uk_init_logf("service %s SIGKILL wait "
                                     "timeout pid=%u",
                                     s->name, s->main_pid);
                } else {
                    uk_init_logf("service %s stop timeout %dms: "
                                 "SendSIGKILL=no, still running",
                                 s->name, s->timeout_stop_ms);
                }
            }
        } else if (uk_svc_wait_main_exit(k, s) != 0)
            uk_init_logf("service %s stop wait timeout pid=%u",
                         s->name, s->main_pid);
        /* ExecStopPost 在主进程退出后真跑 */
        if (s->exec_stop_post[0]) {
            if (uk_svc_run_multi(k, s, s->exec_stop_post,
                                 "ExecStopPost", 2) != 0)
                uk_init_logf("service %s ExecStopPost had failures",
                             s->name);
        }
    }
    return 0;
}
/* ExecReload 执行面: active 且有 ExecReload 才多行顺序真跑;
 * 无 ExecReload / 未 active 确定失败不假成功 (try=1 时未
 * active 为 no-op 成功, 同 systemctl try-reload). */
static int uk_svc_reload(uk_kernel *k, uk_svc *s, int try_only) {
    int rc;
    if (s->state != 1) {
        if (try_only) return 0;
        uk_init_logf("service %s reload: not active", s->name);
        return -1;
    }
    if (!s->exec_reload[0]) {
        uk_init_logf("service %s reload: no ExecReload", s->name);
        return -1;
    }
    rc = uk_svc_run_multi(k, s, s->exec_reload, "ExecReload", 0);
    return rc == 0 ? 0 : -1;
}
static int uk_svc_stop(uk_kernel *k, uk_svc *s) {
    return uk_svc_stop2(k, s, 0);
}
static const char *uk_svc_state_str(uk_svc *s) {
    return s->state == 1 ? "active" : s->state == 2 ? "failed"
                                                     : "inactive";
}
static void uk_svc_status_out(uk_kernel *k, uk_svc *s) {
    uk_init_outf(k, "%s.service - %s\n", s->name,
                 s->desc[0] ? s->desc : s->name);
    uk_init_outf(k, "   Loaded: loaded (%s; %s)\n", s->unit_path,
                 s->enabled ? "enabled" : "disabled");
    uk_init_outf(k, "   Active: %s%s\n", uk_svc_state_str(s),
                 s->state == 1 ? " (running)" : "");
    if (s->main_pid)
        uk_init_outf(k, " Main PID: %u (%s)\n", s->main_pid, s->name);
    uk_init_outf(k, "   ExecStart: %s\n", s->exec_start);
    if (s->exec_pre[0])
        uk_init_outf(k, "   ExecStartPre: %s\n", s->exec_pre);
    if (s->exec_stop[0])
        uk_init_outf(k, "   ExecStop: %s\n", s->exec_stop);
    if (s->exec_post[0])
        uk_init_outf(k, "   ExecStartPost: %s\n", s->exec_post);
    if (s->exec_stop_post[0])
        uk_init_outf(k, "   ExecStopPost: %s\n", s->exec_stop_post);
    if (s->exec_reload[0])
        uk_init_outf(k, "   ExecReload: %s\n", s->exec_reload);
    if (s->exec_cond[0])
        uk_init_outf(k, "   ExecCondition: %s\n", s->exec_cond);
    if (s->on_failure[0])
        uk_init_outf(k, "   OnFailure: %s\n", s->on_failure);
    if (s->on_success[0])
        uk_init_outf(k, "   OnSuccess: %s\n", s->on_success);
    if (s->failure_action[0])
        uk_init_outf(k, "   FailureAction: %s (registered only)\n",
                     s->failure_action);
    if (s->success_action[0])
        uk_init_outf(k, "   SuccessAction: %s (registered only)\n",
                     s->success_action);
    if (s->conflicts[0])
        uk_init_outf(k, "   Conflicts: %s\n", s->conflicts);
    if (s->before[0])
        uk_init_outf(k, "   Before: %s\n", s->before);
    if (s->wants[0]) uk_init_outf(k, "   Wants: %s\n", s->wants);
    if (s->requires[0])
        uk_init_outf(k, "   Requires: %s\n", s->requires);
    if (s->after[0]) uk_init_outf(k, "   After: %s\n", s->after);
    uk_init_outf(k, "   Restart: %s RestartSec=%dms "
                    "KillSignal=%d TimeoutStopSec=%dms "
                    "SendSIGKILL=%s\n", s->restart, s->restart_ms,
                 s->kill_signal, s->timeout_stop_ms,
                 s->send_sigkill ? "yes" : "no");
    if (s->success_exit[0])
        uk_init_outf(k, "   SuccessExitStatus: %s\n",
                     s->success_exit);
    if (s->config_invalid[0])
        uk_init_outf(k, "   InvalidConfig: %s\n", s->config_invalid);
    if (s->state == 2)
        uk_init_outf(k, "   Result: exit-code status=%d\n",
                     s->exit_status);
}

/* ---- dispatcher: systemctl/service/rc-service/journalctl ---- */
static int uk_init_cmd(uk_kernel *k, char **argv, int *rc_out) {
    const char *bn = strrchr(argv[0], '/');
    const char *cmd; int i;
    bn = bn ? bn + 1 : argv[0];
    *rc_out = 0;
    if (!strcmp(bn, "journalctl")) {
        const char *unit = NULL; int nlines = 0;
        for (i = 1; argv[i]; i++) {
            if (!strcmp(argv[i], "-u") && argv[i + 1]) unit = argv[++i];
            else if (!strncmp(argv[i], "--unit=", 7)) unit = argv[i] + 7;
            else if (!strcmp(argv[i], "-n") && argv[i + 1])
                nlines = atoi(argv[++i]);
        }
        if (unit) {
            uk_svc *s = uk_svc_find(k, unit, 1);
            char path[160], text[8192];
            if (!uk_svc_known(s)) {
                uk_init_outf(k, "No journal files were found for %s.\n",
                             unit);
                *rc_out = 1; return 1;
            }
            snprintf(path, sizeof(path), "/var/log/%s.log", s->name);
            if (uk_init_read_guest(k, path, text, sizeof(text)) == 0)
                uk_init_out(k, text);
            else uk_init_out(k, "-- No entries --\n");
            return 1;
        }
        { int start = uk_init_log_len > UK_INIT_LOG_LINES
                      ? 0 : 0, cnt = uk_init_log_len, j;
          if (nlines > 0 && cnt > nlines) { start = cnt - nlines;
                                            cnt = nlines; }
          for (j = 0; j < cnt; j++) {
              int idx = (uk_init_log_head - uk_init_log_len + start + j
                         + UK_INIT_LOG_LINES * 2) % UK_INIT_LOG_LINES;
              uk_init_outf(k, "%s\n", uk_init_log[idx]);
          }
          if (!cnt) uk_init_out(k, "-- No entries --\n"); }
        return 1;
    }
    if (strcmp(bn, "systemctl") && strcmp(bn, "service") &&
        strcmp(bn, "rc-service") && strcmp(bn, "rc-update"))
        return 0;
    /* 参数归一: systemctl <verb> [unit] / service <unit> <verb> /
     * rc-service <unit> <verb> / rc-update add|del|show [unit] */
    { const char *verb = NULL, *unit = NULL;
      if (!strcmp(bn, "systemctl")) {
          for (i = 1; argv[i]; i++) {
              if (argv[i][0] == '-') {
                  if (!strcmp(argv[i], "--version")) {
                      uk_init_out(k, "systemd 255 (ukernel-init)\n");
                      return 1;
                  }
                  continue;
              }
              if (!verb) verb = argv[i];
              else if (!unit) unit = argv[i];
          }
          if (!verb) verb = "list-units";
      } else if (!strcmp(bn, "rc-update")) {
          verb = argv[1]; unit = argv[2];
          if (verb && !strcmp(verb, "add")) verb = "enable";
          else if (verb && !strcmp(verb, "del")) verb = "disable";
          else if (!verb || !strcmp(verb, "show")) verb = "list-unit-files";
      } else {
          unit = argv[1]; verb = argv[2];
          if (unit && !strcmp(unit, "--status-all")) {
              verb = "list-units"; unit = NULL;
          }
          if (!verb) verb = "status";
      }
      if (!strcmp(verb, "daemon-reload")) {
          uk_init_logf("daemon-reload: unit files rescanned");
          return 1;
      }
      if (!strcmp(verb, "list-units") ||
          !strcmp(verb, "list-unit-files")) {
          int any = 0;
          for (i = 0; i < UK_NSVC; i++) if (uk_svcs[i].used &&
                                            uk_svc_known(&uk_svcs[i])) {
              uk_init_outf(k, "%s.service %s %s %s\n", uk_svcs[i].name,
                           uk_svc_state_str(&uk_svcs[i]),
                           uk_svcs[i].enabled ? "enabled" : "disabled",
                           uk_svcs[i].desc);
              any = 1;
          }
          if (!any) uk_init_out(k, "0 loaded units listed.\n");
          return 1;
      }
      if (!unit) {
          uk_init_outf(k, "%s: missing unit name\n", bn);
          *rc_out = 1; return 1;
      }
      { uk_svc *s = uk_svc_find(k, unit, 1);
        if (!uk_svc_known(s)) {
            uk_init_outf(k, "Failed to %s %s.service: Unit %s.service "
                            "not found.\n", verb, s ? s->name : unit,
                         s ? s->name : unit);
            *rc_out = !strcmp(verb, "status") ? 4 : 5;
            return 1;
        }
        if (!strcmp(verb, "start")) {
            if (uk_svc_start(k, s) != 0) {
                uk_init_outf(k, "Failed to start %s.service.\n", s->name);
                *rc_out = 1;
            }
        } else if (!strcmp(verb, "reload") ||
                   !strcmp(verb, "try-reload")) {
            if (uk_svc_reload(k, s, !strcmp(verb, "try-reload")) != 0) {
                uk_init_outf(k, "Failed to reload %s.service.\n",
                             s->name);
                *rc_out = 1;
            }
        } else if (!strcmp(verb, "stop")) {
            uk_svc_stop2(k, s, 1);
        } else if (!strcmp(verb, "restart")) {
            uk_svc_stop2(k, s, 1);
            /* 等旧进程退出再拉起 (有界): stop 是异步 SIGTERM */
            { int w; for (w = 0; w < 1000 && s->main_pid; w++) {
                  uk_svc_yield_ms(k);
                  if (!uk_proc_find(k, s->main_pid)) break;
              } }
            s->restarts = 0;
            if (uk_svc_start(k, s) != 0) *rc_out = 1;
        } else if (!strcmp(verb, "reset-failed")) {
            if (s->state == 2) {
                s->state = 0; s->exit_status = 0;
                s->onfailure_fired = 0; s->onsuccess_fired = 0;
                uk_init_logf("service %s reset-failed", s->name);
            }
        } else if (!strcmp(verb, "try-restart")) {
            if (s->state == 1) {
                uk_svc_stop2(k, s, 1);
                { int w; for (w = 0; w < 1000 && s->main_pid; w++) {
                      uk_svc_yield_ms(k);
                      if (!uk_proc_find(k, s->main_pid)) break;
                  } }
                s->restarts = 0;
                if (uk_svc_start(k, s) != 0) *rc_out = 1;
            } /* 未 active: no-op rc=0 (systemctl try-restart) */
        } else if (!strcmp(verb, "reload-or-restart")) {
            if (s->state == 1 && s->exec_reload[0]) {
                if (uk_svc_reload(k, s, 0) != 0) *rc_out = 1;
            } else {
                if (s->state == 1) {
                    uk_svc_stop2(k, s, 1);
                    { int w; for (w = 0; w < 1000 && s->main_pid;
                           w++) {
                          uk_svc_yield_ms(k);
                          if (!uk_proc_find(k, s->main_pid)) break;
                      } }
                }
                s->restarts = 0;
                if (uk_svc_start(k, s) != 0) *rc_out = 1;
            }
        } else if (!strcmp(verb, "status")) {
            uk_svc_status_out(k, s);
            *rc_out = s->state == 1 ? 0 : 3;
        } else if (!strcmp(verb, "is-active")) {
            uk_init_outf(k, "%s\n", uk_svc_state_str(s));
            *rc_out = s->state == 1 ? 0 : 3;
        } else if (!strcmp(verb, "is-enabled")) {
            uk_init_outf(k, "%s\n", s->enabled ? "enabled" : "disabled");
            *rc_out = s->enabled ? 0 : 1;
        } else if (!strcmp(verb, "enable") ||
                   !strcmp(verb, "disable")) {
            char path[160];
            s->enabled = !strcmp(verb, "enable");
            snprintf(path, sizeof(path), "/run/uk-init/enabled/%s",
                     s->name);
            if (s->enabled) {
                uk_init_memfs_write(k, path, "enabled\n");
                uk_init_outf(k, "Created symlink %s -> %s.\n",
                             path, s->unit_path);
            } else {
                char mpath[192]; int32_t fi;
                uk_memfs_path(k, path, mpath, sizeof(mpath));
                fi = uk_file_find(k, mpath);
                if (fi >= 0) k->files[fi].used = 0;
                uk_init_outf(k, "Removed %s.\n", path);
            }
            uk_init_logf("service %s %s", s->name, verb);
        } else if (!strcmp(verb, "list-dependencies")) {
            uk_init_outf(k, "%s.service\n", s->name);
            if (s->requires[0])
                uk_init_outf(k, "  Requires: %s\n", s->requires);
            if (s->wants[0])
                uk_init_outf(k, "  Wants: %s\n", s->wants);
            if (s->after[0])
                uk_init_outf(k, "  After: %s\n", s->after);
            if (s->before[0])
                uk_init_outf(k, "  Before: %s\n", s->before);
            if (s->conflicts[0])
                uk_init_outf(k, "  Conflicts: %s\n", s->conflicts);
        } else if (!strcmp(verb, "show")) {
            uk_init_outf(k, "Id=%s.service\nActiveState=%s\n"
                            "MainPID=%u\nExecStart=%s\n"
                            "ExecReload=%s\nConflicts=%s\nBefore=%s\n"
                            "ExecCondition=%s\nOnFailure=%s\n"
                            "OnSuccess=%s\nFailureAction=%s\n"
                            "SuccessAction=%s\nRestart=%s\n"
                            "RestartUSec=%d\nKillSignal=%d\n"
                            "TimeoutStopUSec=%d\n"
                            "SuccessExitStatus=%s\n",
                         s->name, uk_svc_state_str(s), s->main_pid,
                         s->exec_start, s->exec_reload, s->conflicts,
                         s->before, s->exec_cond, s->on_failure,
                         s->on_success, s->failure_action,
                         s->success_action, s->restart,
                         s->restart_ms * 1000, s->kill_signal,
                         s->timeout_stop_ms * 1000, s->success_exit);
        } else if (!strcmp(verb, "cat")) {
            char text[4096];
            if (uk_init_read_guest(k, s->unit_path, text,
                                   sizeof(text)) == 0)
                uk_init_out(k, text);
        } else {
            uk_init_outf(k, "%s: unknown verb %s\n", bn, verb);
            *rc_out = 1;
        } }
      return 1;
    }
}

/* dispatcher 命令 guest 可见 stub: bash PATH 搜索先于 execve,
 * 树内无 systemctl/journalctl/rc-* 时装 memfs stub (execve 按
 * basename 分派到 uk_init_cmd, stub 内容不执行)。树内已有真
 * 文件不覆盖 (service 脚本保留, execve 仍 dispatcher 自答)。 */
static void uk_init_install_stubs(uk_kernel *k) {
    static const char *stubs[] = {
        "/usr/bin/systemctl", "/usr/bin/journalctl",
        "/sbin/rc-service", "/sbin/rc-update",
        "/usr/sbin/service", NULL
    };
    int i;
    for (i = 0; stubs[i]; i++) {
        char host[512], mpath[192];
        uk_memfs_path(k, stubs[i], mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) >= 0) continue;
        if (uk_host_resolve(k, stubs[i], host, sizeof(host), 1) == 0 &&
            access(host, F_OK) == 0)
            continue;
        { int32_t fi = uk_init_memfs_file(k, stubs[i], 0);
          if (fi >= 0) {
              k->files[fi].mode = 0100755u;
              uk_init_memfs_write(k, stubs[i],
                  "#!/bin/sh\n# ukernel-init dispatcher stub\n");
          } }
    }
}

/* 会话关闭: 停全部服务 + SIGTERM adopted 进程, 使宿主线程在
 * join 窗口内退出, 不留线程踩已释放内核态。 */
static void uk_init_shutdown(uk_kernel *k) {
    int i;
    for (i = 0; i < UK_NSVC; i++)
        if (uk_svcs[i].used && uk_svcs[i].state == 1)
            uk_svc_stop(k, &uk_svcs[i]);
    for (i = 0; i < UK_NPROC; i++)
        if (k->procs[i].used && k->procs[i].adopted &&
            k->procs[i].state != 3)
            uk_sig_send(k, &k->procs[i], 15);
    { int round;
      for (round = 0; round < 40; round++) {
          int alive = 0;
          for (i = 0; i < UK_NPROC; i++)
              if (k->procs[i].used && k->procs[i].adopted &&
                  k->procs[i].state != 3) alive = 1;
          if (!alive) break;
          if (round == 20)
              for (i = 0; i < UK_NPROC; i++)
                  if (k->procs[i].used && k->procs[i].adopted &&
                      k->procs[i].state != 3)
                      uk_sig_send(k, &k->procs[i], 9);
          usleep(50000);
      } }
    uk_init_logf("shutdown: services stopped adopted=%d reaped=%d",
                 uk_init_adopted_total, uk_init_reaped_total);
}
