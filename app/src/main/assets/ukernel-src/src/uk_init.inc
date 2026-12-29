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
 * phase26: StartLimitBurst=/StartLimitIntervalSec= 启动限流
 * (显式配置才生效, 窗口内启动次数达 burst 拒绝并 failed,
 * reset-failed 清窗口; systemd 默认 5/10s 未套用如实登记,
 * 旧重启上限 5 次保留), StartLimitAction= 只登记不执行,
 * RestartSteps=/RestartMaxDelaySec= 重启延迟指数退避封顶。
 * phase27: WatchdogSec= 看门狗 (监控线程超时 SIGABRT, 宽限后
 * SIGKILL 升级, Result=watchdog), systemd-notify 命令面
 * (READY=/WATCHDOG=/STATUS=/STOPPING=, 按调用进程祖先链归属
 * 服务, NotifyAccess=none 拒绝; NOTIFY_SOCKET socket 面 phase28
 * 如实登记), Type=notify 等 READY (TimeoutStartSec= 超时
 * 杀主进程 failed), Restart=on-watchdog/on-abnormal/on-abort
 * 分类 (信号死按 shell 128+sig 口径)。phase28: NOTIFY_SOCKET
 * socket 面 (/run/systemd/notify dgram 数据报同归属同应用,
 * RELOADING=1 清 ready) + 服务环境注入 NOTIFY_SOCKET/
 * WATCHDOG_USEC/WATCHDOG_PID。phase29: INVOCATION_ID
 * (每次主进程启动新 32hex, 环境注入 + show InvocationID=)
 * + EXTEND_TIMEOUT_USEC= 真延期 (启动等待与看门狗截止
 * 取 max(原截止, now+usec), 非法值 journal 不应用)。
 * phase30: EXTEND 延期扩到停止宽限 (TimeoutStopSec 截止
 * 取 max(原截止, extend_until_ms), 停止中再 EXTEND 亦
 * 生效, 看门狗 SIGKILL 宽限同口径) + NotifyAccess=
 * main/exec 区分 (main 拒 helper/Exec* 控制进程树通知,
 * exec/all 接受; all 的 cgroup 全员口径无 cgroup 载体,
 * 仍限主+helper 树登记)。phase31: INVOCATION_ID journal
 * 绑定 (日志行记录时刻 unit/invocation 快照, journalctl
 * _SYSTEMD_INVOCATION_ID=/_SYSTEMD_UNIT=/--invocation=
 * 字段匹配过滤, 未知字段无命中; invocation 生成前移
 * start 入口, ExecStartPre helper 同代同值)。phase32:
 * 服务 stdout 日志按代次绑定 (start 入口记录
 * /var/log/<name>.log 起始偏移 + 最近 8 代 invocation
 * 历史环, journalctl -u <unit> --invocation=<id|0|-1>
 * 只出该代 stdout 切片; --invocation 相对代次 0=最新
 * -1=上一代, 配 _SYSTEMD_UNIT= 按该 unit 历史解析,
 * 无 unit 按 journal 快照最近不同 invocation 解析;
 * 越界/非法/错 id -- No entries -- 不假装全量)。
 * phase33: MAINPID=/ERRNO= 真应用 (MAINPID 校验目标为
 * 本服务主/helper 树后代且非他服务主/helper, 换主后旧主
 * 退出不转状态, 新主退出由监控线程按同 Restart/Result
 * 口径转状态, stop/watchdog 随新主; ERRNO 存储并
 * status/show 展示, 新代清零; BUSERROR/FDSTORE 仍登记)。
 * phase34: BUSERROR= 真应用 (D-Bus error name 校验存储,
 * status/show BusError=, 新代清零, 非法 journal 不应用);
 * FDSTORE 真链: FileDescriptorStoreMax= 配置 (默认 0 拒存),
 * NOTIFY_SOCKET SCM_RIGHTS + FDSTORE=1/FDNAME= 存 fd
 * (上限 min(max,8) 槽, 超限/无配置拒绝释放不假存),
 * 下代主进程 fd 3.. 安装 + LISTEN_FDS/LISTEN_PID/
 * LISTEN_FDNAMES 环境, FDSTOREREMOVE=1+FDNAME= 按名移除,
 * systemctl stop 清 store (自动/手动 restart 保留),
 * 命令面 FDSTORE 无 ancillary 明确拒绝。phase35:
 * FileDescriptorStorePreserve= yes/no/restart 三态。
 * phase36: Type=forking + PIDFile= 真落地 (start 等父
 * 进程退出, 读 PIDFile 校验 daemon 为本代候选血统后
 * 换主 + mainmon 监控, 无 PIDFile 唯一存活候选猜主;
 * PIDFile 缺失/坏 pid/父失败 start 失败 failed 并清理
 * 候选 daemon 不留孤儿; PIDFile 相对路径 config_bad)。
 * phase37: KillMode= control-group (默认, KillSignal 发
 * 主进程+同组子进程, 组收集走 pgid/血统/fork 候选近似
 * cgroup) / process (只主进程) / mixed (KillSignal 只
 * 主进程, TimeoutStopSec 超时后 FinalKillSignal 发组内
 * 剩余) / none (只跑 ExecStop 不发信号, 单元 inactive
 * 进程存活); FinalKillSignal= 超时升级信号 (默认
 * SIGKILL, SendSIGKILL=no 不升级); 非法值 config_bad。
 * phase38: watchdog 宽限升级接 KillMode/FinalKillSignal/
 * SendSIGKILL (cg/mixed 发组内剩余, process 只主进程,
 * none 不发; SendSIGKILL=no 不升级)。phase39: 主进程
 * 退出后剩余进程清理接 KillMode (自然退出/watchdog
 * SIGABRT 即退/换主后新主退出同面, 非 stop 主动停、
 * 非 RemainAfterExit 成功时 cg/mixed 剩余收 KillSignal,
 * 宽限后 FinalKillSignal 升级, process/none 存活;
 * notify/forking 启动超时与 ExecStartPost 失败的启动
 * 清理同口径强制面)。phase40: RemainAfterExit 主退后
 * remain 快照 (旧主 pid/pgid) 载体, systemctl stop 组面
 * 可达剩余子进程并转 inactive (此前 main_pid 已清不可达)。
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
    /* phase37 KillMode/FinalKillSignal: kill_mode 默认
     * control-group, final_kill_signal 默认 SIGKILL(9) */
    char kill_mode[16];
    int final_kill_signal;
    int start_limit_burst, start_limit_interval_ms;
    int restart_steps, restart_max_delay_ms, start_hist_n;
    int64_t start_hist[16];
    int watchdog_ms, timeout_start_ms, notify_ready, watchdog_fired;
    int64_t last_watchdog_ms, extend_until_ms;
    char invocation_id[33];
    /* phase32 代次历史环 (最近 8 代): invocation id +
     * 该代 stdout 日志起始偏移; inv_hist_n 为总代数 */
    char inv_hist_id[8][33];
    uint32_t inv_hist_off[8];
    int inv_hist_n;
    char notify_access[16], notify_status[128], result[24];
    int notify_errno; /* phase33 ERRNO= 存储展示 */
    char notify_buserror[128]; /* phase34 BUSERROR= 存储展示 */
    /* phase34 FDSTORE: 存 fd 副本 (pass ref 所有权转入),
     * 下代主进程 fd 3.. 安装时另 +ref, store 本体保留至
     * FDSTOREREMOVE/stop; 槽上限 8 (SCM pass 面同宽) */
    int fdstore_max, fdstore_n;
    int fdstore_preserve; /* phase35: 0=restart(默认) 1=yes 2=no */
    uk_fd fdstore[8];
    char fdstore_name[8][64];
    /* phase33 MAINPID 换主后新主退出记账: adopted 自动回收
     * 同步清槽, uk_init_on_proc_exit 先记 ec, 监控线程转状态 */
    int main_exited, main_exit_ec;
    uint32_t main_exit_pid;
    /* phase36 Type=forking: PIDFile 路径 + 本代父 pid +
     * 候选 daemon 血统表 (父/中间进程退出时在
     * uk_init_on_proc_exit 记录其子进程, 双 fork 传递) */
    char pid_file[160];
    int forking_done;
    uint32_t fork_parent;
    uint32_t fork_cand[16];
    int fork_cand_n;
    char start_limit_action[32];
    char success_exit[128], config_invalid[96];
    uint32_t main_pid, helper_pid;
    /* phase40 RemainAfterExit 主退快照: stop 组面载体 */
    uint32_t remain_main_pid, remain_pgid;
    int exit_status, helper_exit, helper_done;
    char name[64], desc[128], exec_start[512], exec_stop[512];
    char exec_pre[512], wants[256], requires[256], after[256];
    char exec_post[512], exec_stop_post[512], exec_reload[512];
    char exec_cond[512], on_failure[256], on_success[256];
    char failure_action[32], success_action[32];
    char conflicts[256], before[256];
    char wanted_by[128]; /* init-boot phase1: [Install] WantedBy= */
    char type[16], restart[16], unit_path[160];
} uk_svc;
static uk_svc uk_svcs[UK_NSVC];
static char uk_init_log[UK_INIT_LOG_LINES][192];
/* phase31 journal 字段绑定: 每行并行记录 unit 名与记录
 * 时刻的 invocation_id 快照 (换代后旧行仍属旧代, 同真
 * journal _SYSTEMD_UNIT/_SYSTEMD_INVOCATION_ID 字段)。
 * 服务日志恒 "service <name> ..." 前缀, 据此归属;
 * 非服务行两字段空, 字段匹配不命中。 */
static char uk_init_log_unit[UK_INIT_LOG_LINES][64];
static char uk_init_log_inv[UK_INIT_LOG_LINES][33];
static int uk_init_log_head, uk_init_log_len;
static int uk_init_adopted_total, uk_init_reaped_total;

static void uk_init_reset(void) {
    memset(uk_svcs, 0, sizeof(uk_svcs));
    memset(uk_init_log, 0, sizeof(uk_init_log));
    memset(uk_init_log_unit, 0, sizeof(uk_init_log_unit));
    memset(uk_init_log_inv, 0, sizeof(uk_init_log_inv));
    uk_init_log_head = uk_init_log_len = 0;
    uk_init_adopted_total = uk_init_reaped_total = 0;
}
static void uk_init_logf(const char *fmt, ...) {
    char buf[192]; va_list ap; struct timespec ts;
    int slot = uk_init_log_head, i;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    snprintf(uk_init_log[slot], 192, "[%lld.%03lld] init: %s",
             (long long)ts.tv_sec, (long long)(ts.tv_nsec / 1000000), buf);
    uk_init_log_unit[slot][0] = 0;
    uk_init_log_inv[slot][0] = 0;
    if (!strncmp(buf, "service ", 8)) {
        char name[64]; size_t nl = strcspn(buf + 8, " :");
        if (nl && nl < sizeof(name)) {
            memcpy(name, buf + 8, nl); name[nl] = 0;
            for (i = 0; i < UK_NSVC; i++)
                if (uk_svcs[i].used &&
                    !strcmp(uk_svcs[i].name, name)) {
                    snprintf(uk_init_log_unit[slot], 64,
                             "%s", name);
                    snprintf(uk_init_log_inv[slot], 33, "%s",
                             uk_svcs[i].invocation_id);
                    break;
                }
        }
    }
    uk_init_log_head = (slot + 1) % UK_INIT_LOG_LINES;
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
/* phase36: forking 候选血统记录。p 退出时若 p 是某
 * forking 服务本代父进程/已记录候选/父进程后代, 把 p
 * 的子进程记入候选表 (双 fork 中间进程先于父退出时
 * daemon 仍入表, 不靠事后 ppid 猜)。 */
static void uk_svc_fork_cand_add(uk_svc *s, uint32_t pid) {
    int i;
    if (!pid || pid == s->fork_parent) return;
    for (i = 0; i < s->fork_cand_n; i++)
        if (s->fork_cand[i] == pid) return;
    if (s->fork_cand_n < 16)
        s->fork_cand[s->fork_cand_n++] = pid;
}
static void uk_svc_fork_record_children(uk_kernel *k, uk_proc *p) {
    int i, j;
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *s = &uk_svcs[i];
        int hit = 0, depth;
        uint32_t walk;
        if (!s->used || s->state != 1 || s->forking_done ||
            strcmp(s->type, "forking") || !s->fork_parent)
            continue;
        if (p->pid == s->fork_parent) hit = 1;
        for (j = 0; !hit && j < s->fork_cand_n; j++)
            if (s->fork_cand[j] == p->pid) hit = 1;
        walk = p->ppid;
        for (depth = 0; !hit && depth < 32 && walk > 1; depth++) {
            uk_proc *wp;
            if (walk == s->fork_parent) { hit = 1; break; }
            wp = uk_proc_find(k, walk);
            if (!wp) break;
            walk = wp->ppid;
        }
        if (!hit) continue;
        for (j = 0; j < UK_NPROC; j++) {
            uk_proc *c = &k->procs[j];
            if (c->used && c != p && c->ppid == p->pid)
                uk_svc_fork_cand_add(s, c->pid);
        }
    }
}
static void uk_init_on_proc_exit(uk_kernel *k, uk_proc *p) {
    int i;
    uk_svc_fork_record_children(k, p); /* phase36 血统先记 */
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
    /* phase33: 记账服务主进程退出 (MAINPID 换主后的新主
     * 无 svc 线程等它, adopted 回收清槽前先记 ec 供监控
     * 线程转状态; 原主正常路径线程已先清 main_pid 不命中) */
    for (i = 0; i < UK_NSVC; i++) {
        uk_svc *s = &uk_svcs[i];
        if (s->used && s->state == 1 && s->main_pid == p->pid) {
            int st = p->exit_status;
            s->main_exited = 1;
            s->main_exit_pid = p->pid;
            s->main_exit_ec = (st & 0x7f) == 0
                ? (st >> 8) & 0xff : 128 + (st & 0x7f);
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
/* phase65: 长度版 (NUL 分隔列表含内嵌 \0, strlen 口径不够);
 * *len_out 回实际读入字节 (cap-1 上限截断口径同旧版)。
 * phase66: *truncated_out 回是否超 cap-1 被截断 (restorecon
 * -f 文件列表与 stdin 侧统一响亮失败不静默截断; 旧调用方
 * 传 NULL 口径不变)。 */
static int uk_init_read_guest_len2(uk_kernel *k, const char *guest,
                                   char *out, size_t cap,
                                   size_t *len_out,
                                   int *truncated_out) {
    char mpath[192], host[512]; int32_t fi; FILE *fp; size_t n;
    if (truncated_out) *truncated_out = 0;
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0 && k->files[fi].data) {
        n = k->files[fi].len;
        if (n >= cap) {
            if (truncated_out) *truncated_out = 1;
            n = cap - 1;
        }
        memcpy(out, k->files[fi].data, n); out[n] = 0;
        if (len_out) *len_out = n;
        return 0;
    }
    if (uk_host_resolve(k, guest, host, sizeof(host), 1) != 0) return -1;
    fp = fopen(host, "rb");
    if (!fp) return -1;
    n = fread(out, 1, cap, fp); fclose(fp);
    if (n >= cap) {
        if (truncated_out) *truncated_out = 1;
        n = cap - 1;
    }
    out[n] = 0;
    if (len_out) *len_out = n;
    return 0;
}
static int uk_init_read_guest_len(uk_kernel *k, const char *guest,
                                  char *out, size_t cap,
                                  size_t *len_out) {
    return uk_init_read_guest_len2(k, guest, out, cap, len_out,
                                   NULL);
}
static int uk_init_read_guest(uk_kernel *k, const char *guest,
                              char *out, size_t cap) {
    return uk_init_read_guest_len(k, guest, out, cap, NULL);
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
static int64_t uk_svc_now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
/* RestartSteps 退避: 第 n 次重启 (restarts 已自增) 延迟
 * RestartSec << min(n-1, steps), RestartMaxDelaySec 封顶;
 * steps=0 不增长 (同 systemd 默认), maxdelay 单独设只封顶。 */
static int uk_svc_restart_delay_ms(uk_svc *s) {
    int shift = s->restarts > 0 ? s->restarts - 1 : 0;
    int64_t d;
    if (shift > s->restart_steps) shift = s->restart_steps;
    d = (int64_t)s->restart_ms << shift;
    if (s->restart_max_delay_ms > 0 && d > s->restart_max_delay_ms)
        d = s->restart_max_delay_ms;
    if (d > 3600000) d = 3600000;
    return (int)d;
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
        else if (!strncmp(line, "WantedBy=", 9))
            uk_svc_append_list(s->wanted_by,
                               sizeof(s->wanted_by), line + 9);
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
        else if (!strncmp(line, "KillMode=", 9)) {
            const char *v = line + 9;
            if (!strcmp(v, "control-group") ||
                !strcmp(v, "process") || !strcmp(v, "mixed") ||
                !strcmp(v, "none"))
                snprintf(s->kill_mode, sizeof(s->kill_mode),
                         "%s", v);
            else uk_svc_config_bad(s, "KillMode", v);
        }
        else if (!strncmp(line, "FinalKillSignal=", 16)) {
            int sig = uk_svc_parse_signal(line + 16);
            if (sig > 0) s->final_kill_signal = sig;
            else uk_svc_config_bad(s, "FinalKillSignal",
                                   line + 16);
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
        else if (!strncmp(line, "StartLimitBurst=", 16)) {
            char *end; long n = strtol(line + 16, &end, 10);
            if (end != line + 16 && !*end && n >= 0 && n <= 1000)
                s->start_limit_burst = (int)n;
            else uk_svc_config_bad(s, "StartLimitBurst", line + 16);
        }
        else if (!strncmp(line, "StartLimitIntervalSec=", 22)) {
            int ms = uk_svc_parse_time_ms(line + 22);
            if (ms == -1) s->start_limit_interval_ms = 0;
            else if (ms > 0) s->start_limit_interval_ms = ms;
            else uk_svc_config_bad(s, "StartLimitIntervalSec",
                                   line + 22);
        }
        else if (!strncmp(line, "StartLimitAction=", 17))
            snprintf(s->start_limit_action,
                     sizeof(s->start_limit_action), "%s", line + 17);
        else if (!strncmp(line, "RestartSteps=", 13)) {
            char *end; long n = strtol(line + 13, &end, 10);
            if (end != line + 13 && !*end && n >= 0 && n <= 16)
                s->restart_steps = (int)n;
            else uk_svc_config_bad(s, "RestartSteps", line + 13);
        }
        else if (!strncmp(line, "RestartMaxDelaySec=", 19)) {
            int ms = uk_svc_parse_time_ms(line + 19);
            if (ms == -1) s->restart_max_delay_ms = 0;
            else if (ms > 0) s->restart_max_delay_ms = ms;
            else uk_svc_config_bad(s, "RestartMaxDelaySec",
                                   line + 19);
        }
        else if (!strncmp(line, "WatchdogSec=", 12)) {
            int ms = uk_svc_parse_time_ms(line + 12);
            if (ms == -1) s->watchdog_ms = 0;
            else if (ms > 0) s->watchdog_ms = ms;
            else uk_svc_config_bad(s, "WatchdogSec", line + 12);
        }
        else if (!strncmp(line, "TimeoutStartSec=", 16)) {
            int ms = uk_svc_parse_time_ms(line + 16);
            if (ms != -2) s->timeout_start_ms = ms;
            else uk_svc_config_bad(s, "TimeoutStartSec", line + 16);
        }
        else if (!strncmp(line, "NotifyAccess=", 13)) {
            if (!strcmp(line + 13, "main") ||
                !strcmp(line + 13, "exec") ||
                !strcmp(line + 13, "all") ||
                !strcmp(line + 13, "none"))
                snprintf(s->notify_access,
                         sizeof(s->notify_access), "%s", line + 13);
            else uk_svc_config_bad(s, "NotifyAccess", line + 13);
        }
        else if (!strncmp(line, "FileDescriptorStoreMax=", 23)) {
            char *end; long n = strtol(line + 23, &end, 10);
            if (end != line + 23 && !*end && n >= 0 && n <= 1024)
                s->fdstore_max = (int)n;
            else uk_svc_config_bad(s, "FileDescriptorStoreMax",
                                   line + 23);
        }
        else if (!strncmp(line, "FileDescriptorStorePreserve=", 28)) {
            const char *v = line + 28;
            if (!strcmp(v, "restart")) s->fdstore_preserve = 0;
            else if (!strcmp(v, "yes") || !strcmp(v, "true") ||
                     !strcmp(v, "on") || !strcmp(v, "1"))
                s->fdstore_preserve = 1;
            else if (!strcmp(v, "no") || !strcmp(v, "false") ||
                     !strcmp(v, "off") || !strcmp(v, "0"))
                s->fdstore_preserve = 2;
            else uk_svc_config_bad(s, "FileDescriptorStorePreserve", v);
        }
        else if (!strncmp(line, "PIDFile=", 8)) {
            /* phase36: PIDFile 须绝对路径 (systemd 口径),
             * 空赋值清; 相对路径 config_bad 拒绝启动 */
            if (!line[8]) s->pid_file[0] = 0;
            else if (line[8] == '/')
                snprintf(s->pid_file, sizeof(s->pid_file),
                         "%s", line + 8);
            else uk_svc_config_bad(s, "PIDFile", line + 8);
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
    snprintf(s->kill_mode, sizeof(s->kill_mode), "control-group");
    s->final_kill_signal = 9;
    s->timeout_stop_ms = 0; /* 0=未设: 旧有界等待不升级 */
    s->restart_ms = 100; /* systemd 默认 RestartSec=100ms */
    snprintf(s->notify_access, sizeof(s->notify_access), "main");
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
/* phase65: 长度版 (-o -0 清单含内嵌 \0 分隔符)。 */
static void uk_init_memfs_write_len(uk_kernel *k, const char *guest,
                                    const char *text, size_t n) {
    int32_t fi = uk_init_memfs_file(k, guest, 0);
    uk_file *mf;
    if (fi < 0) return;
    mf = &k->files[fi];
    if (!uk_file_ensure(mf, mf->len + (uint32_t)n)) {
        memcpy(mf->data + mf->len, text, n);
        mf->len += (uint32_t)n;
    }
}
static void uk_init_memfs_write(uk_kernel *k, const char *guest,
                                const char *text) {
    uk_init_memfs_write_len(k, guest, text, strlen(text));
}
/* phase32: 服务 stdout 日志当前长度 (不存在=0) 与代次
 * 历史记录。偏移在 uk_svc_start 入口 (新 invocation
 * 生成后、ExecCondition/Pre 之前) 记录: 本代 helper 与
 * 主进程 stdout 全入本代切片, 上一代 ExecStop 输出在
 * 记录前已落文件归上一代。日志被 guest 截断/轮转后
 * 偏移超长时查询侧钳制为空切片, 不假装。 */
static uint32_t uk_svc_log_len(uk_kernel *k, uk_svc *s) {
    char path[160], mpath[192]; int32_t fi;
    snprintf(path, sizeof(path), "/var/log/%s.log", s->name);
    uk_memfs_path(k, path, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    return fi >= 0 ? k->files[fi].len : 0;
}
static void uk_svc_inv_hist_record(uk_kernel *k, uk_svc *s) {
    int slot = s->inv_hist_n % 8;
    snprintf(s->inv_hist_id[slot], 33, "%s", s->invocation_id);
    s->inv_hist_off[slot] = uk_svc_log_len(k, s);
    s->inv_hist_n++;
}
/* 历史环按相对代次取槽: rel=0 最新, -1 上一代;
 * 越界 (含已被环覆盖的旧代) 返回 -1。 */
static int uk_svc_inv_hist_slot(uk_svc *s, int rel) {
    int idx;
    if (rel > 0 || s->inv_hist_n + rel <= 0) return -1;
    if (-rel >= 8 || -rel >= s->inv_hist_n) return -1;
    idx = s->inv_hist_n - 1 + rel;
    return idx % 8;
}

/* ---- 服务真 spawn: 宿主线程跑 ExecStart ---- */
static int32_t uk_execve_argv(uk_kernel *k, const char *guest,
                              char **argv, char **envp);
typedef struct { uk_kernel *k; int svc; uint32_t pid; int kind; /*0 main 1 helper*/ char cmd[2048]; } uk_svc_arg;
static void uk_svc_fire_onfailure(uk_kernel *k, uk_svc *s);
static void uk_svc_fire_onsuccess(uk_kernel *k, uk_svc *s);
static int uk_svc_start(uk_kernel *k, uk_svc *s);
static void uk_svc_fdstore_clear(uk_kernel *k, uk_svc *s,
                                 const char *why);
/* phase37 组信号 (定义在 stop 面, watchdog phase38 前置声明) */
static int uk_svc_kill_group(uk_kernel *k, uk_svc *s,
                             uint32_t main_pid, uint32_t main_pgid,
                             int sig, int include_main,
                             const char *why);
/* phase39 主退剩余清理 (定义在组面, svc/mainmon 前置声明) */
static void uk_svc_cleanup_remaining(uk_kernel *k, uk_svc *s,
                                     uint32_t main_pid,
                                     uint32_t main_pgid,
                                     int force, const char *why);
/* phase27 看门狗监控: 每代主进程一线程, 50ms 切片查
 * last_watchdog_ms (spawn/READY/WATCHDOG=1 刷新); 超
 * WatchdogSec 未喂狗 -> watchdog_fired + Result=watchdog +
 * SIGABRT (同 systemd), 宽限 (TimeoutStopSec 显式值, 未设
 * 5s 登记) 后仍活 -> SIGKILL 升级。主进程换代/停服/退出
 * 即自退, 不误杀新代 (pid 钉住)。 */
typedef struct { uk_kernel *k; int svc; uint32_t pid; } uk_wd_arg;
static void *uk_svc_watchdog_thread(void *op) {
    uk_wd_arg *a = (uk_wd_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    int64_t fired_at = 0; int kill_sent = 0;
    uk_cur_kernel = k; uk_tls_pid = 1;
    for (;;) {
        struct timespec sl = {0, 50000000L};
        int64_t now; uk_proc *pr;
        nanosleep(&sl, NULL);
        uk_kern_acquire();
        if (s->main_pid != a->pid || s->state != 1 ||
            s->stopping || s->watchdog_ms <= 0) {
            uk_kern_release(); break;
        }
        now = uk_svc_now_ms();
        if (!s->watchdog_fired &&
            now - s->last_watchdog_ms > s->watchdog_ms &&
            now > s->extend_until_ms) {
            s->watchdog_fired = 1; fired_at = now;
            snprintf(s->result, sizeof(s->result), "watchdog");
            uk_init_logf("service %s watchdog timeout %dms: "
                         "sending SIGABRT", s->name,
                         s->watchdog_ms);
            pr = uk_proc_find(k, a->pid);
            if (pr && pr->state != 3) uk_sig_send(k, pr, 6);
        } else if (s->watchdog_fired && !kill_sent &&
                   now - fired_at >
                       (s->timeout_stop_ms > 0
                            ? s->timeout_stop_ms : 5000) &&
                   now > s->extend_until_ms) {
            /* phase38: 宽限升级同 stop 超时口径——
             * FinalKillSignal (默认 SIGKILL) 按 KillMode
             * 发组内剩余 (control-group/mixed) 或只主进程
             * (process); KillMode=none 不发信号;
             * SendSIGKILL=no 不升级 (systemd 该开关控制
             * FinalKillSignal 发送)。此前写死 SIGKILL 只
             * 杀主进程, 子进程成孤儿。 */
            kill_sent = 1;
            pr = uk_proc_find(k, a->pid);
            if (!s->send_sigkill ||
                !strcmp(s->kill_mode, "none")) {
                uk_init_logf("service %s watchdog grace "
                             "expired: %s, no final signal",
                             s->name, !s->send_sigkill
                                 ? "SendSIGKILL=no"
                                 : "KillMode=none");
            } else if (!strcmp(s->kill_mode, "process")) {
                uk_init_logf("service %s watchdog grace "
                             "expired: sending "
                             "FinalKillSignal %d to main",
                             s->name, s->final_kill_signal);
                if (pr && pr->state != 3)
                    uk_sig_send(k, pr, s->final_kill_signal);
            } else {
                uint32_t pgid = (pr && pr->pgid > 1)
                                    ? pr->pgid : a->pid;
                uk_init_logf("service %s watchdog grace "
                             "expired: sending "
                             "FinalKillSignal %d to group",
                             s->name, s->final_kill_signal);
                uk_svc_kill_group(k, s, a->pid, pgid,
                                  s->final_kill_signal, 1,
                                  "watchdog-grace");
            }
        }
        uk_kern_release();
    }
    free(a);
    return NULL;
}
/* phase33/36 换主监控线程 (定义在 notify 面): 新主无
 * svc 线程, 退出记账后由监控线程转状态。 */
typedef struct { uk_kernel *k; int svc; uint32_t pid; } uk_mainmon_arg;
static void *uk_svc_mainmon_thread(void *op);
static void uk_svc_spawn_mainmon(uk_kernel *k, uk_svc *s,
                                 uint32_t pid) {
    uk_mainmon_arg *ma = (uk_mainmon_arg *)xmalloc(sizeof(*ma));
    pthread_t mth;
    ma->k = k; ma->svc = (int)(s - uk_svcs); ma->pid = pid;
    if (pthread_create(&mth, NULL, uk_svc_mainmon_thread,
                       ma) == 0)
        pthread_detach(mth);
    else {
        free(ma);
        uk_init_logf("service %s main monitor spawn failed",
                     s->name);
    }
    if (s->watchdog_ms > 0) {
        uk_wd_arg *wa = (uk_wd_arg *)xmalloc(sizeof(*wa));
        pthread_t wth;
        wa->k = k; wa->svc = (int)(s - uk_svcs); wa->pid = pid;
        if (pthread_create(&wth, NULL, uk_svc_watchdog_thread,
                           wa) == 0)
            pthread_detach(wth);
        else free(wa);
    }
}
/* phase36: 清理本代候选 daemon (父失败/PIDFile 坏/
 * 启动超时时不留孤儿, 同 systemd cgroup 清理口径的
 * 候选表近似); 已换主的 daemon 不在此列。 */
static void uk_svc_fork_kill_cands(uk_kernel *k, uk_svc *s,
                                   const char *why) {
    int i;
    for (i = 0; i < s->fork_cand_n; i++) {
        uk_proc *pr = uk_proc_find(k, s->fork_cand[i]);
        if (pr && pr->state != 3 && s->fork_cand[i] != s->main_pid) {
            uk_init_logf("service %s forking candidate pid=%u "
                         "terminated (%s)", s->name,
                         s->fork_cand[i], why);
            uk_sig_send(k, pr, 15);
        }
    }
}
/* phase36 Type=forking 换主: 父进程成功退出后调用。
 * PIDFile 有则读 pid 并校验存活+候选血统 (或父/helper
 * 后代)+非他服务主/helper; 无则唯一存活候选猜主。
 * 成功换主起 mainmon 返回 1; 失败 journal 明说返回 0
 * (调用方转 failed + 清理候选)。 */
static int uk_svc_forking_adopt(uk_kernel *k, uk_svc *s,
                                uint32_t parent_pid) {
    uint32_t pid = 0;
    int i, alive_n = 0;
    uint32_t alive_pid = 0;
    if (s->pid_file[0]) {
        char text[64], *end = NULL;
        long v;
        if (uk_init_read_guest(k, s->pid_file, text,
                               sizeof(text)) != 0) {
            uk_init_logf("service %s forking pid-file %s "
                         "unreadable, adoption failed",
                         s->name, s->pid_file);
            return 0;
        }
        v = strtol(text, &end, 10);
        while (end && (*end == ' ' || *end == '\t' ||
                       *end == '\r' || *end == '\n')) end++;
        if (!end || end == text || *end || v <= 1 ||
            v >= 100000000L) {
            uk_init_logf("service %s forking pid-file %s "
                         "invalid content, adoption failed",
                         s->name, s->pid_file);
            return 0;
        }
        pid = (uint32_t)v;
    } else {
        for (i = 0; i < s->fork_cand_n; i++) {
            uk_proc *pr = uk_proc_find(k, s->fork_cand[i]);
            if (pr && pr->state != 3) {
                alive_n++; alive_pid = s->fork_cand[i];
            }
        }
        if (alive_n != 1) {
            uk_init_logf("service %s forking no PIDFile and "
                         "%d alive candidate(s), cannot guess "
                         "main, adoption failed",
                         s->name, alive_n);
            return 0;
        }
        pid = alive_pid;
    }
    { uk_proc *pr = uk_proc_find(k, pid);
      int ok = pr && pr->state != 3 && pid != 1000 &&
               pid != parent_pid;
      int in_cand = 0, depth;
      uint32_t walk = pid;
      for (i = 0; i < s->fork_cand_n; i++)
          if (s->fork_cand[i] == pid) in_cand = 1;
      if (ok && !in_cand && pid != s->helper_pid) {
          ok = 0;
          for (depth = 0; depth < 32 && walk > 1; depth++) {
              uk_proc *wp = uk_proc_find(k, walk);
              if (!wp) break;
              walk = wp->ppid;
              if (walk == parent_pid ||
                  walk == s->helper_pid) { ok = 1; break; }
          }
      }
      for (i = 0; ok && i < UK_NSVC; i++)
          if (uk_svcs[i].used && &uk_svcs[i] != s &&
              (uk_svcs[i].main_pid == pid ||
               uk_svcs[i].helper_pid == pid))
              ok = 0;
      if (!ok) {
          uk_init_logf("service %s forking pid-file %s pid=%u "
                       "not an alive daemon of this service, "
                       "adoption failed", s->name,
                       s->pid_file[0] ? s->pid_file : "(guess)",
                       pid);
          return 0;
      }
      pr->adopted = 1; /* init 回收口径同服务主进程 */
    }
    s->main_pid = pid;
    s->forking_done = 1;
    s->main_exited = 0; s->main_exit_pid = 0;
    s->last_watchdog_ms = uk_svc_now_ms();
    uk_init_logf("service %s forking daemon adopted main "
                 "pid=%u (%s)", s->name, pid,
                 s->pid_file[0] ? s->pid_file : "guessed");
    uk_svc_spawn_mainmon(k, s, pid);
    return 1;
}
static void *uk_svc_thread(void *op) {
    uk_svc_arg *a = (uk_svc_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    uk_cur_kernel = k; uk_tls_pid = a->pid;
    for (;;) {
        char **argv = (char **)xmalloc(sizeof(char *) * 4);
        char **envp = (char **)xmalloc(sizeof(char *) * 16);
        int32_t rc; int ec; int ei = 0;
        argv[0] = xstrdup("/bin/sh"); argv[1] = xstrdup("-c");
        argv[2] = xstrdup(a->cmd); argv[3] = NULL;
        /* phase28 环境注入 (同 systemd 服务进程面): 默认环境 +
         * NOTIFY_SOCKET 恒注入 (sd_notify 库调用据此寻址);
         * WatchdogSec 设时注入 WATCHDOG_USEC + WATCHDOG_PID
         * (主进程 pid, helper 亦同)。phase29 另注入
         * INVOCATION_ID (主进程启动时生成, helper 同代同值)。
         * envp 所有权归 uk_execve_argv 释放。 */
        envp[ei++] = xstrdup("PATH=/bin:/usr/bin:/sbin:/usr/sbin");
        envp[ei++] = xstrdup("HOME=/root");
        envp[ei++] = xstrdup("TERM=xterm-256color"); /* DIRECT-EXEC-INIT2 同终端 */
        envp[ei++] = xstrdup("LANG=C.UTF-8");
        envp[ei++] = xstrdup("USER=root");
        envp[ei++] = xstrdup("SHELL=/bin/uksh");
        envp[ei++] = xstrdup("NOTIFY_SOCKET=/run/systemd/notify");
        if (s->invocation_id[0]) {
            char buf[64];
            snprintf(buf, sizeof(buf), "INVOCATION_ID=%s",
                     s->invocation_id);
            envp[ei++] = xstrdup(buf);
        }
        if (s->watchdog_ms > 0) {
            char buf[64];
            snprintf(buf, sizeof(buf), "WATCHDOG_USEC=%lld",
                     (long long)s->watchdog_ms * 1000LL);
            envp[ei++] = xstrdup(buf);
            snprintf(buf, sizeof(buf), "WATCHDOG_PID=%u",
                     s->main_pid ? s->main_pid : a->pid);
            envp[ei++] = xstrdup(buf);
        }
        if (a->kind == 0 && s->fdstore_n > 0) {
            /* phase34 LISTEN_* (同 sd_listen_fds 面):
             * FDNAMES 冒号分隔与 fd 3.. 顺序对应 */
            char buf[600]; int fi; size_t off;
            snprintf(buf, sizeof(buf), "LISTEN_FDS=%d",
                     s->fdstore_n);
            envp[ei++] = xstrdup(buf);
            snprintf(buf, sizeof(buf), "LISTEN_PID=%u", a->pid);
            envp[ei++] = xstrdup(buf);
            off = (size_t)snprintf(buf, sizeof(buf),
                                   "LISTEN_FDNAMES=");
            for (fi = 0; fi < s->fdstore_n && off < sizeof(buf);
                 fi++) {
                int w = snprintf(buf + off, sizeof(buf) - off,
                                 "%s%s", fi ? ":" : "",
                                 s->fdstore_name[fi]);
                if (w < 0) break;
                off += (size_t)w;
            }
            envp[ei++] = xstrdup(buf);
        }
        envp[ei] = NULL;
        uk_kern_acquire();
        uk_mm_switch(k, a->pid); /* MM-UAF-fix: exec 前切自身 mm */
        uk_proc_switch(k, a->pid);
        rc = uk_execve_argv(k, "/bin/sh", argv, envp);
        ec = uk_tls_exec_done ? uk_tls_exec_exit : (rc ? 127 : 0);
        uk_tls_exec_done = 0;
        if (a->kind == 0 && s->main_pid == a->pid)
            s->exit_status = ec;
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
        if (s->main_pid != a->pid) {
            /* phase33 MAINPID 已换主: 旧主 (forking 父进程)
             * 退出不转状态/不重启, 服务随新主; 只清本槽 */
            uk_init_logf("service %s former main pid=%u exited "
                         "status=%d, main now pid=%u",
                         s->name, a->pid, ec, s->main_pid);
            { uk_proc *pr = uk_proc_find(k, a->pid);
              if (pr && pr->state != 3)
                  uk_proc_exit(k, pr, (ec & 0xff) << 8);
              if (pr) { pr->host_thr_done = 1;
                        if (pr->adopted && pr->state == 3)
                            pr->used = 0; }
              if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
            uk_kern_broadcast(); uk_kern_release(); break;
        }
        if (!strcmp(s->type, "forking") && !s->forking_done &&
            a->pid == s->fork_parent && !s->stopping) {
            /* phase36: 父进程退出是 forking 正常形态, 不转
             * inactive: 成功则读 PIDFile/猜主换 daemon 为
             * 主 (mainmon 接管状态), 失败/换主失败转
             * failed 并清理候选 daemon。Restart 口径随
             * daemon 退出 (mainmon), 父失败不走重启回环
             * (登记: systemd 父失败同样 start job 失败)。 */
            int psuccess = !s->watchdog_fired &&
                           uk_svc_exit_success(s, ec);
            if (psuccess && uk_svc_forking_adopt(k, s, a->pid)) {
                uk_proc *pr = uk_proc_find(k, a->pid);
                if (pr && pr->state != 3)
                    uk_proc_exit(k, pr, (ec & 0xff) << 8);
                if (pr) { pr->host_thr_done = 1;
                          if (pr->adopted && pr->state == 3)
                              pr->used = 0; }
                if (k->mm_owner == a->pid) uk_mm_switch(k, 1000);
                uk_kern_broadcast(); uk_kern_release(); break;
            }
            uk_init_logf("service %s forking parent pid=%u "
                         "exited status=%d: %s", s->name,
                         a->pid, ec, psuccess
                             ? "daemon adoption failed"
                             : "parent failed");
            uk_svc_fork_kill_cands(k, s, "forking-start-failed");
            s->state = 2; s->main_pid = 0; s->stopping = 0;
            snprintf(s->result, sizeof(s->result), "%s",
                     psuccess ? "pid-file" : "exit-code");
            if (s->fdstore_preserve == 2)
                uk_svc_fdstore_clear(k, s, "preserve-no-exit");
            uk_svc_fire_onfailure(k, s);
            { uk_proc *pr = uk_proc_find(k, a->pid);
              if (pr && pr->state != 3)
                  uk_proc_exit(k, pr, (ec & 0xff) << 8);
              if (pr) { pr->host_thr_done = 1;
                        if (pr->adopted && pr->state == 3)
                            pr->used = 0; }
              if (k->mm_owner == a->pid) uk_mm_switch(k, 1000); }
            uk_kern_broadcast(); uk_kern_release(); break;
        }
        { int sig_death = (ec >= 129 && ec <= 160) ? ec - 128 : 0;
          int success = !s->watchdog_fired &&
                        uk_svc_exit_success(s, ec);
          if (ec != 0 && success)
              uk_init_logf("service %s exit %d treated as success "
                           "(%s)", s->name, ec,
                           s->start_ignore ? "ExecStart '-' prefix"
                                           : "SuccessExitStatus");
          if (!s->result[0])
              snprintf(s->result, sizeof(s->result), "%s",
                       success ? "success" :
                       sig_death ? "signal" : "exit-code");
          /* phase39: 主进程退出后剩余清理 (重启前清旧代子
           * 进程; stop 主动停走 stop 组面不重复;
           * RemainAfterExit 成功单元仍 active 不清理) */
          if (!s->stopping && s->remain && success) {
              uk_proc *mp = uk_proc_find(k, a->pid);
              s->remain_main_pid = a->pid;
              s->remain_pgid = (mp && mp->pgid > 1)
                                   ? mp->pgid : a->pid;
          }
          if (!s->stopping && !(s->remain && success)) {
              uk_proc *mp = uk_proc_find(k, a->pid);
              uk_svc_cleanup_remaining(
                  k, s, a->pid,
                  (mp && mp->pgid > 1) ? mp->pgid : a->pid,
                  0, "main-exit");
          }
          /* phase27 Restart 分类: on-watchdog 仅看门狗触发;
           * on-abnormal 信号死/看门狗; on-abort 非干净信号死
           * (干净=HUP/INT/TERM/PIPE 同 systemd); 信号死按
           * shell 128+sig 口径 (exit(139) 与 SIGSEGV 不可分,
           * 登记)。 */
          if (!s->stopping && s->restarts < 5 &&
              (!strcmp(s->restart, "always") ||
               (!strcmp(s->restart, "on-failure") && !success) ||
               (!strcmp(s->restart, "on-success") && success) ||
               (!strcmp(s->restart, "on-watchdog") &&
                s->watchdog_fired) ||
               (!strcmp(s->restart, "on-abnormal") &&
                (s->watchdog_fired || sig_death)) ||
               (!strcmp(s->restart, "on-abort") && sig_death &&
                sig_death != 1 && sig_death != 2 &&
                sig_death != 15 && sig_death != 13))) {
              int waited = 0, delay_ms;
              s->restarts++;
              delay_ms = uk_svc_restart_delay_ms(s);
              uk_init_logf("service %s restart %d (%s) after %dms",
                           s->name, s->restarts, s->restart,
                           delay_ms);
              uk_kern_release();
              /* RestartSec 延迟 (含退避): 切片等, stop 可取消 */
              while (waited < delay_ms && !s->stopping) {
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
                  if (s->fdstore_preserve == 2)
                      uk_svc_fdstore_clear(k, s,
                                           "preserve-no-restart");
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
              strcmp(s->restart, "on-success") &&
              strcmp(s->restart, "on-watchdog") &&
              strcmp(s->restart, "on-abnormal") &&
              strcmp(s->restart, "on-abort") && !s->stopping)
              uk_init_logf("service %s Restart=%s unsupported, "
                           "treated as no", s->name, s->restart);
          { int was_stopping = s->stopping;
            s->state = success ? (s->remain ? 1 : 0) : 2;
            if (was_stopping) s->state = 0;
            s->main_pid = 0; s->stopping = 0;
            if (s->fdstore_preserve == 2)
                uk_svc_fdstore_clear(k, s, "preserve-no-exit");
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
/* phase29 INVOCATION_ID: 每次主进程启动生成新 128bit
 * 小写 hex (同 systemd sd_id128 口径); 熵源 /dev/urandom,
 * 失败退化 clock/pid/计数 xorshift (登记, 不假装强熵)。 */
static void uk_svc_new_invocation(uk_svc *s, uint32_t pid) {
    static unsigned counter;
    uint8_t b[16]; int i, got = 0;
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) { got = fread(b, 1, 16, f) == 16; fclose(f); }
    if (!got) {
        uint64_t x = (uint64_t)uk_svc_now_ms() * 2654435761u ^
                     ((uint64_t)pid << 32) ^ (++counter * 40503u);
        for (i = 0; i < 16; i++) {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            b[i] = (uint8_t)x;
        }
    } else counter++;
    /* 混入计数防同熵重复 (urandom 正常时不损随机性口径) */
    b[15] ^= (uint8_t)counter; b[14] ^= (uint8_t)(counter >> 8);
    for (i = 0; i < 16; i++)
        snprintf(s->invocation_id + i * 2, 3, "%02x", b[i]);
    s->invocation_id[32] = 0;
}
static int uk_svc_spawn(uk_kernel *k, uk_svc *s, const char *cmd,
                        int kind) {
    uk_proc *ch = NULL, *main_p = &k->procs[0];
    uk_svc_arg *a; pthread_t thr; int i; int32_t logfi;
    char logpath[160];
    if (!cmd[0]) return -1;
    /* MM-UAF-fix: 快照源必须是当前进程自己的 mm。onexit/
     * mainmon/restart 线程只 proc_switch 时 k 可能仍指已退
     * fork 子缓冲, 下方 lift/sparse-copy/apply 即 UAF。 */
    { uk_proc *cur = uk_proc_find(k, k->cur_pid);
      if (!cur || k->mm_owner != cur->pid || !uk_mm_belongs(k, cur))
          uk_mm_switch(k, cur ? cur->pid : 1000); }
    for (i = 0; i < UK_NPROC; i++)
        if (!k->procs[i].used) { ch = &k->procs[i]; break; }
    if (!ch) return -1;
    snprintf(logpath, sizeof(logpath), "/var/log/%s.log", s->name);
    logfi = uk_init_memfs_file(k, logpath, 0);
    { uk_proc saved = *main_p; *ch = saved; }
    ch->used = 1; ch->state = 1; ch->pid = uk_pid_alloc(k);
    if (!ch->pid) { ch->used = 0; return -1; } /* phase7 pid_max */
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
    ch->mm_lifted = 0; ch->mm_applied = 0; ch->mm_lift_perm = 0;
    { int gi; for (gi = 0; gi < UK_NGTHR; gi++)
        if (!k->gthr[gi].used || !k->gthr[gi].alive) {
            k->gthr[gi].used = 1; k->gthr[gi].alive = 1;
            k->gthr[gi].tid = ch->pid; k->gthr[gi].pid = ch->pid;
            k->gthr[gi].clear_addr = 0;
            k->gthr[gi].robust_head = 0; k->gthr[gi].robust_off = 0;
            k->gthr[gi].comm[0] = 0; /* rootfs-boot phase18 槽复用 */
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
    if (kind == 0 && s->fdstore_n > 0) {
        /* phase34: 存 fd 装入下代主进程 fd 3.. (另 +ref,
         * store 本体保留跨 restart), 清 CLOEXEC 保 exec 后
         * 可见 (同 systemd LISTEN_FDS 面)。 */
        int fi;
        for (fi = 0; fi < s->fdstore_n; fi++) {
            ch->fds[3 + fi] = s->fdstore[fi];
            ch->fds[3 + fi].flags &= ~0x80000u;
            uk_fd_obj_ref(k, &ch->fds[3 + fi], 1);
            if (ch->fds[3 + fi].ofd >= 0)
                k->ofds[ch->fds[3 + fi].ofd].ref++;
        }
        uk_init_logf("service %s fdstore passed %d fd(s) "
                     "to main pid=%u at fd 3..",
                     s->name, s->fdstore_n, ch->pid);
    }
    if (kind == 0) {
        s->state = 1; s->main_pid = ch->pid; s->stopping = 0;
        s->exit_status = 0;
        s->main_exited = 0; s->main_exit_ec = 0;
        s->main_exit_pid = 0;
        s->forking_done = 0; s->fork_cand_n = 0;
        s->fork_parent = !strcmp(s->type, "forking")
                             ? ch->pid : 0;
        s->notify_ready = 0; s->watchdog_fired = 0;
        /* notify_status 在 uk_svc_start 入口清 (phase30:
         * ExecStartPre helper 的 STATUS= 不被主 spawn 抹掉) */
        s->result[0] = 0;
        s->extend_until_ms = 0;
        /* invocation_id 在 uk_svc_start 入口生成 (phase31:
         * ExecStartPre helper 与 journal 行同代同值) */
        s->last_watchdog_ms = uk_svc_now_ms();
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
    if (kind == 0 && s->watchdog_ms > 0) {
        uk_wd_arg *wa = (uk_wd_arg *)xmalloc(sizeof(*wa));
        pthread_t wth;
        wa->k = k; wa->svc = (int)(s - uk_svcs); wa->pid = ch->pid;
        if (pthread_create(&wth, NULL, uk_svc_watchdog_thread,
                           wa) == 0)
            pthread_detach(wth);
        else {
            free(wa);
            uk_init_logf("service %s watchdog monitor spawn "
                         "failed", s->name);
        }
    }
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
/* phase30 停止宽限等待: 截止取 max(now+ms, extend_until_ms),
 * 且等待中服务再发 EXTEND_TIMEOUT_USEC 动态顺延 (notify
 * dispatcher 在 yield 释放锁期间可进)。超时返回 -1。 */
static int uk_svc_wait_main_extend_ms(uk_kernel *k, uk_svc *s,
                                      int ms) {
    int64_t deadline = uk_svc_now_ms() + ms;
    while (s->main_pid) {
        int64_t now = uk_svc_now_ms();
        if (now > deadline && now > s->extend_until_ms) break;
        uk_svc_yield_ms(k);
    }
    return s->main_pid ? -1 : 0;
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
static void uk_svc_fdstore_clear(uk_kernel *k, uk_svc *s,
                                 const char *why);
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
        if (o->fdstore_preserve != 1)
            uk_svc_fdstore_clear(k, o, "conflicts");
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
/* phase34: 清 FD store 并释放存 fd 引用 (stop/shutdown/
 * FDSTOREREMOVE 共用单条释放口径)。 */
static void uk_svc_fdstore_release_one(uk_kernel *k, uk_fd *f) {
    uk_fd_obj_ref(k, f, -1);
    uk_ofd_unref(k, f->ofd);
    memset(f, 0, sizeof(*f));
}
static void uk_svc_fdstore_clear(uk_kernel *k, uk_svc *s,
                                 const char *why) {
    int i;
    if (!s->fdstore_n) return;
    for (i = 0; i < s->fdstore_n; i++)
        uk_svc_fdstore_release_one(k, &s->fdstore[i]);
    uk_init_logf("service %s fdstore cleared %d fd(s) (%s)",
                 s->name, s->fdstore_n, why);
    s->fdstore_n = 0;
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
    if (s->start_limit_burst > 0 &&
        s->start_limit_interval_ms > 0) {
        /* 启动限流: 窗口内已启动次数达 burst 拒绝 (含自动
         * 重启拉起与手动 start, 同 systemd); 本次计入窗口 */
        int64_t now = uk_svc_now_ms(); int i, cnt = 0;
        for (i = 0; i < s->start_hist_n; i++)
            if (now - s->start_hist[i] <
                s->start_limit_interval_ms) cnt++;
        if (cnt >= s->start_limit_burst) {
            s->state = 2;
            uk_init_logf("service %s start request repeated too "
                         "quickly (StartLimitBurst=%d in %dms): "
                         "refusing", s->name,
                         s->start_limit_burst,
                         s->start_limit_interval_ms);
            if (s->start_limit_action[0] &&
                strcmp(s->start_limit_action, "none"))
                uk_init_logf("service %s StartLimitAction=%s: "
                             "registered only, not executed",
                             s->name, s->start_limit_action);
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
        if (s->start_hist_n == 16) {
            memmove(s->start_hist, s->start_hist + 1,
                    sizeof(s->start_hist) - sizeof(int64_t));
            s->start_hist_n = 15;
        }
        s->start_hist[s->start_hist_n++] = now;
    }
    s->starting = 1; s->onfailure_fired = 0; s->onsuccess_fired = 0;
    s->remain_main_pid = 0; s->remain_pgid = 0; /* phase40 新代清快照 */
    s->notify_status[0] = 0; /* 新代清状态, Exec*Pre 可再设 */
    s->notify_errno = 0; /* phase33 新代清 ERRNO */
    s->notify_buserror[0] = 0; /* phase34 新代清 BUSERROR */
    /* phase31: 新代 invocation 在 start 入口生成, 本代
     * ExecCondition/ExecStartPre helper 环境与 journal 行
     * 绑定同值 (此前主 spawn 才生成, pre helper 无此 env,
     * 启动前日志行误绑上一代) */
    uk_svc_new_invocation(s, 0);
    uk_svc_inv_hist_record(k, s); /* phase32 stdout 代次偏移 */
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
    if (rc == 0 && !strcmp(s->type, "notify")) {
        /* Type=notify: 等 systemd-notify READY=1 (TimeoutStartSec
         * 显式值; 未设 10s 有界登记, 非 systemd 默认 90s;
         * infinity 等到主进程退出/stop)。主进程就绪前退出
         * 且未在重启回环 = 启动失败。等待走 yield 释放锁,
         * 服务线程/notify dispatcher 才能进内核。 */
        int64_t t0 = uk_svc_now_ms();
        int limit = s->timeout_start_ms > 0
                        ? s->timeout_start_ms
                        : (s->timeout_start_ms < 0 ? -1 : 10000);
        while (!s->notify_ready && !s->stopping) {
            if (!s->main_pid && s->state != 1) break;
            if (limit >= 0 && uk_svc_now_ms() - t0 > limit &&
                uk_svc_now_ms() > s->extend_until_ms) break;
            uk_svc_yield_ms(k);
        }
        if (!s->notify_ready) {
            uk_proc *pr = s->main_pid
                              ? uk_proc_find(k, s->main_pid) : NULL;
            uint32_t mp0 = s->main_pid;
            uint32_t mpg = (pr && pr->pgid > 1) ? pr->pgid : mp0;
            uk_init_logf("service %s start timeout waiting for "
                         "READY=1 (Type=notify)", s->name);
            s->stopping = 1;
            if (pr && pr->state != 3)
                uk_sig_send(k, pr, s->kill_signal);
            uk_svc_wait_main_ms(k, s, 5000);
            /* phase39: 启动失败剩余清理同 KillMode 口径 */
            if (mp0) uk_svc_cleanup_remaining(
                         k, s, mp0, mpg, 1, "notify-timeout");
            s->state = 2; s->stopping = 0; s->starting = 0;
            snprintf(s->result, sizeof(s->result), "timeout");
            uk_svc_fire_onfailure(k, s);
            return -1;
        }
        uk_init_logf("service %s ready (READY=1)", s->name);
    }
    if (rc == 0 && !strcmp(s->type, "forking")) {
        /* phase36: start 等父进程退出并换主 daemon
         * (TimeoutStartSec 显式值; 未设 10s 有界登记同
         * notify 口径; infinity 等到换主/失败/stop)。
         * 父失败/换主失败已由服务线程转 failed。 */
        int64_t t0 = uk_svc_now_ms();
        int limit = s->timeout_start_ms > 0
                        ? s->timeout_start_ms
                        : (s->timeout_start_ms < 0 ? -1 : 10000);
        while (!s->forking_done && s->state == 1 &&
               s->main_pid && !s->stopping) {
            if (limit >= 0 && uk_svc_now_ms() - t0 > limit &&
                uk_svc_now_ms() > s->extend_until_ms) break;
            uk_svc_yield_ms(k);
        }
        if (!s->forking_done) {
            if (s->state == 1 && s->main_pid && !s->stopping) {
                uk_proc *pr = uk_proc_find(k, s->main_pid);
                uint32_t mp0 = s->main_pid;
                uint32_t mpg = (pr && pr->pgid > 1)
                                   ? pr->pgid : mp0;
                uk_init_logf("service %s start timeout waiting "
                             "for forking parent exit",
                             s->name);
                s->stopping = 1;
                if (pr && pr->state != 3)
                    uk_sig_send(k, pr, s->kill_signal);
                uk_svc_fork_kill_cands(k, s,
                                       "forking-start-timeout");
                uk_svc_wait_main_ms(k, s, 5000);
                /* phase39: 候选外组剩余同 KillMode 清理 */
                uk_svc_cleanup_remaining(
                    k, s, mp0, mpg, 1, "forking-timeout");
                s->state = 2; s->stopping = 0;
                snprintf(s->result, sizeof(s->result),
                         "timeout");
                uk_svc_fire_onfailure(k, s);
            }
            s->starting = 0;
            return -1;
        }
        uk_init_logf("service %s forking ready (daemon "
                     "pid=%u)", s->name, s->main_pid);
    }
    if (rc == 0 && s->exec_post[0]) {
        int prc = uk_svc_run_multi(k, s, s->exec_post,
                                   "ExecStartPost", 0);
        if (prc != 0) {
            uk_proc *pr = s->main_pid ? uk_proc_find(k, s->main_pid)
                                       : NULL;
            uint32_t mp0 = s->main_pid;
            uint32_t mpg = (pr && pr->pgid > 1) ? pr->pgid : mp0;
            s->stopping = 1;
            if (pr && pr->state != 3) uk_sig_send(k, pr, s->kill_signal);
            uk_svc_wait_main_exit(k, s);
            /* phase39: 启动失败剩余清理同 KillMode 口径 */
            if (mp0) uk_svc_cleanup_remaining(
                         k, s, mp0, mpg, 1, "execstartpost-failed");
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
/* phase37 KillMode 组收集 (cgroup 近似): 主进程 + 同 pgid
 * 进程 (服务 spawn 独立 session/pgid, 子进程默认继承) +
 * 主进程血统后代 (setpgid 子进程主存活时可达) + forking
 * 候选 daemon; 排除 shell/pid1/本服务 helper/他服务
 * 主/helper。setsid 后主进程先退的孤儿无载体可达, 登记
 * 边界不冒充 cgroup 全员。 */
static int uk_svc_group_pids(uk_kernel *k, uk_svc *s,
                             uint32_t main_pid, uint32_t main_pgid,
                             uint32_t *out, int max) {
    int i, j, n = 0;
    for (i = 0; i < UK_NPROC && n < max; i++) {
        uk_proc *pr = &k->procs[i];
        int in = 0, depth;
        uint32_t walk;
        if (!pr->used || pr->state == 3 || pr->pid <= 1 ||
            pr->pid == 1000 || pr->pid == s->helper_pid)
            continue;
        for (j = 0; j < UK_NSVC; j++)
            if (uk_svcs[j].used && &uk_svcs[j] != s &&
                (uk_svcs[j].main_pid == pr->pid ||
                 uk_svcs[j].helper_pid == pr->pid))
                break;
        if (j < UK_NSVC) continue;
        if (pr->pid == main_pid) in = 1;
        else if (main_pgid > 1 && pr->pgid == main_pgid) in = 1;
        else {
            for (j = 0; j < s->fork_cand_n; j++)
                if (s->fork_cand[j] == pr->pid) in = 1;
            walk = pr->pid;
            for (depth = 0; !in && depth < 32 && walk > 1;
                 depth++) {
                uk_proc *wp = uk_proc_find(k, walk);
                if (!wp) break;
                walk = wp->ppid;
                if (walk == main_pid) in = 1;
            }
        }
        if (in) out[n++] = pr->pid;
    }
    return n;
}
static int uk_svc_kill_group(uk_kernel *k, uk_svc *s,
                             uint32_t main_pid, uint32_t main_pgid,
                             int sig, int include_main,
                             const char *why) {
    uint32_t pids[64]; int n, i, sent = 0;
    n = uk_svc_group_pids(k, s, main_pid, main_pgid, pids, 64);
    for (i = 0; i < n; i++) {
        uk_proc *pr;
        if (!include_main && pids[i] == main_pid) continue;
        pr = uk_proc_find(k, pids[i]);
        if (pr && pr->state != 3) {
            uk_sig_send(k, pr, sig); sent++;
        }
    }
    if (sent)
        uk_init_logf("service %s KillMode=%s sent signal %d "
                     "to %d process(es) (%s)", s->name,
                     s->kill_mode, sig, sent, why);
    return sent;
}
/* phase37 组等待: 主进程退出且组内无剩余进程才算停完
 * (mixed/control-group 子进程忽略 KillSignal 时等到
 * TimeoutStopSec 截止再 FinalKillSignal 升级, 同 systemd
 * cgroup 空判定近似); EXTEND 延期同口径顺延。 */
static int uk_svc_wait_group_extend_ms(uk_kernel *k, uk_svc *s,
                                       uint32_t main_pid,
                                       uint32_t main_pgid,
                                       int ms) {
    int64_t deadline = uk_svc_now_ms() + ms;
    for (;;) {
        uint32_t pids[64]; int n; int64_t now;
        n = uk_svc_group_pids(k, s, main_pid, main_pgid,
                              pids, 64);
        if (!s->main_pid && n == 0) return 0;
        now = uk_svc_now_ms();
        if (now > deadline && now > s->extend_until_ms)
            return -1;
        uk_svc_yield_ms(k);
    }
}
/* phase39 组剩余计数 (排除主进程本身) */
static int uk_svc_group_remaining(uk_kernel *k, uk_svc *s,
                                  uint32_t main_pid,
                                  uint32_t main_pgid) {
    uint32_t pids[64]; int n, i, rem = 0;
    n = uk_svc_group_pids(k, s, main_pid, main_pgid, pids, 64);
    for (i = 0; i < n; i++)
        if (pids[i] != main_pid) rem++;
    return rem;
}
/* phase39 主进程退出/启动失败后剩余进程清理: 此前主退
 * 子进程成孤儿存活 (watchdog SIGABRT 即退同面)。
 * KillMode=control-group/mixed: 剩余收 KillSignal, 宽限
 * (TimeoutStopSec 显式值, 未设 5s 登记同 watchdog 宽限
 * 口径, EXTEND 顺延) 后仍活收 FinalKillSignal
 * (SendSIGKILL=no 不升级, 日志明说); process/none
 * 剩余存活只登记。force=启动失败面 (stopping 已置,
 * stop 组面未跑); 非 force 且 stopping 时 stop 面已
 * 负责组清理, 不重复。等待走 yield 释放锁 (tls 切
 * shell 防 resume 到已退主 mm), 有界不死等。 */
static void uk_svc_cleanup_remaining(uk_kernel *k, uk_svc *s,
                                     uint32_t main_pid,
                                     uint32_t main_pgid,
                                     int force, const char *why) {
    int rem, grace_ms;
    int64_t deadline;
    uint32_t saved_tls;
    if (!force && s->stopping) return;
    rem = uk_svc_group_remaining(k, s, main_pid, main_pgid);
    if (rem == 0) return;
    if (!strcmp(s->kill_mode, "process") ||
        !strcmp(s->kill_mode, "none")) {
        uk_init_logf("service %s KillMode=%s: %d remaining "
                     "process(es) left running (%s)",
                     s->name, s->kill_mode, rem, why);
        return;
    }
    uk_init_logf("service %s main exited: sending "
                 "KillSignal %d to %d remaining process(es) "
                 "(%s)", s->name, s->kill_signal, rem, why);
    uk_svc_kill_group(k, s, main_pid, main_pgid,
                      s->kill_signal, 0, why);
    grace_ms = s->timeout_stop_ms > 0 ? s->timeout_stop_ms
                                      : 5000;
    saved_tls = uk_tls_pid; uk_tls_pid = 1000;
    deadline = uk_svc_now_ms() + grace_ms;
    while (uk_svc_group_remaining(k, s, main_pid, main_pgid)
           > 0) {
        int64_t now = uk_svc_now_ms();
        if (now > deadline && now > s->extend_until_ms) break;
        uk_svc_yield_ms(k);
    }
    rem = uk_svc_group_remaining(k, s, main_pid, main_pgid);
    if (rem > 0 && s->send_sigkill) {
        uk_init_logf("service %s cleanup grace expired: "
                     "sending FinalKillSignal %d to %d "
                     "remaining process(es) (%s)",
                     s->name, s->final_kill_signal, rem, why);
        uk_svc_kill_group(k, s, main_pid, main_pgid,
                          s->final_kill_signal, 0, why);
        deadline = uk_svc_now_ms() + 5000;
        while (uk_svc_group_remaining(k, s, main_pid,
                                      main_pgid) > 0 &&
               uk_svc_now_ms() <= deadline)
            uk_svc_yield_ms(k);
        rem = uk_svc_group_remaining(k, s, main_pid, main_pgid);
        if (rem > 0)
            uk_init_logf("service %s cleanup: %d process(es) "
                         "still running after FinalKillSignal "
                         "(%s)", s->name, rem, why);
    } else if (rem > 0) {
        uk_init_logf("service %s cleanup grace expired: "
                     "SendSIGKILL=no, %d process(es) left "
                     "running (%s)", s->name, rem, why);
    }
    uk_tls_pid = saved_tls;
}
static int uk_svc_stop2(uk_kernel *k, uk_svc *s, int run_execstop) {
    uk_proc *pr;
    uint32_t main_pid0, main_pgid;
    int group_mode;
    if (s->state != 1) { s->state = 0; return 0; }
    s->stopping = 1;
    /* phase40: RemainAfterExit 主已退 main_pid=0, 用 remain
     * 快照作组面载体 (旧主 pid/pgid), stop 才能达剩余
     * 子进程; 无快照维持旧口径。 */
    main_pid0 = s->main_pid ? s->main_pid : s->remain_main_pid;
    pr = s->main_pid ? uk_proc_find(k, s->main_pid) : NULL;
    main_pgid = (pr && pr->pgid > 1) ? pr->pgid
                : (!s->main_pid && s->remain_pgid > 1)
                      ? s->remain_pgid : main_pid0;
    group_mode = !strcmp(s->kill_mode, "control-group") ||
                 !strcmp(s->kill_mode, "mixed");
    uk_init_logf("service %s stopping pid=%u", s->name, s->main_pid);
    if (run_execstop && s->exec_stop[0]) {
        /* 多行 ExecStop 跑完余行 (mode=2), 失败不阻断 SIGTERM */
        if (uk_svc_run_multi(k, s, s->exec_stop, "ExecStop", 2) != 0)
            uk_init_logf("service %s ExecStop had failures", s->name);
    }
    if (!strcmp(s->kill_mode, "none")) {
        /* KillMode=none: 只跑 ExecStop, 不发任何信号;
         * 单元转 inactive 进程存活 (systemd 同口径),
         * 主进程后退由 former-main 分支清槽 */
        uk_init_logf("service %s KillMode=none: no signal "
                     "sent, processes left running", s->name);
        if (run_execstop && s->exec_stop_post[0]) {
            if (uk_svc_run_multi(k, s, s->exec_stop_post,
                                 "ExecStopPost", 2) != 0)
                uk_init_logf("service %s ExecStopPost had "
                             "failures", s->name);
        }
        if (run_execstop) {
            s->state = 0; s->main_pid = 0; s->stopping = 0;
            s->remain_main_pid = 0; s->remain_pgid = 0;
        }
        return 0;
    }
    if (!strcmp(s->kill_mode, "control-group")) {
        if (uk_svc_kill_group(k, s, main_pid0, main_pgid,
                              s->kill_signal, 1, "stop") == 0 &&
            !s->main_pid) {
            s->state = 0; s->stopping = 0;
        }
    } else {
        /* process/mixed: KillSignal 只给主进程 */
        pr = s->main_pid ? uk_proc_find(k, s->main_pid) : NULL;
        if (pr && pr->state != 3) {
            uk_sig_send(k, pr, s->kill_signal);
            uk_init_logf("service %s KillMode=%s sent signal "
                         "%d to main pid=%u", s->name,
                         s->kill_mode, s->kill_signal,
                         s->main_pid);
        } else if (!s->main_pid) {
            s->state = 0; s->stopping = 0;
        }
    }
    /* RestartSec 延迟中 main_pid 仍在但进程已退: 线程回环顶
     * 见 stopping 取消重启并清 main_pid, 下面等待覆盖 */
    if (run_execstop) {
        /* TimeoutStopSec 显式设置: 超时升级
         * FinalKillSignal (默认 SIGKILL; SendSIGKILL=no
         * 不升级); 未设/infinity 保持旧 10s 有界等待不
         * 升级, 如实登记。phase30: 截止取
         * max(TimeoutStopSec, EXTEND_TIMEOUT_USEC 延期)。
         * phase37: group_mode 等组空 (主退子进程残留亦
         * 等到截止), 升级发组内剩余 (mixed/control-
         * group) 或只主进程 (process)。 */
        if (s->timeout_stop_ms > 0) {
            int wrc = group_mode
                ? uk_svc_wait_group_extend_ms(k, s, main_pid0,
                                              main_pgid,
                                              s->timeout_stop_ms)
                : uk_svc_wait_main_extend_ms(k, s,
                                             s->timeout_stop_ms);
            if (wrc != 0) {
                if (s->send_sigkill &&
                    (s->final_kill_signal != s->kill_signal ||
                     group_mode)) {
                    uk_init_logf("service %s stop timeout %dms: "
                                 "sending FinalKillSignal %d",
                                 s->name, s->timeout_stop_ms,
                                 s->final_kill_signal);
                    if (group_mode)
                        uk_svc_kill_group(k, s, main_pid0,
                                          main_pgid,
                                          s->final_kill_signal,
                                          1, "stop-timeout");
                    else {
                        pr = s->main_pid
                                 ? uk_proc_find(k, s->main_pid)
                                 : NULL;
                        if (pr && pr->state != 3)
                            uk_sig_send(k, pr,
                                        s->final_kill_signal);
                    }
                    if ((group_mode
                             ? uk_svc_wait_group_extend_ms(
                                   k, s, main_pid0, main_pgid,
                                   5000)
                             : uk_svc_wait_main_ms(k, s, 5000))
                            != 0)
                        uk_init_logf("service %s final-kill "
                                     "wait timeout pid=%u",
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
    /* phase40: remain 快照面无 svc 线程转状态, stop 收尾
     * 自行转 inactive 并清快照 (KillMode=none 上面已 return
     * 同口径清; process 子存活亦转 inactive 同 systemd) */
    if (!s->main_pid && s->remain_main_pid) {
        s->state = 0; s->stopping = 0;
        s->remain_main_pid = 0; s->remain_pgid = 0;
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
    if (!strcmp(s->type, "forking") || s->pid_file[0])
        uk_init_outf(k, "   Type: %s PIDFile=%s\n", s->type,
                     s->pid_file);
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
                    "KillSignal=%d KillMode=%s "
                    "FinalKillSignal=%d TimeoutStopSec=%dms "
                    "SendSIGKILL=%s\n", s->restart, s->restart_ms,
                 s->kill_signal, s->kill_mode,
                 s->final_kill_signal, s->timeout_stop_ms,
                 s->send_sigkill ? "yes" : "no");
    if (s->start_limit_burst > 0 || s->restart_steps > 0 ||
        s->restart_max_delay_ms > 0)
        uk_init_outf(k, "   StartLimitBurst=%d "
                        "StartLimitIntervalSec=%dms "
                        "RestartSteps=%d RestartMaxDelaySec=%dms "
                        "NRestarts=%d\n",
                     s->start_limit_burst,
                     s->start_limit_interval_ms, s->restart_steps,
                     s->restart_max_delay_ms, s->restarts);
    if (s->watchdog_ms > 0 || !strcmp(s->type, "notify"))
        uk_init_outf(k, "   WatchdogSec=%dms NotifyAccess=%s "
                        "Ready=%s Status: %s\n",
                     s->watchdog_ms, s->notify_access,
                     s->notify_ready ? "yes" : "no",
                     s->notify_status);
    if (s->notify_errno)
        uk_init_outf(k, "   Errno=%d\n", s->notify_errno);
    if (s->notify_buserror[0])
        uk_init_outf(k, "   BusError=%s\n", s->notify_buserror);
    if (s->fdstore_max > 0 || s->fdstore_n > 0)
        uk_init_outf(k, "   FileDescriptorStoreMax=%d "
                        "FileDescriptorStorePreserve=%s "
                        "FDStoreCount=%d\n",
                     s->fdstore_max,
                     s->fdstore_preserve == 1 ? "yes" :
                     s->fdstore_preserve == 2 ? "no" : "restart",
                     s->fdstore_n);
    if (s->success_exit[0])
        uk_init_outf(k, "   SuccessExitStatus: %s\n",
                     s->success_exit);
    if (s->config_invalid[0])
        uk_init_outf(k, "   InvalidConfig: %s\n", s->config_invalid);
    if (s->state == 2)
        uk_init_outf(k, "   Result: %s status=%d\n",
                     s->result[0] ? s->result : "exit-code",
                     s->exit_status);
}

/* ---- dispatcher: restorecon (phase62/63/64 机制线清单 3) ----
 * guest 命令面: restorecon [-RnvFiD0] [-e dir]... [-f file]...
 *               [-o file] [--] path...
 * -R 递归后代, -n dry 只计数不落标, -v 逐条报 old->new;
 * phase63 余面: -F 强制重打已一致条目并跟随根符号链接
 * (memfs 链接链解析到目标再打标, 悬空链接打链接本身并
 * 登记), -e dir 排除子树 (可重复, -eDIR/--exclude[=]DIR),
 * -i 忽略不存在路径 (不报错 rc=0, missing 计数仍登记);
 * phase64 余面: -f file 从 guest 文件逐行读 root 路径
 * (可重复, 空行跳过, 文件不存在确定失败 rc=1 不打标),
 * -o file 把 changed 路径
 * 逐行写 guest 文件 (截断重写, dry 时即 would-change
 * 清单, 同真工具 -n -o 口径; 缓冲溢出计数登记不静默
 * 截断), -D 处理完报 progress 100% processed=N
 * (单次 apply 无中间百分比, 不伪造进度);
 * phase65 余面: -f - 从 guest fd0 真读列表 (pipe 排空至
 * 写端全关/file/hostfile 按 fd 偏移推进/devnull 与裸
 * stdio 为 EOF 空表; tty stdin 同步 dispatcher 无行编辑/
 * EOF 面, 确定失败不吃 type-ahead 不伪造; 超 8KiB 上限
 * 响亮失败不截断), -0/--null 列表 NUL 分隔 (-f 输入
 * 精确路径不剥空白, -o 输出条目以 \0 分隔同真工具);
 * phase66 余面: -f 文件超 8KiB 与 stdin 统一响亮失败
 * 不截断; rootfs 下层条目 copy-up 落显式标 (apply 面,
 * copyup/copyup_skipped 计数登记, dry 只预览);
 * phase67 余面: -f - socket fd0 真读 (stream 排空至对端
 * EOF/shutdown_rd, dgram/netlink 排空现有数据报后返回
 * 不等后续报, AF_INET hostfd 转发 recv 至 EOF; listening/
 * 未连接 stream 响亮失败; O_NONBLOCK 只排空现有数据),
 * tty slave stdin 行读 (canonical 行队列 + ^D EOF 标记/
 * master 关闭 EOF, console raw 懒投递逐行喂入, 有界等待
 * 10s 超时响亮失败; master fd0 响亮失败不读终端输出);
 * phase68 余面: dispatcher 拦截收窄 (见
 * uk_restorecon_dispatch_target: 仅解析目标为精确 stub
 * 内容时自答, 真文件/缺失/已删 stub 放行真 execve,
 * argv[0] 冒充不拦截);
 * 长选项 --recursive/--nochange/--verbose/--force/--ignore/
 * --progress/--null/--file[=]/--output[=]。
 * phase72 机制线清单 3 真工具参数面对账 (restorecon(8)):
 * 此前 -D 误作 progress, 真义 -p progress (与 -v 互斥),
 * -D 为目录 specfile 摘要 (security.sehash 面, 本实现
 * SHA-256 hex 存 uk_file.sehash 会话内, 命中跳过该 root,
 * 成功后存/更新; -I 忽略摘要强制检查并更新, -D/-I 互斥);
 * -r 递归别名, -h/-?/--help usage rc=0, -c 计数且
 * changed>=1 才 rc=0, -U 改 user/role/type 不改 range
 * (默认只改 type, -F 全量, 分部合并 uk_ctx_merge_restorecon),
 * -W selabel_stats 式模式统计, -m 不读 mounts 排除表
 * (guest 无此排除面, 行为同无 -m 登记 nomounts=1),
 * -T nthreads 校验登记 (执行单线程, 在 up to 口径内);
 * phase74 清单 6: RESTORECON_THREADS guest 环境面
 * (真工具 restorecon(8): 设默认线程数, -T 优先覆盖,
 * 无效值警告忽略不失败, 0=可用核数默认, 1=单线程;
 * 本实现 uk_kernel 状态非线程安全, 执行恒单线程
 * threads_exec=1 在 up to 口径内, 不假装真并行,
 * stats 登记 threads/threads_source)。
 * phase73 机制线清单 3: -j 硬链接跳过 (下层宿主 nlink>1
 * 普通文件不 copy-up/不落标, hard_skipped 计数; memfs
 * 硬链接副本语义 nlink 恒 1 登记), -x 不跨挂载 (挂载
 * 身份 uk_mount_id 与 root 不同跳过 xdev_skipped, root
 * 本身挂载点子树照常), sehash 随 persist meta 落盘
 * 重启保留 (旧 meta 无 sehash 读回为空)。
 * 相对路径按 guest cwd 归一 (词法折叠 ./..), 无路径/未知
 * 选项 usage 确定失败 rc=1 (同真工具参数面, 非 SELinux
 * 拒绝); 路径不存在逐条报 No such file 且 rc=1, 其余路径
 * 照常处理; guest 策略 absent 响亮登记 rc=1 不伪造落标。
 * 落标失败只计数 (sink_failed), 永不阻断 guest (只放行)。 */
typedef struct {
    uk_kernel *k; int verbose;
    char *buf; size_t len, cap;
    uint32_t entries, overflow;
    char sep; /* phase65: -o 条目分隔 '\n' 或 -0 时 '\0' */
} uk_rc_collect;
static void uk_restorecon_verbose_out(void *vctx, const char *path,
                                      const char *old_ctx,
                                      const char *new_ctx) {
    uk_rc_collect *c = (uk_rc_collect *)vctx;
    size_t pl = strlen(path);
    if (c->verbose)
        uk_init_outf(c->k, "restorecon: %s %s->%s\n", path,
                     old_ctx ? old_ctx : "(none)", new_ctx);
    if (c->buf) {
        if (c->len + pl + 2 <= c->cap) {
            memcpy(c->buf + c->len, path, pl);
            c->len += pl; c->buf[c->len++] = c->sep;
            c->buf[c->len] = 0; c->entries++;
        } else c->overflow++;
    }
}
static int uk_restorecon_norm(uk_kernel *k, const char *in,
                              char *out, size_t cap) {
    char joined[UK_PATH_CAP * 2];
    char *parts[128]; int np = 0; size_t len = 0; char *save = NULL;
    char *tok;
    if (in[0] == '/')
        snprintf(joined, sizeof(joined), "%s", in);
    else {
        uk_proc *p = uk_cur_proc(k);
        const char *cwd = (p && p->cwd[0]) ? p->cwd : "/";
        snprintf(joined, sizeof(joined), "%s/%s", cwd, in);
    }
    for (tok = strtok_r(joined, "/", &save); tok;
         tok = strtok_r(NULL, "/", &save)) {
        if (!strcmp(tok, ".")) continue;
        if (!strcmp(tok, "..")) { if (np) np--; continue; }
        if (np >= 128) return -1;
        parts[np++] = tok;
    }
    if (!np) { snprintf(out, cap, "/"); return 0; }
    out[0] = 0;
    for (len = 0; len < (size_t)np; len++) {
        size_t cur = strlen(out);
        if (cur + 1 + strlen(parts[len]) + 1 > cap) return -1;
        out[cur] = '/'; strcpy(out + cur + 1, parts[len]);
    }
    return 0;
}
/* phase65/67: -f - 真读 guest fd0 列表 (上限 cap-1 字节)。
 * pipe 排空至写端全关 (有界等待 10s, 超时/超限响亮失败
 * 不截断不伪造); file/hostfile 按 fd 偏移读并推进;
 * devnull/裸 stdio 为 EOF 空表 (同 read 口径);
 * phase67: socket fd0 (stream 至 EOF, dgram 排空现有报,
 * hostfd 转发至 EOF, listening/未连接响亮失败,
 * O_NONBLOCK 只排空现有), tty slave 行读 (canonical
 * ^D EOF 标记/master 关闭 EOF, console 逐行懒投递,
 * 有界等待; master 响亮失败); 其余 kind 不支持响亮
 * 失败。返回 0 成功 (*len_out 字节数), -1 失败
 * (*why 原因串)。失败前已消费的字节不回滚 (同真 read
 * 部分消费口径, 登记不伪造)。 */
static int uk_restorecon_read_stdin(uk_kernel *k, char *out,
                                    size_t cap, size_t *len_out,
                                    const char **why) {
    uk_fd *f = &k->fds[0];
    size_t len = 0;
    *len_out = 0; *why = "stdin unreadable";
    if (!f->used || (f->flags & 3) == 1 ||
        (f->flags & 0x200000u)) { *why = "stdin not open for reading"; return -1; }
    switch (f->kind) {
    case UK_FD_STDIO: case UK_FD_DEVNULL:
        if (f->kind == UK_FD_DEVNULL && f->dev == 1)
            { *why = "stdin is /dev/zero"; return -1; }
        out[0] = 0; return 0; /* EOF 空表 */
    case UK_FD_FILE: {
        uk_file *mf;
        if (f->file >= UK_NFILE) return -1;
        mf = &k->files[f->file];
        if (f->off < mf->len) {
            len = mf->len - f->off;
            if (len >= cap) { *why = "file list too large"; return -1; }
            memcpy(out, mf->data + f->off, len);
            f->off += (uint32_t)len; uk_fd_off_sync(k, 0);
        }
        break; }
    case UK_FD_HOSTFILE: {
        uk_hostfile *h;
        if (f->obj < 0 || f->obj >= UK_NHOSTF) return -1;
        h = &k->hostfiles[f->obj];
        if (h->gen) {
            if (f->off < h->gen_len) {
                len = h->gen_len - f->off;
                if (len >= cap) { *why = "file list too large"; return -1; }
                memcpy(out, h->gen + f->off, len);
                f->off += (uint32_t)len; uk_fd_off_sync(k, 0);
            }
        } else {
            ssize_t r = pread(h->hostfd, out, cap, f->off);
            if (r < 0) return -1;
            if ((size_t)r >= cap) { *why = "file list too large"; return -1; }
            len = (size_t)r;
            f->off += (uint32_t)len; uk_fd_off_sync(k, 0);
        }
        break; }
    case UK_FD_PIPE: {
        uk_pipe *pp; int waited_ms = 0;
        if (f->obj < 0 || f->obj >= UK_NPIPE) return -1;
        pp = &k->pipes[f->obj];
        for (;;) {
            if (pp->len) {
                uint32_t want = (uint32_t)(cap - 1 - len);
                if (pp->len > want) { *why = "file list too large"; return -1; }
                len += uk_ring_get(pp->buf, UK_PIPE_CAP, &pp->head,
                                   &pp->len, (uint8_t *)out + len,
                                   pp->len);
                continue;
            }
            if (pp->writers <= 0) break; /* EOF */
            if (waited_ms >= 10000)
                { *why = "stdin pipe wait timeout"; return -1; }
            /* dispatcher 持内核锁: 释放等待写端线程跑完关闭,
             * 醒后切回本进程 fd 上下文 (同 uk_svc_yield 口径),
             * 否则空 pipe 写端永不关闭自锁超时。 */
            uk_svc_yield_ms(k);
            waited_ms += 10;
            if (!f->used || f->kind != UK_FD_PIPE ||
                f->obj < 0 || &k->pipes[f->obj] != pp)
                { *why = "stdin changed while reading"; return -1; }
        }
        break; }
    case UK_FD_SOCK: {
        /* phase67: socket fd0 列表读。stream 排空接收段至
         * 对端 EOF (peer 全关/shutdown_wr) 或 shutdown_rd;
         * dgram/netlink 无 EOF 面, 排空现有数据报即返回
         * (后续报不读, 登记); AF_INET hostfd 转发 recv
         * 至对端关闭; listening/未连接 stream 响亮失败;
         * O_NONBLOCK 只排空现有数据不等待; 否则有界等待
         * 10s (yield 让对端线程发送/关闭, 同 pipe 口径),
         * 超时/超限响亮失败不截断。段内 SCM 传递 fd 无
         * ctrl 面接收, 按 recv 无 ctrl 口径关闭登记。 */
        uk_sock *s = uk_sock_of(k, f);
        int waited_ms = 0, nonblock = (f->flags & 0x800u) != 0;
        if (!s) { *why = "stdin socket invalid"; return -1; }
        if (s->listening)
            { *why = "stdin is a listening socket"; return -1; }
        if (s->type == 1 && !s->connected && s->hostfd < 0 &&
            !s->head)
            { *why = "stdin socket not connected"; return -1; }
        for (;;) {
            while (s->head && !s->head->len && !s->head->nfds) {
                uk_sockseg *z = s->head; /* 空段不冒充 EOF */
                s->head = z->next;
                if (!s->head) s->tail = NULL;
                free(z->data); free(z);
            }
            if (s->head) {
                uk_sockseg *seg = s->head;
                uint32_t avail = seg->len - seg->off;
                int i;
                if (avail > cap - 1 - len)
                    { *why = "file list too large"; return -1; }
                memcpy(out + len, seg->data + seg->off, avail);
                len += avail;
                for (i = 0; i < seg->nfds; i++) {
                    uk_fd_obj_ref(k, &seg->fds[i], -1);
                    uk_ofd_unref(k, seg->fds[i].ofd);
                }
                s->qbytes -= avail;
                s->head = seg->next;
                if (!s->head) s->tail = NULL;
                free(seg->data); free(seg);
                uk_service_waiters(k);
                continue;
            }
            if (s->hostfd >= 0) { /* AF_INET 转发面 */
                ssize_t r = recv(s->hostfd, out + len,
                                 cap - 1 - len, MSG_DONTWAIT);
                if (r > 0) {
                    len += (size_t)r;
                    if (len >= cap - 1) {
                        char probe;
                        if (recv(s->hostfd, &probe, 1,
                                 MSG_DONTWAIT | MSG_PEEK) > 0)
                            { *why = "file list too large";
                              return -1; }
                    }
                    continue;
                }
                if (r == 0) break; /* 对端关闭 EOF */
                if (errno != EAGAIN && errno != EWOULDBLOCK)
                    { *why = "stdin socket recv failed";
                      return -1; }
                if (s->type != 1) break; /* dgram 现有报排空 */
                if (nonblock) break;
            } else if (s->type != 1) {
                if (len || nonblock) break; /* 现有报排空 */
            } else if (s->shutdown_rd ||
                       (s->connected && uk_sock_peer_gone(k, s))) {
                break; /* EOF */
            } else if (nonblock) break;
            if (waited_ms >= 10000)
                { *why = "stdin socket wait timeout"; return -1; }
            uk_svc_yield_ms(k);
            waited_ms += 10;
            if (!f->used || f->kind != UK_FD_SOCK ||
                uk_sock_of(k, f) != s)
                { *why = "stdin changed while reading"; return -1; }
        }
        break; }
    case UK_FD_PTY_SLAVE: {
        /* phase67: tty slave stdin 行读。canonical 行队列
         * 逐字节排空, 行首 ^D EOF 标记消费后结束 (同 slave
         * read 口径), master 关闭且队列空为 EOF; console
         * raw 输入经 uk_console_feed 逐行懒投递 (只吃列表
         * 行与 ^D, 后续 shell 命令留在 raw 队列不吃
         * type-ahead); raw 模式无 EOF 标记, 至 master
         * 关闭; O_NONBLOCK 只排空现有行; 否则有界等待
         * 10s 超时响亮失败 (已消费行不回滚, 登记)。 */
        uk_tty *t;
        int waited_ms = 0, nonblock = (f->flags & 0x800u) != 0;
        int prev_nl = 1; /* 起始即行首 */
        if (f->obj < 0 || f->obj >= UK_NTTY ||
            !k->ttys[f->obj].used)
            { *why = "stdin terminal invalid"; return -1; }
        t = &k->ttys[f->obj];
        for (;;) {
            if (t->console) uk_console_feed(k);
            while (t->in_len) {
                uint8_t c;
                uk_ring_get(t->inq, sizeof(t->inq), &t->in_head,
                            &t->in_len, &c, 1);
                if ((t->tio.lflag & UK_TC_ICANON) && prev_nl &&
                    c == 0x04)
                    goto tty_done; /* ^D EOF 标记已消费 */
                if (len >= cap - 1)
                    { *why = "file list too large"; return -1; }
                out[len++] = (char)c;
                prev_nl = (c == '\n');
            }
            if (t->master_open <= 0) break; /* EOF */
            if (nonblock) break;
            if (waited_ms >= 10000)
                { *why = "stdin terminal wait timeout";
                  return -1; }
            uk_svc_yield_ms(k);
            waited_ms += 10;
            if (!f->used || f->kind != UK_FD_PTY_SLAVE ||
                f->obj < 0 || &k->ttys[f->obj] != t)
                { *why = "stdin changed while reading"; return -1; }
        }
      tty_done:
        break; }
    case UK_FD_PTY_MASTER:
        *why = "stdin is a terminal master"; return -1;
    default:
        *why = "stdin kind unsupported"; return -1;
    }
    out[len] = 0; *len_out = len;
    return 0;
}
/* phase65: 列表文本入 roots (换行分隔剥行尾空白同 phase64;
 * -0 时 NUL 分隔精确路径不剥)。空条目跳过; root 上限/
 * 路径过长响亮失败。text 就地改写。 */
static int uk_restorecon_add_list(uk_kernel *k, char *text,
                                  size_t tlen, int null_sep,
                                  char (*norm)[UK_PATH_CAP],
                                  const char **roots, int *nroots) {
    size_t pos = 0;
    while (pos < tlen) {
        char *line = text + pos; size_t ll = 0;
        while (pos + ll < tlen &&
               text[pos + ll] != (null_sep ? '\0' : '\n')) ll++;
        pos += ll + 1;
        if (!null_sep)
            while (ll && (line[ll - 1] == '\r' ||
                          line[ll - 1] == ' ' ||
                          line[ll - 1] == '\t'))
                ll--;
        line[ll] = 0;
        if (!ll) continue;
        if (*nroots >= 64 ||
            uk_restorecon_norm(k, line, norm[*nroots],
                               sizeof(norm[*nroots]))) {
            uk_init_outf(k, "restorecon: %s: path too long\n", line);
            return -1;
        }
        roots[*nroots] = norm[*nroots]; (*nroots)++;
    }
    return 0;
}
static int uk_restorecon_cmd(uk_kernel *k, char **argv,
                             char **envp, int *rc_out) {
    int recursive = 0, dry = 0, verbose = 0, force = 0, ignore = 0;
    int progress = 0, have_out = 0, null_sep = 0;
    int digest_mode = 0, help = 0, count_mode = 0, user_role = 0;
    int warn_stats = 0, nomounts = 0, threads = -1;
    const char *threads_source = "default";
    int skip_hard = 0, one_fs = 0; /* phase73 -j/-x */
    int i, nroots = 0, nexcl = 0, ninfile = 0, seen_dd = 0;
    const char *roots[64], *excl[16];
    char norm[64][UK_PATH_CAP], enorm[16][UK_PATH_CAP];
    char inorm[8][UK_PATH_CAP], onorm[UK_PATH_CAP];
    char *outbuf = NULL;
    uk_rc_collect collect;
    uk_restorecon_stats rs;
    uint32_t skipped = 0, missing = 0, excluded = 0;
    uint32_t copyup = 0, copyup_skipped = 0; /* phase66 */
    uint32_t pat_total = 0, pat_unmatched = 0;
    uint32_t digest_skipped = 0, digest_stored = 0;
    uint32_t hard_skipped = 0, xdev_skipped = 0;
    for (i = 1; argv[i]; i++) {
        const char *a = argv[i];
        if (!seen_dd && !strcmp(a, "--")) { seen_dd = 1; continue; }
        if (!seen_dd && a[0] == '-' && a[1] == '-' && a[2]) {
            const char *ev = NULL, *fv = NULL, *ov = NULL;
            if (!strcmp(a, "--recursive")) recursive = 1;
            else if (!strcmp(a, "--nochange")) dry = 1;
            else if (!strcmp(a, "--verbose")) verbose = 1;
            else if (!strcmp(a, "--force")) force = 1;
            else if (!strcmp(a, "--ignore")) ignore = 1;
            else if (!strcmp(a, "--progress")) progress = 1;
            else if (!strcmp(a, "--null")) null_sep = 1;
            else if (!strcmp(a, "--help")) help = 1;
            else if (!strcmp(a, "--skip-hard-links")) skip_hard = 1;
            else if (!strcmp(a, "--one-file-system")) one_fs = 1;
            else if (!strncmp(a, "--exclude=", 10)) ev = a + 10;
            else if (!strcmp(a, "--exclude")) {
                if (!argv[i + 1]) ev = "";
                else ev = argv[++i];
            } else if (!strncmp(a, "--file=", 7)) fv = a + 7;
            else if (!strcmp(a, "--file")) {
                if (!argv[i + 1]) fv = "";
                else fv = argv[++i];
            } else if (!strncmp(a, "--output=", 9)) ov = a + 9;
            else if (!strcmp(a, "--output")) {
                if (!argv[i + 1]) ov = "";
                else ov = argv[++i];
            } else {
                uk_init_outf(k, "restorecon: invalid option '%s'\n"
                                "usage: restorecon [-Rnv0] path... "
                                "[-rFiDIpcUmWjx] [-e dir] [-f file] "
                                "[-o file] [-T n]\n", a);
                *rc_out = 1; return 1;
            }
            if (ev) {
                if (!ev[0] || nexcl >= 16 ||
                    uk_restorecon_norm(k, ev, enorm[nexcl],
                                       sizeof(enorm[nexcl]))) {
                    uk_init_outf(k, "restorecon: %s: exclude "
                                    "path invalid\n", ev);
                    *rc_out = 1; return 1;
                }
                excl[nexcl] = enorm[nexcl]; nexcl++;
            }
            if (fv) {
                if (!fv[0] || ninfile >= 8 ||
                    (strcmp(fv, "-") &&
                     uk_restorecon_norm(k, fv, inorm[ninfile],
                                        sizeof(inorm[ninfile])))) {
                    uk_init_outf(k, "restorecon: %s: file list "
                                    "path invalid\n", fv);
                    *rc_out = 1; return 1;
                }
                if (!strcmp(fv, "-"))
                    snprintf(inorm[ninfile],
                             sizeof(inorm[ninfile]), "-");
                ninfile++;
            }
            if (ov) {
                if (!ov[0] ||
                    uk_restorecon_norm(k, ov, onorm,
                                       sizeof(onorm))) {
                    uk_init_outf(k, "restorecon: %s: output "
                                    "path invalid\n", ov);
                    *rc_out = 1; return 1;
                }
                have_out = 1;
            }
            continue;
        }
        if (!seen_dd && a[0] == '-' && a[1]) {
            int j, bad = 0;
            for (j = 1; a[j]; j++) {
                if (a[j] == 'R' || a[j] == 'r') recursive = 1;
                else if (a[j] == 'n') dry = 1;
                else if (a[j] == 'v') verbose = 1;
                else if (a[j] == 'F') force = 1;
                else if (a[j] == 'i') ignore = 1;
                else if (a[j] == 'p') progress = 1;
                else if (a[j] == 'D') {
                    if (digest_mode == 2) bad = 1;
                    else digest_mode = 1;
                }
                else if (a[j] == 'I') {
                    if (digest_mode == 1) bad = 1;
                    else digest_mode = 2;
                }
                else if (a[j] == 'h' || a[j] == '?') help = 1;
                else if (a[j] == 'c') count_mode = 1;
                else if (a[j] == 'U') user_role = 1;
                else if (a[j] == 'W') warn_stats = 1;
                else if (a[j] == 'm') nomounts = 1;
                else if (a[j] == 'j') skip_hard = 1;
                else if (a[j] == 'x') one_fs = 1;
                else if (a[j] == '0') null_sep = 1;
                else if (a[j] == 'T') {
                    const char *tv = a[j + 1] ? a + j + 1
                                              : argv[i + 1];
                    char *end = NULL;
                    long tvv = tv ? strtol(tv, &end, 10) : -1;
                    if (!tv || !tv[0] || !end || *end ||
                        tvv < 0 || tvv > 1024) {
                        uk_init_outf(k, "restorecon: invalid "
                                        "thread count '%s'\n",
                                     tv ? tv : "");
                        *rc_out = 1; return 1;
                    }
                    threads = (int)tvv;
                    if (!a[j + 1]) i++;
                    break;
                }
                else if (a[j] == 'e' || a[j] == 'f' ||
                         a[j] == 'o') {
                    const char *ev = a[j + 1] ? a + j + 1
                                              : argv[i + 1];
                    int ok = ev && ev[0];
                    if (ok && a[j] == 'e')
                        ok = nexcl < 16 &&
                            !uk_restorecon_norm(
                                k, ev, enorm[nexcl],
                                sizeof(enorm[nexcl]));
                    else if (ok && a[j] == 'f')
                        ok = ninfile < 8 &&
                            (!strcmp(ev, "-") ||
                             !uk_restorecon_norm(
                                 k, ev, inorm[ninfile],
                                 sizeof(inorm[ninfile])));
                    else if (ok)
                        ok = !uk_restorecon_norm(
                            k, ev, onorm, sizeof(onorm));
                    if (!ok) {
                        uk_init_outf(k, "restorecon: %s path "
                                        "invalid\n",
                                     a[j] == 'e' ? "exclude" :
                                     a[j] == 'f' ? "file list" :
                                                   "output");
                        *rc_out = 1; return 1;
                    }
                    if (a[j] == 'e') {
                        excl[nexcl] = enorm[nexcl]; nexcl++;
                    } else if (a[j] == 'f') {
                        if (!strcmp(ev, "-"))
                            snprintf(inorm[ninfile],
                                     sizeof(inorm[ninfile]), "-");
                        ninfile++;
                    }
                    else have_out = 1;
                    if (!a[j + 1]) i++;
                    break;
                }
                else bad = 1;
            }
            if (bad) {
                uk_init_outf(k, "restorecon: invalid option '%s'\n"
                                "usage: restorecon [-Rnv0] path... "
                                "[-rFiDIpcUmWjx] [-e dir] [-f file] "
                                "[-o file] [-T n]\n", a);
                *rc_out = 1; return 1;
            }
            continue;
        }
        if (nroots >= 64 ||
            uk_restorecon_norm(k, a, norm[nroots],
                               sizeof(norm[nroots]))) {
            uk_init_outf(k, "restorecon: %s: path too long\n", a);
            *rc_out = 1; return 1;
        }
        roots[nroots] = norm[nroots]; nroots++;
    }
    if (help) {
        uk_init_out(k, "usage: restorecon [-Rnv0] path... "
                       "[-rFiDIpcUmWjx] [-e dir] [-f file] "
                       "[-o file] [-T n]\n");
        *rc_out = 0; return 1;
    }
    if (progress && verbose) {
        uk_init_out(k, "restorecon: options -p and -v are "
                       "mutually exclusive\n");
        *rc_out = 1; return 1;
    }
    if (threads < 0) {
        /* phase74: RESTORECON_THREADS guest env (execve envp,
         * 非宿主 getenv); -T 已给定时不解析不警告 (覆盖);
         * 无效值警告忽略回默认 0, 空值静默忽略。 */
        const char *te = NULL;
        int ei;
        threads = 0;
        for (ei = 0; envp && envp[ei]; ei++)
            if (!strncmp(envp[ei], "RESTORECON_THREADS=", 19))
                te = envp[ei] + 19;
        if (te && te[0]) {
            char *end = NULL;
            long tvv = strtol(te, &end, 10);
            if (!end || *end || tvv < 0 || tvv > 1024)
                uk_init_outf(k, "restorecon: warning: ignoring "
                                "invalid RESTORECON_THREADS "
                                "'%s'\n", te);
            else { threads = (int)tvv; threads_source = "env"; }
        }
    } else threads_source = "option";
    for (i = 0; i < ninfile; i++) {
        /* -f 路径列表: guest 文件或 -f - fd0 真读 (phase65);
         * 换行分隔空行跳过, -0 时 NUL 分隔; 读失败确定
         * 失败 rc=1 不打标。 */
        char text[8192]; size_t tlen = 0;
        if (!strcmp(inorm[i], "-")) {
            const char *why = NULL;
            if (uk_restorecon_read_stdin(k, text, sizeof(text),
                                         &tlen, &why)) {
                uk_init_outf(k, "restorecon: -: file list path "
                                "invalid (%s)\n", why);
                *rc_out = 1; return 1;
            }
        } else {
            /* phase66: -f 文件超 8KiB 与 stdin 侧统一响亮
             * 失败不截断 (截断列表会静默漏打 root)。 */
            int truncated = 0;
            if (uk_init_read_guest_len2(k, inorm[i], text,
                                        sizeof(text), &tlen,
                                        &truncated)) {
                uk_init_outf(k, "restorecon: %s: cannot open "
                                "file list\n", inorm[i]);
                *rc_out = 1; return 1;
            }
            if (truncated) {
                uk_init_outf(k, "restorecon: %s: file list "
                                "too large\n", inorm[i]);
                *rc_out = 1; return 1;
            }
        }
        if (uk_restorecon_add_list(k, text, tlen, null_sep,
                                   norm, roots, &nroots)) {
            *rc_out = 1; return 1;
        }
    }
    if (!nroots) {
        uk_init_out(k, "usage: restorecon [-Rnv0] path... "
                       "[-rFiDIpcUmWjx] [-e dir] [-f file] "
                       "[-o file] [-T n]\n");
        *rc_out = 1; return 1;
    }
    if (force) {
        /* -F 跟随根符号链接: memfs 链接链解析到目标条目时
         * 以目标路径为 root 打标; 悬空/下层链接保留原 root
         * (打链接本身, 不伪造目标)。 */
        for (i = 0; i < nroots; i++) {
            char cur[UK_PATH_CAP];
            int32_t fi = uk_memfs_follow(k, roots[i], cur,
                                         sizeof(cur));
            if (fi >= 0 && strcmp(cur, roots[i]))
                snprintf(norm[i], sizeof(norm[i]), "%s", cur);
        }
    }
    memset(&collect, 0, sizeof(collect));
    collect.k = k; collect.verbose = verbose;
    collect.sep = null_sep ? '\0' : '\n';
    if (have_out) {
        collect.cap = 16384;
        outbuf = (char *)xmalloc(collect.cap);
        outbuf[0] = 0; collect.buf = outbuf;
    }
    if (uk_restorecon_vfs_apply_paths(
            k, dry, &rs, &skipped, roots, (uint32_t)nroots,
            recursive, &missing, excl, (uint32_t)nexcl, force,
            &excluded,
            (verbose || have_out) ? uk_restorecon_verbose_out
                                  : NULL,
            &collect, &copyup, &copyup_skipped,
            force ? 2 : (user_role ? 1 : 0), digest_mode,
            &pat_total, &pat_unmatched, &digest_skipped,
            &digest_stored, skip_hard, one_fs, &hard_skipped,
            &xdev_skipped)) {
        free(outbuf);
        uk_init_outf(k, "restorecon: guest_policy=absent "
                        "dry_run=%d selinux=allow-only\n", dry);
        *rc_out = 1; return 1;
    }
    if (have_out) {
        /* -o changed 清单截断重写 guest 文件 (memfs 上层);
         * 写失败响亮登记 rc=1, 已落标不回滚 (只放行)。 */
        if (uk_init_memfs_file(k, onorm, 1) < 0) {
            uk_init_outf(k, "restorecon: %s: cannot write "
                            "output file\n", onorm);
            free(outbuf);
            *rc_out = 1; return 1;
        }
        if (collect.len)
            uk_init_memfs_write_len(k, onorm, outbuf,
                                    collect.len);
        free(outbuf);
    }
    if (progress)
        uk_init_outf(k, "restorecon: progress 100%% "
                        "processed=%u\n",
                     rs.changed + rs.unchanged + rs.unmatched +
                     excluded);
    if (missing && !ignore) {
        /* 逐条指出不存在的 root (与 apply 同口径复查) */
        for (i = 0; i < nroots; i++) {
            char mpath[UK_PATH_CAP], host[1024]; int found = 0;
            uint32_t fi;
            uk_memfs_path(k, roots[i], mpath, sizeof(mpath));
            for (fi = 0; fi < UK_NFILE && !found; fi++)
                if (k->files[fi].used)
                    found = uk_restorecon_root_hit(
                        mpath, k->files[fi].path, 1);
            if (!found &&
                uk_host_resolve(k, roots[i], host, sizeof(host),
                                1) == 0 &&
                access(host, F_OK) == 0)
                found = 1;
            if (!found)
                uk_init_outf(k, "restorecon: %s: No such file "
                                "or directory\n", roots[i]);
        }
    }
    if (warn_stats)
        uk_init_outf(k, "restorecon: selabel_stats patterns=%u "
                        "patterns_unmatched=%u "
                        "files_unmatched=%u\n",
                     pat_total, pat_unmatched, rs.unmatched);
    if (count_mode)
        uk_init_outf(k, "restorecon: count=%u\n", rs.changed);
    uk_init_outf(k, "restorecon: dry_run=%d changed=%u applied=%u "
                    "unchanged=%u unmatched=%u sink_failed=%u "
                    "missing=%u skipped_pats=%u excluded=%u "
                    "outfile_entries=%u outfile_overflow=%u "
                    "copyup=%u copyup_skipped=%u "
                    "digest_skipped=%u digest_stored=%u "
                    "pat_total=%u pat_unmatched=%u threads=%d "
                    "nomounts=%d hard_skipped=%u xdev_skipped=%u "
                    "threads_source=%s threads_exec=1 "
                    "selinux=allow-only\n",
                 dry, rs.changed, rs.applied, rs.unchanged,
                 rs.unmatched, rs.sink_failed, missing, skipped,
                 excluded, collect.entries, collect.overflow,
                 copyup, copyup_skipped, digest_skipped,
                 digest_stored, pat_total, pat_unmatched, threads,
                 nomounts, hard_skipped, xdev_skipped,
                 threads_source);
    *rc_out = (missing && !ignore) ? 1
            : (count_mode && rs.changed == 0) ? 1 : 0;
    return 1;
}

/* ---- dispatcher: systemd-notify (phase27) + NOTIFY_SOCKET
 * socket 面 (phase28) ----
 * sd_notify 两面同归属/同应用: 命令面 READY=/WATCHDOG=/
 * STATUS=/STOPPING= + --ready/--status; socket 面为
 * /run/systemd/notify (pathname/abstract) dgram 数据报,
 * 赋值行以 \n 分隔 (真 daemon sd_notify() 库调用形态),
 * 经 uk_sock.inc 投递 uk_notify_socket_send。归属按调用
 * 进程祖先链找服务主/helper pid (ExecStart 恒经 sh -c
 * 包装, 主进程树口径登记; phase30 NotifyAccess 区分:
 * main 只接受主进程树 (helper/Exec* 控制进程树拒绝),
 * exec/all 接受主+helper 树, none 全拒绝/丢弃; all 的
 * cgroup 全员口径无载体仍限两树登记)。phase33 MAINPID=/
 * ERRNO= 真应用 (见 uk_svc_notify_apply), BUSERROR=/
 * FDSTORE= 只登记不应用, EXTEND_TIMEOUT_USEC=
 * phase29/30 真延期 (启动/看门狗/停止宽限)。
 * 命令面无归属/未知选项确定失败 rc=1; socket 面同真
 * systemd: 数据报发送成功, 无归属/NotifyAccess=none 的
 * 赋值丢弃并 journal 明说, 不假应用。RELOADING=1 清
 * ready (须再 READY=1, 同 systemd)。 */
static uk_svc *uk_svc_notify_for_caller(uk_kernel *k,
                                        uint32_t pid,
                                        int *via_helper) {
    int i, depth;
    if (via_helper) *via_helper = 0;
    for (depth = 0; depth < 16 && pid > 1; depth++) {
        uk_proc *pr;
        for (i = 0; i < UK_NSVC; i++)
            if (uk_svcs[i].used &&
                (uk_svcs[i].main_pid == pid ||
                 uk_svcs[i].helper_pid == pid)) {
                if (via_helper)
                    *via_helper =
                        uk_svcs[i].helper_pid == pid &&
                        uk_svcs[i].main_pid != pid;
                return &uk_svcs[i];
            }
        pr = uk_proc_find(k, pid);
        if (!pr) break;
        pid = pr->ppid;
    }
    return NULL;
}
/* phase30 NotifyAccess 判定: none 全拒; main 拒 helper
 * (ExecStartPre/ExecStop 等控制进程) 树; exec/all 接受
 * 主+helper 树。返回 1 接受, 0 拒绝。 */
static int uk_svc_notify_access_ok(uk_svc *s, int via_helper) {
    if (!strcmp(s->notify_access, "none")) return 0;
    if (!strcmp(s->notify_access, "main") && via_helper)
        return 0;
    return 1;
}
/* phase33 MAINPID 换主监控: 新主无 svc 线程, 退出记账
 * (uk_init_on_proc_exit) 后由本线程按 svc 线程同口径转
 * 状态 (success/Result/Restart/OnFailure/OnSuccess)。
 * 主再换/服务已转状态即自退, pid 钉住不误转新代。 */
static void *uk_svc_mainmon_thread(void *op) {
    uk_mainmon_arg *a = (uk_mainmon_arg *)op;
    uk_kernel *k = a->k; uk_svc *s = &uk_svcs[a->svc];
    uk_cur_kernel = k; uk_tls_pid = 1;
    for (;;) {
        struct timespec sl = {0, 20000000L};
        int ec, sig_death, success, was_stopping;
        nanosleep(&sl, NULL);
        uk_kern_acquire();
        if (s->main_pid != a->pid || s->state != 1) {
            uk_kern_release(); break;
        }
        if (!s->main_exited || s->main_exit_pid != a->pid) {
            uk_kern_release(); continue;
        }
        ec = s->main_exit_ec;
        s->exit_status = ec;
        uk_init_logf("service %s main pid=%u exited status=%d",
                     s->name, a->pid, ec);
        sig_death = (ec >= 129 && ec <= 160) ? ec - 128 : 0;
        success = !s->watchdog_fired &&
                  uk_svc_exit_success(s, ec);
        if (!s->result[0])
            snprintf(s->result, sizeof(s->result), "%s",
                     success ? "success" :
                     sig_death ? "signal" : "exit-code");
        /* phase39: 换主后新主退出剩余清理同 svc 线程口径
         * (新主槽已被 adopted 回收, pgid 以主 pid 近似:
         * spawn 独立 pgid=pid, daemon 子进程默认继承) */
        if (!s->stopping && s->remain && success) {
            s->remain_main_pid = a->pid;
            s->remain_pgid = a->pid;
        }
        if (!s->stopping && !(s->remain && success))
            uk_svc_cleanup_remaining(k, s, a->pid, a->pid,
                                     0, "main-exit");
        if (!s->stopping && s->restarts < 5 &&
            (!strcmp(s->restart, "always") ||
             (!strcmp(s->restart, "on-failure") && !success) ||
             (!strcmp(s->restart, "on-success") && success) ||
             (!strcmp(s->restart, "on-watchdog") &&
              s->watchdog_fired) ||
             (!strcmp(s->restart, "on-abnormal") &&
              (s->watchdog_fired || sig_death)) ||
             (!strcmp(s->restart, "on-abort") && sig_death &&
              sig_death != 1 && sig_death != 2 &&
              sig_death != 15 && sig_death != 13))) {
            int waited = 0, delay_ms;
            s->restarts++;
            delay_ms = uk_svc_restart_delay_ms(s);
            uk_init_logf("service %s restart %d (%s) after %dms",
                         s->name, s->restarts, s->restart,
                         delay_ms);
            uk_kern_release();
            while (waited < delay_ms && !s->stopping) {
                struct timespec s2 = {0, 10000000L};
                nanosleep(&s2, NULL); waited += 10;
            }
            uk_kern_acquire();
            if (s->main_pid != a->pid) {
                uk_kern_release(); break;
            }
            if (s->stopping) {
                s->state = 0; s->main_pid = 0; s->stopping = 0;
                uk_init_logf("service %s restart cancelled "
                             "by stop", s->name);
            } else {
                s->state = 0; s->main_pid = 0;
                if (s->fdstore_preserve == 2)
                    uk_svc_fdstore_clear(k, s,
                                         "preserve-no-restart");
                uk_tls_pid = 1000;
                uk_proc_switch(k, 1000);
                if (uk_svc_start(k, s) != 0)
                    uk_init_logf("service %s restart start "
                                 "failed", s->name);
            }
            uk_kern_broadcast(); uk_kern_release(); break;
        }
        was_stopping = s->stopping;
        s->state = success ? (s->remain ? 1 : 0) : 2;
        if (was_stopping) s->state = 0;
        s->main_pid = 0; s->stopping = 0;
        if (s->fdstore_preserve == 2)
            uk_svc_fdstore_clear(k, s, "preserve-no-exit");
        if (s->state == 2) uk_svc_fire_onfailure(k, s);
        else if (success && !was_stopping)
            uk_svc_fire_onsuccess(k, s);
        uk_kern_broadcast(); uk_kern_release(); break;
    }
    free(a);
    return NULL;
}
/* 单条赋值应用, 返回 1 已应用/登记, 0 未知 (调用方决定
 * 命令面忽略计数/socket 面 journal)。 */
static int uk_svc_notify_apply(uk_kernel *k, uk_svc *s,
                               const char *a) {
    if (!strcmp(a, "READY=1")) {
        s->notify_ready = 1;
        s->last_watchdog_ms = uk_svc_now_ms();
        uk_init_logf("service %s notify READY=1", s->name);
    } else if (!strcmp(a, "RELOADING=1")) {
        s->notify_ready = 0;
        uk_init_logf("service %s notify RELOADING=1", s->name);
    } else if (!strcmp(a, "WATCHDOG=1")) {
        s->last_watchdog_ms = uk_svc_now_ms();
    } else if (!strcmp(a, "WATCHDOG=trigger")) {
        if (s->watchdog_ms > 0) {
            s->last_watchdog_ms =
                uk_svc_now_ms() - s->watchdog_ms - 1;
            uk_init_logf("service %s notify WATCHDOG=trigger",
                         s->name);
        } else
            uk_init_logf("service %s notify WATCHDOG=trigger "
                         "ignored (no WatchdogSec)", s->name);
    } else if (!strncmp(a, "STATUS=", 7)) {
        snprintf(s->notify_status, sizeof(s->notify_status),
                 "%s", a + 7);
    } else if (!strcmp(a, "STOPPING=1")) {
        uk_init_logf("service %s notify STOPPING=1", s->name);
    } else if (!strncmp(a, "EXTEND_TIMEOUT_USEC=", 20)) {
        /* phase29 真延期: 截止 = max(现有 extend, now+usec);
         * 启动等待/看门狗均查 extend_until_ms。非法/非正/
         * 溢出值 journal 不应用, 不假延期。 */
        char *end = NULL;
        long long usec = strtoll(a + 20, &end, 10);
        if (!end || *end || usec <= 0 || usec > 3600000000LL)
            uk_init_logf("service %s notify EXTEND_TIMEOUT_USEC "
                         "invalid value %.24s ignored",
                         s->name, a + 20);
        else {
            int64_t until = uk_svc_now_ms() + usec / 1000;
            if (until > s->extend_until_ms)
                s->extend_until_ms = until;
            uk_init_logf("service %s notify "
                         "EXTEND_TIMEOUT_USEC=%lld applied",
                         s->name, usec);
        }
    } else if (!strncmp(a, "MAINPID=", 8)) {
        /* phase33 真换主: 目标须活进程、非 pid1、非他服务
         * 主/helper, 且为本服务主/helper 树后代 (含自身,
         * 无 cgroup 载体以祖先链为界登记)。非法 journal
         * 不应用, 主不变。换主后旧主退出不转状态 (svc
         * 线程), 新主退出监控线程转状态, watchdog 随新主
         * 另起监控 (旧监控见 main_pid 变自退)。 */
        char *end = NULL;
        long v = strtol(a + 8, &end, 10);
        uk_proc *pr = NULL;
        int ok = end && end != a + 8 && !*end &&
                 v > 1 && v < 100000000L;
        if (ok) {
            int i, depth;
            uint32_t pid = (uint32_t)v, walk = pid;
            pr = uk_proc_find(k, pid);
            if (!pr || pr->state == 3) ok = 0;
            for (i = 0; ok && i < UK_NSVC; i++)
                if (uk_svcs[i].used && &uk_svcs[i] != s &&
                    (uk_svcs[i].main_pid == pid ||
                     uk_svcs[i].helper_pid == pid))
                    ok = 0;
            if (ok && pid != s->main_pid &&
                pid != s->helper_pid) {
                ok = 0;
                for (depth = 0; depth < 32 && walk > 1; depth++) {
                    uk_proc *wp = uk_proc_find(k, walk);
                    if (!wp) break;
                    walk = wp->ppid;
                    if (walk == s->main_pid ||
                        walk == s->helper_pid) { ok = 1; break; }
                }
            }
        }
        if (!ok)
            uk_init_logf("service %s notify MAINPID=%.24s "
                         "rejected, main unchanged pid=%u",
                         s->name, a + 8, s->main_pid);
        else if ((uint32_t)v == s->main_pid)
            uk_init_logf("service %s notify MAINPID=%ld "
                         "applied (already main)", s->name, v);
        else {
            uint32_t old = s->main_pid;
            uk_mainmon_arg *ma;
            pthread_t mth;
            s->main_pid = (uint32_t)v;
            s->main_exited = 0; s->main_exit_pid = 0;
            uk_init_logf("service %s notify MAINPID=%ld "
                         "applied (main %u -> %ld)",
                         s->name, v, old, v);
            ma = (uk_mainmon_arg *)xmalloc(sizeof(*ma));
            ma->k = k; ma->svc = (int)(s - uk_svcs);
            ma->pid = (uint32_t)v;
            if (pthread_create(&mth, NULL,
                               uk_svc_mainmon_thread, ma) == 0)
                pthread_detach(mth);
            else {
                free(ma);
                uk_init_logf("service %s main monitor spawn "
                             "failed", s->name);
            }
            if (s->watchdog_ms > 0) {
                uk_wd_arg *wa =
                    (uk_wd_arg *)xmalloc(sizeof(*wa));
                pthread_t wth;
                wa->k = k; wa->svc = (int)(s - uk_svcs);
                wa->pid = (uint32_t)v;
                if (pthread_create(&wth, NULL,
                                   uk_svc_watchdog_thread,
                                   wa) == 0)
                    pthread_detach(wth);
                else free(wa);
            }
        }
    } else if (!strncmp(a, "ERRNO=", 6)) {
        /* phase33: errno 码存储展示 (status/show Errno=),
         * 新代清零; 非法值 journal 不应用。 */
        char *end = NULL;
        long v = strtol(a + 6, &end, 10);
        if (!end || end == a + 6 || *end || v < 0 || v > 9999)
            uk_init_logf("service %s notify ERRNO=%.24s "
                         "invalid value ignored",
                         s->name, a + 6);
        else {
            s->notify_errno = (int)v;
            uk_init_logf("service %s notify ERRNO=%ld applied",
                         s->name, v);
        }
    } else if (!strncmp(a, "BUSERROR=", 9)) {
        /* phase34: D-Bus error name 存储展示 (status/show
         * BusError=), 新代清零; 空值清除; 非法字符/超长
         * journal 不应用不假存。 */
        const char *v = a + 9; size_t vl = strlen(v), vi;
        int ok = vl < sizeof(s->notify_buserror);
        for (vi = 0; ok && vi < vl; vi++) {
            char c = v[vi];
            if (!((c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-'))
                ok = 0;
        }
        if (!ok)
            uk_init_logf("service %s notify BUSERROR=%.24s "
                         "invalid value ignored", s->name, v);
        else {
            snprintf(s->notify_buserror,
                     sizeof(s->notify_buserror), "%s", v);
            uk_init_logf("service %s notify BUSERROR=%s applied",
                         s->name, v[0] ? v : "(cleared)");
        }
    } else if (!strncmp(a, "FDSTORE=", 8) ||
               !strncmp(a, "FDNAME=", 7) ||
               !strncmp(a, "FDSTOREREMOVE=", 14)) {
        /* phase34: FDSTORE 只经 NOTIFY_SOCKET SCM_RIGHTS
         * ancillary 真存; 命令面/无 ancillary 明确拒绝,
         * 不登记冒充已存。socket 面在 handler 拦截处理,
         * 不进本分支。 */
        uk_init_logf("service %s notify %.24s rejected: "
                     "FDSTORE requires SCM_RIGHTS ancillary "
                     "on NOTIFY_SOCKET", s->name, a);
    } else {
        return 0;
    }
    return 1;
}
/* phase28: NOTIFY_SOCKET 数据报入口 (uk_sock.inc 前置声明)。
 * 返回 len (发送成功口径同真 systemd), 赋值按行应用;
 * 无归属/NotifyAccess=none 丢弃 + journal, 不假应用。
 * phase34: pass/npass 为 SCM_RIGHTS ancillary fd (已 +ref,
 * 所有权转入本函数): FDSTORE=1+FDNAME= 真存入服务
 * fdstore (FileDescriptorStoreMax=0/超限拒绝并释放),
 * FDSTOREREMOVE=1+FDNAME= 按名移除, 其余情形 ancillary
 * 一律释放不泄漏不假存。 */
static int32_t uk_notify_socket_send(uk_kernel *k,
                                     const uint8_t *data,
                                     uint32_t len,
                                     uk_fd *pass, int npass) {
    uint32_t pid = k->cur_pid ? k->cur_pid : uk_tls_pid;
    int via_helper = 0, i;
    uk_svc *s = uk_svc_notify_for_caller(k, pid, &via_helper);
    char buf[1024], *save = NULL, *line;
    char fdname[64] = "stored";
    int fdstore = 0, fdremove = 0, fdname_ok = 1;
    uint32_t n = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
    if (!s || !uk_svc_notify_access_ok(s, via_helper)) {
        if (!s)
            uk_init_logf("notify socket: no service for caller "
                         "pid=%u, datagram ignored", pid);
        else
            uk_init_logf("service %s notify socket rejected "
                         "(NotifyAccess=%s%s)", s->name,
                         s->notify_access,
                         via_helper ? ", helper process" : "");
        for (i = 0; i < npass; i++)
            uk_svc_fdstore_release_one(k, &pass[i]);
        return (int32_t)len;
    }
    memcpy(buf, data, n); buf[n] = 0;
    if (len > n)
        uk_init_logf("service %s notify socket datagram "
                     "truncated %u->%u", s->name, len, n);
    for (line = strtok_r(buf, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        size_t ll = strlen(line);
        while (ll && (line[ll - 1] == '\r' ||
                      line[ll - 1] == ' ' ||
                      line[ll - 1] == '\t'))
            line[--ll] = 0;
        if (!ll) continue;
        if (!strcmp(line, "FDSTORE=1")) { fdstore = 1; continue; }
        if (!strcmp(line, "FDSTOREREMOVE=1")) {
            fdremove = 1; continue;
        }
        if (!strncmp(line, "FDNAME=", 7)) {
            const char *v = line + 7; size_t vl = strlen(v), vi;
            fdname_ok = vl > 0 && vl < sizeof(fdname);
            for (vi = 0; fdname_ok && vi < vl; vi++) {
                char c = v[vi];
                if (!((c >= 'A' && c <= 'Z') ||
                      (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') ||
                      c == '.' || c == '_' || c == '-'))
                    fdname_ok = 0;
            }
            if (fdname_ok)
                snprintf(fdname, sizeof(fdname), "%s", v);
            continue;
        }
        if (!uk_svc_notify_apply(k, s, line))
            uk_init_logf("service %s notify socket unknown "
                         "assignment %.32s ignored",
                         s->name, line);
    }
    if (fdremove) {
        int removed = 0, w = 0;
        if (!fdname_ok)
            uk_init_logf("service %s notify FDSTOREREMOVE "
                         "rejected: invalid FDNAME", s->name);
        else {
            for (i = 0; i < s->fdstore_n; i++) {
                if (!strcmp(s->fdstore_name[i], fdname)) {
                    uk_svc_fdstore_release_one(
                        k, &s->fdstore[i]);
                    removed++;
                } else {
                    if (w != i) {
                        s->fdstore[w] = s->fdstore[i];
                        snprintf(s->fdstore_name[w],
                                 sizeof(s->fdstore_name[w]),
                                 "%s", s->fdstore_name[i]);
                    }
                    w++;
                }
            }
            s->fdstore_n = w;
            uk_init_logf("service %s notify FDSTOREREMOVE "
                         "name=%s removed=%d count=%d",
                         s->name, fdname, removed,
                         s->fdstore_n);
        }
        for (i = 0; i < npass; i++)
            uk_svc_fdstore_release_one(k, &pass[i]);
    } else if (fdstore) {
        int cap = s->fdstore_max < 8 ? s->fdstore_max : 8;
        int stored = 0;
        if (!fdname_ok || npass <= 0 || cap <= 0)
            uk_init_logf("service %s notify FDSTORE rejected: "
                         "%s (max=%d ancillary=%d)",
                         s->name,
                         !fdname_ok ? "invalid FDNAME" :
                         npass <= 0 ? "no SCM_RIGHTS ancillary" :
                         "FileDescriptorStoreMax=0",
                         s->fdstore_max, npass);
        for (i = 0; i < npass; i++) {
            if (fdname_ok && s->fdstore_n < cap) {
                s->fdstore[s->fdstore_n] = pass[i];
                snprintf(s->fdstore_name[s->fdstore_n],
                         sizeof(s->fdstore_name[0]),
                         "%s", fdname);
                s->fdstore_n++; stored++;
            } else
                uk_svc_fdstore_release_one(k, &pass[i]);
        }
        if (stored)
            uk_init_logf("service %s notify FDSTORE stored=%d "
                         "name=%s count=%d max=%d",
                         s->name, stored, fdname,
                         s->fdstore_n, s->fdstore_max);
        else if (fdname_ok && npass > 0 && cap > 0)
            uk_init_logf("service %s notify FDSTORE rejected: "
                         "store full count=%d max=%d",
                         s->name, s->fdstore_n,
                         s->fdstore_max);
    } else if (npass > 0) {
        uk_init_logf("service %s notify socket ancillary "
                     "%d fd(s) without FDSTORE=1 discarded",
                     s->name, npass);
        for (i = 0; i < npass; i++)
            uk_svc_fdstore_release_one(k, &pass[i]);
    }
    return (int32_t)len;
}
static int uk_systemd_notify_cmd(uk_kernel *k, char **argv,
                                 int *rc_out) {
    int via_helper = 0;
    uk_svc *s = uk_svc_notify_for_caller(
        k, k->cur_pid ? k->cur_pid : uk_tls_pid, &via_helper);
    int i, applied = 0;
    if (!s) {
        uk_init_outf(k, "systemd-notify: no service for caller "
                        "pid=%u\n", k->cur_pid);
        *rc_out = 1; return 1;
    }
    if (!uk_svc_notify_access_ok(s, via_helper)) {
        uk_init_logf("service %s notify rejected "
                     "(NotifyAccess=%s%s)", s->name,
                     s->notify_access,
                     via_helper ? ", helper process" : "");
        uk_init_outf(k, "systemd-notify: NotifyAccess=%s for "
                        "%s.service\n", s->notify_access,
                     s->name);
        *rc_out = 1; return 1;
    }
    for (i = 1; argv[i]; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--ready")) a = "READY=1";
        else if (!strncmp(a, "--status=", 9)) {
            snprintf(s->notify_status, sizeof(s->notify_status),
                     "%s", a + 9);
            applied++; continue;
        } else if (!strcmp(a, "--status") && argv[i + 1]) {
            snprintf(s->notify_status, sizeof(s->notify_status),
                     "%s", argv[++i]);
            applied++; continue;
        } else if (!strncmp(a, "--pid=", 6)) {
            uk_init_logf("service %s notify --pid registered "
                         "only", s->name);
            continue;
        } else if (a[0] == '-' && a[1] == '-') {
            uk_init_outf(k, "systemd-notify: unknown option %s\n",
                         a);
            *rc_out = 1; return 1;
        }
        if (uk_svc_notify_apply(k, s, a)) applied++;
        else
            uk_init_logf("service %s notify unknown assignment "
                         "%.32s ignored", s->name, a);
    }
    if (!applied) {
        uk_init_out(k, "usage: systemd-notify READY=1|"
                       "WATCHDOG=1|STATUS=text|STOPPING=1\n");
        *rc_out = 1; return 1;
    }
    *rc_out = 0; return 1;
}

/* ---- dispatcher: systemctl/service/rc-service/journalctl ---- */
/* phase68: restorecon dispatcher 拦截收窄。此前按 argv[0]
 * basename 无条件拦截: 树内真 restorecon (policycoreutils
 * 二进制/脚本, 含 canonical 路径覆盖 stub 者) 永不执行,
 * execve 任意文件冒充 argv[0]=restorecon 亦被自答, 缺失/
 * 已删路径假成功。现仅当 execve 目标经全链接展开
 * (中间+最终分量, 同 uk_read_guest_file 口径) 后解析到
 * 精确 stub 内容 (memfs 上层或 rootfs 下层 host 文件,
 * 内容逐字节等于 uk_init_install_stubs 写入的标记) 时
 * 且解析后 basename 为 restorecon 时才 dispatcher 自答
 * (各 dispatcher stub 同文, 须 basename 区分 systemctl
 * 等): canonical stub、指向 stub 的符号链接、复制为
 * restorecon 名的 stub 均命中 (argv[0] 可任意); 真文件、
 * 缺失、已删 stub、whiteout、链接环一律放行真 execve
 * 按真语义执行/报错。systemctl 等其余 dispatcher 命令
 * 仍 basename 拦截 (init 线余面, 登记不混改)。 */
#define UK_INIT_STUB_TEXT \
    "#!/bin/sh\n# ukernel-init dispatcher stub\n"
static int uk_restorecon_dispatch_target(uk_kernel *k,
                                          const char *guest) {
    char resolved[UK_PATH_CAP], mpath[UK_PATH_CAP], host[1024];
    int32_t fi;
    if (!guest || !guest[0]) return 0;
    if (uk_restorecon_norm(k, guest, resolved, sizeof(resolved)))
        return 0;
    if (uk_expand_links(k, resolved, sizeof(resolved), 1, 0,
                        "/", NULL))
        return 0; /* 环/中间错误: 放行真 execve 报错 */
    { const char *bn = strrchr(resolved, '/');
      if (strcmp(bn ? bn + 1 : resolved, "restorecon"))
          return 0; /* stub 同文: 非 restorecon 名不自答 */ }
    uk_memfs_path(k, resolved, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi >= 0) {
        uk_file *f = &k->files[fi];
        return (f->mode & 0170000u) == 0100000u &&
               f->len == sizeof(UK_INIT_STUB_TEXT) - 1 &&
               !memcmp(f->data, UK_INIT_STUB_TEXT, f->len);
    }
    if (uk_persist_whiteouted(k, resolved)) return 0;
    if (uk_host_resolve(k, resolved, host, sizeof(host), 1) == 0) {
        struct stat st; FILE *fp; char buf[sizeof(UK_INIT_STUB_TEXT)];
        size_t n;
        if (stat(host, &st) || !S_ISREG(st.st_mode) ||
            st.st_size != (off_t)(sizeof(UK_INIT_STUB_TEXT) - 1))
            return 0;
        fp = fopen(host, "rb");
        if (!fp) return 0;
        n = fread(buf, 1, sizeof(buf), fp);
        fclose(fp);
        return n == sizeof(UK_INIT_STUB_TEXT) - 1 &&
               !memcmp(buf, UK_INIT_STUB_TEXT, n);
    }
    return 0;
}
static int uk_init_cmd(uk_kernel *k, const char *guest,
                       char **argv, char **envp, int *rc_out) {
    const char *bn = strrchr(argv[0], '/');
    const char *cmd; int i;
    bn = bn ? bn + 1 : argv[0];
    *rc_out = 0;
    if (uk_restorecon_dispatch_target(k, guest))
        return uk_restorecon_cmd(k, argv, envp, rc_out);
    if (!strcmp(bn, "restorecon"))
        return 0; /* 真文件/缺失/argv[0] 冒充: 放行真 execve */
    if (!strcmp(bn, "systemd-notify"))
        return uk_systemd_notify_cmd(k, argv, rc_out);
    if (!strcmp(bn, "journalctl")) {
        const char *unit = NULL; int nlines = 0;
        /* phase31 字段匹配 (同真 journalctl FIELD=value):
         * _SYSTEMD_INVOCATION_ID=<32hex> / --invocation=<id>
         * 按记录时刻 invocation 快照过滤 (旧代行不串新代),
         * _SYSTEMD_UNIT=<name>[.service] 按 unit 过滤;
         * 多字段 AND; 未知字段无命中 (-- No entries --),
         * 不假装全量。-u 仍读服务 stdout 日志文件。 */
        const char *m_inv = NULL, *m_unit = NULL;
        int m_unknown = 0;
        for (i = 1; argv[i]; i++) {
            if (!strcmp(argv[i], "-u") && argv[i + 1]) unit = argv[++i];
            else if (!strncmp(argv[i], "--unit=", 7)) unit = argv[i] + 7;
            else if (!strcmp(argv[i], "-n") && argv[i + 1])
                nlines = atoi(argv[++i]);
            else if (!strncmp(argv[i], "--invocation=", 13))
                m_inv = argv[i] + 13;
            else if (!strncmp(argv[i],
                              "_SYSTEMD_INVOCATION_ID=", 23))
                m_inv = argv[i] + 23;
            else if (!strncmp(argv[i], "_SYSTEMD_UNIT=", 14))
                m_unit = argv[i] + 14;
            else if (strchr(argv[i], '=') && argv[i][0] != '-')
                m_unknown = 1;
        }
        /* phase32 --invocation 解析: 32hex 精确 / 相对代次
         * 0=最新 -1=上一代 (配 -u/_SYSTEMD_UNIT 按该 unit
         * 历史环, 无 unit 按 journal 快照最近不同
         * invocation); 非法/越界 -- No entries --。 */
        { char resolved_inv[33] = ""; int inv_bad = 0;
          if (m_inv) {
            const char *v = m_inv; char *end = NULL;
            long rel = strtol(v, &end, 10);
            /* 相对代次仅 "0"/"-N" 短形: 32 位全零是
             * invocation id 本身, 不得误作相对 0 */
            int is_rel = end != v && end && !*end &&
                         rel <= 0 && rel >= -1000 &&
                         (!strcmp(v, "0") || v[0] == '-');
            if (is_rel) {
                const char *uname = unit ? unit : m_unit;
                if (uname) {
                    uk_svc *sv = uk_svc_find(k, uname, 1);
                    int slot = sv ? uk_svc_inv_hist_slot(
                                        sv, (int)rel) : -1;
                    if (slot < 0) inv_bad = 1;
                    else snprintf(resolved_inv,
                                  sizeof(resolved_inv), "%s",
                                  sv->inv_hist_id[slot]);
                } else {
                    char seen[16][33]; int nseen = 0, j;
                    for (j = uk_init_log_len - 1; j >= 0; j--) {
                        int idx = (uk_init_log_head -
                                   uk_init_log_len + j +
                                   UK_INIT_LOG_LINES * 2) %
                                  UK_INIT_LOG_LINES, t, dup = 0;
                        const char *iv = uk_init_log_inv[idx];
                        if (!iv[0]) continue;
                        for (t = 0; t < nseen; t++)
                            if (!strcmp(seen[t], iv)) dup = 1;
                        if (dup) continue;
                        if (nseen < 16)
                            snprintf(seen[nseen++], 33, "%s", iv);
                        if (nseen - 1 == -rel) {
                            snprintf(resolved_inv,
                                     sizeof(resolved_inv),
                                     "%s", iv);
                            break;
                        }
                    }
                    if (!resolved_inv[0]) inv_bad = 1;
                }
            } else if (strlen(v) == 32) {
                int t;
                for (t = 0; t < 32; t++) {
                    char c = v[t];
                    if (c >= 'A' && c <= 'F') c += 32;
                    if (!((c >= '0' && c <= '9') ||
                          (c >= 'a' && c <= 'f'))) inv_bad = 1;
                    resolved_inv[t] = c;
                }
                resolved_inv[32] = 0;
            } else inv_bad = 1;
            if (inv_bad) {
                uk_init_out(k, "-- No entries --\n");
                return 1;
            }
            /* resolved_inv 生命周期: 本块后 m_inv 指向栈
             * 缓冲, 须在同块内消费 -- 切片与字段过滤均
             * 在下方同作用域完成 (见块尾标记)。 */
            m_inv = resolved_inv;
          }
        /* phase32 -u + invocation: 服务 stdout 该代切片
         * (历史环最近 8 代; 更旧代次切片已覆盖如实
         * No entries, init 日志字段过滤仍可查旧行)。 */
        if (unit && m_inv && !m_unknown) {
            uk_svc *sv = uk_svc_find(k, unit, 1);
            int rel, slot = -1;
            if (!uk_svc_known(sv)) {
                uk_init_outf(k, "No journal files were found "
                                "for %s.\n", unit);
                *rc_out = 1; return 1;
            }
            if (m_unit) {
                size_t ul = strlen(m_unit);
                if (ul > 8 &&
                    !strcmp(m_unit + ul - 8, ".service")) ul -= 8;
                if (ul != strlen(sv->name) ||
                    strncmp(m_unit, sv->name, ul)) {
                    uk_init_out(k, "-- No entries --\n");
                    return 1;
                }
            }
            for (rel = 0; rel > -8; rel--) {
                int sl = uk_svc_inv_hist_slot(sv, rel);
                if (sl >= 0 &&
                    !strcmp(sv->inv_hist_id[sl], m_inv)) {
                    slot = sl; break;
                }
            }
            if (slot < 0) {
                uk_init_out(k, "-- No entries --\n");
                return 1;
            }
            { char path[160], mpath[192]; int32_t fi;
              uint32_t start = sv->inv_hist_off[slot], stop, pos;
              snprintf(path, sizeof(path), "/var/log/%s.log",
                       sv->name);
              uk_memfs_path(k, path, mpath, sizeof(mpath));
              fi = uk_file_find(k, mpath);
              if (fi < 0 || !k->files[fi].data) {
                  uk_init_out(k, "-- No entries --\n");
                  return 1;
              }
              stop = rel == 0 ? k->files[fi].len
                     : sv->inv_hist_off[
                           uk_svc_inv_hist_slot(sv, rel + 1)];
              if (start > k->files[fi].len)
                  start = k->files[fi].len;
              if (stop > k->files[fi].len)
                  stop = k->files[fi].len;
              if (stop < start) stop = start;
              if (nlines > 0) { /* -n 取切片末尾行 */
                  uint32_t q = stop; int seen_nl = 0;
                  if (q > start &&
                      k->files[fi].data[q - 1] == '\n') q--;
                  while (q > start && seen_nl < nlines) {
                      q--;
                      if (k->files[fi].data[q] == '\n')
                          seen_nl++;
                  }
                  if (seen_nl >= nlines) start = q + 1;
              }
              if (stop <= start) {
                  uk_init_out(k, "-- No entries --\n");
                  return 1;
              }
              for (pos = start; pos < stop; ) {
                  char chunk[513]; uint32_t n = stop - pos;
                  if (n > 512) n = 512;
                  memcpy(chunk, k->files[fi].data + pos, n);
                  chunk[n] = 0;
                  uk_init_out(k, chunk);
                  pos += n;
              }
              if (k->files[fi].data[stop - 1] != '\n')
                  uk_init_out(k, "\n");
              return 1;
            }
        }
        if (m_inv || m_unit || m_unknown) {
            int cnt = uk_init_log_len, j, shown = 0;
            char want_unit[64] = "";
            if (m_unit) {
                size_t ul = strlen(m_unit);
                if (ul > 8 && !strcmp(m_unit + ul - 8, ".service"))
                    ul -= 8;
                if (ul >= sizeof(want_unit)) ul = sizeof(want_unit) - 1;
                memcpy(want_unit, m_unit, ul); want_unit[ul] = 0;
            }
            { int total = 0, skip = 0, seen = 0;
              for (j = 0; j < cnt && !m_unknown; j++) {
                int idx = (uk_init_log_head - uk_init_log_len + j
                           + UK_INIT_LOG_LINES * 2)
                          % UK_INIT_LOG_LINES;
                if (m_inv &&
                    strcmp(uk_init_log_inv[idx], m_inv)) continue;
                if (m_unit &&
                    strcmp(uk_init_log_unit[idx], want_unit))
                    continue;
                total++;
              }
              if (nlines > 0 && total > nlines)
                  skip = total - nlines; /* -n 取末尾同真口径 */
            for (j = 0; j < cnt; j++) {
                int idx = (uk_init_log_head - uk_init_log_len + j
                           + UK_INIT_LOG_LINES * 2)
                          % UK_INIT_LOG_LINES;
                if (m_unknown) continue;
                if (m_inv &&
                    strcmp(uk_init_log_inv[idx], m_inv)) continue;
                if (m_unit &&
                    strcmp(uk_init_log_unit[idx], want_unit))
                    continue;
                if (seen++ < skip) continue;
                uk_init_outf(k, "%s _SYSTEMD_UNIT=%s.service "
                                "_SYSTEMD_INVOCATION_ID=%s\n",
                             uk_init_log[idx],
                             uk_init_log_unit[idx],
                             uk_init_log_inv[idx]);
                shown++;
            } }
            if (!shown) uk_init_out(k, "-- No entries --\n");
            return 1;
        }
        } /* phase32 resolved_inv 作用域 */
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
            /* phase35 Preserve: yes 跨 stop 保留, 其余清 */
            if (s->fdstore_preserve != 1)
                uk_svc_fdstore_clear(k, s, "stop");
        } else if (!strcmp(verb, "restart")) {
            uk_svc_stop2(k, s, 1);
            /* 等旧进程退出再拉起 (有界): stop 是异步 SIGTERM */
            { int w; for (w = 0; w < 1000 && s->main_pid; w++) {
                  uk_svc_yield_ms(k);
                  if (!uk_proc_find(k, s->main_pid)) break;
              } }
            if (s->fdstore_preserve == 2)
                uk_svc_fdstore_clear(k, s, "preserve-no-restart");
            s->restarts = 0;
            if (uk_svc_start(k, s) != 0) *rc_out = 1;
        } else if (!strcmp(verb, "reset-failed")) {
            if (s->state == 2) {
                s->state = 0; s->exit_status = 0;
                s->onfailure_fired = 0; s->onsuccess_fired = 0;
                s->start_hist_n = 0; s->restarts = 0;
                s->watchdog_fired = 0; s->notify_ready = 0;
                s->result[0] = 0;
                uk_init_logf("service %s reset-failed", s->name);
            }
        } else if (!strcmp(verb, "try-restart")) {
            if (s->state == 1) {
                uk_svc_stop2(k, s, 1);
                { int w; for (w = 0; w < 1000 && s->main_pid; w++) {
                      uk_svc_yield_ms(k);
                      if (!uk_proc_find(k, s->main_pid)) break;
                  } }
                if (s->fdstore_preserve == 2)
                    uk_svc_fdstore_clear(k, s, "preserve-no-restart");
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
                if (s->fdstore_preserve == 2)
                    uk_svc_fdstore_clear(k, s, "preserve-no-restart");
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
                            "MainPID=%u\nType=%s\nPIDFile=%s\n"
                            "ExecStart=%s\n"
                            "ExecReload=%s\nConflicts=%s\nBefore=%s\n"
                            "ExecCondition=%s\nOnFailure=%s\n"
                            "OnSuccess=%s\nFailureAction=%s\n"
                            "SuccessAction=%s\nRestart=%s\n"
                            "RestartUSec=%d\nKillSignal=%d\n"
                            "KillMode=%s\nFinalKillSignal=%d\n"
                            "TimeoutStopUSec=%d\n"
                            "SuccessExitStatus=%s\n"
                            "StartLimitBurst=%d\n"
                            "StartLimitIntervalUSec=%d\n"
                            "StartLimitAction=%s\n"
                            "RestartSteps=%d\n"
                            "RestartMaxDelayUSec=%d\n"
                            "NRestarts=%d\n"
                            "WatchdogUSec=%d\n"
                            "TimeoutStartUSec=%d\n"
                            "NotifyAccess=%s\n"
                            "StatusText=%s\n"
                            "Errno=%d\n"
                            "BusError=%s\n"
                            "FileDescriptorStoreMax=%d\n"
                            "FileDescriptorStorePreserve=%s\n"
                            "FDStoreCount=%d\n"
                            "InvocationID=%s\n"
                            "Result=%s\n",
                         s->name, uk_svc_state_str(s), s->main_pid,
                         s->type, s->pid_file,
                         s->exec_start, s->exec_reload, s->conflicts,
                         s->before, s->exec_cond, s->on_failure,
                         s->on_success, s->failure_action,
                         s->success_action, s->restart,
                         s->restart_ms * 1000, s->kill_signal,
                         s->kill_mode, s->final_kill_signal,
                         s->timeout_stop_ms * 1000, s->success_exit,
                         s->start_limit_burst,
                         s->start_limit_interval_ms * 1000,
                         s->start_limit_action, s->restart_steps,
                         s->restart_max_delay_ms * 1000,
                         s->restarts, s->watchdog_ms * 1000,
                         s->timeout_start_ms * 1000,
                         s->notify_access, s->notify_status,
                         s->notify_errno, s->notify_buserror,
                         s->fdstore_max,
                         s->fdstore_preserve == 1 ? "yes" :
                         s->fdstore_preserve == 2 ? "no" : "restart",
                         s->fdstore_n,
                         s->invocation_id, s->result);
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
 * 树内无 systemctl/journalctl/rc-* 时装 memfs stub (execve 分派
 * 到 uk_init_cmd, stub 内容不执行; restorecon phase68 起仅
 * 精确 stub 内容命中, 真文件覆盖后放行真执行)。树内已有真
 * 文件不覆盖。 */
static void uk_init_install_stubs(uk_kernel *k) {
    static const char *stubs[] = {
        "/usr/bin/systemctl", "/usr/bin/journalctl",
        "/usr/bin/systemd-notify",
        "/sbin/rc-service", "/sbin/rc-update",
        "/usr/sbin/service",
        "/usr/sbin/restorecon", "/sbin/restorecon", NULL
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
              uk_init_memfs_write(k, stubs[i], UK_INIT_STUB_TEXT);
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
    for (i = 0; i < UK_NSVC; i++)
        if (uk_svcs[i].used)
            uk_svc_fdstore_clear(k, &uk_svcs[i], "shutdown");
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
