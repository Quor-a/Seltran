/* uk_f_slice.inc — 第五阶段 F: 终端 + Linux 发行版 (终端/进程/信号/
 * pipe/PTY/rootfs overlay/chroot/mount/pivot/getdents)。
 * 由 ukernel.c 在 uk_sys_inner 之前 #include (同一翻译单元)。
 *
 * 诚实标注的载体限制:
 * - guest 地址空间 64KiB、memfs 96 文件 x 2KiB: 真实发行版 glibc/musl
 *   与 dpkg/busybox 本体装不下, execve 对超限镜像 fail-closed -ENOMEM
 *   并在审计写明 span; 发行版 rootfs 经 overlay 只读挂载供 guest 读
 *   元数据/文件, 包管理器查询类路径由 guest 工具读 dpkg/apk 数据库
 *   完成, 真二进制在 QEMU linux-user 差分中验证 (见 tests)。
 * - fork 为 vfork 形载体: 子进程线程与父共享地址空间直至 execve
 *   (execve 嵌套解释器 + 独立 64KiB 内存), 子栈复制调整 x29;
 *   exec 前写共享内存会与父可见, 与真 COW 不同, 登记。
 * - 阻塞读/wait4/ppoll 经调度器 BLOCK + waiter copy 唤醒; 嵌套
 *   exec 期间对父进程的唤醒在子进程退出事件时投递 (串行化)。
 * - SELinux: 只验证放行链路 (allow-only), 不做拒绝拦截; 审计登记
 *   policy_would_deny。见 README 阶段 F 节。
 */

/* ---- 进程表 ---- */
static uk_proc *uk_proc_find(uk_kernel *k, uint32_t pid) {
    int i;
    for (i = 0; i < UK_NPROC; i++)
        if (k->procs[i].used && k->procs[i].pid == pid) return &k->procs[i];
    return NULL;
}
static uk_proc *uk_cur_proc(uk_kernel *k) {
    uk_proc *p = uk_proc_find(k, k->cur_pid);
    return p ? p : &k->procs[0];
}
/* rootfs-boot phase9: pidns 全面翻译。调用者在 pidns 内时,
 * guest 可见 pid 一律 ns_pid (fork 回值/wait4/setpgid/kill
 * 目标), 全局 pid 只作内部匹配; ns 外调用者仍全局视图。
 * pgid/sid 存视图值 (boot 会话=1, NEWPID 子进程组首领在
 * ns 外存 0, setsid 后=ns_pid)。多 pidns 并存时 ns_pid
 * 可能重号, 现模型单 ns 假设登记。 */
static uint32_t uk_view_pid(const uk_proc *p) {
    return p->ns_pid ? p->ns_pid : p->pid;
}
static uk_proc *uk_proc_find_view(uk_kernel *k, const uk_proc *caller,
                                  uint32_t id) {
    int i;
    if (!caller || !caller->ns_pid) return uk_proc_find(k, id);
    for (i = 0; i < UK_NPROC; i++)
        if (k->procs[i].used && k->procs[i].ns_pid == id)
            return &k->procs[i];
    return NULL;
}
/* rootfs-boot phase10: pidns 内 id 分配。fork 子进程 ns_pid
 * 与线程 ns_tid 共用内核级计数 (per-proc ns_next 会跨进程
 * 撞号: 父子各 fork 同号); 新 ns PID1 建时重置为 2
 * (单 ns 模型登记)。 */
static uint32_t uk_ns_id_alloc(uk_kernel *k) {
    if (k->ns_id_next < 2) k->ns_id_next = 2;
    return k->ns_id_next++;
}
/* rootfs-boot phase10: pidns 内线程 tid 翻译。线程建时分配
 * ns_tid, 主线程 ns_tid=ns_pid;
 * gettid/set_tid_address/clone 回值/双 SETTID 按视图,
 * tkill/tgkill 目标按视图反查全局 tid。ns 外恒全局值。 */
static uint32_t uk_view_tid(uk_kernel *k, const uk_proc *p,
                            uint32_t tid) {
    int i;
    if (!p || !p->ns_pid) return tid;
    for (i = 0; i < UK_NGTHR; i++)
        if (k->gthr[i].used && k->gthr[i].tid == tid &&
            k->gthr[i].ns_tid)
            return k->gthr[i].ns_tid;
    return tid == p->pid ? p->ns_pid : tid;
}
static int uk_gthr_find_view(uk_kernel *k, const uk_proc *p,
                             uint32_t id) {
    int i;
    if (!p || !p->ns_pid) {
        for (i = 0; i < UK_NGTHR; i++)
            if (k->gthr[i].used && k->gthr[i].tid == id) return i;
        return -1;
    }
    for (i = 0; i < UK_NGTHR; i++)
        if (k->gthr[i].used && k->gthr[i].ns_tid == id)
            return i;
    if (id == p->ns_pid)
        for (i = 0; i < UK_NGTHR; i++)
            if (k->gthr[i].used && k->gthr[i].tid == p->pid)
                return i;
    return -1;
}
/* rootfs-boot phase11: pid 参数面视图翻译。sched 族/
 * prlimit64/rt_sigqueueinfo/setpriority 等 pid 参数按
 * 调用者视图反查目标进程: ns 内认 ns_pid 与线程 ns_tid
 * (目标为线程时落所属进程, sched 参数本为 per-task,
 * 本模型 per-proc 存储登记), 全局号 ns 内不可达 ESRCH;
 * ns 外认全局 pid 与线程全局 tid。id=0 由调用方表自身。 */
static uk_proc *uk_pid_param_target(uk_kernel *k,
                                    const uk_proc *caller,
                                    uint32_t id) {
    int i;
    if (!id) return NULL;
    if (caller && caller->ns_pid) {
        uk_proc *q = uk_proc_find_view(k, caller, id);
        if (q) return q;
        i = uk_gthr_find_view(k, caller, id);
        return i >= 0 ? uk_proc_find(k, k->gthr[i].pid) : NULL;
    }
    { uk_proc *q = uk_proc_find(k, id);
      if (q) return q; }
    for (i = 0; i < UK_NGTHR; i++)
        if (k->gthr[i].used && k->gthr[i].tid == id)
            return uk_proc_find(k, k->gthr[i].pid);
    return NULL;
}
/* rootfs-boot phase13: 全局 pid 按观察者视图呈现。观察者在
 * pidns 内时, ns 内进程回 ns_pid, ns 外进程回 0 (真内核
 * pid_vnr 口径: 不可见即 0, 不泄漏全局号); ns 外观察者
 * 回全局号。procfs/siginfo/SO_PEERCRED/SCM_CREDENTIALS/
 * SysV ipc pid 输出面共用。 */
static uint32_t uk_pid_for_viewer(uk_kernel *k,
                                  const uk_proc *viewer,
                                  uint32_t global_pid) {
    uk_proc *q;
    if (!global_pid) return 0;
    if (!viewer || !viewer->ns_pid) return global_pid;
    q = uk_proc_find(k, global_pid);
    return q && q->ns_pid ? q->ns_pid : 0;
}
/* /proc/<id> 路径查找按调用者视图: ns 内只认 ns_pid
 * (全局号不可达), ns 外认全局号。 */
static uk_proc *uk_proc_lookup_path(uk_kernel *k, uint32_t id) {
    uk_proc *caller = uk_cur_proc(k);
    if (caller && caller->ns_pid)
        return uk_proc_find_view(k, caller, id);
    return uk_proc_find(k, id);
}
/* rootfs-boot phase15: /proc/{self,thread-self,<pid>}/task/<tid>
 * [/leaf] 解析 + 观察者视图校验 (phase14 只建枚举面, 叶面
 * 经 strrchr 误落主进程)。tid 须为该进程主线程或存活
 * guest 线程, 且以观察者视图号命名 (ns 内 ns_tid, 全局号
 * 不可达; ns 外全局 tid)。leaf_out: ""=目录本身, "fd",
 * 或叶名 (含 '/' 的深层形不在此面)。校验不过回 NULL。 */
static uk_proc *uk_proc_task_parse(uk_kernel *k, const char *guest,
                                   uint32_t *tid_view,
                                   const char **leaf_out) {
    uk_proc *viewer = uk_cur_proc(k), *q = NULL;
    const char *r = NULL, *leaf;
    char *end; long v; int j;
    if (!strncmp(guest, "/proc/self/task/", 16)) {
        q = viewer; r = guest + 16;
    } else if (!strncmp(guest, "/proc/thread-self/task/", 23)) {
        q = viewer; r = guest + 23;
    } else if (!strncmp(guest, "/proc/", 6) &&
               guest[6] >= '0' && guest[6] <= '9') {
        const char *s = guest + 6;
        while (*s >= '0' && *s <= '9') s++;
        if (!strncmp(s, "/task/", 6)) {
            q = uk_proc_lookup_path(k, (uint32_t)atoi(guest + 6));
            r = s + 6;
        }
    }
    if (!q || !r || *r < '0' || *r > '9') return NULL;
    v = strtol(r, &end, 10);
    if (v <= 0 || (*end && *end != '/')) return NULL;
    leaf = *end ? end + 1 : end;
    /* phase16: fd/<n> 深层形放行 (链接面由 uk_proc_fd_parse
     * 消费, 其余叶面消费点按名不命中恒 ENOENT)。
     * phase17: fdinfo/<n> 深层形同放行 (uk_proc_fdinfo_parse)。 */
    if (strchr(leaf, '/') &&
        !((!strncmp(leaf, "fd/", 3) && leaf[3] >= '0' &&
           leaf[3] <= '9' && !strchr(leaf + 3, '/')) ||
          (!strncmp(leaf, "fdinfo/", 7) && leaf[7] >= '0' &&
           leaf[7] <= '9' && !strchr(leaf + 7, '/')) ||
          /* linux_kernel phase26: task/<tid>/ns/<type> */
          (!strncmp(leaf, "ns/", 3) && !strchr(leaf + 3, '/'))))
        return NULL;
    if ((uint32_t)v ==
        (viewer && viewer->ns_pid ? q->ns_pid : q->pid)) {
        *tid_view = (uint32_t)v; *leaf_out = leaf; return q;
    }
    for (j = 0; j < UK_NGTHR; j++) {
        uint32_t vid;
        if (!k->gthr[j].used || !k->gthr[j].alive ||
            k->gthr[j].pid != q->pid || k->gthr[j].tid == q->pid)
            continue;
        vid = viewer && viewer->ns_pid ? k->gthr[j].ns_tid
                                       : k->gthr[j].tid;
        if (vid && vid == (uint32_t)v) {
            *tid_view = vid; *leaf_out = leaf; return q;
        }
    }
    return NULL;
}
/* rootfs-boot phase18: per-thread comm 按观察者视图 tid 查
 * (task/<tid>/thread-self 叶面; 主线程/未改名回进程 comm,
 * 旧面恒进程 comm 且 worker PR_SET_NAME 冲 leader)。 */
static const char *uk_thread_comm(uk_kernel *k, const uk_proc *viewer,
                                  uk_proc *q, uint32_t tid_view) {
    int j;
    for (j = 0; j < UK_NGTHR; j++) {
        uint32_t vid;
        if (!k->gthr[j].used || !k->gthr[j].alive ||
            k->gthr[j].pid != q->pid || !k->gthr[j].comm[0])
            continue;
        vid = viewer && viewer->ns_pid ? k->gthr[j].ns_tid
                                       : k->gthr[j].tid;
        if (vid && vid == tid_view) return k->gthr[j].comm;
    }
    return q->comm;
}
/* CVE phase30: status 目标线程 tid_view 反查全局 tid。
 * 旧面 Seccomp/Seccomp_filters 恒取调用者 uk_tls_tid
 * (q==p 时) 或主线程 (他进程时): worker 读
 * /proc/self/status 误报自身 filter、主线程读
 * task/<worker>/status 误报主线程模式、他进程
 * task/<tid> 恒主线程。Linux 口径: <pid>/status 与
 * self 为 leader, thread-self 为调用线程,
 * task/<tid> 为该 tid——三面 tid_view 已分别定版
 * (进程面=pid 视图/thread-self=本 tid/task=目标 tid),
 * 此处统一反查全局 tid 供逐线程 seccomp 槽取数。 */
static uint32_t uk_task_global_tid(uk_kernel *k,
                                   const uk_proc *viewer,
                                   uk_proc *q, uint32_t tid_view) {
    int j;
    if (tid_view == (viewer && viewer->ns_pid ? q->ns_pid
                                               : q->pid))
        return q->pid;
    for (j = 0; j < UK_NGTHR; j++) {
        uint32_t vid;
        if (!k->gthr[j].used || !k->gthr[j].alive ||
            k->gthr[j].pid != q->pid)
            continue;
        vid = viewer && viewer->ns_pid ? k->gthr[j].ns_tid
                                       : k->gthr[j].tid;
        if (vid && vid == tid_view) return k->gthr[j].tid;
    }
    return q->pid;
}
/* phase18: status Threads:/stat num_threads 真值 (存活
 * gthr 计数, 至少 1; 旧面 stat 恒 1/status 无此行)。 */
static int uk_thread_count(uk_kernel *k, uk_proc *q) {
    int j, n = 0;
    for (j = 0; j < UK_NGTHR; j++)
        if (k->gthr[j].used && k->gthr[j].alive &&
            k->gthr[j].pid == q->pid) n++;
    return n ? n : 1;
}
/* 路径是否为 task/<tid> 形 (校验失败也须 ENOENT, 不得
 * 落回主进程叶面冒充)。 */
static int uk_proc_task_form(const char *guest) {
    const char *s;
    if (!strncmp(guest, "/proc/self/task/", 16) ||
        !strncmp(guest, "/proc/thread-self/task/", 23))
        return 1;
    if (strncmp(guest, "/proc/", 6) ||
        guest[6] < '0' || guest[6] > '9') return 0;
    s = guest + 6;
    while (*s >= '0' && *s <= '9') s++;
    return !strncmp(s, "/task/", 6);
}
/* phase17: fdinfo 解析/ fd 表前置声明 (定义在 uk_proc_fd_parse
 * 旁, uk_procfs_gen/目录快照先行消费)。fd_out=-1 为目录形。 */
static uk_proc *uk_proc_fdinfo_parse(uk_kernel *k, const char *guest,
                                     int *fd_out);
static uk_fd *uk_proc_fd_tab(uk_kernel *k, uk_proc *q);
static void uk_fd_obj_ref(uk_kernel *k, uk_fd *f, int delta);
static int32_t uk_extra_read(uk_kernel *k, uint32_t fd, uint32_t buf,
                             uint32_t n); /* uk_sys_extra.inc */
/* rootfs-boot phase30: xattr 同 inode 面钩子 (uk_sys_extra.inc) */
static void ukx_xattr_link_sync(uk_kernel *k, const char *src,
                                const char *dst);
static void ukx_xattr_rename(uk_kernel *k, const char *oldp,
                             const char *newp);
static void ukx_xattr_unlink(uk_kernel *k, const char *mpath);
static int ukx_xattr_hostfile_migrate(uk_kernel *k,
                                      const char *mpath,
                                      int32_t fi); /* phase62 */
static void ukx_xattr_hostfile_close(uk_kernel *k,
                                     int32_t obj); /* phase62 */
/* rootfs-boot phase19: fdinfo 类型专属行 (signalfd/timerfd/
 * inotify 状态在 sys_extra 旁表, 定义在 uk_sys_extra.inc;
 * 返回追加字节数, 无专属行回 0, 不建旁表)。 */
static int uk_extra_fdinfo(uk_kernel *k, uk_fd *f, char *out,
                           size_t cap);
static void uk_extra_fd_ref(uk_kernel *k, uk_fd *f, int delta);
static int32_t uk_extra_write(uk_kernel *k, uint32_t fd, uint32_t buf,
                              uint32_t n);
/* distro phase143: /dev/mqueue mq 对象面桥 (uk_sys_extra.inc) */
static int uk_mq_file_stat143(uk_kernel *k, const char *guest,
                              uint32_t *mode, uint32_t *uid,
                              uint32_t *gid, uint64_t *ino);
static int32_t uk_mq_file_open143(uk_kernel *k,
                                  const char *guest,
                                  uint32_t flags, uint32_t mode);
static int uk_mq_file_unlink143(uk_kernel *k, const char *guest,
                                int removedir);
static void uk_mq_dir_snapshot143(uk_kernel *k, uk_hostfile *h);
static int uk_mq_fd_face143(uk_kernel *k, uk_fd *f,
                            uint32_t *mode, uint32_t *uid,
                            uint32_t *gid);
static int32_t uk_extra_ioctl(uk_kernel *k, uint32_t fd, uint32_t cmd,
                              uint32_t arg);
static int uk_extra_waiter_complete(uk_kernel *k, uk_waiter *w,
                                    int32_t *result);
static int32_t uk_extra_waiter_timeout(uk_kernel *k, uk_waiter *w);
static void uk_extra_on_proc_exit(uk_kernel *k, uint32_t pid);
static void uk_proc_save_fds(uk_kernel *k) {
    uk_proc *p = uk_proc_find(k, k->fds_owner);
    if (!p) return;
    memcpy(p->fds, k->fds, sizeof(k->fds));
    snprintf(p->cwd, sizeof(p->cwd), "%s", k->cwd);
    p->cwd_fi = k->cwd_fi; p->cwd_gen = k->cwd_gen;
    p->cwd_deleted = k->cwd_deleted;
    snprintf(p->comm, sizeof(p->comm), "%s", k->comm);
    p->curctx = k->curctx; p->umask_val = k->umask_val;
    p->guest_curctx = k->guest_curctx; /* phase21 per-proc guest 域 */
    /* guest phase1: k->uid/k->gid 是 euid/egid 镜像 (proc_switch
     * 载入), real uid/gid 以进程表为真源不得被镜像覆盖——旧写
     * 法每次切换把 real 冲成 effective, setuid 降权后 real
     * 丢失。凭据 syscall 双写 p 与 k 镜像, 此处只回存镜像面。 */
    p->euid = k->uid; p->egid = k->gid;
    p->mem = k->mem;
}
/* 切换当前进程: fd 表/cwd/comm/ctx/uid 随进程 (线程共享所属进程)。 */
static void uk_proc_switch(uk_kernel *k, uint32_t pid) {
    uk_proc *p;
    if (k->fds_owner == pid && k->cur_pid == pid) return;
    uk_proc_save_fds(k);
    p = uk_proc_find(k, pid);
    if (!p) p = &k->procs[0];
    memcpy(k->fds, p->fds, sizeof(k->fds));
    snprintf(k->cwd, sizeof(k->cwd), "%s", p->cwd);
    k->cwd_fi = p->cwd_fi; k->cwd_gen = p->cwd_gen;
    k->cwd_deleted = p->cwd_deleted;
    snprintf(k->comm, sizeof(k->comm), "%s", p->comm);
    k->curctx = p->curctx; k->umask_val = p->umask_val;
    k->guest_curctx = p->guest_curctx; /* phase21 */
    k->uid = p->euid; k->gid = p->egid; k->pid = p->pid;
    k->fds_owner = p->pid; k->cur_pid = p->pid;
    p->mem = k->mem;
}
static void uk_wake_tid(uk_kernel *k, uint32_t tid, int32_t result,
                        int depth, uint32_t pid) {
    int i;
    for (i = 0; i < k->npw; i++)
        if (k->pend_wake[i].tid == tid && k->pend_wake[i].depth == depth)
            return;
    if (k->npw < UK_NWAKE) {
        k->pend_wake[k->npw].tid = tid;
        k->pend_wake[k->npw].result = result;
        k->pend_wake[k->npw].depth = depth;
        k->pend_wake[k->npw].pid = pid;
        k->npw++;
    }
}
/* lk46: 把同 depth、同进程的待唤醒名单填入 ctx, 多 result
 * 同切片逐线程 wake_results 投递 (旧面只投首 result 组,
 * 余者等下一 svc 入口 drain, 全阻塞/纯自旋面 sibling 不醒)。
 * wake_result 保留首 result 旧口径。pid 判定: ctx tid 经
 * gthr 归属进程, 主线程 tid=pid。
 * run_depth 为全局量, 他进程 syscall (bash wait4) 误 drain 会把
 * 唤醒交到错误解释器丢失 (curl resolver 主线程永不醒实测)。 */
static void uk_drain_wakes(uk_kernel *k, uk_arm64_thread_ctx *ctx) {
    int i, w = 0; int32_t res = 0; int have = 0;
    uint32_t ctx_pid = ctx->tid;
    if (ctx->nwake) return;
    for (i = 0; i < UK_NGTHR; i++)
        if (k->gthr[i].used && k->gthr[i].tid == ctx->tid &&
            k->gthr[i].pid) { ctx_pid = k->gthr[i].pid; break; }
    for (i = 0; i < k->npw; i++) {
        if (k->pend_wake[i].depth != k->run_depth ||
            (k->pend_wake[i].pid && k->pend_wake[i].pid != ctx_pid)) {
            k->pend_wake[w++] = k->pend_wake[i]; continue;
        }
        if (!have) { res = k->pend_wake[i].result; have = 1; }
        if (ctx->nwake < UK_NWAKE) {
            ctx->wake_results[ctx->nwake] = k->pend_wake[i].result;
            ctx->wake_tids[ctx->nwake++] = k->pend_wake[i].tid;
        } else k->pend_wake[w++] = k->pend_wake[i];
    }
    k->npw = w;
    if (have) ctx->wake_result = res;
}
static void uk_service_waiters(uk_kernel *k);
static void uk_sock_connect_waiter_service(uk_kernel *k, uk_waiter *w); /* syscall_fail phase35 */
static void uk_sock_waiter_service(uk_kernel *k, uk_waiter *w); /* syscall_fail phase50 */
static void uk_sock_connect_waiter_ref_drop(uk_kernel *k, uk_waiter *w); /* phase36 */
static void uk_sig_send(uk_kernel *k, uk_proc *p, int sig);
static void uk_sig_send_tid(uk_kernel *k, uk_proc *p, int sig,
                            uint32_t target_tid); /* lk52 */
static void uk_fd_owner_notify(uk_kernel *k, int kind, int obj, int side);
/* 墙钟单调 ms (ppoll/pselect/epoll waiter 超时判定; guest
 * clock_gettime 同为宿主墙钟, 两者同源)。 */
static int64_t uk_wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
/* distro phase113: VTIME 多读者串行逐读计时 (phase112 登记
 * 共用截止销账)。宿主 Linux pty 实测 tty 读串行化: 后读者
 * 等前读者完成才起 VTIME (VMIN=0/VTIME=5 错峰 0.3s: A
 * 0.507s 回 0, B 自身 0.713s 回 0; VMIN=5 预置 ab A
 * 0.504s 回 ab, B 无首字节续等不回 0)。旧面多读者共用
 * in_vtime_deadline_ms 一截止同时到期。现 per-tty FIFO
 * 读者队列: 队首按状态起计时 (VMIN=0 空等/VMIN>0 有部分
 * 字节起 VTIME, VMIN>0 空等首字节不起), 排队者不起计时,
 * 队首完成/中断/退出后晋升下一读者按当时状态起计时并
 * 同步其 waiter deadline。in_vtime_deadline_ms 保留为队首
 * 截止镜像供既有预检。队列满 8 读者回 -1 调用方维持旧
 * 共用面登记。 */
static void uk_tty_vtime_sync(uk_tty *t) {
    t->in_vtime_deadline_ms = t->vtime_tids[0] && t->vtime_dls[0] > 0
        ? t->vtime_dls[0] : 0;
}
static int uk_tty_vtime_find(uk_tty *t, uint32_t tid) {
    int i;
    for (i = 0; i < 8; i++) if (t->vtime_tids[i] == tid) return i;
    return -1;
}
static int64_t uk_tty_vtime_start_dl(uk_tty *t) {
    if (!(t->tio.lflag & 0x2u) && t->tio.cc[5] &&
        (t->in_len || !t->tio.cc[6]))
        return uk_wall_ms() + t->tio.cc[5] * 100;
    return -1;
}
static void uk_tty_vtime_waiter_dl(uk_kernel *k, uk_tty *t,
                                   uint32_t tid, int64_t dl) {
    int i, idx = (int)(t - k->ttys);
    for (i = 0; i < UK_NWAIT; i++) {
        uk_waiter *w = &k->waiters[i];
        if (!w->used || w->tid != tid) continue;
        if ((w->kind == 2 && w->obj == idx) ||
            (w->kind == 8 && w->options == 12 &&
             w->iov[0][0] == 2 && w->iov[0][1] == (uint64_t)idx))
            w->deadline_ms = dl;
    }
}
static int uk_tty_vtime_register(uk_tty *t, uint32_t tid) {
    int i = uk_tty_vtime_find(t, tid);
    if (i >= 0) return i;
    for (i = 0; i < 8; i++) if (!t->vtime_tids[i]) {
        t->vtime_tids[i] = tid;
        t->vtime_dls[i] = i == 0 ? uk_tty_vtime_start_dl(t) : -1;
        uk_tty_vtime_sync(t);
        return i;
    }
    return -1;
}
static uint32_t uk_tty_vtime_done(uk_kernel *k, uk_tty *t,
                                  uint32_t tid) {
    int i = uk_tty_vtime_find(t, tid);
    if (i < 0) return 0;
    for (; i < 7; i++) {
        t->vtime_tids[i] = t->vtime_tids[i + 1];
        t->vtime_dls[i] = t->vtime_dls[i + 1];
    }
    t->vtime_tids[7] = 0; t->vtime_dls[7] = -1;
    if (t->vtime_tids[0]) {
        t->vtime_dls[0] = uk_tty_vtime_start_dl(t);
        uk_tty_vtime_waiter_dl(k, t, t->vtime_tids[0],
                               t->vtime_dls[0]);
    }
    uk_tty_vtime_sync(t);
    return t->vtime_tids[0];
}
static int uk_tty_vtime_queued(uk_tty *t, uint32_t tid) {
    return t->vtime_tids[0] && t->vtime_tids[0] != tid;
}

/* ---- fd 对象引用 ---- */
static void uk_fd_obj_ref(uk_kernel *k, uk_fd *f, int delta) {
    if (f->kind == UK_FD_GPU && f->obj >= 1 && f->obj <= 256 &&
        k->vgpu_opens[f->obj - 1].used) {
        /* gpu phase131: per-open 表项 ref (dup/fork/SCM
         * 共享 open file description); 末关 client_close
         * 回收对象/master/事件, 表项清零不继承。 */
        int idx = f->obj - 1;
        k->vgpu_opens[idx].ref += delta;
        if (k->vgpu_opens[idx].ref <= 0) {
            if (k->vgpu && k->vgpu_opens[idx].client_open)
                uk_vgpu_client_close(k->vgpu,
                                     k->vgpu_opens[idx].client);
            memset(&k->vgpu_opens[idx], 0,
                   sizeof(k->vgpu_opens[idx]));
        }
    } else if (f->kind == UK_FD_SWSYNC ||
               f->kind == UK_FD_SYNCFILE) {
        uk_sync_ref(f->kind, f->obj, delta); /* ark phase2 */
    } else if (f->kind >= 15 && f->kind <= 26) {
        uk_extra_fd_ref(k, f, delta);  /* 销账切片 fd kind */
    } else if (f->kind == UK_FD_SOCK || f->kind == UK_FD_EPOLL ||
        f->kind == UK_FD_EVENTFD) {
        uk_sock_fd_ref(k, f, delta);   /* 第十五阶段 C */
    } else if (f->kind == UK_FD_PIPE && f->obj >= 0 && f->obj < UK_NPIPE) {
        uk_pipe *pp = &k->pipes[f->obj];
        /* guest phase37: RDWR (proc-fd 重开形) 双向计数,
         * 自身算写者不 EOF (宿主实测); RD/WR 单向不变。
         * guest phase42: O_PATH fd 不计 readers/writers
         * (宿主实测写端 O_PATH 持有时原写端关即 EOF、
         * 读端 O_PATH 持有时原读端关即 EPIPE; 旧共享
         * 复制计数延迟两者)。dup/fork/close 同 flag
         * 对称跳过。 */
        if (f->flags & UK_O_PATH) {
            /* 只保活对象 (原两端全关后仍可经 O_PATH fd
             * 重开, 宿主实测), 不计数不通知。 */
            pp->opath_refs += delta;
        } else {
            if ((f->flags & 3) != 1) pp->readers += delta;
            if ((f->flags & 3) != 0) pp->writers += delta;
            /* lk23: 写者全关 EOF 通知读端 owner, 读者全关
             * 通知写端 owner (宿主实测; FASYNC+owner 才发)。 */
            if (delta < 0 && pp->writers <= 0)
                uk_fd_owner_notify(k, UK_FD_PIPE, f->obj, 0);
            if (delta < 0 && pp->readers <= 0)
                uk_fd_owner_notify(k, UK_FD_PIPE, f->obj, 1);
        }
        if (pp->readers <= 0 && pp->writers <= 0 &&
            pp->opath_refs <= 0) {
            pp->used = 0;
            /* rwd phase6: FIFO pipe 回收清条目关联, 防
             * pipe 槽复用后旧 FIFO 节点误接新管道。 */
            { uint32_t i_;
              for (i_ = 0; i_ < k->file_cap; i_++)
                  if (k->files[i_].fifo_pipe ==
                      (uint32_t)f->obj + 1)
                      k->files[i_].fifo_pipe = 0; }
        }
    } else if ((f->kind == UK_FD_PTY_MASTER || f->kind == UK_FD_PTY_SLAVE) &&
               f->obj >= 0 && f->obj < UK_NTTY) {
        uk_tty *t = &k->ttys[f->obj];
        /* guest phase45: O_PATH pty fd 不计 master/slave
         * (宿主实测 O_PATH slave 持有时原 slave 关 master
         * 读 EIO、O_PATH master 持有时原 master 关 slave
         * 读 EOF; 旧面计数延迟两者, 同 pipe phase42 形)。
         * 只保活 tty 对象供重开判定, dup/fork/close 同
         * flag 对称跳过。 */ 
        if (f->flags & UK_O_PATH) t->opath_refs += delta;
        else if (f->kind == UK_FD_PTY_MASTER) t->master_open += delta;
        else t->slave_open += delta;
        if (t->master_open <= 0 && t->slave_open <= 0 &&
            t->opath_refs <= 0 && !t->console) {
            free(t->raw); t->raw = NULL; t->used = 0;
        }
    } else if ((f->kind == UK_FD_HOSTFILE || f->kind == UK_FD_DIR) &&
               f->obj >= 0 && f->obj < UK_NHOSTF) {
        /* hostfile 以 fd 引用计数存 gen 字段复用: 用 off 外的计数表 */
        static int dummy; (void)dummy;
        /* 引用计数借 hostfiles[].readonly 高位不可靠, 改用静态表 */
        extern int uk_hostf_refs[UK_NHOSTF];
        uk_hostf_refs[f->obj] += delta;
        if (uk_hostf_refs[f->obj] <= 0) {
            uk_hostfile *h = &k->hostfiles[f->obj];
            if (h->hostfd >= 0) close(h->hostfd);
            h->hostfd = -1; free(h->ents); h->ents = NULL;
            free(h->gen); h->gen = NULL;
            free(h->load_buf); h->load_buf = NULL; h->load_len = 0;
            h->used = 0;
            uk_hostf_refs[f->obj] = 0;
        }
    }
}
int uk_hostf_refs[UK_NHOSTF];
static int uk_alloc_fd(uk_kernel *k) {
    int fd;
    /* 0/1/2 默认保留给 stdin/stdout/stderr (无 console 时不被占走);
     * 但 guest 显式 close 后按 POSIX 最低 fd 复用 (ash 后台作业关
     * stdin 后 open /dev/null 须得 fd 0, 第六阶段实测)。 */
    { uk_proc *p = uk_cur_proc(k);
      uint32_t lim = uk_nofile_cur(k); /* phase33 NOFILE 真强制 */
      for (fd = 0; fd < (int)lim; fd++) {
          if (k->fds[fd].used) continue;
          if (fd < 3 && !(p->stdio_closed & (1u << fd))) continue;
          return fd;
      } }
    return -1;
}
/* linux_kernel phase13: fd 余量判定 (同 uk_alloc_fd 口径:
 * NOFILE 软限内空槽, stdio 未关的 0/1/2 不计)。extra fd
 * 创建点在 obj 分配前先查 EMFILE 防 obj 漏占 (同 phase12
 * ENFILE 口径)。 */
static int uk_fd_room(uk_kernel *k, int need) {
    uk_proc *p = uk_cur_proc(k);
    uint32_t lim = uk_nofile_cur(k);
    int fd, free_n = 0;
    for (fd = 0; fd < (int)lim; fd++) {
        if (k->fds[fd].used) continue;
        if (fd < 3 && !(p->stdio_closed & (1u << fd))) continue;
        if (++free_n >= need) return 1;
    }
    return 0;
}
static void uk_close_fd_at(uk_kernel *k, int fd) {
    uk_fd *f;
    if (fd < 0 || fd >= UK_NFD || !k->fds[fd].used) return;
    f = &k->fds[fd];
    if (f->kind == UK_FD_FILE && f->file < k->file_cap)
        (void)uk_persist_sync_idx(k, (int32_t)f->file); /* apt phase2: close 改可 defer (dpkg 逐文件 close force+fsync 使 tzdata 解包数小时); fsync/flush/exit 仍强制 */
    if (f->kind == UK_FD_BINDER) uk_binder_fd_close(k, (uint32_t)fd);
    if (f->kind == UK_FD_INPUT) k->input_grabbed = 0;
    /* phase57: POSIX fcntl 锁随进程关闭该文件任一 fd 释放;
     * flock/OFD 锁归 OFD, 在 uk_ofd_unref ref 归零时释放
     * (继承 fd 的子进程退出不释放父进程仍持有的 OFD 锁)。 */
    uk_lock_drop_posix_close(k, f, uk_cur_proc(k)->pid);
    { int32_t tfi = ((f->kind == UK_FD_FILE ||
                      /* rwd phase7: 已删 FIFO 节点隐藏条目
                       * 末关回收同 FILE 面 */
                      (f->kind == UK_FD_PIPE && f->file < k->file_cap &&
                       k->files[f->file].used &&
                       (k->files[f->file].mode & 0170000u) ==
                           0010000u &&
                       k->files[f->file].fifo_pipe ==
                           (uint32_t)(f->obj + 1))) &&
                     f->file < k->file_cap &&
                     k->files[f->file].used &&
                     (strstr(k->files[f->file].path, "/.uk-tmpfile-") ||
                      /* rwd phase2: open 后 unlink 保活的隐藏
                       * 条目同 O_TMPFILE 回收口径 */
                      !strncmp(k->files[f->file].path,
                               "\001ukunlinked", 11)))
                        ? (int32_t)f->file : -1;
      /* rootfs-boot phase62: hostfile 末关回收身份
       * 合成 xattr 键 (同身份另一 hostfile 在则保留)。 */
      if (f->kind == UK_FD_HOSTFILE && f->obj >= 0 &&
          f->obj < UK_NHOSTF) {
          extern int uk_hostf_refs[UK_NHOSTF];
          if (uk_hostf_refs[f->obj] <= 1)
              ukx_xattr_hostfile_close(k, f->obj);
      }
      uk_fd_obj_ref(k, f, -1);
      uk_ofd_unref(k, f->ofd);
      memset(f, 0, sizeof(*f));
      if (tfi >= 0) { /* O_TMPFILE: 无 fd 引用即回收匿名条目 */
          int refs = 0, pi, fj;
          /* rwd phase7: refs 同 uk_file_fd_refs 口径计
           * FIFO 节点 fd (关联仍在时) */
          for (fj = 0; fj < UK_NFD; fj++)
              if (k->fds[fj].used && k->fds[fj].file == (uint32_t)tfi &&
                  (k->fds[fj].kind == UK_FD_FILE ||
                   (k->fds[fj].kind == UK_FD_PIPE &&
                    k->files[tfi].fifo_pipe ==
                        (uint32_t)(k->fds[fj].obj + 1)))) refs++;
          for (pi = 0; pi < UK_NPROC; pi++) {
              if (!k->procs[pi].used || k->procs[pi].pid == k->cur_pid)
                  continue;
              for (fj = 0; fj < UK_NFD; fj++)
                  if (k->procs[pi].fds[fj].used &&
                      k->procs[pi].fds[fj].file == (uint32_t)tfi &&
                      (k->procs[pi].fds[fj].kind == UK_FD_FILE ||
                       (k->procs[pi].fds[fj].kind == UK_FD_PIPE &&
                        k->files[tfi].fifo_pipe ==
                            (uint32_t)(k->procs[pi].fds[fj].obj + 1))))
                      refs++;
          }
          if (!refs) {
              /* rootfs-boot phase61: 隐藏条目 xattr 同步
               * 副本键随末关回收同清, 防孤儿键占表。 */
              ukx_xattr_unlink(k, k->files[tfi].path);
              k->files[tfi].used = 0;
          }
      } }
    uk_service_waiters(k);
}
/* guest phase66: copy-up 前已打开的 hostfile fd 重绑上层。
 * 下层文件先读打开 (hostfile 直读宿主下层), 此后经本名/
 * 硬链另一名写打开 copy-up 改内容/属性, 旧 fd 仍 pread
 * 下层陈旧内容 (read/mmap/lseek/sendfile 实测), 与硬链
 * 同 inode 语义分叉。fd 触碰面 (uk_sys_inner 分派前) 按
 * 打开时身份 ino 扫上层组员: 有同 lower (dev,ino) 普通
 * 文件条目即把本名 copy-up 入组 (本名已删/改名覆盖/重建
 * 新文件时不误绑新身份, 直绑组员条目) 并将 fd 重绑为
 * memfs FILE 面, off/flags/OFD (锁/lease/owner) 保留。
 * 无组员维持下层直读不全量 copy-up; 生成面/目录不入。
 * 只放行不变。 */
static void uk_hostfile_rebind(uk_kernel *k, int fd) {
    uk_fd *f; uk_hostfile *h; struct stat st;
    int32_t sib = -1, fi; uint32_t i; char mpath[UK_PATH_CAP];
    if (fd < 0 || fd >= UK_NFD) return;
    f = &k->fds[fd];
    if (!f->used || f->kind != UK_FD_HOSTFILE) return;
    if (f->obj < 0 || f->obj >= UK_NHOSTF) return;
    h = &k->hostfiles[f->obj];
    if (!h->used || h->is_dir || h->gen || h->hostfd < 0 ||
        !h->snap_ino) return;
    for (i = 0; i < k->file_cap; i++) {
        uk_file *e = &k->files[i];
        if (!e->used || e->lower_ino != h->snap_ino) continue;
        if ((e->mode & 0170000u) != 0100000u) continue;
        if (e->path[0] == '\001') continue; /* 隐藏已删条目 */
        sib = (int32_t)i; break;
    }
    if (sib < 0) return;
    if (fstat(h->hostfd, &st) != 0 || !S_ISREG(st.st_mode) ||
        k->files[sib].lower_dev != (uint64_t)st.st_dev ||
        k->files[sib].lower_ino != (uint64_t)st.st_ino)
        return;
    uk_memfs_path(k, h->guest, mpath, sizeof(mpath));
    fi = uk_file_find(k, mpath);
    if (fi < 0 || k->files[fi].lower_ino != (uint64_t)st.st_ino ||
        k->files[fi].lower_dev != (uint64_t)st.st_dev) {
        fi = -1;
        if (!h->name_replaced) {
            int32_t cf = uk_overlay_copyup(k, h->guest, mpath);
            if (cf >= 0 &&
                k->files[cf].lower_ino == (uint64_t)st.st_ino &&
                k->files[cf].lower_dev == (uint64_t)st.st_dev)
                fi = cf;
        }
        if (fi < 0) fi = sib;
    }
    uk_fd_obj_ref(k, f, -1);
    f->kind = UK_FD_FILE; f->file = (uint32_t)fi; f->obj = 0;
    f->ctx = k->files[fi].ctx;
}
static void uk_proc_close_fds(uk_kernel *k, uk_proc *p, int cloexec_only) {
    int fd;
    uk_proc_switch(k, p->pid);
    for (fd = 0; fd < UK_NFD; fd++) {
        if (!k->fds[fd].used) continue;
        if (cloexec_only && !(k->fds[fd].flags & 0x80000u)) continue;
        uk_close_fd_at(k, fd);
    }
    uk_proc_save_fds(k);
}

/* ---- ring buffer ---- */
static uint32_t uk_ring_put(uint8_t *buf, uint32_t cap, uint32_t *head,
                            uint32_t *len, const uint8_t *src, uint32_t n) {
    uint32_t i, space = cap - *len;
    if (n > space) n = space;
    for (i = 0; i < n; i++) buf[(*head + *len + i) % cap] = src[i];
    *len += n;
    return n;
}
static uint32_t uk_ring_get(uint8_t *buf, uint32_t cap, uint32_t *head,
                            uint32_t *len, uint8_t *dst, uint32_t n) {
    uint32_t i;
    if (n > *len) n = *len;
    for (i = 0; i < n; i++) dst[i] = buf[(*head + i) % cap];
    *head = (*head + n) % cap; *len -= n;
    return n;
}
/* distro phase122: inq 入队统一清边界标记, bound 时段末
 * 置标记 -- canonical 读在段末停 (VEOF 部分提交/切 raw
 * 提交段切回 canonical 后仍独立成段, 宿主 pty 实测);
 * 标记随环位置复用在入队时清除, flush 后不残留误判。 */
static void uk_tty_inq_put(uk_tty *t, const uint8_t *src,
                           uint32_t n, int bound) {
    uint32_t i, space = sizeof(t->inq) - t->in_len;
    if (n > space) n = space;
    /* raw 追加 (bound=0) 时段末标记随尾移动: 已提交段
     * 后 raw 字并入同段 (宿主实测 ab+DEL/abc+x 同段)。 */
    int move = !bound && n && t->in_len &&
        t->inq_bound[(t->in_head + t->in_len - 1) % sizeof(t->inq)];
    if (move)
        t->inq_bound[(t->in_head + t->in_len - 1) % sizeof(t->inq)] = 0;
    for (i = 0; i < n; i++)
        t->inq_bound[(t->in_head + t->in_len + i) % sizeof(t->inq)] = 0;
    if (n && (bound || move))
        t->inq_bound[(t->in_head + t->in_len + n - 1) %
                     sizeof(t->inq)] = 1;
    uk_ring_put(t->inq, sizeof(t->inq), &t->in_head, &t->in_len,
                src, n);
    t->in_gen++;
}
/* distro phase122: canonical 未提交行提交入 inq (切 raw
 * 时宿主即时可读); 装不下部分移动余量留 linebuf (phase80
 * 短写守卫下 in_len+line_len<=4096 恒装得下, 余量面登记)。 */
static void uk_tty_commit_line(uk_tty *t) {
    uint32_t space, n;
    if (!t->line_len) return;
    space = sizeof(t->inq) - t->in_len;
    n = t->line_len < space ? t->line_len : space;
    if (n) uk_tty_inq_put(t, t->linebuf, n, n == t->line_len);
    if (n < t->line_len)
        memmove(t->linebuf, t->linebuf + n, t->line_len - n);
    t->line_len -= n;
}
/* distro phase122: canonical 首段可读长 (至 NL/段末标记)。 */
static uint32_t uk_tty_canon_seg(uk_tty *t, uint32_t cap) {
    uint32_t i, n = t->in_len < cap ? t->in_len : cap;
    /* 段末标记优先于段内 NL (raw 扩展段跨 NL 同段回)。 */
    for (i = 0; i < n; i++)
        if (t->inq_bound[(t->in_head + i) % sizeof(t->inq)])
            return i + 1;
    for (i = 0; i < n; i++)
        if (t->inq[(t->in_head + i) % sizeof(t->inq)] == '\n')
            return i + 1;
    return n;
}

/* ---- 信号 ---- */
static int uk_sig_is_stop(int sig) {
    return sig == 19 || sig == 20 || sig == 21 || sig == 22;
}
static int uk_sig_default_ignore(int sig) {
    return sig == 17 || sig == 23 || sig == 28; /* CHLD URG WINCH */
}
/* SELinux 可执行机制 phase18: altstack 子范围精确标记。
 * 先清旧 alt-only 栈标记 (原有 MAP_STACK/clone/主栈标记不
 * 带 altstack 位, 不误清); enable 时把重叠匿名区先按备用
 * 栈范围内的页界 split, 只标与 [sp, sp+sz) 重叠的子区,
 * 区外整页 mprotect 升执行回 process:execmem 而非误记
 * execstack (phase6 整重叠区标记边界)。备用栈起止未页
 * 对齐时边缘页整页标 (页粒度登记); split 槽满回落整区
 * 标记旧口径。只放行, 不削弱读写删。 */
static void uk_altstack_region_mark(uk_kernel *k, uint64_t sp,
                                    uint64_t sz, int enable) {
    int mi;
    for (mi = 0; mi < UK_NMAP; mi++)
        if (k->maps[mi].used && k->maps[mi].altstack) {
            k->maps[mi].altstack = 0;
            k->maps[mi].stack = 0;
        }
    if (!enable || !sz) return;
    /* CVE phase48: sp+sz 溢出饱和 (宿主 sz=-1 接受且
     * 全域覆盖; 旧面回绕致区标记漏标 execstack 误判)。 */
    { uint64_t end = sz > ~0ull - sp ? ~0ull : sp + sz;
      uint64_t lo = sp > ~0ull - (UK_PG - 1) ? ~0ull
                    : (sp + UK_PG - 1) & ~(uint64_t)(UK_PG - 1);
      uint64_t hi = end & ~(uint64_t)(UK_PG - 1);
      if (lo < hi && lo <= 0xffffffffull)
          (void)uk_maps_split(k, (uint32_t)lo);
      if (lo < hi && hi <= 0xffffffffull)
          (void)uk_maps_split(k, (uint32_t)hi); }
    for (mi = 0; mi < UK_NMAP; mi++) {
        uk_mmap_region *r = &k->maps[mi];
        if (r->used && r->file == -1 && !r->stack &&
            (uint64_t)r->addr < (sz > ~0ull - sp ? ~0ull : sp + sz) &&
            sp < (uint64_t)r->addr + r->len) {
            r->stack = 1; r->altstack = 1;
        }
    }
}
static void uk_proc_exit(uk_kernel *k, uk_proc *p, int status);
/* 当前线程信号阻塞 mask (per-thread, Linux 语义)。gthr 槽
 * 未建/不属本进程时回退 per-proc 面 (主线程镜像)。首次访问
 * 以 p->blocked 为初值 (fork/exec 继承面)。 */
static uint64_t *uk_cur_sigmask(uk_kernel *k, uk_proc *p) {
    int gi = uk_gthr_find(k, uk_tls_tid);
    if (gi >= 0 && k->gthr[gi].pid == p->pid) {
        if (!k->gthr[gi].sig_blocked_valid) {
            k->gthr[gi].sig_blocked = p->blocked;
            k->gthr[gi].sig_blocked_valid = 1;
        }
        return &k->gthr[gi].sig_blocked;
    }
    return &p->blocked;
}
/* lk53: 本线程定向 pending 队列指针 (无槽回 NULL)。 */
static uint64_t *uk_own_pending(uk_kernel *k, uk_proc *p) {
    int gi = uk_gthr_find(k, uk_tls_tid);
    if (gi >= 0 && k->gthr[gi].pid == p->pid)
        return &k->gthr[gi].sig_pending;
    return NULL;
}
/* lk47: ppoll/pselect/epoll sigmask per-thread 安装/恢复。
 * 旧面进程单值 poll_saved_mask/active: sibling sigmask 只
 * 写 p->blocked 不落本线程 gthr mask, uk_sig_send waiter
 * 判定看本线程 mask 故解阻塞信号唤不醒 sibling; 先装者
 * 占单值后装者被跳过, 任一返回恢复又 clobber 他线程。
 * 现真源 gthr poll_saved_mask/active, sig_blocked 即等待
 * 期 mask; leader 同步 p->blocked/poll_* 镜像供旧面;
 * 无 gthr 槽回退进程面。重放再入 active 不重存原 mask。 */
static void uk_poll_mask_install(uk_kernel *k, uk_proc *p,
                                 uint64_t mask) {
    int gi = uk_gthr_find(k, uk_tls_tid);
    mask &= ~((1ull << 8) | (1ull << 18)); /* KILL/STOP */
    if (gi >= 0 && k->gthr[gi].pid == p->pid) {
        if (!k->gthr[gi].poll_mask_active) {
            k->gthr[gi].poll_saved_mask = *uk_cur_sigmask(k, p);
            k->gthr[gi].poll_mask_active = 1;
            k->gthr[gi].sig_blocked = mask;
            k->gthr[gi].sig_blocked_valid = 1;
            if (uk_tls_tid == p->pid) {
                p->poll_saved_mask = k->gthr[gi].poll_saved_mask;
                p->poll_mask_active = 1;
                p->blocked = mask;
            }
        }
        return;
    }
    if (!p->poll_mask_active) {
        p->poll_saved_mask = p->blocked;
        p->poll_mask_active = 1;
        p->blocked = mask;
    }
}
static void uk_poll_mask_restore_tid(uk_kernel *k, uk_proc *p,
                                     uint32_t tid) {
    int gi = uk_gthr_find(k, tid);
    if (gi >= 0 && k->gthr[gi].pid == p->pid) {
        if (k->gthr[gi].poll_mask_active) {
            k->gthr[gi].sig_blocked =
                k->gthr[gi].poll_saved_mask;
            k->gthr[gi].sig_blocked_valid = 1;
            k->gthr[gi].poll_mask_active = 0;
            if (tid == p->pid) {
                p->blocked = k->gthr[gi].sig_blocked;
                p->poll_mask_active = 0;
            }
        }
        return;
    }
    if (tid == p->pid && p->poll_mask_active) {
        p->blocked = p->poll_saved_mask;
        p->poll_mask_active = 0;
    }
}
static void uk_poll_mask_restore_cur(uk_kernel *k, uk_proc *p) {
    uk_poll_mask_restore_tid(k, p,
                             uk_tls_tid ? uk_tls_tid : p->pid);
}
/* lk49/lk50: ppoll/pselect/epoll/sigsuspend 临时 sigmask
 * 打断投递的帧基准。宿主实测 (orig 阻塞 11+12, 临时
 * 阻塞 11+13+14, sa_mask 阻塞 10): handler 内
 * mask=临时|sa_mask|sig (15872), uc_sigmask=orig,
 * 返回后 orig。lk49 旧面 handler 基准误用 orig, 临时面
 * 多阻塞信号 (13/14) 在 handler 内丢失; lk50 分开两面:
 * 本函数回 saved 原 mask 只作 uc_sigmask 并清 active
 * (临时面已消费, wrapper 不再二次恢复), handler mask
 * 由调用方以投递时当前 (临时) mask | sa_mask | sig 装。 */
static uint64_t uk_sig_frame_mask(uk_kernel *k, uk_proc *p,
                                  uint64_t *mp) {
    int gi = uk_gthr_find(k, uk_tls_tid);
    if (gi >= 0 && k->gthr[gi].pid == p->pid) {
        if (k->gthr[gi].poll_mask_active) {
            k->gthr[gi].poll_mask_active = 0;
            if (uk_tls_tid == p->pid) p->poll_mask_active = 0;
            return k->gthr[gi].poll_saved_mask;
        }
        if (k->gthr[gi].sigsuspend_active) {
            k->gthr[gi].sigsuspend_active = 0;
            if (uk_tls_tid == p->pid) p->sigsuspend_active = 0;
            return k->gthr[gi].sigsuspend_saved;
        }
        return *mp;
    }
    if (uk_tls_tid == p->pid && p->poll_mask_active) {
        p->poll_mask_active = 0;
        return p->poll_saved_mask;
    }
    if (uk_tls_tid == p->pid && p->sigsuspend_active) {
        p->sigsuspend_active = 0;
        return p->sigsuspend_saved;
    }
    return *mp;
}
/* ---- 第九阶段 C: guest 可见 rt_sigframe (Linux arm64 布局) ----
 * 帧 4688 字节写在 guest 栈 (或 altstack), handler 入口
 * x0=sig x1=&siginfo x2=&ucontext sp=帧址 x30=restorer/trampoline。
 * 布局 (QEMU aarch64 实测核对): siginfo[0..128) ucontext@128
 * {uc_flags@128 uc_link@136 uc_stack@144 uc_sigmask@168}
 * sigcontext@304 {fault@304 regs[31]@312 sp@560 pc@568
 * pstate@576 __reserved@592[4096] 16 对齐}。__reserved 记录链:
 * fpsimd_context (magic 0x46508001, 528B: fpsr/fpcr/V0..V31),
 * sve_context (magic 0x53564501, vl/flags + Z/P/FFR, SVE 画像
 * 存在时), 零终止记录。无 SA_RESTORER 时 trampoline
 * (mov x8,#139; svc #0) 置帧尾保留区 (终止记录之后, 解析不扫),
 * 不再写 UK_MEM-2048 (会落入帧范围互踩)。
 * 投递点仍为 SVC 入口: 帧 pc=被中断 svc, x=其参数, sigreturn
 * 后该 svc 重执行 (重启语义); 与真内核 syscall 返回后投递的
 * pc/x0 差异为既有登记, 本切片不改投递时机。
 * 写帧原子性: 先全量校验帧区可写并在宿主缓冲组装整帧, 一次
 * memcpy 落 guest; 校验失败不写半帧、不进 handler, 以
 * SIGSEGV 终止 (真内核 force_sigsegv 语义)。
 * sigreturn 以 guest 帧为真源 (handler 改 ucontext 生效):
 * pstate 恢复 NZCV + PACM bit35 (phase39: SPSR_EL1.PACM
 * 同位号, 与快照 pacm 待消费位同源; trivial 画像恒 0;
 * handler 入口 PACM 清 0, 待消费位只存帧内; DAIF/EL/SS/IL
 * 等其余特权位掩码丢弃),
 * FPCR/FPSR 按 MSR 掩码, uc_sigmask 恢复且 KILL/STOP 不可阻塞;
 * 未知/重复/截断扩展块、VL 不符、缺 FPSIMD 块一律坏帧
 * SIGSEGV, 不忽略。SVE 块缺失时 Z 高位/P/FFR 清零 (V 取
 * FPSIMD 块)。帧未载的 ZA/SM·ZA/VL·SVL/画像由内部快照兜底;
 * TPIDR 不入帧, handler 改动保留 (真语义)。 */
#define UK_SIGFRAME_SIZE 4688u
#define UK_SF_UC        128u
#define UK_SF_SIGMASK   168u
#define UK_SF_REGS      312u
#define UK_SF_SP        560u
#define UK_SF_PC        568u
#define UK_SF_PSTATE    576u
#define UK_SF_RESERVED  592u
#define UK_FPSIMD_MAGIC 0x46508001u
#define UK_SVE_MAGIC    0x53564501u
static void uk_sig_frames_clear(uk_proc *p) {
    int i;
    for (i = 0; i < 16; i++) { free(p->frames[i].snap); p->frames[i].snap = NULL; }
    memset(p->frames, 0, sizeof(p->frames));
    p->frame_depth = 0;
}
static uint64_t uk_sf_get64(const uint8_t *f, uint32_t off) {
    uint64_t v; memcpy(&v, f + off, 8); return v;
}
static uint32_t uk_sf_get32(const uint8_t *f, uint32_t off) {
    uint32_t v; memcpy(&v, f + off, 4); return v;
}
static void uk_sigframe_build(uk_kernel *k, uint8_t *f, uk_proc *p, int sig,
                              const uk_arm64_thread_ctx *ctx,
                              int onstack, uint64_t restorer,
                              uint64_t cur_mask) {
    const uk_arm64_cpu_snapshot *s = &ctx->snap;
    uint32_t off = UK_SF_RESERVED;
    int i;
    (void)onstack;   /* 帧落点由投递方决定, uc_stack 见下 */
    memset(f, 0, UK_SIGFRAME_SIZE);
    /* siginfo: signo/errno/code=SI_USER/sender pid/uid */
    uk_put32(f, 0, (uint32_t)sig);
    if (sig == 31 && p->sig_sys_valid) {
        /* CVE phase22: seccomp TRAP siginfo (seccomp(2)):
         * si_errno=RET_DATA si_code=SYS_SECCOMP(1)
         * _sigsys{call_addr@16 syscall@24 arch@28} */
        uk_put32(f, 4, p->sig_sys_errno);
        uk_put32(f, 8, 1u);
        uk_put64(f, 16, p->sig_sys_call);
        uk_put32(f, 24, p->sig_sys_nr);
        /* CVE phase34: si_arch 原生面 (x86 翻译面非 AARCH64) */
        uk_put32(f, 28, p->sig_sys_arch ? p->sig_sys_arch
                                        : 0xC00000B7u);
        p->sig_sys_valid = 0;
    } else {
        /* phase13: si_pid 按接收者视图 (ns 外发送者回 0) */
        uk_put32(f, 16, uk_pid_for_viewer(k, p, p->sig_sender_pid[sig]));
        uk_put32(f, 24, p->sig_sender_uid[sig]);
    }
    /* ucontext: uc_stack / uc_sigmask (投递前 mask) */
    if (p->alt_sp) {
        uk_put64(f, 144, p->alt_sp);
        /* SS_ONSTACK 按中断 SP 是否在 altstack 内判定 (sas_ss_flags
         * 语义), 非按本帧是否落 altstack */
        /* CVE phase45: SS_AUTODISARM 随 uc_stack 携带
         * (宿主实测 handler uc_stack flags=0x80000000,
         * 投递后 altstack 本体禁用见投递点)。 */
        /* CVE phase48: 减法形判定防 alt_sp+alt_size 溢出回绕。 */
        uk_put32(f, 152, ((ctx->sp > p->alt_sp &&
                          ctx->sp - p->alt_sp <= p->alt_size) ? 1u : 0u) |
                         ((uint32_t)p->alt_flags & 0x80000000u));
        uk_put64(f, 160, p->alt_size);
    } else uk_put32(f, 152, 2u |
                    ((uint32_t)p->alt_flags & 0x80000000u));
    uk_put64(f, UK_SF_SIGMASK, cur_mask);
    /* sigcontext: regs/sp/pc/pstate (NZCV + PACM bit35 phase39;
     * trivial 画像 pacm_ctrl bit3 置位时恒 0, 与快照同源) */
    for (i = 0; i < 31; i++) uk_put64(f, UK_SF_REGS + i * 8, ctx->x[i]);
    uk_put64(f, UK_SF_SP, ctx->sp);
    uk_put64(f, UK_SF_PC, ctx->pc);
    uk_put64(f, UK_SF_PSTATE, ((uint64_t)(s->nzcv & 15u) << 28) |
             ((s->pacm && (!(s->pacm_ctrl & 1u) ||
                           ((s->pacm_ctrl & 2u) &&
                            (s->pacm_ctrl & 4u) &&
                            !(s->pacm_ctrl & 8u))))
              ? (1ull << 35) : 0)); /* phase40 禁用视为 0 */
    /* fpsimd_context */
    uk_put32(f, off, UK_FPSIMD_MAGIC); uk_put32(f, off + 4, 528u);
    uk_put32(f, off + 8, s->fpsr); uk_put32(f, off + 12, s->fpcr);
    for (i = 0; i < 32; i++) {
        uk_put64(f, off + 16 + i * 16, s->v[i][0]);
        uk_put64(f, off + 16 + i * 16 + 8, s->v[i][1]);
    }
    off += 528u;
    /* sve_context: Z 全宽/P/FFR (当前 VL) */
    if (s->sve_ver && s->sve_vl_cur) {
        uint32_t vlb = s->sve_vl_cur / 8u, plb = vlb / 8u;
        uint32_t need = 16u + 32u * vlb + 16u * plb + plb;
        uint32_t size = (need + 15u) & ~15u, pos = off + 16u;
        uk_put32(f, off, UK_SVE_MAGIC); uk_put32(f, off + 4, size);
        uk_put32(f, off + 8, ((s->sve_vl_cur / 8u) & 0xFFFFu) |
                 ((s->streaming ? 1u : 0u) << 16)); /* vl(字节) + SM */
        for (i = 0; i < 32; i++) { memcpy(f + pos, s->v[i], vlb); pos += vlb; }
        for (i = 0; i < 16; i++) { memcpy(f + pos, &s->p[i], plb); pos += plb; }
        memcpy(f + pos, &s->ffr, plb);
        off += size;
    }
    /* 终止记录已由 memset 置零; 无 restorer 时帧尾 trampoline */
    if (!restorer) {
        uk_put32(f, UK_SIGFRAME_SIZE - 16u, 0xD2801168u); /* mov x8,#139 */
        uk_put32(f, UK_SIGFRAME_SIZE - 12u, 0xD4000001u); /* svc #0 */
    }
}
/* 解析 guest 帧 -> 快照 (out 以内部快照为基线)。0=成功 -1=坏帧。 */
static int uk_sigframe_parse(uk_kernel *k, uk_sigframe *fr,
                             uk_arm64_cpu_snapshot *out, uint64_t *mask_out,
                             uint64_t *alt_out) {
    uint8_t f[UK_SIGFRAME_SIZE];
    uint64_t addr = k->sigreturn_sp;
    uint32_t off = UK_SF_RESERVED, end = UK_SF_RESERVED + 4096u;
    int i, fpsimd_seen = 0, sve_seen = 0;
    uint64_t vlow[32][2];
    if (!fr->snap || (addr & 15u) || addr > UK_MEM - UK_SIGFRAME_SIZE ||
        uk_mem_check(k, (uint32_t)addr, UK_SIGFRAME_SIZE, 1))
        return -1;
    memcpy(f, k->mem + addr, UK_SIGFRAME_SIZE);
    *out = *fr->snap;                 /* ZA/SM·ZA/VL·SVL/画像基线 */
    out->tpidr = k->sigreturn_tpidr;  /* TPIDR 不入帧, 保留现值 */
    *mask_out = uk_sf_get64(f, UK_SF_SIGMASK) &
                ~((1ull << 8) | (1ull << 18)); /* KILL/STOP 不可阻塞 */
    /* CVE phase44: uc_stack 改动经 sigreturn 恢复
     * altstack (宿主实测 restore_altstack 面), 旧面
     * 解析丢弃 handler 改动。校验同宿主坏帧面:
     * 未知 flags 位 (SS_AUTODISARM 除外)、启用形
     * sp 空/size<2048 一律坏帧; SS_DISABLE
     * 形 sp/size 不核。alt_out={sp,flags,size}。
     * CVE phase49: sp+size 溢出不判坏帧 (宿主实测
     * handler 改 uc_stack size=-1 与 sp=~0-4095
     * size=8192 均正常返回并原样恢复; 旧面溢出
     * 坏帧致 sz=-1 覆盖投递 handler 返回 SIGSEGV)。 */
    alt_out[0] = uk_sf_get64(f, 144);
    alt_out[1] = uk_sf_get32(f, 152);
    alt_out[2] = uk_sf_get64(f, 160);
    if (alt_out[1] & ~3ull & ~0x80000000ull) return -1;
    if (!(alt_out[1] & 2u) &&
        (!alt_out[0] || alt_out[2] < 2048u)) return -1;
    for (i = 0; i < 31; i++) out->x[i] = uk_sf_get64(f, UK_SF_REGS + i * 8);
    out->sp = uk_sf_get64(f, UK_SF_SP);
    out->pc = uk_sf_get64(f, UK_SF_PC);
    /* pstate 特权位掩码: 恢复 NZCV + PACM bit35 (phase39,
     * trivial 画像恒 0 不恢复), DAIF/EL/SS/IL 等丢弃 */
    out->nzcv = (uint32_t)(uk_sf_get64(f, UK_SF_PSTATE) >> 28) & 15u;
    out->pacm = ((uk_sf_get64(f, UK_SF_PSTATE) >> 35) & 1u) &&
                (!(out->pacm_ctrl & 1u) ||
                 ((out->pacm_ctrl & 2u) && (out->pacm_ctrl & 4u) &&
                  !(out->pacm_ctrl & 8u))); /* phase40 */
    for (;;) {
        uint32_t magic, size;
        if (off + 8u > end) return -1;      /* 无终止记录 */
        magic = uk_sf_get32(f, off); size = uk_sf_get32(f, off + 4);
        if (!magic && !size) break;          /* 终止记录 */
        if (size < 8u || (size & 7u) || off + size > end) return -1;
        if (magic == UK_FPSIMD_MAGIC) {
            if (fpsimd_seen || size < 528u) return -1;
            fpsimd_seen = 1;
            out->fpsr = uk_sf_get32(f, off + 8) & 0xF800009Fu;
            out->fpcr = uk_sf_get32(f, off + 12) & 0x07FF0000u;
            for (i = 0; i < 32; i++) {
                vlow[i][0] = uk_sf_get64(f, off + 16 + i * 16);
                vlow[i][1] = uk_sf_get64(f, off + 16 + i * 16 + 8);
            }
        } else if (magic == UK_SVE_MAGIC) {
            uint32_t vl, flags, vlb, plb, need, pos;
            if (sve_seen || !out->sve_ver) return -1;
            sve_seen = 1;
            vl = uk_sf_get32(f, off + 8) & 0xFFFFu;
            flags = uk_sf_get32(f, off + 8) >> 16;
            if (vl != out->sve_vl_cur / 8u || (flags & ~1u)) return -1;
            vlb = vl; plb = vlb / 8u;
            need = 16u + 32u * vlb + 16u * plb + plb;
            if (size < need) return -1;
            pos = off + 16u;
            for (i = 0; i < 32; i++) {
                memset(out->v[i], 0, sizeof(out->v[i]));
                memcpy(out->v[i], f + pos, vlb); pos += vlb;
            }
            /* SVE 块 Z 低 128 位与 FPSIMD V 应一致; 以 SVE 为准
             * (真内核同: SVE 恢复覆盖 fpsimd 低位) */
            for (i = 0; i < 16; i++) {
                out->p[i] = 0; memcpy(&out->p[i], f + pos, plb); pos += plb;
            }
            out->ffr = 0; memcpy(&out->ffr, f + pos, plb);
            out->streaming = (flags & 1u) ? 1 : 0;
        } else return -1;                    /* 未知扩展块不忽略 */
        off += size;
    }
    if (!fpsimd_seen) return -1;
    if (!sve_seen) {  /* 无 SVE 块: Z 高位/P/FFR 清零, V 取 FPSIMD */
        for (i = 0; i < 32; i++) {
            out->v[i][0] = vlow[i][0]; out->v[i][1] = vlow[i][1];
            memset(&out->v[i][2], 0, 48);
        }
        memset(out->p, 0, sizeof(out->p)); out->ffr = 0;
    }
    return 0;
}
/* lk52: target_tid 非零 = tkill/tgkill 定向, 只唤醒目标
 * 线程 waiter; 零 = 进程定向。 */
static void uk_sig_send_tid(uk_kernel *k, uk_proc *p, int sig,
                            uint32_t target_tid) {
    if (!p || sig < 1 || sig > 64 || p->state == 3) return;
    if (getenv("UK_TRACE_SVC") && sig >= 18 && sig <= 22)
        fprintf(stderr, "sig-send sig=%d to pid=%u pgid=%u sid=%u "
                "ctty=%d from cur_pid=%u\n", sig, p->pid, p->pgid,
                p->sid, p->ctty, k->cur_pid);
    if (sig == 18) { /* SIGCONT: 清停止待处理, 唤醒停止进程 */
        p->pending &= ~((1ull << 18) | (1ull << 19) |
                        (1ull << 20) | (1ull << 21));
        p->pending_target[19] = p->pending_target[20] = 0; /* lk53 */
        p->pending_target[21] = p->pending_target[22] = 0;
        if (p->state == 2) {
            int i;
            p->state = 1; p->cont_reported = 0;
            for (i = 0; i < UK_NWAIT; i++)
                if (k->waiters[i].used && k->waiters[i].kind == 6 &&
                    k->waiters[i].pid == p->pid) {
                    /* lk55: 被停 syscall 为 kill 族时恢复回 0
                     * (宿主 kill(SIGSTOP) 自停 CONT 后返回 0);
                     * 余面维持 -EINTR。sx[8]=入队 syscall 号。 */
                    uk_wake_tid(k, k->waiters[i].tid,
                        (k->waiters[i].sx[8] == 129 ||
                         k->waiters[i].sx[8] == 130 ||
                         k->waiters[i].sx[8] == 131)
                            ? 0 : -UK_EINTR,
                        k->waiters[i].depth, k->waiters[i].pid);
                    k->waiters[i].used = 0;
                }
            uk_service_waiters(k);
        }
    }
    if (uk_sig_is_stop(sig)) { /* 清 CONT */
        p->pending &= ~(1ull << 17);
        p->pending_target[18] = 0; /* lk53 */
    }
    { /* lk53: 定向 pending 入目标线程队列 (KILL/STOP/CONT
       * 进程命运面不定向); 无 gthr 槽回退 pending_target
       * 进程面标记; 进程定向入进程队列, 与定向队列并存
       * 各投递一次 (双目标同信号各一份)。 */
      int directed = target_tid && sig != 9 && sig != 19 &&
                     sig != 18 && !uk_sig_is_stop(sig);
      int gi = directed ? uk_gthr_find(k, target_tid) : -1;
      uint64_t bit = 1ull << (sig - 1);
      if (directed && gi >= 0 && k->gthr[gi].pid == p->pid) {
          if (!(k->gthr[gi].sig_pending & bit) &&
              !(p->pending & bit)) {
              uk_proc *sender = uk_cur_proc(k);
              p->sig_sender_pid[sig] = sender ? sender->pid : 0;
              p->sig_sender_uid[sig] = sender ? sender->uid : 0;
          }
          k->gthr[gi].sig_pending |= bit;
      } else {
          if (!(p->pending & bit)) {
              /* siginfo 来源: 标准信号合并保留首个发送者 */
              uk_proc *sender = uk_cur_proc(k);
              p->sig_sender_pid[sig] = sender ? sender->pid : 0;
              p->sig_sender_uid[sig] = sender ? sender->uid : 0;
              p->pending_target[sig] = directed ? target_tid : 0;
          } else if (!target_tid)
              p->pending_target[sig] = 0; /* 进程定向升级 */
          p->pending |= bit;
      } }
    /* lk57: 默认停止信号发送面即标停止态 + SIGCHLD 父
     * (宿主 wait4 WUNTRACED 立见 stopped; 旧面须目标
     * 下一 syscall 入口投递才标, waiter 阻塞面先被
     * EINTR 唤醒)。阻塞面 (TSTP/TTIN/TTOU 被 block)
     * 不标, pending 留待解阻塞投递; SIGSTOP 不可阻塞。
     * 已停止不重复标/报。pending 保留, CONT 发送面清。 */
    if (uk_sig_is_stop(sig) && p->handler[sig] == 0 &&
        p->state == 1 &&
        (sig == 19 || !(p->blocked & (1ull << (sig - 1))))) {
        p->state = 2; p->stop_sig = sig; p->stop_reported = 0;
        { uk_proc *par = uk_proc_find(k, p->ppid);
          if (par && par != p) uk_sig_send(k, par, 17); }
        uk_service_waiters(k);
    }
    /* 唤醒阻塞中的目标 (读/wait/ppoll/pause) 以 EINTR 返回。
     * distro phase78: sibling waiter 信号分类同 uk_sig_deliver
     * 重放面 (phase61/62/77) —— SIG_IGN 不打断; 可重启面
     * kind1/2/3/4/8/9/12 有 SA_RESTART handler 时不唤醒
     * (pending 由任一未阻塞线程投递 handler, 等待继续 =
     * 重启语义; 全线程阻塞时 handler 延至就绪后投递, 登记);
     * 永不重启面 kind5/10/11/13 与无 SA_RESTART 照 EINTR。
     * 旧面一律 EINTR 唤醒, SA_RESTART/SIG_IGN 的 sibling
     * 等待被误打断。 */
    { int i, mask_claimed = 0, claimed = 0; /* lk51/lk52 认领 */
      for (i = 0; i < UK_NWAIT; i++) {
          uk_waiter *w = &k->waiters[i];
          if (!w->used || w->pid != p->pid || w->kind == 6) continue;
          /* lk52: 定向信号只打断目标线程 waiter, 余 waiter
           * 继续等待 (宿主 tgkill 双 ppoll 实测: 目标 EINTR,
           * 另一超时返回 0)。旧面 tid 目标被压成进程定向,
           * 全 waiter 一并 EINTR。 */
          if (target_tid && w->tid != target_tid) continue;
          /* lk52: 有 handler 的信号只认领一个 waiter 打断
           * (宿主进程定向 kill 双 ppoll/sigsuspend 实测:
           * handler 投递一次, 恰一 EINTR, 余者继续等待/
           * 超时)。默认终止/停止面 handler 不 >1, 照全唤醒。 */
          if (p->handler[sig] > 1 && claimed) continue;
          /* lk46: waiter 阻塞判定按该线程 mask (per-thread
           * 语义), 非进程镜像: 主线程阻塞 sig 时 sibling
           * sigsuspend/ppoll 仍须唤醒, sibling 阻塞时不误
           * EINTR。gthr 无效回退进程面。 */
          { uint64_t wm = p->blocked; int gi;
            for (gi = 0; gi < UK_NGTHR; gi++)
                if (k->gthr[gi].used && k->gthr[gi].tid == w->tid &&
                    k->gthr[gi].sig_blocked_valid) {
                    wm = k->gthr[gi].sig_blocked; break; }
            if ((wm & (1ull << (sig - 1))) && sig != 9 && sig != 19)
                continue; }
          if (w->kind == 4 && sig == 17) continue; /* wait4 由子退出唤醒 */
          if (p->handler[sig] == 1 && sig != 9 && sig != 19)
              continue; /* SIG_IGN 不打断 */
          /* lk53: 默认忽略 (CHLD/URG/WINCH handler=0) 不
           * 打断等待 (宿主 select 实测照超时); 旧面唤醒
           * EINTR 靠重放掩盖, ppoll/sigsuspend 无可观测
           * 分叉登记, 跳过唤醒同宿主语义。 */
          if (p->handler[sig] == 0 && uk_sig_default_ignore(sig))
              continue;
          /* lk56: SIGCONT 默认/忽略不打断等待 (宿主 select
           * 实测照超时, 装 handler 才 EINTR); 旧面 handler=0
           * 非默认忽略表误唤醒 waiter EINTR。停止进程唤醒
           * 已在发送面 kind6 处理, 不受此跳过影响。 */
          if (sig == 18 && p->handler[sig] <= 1) continue;
          /* lk57: 默认停止信号不打断等待 (宿主 ppoll 实测
           * 停止后 CONT 恢复等待至超时回 0, 非 EINTR);
           * 旧面唤醒 EINTR 后投递停止, CONT 后回 EINTR。
           * 停止态已在发送面标记 (见下), waiter 保留,
           * 重放投递面跳过 (uk_sig_deliver lk57)。装
           * handler 照 EINTR, 忽略面已在上跳过。 */
          if (p->handler[sig] == 0 && uk_sig_is_stop(sig))
              continue;
          if (p->handler[sig] > 1 &&
              (p->sa_flags[sig] & 0x10000000ull) &&
              (w->kind == 1 || w->kind == 2 || w->kind == 3 ||
               w->kind == 4 || w->kind == 8 || w->kind == 9 ||
               w->kind == 12 || w->kind == 14))
              continue; /* SA_RESTART 可重启面继续等待
                           (14=DRM 事件读 gpu phase132) */
          /* phase113: VTIME 读者中断出队晋升下一读者。 */
          if (w->kind == 2 && w->obj >= 0 && w->obj < UK_NTTY)
              uk_tty_vtime_done(k, &k->ttys[w->obj], w->tid);
          else if (w->kind == 8 && w->options == 12 &&
                   w->iov[0][0] == 2 && w->iov[0][1] < UK_NTTY)
              uk_tty_vtime_done(k, &k->ttys[w->iov[0][1]], w->tid);
          /* lk46/lk51: sigsuspend waiter 唤醒恢复原 mask,
           * 但有 handler 时首个认领 waiter 不恢复: 旧面
           * 唤醒先恢复致投递 handler 基准丢临时面多阻塞
           * 信号 (宿主 handler=临时|sa|sig); 投递面
           * uk_sig_frame_mask 回 saved 作 uc 并清 active,
           * sigreturn 恢复原 mask。余 waiter 照恢复。 */
          if (w->kind == 7 && p->handler[sig] > 1 &&
              !mask_claimed) mask_claimed = 1;
          else if (w->kind == 7) { int gi;
              for (gi = 0; gi < UK_NGTHR; gi++)
                  if (k->gthr[gi].used &&
                      k->gthr[gi].tid == w->tid &&
                      k->gthr[gi].sigsuspend_active) {
                      k->gthr[gi].sig_blocked =
                          k->gthr[gi].sigsuspend_saved;
                      k->gthr[gi].sig_blocked_valid = 1;
                      k->gthr[gi].sigsuspend_active = 0;
                      if (w->tid == p->pid)
                          p->blocked = k->gthr[gi].sig_blocked;
                      break; } }
          /* lk47/lk51: ppoll/pselect/epoll waiter EINTR
           * 唤醒按该线程恢复原 mask (sibling drain 面无
           * svc_thread 兜底, 旧面进程单值恢复 clobber);
           * phase55: kind9 io_uring EXT_ARG 临时面同,
           * 无临时面 waiter 恢复为 no-op。有 handler 时
           * 首个认领 waiter 不恢复 (同 lk51 sigsuspend
           * 面: 投递 handler 基准须为临时 mask, uc=saved,
           * sigreturn 恢复; wrapper 恢复因 active 已清
           * 为 no-op)。 */
          if ((w->kind == 5 || w->kind == 9) &&
              p->handler[sig] > 1 && !mask_claimed)
              mask_claimed = 1;
          else if (w->kind == 5 || w->kind == 9)
              uk_poll_mask_restore_tid(k, p, w->tid);
          claimed = 1; /* lk52 */
          uk_wake_tid(k, w->tid, -UK_EINTR, w->depth, w->pid);
          w->used = 0;
          uk_sock_connect_waiter_ref_drop(k, w); /* phase36 */
      } }
}
static void uk_sig_send(uk_kernel *k, uk_proc *p, int sig) {
    uk_sig_send_tid(k, p, sig, 0); /* lk52 */
}
static void uk_sig_send_pgrp(uk_kernel *k, uint32_t pgid, int sig) {
    int i;
    for (i = 0; i < UK_NPROC; i++)
        if (k->procs[i].used && k->procs[i].pgid == pgid &&
            k->procs[i].state != 3)
            uk_sig_send(k, &k->procs[i], sig);
}
/* lk23: pipe/pty FASYNC 到达通知。宿主逐形: 数据到达/EOF/
 * 对端关/排空时, FASYNC 开且有 owner 的 OFD 收 F_SETSIG
 * (0 时 SIGIO); 开启 FASYNC 不补发存量 (socket 写就绪面
 * 例外, 登记未建模); pty 排空/对端关不发, pipe 两端关
 * 互发。side: 0=可读侧 (pipe 读端/pty 任一 kind 由调用方
 * 定) 1=pipe 写端。dup 共享 OFD 只发一次, 独立 open
 * 各 OFD 各发。只放行不变。 */
static void uk_owner_notify_ofd(uk_kernel *k, uk_ofd *o) {
    int sig;
    if (!o->fasync || !o->own_pid) return;
    sig = o->own_sig ? o->own_sig : 29; /* SIGIO */
    if (o->own_type == 2) uk_sig_send_pgrp(k, (uint32_t)o->own_pid, sig);
    else { uk_proc *p = uk_proc_by_pid(k, (uint32_t)o->own_pid);
           if (p) uk_sig_send(k, p, sig); }
}
static void uk_fd_owner_notify(uk_kernel *k, int kind, int obj, int side) {
    int i, j, nseen = 0;
    if (k->fasync_suppress) return; /* lk24 tee 内层读 */
    int seen[64];
    for (i = -1; i < UK_NPROC; i++) {
        uk_fd *tab = i < 0 ? k->fds : k->procs[i].fds;
        if (i >= 0 && !k->procs[i].used) continue;
        for (j = 0; j < UK_NFD; j++) {
            uk_fd *f = &tab[j];
            int acc, t, dup = 0;
            if (!f->used || f->kind != kind || f->obj != obj ||
                f->ofd < 0 || f->ofd >= UK_NFD ||
                !k->ofds[f->ofd].used) continue;
            acc = (int)(f->flags & 3);
            if (kind == UK_FD_PIPE) {
                if (side == 0 && acc == 1) continue;  /* 读端 */
                if (side == 1 && acc == 0) continue;  /* 写端 */
            }
            for (t = 0; t < nseen; t++)
                if (seen[t] == f->ofd) dup = 1;
            if (dup) continue;
            if (nseen < 64) seen[nseen++] = f->ofd;
            uk_owner_notify_ofd(k, &k->ofds[f->ofd]);
        }
    }
}

/* rwd phase5: pathname socket 名字面与文件面同源。unlink/
 * rename 覆盖删名后旧 bound 不再占名 (同 Linux: 名字释放
 * 可重绑, connect 旧名 ENOENT/新名连新 socket, 本体与
 * getsockname 原路径保留); rename socket 文件 bound 路径
 * 跟随新名 (含目录 rename 子树前缀); EXCHANGE 双名互换。
 * 旧面只删文件条目, s->path 残留使重绑恒 EADDRINUSE、
 * rename 后旧名仍占、新名 connect 落空。abstract 不受
 * 文件面影响。只放行不变。 */
static void uk_sock_name_detach(uk_kernel *k, const char *path) {
    int i;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *s = &k->socks[i];
        if (s->used && s->bound && !s->abstract &&
            !strcmp(s->path, path))
            s->detached = 1;
    }
}
static void uk_sock_name_rename(uk_kernel *k, const char *oldp,
                                const char *newp) {
    int i; size_t ol = strlen(oldp);
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *s = &k->socks[i];
        if (!s->used || !s->bound || s->abstract || s->detached)
            continue;
        if (!strcmp(s->path, oldp))
            snprintf(s->path, sizeof(s->path), "%s", newp);
        else if (!strncmp(s->path, oldp, ol) &&
                 s->path[ol] == '/') {
            char np[sizeof(s->path)];
            snprintf(np, sizeof(np), "%s%s", newp, s->path + ol);
            snprintf(s->path, sizeof(s->path), "%s", np);
        }
    }
}
static void uk_sock_name_swap(uk_kernel *k, const char *a,
                              const char *b) {
    int i;
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *s = &k->socks[i];
        if (!s->used || !s->bound || s->abstract || s->detached)
            continue;
        if (!strcmp(s->path, a))
            snprintf(s->path, sizeof(s->path), "\001ukswap");
    }
    for (i = 0; i < UK_NSOCK; i++) {
        uk_sock *s = &k->socks[i];
        if (!s->used || !s->bound || s->abstract || s->detached)
            continue;
        if (!strcmp(s->path, b))
            snprintf(s->path, sizeof(s->path), "%s", a);
        else if (!strcmp(s->path, "\001ukswap"))
            snprintf(s->path, sizeof(s->path), "%s", b);
    }
}

/* guest phase50: F_NOTIFY 事件投递 (phase47 登记销账)。
 * 宿主实测: dir watch DN_CREATE/DELETE/RENAME + owner
 * 后目录内条目事件投 SIGIO (F_SETSIG 改投), 子目录内
 * 事件不投父 watch, 无 owner/mask 无该位不投。扫描全部
 * fd 表 watch OFD (dup 同 OFD 去重), dir 身份按 guest/
 * 正典/memfs 三形与事件父目录对账。guest phase51:
 * DN_ACCESS(read/pread)/DN_MODIFY(write/pwrite/
 * ftruncate/truncate)/DN_ATTRIB(utimensat/fchmod(at)/
 * fchown(at)) 成功面同投。guest phase52: getdents
 * DN_ACCESS 本目录+父目录双面 (self=1, 宿主实测
 * EOF 亦投), setxattr/removexattr DN_ATTRIB,
 * fallocate/copy_file_range/sendfile DN_MODIFY。
 * 只放行不变。 */
static void uk_notify_event2(uk_kernel *k, const char *guest,
                             uint32_t ev, int self) {
    char par[UK_PATH_CAP], mpar[UK_PATH_CAP];
    char mself[UK_PATH_CAP];
    const char *sl = strrchr(guest, '/');
    int i, j, nseen = 0, seen[64];
    if (!sl) return;
    if (sl == guest) snprintf(par, sizeof(par), "/");
    else snprintf(par, sizeof(par), "%.*s",
                  (int)(sl - guest), guest);
    uk_memfs_path(k, par, mpar, sizeof(mpar));
    uk_memfs_path(k, guest, mself, sizeof(mself));
    for (i = -1; i < UK_NPROC; i++) {
        uk_fd *tab = i < 0 ? k->fds : k->procs[i].fds;
        if (i >= 0 && !k->procs[i].used) continue;
        for (j = 0; j < UK_NFD; j++) {
            uk_fd *f = &tab[j];
            uk_ofd *o;
            const char *dp = NULL;
            int t, dup = 0, sig;
            if (!f->used || f->ofd < 0 || f->ofd >= UK_NFD ||
                !k->ofds[f->ofd].used) continue;
            o = &k->ofds[f->ofd];
            if (!(o->notify_mask & ev) || !o->own_pid) continue;
            if ((f->kind == UK_FD_DIR ||
                 f->kind == UK_FD_HOSTFILE) &&
                f->obj >= 0 && f->obj < UK_NHOSTF &&
                k->hostfiles[f->obj].is_dir)
                dp = k->hostfiles[f->obj].dir_canon[0]
                         ? k->hostfiles[f->obj].dir_canon
                         : k->hostfiles[f->obj].guest;
            else if (f->kind == UK_FD_FILE && f->file < k->file_cap &&
                     (k->files[f->file].mode & 0170000u) ==
                         0040000u)
                dp = k->files[f->file].path;
            if (!dp || (strcmp(dp, par) && strcmp(dp, mpar) &&
                        !(self && (!strcmp(dp, guest) ||
                                   !strcmp(dp, mself)))))
                continue;
            for (t = 0; t < nseen; t++)
                if (seen[t] == f->ofd) dup = 1;
            if (dup) continue;
            if (nseen < 64) seen[nseen++] = f->ofd;
            /* guest phase53: 无 DN_MULTISHOT 一次性,
             * 首个匹配事件后整表移除 (宿主实测, 后续
             * 同类/异类均不投, 重装 F_NOTIFY 恢复)。 */
            if (!(o->notify_mask & 0x80000000u))
                o->notify_mask = 0;
            sig = o->own_sig ? o->own_sig : 29; /* SIGIO */
            if (o->own_type == 2)
                uk_sig_send_pgrp(k, (uint32_t)o->own_pid, sig);
            else { uk_proc *p = uk_proc_by_pid(
                       k, (uint32_t)o->own_pid);
                   if (p) uk_sig_send(k, p, sig); }
        }
    }
}
static void uk_notify_event(uk_kernel *k, const char *guest,
                            uint32_t ev) {
    uk_notify_event2(k, guest, ev, 0);
}
/* guest phase57: 下层硬链别名 lease 身份 (phase56
 * 边界)。rootfs 下层 f1 与 f1link 同一 host inode
 * 硬链时, 经别名持 lease、truncate/open 本名旧面
 * 按 guest 路径字符串对账漏破。身份改按下层
 * (st_dev, st_ino) 对账: guest 路径经
 * uk_host_resolve 落下层 host 路径再 stat; 解析
 * 失败 (纯 memfs/已删下层) 回 0 不误破, 旧路径
 * 字符串面不变。只放行不变。 */
static int uk_lower_id_of(uk_kernel *k, const char *guest,
                          uint64_t *dev, uint64_t *ino) {
    char host[1024]; struct stat st;
    if (!guest || !guest[0]) return 0;
    if (uk_host_resolve(k, guest, host, sizeof(host), 1) != 0)
        return 0;
    if (stat(host, &st) != 0) return 0;
    *dev = (uint64_t)st.st_dev; *ino = (uint64_t)st.st_ino;
    return 1;
}
static int uk_alias_lower(uk_kernel *k, const char *ga,
                          const char *gb) {
    uint64_t da, ia, db, ib;
    if (!ga || !gb || !strcmp(ga, gb)) return 0;
    if (!uk_lower_id_of(k, ga, &da, &ia)) return 0;
    if (!uk_lower_id_of(k, gb, &db, &ib)) return 0;
    return da == db && ia == ib;
}
/* guest phase58: lease 下层身份 (phase57 边界)。
 * copy-up lease 持有名删/改名后旧面按路径对账漏破,
 * 重建同名新文件误破, 别名他打开 setlease 冲突漏
 * 判。身份单源: copy-up fi 盖章 lower_dev/ino
 * (uk_overlay_copyup), hostfile stat 宿主路径;
 * F_SETLEASE 捕获入 OFD, break/冲突按身份对账
 * 优先于路径字符串。纯 memfs 新建无下层身份回 0,
 * 旧 link_grp/路径面不变。只放行不变。 */
static int uk_lease_fd_id(uk_kernel *k, const uk_fd *f,
                          uint64_t *dev, uint64_t *ino) {
    if (!f) return 0;
    if (f->kind == UK_FD_FILE && f->file < k->file_cap &&
        k->files[f->file].lower_ino) {
        *dev = k->files[f->file].lower_dev;
        *ino = k->files[f->file].lower_ino;
        return 1;
    }
    if ((f->kind == UK_FD_HOSTFILE || f->kind == UK_FD_DIR) &&
        f->obj >= 0 && f->obj < UK_NHOSTF &&
        k->hostfiles[f->obj].used &&
        !k->hostfiles[f->obj].is_dir) {
        struct stat st;
        if (stat(k->hostfiles[f->obj].host, &st) != 0)
            return 0;
        *dev = (uint64_t)st.st_dev;
        *ino = (uint64_t)st.st_ino;
        return 1;
    }
    return 0;
}
static void uk_lease_capture(uk_kernel *k, uk_fd *lf) {
    uint64_t dev = 0, ino = 0;
    if (lf->ofd < 0) return;
    if (!uk_lease_fd_id(k, lf, &dev, &ino)) dev = ino = 0;
    k->ofds[lf->ofd].lease_dev = dev;
    k->ofds[lf->ofd].lease_ino = ino;
}
/* guest phase54: lease break (phase47/50 登记销账,
 * open 面)。宿主实测: WR lease 任一他 open (含同
 * 进程二次 open) 破, RD lease 仅他写 open 破, RD
 * lease+他读 open 不破; 破时投 SIGIO (F_SETSIG 改
 * 投, 无 F_SETOWN 投 lease 设定者), lease 降级:
 * WR+读 open -> RD, 其余 -> UNLCK; NONBLOCK 冲突
 * open 回 EAGAIN (调用方关新 fd), 阻塞 open 宿主
 * 等待 holder 降级/超时后成功——本模型即时降级
 * 后放行, 不建模等待时长。O_PATH open 不破, 同
 * OFD (dup/fork) 不破。回 1=已破。只放行不变。 */
static int uk_lease_break_open(uk_kernel *k, int32_t nfd) {
    uk_fd *nf; int i, j, broke = 0, nseen = 0, seen[64];
    uint64_t nf_dev = 0, nf_ino = 0; int nf_id;
    if (nfd < 0 || nfd >= UK_NFD || !k->fds[nfd].used)
        return 0;
    nf = &k->fds[nfd];
    if (nf->flags & UK_O_PATH) return 0;
    if (nf->kind != UK_FD_FILE && nf->kind != UK_FD_HOSTFILE)
        return 0;
    nf_id = uk_lease_fd_id(k, nf, &nf_dev, &nf_ino);
    for (i = -1; i < UK_NPROC; i++) {
        uk_fd *tab = i < 0 ? k->fds : k->procs[i].fds;
        if (i >= 0 && !k->procs[i].used) continue;
        for (j = 0; j < UK_NFD; j++) {
            uk_fd *f = &tab[j]; uk_ofd *o;
            int same = 0, t, dup = 0, sig, pid;
            if (!f->used || f->ofd < 0 || f->ofd >= UK_NFD ||
                !k->ofds[f->ofd].used) continue;
            if (nf->ofd >= 0 && f->ofd == nf->ofd) continue;
            o = &k->ofds[f->ofd];
            if (o->lease == 2) continue;
            if (o->lease == 0 && !(nf->flags & 3u)) continue;
            if (nf->kind == UK_FD_FILE &&
                f->kind == UK_FD_FILE && f->file < k->file_cap &&
                nf->file < k->file_cap)
                same = f->file == nf->file ||
                    (k->files[nf->file].link_grp &&
                     k->files[f->file].link_grp ==
                         k->files[nf->file].link_grp) ||
                    /* phase57: 双 copy-up 别名下层同 inode */
                    uk_alias_lower(k, k->files[f->file].path,
                                   k->files[nf->file].path);
            else if (nf->kind == UK_FD_HOSTFILE &&
                     (f->kind == UK_FD_HOSTFILE ||
                      f->kind == UK_FD_DIR) &&
                     f->obj >= 0 && f->obj < UK_NHOSTF &&
                     nf->obj >= 0 && nf->obj < UK_NHOSTF &&
                     k->hostfiles[f->obj].used &&
                     k->hostfiles[nf->obj].used)
                same = !strcmp(k->hostfiles[f->obj].guest,
                               k->hostfiles[nf->obj].guest) ||
                    uk_alias_lower(k,
                                   k->hostfiles[f->obj].guest,
                                   k->hostfiles[nf->obj].guest);
            /* phase57: copy-up 新 fd 对别名 hostfile
             * lease / 别名读 open 对 copy-up lease,
             * 下层同 inode 即同文件。 */
            else if (nf->kind == UK_FD_FILE &&
                     nf->file < k->file_cap &&
                     (f->kind == UK_FD_HOSTFILE ||
                      f->kind == UK_FD_DIR) &&
                     f->obj >= 0 && f->obj < UK_NHOSTF &&
                     k->hostfiles[f->obj].used &&
                     !k->hostfiles[f->obj].is_dir)
                same = uk_alias_lower(
                    k, k->hostfiles[f->obj].guest,
                    k->files[nf->file].path);
            else if (nf->kind == UK_FD_HOSTFILE &&
                     nf->obj >= 0 && nf->obj < UK_NHOSTF &&
                     k->hostfiles[nf->obj].used &&
                     !k->hostfiles[nf->obj].is_dir &&
                     f->kind == UK_FD_FILE && f->file < k->file_cap)
                same = uk_alias_lower(
                    k, k->files[f->file].path,
                    k->hostfiles[nf->obj].guest);
            /* guest phase58: 身份对账优先于路径面 */
            if (o->lease_ino) {
                same = nf_id && nf_dev == o->lease_dev &&
                       nf_ino == o->lease_ino;
                if (!same && nf->kind == UK_FD_FILE &&
                    f->kind == UK_FD_FILE &&
                    f->file < k->file_cap && nf->file < k->file_cap &&
                    (f->file == nf->file ||
                     (k->files[nf->file].link_grp &&
                      k->files[f->file].link_grp ==
                          k->files[nf->file].link_grp)) &&
                    k->files[f->file].lower_ino ==
                        o->lease_ino &&
                    k->files[f->file].lower_dev ==
                        o->lease_dev)
                    same = 1;
            }
            if (!same) continue;
            for (t = 0; t < nseen; t++)
                if (seen[t] == f->ofd) dup = 1;
            if (dup) continue;
            if (nseen < 64) seen[nseen++] = f->ofd;
            sig = o->own_sig ? o->own_sig : 29; /* SIGIO */
            pid = o->own_pid ? o->own_pid : o->lease_pid;
            o->lease = (o->lease == 1 && !(nf->flags & 3u))
                           ? 0 : 2;
            if (o->lease == 2) {
                o->lease_pid = 0;
                o->lease_dev = o->lease_ino = 0;
            }
            if (o->own_type == 2 && o->own_pid)
                uk_sig_send_pgrp(k, (uint32_t)o->own_pid, sig);
            else if (pid) {
                uk_proc *p = uk_proc_by_pid(k, (uint32_t)pid);
                if (p) uk_sig_send(k, p, sig);
            }
            broke = 1;
        }
    }
    return broke;
}
/* guest phase55: lease break (truncate 面, phase54
 * 边界销账)。宿主实测: truncate(path) 破 WR/RD
 * lease 均降 UNLCK+SIGIO (同长/扩长亦破, 破坏期
 * 尺寸未变, holder 降级后截断生效, 等待上限
 * lease-break-time 默认 45); ftruncate 同 OFD 不
 * 破。excl_ofd>=0 时该 OFD 豁免 (ftruncate 面),
 * excl_ofd<0 全破 (truncate 路径面, 含调用者自
 * 持 lease)。本模型即时降级后截断生效, 不建模
 * 等待时长。调用方须先完成全部校验, 校验失败
 * 不破。只放行不变。 */
static int uk_lease_break_truncate(uk_kernel *k, int32_t fi,
                                   int32_t excl_ofd) {
    int i, j, broke = 0, nseen = 0, seen[64];
    if (!k->files || fi < 0 || fi >= k->file_cap ||
        !k->files[fi].used) return 0;
    for (i = -1; i < UK_NPROC; i++) {
        uk_fd *tab = i < 0 ? k->fds : k->procs[i].fds;
        if (i >= 0 && !k->procs[i].used) continue;
        for (j = 0; j < UK_NFD; j++) {
            uk_fd *f = &tab[j]; uk_ofd *o;
            int t, dup = 0, sig, pid;
            if (!f->used || f->ofd < 0 || f->ofd >= UK_NFD ||
                !k->ofds[f->ofd].used) continue;
            if (f->ofd == excl_ofd) continue;
            o = &k->ofds[f->ofd];
            if (o->lease == 2) continue;
            /* guest phase58: 身份命中直达破面 (持有名
             * 删/改名后路径对账失效); 身份不符且目标
             * 有下层身份时不走路径面误破重建同名。 */
            if (o->lease_ino &&
                k->files[fi].lower_ino == o->lease_ino &&
                k->files[fi].lower_dev == o->lease_dev)
                goto lease58_break;
            if (o->lease_ino && k->files[fi].lower_ino &&
                !(f->kind == UK_FD_FILE &&
                  f->file < k->file_cap &&
                  (f->file == (uint32_t)fi ||
                   (k->files[fi].link_grp &&
                    k->files[f->file].link_grp ==
                        k->files[fi].link_grp)) &&
                  k->files[f->file].lower_ino ==
                      o->lease_ino &&
                  k->files[f->file].lower_dev ==
                      o->lease_dev))
                continue;
            if (o->lease_ino && !k->files[fi].lower_ino &&
                !(f->kind == UK_FD_FILE &&
                  f->file < k->file_cap &&
                  f->file == (uint32_t)fi &&
                  k->files[f->file].lower_ino ==
                      o->lease_ino))
                continue;
            /* guest phase56: hostfile lease 身份同破
             * (phase55 边界): 下层文件 RD lease 在
             * hostfile OFD 上, truncate copy-up 到
             * memfs fi 后旧面只扫 UK_FD_FILE 漏破。
             * guest 路径经 uk_memfs_path 与 fi 路径
             * 对账 (直比形亦认)。 */
            if (f->kind == UK_FD_HOSTFILE) {
                char mp56[UK_PATH_CAP];
                if (f->obj < 0 || f->obj >= UK_NHOSTF ||
                    !k->hostfiles[f->obj].used ||
                    k->hostfiles[f->obj].is_dir)
                    continue;
                uk_memfs_path(k, k->hostfiles[f->obj].guest,
                              mp56, sizeof(mp56));
                if (strcmp(mp56, k->files[fi].path) &&
                    strcmp(k->hostfiles[f->obj].guest,
                           k->files[fi].path) &&
                    /* phase57: 硬链别名下层同 inode */
                    !uk_alias_lower(
                        k, k->hostfiles[f->obj].guest,
                        k->files[fi].path))
                    continue;
            } else if (f->kind != UK_FD_FILE ||
                       f->file >= k->file_cap)
                continue;
            else if (!(f->file == (uint32_t)fi ||
                  (k->files[fi].link_grp &&
                   k->files[f->file].link_grp ==
                       k->files[fi].link_grp) ||
                  /* phase57: 双 copy-up 别名同 inode */
                  uk_alias_lower(k, k->files[f->file].path,
                                 k->files[fi].path)))
                continue;
          lease58_break:
            for (t = 0; t < nseen; t++)
                if (seen[t] == f->ofd) dup = 1;
            if (dup) continue;
            if (nseen < 64) seen[nseen++] = f->ofd;
            sig = o->own_sig ? o->own_sig : 29; /* SIGIO */
            pid = o->own_pid ? o->own_pid : o->lease_pid;
            o->lease = 2; o->lease_pid = 0;
            o->lease_dev = o->lease_ino = 0;
            if (o->own_type == 2 && o->own_pid)
                uk_sig_send_pgrp(k, (uint32_t)o->own_pid, sig);
            else if (pid) {
                uk_proc *p = uk_proc_by_pid(k, (uint32_t)pid);
                if (p) uk_sig_send(k, p, sig);
            }
            broke = 1;
        }
    }
    return broke;
}
/* 进程退出: zombie + SIGCHLD + 唤醒 wait4 + 关 fd + 子进程过继
 * init 收养 (uk_init_on_proc_exit: 孤儿/会话首领/自动回收)。 */
static void uk_proc_exit(uk_kernel *k, uk_proc *p, int status) {
    if (p->state == 3) return;
    uk_sig_frames_clear(p);
    p->state = 3; p->exit_status = status;
    uk_init_on_proc_exit(k, p);
    uk_extra_on_proc_exit(k, p->pid);
    uk_lock_drop_posix_pid(k, p->pid); /* phase57 POSIX 锁兜底 */
    /* syscall_fail phase37: 进程退出摘除其全部 waiter。
     * 旧面 exit_group/信号死时 sibling 阻塞 connect 的
     * kind9/203 waiter 残留, 持的 client 引用永不放,
     * 每轮漏一 socket 对象 (128 表耗尽); 关 fd 服务面
     * 还可能把幽灵 connect 完成入队。先摘 waiter 放
     * 引用, 再关 fd (fd 引用归零才真释放对象)。 */
    { int i; for (i = 0; i < UK_NWAIT; i++)
          if (k->waiters[i].used && k->waiters[i].pid == p->pid) {
              uk_waiter *w = &k->waiters[i];
              if (w->kind == 2 && w->obj >= 0 && w->obj < UK_NTTY)
                  uk_tty_vtime_done(k, &k->ttys[w->obj], w->tid);
              else if (w->kind == 8 && w->options == 12 &&
                       w->iov[0][0] == 2 && w->iov[0][1] < UK_NTTY)
                  uk_tty_vtime_done(k, &k->ttys[w->iov[0][1]], w->tid);
              w->used = 0;
              uk_sock_connect_waiter_ref_drop(k, w);
          } }
    uk_proc_close_fds(k, p, 0);
    { uk_proc *par = uk_proc_find(k, p->ppid);
      if (par && par->state != 3) uk_sig_send(k, par, 17); }
    uk_service_waiters(k);
}
static int32_t uk_tty_slave_write(uk_kernel *k, uk_tty *t,
                                  const uint8_t *src, uint32_t n);
static uint32_t uk_tty_input(uk_kernel *k, uk_tty *t,
                             const uint8_t *src, uint32_t n);
/* distro phase91: uk_sock.inc 在本文件之后 include, 前置声明
 * fd 指针面发送核心供 options=10 waiter 服务。 */
static void uk_sock_drained(uk_kernel *k, uk_sock *s);
/* distro phase98: options=12 waiter 排空源 socket 后
 * lk24 写就绪 FASYNC 同 uk_sock_recv_core 口径。 */
static int32_t uk_sock_send_core_fd(uk_kernel *k, uk_fd *f,
                                    const uint8_t *data, uint32_t len,
                                    uint32_t flags, uk_fd *pass,
                                    int npass, const char *dst_path,
                                    int dst_abstract, int has_dst);
/* distro phase91: 未落入字节放回源 pipe 头不丢。 */
static void uk_pipe_pushback_head(uk_pipe *pp, const uint8_t *buf,
                                  uint32_t n) {
    uint32_t i2;
    for (i2 = n; i2 > 0; i2--) {
        pp->head = (pp->head + UK_PIPE_CAP - 1) % UK_PIPE_CAP;
        pp->buf[pp->head] = buf[i2 - 1]; pp->len++;
    }
}
/* CVE phase55: waiter 完成面 copy_to_user 部分写 (等待方
 * mm 校验 uk_waiter_mem_check, 逐字节首坏停)。sibling
 * 线程阻塞 syscall 无宿主重放, 服务面即末轮口径, 须与
 * immediate 面 (phase52/53) 同序同故障语义。只放行。 */
static int uk_waiter_copy_partial(uk_kernel *k, uk_waiter *w,
                                  uint32_t addr, const uint8_t *src,
                                  uint32_t n) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (uk_waiter_mem_check(k, w, addr + i, 1, 2)) return -1;
        w->mem[addr + i] = src[i];
    }
    return 0;
}
/* waiter 服务单趟: 数据/子进程状态就绪时 copy-out 并排队唤醒。 */
static void uk_service_waiters_once(uk_kernel *k) {
    int i;
    uk_hostfd_async_scan(k); /* lk41: poll 汇合点外部到达 */
    for (i = 0; i < UK_NWAIT; i++) {
        uk_waiter *w = &k->waiters[i];
        if (!w->used) continue;
        if (w->kind == 1 && w->obj >= 0 && w->obj < UK_NPIPE) {
            uk_pipe *pp = &k->pipes[w->obj];
            if (pp->len || pp->writers <= 0) {
                uint32_t n = uk_ring_get(pp->buf, UK_PIPE_CAP, &pp->head,
                                         &pp->len, w->mem + w->buf, w->len);
                if (n) uk_fd_owner_notify(k, UK_FD_PIPE, w->obj, 1);
                uk_wake_tid(k, w->tid, (int32_t)n, w->depth, w->pid); w->used = 0;
            }
        } else if ((w->kind == 2 || w->kind == 3) &&
                   w->obj >= 0 && w->obj < UK_NTTY) {
            uk_tty *t = &k->ttys[w->obj];
            if (w->kind == 2) {
                /* distro phase109: raw VMIN 未满继续等 (need=
                 * min(count,VMIN)), VTIME deadline 到期回已到
                 * 部分/空回 0; canonical/VMIN=0 有数据即回。
                 * 旧面 in_len>0 即部分回, VMIN/VTIME 不建模。 */
                int raw = !(t->tio.lflag & 0x2u); /* ICANON 定义在后 */
                uint32_t need = w->len < t->tio.cc[6]
                                ? w->len : t->tio.cc[6];
                int expired = w->deadline_ms >= 0 &&
                              uk_wall_ms() >= w->deadline_ms;
                /* phase113: 排队读者不服务, 队首完成晋升后
                 * 按自身截止/状态服务 (串行逐读)。 */
                if (!uk_tty_vtime_queued(t, w->tid) &&
                    (t->master_open <= 0 || expired ||
                    (t->in_len && (!raw || !t->tio.cc[6] ||
                                   t->in_len >= need)))) {
                    uint32_t want = w->len;
                    /* distro phase122: canonical waiter 只回
                     * 首段 (NL/VEOF/切换提交边界), 行首 EOF
                     * 标记消费回 0, 同 slave read 口径。 */
                    if (!raw && t->in_len &&
                        t->inq[t->in_head] == 0x04) {
                        uint8_t tmp;
                        uk_ring_get(t->inq, sizeof(t->inq),
                                    &t->in_head, &t->in_len, &tmp, 1);
                        want = 0;
                    } else if (!raw)
                        want = uk_tty_canon_seg(t, want);
                    uint32_t n = want ? uk_ring_get(t->inq,
                        sizeof(t->inq), &t->in_head, &t->in_len,
                        w->mem + w->buf, want) : 0;
                    uk_tty_vtime_done(k, t, w->tid);
                    uk_wake_tid(k, w->tid, (int32_t)n, w->depth, w->pid); w->used = 0;
                }
            } else if (t->out_len || t->slave_open <= 0) {
                /* distro phase112: 宿主实测 TCOOFF 前已排队
                 * 输出 master 照常可读, 暂停只挡 slave 新写
                 * (phase110 读暂停口径纠正); slave 全关唤醒。 */
                uint32_t n = uk_ring_get(t->outq, sizeof(t->outq),
                    &t->out_head, &t->out_len, w->mem + w->buf, w->len);
                uk_wake_tid(k, w->tid, (int32_t)n, w->depth, w->pid); w->used = 0;
            }
        } else if (w->kind == 8 && w->options == 3 &&
                   w->obj >= 0 && w->obj < UK_NPIPE && w->len) {
            /* distro phase84: sibling 线程 pipe 写满阻塞 waiter
             * 完成面 (phase83 登记)。options 3=pipe 写, buf/len
             * 为 guest 源。len<=容量整段等空间 (<=PIPE_BUF 原子
             * 与 phase68 >PIPE_BUF 整段口径同源, 半腾不部分
             * 落入); len>容量有空间即部分推进。读者全关
             * SIGPIPE+EPIPE 唤醒 (先摘 waiter 防 sig_send 内
             * EINTR 唤醒双回)。旧面 uk_f_write 不置 block_req,
             * sibling 阻塞写直接回 EAGAIN。 */
            uk_pipe *pp = &k->pipes[w->obj];
            uint32_t space = uk_pipe_space(pp); /* init-boot phase32 */
            if (pp->readers <= 0) {
                uk_proc *wp = uk_proc_find(k, w->pid);
                w->used = 0;
                if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
                uk_wake_tid(k, w->tid, -UK_EPIPE, w->depth, w->pid);
            } else if (space && (w->len > uk_pipe_cap(pp) ||
                                 space >= w->len)) {
                uint32_t put = uk_ring_put(pp->buf, UK_PIPE_CAP,
                    &pp->head, &pp->len, w->mem + w->buf, w->len);
                if (put) { pp->gen++; /* epoll ET 边沿 */
                    uk_fd_owner_notify(k, UK_FD_PIPE, w->obj, 0); }
                uk_wake_tid(k, w->tid, (int32_t)put, w->depth, w->pid);
                w->used = 0;
            }
        } else if (w->kind == 8 &&
                   (w->options == 4 || w->options == 5) &&
                   w->obj >= 0 && w->obj < UK_NPIPE && w->len) {
            /* distro phase85: sibling 线程 writev pipe 写满
             * 阻塞 waiter 完成面 (phase84 登记)。options 4=
             * writev 多段源, 5=vmsplice 多段源 (phase86,
             * 同整段/原子口径共用服务面), iov/iovcnt 为
             * 入队快照, len 为
             * 总长。整段等空间 (原子/整段口径同 phase84
             * options=3, 半腾不部分落入); 腾空后逐段
             * copy-in 真写并以总长唤醒; 段址超界回 EFAULT
             * 零落入 (先全段校验再写); 读者全关 SIGPIPE+
             * EPIPE (先摘 waiter 防双回)。
             * distro phase93: 总长 >容量时有空间即跨段部分
             * 落入 min(空间,总长) 以落入量唤醒 (短计数,
             * guest 重试余段; 同 options=3 len>容量口径),
             * 不再等首段全长空间。 */
            uk_pipe *pp = &k->pipes[w->obj];
            uint32_t space = uk_pipe_space(pp); /* init-boot phase32 */
            if (pp->readers <= 0) {
                uk_proc *wp = uk_proc_find(k, w->pid);
                w->used = 0;
                if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
                uk_wake_tid(k, w->tid, -UK_EPIPE, w->depth, w->pid);
            } else if (space >= w->len ||
                       (w->len > uk_pipe_cap(pp) && space)) {
                uint32_t j, put = 0, budget = space; int bad = 0;
                for (j = 0; j < w->iovcnt && j < 16; j++) {
                    uint64_t base = w->iov[j][0], ln = w->iov[j][1];
                    if (ln && (base > UK_MEM || ln > UK_MEM ||
                               base + ln > UK_MEM)) bad = 1;
                }
                w->used = 0;
                if (bad) {
                    uk_wake_tid(k, w->tid, -UK_EFAULT, w->depth,
                                w->pid);
                } else {
                    for (j = 0; j < w->iovcnt && j < 16 && budget; j++)
                        if (w->iov[j][1]) {
                            uint32_t want = w->iov[j][1] > budget
                                ? budget : (uint32_t)w->iov[j][1];
                            uint32_t got = uk_ring_put(pp->buf,
                                UK_PIPE_CAP, &pp->head, &pp->len,
                                w->mem + w->iov[j][0], want);
                            put += got; budget -= got;
                        }
                    if (put) { pp->gen++; /* epoll ET 边沿 */
                        uk_fd_owner_notify(k, UK_FD_PIPE, w->obj, 0); }
                    uk_wake_tid(k, w->tid, (int32_t)put, w->depth,
                                w->pid);
                }
            }
        } else if (w->kind == 8 &&
                   (w->options == 6 || w->options == 7) &&
                   w->obj >= 0 && w->obj < UK_NPIPE &&
                   w->buf < UK_NPIPE && w->len) {
            /* distro phase87: sibling 线程 splice/tee
             * pipe->pipe 阻塞 waiter 完成面 (phase86 登记)。
             * options 6=splice (消费源) 7=tee (不消费),
             * obj=目标 pipe, buf=源 pipe obj, len=want。
             * 目标腾空且源有数据时真搬运
             * min(want, 源长, 目标空间) 并以搬运量唤醒;
             * 源空且写者全关回 0 (EOF); 读者全关 SIGPIPE+
             * EPIPE (先摘 waiter 防双回)。旧面 options=0
             * 无 waiter 服务, sibling 永不唤醒。 */
            uk_pipe *pp = &k->pipes[w->obj];
            uk_pipe *sp = &k->pipes[w->buf];
            uint32_t space = uk_pipe_space(pp); /* init-boot phase32 */
            if (pp->readers <= 0) {
                uk_proc *wp = uk_proc_find(k, w->pid);
                w->used = 0;
                if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
                uk_wake_tid(k, w->tid, -UK_EPIPE, w->depth, w->pid);
            } else if (sp->len && space) {
                uint32_t n = w->len, moved = 0;
                uint8_t bounce[8192];
                if (n > sp->len) n = sp->len;
                if (n > space) n = space;
                w->used = 0; /* 先摘防重入双搬 */
                while (moved < n) {
                    uint32_t chunk = n - moved, j;
                    if (chunk > sizeof(bounce)) chunk = sizeof(bounce);
                    if (w->options == 7) { /* tee: 窥视不消费 */
                        for (j = 0; j < chunk; j++)
                            bounce[j] = sp->buf[(sp->head + moved + j) %
                                                UK_PIPE_CAP];
                    } else {
                        (void)uk_ring_get(sp->buf, UK_PIPE_CAP,
                                          &sp->head, &sp->len,
                                          bounce, chunk);
                    }
                    (void)uk_ring_put(pp->buf, UK_PIPE_CAP,
                                      &pp->head, &pp->len,
                                      bounce, chunk);
                    moved += chunk;
                }
                if (moved) {
                    pp->gen++; /* epoll ET 边沿 */
                    if (w->options == 6) sp->gen++;
                    /* lk24: waiter splice/tee FASYNC (宿主:
                     * 目标读端发; splice 源写端发, tee 不发) */
                    uk_fd_owner_notify(k, UK_FD_PIPE, w->obj, 0);
                    if (w->options == 6)
                        uk_fd_owner_notify(k, UK_FD_PIPE,
                                           (int)w->buf, 1);
                }
                uk_wake_tid(k, w->tid, (int32_t)moved, w->depth,
                            w->pid);
            } else if (!sp->len && sp->writers <= 0) {
                w->used = 0;
                uk_wake_tid(k, w->tid, 0, w->depth, w->pid);
            }
        } else if (w->kind == 8 && w->options == 8 &&
                   w->obj >= 0 && w->obj < UK_NPIPE && w->len) {
            /* distro phase88/89: sibling 线程 sendfile/
             * copy_file_range 目标 pipe 满 (phase88) 与源 pipe
             * 空目标 pipe (phase89) 阻塞 waiter 完成面。
             * obj=目标 pipe, len=count,
             * iov 快照: [0]={源类 0 memfs/1 hostfile/2 pipe,
             * 源下标} [1]={源 offset, in_offp guest 址或 0}
             * [2]={in_fd, 0} [3]={out_off 值, out_offp
             * guest 址或 0} (phase92)。目标腾空后真搬运
             * min(count, 源可用, 目标空间), 源 offset 按
             * 搬运量推进 (指针写回 guest, 游标推进等待进程
             * fd 表), 以搬运量唤醒; 源 EOF 回 0; 源 pipe
             * 空且写者未全关继续等; 读者全关 SIGPIPE+EPIPE
             * (先摘 waiter 防双回)。旧面 options=0 无服务,
             * sibling 永不唤醒。 */
            uk_pipe *pp = &k->pipes[w->obj];
            uint32_t space = uk_pipe_space(pp); /* init-boot phase32 */
            uint32_t skind = (uint32_t)w->iov[0][0];
            uint32_t sidx = (uint32_t)w->iov[0][1];
            if (pp->readers <= 0) {
                uk_proc *wp = uk_proc_find(k, w->pid);
                w->used = 0;
                if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
                uk_wake_tid(k, w->tid, -UK_EPIPE, w->depth, w->pid);
            } else if (space) {
                uint8_t bounce[8192];
                uint32_t n = w->len, moved = 0;
                int eof = 0, wait_src = 0;
                if (n > space) n = space;
                if (n > sizeof(bounce)) n = sizeof(bounce);
                if (skind == 0 && sidx < k->file_cap) {
                    uk_file *f = &k->files[sidx];
                    uint64_t off = w->iov[1][0];
                    if (off < f->len) {
                        if (n > f->len - off) n = f->len - (uint32_t)off;
                        memcpy(bounce, f->data + off, n);
                        moved = n;
                    } else eof = 1;
                } else if (skind == 1 && sidx < UK_NHOSTF) {
                    uk_hostfile *h = &k->hostfiles[sidx];
                    uint64_t off = w->iov[1][0];
                    /* ark29: waiter 腾空服务 gen_err 源回
                     * 读错误唤醒, 不按 EOF 回 0 */
                    if (h->gen_err) {
                        w->used = 0;
                        uk_wake_tid(k, w->tid, -h->gen_err,
                                    w->depth, w->pid);
                        continue;
                    }
                    if (h->gen) {
                        if (off < h->gen_len) {
                            if (n > h->gen_len - off)
                                n = h->gen_len - (uint32_t)off;
                            memcpy(bounce, h->gen + off, n);
                            moved = n;
                        } else eof = 1;
                    } else {
                        ssize_t r = pread(h->hostfd, bounce, n,
                                          (off_t)off);
                        if (r > 0) moved = (uint32_t)r;
                        else eof = 1;
                    }
                } else if (skind == 2 && sidx < UK_NPIPE) {
                    uk_pipe *sp = &k->pipes[sidx];
                    if (sp->len) {
                        if (n > sp->len) n = sp->len;
                        moved = uk_ring_get(sp->buf, UK_PIPE_CAP,
                                            &sp->head, &sp->len,
                                            bounce, n);
                        if (moved) sp->gen++;
                    } else if (sp->writers > 0) wait_src = 1;
                    else eof = 1;
                } else if (skind == 3 && sidx <= 4) {
                    /* distro phase101: sendfile dev 源腾空
                     * 服务面 — null 回 EINVAL (读者全关
                     * EPIPE 已在上层先行), full/zero 搬
                     * 零字节, random/urandom 搬熵字节
                     * (同读面熵源)。 */
                    if (sidx == 0) {
                        w->used = 0;
                        uk_wake_tid(k, w->tid, -UK_EINVAL,
                                    w->depth, w->pid);
                        continue;
                    }
                    if (sidx == 1 || sidx == 2) {
                        memset(bounce, 0, n); moved = n;
                    } else if (k->rng) {
                        uint32_t i;
                        for (i = 0; i < n; i++) {
                            k->rng = k->rng*6364136223846793005ULL
                                     + 1442695040888963407ULL;
                            bounce[i] = (uint8_t)(k->rng>>33);
                        }
                        moved = n;
                    } else {
                        FILE *rf = fopen("/dev/urandom", "rb");
                        size_t r = rf ? fread(bounce, 1, n, rf) : 0;
                        if (rf) fclose(rf);
                        if (r) moved = (uint32_t)r;
                        else eof = 1;
                    }
                } else eof = 1;
                if (!wait_src) {
                    w->used = 0; /* 先摘防重入双搬 */
                    if (moved) {
                        (void)uk_ring_put(pp->buf, UK_PIPE_CAP,
                                          &pp->head, &pp->len,
                                          bounce, moved);
                        pp->gen++; /* epoll ET 边沿 */
                        /* lk24 waiter FASYNC: 目标读端发,
                         * pipe 源写端发 */
                        uk_fd_owner_notify(k, UK_FD_PIPE, w->obj, 0);
                        if (skind == 2)
                            uk_fd_owner_notify(k, UK_FD_PIPE,
                                               (int)sidx, 1);
                        /* phase92: pipe 源 in_offp 非空同写回
                         * (游标面 kind 校验自挡 pipe fd) */
                        if ((skind != 2 && skind != 3) ||
                            w->iov[1][1]) {
                            uint64_t noff = w->iov[1][0] + moved;
                            uint32_t offp = (uint32_t)w->iov[1][1];
                            uint32_t infd = (uint32_t)w->iov[2][0];
                            if (offp) {
                                if (offp + 8 <= UK_MEM)
                                    memcpy(w->mem + offp, &noff, 8);
                            } else if (infd < UK_NFD) {
                                /* 游标推进: 服务进程即等待进程
                                 * 时 k->fds 为活表, 否则推进
                                 * 等待进程 fd 表副本, 防双推 */
                                uk_fd *tfd = NULL;
                                if (k->fds_owner == w->pid)
                                    tfd = &k->fds[infd];
                                else {
                                    uk_proc *wp =
                                        uk_proc_find(k, w->pid);
                                    if (wp) tfd = &wp->fds[infd];
                                }
                                if (tfd && tfd->used &&
                                    ((skind == 0 && tfd->kind == 0 &&
                                      tfd->file == sidx) ||
                                     (skind == 1 &&
                                      tfd->kind == UK_FD_HOSTFILE &&
                                      tfd->obj == (int32_t)sidx)))
                                    tfd->off = (uint32_t)noff;
                            }
                        }
                        /* phase92: out_offp 非空按搬运量推进
                         * 写回 (iovcnt 守卫防旧 waiter 残留) */
                        if (w->iovcnt >= 4 && w->iov[3][1]) {
                            uint32_t ooffp = (uint32_t)w->iov[3][1];
                            if (ooffp + 8 <= UK_MEM) {
                                uint64_t noff = w->iov[3][0] + moved;
                                memcpy(w->mem + ooffp, &noff, 8);
                            }
                        }
                    }
                    uk_wake_tid(k, w->tid,
                                eof && !moved ? 0 : (int32_t)moved,
                                w->depth, w->pid);
                }
            }
        } else if (w->kind == 8 && w->options == 9 &&
                   w->obj >= 0 && w->obj < UK_NPIPE && w->len) {
            /* distro phase90: sibling 线程 sendfile/
             * copy_file_range 源 pipe 空、目标普通文件/
             * devnull 阻塞 waiter 完成面 (phase89 登记)。
             * obj=源 pipe, len=count, iov 快照:
             * [0]={目标类 0 memfs/1 devnull, 目标下标/dev}
             * [1]={目标 offset, out_offp guest 址或 0}
             * [2]={out_fd, 0}。源有数据后真搬运
             * min(count, 源长) 入目标 (文件按 UK_FILE_MAX
             * 封顶, 满回 ENOSPC 不消费源), 目标 offset 按
             * 搬运量推进 (指针写回 guest, 游标推进等待进程
             * fd 表), 以搬运量唤醒; 源写者全关 EOF 回 0;
             * 源空写者未全关继续等。旧面 kind1 copy-out
             * scratch 误回读量、数据不入目标。 */
            uk_pipe *sp = &k->pipes[w->obj];
            uint32_t tkind = (uint32_t)w->iov[0][0];
            uint32_t tidx = (uint32_t)w->iov[0][1];
            if (sp->len) {
                uint8_t bounce[8192];
                uint32_t n = w->len, moved;
                uint64_t off = w->iov[1][0];
                if (n > sp->len) n = sp->len;
                if (n > sizeof(bounce)) n = sizeof(bounce);
                if (tkind == 0) {
                    if (tidx >= k->file_cap || off >= UK_FILE_MAX) {
                        w->used = 0;
                        uk_wake_tid(k, w->tid, -UK_ENOSPC,
                                    w->depth, w->pid);
                        continue;
                    }
                    if (n > UK_FILE_MAX - off)
                        n = UK_FILE_MAX - (uint32_t)off;
                }
                w->used = 0; /* 先摘防重入双搬 */
                moved = uk_ring_get(sp->buf, UK_PIPE_CAP,
                                    &sp->head, &sp->len,
                                    bounce, n);
                if (moved) sp->gen++;
                if (moved && tkind == 0) {
                    uk_file *f = &k->files[tidx];
                    if (uk_file_ensure(f, (uint32_t)off + moved)) {
                        /* 扩容失败: 字节放回源头不丢, 回 ENOSPC */
                        uint32_t i2;
                        for (i2 = moved; i2 > 0; i2--) {
                            sp->head = (sp->head + UK_PIPE_CAP - 1) %
                                       UK_PIPE_CAP;
                            sp->buf[sp->head] = bounce[i2 - 1];
                            sp->len++;
                        }
                        uk_wake_tid(k, w->tid, -UK_ENOSPC,
                                    w->depth, w->pid);
                        continue;
                    }
                    if (off > f->len)
                        memset(f->data + f->len, 0,
                               (uint32_t)off - f->len);
                    memcpy(f->data + off, bounce, moved);
                    if (off + moved > f->len)
                        f->len = (uint32_t)(off + moved);
                    uk_killpriv(k, (int32_t)tidx);
                    uk_file_touch(k, (int32_t)tidx, 6);
                    (void)uk_persist_sync_idx(k, (int32_t)tidx);
                }
                if (moved) {
                    uint64_t noff = off + moved;
                    uint32_t offp = (uint32_t)w->iov[1][1];
                    uint32_t outfd = (uint32_t)w->iov[2][0];
                    /* lk24 waiter FASYNC: 源 pipe 写端发 */
                    uk_fd_owner_notify(k, UK_FD_PIPE, w->obj, 1);
                    if (offp) {
                        if (offp + 8 <= UK_MEM)
                            memcpy(w->mem + offp, &noff, 8);
                    } else if (tkind == 0 && outfd < UK_NFD) {
                        uk_fd *tfd = NULL;
                        if (k->fds_owner == w->pid)
                            tfd = &k->fds[outfd];
                        else {
                            uk_proc *wp =
                                uk_proc_find(k, w->pid);
                            if (wp) tfd = &wp->fds[outfd];
                        }
                        if (tfd && tfd->used && tfd->kind == 0 &&
                            tfd->file == tidx)
                            tfd->off = (uint32_t)noff;
                    }
                }
                uk_wake_tid(k, w->tid, (int32_t)moved,
                            w->depth, w->pid);
            } else if (sp->writers <= 0) {
                w->used = 0;
                uk_wake_tid(k, w->tid, 0, w->depth, w->pid);
            }
        } else if (w->kind == 8 && w->options == 10 &&
                   w->obj >= 0 && w->obj < UK_NPIPE && w->len) {
            /* distro phase91: sibling 线程 sendfile/
             * copy_file_range 源 pipe 空、目标 pty slave/
             * socket 阻塞 waiter 完成面 (phase90 登记)。
             * obj=源 pipe, len=count, iov 快照:
             * [0]={目标类 2 pty/3 sock, 目标 obj}
             * [1]={目标 offset, out_offp guest 址或 0}
             * [2]={out_fd, 0}。源有数据后先消费入 bounce
             * 再真搬运入目标 (pty 经 slave write, sock 经
             * send core fd 面 + MSG_NOSIGNAL|MSG_DONTWAIT
             * 防 SIGPIPE 误发当前进程/block_req 污染当前
             * 进程), 短写/错误尾巴放回源头不丢, 目标满
             * 零接受恢复等待; 以落入量唤醒, out_off 指针
             * 按落入量推进; sock EPIPE 向等待进程发
             * SIGPIPE; pty master 关 EIO; 源写者全关
             * EOF 回 0。旧面 kind1 copy-out scratch 误回
             * 读量、数据不入目标。 */
            uk_pipe *sp = &k->pipes[w->obj];
            uint32_t tkind = (uint32_t)w->iov[0][0];
            uint32_t tidx = (uint32_t)w->iov[0][1];
            if (sp->len) {
                uint8_t bounce[8192];
                uint32_t n = w->len, got, put = 0;
                int32_t err = 0;
                uk_fd *tfd = NULL;
                if (n > sp->len) n = sp->len;
                if (n > sizeof(bounce)) n = sizeof(bounce);
                if ((tkind == 2 || tkind == 4) &&
                    tidx >= UK_NTTY) err = -UK_EINVAL;
                if (tkind == 3) {
                    uint32_t outfd = (uint32_t)w->iov[2][0];
                    if (outfd < UK_NFD) {
                        if (k->fds_owner == w->pid)
                            tfd = &k->fds[outfd];
                        else {
                            uk_proc *wp = uk_proc_find(k, w->pid);
                            if (wp) tfd = &wp->fds[outfd];
                        }
                    }
                    if (!tfd || !tfd->used ||
                        tfd->kind != UK_FD_SOCK ||
                        tfd->obj != (int32_t)tidx)
                        err = -88; /* ENOTSOCK, 定义在后置 uk_sock.inc */
                }
                if (err) {
                    w->used = 0;
                    uk_wake_tid(k, w->tid, err, w->depth, w->pid);
                    continue;
                }
                w->used = 0; /* 先摘防 tty/sock 内重入双搬 */
                got = uk_ring_get(sp->buf, UK_PIPE_CAP,
                                  &sp->head, &sp->len, bounce, n);
                if (got) sp->gen++;
                if (tkind == 2) {
                    uk_tty *t = &k->ttys[tidx];
                    if (!t->console && t->master_open <= 0)
                        err = -UK_EIO;
                    else
                        put = (uint32_t)uk_tty_slave_write(
                            k, t, bounce, got);
                } else if (tkind == 4) {
                    /* distro phase107: pipe 空 -> pty
                     * master 目标服务面经 uk_tty_input
                     * 入 inq (slave 已关同 write 面照
                     * 搬, 宿主口径); 零消费全量放回
                     * 恢复等待同下。 */
                    put = uk_tty_input(k, &k->ttys[tidx],
                                       bounce, got);
                } else {
                    int bk = k->block_req.kind;
                    int32_t bo = k->block_req.obj;
                    int64_t bt = k->block_req.timeout_ms;
                    int32_t wr = uk_sock_send_core_fd(
                        k, tfd, bounce, got, 0x4040u,
                        NULL, 0, NULL, 0, 0);
                    k->block_req.kind = bk;
                    k->block_req.obj = bo;
                    k->block_req.timeout_ms = bt;
                    if (wr < 0) err = wr;
                    else put = (uint32_t)wr;
                }
                if (err == -UK_EAGAIN ||
                    (!err && !put && got)) {
                    /* 目标满零接受: 全量放回恢复等待 */
                    uk_pipe_pushback_head(sp, bounce, got);
                    w->used = 1;
                    continue;
                }
                if (got > put)
                    uk_pipe_pushback_head(sp, bounce + put,
                                          got - put);
                if (err == -UK_EPIPE) {
                    uk_proc *wp = uk_proc_find(k, w->pid);
                    if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
                }
                if (!err && put) {
                    uint32_t offp = (uint32_t)w->iov[1][1];
                    /* lk24 waiter FASYNC: 源 pipe 写端发
                     * (目标 sock/pty 到达由 send/slave 面发) */
                    uk_fd_owner_notify(k, UK_FD_PIPE, w->obj, 1);
                    if (offp && offp + 8 <= UK_MEM) {
                        uint64_t noff = w->iov[1][0] + put;
                        memcpy(w->mem + offp, &noff, 8);
                    }
                }
                uk_wake_tid(k, w->tid,
                            err ? err : (int32_t)put,
                            w->depth, w->pid);
            } else if (sp->writers <= 0) {
                w->used = 0;
                uk_wake_tid(k, w->tid, 0, w->depth, w->pid);
            }
        } else if (w->kind == 8 && w->options == 11 && w->len) {
            /* distro phase96: sibling 线程 sendfile/cfr 目标
             * pty slave/socket 满阻塞 waiter 完成面 (phase95
             * 登记)。obj=目标 obj, len=count, iov 快照见
             * uk_copy_block_target。入队时源未消费 (pipe 已
             * 放回/文件游标未推进), 服务面重读源入 bounce
             * 再真写目标 (pty 经 slave write, sock 经 send
             * core fd 面 + MSG_NOSIGNAL|MSG_DONTWAIT 防
             * SIGPIPE 误发当前进程/block_req 污染), 短写/
             * 错误尾巴放回源 pipe 头不丢, 目标仍满零接受
             * 恢复等待; 以落入量唤醒并推进 in_off/out_off
             * 指针或源游标; sock EPIPE 向等待进程发
             * SIGPIPE, pty master 关 EIO; 源 EOF 回 0, 源
             * pipe 空写者未全关继续等。旧面 pty 满
             * options=0/sock 满 kind9, sibling 永不唤醒。
             * distro phase106: pipe/文件->slave outq 满
             * 阻塞中 master 关专项对账 (phase105 登记)。
             * 宿主实测 splice 为竞态两形 (EIO 源不消费 /
             * 搬成消费, 多次复现两形), sendfile 文件源
             * EIO 游标不推进; guest 取确定形 EIO 源不
             * 消费, 在宿主结果集内, 不追竞态搬成形。
             * cfr 文件->slave 宿主立即 EINVAL 与 guest
             * 保留口径冲突维持 phase69 登记。 */
            uint32_t skind = (uint32_t)w->iov[0][0];
            uint32_t sidx = (uint32_t)w->iov[0][1];
            uint32_t tkind = (uint32_t)w->iov[3][0];
            uint8_t bounce[8192];
            uint32_t n = w->len, got = 0, put = 0;
            int32_t err = 0;
            uk_fd *tfd = NULL;
            if (n > sizeof(bounce)) n = sizeof(bounce);
            if (tkind == 2) {
                if (w->obj < 0 || w->obj >= UK_NTTY)
                    err = -UK_EINVAL;
                else if (!k->ttys[w->obj].console &&
                         k->ttys[w->obj].master_open <= 0)
                    err = -UK_EIO;
            } else if (tkind == 4) {
                /* distro phase108: master 目标 inq 满
                 * 服务面, slave 已关照搬同 write 面
                 * (宿主实测), 不回 EIO。 */
                if (w->obj < 0 || w->obj >= UK_NTTY)
                    err = -UK_EINVAL;
            } else if (tkind == 3) {
                uint32_t outfd = (uint32_t)w->iov[2][1];
                if (outfd < UK_NFD) {
                    if (k->fds_owner == w->pid)
                        tfd = &k->fds[outfd];
                    else {
                        uk_proc *wp = uk_proc_find(k, w->pid);
                        if (wp) tfd = &wp->fds[outfd];
                    }
                }
                if (!tfd || !tfd->used ||
                    tfd->kind != UK_FD_SOCK ||
                    tfd->obj != w->obj)
                    err = -88; /* ENOTSOCK, 定义在后置 uk_sock.inc */
            } else err = -UK_EINVAL;
            if (err) {
                w->used = 0;
                uk_wake_tid(k, w->tid, err, w->depth, w->pid);
                continue;
            }
            /* 重读源 (未消费口径同入队快照) */
            if (skind == 0 && sidx < k->file_cap) {
                uk_file *f = &k->files[sidx];
                uint64_t off = w->iov[1][0];
                if (off < f->len) {
                    if (n > f->len - off)
                        n = f->len - (uint32_t)off;
                    memcpy(bounce, f->data + off, n);
                    got = n;
                }
            } else if (skind == 1 && sidx < UK_NHOSTF) {
                uk_hostfile *h = &k->hostfiles[sidx];
                uint64_t off = w->iov[1][0];
                /* ark29: 目标 pty/sock waiter 同 gen_err
                 * 回读错误唤醒, 不按 EOF 回 0 */
                if (h->gen_err) {
                    w->used = 0;
                    uk_wake_tid(k, w->tid, -h->gen_err,
                                w->depth, w->pid);
                    continue;
                }
                if (h->gen) {
                    if (off < h->gen_len) {
                        if (n > h->gen_len - off)
                            n = h->gen_len - (uint32_t)off;
                        memcpy(bounce, h->gen + off, n);
                        got = n;
                    }
                } else {
                    ssize_t r = pread(h->hostfd, bounce, n,
                                      (off_t)off);
                    if (r > 0) got = (uint32_t)r;
                }
            } else if (skind == 2 && sidx < UK_NPIPE) {
                uk_pipe *sp = &k->pipes[sidx];
                if (sp->len) {
                    if (n > sp->len) n = sp->len;
                    got = uk_ring_get(sp->buf, UK_PIPE_CAP,
                                      &sp->head, &sp->len,
                                      bounce, n);
                    if (got) sp->gen++;
                } else if (sp->writers > 0) {
                    continue; /* 源被他者读空, 继续等数据 */
                }
            } else if (skind == 3 && sidx <= 4) {
                /* distro phase102: sendfile dev 源目标
                 * pty/sock 腾空服务面 — zero/full 搬零
                 * 字节, random/urandom 搬熵字节 (同读面
                 * 熵源); null 源入队前已 EINVAL, 此处
                 * 防御同回 EINVAL 不冒充 EOF。dev 源不
                 * 推进 fd 游标, in_offp 按落入量推进
                 * (下方面同 phase101)。 */
                if (sidx == 0) {
                    w->used = 0;
                    uk_wake_tid(k, w->tid, -UK_EINVAL,
                                w->depth, w->pid);
                    continue;
                }
                if (sidx == 1 || sidx == 2) {
                    memset(bounce, 0, n); got = n;
                } else if (k->rng) {
                    uint32_t i;
                    for (i = 0; i < n; i++) {
                        k->rng = k->rng*6364136223846793005ULL
                                 + 1442695040888963407ULL;
                        bounce[i] = (uint8_t)(k->rng>>33);
                    }
                    got = n;
                } else {
                    FILE *rf = fopen("/dev/urandom", "rb");
                    size_t r = rf ? fread(bounce, 1, n, rf) : 0;
                    if (rf) fclose(rf);
                    if (r) got = (uint32_t)r;
                }
            }
            if (!got) { /* 源 EOF */
                w->used = 0;
                uk_wake_tid(k, w->tid, 0, w->depth, w->pid);
                continue;
            }
            w->used = 0; /* 先摘防 tty/sock 内重入双搬 */
            if (tkind == 2) {
                put = (uint32_t)uk_tty_slave_write(
                    k, &k->ttys[w->obj], bounce, got);
            } else if (tkind == 4) {
                put = uk_tty_input(k, &k->ttys[w->obj],
                                   bounce, got);
            } else {
                int bk = k->block_req.kind;
                int32_t bo = k->block_req.obj;
                int64_t bt = k->block_req.timeout_ms;
                int32_t wr = uk_sock_send_core_fd(
                    k, tfd, bounce, got, 0x4040u,
                    NULL, 0, NULL, 0, 0);
                k->block_req.kind = bk;
                k->block_req.obj = bo;
                k->block_req.timeout_ms = bt;
                if (wr < 0) err = wr;
                else put = (uint32_t)wr;
            }
            if (err == -UK_EAGAIN || (!err && !put)) {
                /* 目标仍满零接受: 源放回恢复等待 */
                if (skind == 2 && sidx < UK_NPIPE)
                    uk_pipe_pushback_head(&k->pipes[sidx],
                                          bounce, got);
                w->used = 1;
                continue;
            }
            if (got > put && skind == 2 && sidx < UK_NPIPE)
                uk_pipe_pushback_head(&k->pipes[sidx],
                                      bounce + put, got - put);
            if (err == -UK_EPIPE) {
                uk_proc *wp = uk_proc_find(k, w->pid);
                if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
            }
            if (!err && put) {
                uint32_t offp = (uint32_t)w->iov[1][1];
                uint32_t infd = (uint32_t)w->iov[2][0];
                uint32_t ooffp = (uint32_t)w->iov[3][1];
                if (skind == 2)
                    uk_fd_owner_notify(k, UK_FD_PIPE,
                                       (int)sidx, 1);
                if (offp) {
                    if (offp + 8 <= UK_MEM) {
                        uint64_t noff = w->iov[1][0] + put;
                        memcpy(w->mem + offp, &noff, 8);
                    }
                } else if (skind != 2 && infd < UK_NFD) {
                    uk_fd *sfd = NULL;
                    if (k->fds_owner == w->pid)
                        sfd = &k->fds[infd];
                    else {
                        uk_proc *wp = uk_proc_find(k, w->pid);
                        if (wp) sfd = &wp->fds[infd];
                    }
                    if (sfd && sfd->used &&
                        ((skind == 0 && sfd->kind == 0 &&
                          sfd->file == sidx) ||
                         (skind == 1 &&
                          sfd->kind == UK_FD_HOSTFILE &&
                          sfd->obj == (int32_t)sidx)))
                        sfd->off = (uint32_t)(w->iov[1][0] + put);
                }
                if (ooffp && ooffp + 8 <= UK_MEM) {
                    uint64_t noff = w->iov[4][0] + put;
                    memcpy(w->mem + ooffp, &noff, 8);
                }
            }
            uk_wake_tid(k, w->tid,
                        err ? err : (int32_t)put,
                        w->depth, w->pid);
        } else if (w->kind == 8 && w->options == 12 &&
                   w->obj >= 0 && w->obj < UK_NPIPE && w->len) {
            /* distro phase98: sibling 线程 splice socket/
             * pty 源、目标 pipe 满阻塞 waiter 完成面
             * (phase97 登记)。obj=目标 pipe, len=want,
             * iov 快照 [0]={源类 2 pty slave/3 sock/
             * 4 pty master, 源 obj} [1]={in_fd,0}。
             * 入队时源未消费; 目标腾空后真 recv/read
             * min(want, 源可用, 目标空间) 入目标并以
             * 搬运量唤醒, 源恰消费该量; 源空继续等,
             * sock 对端关/shutdown 回 0 (EOF), pty
             * 对端关回 EIO; 目标读者全关 SIGPIPE+
             * EPIPE 源不消费 (先摘 waiter 防双回)。
             * sock 段传递 fd 无控制缓冲面丢弃关闭
             * (同 recv 无 ctrl 口径), urgent 段按
             * 普通 recv 跨 mark 丢弃。旧面 options=0
             * 无服务, sibling 永不唤醒。 */
            uk_pipe *pp = &k->pipes[w->obj];
            uint32_t space = uk_pipe_space(pp); /* init-boot phase32 */
            uint32_t skind = (uint32_t)w->iov[0][0];
            uint32_t sidx = (uint32_t)w->iov[0][1];
            if (pp->readers <= 0) {
                uk_proc *wp = uk_proc_find(k, w->pid);
                w->used = 0;
                if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
                uk_wake_tid(k, w->tid, -UK_EPIPE, w->depth,
                            w->pid);
            } else if (space) {
                uint8_t bounce[8192];
                uint32_t n = w->len, moved = 0;
                int32_t err = 0;
                int wait_src = 0;
                if (n > space) n = space;
                if (n > sizeof(bounce)) n = sizeof(bounce);
                if (skind == 3 && sidx < UK_NSOCK) {
                    uk_sock *so = &k->socks[sidx];
                    if (!so->used || so->type != 1 ||
                        so->family != 1 || so->hostfd >= 0)
                        err = -88; /* ENOTSOCK */
                    else {
                        /* 空段/urgent 段不冒充数据 */
                        while (so->head &&
                               (!so->head->len || so->head->oob)) {
                            uk_sockseg *z = so->head;
                            int was_oob = z->oob, j;
                            for (j = 0; j < z->nfds; j++) {
                                uk_fd_obj_ref(k, &z->fds[j], -1);
                                uk_ofd_unref(k, z->fds[j].ofd);
                            }
                            so->head = z->next;
                            if (!so->head) so->tail = NULL;
                            so->qbytes -= z->len - z->off;
                            free(z->data); free(z);
                            if (was_oob) {
                                so->mark_valid = 0;
                                so->mark_off = 0;
                            }
                        }
                        if (so->head && so->head->len) {
                            uk_sockseg *seg = so->head;
                            moved = seg->len - seg->off;
                            if (moved > n) moved = n;
                            if (so->mark_valid && so->mark_off &&
                                moved > so->mark_off)
                                moved = so->mark_off;
                            memcpy(bounce, seg->data + seg->off,
                                   moved);
                            seg->off += moved;
                            so->qbytes -= moved;
                            if (so->mark_valid) {
                                if (moved < so->mark_off)
                                    so->mark_off -= moved;
                                else if (moved == so->mark_off)
                                    so->mark_off = 0;
                                else {
                                    so->mark_valid = 0;
                                    so->mark_off = 0;
                                }
                            }
                            if (seg->off >= seg->len) {
                                int j;
                                for (j = 0; j < seg->nfds; j++) {
                                    uk_fd_obj_ref(k,
                                                  &seg->fds[j],
                                                  -1);
                                    uk_ofd_unref(k,
                                                 seg->fds[j].ofd);
                                }
                                so->head = seg->next;
                                if (!so->head) so->tail = NULL;
                                free(seg->data); free(seg);
                            }
                            uk_sock_drained(k, so);
                        } else if (so->shutdown_rd)
                            err = 0; /* EOF, moved=0 */
                        else if (so->connected &&
                                 (so->peer_closed ||
                                  so->peer < 0 ||
                                  so->peer >= UK_NSOCK ||
                                  !k->socks[so->peer].used ||
                                  k->socks[so->peer].gen !=
                                      so->peer_gen ||
                                  k->socks[so->peer]
                                      .shutdown_wr))
                            err = 0; /* EOF, moved=0 */
                        else if (!so->connected)
                            err = -107; /* ENOTCONN */
                        else wait_src = 1;
                    }
                } else if (skind == 5 && sidx < UK_NSOCK) {
                    /* distro phase99: dgram 源只搬一个
                     * 报文 (宿主实测): 搬运量小于报文
                     * 余段丢弃同 recv 截断, 空报文回 0
                     * 并消费, 无报文继续等 (对端关/
                     * shutdown 宿主亦阻塞不回 EOF)。 */
                    uk_sock *so = &k->socks[sidx];
                    if (!so->used || so->type != 2 ||
                        so->family != 1 || so->hostfd >= 0)
                        err = -88; /* ENOTSOCK */
                    else if (so->head) {
                        uk_sockseg *seg = so->head;
                        int j;
                        moved = seg->len - seg->off;
                        if (moved > n) moved = n;
                        if (moved)
                            memcpy(bounce, seg->data + seg->off,
                                   moved);
                        for (j = 0; j < seg->nfds; j++) {
                            uk_fd_obj_ref(k, &seg->fds[j], -1);
                            uk_ofd_unref(k, seg->fds[j].ofd);
                        }
                        so->qbytes -= seg->len - seg->off;
                        so->head = seg->next;
                        if (!so->head) so->tail = NULL;
                        free(seg->data); free(seg);
                        uk_sock_drained(k, so);
                    } else wait_src = 1;
                } else if (skind == 6 && sidx <= 4) {
                    /* distro phase99: dev zero/random/
                     * urandom 源同 guest 读面 (熵源同
                     * getrandom, --seed 确定性同源)。
                     * distro phase100: dev full 同 zero
                     * 搬零字节, dev null 腾空后 EINVAL
                     * (宿主实测, 目标满先阻塞)。 */
                    if (sidx == 0) {
                        err = -UK_EINVAL;
                    } else if (sidx == 1 || sidx == 2) {
                        memset(bounce, 0, n);
                        moved = n;
                    } else if (k->rng) {
                        uint32_t i;
                        for (i = 0; i < n; i++) {
                            k->rng = k->rng *
                                         6364136223846793005ULL +
                                     1442695040888963407ULL;
                            bounce[i] = (uint8_t)(k->rng >> 33);
                        }
                        moved = n;
                    } else {
                        FILE *rf = fopen("/dev/urandom", "rb");
                        size_t got = rf ? fread(bounce, 1, n, rf)
                                        : 0;
                        if (rf) fclose(rf);
                        moved = (uint32_t)got;
                        if (!moved) err = -UK_EAGAIN;
                    }
                } else if ((skind == 2 || skind == 4) &&
                           sidx < UK_NTTY) {
                    uk_tty *t = &k->ttys[sidx];
                    /* distro phase112: master 源已排队输出
                     * 暂停期照常搬 (宿主实测), 暂停只挡
                     * slave 新写; slave 全关走下方 EIO。 */
                    uint32_t avail = skind == 2 ? t->in_len
                        : t->out_len;
                    /* distro phase105: slave 源目标满
                     * 入队 (iov[1][1]=1) 阻塞中 master
                     * 关, 腾空后 EINVAL 且不搬运 (有
                     * 数据亦然, 宿主实测; phase104
                     * 登记)。源空入队 (标记 0) master
                     * 关维持 EIO/有数据搬成 (phase103),
                     * master 源 slave 关维持 EIO/搬成。 */
                    if (skind == 2 && uk_tty_vtime_queued(t, w->tid))
                        wait_src = 1; /* phase113 排队读者不搬 */
                    else if (skind == 2 && w->iov[1][1] &&
                        !t->console && t->master_open <= 0)
                        err = -UK_EINVAL;
                    else if (skind == 2 &&
                             !(t->tio.lflag & 0x2u) && /* ICANON, 定义在后 */
                             t->master_open > 0 &&
                             (avail < (w->len < t->tio.cc[6]
                                       ? w->len : t->tio.cc[6]) ||
                              (!avail && !t->tio.cc[6] &&
                               t->tio.cc[5])) &&
                             !(w->deadline_ms >= 0 &&
                               uk_wall_ms() >= w->deadline_ms))
                        /* distro phase107/109: raw VMIN 未满
                         * 继续等 (宿主实测 abc/VMIN5
                         * 阻塞、满 5 搬 5、master 关搬
                         * 已到 3); VTIME deadline 到期
                         * 搬已到部分、空搬 0 (phase109,
                         * 旧面 VTIME>0 不预检/不等)。 */
                        wait_src = 1;
                    else if (skind == 2 && !avail &&
                             w->deadline_ms >= 0 &&
                             uk_wall_ms() >= w->deadline_ms &&
                             t->master_open > 0) {
                        uk_tty_vtime_done(k, t, w->tid);
                        err = 0; /* VMIN=0 VTIME 到期回 0 */
                    }
                    else if (skind == 4 && t->packet &&
                             t->pkt_status) {
                        /* distro phase107: packet 状态
                         * 字节单独投递 (宿主 splice
                         * 回 1 状态字节)。 */
                        bounce[0] = (uint8_t)t->pkt_status;
                        t->pkt_status = 0;
                        moved = 1;
                    } else if (skind == 2 && avail &&
                               (t->tio.lflag & 0x2u) &&
                               t->inq[t->in_head] == 0x04) {
                        /* distro phase123: canonical 行首
                         * EOF 标记消费回 0, 次段保留 (宿主
                         * splice/sendfile 实测); 旧面把
                         * 0x04 当数据整段搬走。 */
                        uint8_t tmp;
                        uk_tty_vtime_done(k, t, w->tid);
                        uk_ring_get(t->inq, sizeof(t->inq),
                                    &t->in_head, &t->in_len,
                                    &tmp, 1);
                        err = 0; /* moved=0 */
                    } else if (avail) {
                        if (skind == 2)
                            uk_tty_vtime_done(k, t, w->tid);
                        if (skind == 4 && t->packet) {
                            /* distro phase107: packet
                             * 数据加 TIOCPKT_DATA=0
                             * 前缀计入搬运量 (宿主
                             * len=1 只搬前缀数据留存)。 */
                            uint32_t dn = n - 1;
                            if (dn > avail) dn = avail;
                            bounce[0] = 0;
                            moved = 1 + uk_ring_get(
                                t->outq, sizeof(t->outq),
                                &t->out_head, &t->out_len,
                                bounce + 1, dn);
                        } else {
                            if (n > avail) n = avail;
                            /* distro phase123: slave
                             * canonical 源只搬首段
                             * (NL/VEOF/切换提交边界,
                             * 宿主 splice 实测两行只搬
                             * 首行); 旧面整 avail 跨段。 */
                            if (skind == 2 &&
                                (t->tio.lflag & 0x2u))
                                n = uk_tty_canon_seg(t, n);
                            moved = skind == 2
                                ? uk_ring_get(t->inq,
                                              sizeof(t->inq),
                                              &t->in_head,
                                              &t->in_len,
                                              bounce, n)
                                : uk_ring_get(t->outq,
                                              sizeof(t->outq),
                                              &t->out_head,
                                              &t->out_len,
                                              bounce, n);
                        }
                    } else if ((skind == 2 &&
                                t->master_open <= 0) ||
                               (skind == 4 &&
                                t->slave_open <= 0))
                        err = -UK_EIO;
                    else wait_src = 1;
                } else err = -UK_EINVAL;
                if (!wait_src) {
                    if (skind == 2 && sidx < UK_NTTY)
                        uk_tty_vtime_done(k, &k->ttys[sidx], w->tid);
                    w->used = 0; /* 先摘防重入双搬 */
                    if (moved) {
                        (void)uk_ring_put(pp->buf, UK_PIPE_CAP,
                                          &pp->head, &pp->len,
                                          bounce, moved);
                        pp->gen++; /* epoll ET 边沿 */
                        uk_fd_owner_notify(k, UK_FD_PIPE,
                                           w->obj, 0);
                        if (skind == 2)
                            uk_fd_owner_notify(
                                k, UK_FD_PTY_MASTER,
                                (int)sidx, 0);
                        else if (skind == 4)
                            uk_fd_owner_notify(
                                k, UK_FD_PTY_SLAVE,
                                (int)sidx, 0);
                    }
                    uk_wake_tid(k, w->tid,
                                err ? err : (int32_t)moved,
                                w->depth, w->pid);
                }
            }
        } else if (w->kind == 8 && (w->options == 1 || w->options == 2) &&
                   w->obj >= 0 && w->obj < UK_NTTY && w->len) {
            /* distro phase83: sibling 线程 TTY 写满阻塞 waiter
             * 完成面 (phase79/80 登记)。options 1=slave 写 outq
             * 2=master 写 inq, buf/len 为 guest 源。腾空后在此
             * copy-in 真写并以已写量唤醒; 旧面无 kind8 分支,
             * sibling 写者永不唤醒。先摘 waiter 防 uk_tty_*
             * 内 uk_service_waiters 重入双写; 零消费 (ONLCR
             * 余 1 槽 / canonical 整行装不下) 恢复等待。 */
            uk_tty *t = &k->ttys[w->obj];
            int32_t done = -1;
            if (w->options == 1 && !t->console && t->master_open <= 0)
                done = -UK_EIO;
            else if (w->options == 1 &&
                     sizeof(t->outq) - t->out_len > 0) {
                w->used = 0;
                done = uk_tty_slave_write(k, t, w->mem + w->buf, w->len);
                if (!done) { w->used = 1; continue; }
            } else if (w->options == 2 &&
                       sizeof(t->inq) - t->in_len > 0) {
                w->used = 0;
                done = (int32_t)uk_tty_input(k, t, w->mem + w->buf,
                                             w->len);
                if (!done) { w->used = 1; continue; }
            }
            if (done >= 0 || done == -UK_EIO) {
                uk_wake_tid(k, w->tid, done, w->depth, w->pid);
                w->used = 0;
            }
        } else if (w->kind == 4) {
            /* CVE phase55: sibling 阻塞 wait4/waitid 完成面
             * 与 immediate 面同口径 (宿主实测): 先回收再
             * 写回; wait4 status put_user 整写失败前缀
             * 不动 rusage 不写, rusage 跨页部分写;
             * waitid rusage 先于 infop 部分写, 回 0;
             * 故障 EFAULT 子进程已回收 (WNOWAIT 除外)。
             * 旧面 status 无校验 memcpy 入 flat mem,
             * rusage/infop 永不写, waitid 亦回 pid。
             * poll_addr 0=wait4/1=waitid, buf=rusage,
             * len=infop, poll_nfds=idtype。只放行。 */
            int j, wid = w->poll_addr == 1;
            for (j = 0; j < UK_NPROC; j++) {
                uk_proc *c = &k->procs[j];
                uk_proc *wp = uk_proc_find(k, w->pid);
                int st = -1, code = 0, status = 0;
                uint32_t cid;
                if (!c->used || c->ppid != w->pid) continue;
                /* 宿主线程收尾完成前不得回收 slot (与 case 260
                 * pending_done 同口径): 防子宿主线程释放 mm 时
                 * slot 已复用污染新子进程 */
                if (c->host_thr_valid && !c->host_thr_done) continue;
                /* phase9: wait_pid 为等待者视图值, 回值同视图
                 * (等待者在 ns 内比 ns_pid, ns 外比全局 pid) */
                cid = wp && wp->ns_pid ? uk_view_pid(c) : c->pid;
                if (wid) {
                    if (w->poll_nfds == 1 &&
                        (int32_t)cid != w->wait_pid) continue;
                    if (w->poll_nfds == 2 &&
                        (int32_t)c->pgid != w->wait_pid) continue;
                } else {
                    if (w->wait_pid > 0 &&
                        (int32_t)cid != w->wait_pid) continue;
                    if (w->wait_pid < -1 &&
                        (int32_t)c->pgid != -w->wait_pid) continue;
                    if (w->wait_pid == 0 && wp &&
                        c->pgid != wp->pgid) continue;
                }
                if (c->state == 3 && (!wid || (w->options & 4))) {
                    st = c->exit_status;
                    code = 1; /* CLD_EXITED */
                    status = (st & 0x7f) ? (st & 0x7f) : (st >> 8);
                    if (st & 0x7f) code = (st & 0x80) ? 3 : 2;
                } else if (c->state == 2 && (w->options & 2) &&
                           !c->stop_reported) {
                    st = 0x7f | (c->stop_sig << 8);
                    if (!(wid && (w->options & 0x1000000u)))
                        c->stop_reported = 1;
                    code = 5; status = c->stop_sig;
                } else if (c->state == 1 && (w->options & 8) &&
                           !c->cont_reported) {
                    st = 0xffff;
                    if (!(wid && (w->options & 0x1000000u)))
                        c->cont_reported = 1;
                    code = 6; status = 18;
                }
                if (st >= 0) {
                    int32_t res = wid ? 0 : (int32_t)cid;
                    uint8_t ru[144];
                    memset(ru, 0, sizeof(ru));
                    if (c->state == 3 &&
                        !(wid && (w->options & 0x1000000u)))
                        c->used = 0;
                    if (wid) {
                        if (w->buf && uk_waiter_copy_partial(
                                k, w, w->buf, ru, sizeof(ru)))
                            res = -UK_EFAULT;
                        else if (w->len) {
                            uint8_t v[128];
                            memset(v, 0, sizeof(v));
                            uk_put32(v, 0, 17); /* SIGCHLD */
                            uk_put32(v, 8, (uint32_t)code);
                            uk_put32(v, 16, cid);
                            uk_put32(v, 20, c->uid);
                            uk_put32(v, 24, (uint32_t)status);
                            if (uk_waiter_copy_partial(
                                    k, w, w->len, v, sizeof(v)))
                                res = -UK_EFAULT;
                        }
                    } else {
                        if (w->status_addr) {
                            if (uk_waiter_mem_check(
                                    k, w, w->status_addr, 4, 2))
                                res = -UK_EFAULT;
                            else
                                memcpy(w->mem + w->status_addr,
                                       &st, 4);
                        }
                        if (res >= 0 && w->buf &&
                            uk_waiter_copy_partial(
                                k, w, w->buf, ru, sizeof(ru)))
                            res = -UK_EFAULT;
                    }
                    uk_wake_tid(k, w->tid, res, w->depth, w->pid);
                    w->used = 0;
                    break;
                }
            }
        } else if (w->kind == 10 || w->kind == 11 || w->kind == 12 ||
                   w->kind == 13) {
            /* AIO io_getevents / SysV semop 阻塞: 就绪 copy-out 唤醒,
             * 墙钟超时回已集数 (AIO) / EAGAIN (semtimedop) */
            int32_t res;
            if (w->deadline_ms >= 0 && uk_wall_ms() >= w->deadline_ms) {
                res = uk_extra_waiter_timeout(k, w);
                uk_wake_tid(k, w->tid, res, w->depth, w->pid);
                w->used = 0;
            } else if (uk_extra_waiter_complete(k, w, &res)) {
                uk_wake_tid(k, w->tid, res, w->depth, w->pid);
                w->used = 0;
            }
        } else if (w->kind == 9 && w->options == 203 &&
                   (w->pid == k->cur_pid || w->tid != w->pid)) {
            /* syscall_fail phase38: 跨进程 sibling waiter 同服务。
             * 他进程主线程 waiter (tid==pid) 靠宿主重放自完成,
             * 代完成撞 EISCONN 维持跳过; sibling 线程 waiter
             * (tid!=pid) 无重放面, 旧面父进程 accept 释放/
             * 关监听都不唤醒子进程 sibling, join 永挂 (旧
             * sysfail37 门禁超时实测)。唤醒带 w->pid,
             * uk_drain_wakes 按进程归属投递不丢失。 */
            /* syscall_fail phase35: sibling 线程阻塞 unix connect
             * 满队列 waiter 完成面 (uk_sock.inc 实现)。旧面 kind9
             * 无服务分支, 无 sibling 时靠宿主重放、sibling 时交
             * 调度器后永不唤醒。只服务同进程 waiter: 他进程
             * waiter 靠宿主重放自完成, 在此代完成会使其重放
             * connect 撞 EISCONN 且唤醒跨进程丢失 (实测)。 */
            uk_sock_connect_waiter_service(k, w);
        } else if (w->kind == 9 && w->options != 203 &&
                   w->tid != w->pid) {
            /* syscall_fail phase50: sibling 线程 kind9
             * (recv/send/accept/connect-host/read/write sock)
             * 服务面。旧面无分支: 数据到达不唤醒 (死锁实测),
             * RCVTIMEO/SNDTIMEO 交调度器虚拟 deadline 回
             * -ETIMEDOUT 且 WAITALL 部分不消费。现墙钟
             * deadline + 快照重派发 (uk_sock.inc), 与主线程
             * 宿主重放末轮口径同源。主线程 waiter (tid==pid)
             * 靠宿主重放自完成, 不在此代完成防双消费。 */
            uk_sock_waiter_service(k, w);
        } else if (w->kind == 5) {
            /* ppoll: 复查就绪 (waiter 所属进程 fd 表;
             * lk45: 该进程即 fds_owner 时活表在 k->fds,
             * p->fds 为切换时副本未同步, 旧面误报
             * POLLNVAL 假就绪唤醒 sibling ppoll) */
            uk_proc *p = uk_proc_find(k, w->pid);
            uk_fd *tab;
            uint32_t j, ready = 0;
            if (!p) { w->used = 0; continue; }
            tab = k->fds_owner == w->pid ? k->fds : p->fds;
            if (w->poll_nfds & 0x80000000u) {
                /* DIRECT-EXEC-INIT4: pselect waiter (集地址
                 * 编码见 ukernel.c case72): 就绪写回就绪集
                 * 唤醒计数 (旧面 poll_nfds=0 只等 deadline
                 * 回 0, sibling 线程数据已到仍睡满超时),
                 * 超时清集回 0。 */
                uint32_t nf = w->poll_nfds & 0x7fffffffu;
                uint32_t fb = ((nf + 63) / 64) * 8;
                uint32_t sets[3]; int si;
                uint8_t snap[3][128], out[3][128];
                uint32_t fi, rdy = 0;
                sets[0] = w->poll_addr; sets[1] = w->buf;
                sets[2] = w->status_addr;
                memset(snap, 0, sizeof(snap));
                memset(out, 0, sizeof(out));
                if (fb > 128) fb = 128;
                for (si = 0; si < 3; si++)
                    if (sets[si] && sets[si] < UK_MEM &&
                        fb <= UK_MEM - sets[si])
                        memcpy(snap[si], w->mem + sets[si], fb);
                for (fi = 0; fi < nf && fi < UK_NFD; fi++) {
                    int want[3], is[3]; uint16_t rev;
                    for (si = 0; si < 3; si++)
                        want[si] = (snap[si][fi / 8] >>
                                    (fi % 8)) & 1;
                    if (!want[0] && !want[1] && !want[2])
                        continue;
                    if (!tab[fi].used) {
                        is[0] = is[1] = 1; is[2] = 0;
                    } else {
                        rev = uk_poll_rev(k, &tab[fi], NULL);
                        is[0] = !!(rev & (1u | 0x10u | 0x08u |
                                          0x2000u));
                        is[1] = !!(rev & (4u | 0x08u));
                        is[2] = !!(rev & 0x02u);
                    }
                    for (si = 0; si < 3; si++)
                        if (want[si] && is[si]) {
                            out[si][fi / 8] |= 1u << (fi % 8);
                            rdy++;
                        }
                }
                if (rdy || (w->deadline_ms >= 0 &&
                            uk_wall_ms() >= w->deadline_ms)) {
                    for (si = 0; si < 3; si++)
                        if (sets[si] && sets[si] < UK_MEM &&
                            fb <= UK_MEM - sets[si])
                            memcpy(w->mem + sets[si], out[si],
                                   fb);
                    uk_poll_mask_restore_tid(k, p, w->tid); /* lk47 */
                    uk_wake_tid(k, w->tid, (int32_t)rdy,
                                w->depth, w->pid);
                    w->used = 0;
                }
                continue;
            }
            for (j = 0; j < w->poll_nfds; j++) {
                int32_t pfd; uint16_t ev, rev = 0;
                memcpy(&pfd, w->mem + w->poll_addr + j * 8, 4);
                memcpy(&ev, w->mem + w->poll_addr + j * 8 + 4, 2);
                if (pfd >= 0 && pfd < UK_NFD && tab[pfd].used)
                    rev = uk_poll_rev(k, &tab[pfd], NULL);
                else if (pfd >= 0) rev = 0x20;
                rev &= (uint16_t)(ev | 0x20 | 0x08 | 0x10);
                memcpy(w->mem + w->poll_addr + j * 8 + 6, &rev, 2);
                if (rev) ready++;
            }
            if (ready || (w->deadline_ms >= 0 &&
                          uk_wall_ms() >= w->deadline_ms)) {
                /* 就绪回 ready 数; 墙钟超时回 0 (ppoll/pselect/epoll
                 * 语义), 不回 -ETIMEDOUT。pselect/epoll waiter 无
                 * fd 集 (poll_nfds=0) 靠超时回 0 后 guest 重入复查。 */
                if (getenv("UK_TRACE_SVC"))
                    fprintf(stderr, "waiter5 wake tid=%u ready=%u nfds=%u\n",
                            w->tid, ready, w->poll_nfds);
                uk_poll_mask_restore_tid(k, p, w->tid); /* lk47 */
                uk_wake_tid(k, w->tid, (int32_t)ready, w->depth, w->pid);
                w->used = 0;
            }
        }
    }
}
/* distro phase94: waiter 服务链式推进 (fixpoint)。单趟按槽序
 * 服务时, 后槽 waiter 搬运释放的空间/数据 (splice 腾源、
 * options=10 短写余段放回源头等) 使先槽 waiter 变为可服务,
 * 先槽已被跳过须等下一事件, 主线程等其完成再产生事件即
 * 互等。现重复扫描至一趟无 waiter 被摘除: 每续一趟至少
 * 摘一 waiter, 趟数以 UK_NWAIT+1 封顶防信号处理中新 waiter
 * 增殖时无界循环; 整段/原子等待口径不变 (空间不足的先槽
 * 写者在续趟仍不部分落入)。重入调用 (tty/sock 内) 同走
 * 本面, 摘除计数口径一致。 */
static void uk_service_waiters(uk_kernel *k) {
    /* lk48: 服务面嵌套重派发 (sibling kind9 末轮等) 会写
     * 全局 block_req 暂存, 外层 syscall 待消费的阻塞请求
     * 不得被覆写 (入口服务后外层 EAGAIN 无自置面曾误认
     * sibling kind)。整段 save/restore, 服务内读面不变。 */
    uk_block_req saved48 = k->block_req;
    int pass;
    for (pass = 0; pass <= UK_NWAIT; pass++) {
        int i, before = 0, after = 0;
        for (i = 0; i < UK_NWAIT; i++)
            if (k->waiters[i].used) before++;
        uk_service_waiters_once(k);
        for (i = 0; i < UK_NWAIT; i++)
            if (k->waiters[i].used) after++;
        if (after >= before) break;
    }
    k->block_req = saved48; /* lk48 */
}
static int uk_waiter_add(uk_kernel *k, uk_arm64_thread_ctx *ctx, int kind) {
    int i;
    /* lk48: 阻塞成立即快照入本线程 gthr, waiter 字段与
     * deadline 自快照抄, sibling 后装不覆写先装者。 */
    const uk_block_req *br48 = &k->block_req;
    if (ctx) { int gi48 = uk_gthr_find(k, ctx->tid);
        if (gi48 >= 0) {
            k->gthr[gi48].block_req = k->block_req;
            k->gthr[gi48].block_req.kind = kind;
            br48 = &k->gthr[gi48].block_req;
        } }
    for (i = 0; i < UK_NWAIT; i++) if (!k->waiters[i].used) {
        uk_waiter *w = &k->waiters[i];
        memset(w, 0, sizeof(*w));
        w->used = 1; w->kind = kind; w->depth = k->run_depth;
        w->tid = ctx ? ctx->tid : k->cur_pid; w->pid = k->cur_pid;
        w->obj = br48->obj; w->buf = br48->buf; /* lk48 */
        w->len = br48->len; w->mem = k->mem;
        w->wait_pid = br48->wait_pid;
        w->options = br48->options;
        w->status_addr = br48->status_addr;
        w->poll_addr = br48->poll_addr;
        w->poll_nfds = br48->poll_nfds;
        memcpy(w->iov, br48->iov, sizeof(w->iov));
        w->iovcnt = br48->iovcnt; /* phase85 writev 快照 */
        if (ctx) { /* syscall_fail phase50: syscall 快照 */
            memcpy(w->sx, ctx->x, sizeof(w->sx));
            w->spc = (uint32_t)ctx->pc; w->ssp = (uint32_t)ctx->sp;
            w->stpidr = (uint32_t)ctx->tpidr;
        }
        w->deadline_ms = ((kind == 2 || kind == 5 || kind == 8 ||
                          kind == 9 || kind == 10 || kind == 11 ||
                          kind == 12) &&
                          br48->timeout_ms >= 0) /* lk48 */
            ? uk_wall_ms() + br48->timeout_ms : -1;
        /* syscall_fail phase36: 阻塞 unix connect waiter 持
         * client 对象引用 (真内核 connect 在途持 sock 引用,
         * sibling 关 fd 不取消 connect, 宿主实测 accept 释放
         * 后 connect 回 0、再 accept 得 EOF 对端)。旧面
         * waiter 不持引用, 关 fd 即释放对象、服务面见对象
         * 失效永不唤醒 (futex deadlock)。完成/信号 EINTR/
         * 重放摘除三面 uk_sock_connect_waiter_ref_drop 放。 */
        if (kind == 9 && w->options == 203 && w->obj >= 0 &&
            w->obj < UK_NSOCK && k->socks[w->obj].used &&
            k->socks[w->obj].gen == (uint32_t)w->iov[1][0])
            k->socks[w->obj].ref++;
        return 0;
    }
    return -1;
}

/* ---- TTY 行规程 ---- */
#define UK_TC_ICRNL 0x100u
#define UK_TC_OPOST 0x1u
/* distro phase124: oflag 位与宿主 termbits 对齐 (旧 ONLCR
 * 误置 0x2, 实为 OLCUC; ONLCR=0x4, 默认 oflag 5 同宿主)。 */
#define UK_TC_OLCUC 0x2u
#define UK_TC_ONLCR 0x4u
#define UK_TC_OCRNL 0x8u
#define UK_TC_ONOCR 0x10u
#define UK_TC_ONLRET 0x20u
#define UK_TC_TABDLY 0x1800u
#define UK_TC_TAB3 0x1800u
#define UK_TC_ISIG 0x1u
#define UK_TC_ICANON 0x2u
#define UK_TC_ECHO 0x8u
#define UK_TC_ECHOE 0x10u
#define UK_TC_ECHOK 0x20u
#define UK_TC_ECHONL 0x40u
#define UK_TC_ECHOCTL 0x200u
#define UK_TC_ECHOPRT 0x400u
#define UK_TC_ECHOKE 0x800u
#define UK_TC_IEXTEN 0x8000u
#define UK_TC_TOSTOP 0x100u
#define UK_TC_NOFLSH 0x80u
#define UK_TC_IXON 0x400u
#define UK_TC_IXANY 0x800u
#define UK_TC_ISTRIP 0x20u
#define UK_TC_INLCR 0x40u
#define UK_TC_IGNCR 0x80u
#define UK_TC_IUCLC 0x200u
#define UK_TC_IMAXBEL 0x2000u
#define UK_TC_IUTF8 0x4000u
static void uk_tty_default_tio(uk_tty *t) {
    memset(&t->tio, 0, sizeof(t->tio));
    t->tio.iflag = 0x100 | 0x2 | 0x10 | UK_TC_IXON;      /* ICRNL BRKINT INPCK 近似 */
    t->tio.oflag = UK_TC_OPOST | UK_TC_ONLCR;
    t->tio.cflag = 0x30 | 0x80;             /* CS8 CREAD */
    /* distro phase118: 默认 lflag 与宿主 pty 0x8a3b 对齐
     * (ISIG ICANON ECHO ECHOE ECHOK ECHOCTL ECHOKE IEXTEN)。 */
    t->tio.lflag = UK_TC_ISIG | UK_TC_ICANON | UK_TC_ECHO | UK_TC_ECHOE |
                   UK_TC_ECHOK | UK_TC_ECHOCTL | UK_TC_ECHOKE | UK_TC_IEXTEN;
    /* cc: VINTR3 VQUIT28 VERASE127 VKILL21 VEOF4 VTIME0 VMIN1
     *     VSTART17 VSTOP19 VSUSP26 VEOL0 VREPRINT18 VDISCARD15 VWERASE23 VLNEXT22 */
    t->tio.cc[0] = 3; t->tio.cc[1] = 28; t->tio.cc[2] = 127;
    t->tio.cc[3] = 21; t->tio.cc[4] = 4; t->tio.cc[5] = 0;
    t->tio.cc[6] = 1; t->tio.cc[8] = 17; t->tio.cc[9] = 19;
    t->tio.cc[10] = 26; t->tio.cc[12] = 18; t->tio.cc[13] = 15;
    t->tio.cc[14] = 23; t->tio.cc[15] = 22;
    t->ws_row = 24; t->ws_col = 80;
}
/* distro phase131: devpts 编号独立于 tty 槽号 (宿主实测:
 * console 不占编号, 首 pty 恒 pts/0, 关后最低空位复用)。
 * 编号 -> 槽查找; console pts_no=-1 永不命中。 */
static int uk_pts_lookup(uk_kernel *k, int no) {
    int i;
    if (no < 0) return -1;
    for (i = 0; i < UK_NTTY; i++)
        if (k->ttys[i].used && !k->ttys[i].console &&
            k->ttys[i].pts_no == no) return i;
    return -1;
}
static int uk_pts_alloc_no(uk_kernel *k) {
    int no, i;
    for (no = 0; no < UK_NTTY; no++) {
        for (i = 0; i < UK_NTTY; i++)
            if (k->ttys[i].used && !k->ttys[i].console &&
                k->ttys[i].pts_no == no) break;
        if (i == UK_NTTY) return no;
    }
    return UK_NTTY;
}
/* distro phase126: IXON 流控暂停 (^S) 与 TCOOFF 暂停为
 * 独立面 (宿主 pty 实测): 信号字只清流控面不清 TCOOFF;
 * 暂停期 echo 不丢弃, 入 echoq 保留队列 master 不可读,
 * 流控面 ^Q 清除且 TCOOFF 关时即时刷入 outq, TCOON 本身
 * 不刷、下一输出 (slave 写/新 echo) 前懒刷保序; TCIOFF/
 * TCION 字节流控暂停期直达 outq、TCOOFF 期丢弃不保留。
 * console echo 直达宿主不可保留, 暂停期仍丢弃登记。 */
static void uk_tty_stop_sync(uk_tty *t) {
    t->out_stopped = (t->flow_stopped || t->tco_stopped) ? 1 : 0;
}
static void uk_tty_echo_flush(uk_tty *t) {
    uint32_t put;
    if (!t->echo_len || t->out_stopped || t->console) return;
    put = uk_ring_put(t->outq, sizeof(t->outq), &t->out_head,
                      &t->out_len, t->echoq, t->echo_len);
    if (put) t->out_gen++;
    if (put < t->echo_len)
        memmove(t->echoq, t->echoq + put, t->echo_len - put);
    t->echo_len -= put;
}
static void uk_tty_out_raw(uk_kernel *k, uk_tty *t, const uint8_t *src, uint32_t n) {
    if (t->console) {
        if (t->out_stopped) return;
        if (n > 2048) n = 2048;
        k->out_used += n;
        if (uk_out_sink) uk_out_sink(uk_out_opaque, 1, (const char *)src, n);
        else { fwrite(src, 1, n, stdout); fflush(stdout); }
        return;
    }
    if (t->echo_bypass) {
        if (!t->tco_stopped &&
            uk_ring_put(t->outq, sizeof(t->outq), &t->out_head, &t->out_len, src, n))
            t->out_gen++;
        return;
    }
    if (t->out_stopped || t->echo_len) {
        if (!t->echo_len) t->echo_col0 = t->out_col;
        if (!t->out_stopped) uk_tty_echo_flush(t);
        if (!t->out_stopped && !t->echo_len) {
            if (uk_ring_put(t->outq, sizeof(t->outq), &t->out_head, &t->out_len, src, n))
                t->out_gen++;
            return;
        }
        if (n > sizeof(t->echoq) - t->echo_len)
            n = sizeof(t->echoq) - t->echo_len;
        memcpy(t->echoq + t->echo_len, src, n);
        t->echo_len += n;
        return;
    }
    if (uk_ring_put(t->outq, sizeof(t->outq), &t->out_head, &t->out_len, src, n))
        t->out_gen++;   /* epoll ET drain+refill 边沿 */
}
/* distro phase124: OPOST 输出后处理家族 (宿主 pty 实测钉版),
 * slave 写与 echo 同源: OLCUC 大写、OCRNL CR->NL (列不变)、
 * ONLCR NL->CRNL (列归零)、ONOCR 列0 丢 CR (先于 OCRNL)、
 * ONLRET NL 只重置列不发 CR、TAB3 tab 展开空格至下一 8 列。
 * 输出列 out_col slave/echo 共享, 仅 OPOST 置位时跟踪
 * (OPOST 关原始输出不改列, 宿主实测); 控制字 (含 ESC/DEL)
 * 零宽, BS 列回退, 裸 NL 列不变。need 为展开后字节数,
 * slave 写 outq 容量按 need 整字节接受不拆。 */
static uint32_t uk_tty_opost_need(uk_tty *t, uint8_t c) {
    if (!(t->tio.oflag & UK_TC_OPOST)) return 1;
    if (c == '\r' && (t->tio.oflag & UK_TC_ONOCR) && !t->out_col)
        return 0;
    if (c == '\n' && (t->tio.oflag & UK_TC_ONLCR)) return 2;
    if (c == '\t' && (t->tio.oflag & UK_TC_TABDLY) == UK_TC_TAB3)
        return 8 - (t->out_col % 8);
    return 1;
}
static void uk_tty_opost_char(uk_kernel *k, uk_tty *t, uint8_t c) {
    uint32_t of = t->tio.oflag;
    /* phase126: 暂停期 echo 保留, 输出列照常跟踪 (TAB3
     * 展开/信号丢弃恢复列同源); console 丢弃面列亦进,
     * 与 phase125 console 列不恢复登记一致。 */
    if (!(of & UK_TC_OPOST)) { uk_tty_out_raw(k, t, &c, 1); return; }
    if (c == '\r') {
        if ((of & UK_TC_ONOCR) && !t->out_col) return;
        if (of & UK_TC_OCRNL) { uint8_t nl = '\n'; uk_tty_out_raw(k, t, &nl, 1);
            if (of & UK_TC_ONLRET) t->out_col = 0; }
        else { uk_tty_out_raw(k, t, &c, 1); t->out_col = 0; }
        return;
    }
    if (c == '\n') {
        if (of & UK_TC_ONLCR) {
            const uint8_t crnl[2] = { '\r', '\n' };
            uk_tty_out_raw(k, t, crnl, 2); t->out_col = 0;
        } else {
            uk_tty_out_raw(k, t, &c, 1);
            if (of & UK_TC_ONLRET) t->out_col = 0;
        }
        return;
    }
    if (c == '\t') {
        uint32_t w = 8 - (t->out_col % 8);
        if ((of & UK_TC_TABDLY) == UK_TC_TAB3) {
            uint8_t sp[8]; memset(sp, ' ', w);
            uk_tty_out_raw(k, t, sp, w);
        } else uk_tty_out_raw(k, t, &c, 1);
        t->out_col += w;
        return;
    }
    if ((of & UK_TC_OLCUC) && c >= 'a' && c <= 'z') c -= 32;
    uk_tty_out_raw(k, t, &c, 1);
    if (c == 8) { if (t->out_col) t->out_col--; }
    else if (c >= 0x20 && c != 0x7f) t->out_col++;
}
static void uk_tty_echo(uk_kernel *k, uk_tty *t, const uint8_t *src, uint32_t n) {
    uint32_t i;
    for (i = 0; i < n; i++) uk_tty_opost_char(k, t, src[i]);
}
/* distro phase118/124: canonical 行尾 NL / ECHOK 的 NL echo
 * 经 OPOST (ONLCR CRNL、OCRNL/ONLRET NL, 宿主实测);
 * ECHOCTL 控制字 ^X echo (tab 例外, DEL ^?)。调用方判
 * ECHO/ECHONL。 */
static void uk_tty_echo_nl(uk_kernel *k, uk_tty *t) {
    uint8_t nl = '\n';
    uk_tty_echo(k, t, &nl, 1);
}
static void uk_tty_echo_char(uk_kernel *k, uk_tty *t, uint8_t c) {
    if ((t->tio.lflag & UK_TC_ECHOCTL) &&
        ((c < 0x20 && c != '\t') || c == 0x7f)) {
        uint8_t e[2] = { '^', (uint8_t)(c ^ 64) };
        uk_tty_echo(k, t, e, 2);
    } else uk_tty_echo(k, t, &c, 1);
}
/* slave 写: OPOST/ONLCR 后到 master (console 直达宿主 stdout)。
 * distro phase79: outq 满时回已接受 guest 字节数 (短写), 不再
 * 无条件回 n 静默丢弃超容字节 (终端大输出截断而应用以为写成);
 * ONLCR 的 \n 需 2 槽, 余 1 槽不拆 CR/LF 整字节不接受, guest
 * 重试不产生重复 CR。零接受的阻塞/EAGAIN 由调用方按 fd 标志
 * 处置 (uk_f_write kind8 重放 / 非阻塞 EAGAIN)。console 直达
 * 宿主 stdout 无队列上限, 仍回全量。 */
static int32_t uk_tty_slave_write(uk_kernel *k, uk_tty *t,
                                  const uint8_t *src, uint32_t n) {
    uint32_t i, done = 0;
    /* distro phase112: 宿主实测 TCOOFF/^S 期间 slave 写
     * 零接受 (非阻塞 EAGAIN、阻塞 waiter 等 TCOON/^Q,
     * 调用方既有零接受处置), 不入队; phase110 入队
     * 暂停读口径纠正。phase114: console 去豁免同零接受
     * (splice/sendfile 入 console 同源放回/EAGAIN)。 */
    if (t->out_stopped) return 0;
    for (i = 0; i < n; i++) {
        uint8_t c = src[i];
        /* distro phase124: OPOST 展开 (ONLCR 2/TAB3 至多 8/
         * ONOCR 丢弃 0) 按 need 整字节接受不拆。 */
        if (!t->console && uk_tty_opost_need(t, c) &&
            (t->out_len + t->echo_len >= sizeof(t->outq) ||
             sizeof(t->outq) - t->out_len - t->echo_len <
                uk_tty_opost_need(t, c)))
            break;
        uk_tty_opost_char(k, t, c);
        done++;
    }
    if (done) uk_fd_owner_notify(k, UK_FD_PTY_MASTER,
                                  (int)(t - k->ttys), 0);
    uk_service_waiters(k);
    return (int32_t)done;
}
/* distro phase117: canonical 删一字符。IUTF8 置位时先删
 * 尾部 UTF-8 连续字节再删一字节 (整字删除; 连续字节尾
 * 连前一字符同删, 宿主 pty 实测), echo 单次 BS SP BS;
 * 关时删一字节。VERASE/VKILL/VWERASE 同源。 */
/* distro phase118: bs_always=0 为 VERASE 面 (ECHOE 关时 echo
 * 擦除字本身, 空行不 echo); =1 为 VWERASE/ECHOKE kill 面
 * (不受 ECHOE 影响恒 BS 擦)。被删控制字曾 ^X echo 占双宽,
 * BS 擦两次 (宿主实测)。
 * distro phase120: tab 被删 BS 回退 tab 停靠列宽 (无 SP,
 * 宿主 pty 实测), 列宽按行内字符计 (ctl ^X 双宽、ECHOCTL
 * 关零宽, IUTF8 整字单宽/关按字节)。ECHOPRT 删字 echo
 * 反斜杠+被删字面 (续删只字面, ECHOE 关时优先), 下一
 * 非删字 echo 前补 / 收串 (跨 NL/VEOF 保留, 信号清除)。 */
static uint32_t uk_tty_line_col(uk_tty *t, uint32_t end) {
    uint32_t j, col = 0;
    for (j = 0; j < end; j++) {
        uint8_t c = t->linebuf[j];
        if (c == '\t') col += 8 - (col % 8);
        else if ((c < 0x20 || c == 0x7f) &&
                 (t->tio.lflag & UK_TC_ECHOCTL)) col += 2;
        else if (c < 0x20 || c == 0x7f) { /* ECHOCTL 关零宽 */ }
        else if ((t->tio.iflag & UK_TC_IUTF8) && (c & 0xc0) == 0x80) { }
        else col += 1;
    }
    return col;
}
static void uk_tty_prt_close(uk_kernel *k, uk_tty *t) {
    /* distro phase121: ECHO 关期间普通字/字面字不收串
     * (宿主 pty 实测, ECHO 恢复后下一字补 /), 只在
     * ECHO 置位时补 / 并清串。 */
    if (t->echoprt && (t->tio.lflag & UK_TC_ECHO)) {
        uint8_t slash = '/';
        uk_tty_echo(k, t, &slash, 1);
        t->echoprt = 0;
    }
}
static void uk_tty_erase_char_mode(uk_kernel *k, uk_tty *t, int bs_always) {
    uint32_t i, width = 1, j;
    if (!t->line_len) return;
    i = t->line_len;
    if (t->tio.iflag & UK_TC_IUTF8)
        while (i && (t->linebuf[i-1] & 0xc0) == 0x80) i--;
    if (i) i--;
    if (t->line_len - i == 1 && (t->tio.lflag & UK_TC_ECHOCTL) &&
        ((t->linebuf[i] < 0x20 && t->linebuf[i] != '\t') ||
         t->linebuf[i] == 0x7f))
        width = 2;
    if (t->tio.lflag & UK_TC_ECHO) {
        if (t->tio.lflag & UK_TC_ECHOPRT) {
            if (!t->echoprt) {
                uint8_t back = '\\';
                uk_tty_echo(k, t, &back, 1);
                t->echoprt = 1;
            }
            for (j = i; j < t->line_len; j++)
                uk_tty_echo_char(k, t, t->linebuf[j]);
        } else if (!bs_always && !(t->tio.lflag & UK_TC_ECHOE))
            uk_tty_echo_char(k, t, t->tio.cc[2]);
        else if (t->line_len - i == 1 && t->linebuf[i] == '\t') {
            uint8_t bs = 8;
            /* distro phase124: tab 擦除宽度按行首列 canon_col
             * + 行内列计 (slave 输出穿插/行首已有列, 宿主实测)。 */
            width = 8 - ((t->canon_col + uk_tty_line_col(t, i)) % 8);
            while (width--) uk_tty_echo(k, t, &bs, 1);
        } else {
            const uint8_t bs[3] = { 8, ' ', 8 };
            while (width--) uk_tty_echo(k, t, bs, 3);
        }
    }
    t->line_len = i;
}
static void uk_tty_erase_char(uk_kernel *k, uk_tty *t) {
    uk_tty_erase_char_mode(k, t, 0);
}
/* master 写 / console 输入: 行规程处理后入 slave 可读队列。
 * distro phase80: 回已消费字节数。旧面无条件消费 n, inq(4096)/
 * linebuf 满后字节静默丢弃而 master 写者以为写成 (粘贴大段输入
 * 截断无报错)。现 raw 模式 inq 满、canonical 已提交行填满 inq
 * 时停在未消费字节前回短计数, 零消费由调用方处置 EAGAIN/阻塞
 * kind8; canonical 单行超 4095 的 excess 按 Linux 行规程丢弃
 * 并消费 (行截断 4095+NL, 不阻塞写者等读者读未提交行)。
 * distro phase103: waiter 服务延至整写末统一触发。旧面 raw
 * 逐字节 uk_service_waiters, sibling splice/read slave 空
 * 等待者在 master 整写第一字节即被唤醒误回 1 (宿主整写
 * 2048 splice/read 均回 2048)。信号/VSTART/行提交的
 * 服务同样延至写末, 仍在同一写 syscall 内。 */
static uint32_t uk_tty_input(uk_kernel *k, uk_tty *t, const uint8_t *src, uint32_t n) {
    uint32_t i, in0 = t->in_len, out0 = t->out_len;
    int svc = 0; /* distro phase103: waiter 服务延至整写末 */
    /* distro phase109: VTIME 已到期先服务阻塞读者/splice
     * 搬已到部分, 新字节不并入过期读 (宿主字节间计时);
     * 未到期且有阻塞读者时新字节重置字节间截止。 */
    if (t->in_vtime_deadline_ms &&
        uk_wall_ms() >= t->in_vtime_deadline_ms)
        uk_service_waiters(k);
    if (!(t->tio.lflag & UK_TC_ICANON) && t->tio.cc[5] && n &&
        t->vtime_tids[0]) {
        /* phase113: 新字节只重置队首读者字节间截止 (首字节
         * 起计时), 排队读者不起/不重置 (串行逐读)。 */
        int64_t dl = uk_wall_ms() + t->tio.cc[5] * 100;
        t->vtime_dls[0] = dl;
        uk_tty_vtime_sync(t);
        uk_tty_vtime_waiter_dl(k, t, t->vtime_tids[0], dl);
    }
    /* distro phase125: 本次输入 echo 起点 (outq 尾/输出列),
     * 信号字 NOFLSH 关时丢弃同写已生成 echo 用; 此前写
     * 已入队 echo/slave 输出不在丢弃面 (宿主实测)。 */
    { uint32_t echo_out0 = t->out_len, echo_col0 = t->out_col;
    for (i = 0; i < n; i++) {
        uint8_t c = src[i];
        /* distro phase124: 空行首字节捕获行首列 canon_col
         * (含此前 slave 输出列; 行内穿插输出不改)。 */
        if (!t->line_len) t->canon_col = t->out_col;
        /* distro phase119: VLNEXT 字面下一字 (宿主 pty 实测):
         * 绕过输入变换/信号/流控/编辑字, 字面入行 echo ^X 面;
         * NL 例外仍行尾提交 (echo ^J)。状态跨写保留。 */
        if (t->lnext) {
            /* distro phase122: 字面态跨切 raw 后字面字直入
             * inq 可读 (宿主实测 DEL 字面投递), 不入 linebuf。 */
            if (!(t->tio.lflag & UK_TC_ICANON)) {
                if (t->in_len >= sizeof(t->inq)) break;
                t->lnext = 0; t->echoprt = 0;
                if (t->tio.lflag & UK_TC_ECHO)
                    uk_tty_echo_char(k, t, c);
                uk_tty_inq_put(t, &c, 1, 0);
                svc = 1;
                continue;
            }
            if (c == '\n' && sizeof(t->inq) - t->in_len <
                    t->line_len + (t->line_len < 4095 ? 1u : 0u))
                break; /* 整行装不下: 不消费, lnext 保留重试 */
            if (c != '\n' && t->line_len < 4095 &&
                t->in_len + t->line_len >= sizeof(t->inq))
                break;
            t->lnext = 0;
            if (c != '\n') uk_tty_prt_close(k, t); /* phase120 */
            if (t->tio.lflag & UK_TC_ECHO)
                uk_tty_echo_char(k, t, c);
            if (t->line_len < 4095 || c == '\n')
                t->linebuf[t->line_len++] = c;
            if (c == '\n') {
                uk_tty_inq_put(t, t->linebuf, t->line_len, 1);
                t->line_len = 0;
                svc = 1;
            }
            continue;
        }
        /* distro phase116: 输入变换族 ISTRIP/INLCR/IGNCR/IUCLC
         * (宿主 pty 实测钉版): ISTRIP 先剥第 8 位 (0x93 剥成
         * VSTOP 仍暂停输出、0x8d 剥成 CR 再走 IGNCR/ICRNL);
         * IGNCR 优先于 ICRNL 丢 CR; INLCR 与 ICRNL 并存时
         * NL->CR、CR->NL 不二次变换; IUCLC 大写转小写
         * (canonical 同)。变换在信号/流控判定之前。 */
        if (t->tio.iflag & UK_TC_ISTRIP) c &= 0x7f;
        /* phase118: ICRNL 转出的 NL echo 走 NL 面 (\r\n),
         * 与 raw 直接输入 NL 的 ^J 面区分 (宿主实测)。 */
        int cr_nl = c == '\r' && !(t->tio.iflag & UK_TC_IGNCR) &&
                    (t->tio.iflag & UK_TC_ICRNL);
        if (c == '\r') {
            if (t->tio.iflag & UK_TC_IGNCR) continue;
            if (t->tio.iflag & UK_TC_ICRNL) c = '\n';
        } else if (c == '\n' && (t->tio.iflag & UK_TC_INLCR)) c = '\r';
        if ((t->tio.iflag & UK_TC_IUCLC) && c >= 'A' && c <= 'Z')
            c = (uint8_t)(c + 32);
        /* distro phase115: IXANY 暂停期任意字符重启输出且字符
         * 仍照常处置 (输入投递/信号/VSTART 消费), 宿主实测;
         * VSTOP 本身除外 (再 ^S 仍停)。svc 唤醒阻塞写者。 */
        if ((t->tio.iflag & (UK_TC_IXON | UK_TC_IXANY)) ==
                (UK_TC_IXON | UK_TC_IXANY) && t->out_stopped &&
            !(c == t->tio.cc[9] && c)) {
            t->flow_stopped = 0; uk_tty_stop_sync(t); svc = 1;
        }
        if (t->tio.lflag & UK_TC_ISIG) {
            int sig = 0;
            if (c == t->tio.cc[0] && c) sig = 2;        /* VINTR ^C */
            else if (c == t->tio.cc[1] && c) sig = 3;   /* VQUIT ^\ */
            else if (c == t->tio.cc[10] && c) sig = 20; /* VSUSP ^Z */
            if (sig) {
                /* phase126: 信号字清 IXON 流控暂停不清
                 * TCOOFF (宿主实测); NOFLSH 关时保留 echo
                 * 队列同丢弃且列恢复至队列首字节前。 */
                t->flow_stopped = 0; uk_tty_stop_sync(t);
                if (!(t->tio.lflag & UK_TC_NOFLSH)) {
                    /* distro phase125: 同写信号前 echo 全丢弃
                     * (含已提交行/VREPRINT/kill/erase/ECHOPRT/
                     * 前一信号 echo, 宿主 pty 实测), 输出列
                     * 恢复输入起点列; console echo 直达宿主
                     * stdout 不可撤回, 只 pty outq 截断登记。
                     * phase120 删字串清不补 / 仅 NOFLSH 关面,
                     * NOFLSH 开串保留下一字补 / (宿主实测)。 */
                    if (!t->console) {
                        t->out_len = echo_out0;
                        t->out_col = t->echo_len ? t->echo_col0
                                                  : echo_col0;
                        t->echo_len = 0;
                    }
                    t->echoprt = 0;
                    t->line_len = 0; t->in_len = 0; t->in_head = 0;
                }
                /* phase118: 信号字 echo 随 ECHOCTL (^C/raw),
                 * 无尾随 NL (宿主实测, 旧面恒 ^X+NL 分叉)。 */
                if (t->tio.lflag & UK_TC_ECHO)
                    uk_tty_echo_char(k, t, c);
                if (t->fg_pgrp > 0) uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, sig);
                svc = 1;
                continue;
            }
        }
        if ((t->tio.iflag & UK_TC_IXON) && c == t->tio.cc[9] && c) {
            t->flow_stopped = 1; uk_tty_stop_sync(t); continue; /* VSTOP ^S 流控暂停 */
        }
        if ((t->tio.iflag & UK_TC_IXON) && c == t->tio.cc[8] && c) {
            t->flow_stopped = 0; uk_tty_stop_sync(t);
            uk_tty_echo_flush(t); svc = 1; continue; /* VSTART ^Q 刷保留 echo */
        }
        if (t->tio.lflag & UK_TC_ICANON) {
            /* distro phase119: IEXTEN 面 (宿主 pty 实测)。
             * VREPRINT 仅 ECHO 置位时特殊 (echo ^R+NL 重打
             * 当前行, 不入行), ECHO 关普通字入行; VLNEXT
             * 置字面态, ^V echo ^+BS 仅 ECHO+ECHOCTL;
             * VDISCARD 宿主 pty 不认 (echo ^O 入行、输出
             * 不丢弃) 登记不照搬, 普通字面同旧。 */
            if ((t->tio.lflag & UK_TC_IEXTEN) && c == t->tio.cc[15] && c) {
                t->lnext = 1;                      /* VLNEXT ^V */
                /* phase121: ECHOCTL 关时 ^V 无 ^BS echo,
                 * ECHOPRT 串仍先补 / 收串 (宿主实测)。 */
                uk_tty_prt_close(k, t);
                if ((t->tio.lflag & (UK_TC_ECHO | UK_TC_ECHOCTL)) ==
                        (UK_TC_ECHO | UK_TC_ECHOCTL)) {
                    const uint8_t lb[2] = { '^', 8 };
                    uk_tty_echo(k, t, lb, 2);
                }
                continue;
            }
            if ((t->tio.lflag & (UK_TC_IEXTEN | UK_TC_ECHO)) ==
                    (UK_TC_IEXTEN | UK_TC_ECHO) &&
                c == t->tio.cc[12] && c) {         /* VREPRINT ^R */
                uint32_t j;
                uk_tty_prt_close(k, t); /* phase120 */
                uk_tty_echo_char(k, t, c);
                uk_tty_echo_nl(k, t);
                for (j = 0; j < t->line_len; j++)
                    uk_tty_echo_char(k, t, t->linebuf[j]);
                continue;
            }
            if (c == t->tio.cc[14] && c) {         /* VWERASE ^W 删词 */
                /* distro phase117: 删词 echo 此前缺失、tab 非
                 * 词界与宿主分叉; IUTF8 时按字符删+echo 按
                 * 字符计 (宿主实测), 关时按字节。IMAXBEL
                 * 宿主 pty 面行满/队列满均不发 BEL, 不照搬
                 * 发铃 (同 IXOFF 登记)。 */
                while (t->line_len &&
                       (t->linebuf[t->line_len-1] == ' ' ||
                        t->linebuf[t->line_len-1] == '\t'))
                    uk_tty_erase_char_mode(k, t, 1);
                /* distro phase121: IUTF8 关时删词在续字节
                 * (0x80-0xbf) 前停 -- 已删过非续字节后遇
                 * 续字节即停 (aZb 只删 b、aZZ 删一字),
                 * 词尾续字节串本身可删穿 (abZ 全删),
                 * 宿主 pty 实测; IUTF8 开整字删不适用。 */
                { int seen_noncont = 0;
                  while (t->line_len &&
                         t->linebuf[t->line_len-1] != ' ' &&
                         t->linebuf[t->line_len-1] != '\t') {
                      uint8_t lc = t->linebuf[t->line_len-1];
                      if (!(t->tio.iflag & UK_TC_IUTF8) &&
                          (lc & 0xc0) == 0x80 && seen_noncont)
                          break;
                      if ((lc & 0xc0) != 0x80) seen_noncont = 1;
                      uk_tty_erase_char_mode(k, t, 1);
                  } }
                continue;
            }
            if (c == t->tio.cc[4] && c) {          /* VEOF ^D: 提交当前行 */
                if (t->line_len && sizeof(t->inq) - t->in_len < t->line_len)
                    break; /* inq 装不下整行: 不消费 ^D, 短写重试 */
                if (!t->line_len && t->in_len >= sizeof(t->inq)) break;
                if (t->line_len) {
                    uk_tty_inq_put(t, t->linebuf, t->line_len, 1);
                    t->line_len = 0;
                } else {
                    /* 空行 ^D: 读返回 0 的 EOF 标记用一字节 0x04 占位,
                     * slave read 见行首 EOF 标记返回 0 并消费。 */
                    uint8_t eof = 0x04;
                    uk_tty_inq_put(t, &eof, 1, 1);
                }
                svc = 1;
                continue;
            }
            /* phase118: BS 非 VERASE 时是普通控制字入行
             * (宿主实测), 去硬别名; stty erase ^H 经 cc 生效。 */
            if (c == t->tio.cc[2] && c) {          /* VERASE */
                uk_tty_erase_char(k, t);
                continue;
            }
            if (c == t->tio.cc[3] && c) {          /* VKILL ^U */
                /* phase118: ECHOKE+ECHOK 双置 BS 擦整行;
                 * ECHOK 单置 echo 杀行字+NL; 其余只 echo
                 * 杀行字; 空行/ECHO 关不 echo (宿主实测)。 */
                if (t->line_len && (t->tio.lflag & UK_TC_ECHO)) {
                    if ((t->tio.lflag & (UK_TC_ECHOKE | UK_TC_ECHOK)) ==
                            (UK_TC_ECHOKE | UK_TC_ECHOK)) {
                        while (t->line_len)
                            uk_tty_erase_char_mode(k, t, 1);
                    } else {
                        uk_tty_echo_char(k, t, c);
                        if (t->tio.lflag & UK_TC_ECHOK)
                            uk_tty_echo_nl(k, t);
                        t->line_len = 0;
                    }
                } else t->line_len = 0;
                continue;
            }
            /* distro phase119: VEOL/VEOL2 行尾字 (宿主实测
             * 无 NL 即提交, 含本字, echo 普通字面 ^X 面);
             * cc=0 禁用, NL 本身走下方行尾面。 */
            if (c && c != '\n' &&
                ((t->tio.cc[11] && c == t->tio.cc[11]) ||
                 (t->tio.cc[16] && c == t->tio.cc[16]))) {
                if (sizeof(t->inq) - t->in_len <
                        t->line_len + (t->line_len < 4095 ? 1u : 0u))
                    break; /* 整行装不下 inq: 不消费, 短写重试 */
                uk_tty_prt_close(k, t); /* phase120 */
                if (t->tio.lflag & UK_TC_ECHO)
                    uk_tty_echo_char(k, t, c);
                if (t->line_len < 4095)
                    t->linebuf[t->line_len++] = c;
                uk_tty_inq_put(t, t->linebuf, t->line_len, 1);
                t->line_len = 0;
                svc = 1;
                continue;
            }
            if (c == '\n' && sizeof(t->inq) - t->in_len <
                    t->line_len + (t->line_len < 4095 ? 1u : 0u))
                break; /* 整行装不下 inq: 不消费 NL, 短写重试 */
            if (c != '\n' && t->line_len < 4095 &&
                t->in_len + t->line_len >= sizeof(t->inq))
                break; /* 已提交行填满 inq: 未消费字节留给重试 */
            /* phase118: 行尾 NL echo 随 ECHO/ECHONL 经 ONLCR;
             * 其余字节 ECHOCTL ^X 面。 */
            if (c == '\n') {
                if (t->tio.lflag & (UK_TC_ECHO | UK_TC_ECHONL))
                    uk_tty_echo_nl(k, t);
            } else if (t->tio.lflag & UK_TC_ECHO) {
                uk_tty_prt_close(k, t); /* phase120 */
                uk_tty_echo_char(k, t, c);
            }
            if (t->line_len < 4095 || c == '\n')
                t->linebuf[t->line_len++] = c;
            if (c == '\n') {
                uk_tty_inq_put(t, t->linebuf, t->line_len, 1);
                t->line_len = 0;
                svc = 1;
            }
        } else {
            if (t->in_len >= sizeof(t->inq)) break; /* raw inq 满短写 */
            /* phase121: raw 字静默收 ECHOPRT 串不补 /
             * (宿主实测, 切回 canonical 后无 /)。 */
            t->echoprt = 0;
            /* phase118: raw NL 直输 ECHOCTL 时 ^J, 关时或
             * ICRNL 转出时走 NL 面 (宿主实测)。 */
            if (t->tio.lflag & UK_TC_ECHO) {
                if (c == '\n' && (cr_nl ||
                        !(t->tio.lflag & UK_TC_ECHOCTL)))
                    uk_tty_echo_nl(k, t);
                else uk_tty_echo_char(k, t, c);
            }
            uk_tty_inq_put(t, &c, 1, 0);
            svc = 1;
        }
    }
    } /* phase125 echo 起点作用域 */
    /* lk23: slave 可读增长通知 slave owner, echo 使 master
     * 可读增长通知 master owner (canonical 未提交行不发)。 */
    if (t->in_len > in0)
        uk_fd_owner_notify(k, UK_FD_PTY_SLAVE, (int)(t - k->ttys), 0);
    if (t->out_len > out0)
        uk_fd_owner_notify(k, UK_FD_PTY_MASTER, (int)(t - k->ttys), 0);
    if (svc) uk_service_waiters(k);
    return i;
}
/* console 原始输入按行/控制字懒投递, 使 ^C 时机落在前台作业期。 */
static void uk_console_feed(uk_kernel *k) {
    uk_tty *t;
    uint32_t start, i;
    if (k->console_tty < 0) return;
    t = &k->ttys[k->console_tty];
    if (!t->used || t->raw_pos >= t->raw_len) {
        if (t->raw && t->raw_pos >= t->raw_len && !t->raw_eof) {
            t->raw_eof = 1; t->master_open = 0;
            uk_service_waiters(k);
        }
        return;
    }
    if (t->in_len) return;               /* 上一行未读完不投递下一行 */
    start = t->raw_pos;
    for (i = start; i < t->raw_len; i++) {
        uint8_t c = t->raw[i];
        if (c == '\n' || c == 3 || c == 26 || c == 4 || c == 28) { i++; break; }
        if (!(t->tio.lflag & UK_TC_ICANON)) { i++; break; } /* raw: 逐字节 */
    }
    /* distro phase81: raw_pos 只推进 uk_tty_input 已消费数。
     * chunk 内 CR 经 ICRNL 中途提交一行填满 inq 后, 后续字节
     * break 未消费; 旧面整 chunk 已越过, 余量静默丢失。余量
     * 留待 inq 读空 (in_len==0) 后重投; 未消费必伴 in_len>0,
     * 上面守卫防忙转。EOF 只在全消费后置 (下方判定)。 */
    t->raw_pos = start + uk_tty_input(k, t, t->raw + start, i - start);
    if (t->raw_pos >= t->raw_len) {
        /* 最后一块已投递; master 视为关闭, 读完队列后 EOF */
        t->raw_eof = 1; t->master_open = 0;
        uk_service_waiters(k);
    }
}
static int uk_console_setup(uk_kernel *k, const char *input_path) {
    /* distro phase130: 已懒建 console 复用其槽 (单身份,
     * 旧懒建 fd 不指旧对象); ttys[0] 已占真 pts 时另找
     * 空槽, 不覆盖真 pts (旧面恒 memset ttys[0])。 */
    int idx130 = k->console_tty, fd;
    uk_tty *t;
    if (idx130 < 0 || idx130 >= UK_NTTY || !k->ttys[idx130].used ||
        !k->ttys[idx130].console) {
        for (idx130 = 0; idx130 < UK_NTTY; idx130++)
            if (!k->ttys[idx130].used) break;
        if (idx130 == UK_NTTY) return -1;
    }
    t = &k->ttys[idx130];
    free(t->raw);
    memset(t, 0, sizeof(*t));
    t->used = 1; t->console = 1; t->pts_no = -1; /* distro phase131 */
    t->master_open = 1; t->slave_open = 3;
    /* rootfs-boot phase8: boot 会话 PID1 时 fg/session 同 ns 视图 */
    t->fg_pgrp = k->procs[0].ns_pid ? (int)k->procs[0].ns_pid : 1000;
    t->session = t->fg_pgrp;
    uk_tty_default_tio(t);
    k->console_tty = idx130; /* phase130 */
    if (input_path) {
        FILE *f = fopen(input_path, "rb");
        long n;
        if (!f) return -1;
        fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
        if (n < 0 || n > (1L << 20)) { fclose(f); return -1; }
        t->raw = (uint8_t *)xmalloc((size_t)n + 1);
        if (n && fread(t->raw, 1, (size_t)n, f) != (size_t)n) {
            fclose(f); return -1;
        }
        fclose(f);
        t->raw_len = (uint32_t)n; t->raw_pos = 0;
    } else {
        t->raw = (uint8_t *)xmalloc(1); t->raw_len = 0;
        t->raw_eof = 1; t->master_open = 0;
    }
    uk_proc_switch(k, 1000);
    for (fd = 0; fd < 3; fd++) {
        uk_fd *f = &k->fds[fd];
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_SLAVE; f->obj = idx130;
        /* rwd phase15: 标准 fd 0/1/2 标记 console 节点号,
         * fd setattr/fstat 同 dev_inode[23] 单源 (旧面落
         * pty slave 面, /dev/console 路径面不同步)。 */
        f->dev = 23;
        f->flags = fd == 0 ? 0 : 1;
        f->ctx = k->pol ? uk_label_for_path(k->pol, "/dev/tty") : 0;
        f->file = 0; f->ofd = -1; f->gen = ++k->fd_gen_ctr;
    }
    k->procs[0].ctty = idx130; /* phase130 */
    uk_proc_save_fds(k);
    return 0;
}

/* ---- rootfs host 路径解析 (mount + chroot + symlink 重根) ---- */
/* linux_kernel phase8: pivot 旧根 guest-bind 映射。joined 为
 * root_prefix 展开后的绝对 guest 路径; 命中 guest_base 挂载
 * (put_old) 时把前缀换回旧根树, 旧根在 put_old 下可见可
 * 读/写/删。无命中原样返回。 */
static void uk_guest_bind_map(uk_kernel *k, const char *joined,
                              char *out, size_t cap) {
    size_t best = 0; const uk_mount *bm = NULL; int i;
    for (i = 0; i < UK_NMOUNT; i++) {
        size_t l;
        if (!uk_mount_live(k, &k->mounts[i]) ||
            !k->mounts[i].guest_base[0]) continue;
        l = strlen(k->mounts[i].guest);
        if ((l > best || (l == best && bm &&
                           k->mounts[i].seq > bm->seq)) &&
            !strncmp(joined, k->mounts[i].guest, l) &&
            (joined[l] == '/' || joined[l] == 0)) {
            best = l; bm = &k->mounts[i];
        }
    }
    if (!bm) { snprintf(out, cap, "%s", joined); return; }
    if (!strcmp(bm->guest_base, "/"))
        snprintf(out, cap, "%s", joined[best] ? joined + best : "/");
    else
        snprintf(out, cap, "%s%s", bm->guest_base, joined + best);
}
static int uk_host_join(char *out, size_t cap, const char *base,
                        const char *path) {
    /* path 为已规范化绝对 guest 路径; base 为 host 目录。
     * v707: base 在公有目录时分量编码 (冒号等 FUSE 非法字符),
     * guest 侧恒原名。 */
    char enc[1024];
    if (!strcmp(path, "/"))
        return snprintf(out, cap, "%s", base) >= (int)cap ? -1 : 0;
    if (uk_host_public(base)) {
        if (uk_name_encode_path(path, enc, sizeof(enc))) return -1;
        path = enc;
    }
    return snprintf(out, cap, "%s%s", base, path) >= (int)cap ? -1 : 0;
}
/* guest 路径 -> host 路径。0 成功 (host 可能不存在), -1 无 rootfs/越界。
 * symlink: 绝对目标重根到 rootfs, 相对目标按所在目录, 最多 8 跳;
 * 最终 realpath 必须在 rootfs 或某个 mount host 树内。 */
static int uk_host_resolve(uk_kernel *k, const char *guest, char *out,
                           size_t cap, int follow_final) {
    char cur[UK_PATH_CAP], host[512];
    uk_proc *p = uk_cur_proc(k);
    int hop, i;
    if (!k->rootfs_host[0]) return -1;
    snprintf(cur, sizeof(cur), "%s", guest);
    for (hop = 0; hop < 9; hop++) {
        const char *base = NULL; const char *rest = cur;
        size_t best = 0; uint32_t bseq = 0; int btmp = 0;
        struct stat st;
        /* init-boot phase9: 先空闲扫掠 (到期回 pending,
         * 本次访问若命中刚摘者随即再触发, 同 systemd
         * 定时器先到期、访问后挂), 再 automount 访问
         * 触发。phase8 只触发最长前缀一层, 嵌套时子先
         * 于父 (父靠后续父目录遍历才触发); 现全部 pending
         * 前缀按挂载点短者先逐层真挂 (父先于子)。已挂
         * armed 条目被本次访问命中刷新 idle 计时 (含父
         * 层: 子访问即父被用)。 */
        if (!k->no_auto_trigger) uk_automount_idle_sweep(k);
        if (!k->no_auto_trigger) { int64_t now = uk_mono_ns();
          for (;;) {
              size_t abest = 0; int ai = -1;
              for (i = 0; i < UK_NMOUNT; i++) {
                  size_t l;
                  if (!k->mounts[i].used ||
                      !k->mounts[i].automount) continue;
                  l = strlen(k->mounts[i].guest);
                  if ((ai < 0 || l < abest) &&
                      !strncmp(cur, k->mounts[i].guest, l) &&
                      (cur[l] == '/' || cur[l] == 0)) {
                      abest = l; ai = i;
                  }
              }
              if (ai < 0) break;
              k->mounts[ai].automount = 0;
              k->mounts[ai].auto_armed = 1;
              k->mounts[ai].auto_last_ns = now;
              k->mounts[ai].seq = ++k->mount_gen_ctr;
              fprintf(stderr,
                      "init-boot: stage=automount-trigger "
                      "point=%s type=%s\n",
                      k->mounts[ai].guest,
                      k->mounts[ai].fstype);
          }
          for (i = 0; i < UK_NMOUNT; i++) {
              size_t l;
              if (!k->mounts[i].used || k->mounts[i].automount ||
                  !k->mounts[i].auto_armed ||
                  k->mounts[i].auto_idle_ns <= 0) continue;
              l = strlen(k->mounts[i].guest);
              if (!strncmp(cur, k->mounts[i].guest, l) &&
                  (cur[l] == '/' || cur[l] == 0))
                  k->mounts[i].auto_last_ns = now;
          } }
        /* mount 最长前缀优先 (tmpfs mount 无 host 后端) */
        for (i = 0; i < UK_NMOUNT; i++) {
            size_t l;
            if (!uk_mount_live(k, &k->mounts[i])) continue;
            l = strlen(k->mounts[i].guest);
            if ((l > best || (l == best && best &&
                               k->mounts[i].seq > bseq)) &&
                !strncmp(cur, k->mounts[i].guest, l) &&
                (cur[l] == '/' || cur[l] == 0)) {
                /* phase18: 先选最上层再判 tmpfs, 不得见下层
                 * tmpfs 即返 -2 遮上层 bind (反之亦然)。 */
                btmp = k->mounts[i].is_tmpfs;
                base = k->mounts[i].host; rest = cur + l; best = l;
                bseq = k->mounts[i].seq;
            }
        }
        if (best && btmp) return -2;
        if (!base) {
            char joined[1024];
            if (!strcmp(p->root_prefix, "/"))
                snprintf(joined, sizeof(joined), "%s", cur);
            else if (!strcmp(cur, "/"))
                snprintf(joined, sizeof(joined), "%s", p->root_prefix);
            else
                snprintf(joined, sizeof(joined), "%s%s", p->root_prefix, cur);
            { char norm[1024]; /* phase15: 根外编码折叠回 abs */
              if (!uk_path_normalize("/", joined, norm, sizeof(norm)))
                  snprintf(joined, sizeof(joined), "%s", norm); }
            { char mapped[1024]; /* phase8: pivot 旧根 put_old 映射 */
              uk_guest_bind_map(k, joined, mapped, sizeof(mapped));
              snprintf(joined, sizeof(joined), "%s", mapped); }
            if (uk_host_join(host, sizeof(host), k->rootfs_host, joined))
                return -1;
        } else if (!rest[0]) {
            /* linux_kernel phase29: 精确挂载点 host 即后端
             * 本身 (bind 文件拼尾斜杠 lstat 恒失败) */
            if (snprintf(host, sizeof(host), "%s", base)
                    >= (int)sizeof(host))
                return -1;
        } else {
            if (uk_host_join(host, sizeof(host), base, rest))
                return -1;
        }
        if (lstat(host, &st) != 0) {
            /* 不存在: 返回候选 host 路径供 ENOENT/创建判定 */
            return snprintf(out, cap, "%s", host) >= (int)cap ? -1 : 1;
        }
        if (!S_ISLNK(st.st_mode) || (!follow_final && hop == 0 && 0)) {
            return snprintf(out, cap, "%s", host) >= (int)cap ? -1 : 0;
        }
        if (S_ISLNK(st.st_mode)) {
            char tgt[UK_PATH_CAP], ncur[UK_PATH_CAP];
            ssize_t tn = readlink(host, tgt, sizeof(tgt) - 1);
            if (tn < 0) return -1;
            tgt[tn] = 0;
            /* EXEC-PATH-fix: 宿主绝对链接目标剥回 guest, 否则
             * 下一跳拼 rootfs+宿主路径恒 ENOENT (hostpy 实证)。 */
            { char san[UK_PATH_CAP];
              uk_sanitize_guest_path(k, tgt, san, sizeof(san));
              snprintf(tgt, sizeof(tgt), "%s", san); }
            if (!follow_final) {
                /* lstat/readlink 语义: 不跟随最终链接 */
                return snprintf(out, cap, "%s", host) >= (int)cap ? -1 : 0;
            }
            if (tgt[0] == '/') {
                if (uk_path_normalize("/", tgt, ncur, sizeof(ncur))) return -1;
            } else {
                char dir[UK_PATH_CAP]; char *sl;
                snprintf(dir, sizeof(dir), "%s", cur);
                sl = strrchr(dir, '/');
                if (sl) *sl = 0; else snprintf(dir, sizeof(dir), "/");
                if (uk_path_normalize(dir[0] ? dir : "/", tgt, ncur,
                                      sizeof(ncur))) return -1;
            }
            if (strlen(ncur) >= sizeof(cur)) return -1;
            snprintf(cur, sizeof(cur), "%s", ncur);
            continue;
        }
        return snprintf(out, cap, "%s", host) >= (int)cap ? -1 : 0;
    }
    return -3; /* ELOOP */
}
/* memfs 路径 (chroot 前缀) */
static void uk_memfs_path(uk_kernel *k, const char *guest, char *out,
                          size_t cap) {
    uk_proc *p = uk_cur_proc(k);
    char joined[UK_PATH_CAP];
    if (!strcmp(p->root_prefix, "/"))
        snprintf(joined, sizeof(joined), "%s", guest);
    else if (!strcmp(guest, "/"))
        snprintf(joined, sizeof(joined), "%s", p->root_prefix);
    else
        snprintf(joined, sizeof(joined), "%s%s", p->root_prefix, guest);
    /* phase15: 根外编码 "/../abs" 拼接后文本折叠回 abs;
     * 既有规范形无 .. 分量, 折叠恒等。 */
    { char norm[UK_PATH_CAP];
      if (!uk_path_normalize("/", joined, norm, sizeof(norm)))
          snprintf(joined, sizeof(joined), "%s", norm); }
    /* phase8: pivot 旧根在 put_old 下映射回旧根树 */
    uk_guest_bind_map(k, joined, out, cap);
}
/* memfs 符号链接跟随 (phase22, distro O_NOFOLLOW/O_PATH 面):
 * 沿 memfs 上层链接链解析最终 guest 路径。返回最终 memfs 条目
 * 下标 (>=0); -1 最终路径不在 memfs (cur 写最终 guest 路径,
 * 调用方查 rootfs/合成面); -2 ELOOP; -3 ENAMETOOLONG;
 * -4 EACCES (guest phase11: 每跳链接父目录与目标中间分量
 * 搜索 x, 公开链接指向私有文件不再绕过; root override 通)。 */
static int32_t uk_memfs_follow(uk_kernel *k, const char *guest,
                               char *cur, size_t cap) {
    int hop;
    if (snprintf(cur, cap, "%s", guest) >= (int)cap) return -3;
    for (hop = 0; hop < 8; hop++) {
        if (uk_path_search_check(k, cur)) return -4;
        char mpath[UK_PATH_CAP], tgt[UK_PATH_CAP], ncur[UK_PATH_CAP];
        int32_t fi;
        uint32_t tl;
        uk_memfs_path(k, cur, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi < 0) return -1;
        if ((k->files[fi].mode & 0170000u) != 0120000u) return fi;
        tl = k->files[fi].len;
        if (tl >= sizeof(tgt)) return -3;
        memcpy(tgt, k->files[fi].data, tl); tgt[tl] = 0;
        { char san[UK_PATH_CAP];
          uk_sanitize_guest_path(k, tgt, san, sizeof(san));
          snprintf(tgt, sizeof(tgt), "%s", san); }
        if (tgt[0] == '/') {
            if (uk_path_normalize("/", tgt, ncur, sizeof(ncur)))
                return -3;
        } else {
            char dir[UK_PATH_CAP]; char *sl;
            snprintf(dir, sizeof(dir), "%s", cur);
            sl = strrchr(dir, '/');
            if (sl) *sl = 0;
            if (uk_path_normalize(dir[0] ? dir : "/", tgt, ncur,
                                  sizeof(ncur)))
                return -3;
        }
        if (!strcmp(ncur, cur)) return -2;
        if (uk_path_search_check(k, ncur)) return -4;
        if (snprintf(cur, cap, "%s", ncur) >= (int)cap) return -3;
    }
    return -2;
}
static uint32_t uk_dir_nlink_face(uk_kernel *k,
                                  const char *guest); /* phase67 */
static int uk_hostfile_alloc(uk_kernel *k, const char *guest,
                             const char *host, int hostfd, int is_dir) {
    int i;
    if (strlen(guest) >= UK_PATH_CAP) return -1; /* phase25 不截断 */
    for (i = 0; i < UK_NHOSTF; i++) if (!k->hostfiles[i].used) {
        uk_hostfile *h = &k->hostfiles[i];
        memset(h, 0, sizeof(*h));
        h->used = 1; h->hostfd = hostfd; h->is_dir = is_dir;
        h->readonly = 1; h->dir_fi = -1;
        /* rootfs-boot phase37: 目录打开时绑定 memfs 条目
         * 索引+代际, getdents touch 不再按 guest 路径回查
         * (改名后路径陈旧会落空/误落同名新目录)。打开时
         * 无条目 (合成/下层) 记 -1, getdents 时回落路径
         * 查一次并闩定 (copy-up 后入 memfs 面)。 */
        if (is_dir) {
            char mpath[UK_PATH_CAP]; int32_t fi;
            /* rootfs-boot phase39: 别名 (最终/中间分量链接)
             * 打开时展开定正典路径存 dir_canon 并按正典绑
             * 条目 (phase38 边界销账); 打开时定版, 链接事后
             * 改指不挪已打开 fd 身份。根外编码形 (/../) 不
             * 展开维持 guest 形登记; 展开失败回落 guest。 */
            snprintf(h->dir_canon, sizeof(h->dir_canon), "%s", guest);
            if (strcmp(guest, "/..") && strncmp(guest, "/../", 4)) {
                char canon[UK_PATH_CAP];
                snprintf(canon, sizeof(canon), "%s", guest);
                if (uk_expand_links(k, canon, sizeof(canon), 1, 0,
                                    "/", NULL) == 0)
                    snprintf(h->dir_canon, sizeof(h->dir_canon),
                             "%s", canon);
            }
            uk_memfs_path(k, h->dir_canon, mpath, sizeof(mpath));
            fi = uk_file_find(k, mpath);
            if (fi < 0 && strcmp(h->dir_canon, guest)) {
                uk_memfs_path(k, guest, mpath, sizeof(mpath));
                fi = uk_file_find(k, mpath);
            }
            if (fi >= 0 &&
                (k->files[fi].mode & 0170000u) == 0040000u) {
                h->dir_fi = fi; h->dir_gen = k->files[fi].gen;
            }
        }
        snprintf(h->guest, sizeof(h->guest), "%s", guest);
        /* linux_kernel phase32: dirfd dentry 面快照 abs 形
         * (打开时 root_prefix 展开折叠, 编码形亦折回 abs)。
         * rootfs-boot phase40: 目录按打开时正典 dir_canon
         * 定版 abs (别名打开落真目录), 链接事后改指不挪
         * 已打开 fd 的 fchdir/dirfd 相对解析身份; guest
         * 本身保留打开时 view 形 (fstat/枚举/钩子既有面)。 */
        uk_abs_from_view(k, is_dir && h->dir_canon[0]
                              ? h->dir_canon : guest,
                         h->guest_abs, sizeof(h->guest_abs));
        snprintf(h->host, sizeof(h->host), "%s", host ? host : "");
        /* rootfs-boot phase50: 打开时采样时间戳快照。
         * 绑定目录条目优先, 其次 guest memfs 条目,
         * 再次下层 host lstat (链接不跟随); 全无则
         * 保持零 (合成面登记, 不编造)。 */
        { int32_t sfi = h->dir_fi;
          if (sfi < 0) { char mpath[UK_PATH_CAP];
              uk_memfs_path(k, guest, mpath, sizeof(mpath));
              sfi = uk_file_find(k, mpath); }
          if (sfi >= 0 && sfi < k->file_cap && k->files[sfi].used) {
              uk_file *sf = &k->files[sfi];
              h->snap_atime_s = sf->atime_s;
              h->snap_atime_ns = sf->atime_ns;
              h->snap_mtime_s = sf->mtime_s;
              h->snap_mtime_ns = sf->mtime_ns;
              h->snap_ctime_s = sf->ctime_s;
              h->snap_ctime_ns = sf->ctime_ns;
              h->snap_mode = (sf->mode & 0170000u) ? sf->mode
                  : (0100000u | (sf->mode & 07777u));
              h->snap_nlink = sf->nlink ? sf->nlink : 1;
              h->snap_size = sf->len;
              /* GLIBC P0: 身份 ino 同 memfs 路径面 */
              h->snap_ino = uk_file_ino(k, sfi);
              h->snap_uid = sf->uid; h->snap_gid = sf->gid;
              h->snap_owner_set = 1; /* rwd phase9 */
          } else if (h->host[0]) { struct stat hs;
              if (lstat(h->host, &hs) == 0) {
                  h->snap_mode = (uint32_t)hs.st_mode;
                  h->snap_nlink = uk_lower_nlink_face(k, &hs); /* phase66 */
                  h->snap_size = (uint64_t)hs.st_size;
                  /* GLIBC P0: 身份 ino 同下层路径 stat 面
                   * (硬链双名同 ino, 不同文件不同 ino) */
                  h->snap_ino = (uint64_t)hs.st_ino;
                  { uint32_t sou, sog; /* phase144: 下层目录 fd 快照
                    * 属主同 uk_lower_owner, 不再缺省回填 k->uid */
                    uk_lower_owner(k, &hs, &sou, &sog);
                    h->snap_uid = sou; h->snap_gid = sog;
                    h->snap_owner_set = 1; }
                  h->snap_atime_s = hs.st_atim.tv_sec;
                  h->snap_atime_ns = hs.st_atim.tv_nsec;
                  h->snap_mtime_s = hs.st_mtim.tv_sec;
                  h->snap_mtime_ns = hs.st_mtim.tv_nsec;
                  h->snap_ctime_s = hs.st_ctim.tv_sec;
                  h->snap_ctime_ns = hs.st_ctim.tv_nsec;
              } }
          /* rootfs-boot phase52: 合成目录打开快照同
           * 路径面 (nlink=2、三时间取打开时墙钟), 使
           * statx AT_EMPTY_PATH fd 面不回零; 存活/已删
           * 真目录快照已有值不覆盖。 */
          /* rootfs-boot phase67: 目录打开快照 nlink 同
           * 合并视图子目录计数 (旧面登记 1/下层真值/
           * 合成 2 恒不随子目录增减)。 */
          /* distro phase133: /dev/pts 目录 fd 快照 ino
           * 同枚举 106 (fstat/statx/proc-fd 单源) */
          if (is_dir && !uk_synth_covered(k, guest) &&
              uk_dev_subdir_ino134(
                  h->dir_canon[0] ? h->dir_canon : guest))
              h->snap_ino = uk_dev_subdir_ino134(
                  h->dir_canon[0] ? h->dir_canon : guest);
          if (is_dir && (h->snap_mode & 0170000u) == 0040000u)
              h->snap_nlink = uk_dir_nlink_face(k,
                  h->dir_canon[0] ? h->dir_canon : guest);
          if (is_dir && !h->snap_nlink && !h->snap_mtime_s) {
              struct timespec ts52;
              uk_now_real(k, &ts52);
              h->snap_mode = uk_dev_subdir_mode136( /* distro136 */
                  h->dir_canon[0] ? h->dir_canon : guest);
              /* rootfs-boot phase68: 合成目录快照 nlink
               * 同子目录计数 (旧面恒 2) */
              h->snap_nlink = uk_dir_nlink_face(k,
                  h->dir_canon[0] ? h->dir_canon : guest);
              h->snap_size = 4096;
              h->snap_atime_s = ts52.tv_sec;
              h->snap_atime_ns = ts52.tv_nsec;
              h->snap_mtime_s = ts52.tv_sec;
              h->snap_mtime_ns = ts52.tv_nsec;
              h->snap_ctime_s = ts52.tv_sec;
              h->snap_ctime_ns = ts52.tv_nsec;
          }
          /* rootfs-boot phase53: 合成普通文件/生成面/
           * 字符设备叶打开快照三时间取打开时墙钟 (旧面
           * 全零, statx AT_EMPTY_PATH fd 面回零); 只填
           * 时间+nlink, mode/size 留空走各面缺省不串
           * 类型。真文件快照已有值不覆盖。 */
          if (!is_dir && !h->snap_nlink && !h->snap_mtime_s) {
              struct timespec ts53;
              uk_now_real(k, &ts53);
              h->snap_nlink = 1;
              /* rootfs-boot phase53: 字符设备叶快照 mode
               * 定版 (statx fd 面缺省普通文件不串类型)。 */
              if (!strcmp(guest, "/dev/null") ||
                  !strcmp(guest, "/dev/zero") ||
                  !strcmp(guest, "/dev/full") ||
                  !strcmp(guest, "/dev/random") ||
                  !strcmp(guest, "/dev/urandom") ||
                  !strcmp(guest, "/dev/tty") ||
                  !strcmp(guest, "/dev/ptmx") ||
                  !strncmp(guest, "/dev/pts/", 9))
                  h->snap_mode = 0020666u;
              h->snap_atime_s = ts53.tv_sec;
              h->snap_atime_ns = ts53.tv_nsec;
              h->snap_mtime_s = ts53.tv_sec;
              h->snap_mtime_ns = ts53.tv_nsec;
              h->snap_ctime_s = ts53.tv_sec;
              h->snap_ctime_ns = ts53.tv_nsec;
          } }
        uk_hostf_refs[i] = 1;
        return i;
    }
    return -1;
}

static void uk_dir_add(uk_hostfile *h, const char *name, uint8_t type,
                       uint64_t ino) {
    uint32_t i;
    if (!strcmp(name, ".") || !strcmp(name, "..")) return;
    for (i = 0; i < h->nents; i++)
        if (!strcmp(h->ents[i].name, name)) return;
    h->ents = (uk_dirent_ent *)xrealloc(h->ents,
        sizeof(uk_dirent_ent) * (h->nents + 1));
    snprintf(h->ents[h->nents].name, sizeof(h->ents[h->nents].name), "%s", name);
    h->ents[h->nents].type = type;
    h->ents[h->nents].ino = ino ? ino : h->nents + 2;
    h->nents++;
}
/* guest 网络视图/DNS 文件面 (接线点 1/6: include 位置须在
 * uk_host_resolve/uk_memfs_path/uk_dir_add 之后)。 */
#include "uk_netview.inc"
/* linux_kernel phase26: /proc/{self,thread-self,<pid>,
 * task/<tid>}/ns[/<type>] 解析。idx=-1 为目录形, >=0 为叶形
 * (fc=for_children); 模拟 PID1 回 q=NULL+初始身份。视图
 * 查找同 phase13 (ns 内全局号不可达)。1 有效 0 无效。 */
static int uk_proc_ns_parse(uk_kernel *k, const char *guest,
                            uk_proc **qout, int *idx, int *fc) {
    const char *leaf = NULL;
    uk_proc *q = NULL;
    int i;
    *qout = NULL; *idx = -1; *fc = 0;
    if (!strcmp(guest, "/proc/self/ns") ||
        !strcmp(guest, "/proc/thread-self/ns")) {
        q = uk_cur_proc(k); leaf = "";
    } else if (!strncmp(guest, "/proc/self/ns/", 14)) {
        q = uk_cur_proc(k); leaf = guest + 14;
    } else if (!strncmp(guest, "/proc/thread-self/ns/", 21)) {
        q = uk_cur_proc(k); leaf = guest + 21;
    } else if (uk_proc_task_form(guest)) {
        uint32_t tv; const char *lf;
        q = uk_proc_task_parse(k, guest, &tv, &lf);
        if (!q) return 0;
        if (!strcmp(lf, "ns")) leaf = "";
        else if (!strncmp(lf, "ns/", 3)) leaf = lf + 3;
        else return 0;
    } else if (!strncmp(guest, "/proc/", 6) &&
               guest[6] >= '0' && guest[6] <= '9') {
        const char *r = guest + 6;
        while (*r >= '0' && *r <= '9') r++;
        if (!strcmp(r, "/ns")) leaf = "";
        else if (!strncmp(r, "/ns/", 4)) leaf = r + 4;
        else return 0;
        q = uk_proc_lookup_path(k, (uint32_t)atoi(guest + 6));
        if (!q && !(atoi(guest + 6) == 1 && uk_cur_proc(k) &&
                    !uk_cur_proc(k)->ns_pid))
            return 0; /* 模拟 PID1: q=NULL 初始身份 */
    } else return 0;
    if (!leaf || strchr(leaf, '/')) return 0;
    *qout = q;
    if (!*leaf) return 1;
    for (i = 0; i < 8; i++)
        if (!strcmp(leaf, uk_ns_names[i])) { *idx = i; return 1; }
    if (!strcmp(leaf, "pid_for_children")) {
        *idx = 3; *fc = 1; return 1; }
    if (!strcmp(leaf, "time_for_children")) {
        *idx = 7; *fc = 1; return 1; }
    return 0;
}
/* ark phase10 前置声明 (定义在 PSI/cgroup 面) */
static int uk_cg_find(uk_kernel *k, const char *rel);
static int uk_cg_is_child_dir(uk_kernel *k, const char *guest);
static uint16_t uk_cg_parent_subtree(uk_kernel *k, int idx); /* ark phase11/22 */
static uint16_t uk_cg_leaf_mask(uk_kernel *k, int idx); /* ark phase24 */
/* 目录条目快照: host 目录 + memfs 前缀 + 设备/proc 合成项合并。 */
static void uk_dir_snapshot(uk_kernel *k, uk_hostfile *h, const char *guest) {
    char mpath[UK_PATH_CAP], canon37[UK_PATH_CAP]; size_t gl; uint32_t i;
    uk_dir_add(h, ".", 4, 1); h->nents = 0; /* 占位后重建含 . .. */
    h->ents = (uk_dirent_ent *)xrealloc(h->ents, sizeof(uk_dirent_ent) * 2);
    snprintf(h->ents[0].name, sizeof(h->ents[0].name), "."); h->ents[0].type = 4; h->ents[0].ino = 1;
    snprintf(h->ents[1].name, sizeof(h->ents[1].name), ".."); h->ents[1].type = 4; h->ents[1].ino = 1;
    h->nents = 2;
    if (h->host[0]) {
        DIR *d = opendir(h->host);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                uint8_t ty = de->d_type ? de->d_type : 8;
                char child[768];
                char gname[256];
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
                    continue;
                /* v707: 公有目录编码名解码回 guest 原名 */
                if (uk_host_public(h->host))
                    uk_name_decode_comp(de->d_name, gname,
                                        sizeof(gname));
                else
                    snprintf(gname, sizeof(gname), "%s", de->d_name);
                snprintf(child, sizeof(child), "%s/%s",
                         strcmp(guest, "/") ? guest : "", gname);
                if (uk_persist_whiteouted(k, child)) continue;
                uk_dir_add(h, gname, ty, (uint64_t)de->d_ino);
            }
            closedir(d);
        }
    }
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    gl = strlen(mpath);
    for (i = 0; i < k->file_cap; i++) {
        const char *rest, *sl, *ep; char name[256]; size_t nl;
        if (!k->files[i].used) continue;
        ep = k->files[i].path;
        if (ep[0] == '\001') {
            /* lk28: shadow 隐藏条目在隐藏挂载不 live 的 ns
             * 按原路径枚举 (父 ns 见下层), live 的 ns 不见 */
            const char *p = ep + 1;
            uint32_t gen = 0; int j, live = 0, found = 0;
            if (strncmp(p, "ukshadow", 8)) continue;
            p += 8;
            if (!*p || *p < '0' || *p > '9') continue;
            while (*p >= '0' && *p <= '9')
                gen = gen * 10 + (uint32_t)(*p++ - '0');
            if (*p != '/') continue;
            for (j = 0; j < UK_NMOUNT; j++)
                if (k->mounts[j].used && !k->mounts[j].mnt_hidden &&
                    k->mounts[j].shadow_gen == gen) {
                    found = 1;
                    if (uk_mount_live(k, &k->mounts[j])) live = 1;
                }
            if (!found || live) continue;
            ep = p;
        }
        if (!uk_mnt_stamp_visible(k, ep, k->files[i].mnt_id,
                                  k->files[i].mnt_below_id))
            continue;
        if (strncmp(ep, mpath, gl)) continue;
        rest = ep + gl;
        if (!strcmp(mpath, "/")) rest = ep + 1;
        else if (rest[0] == '/') rest++;
        else if (rest[0]) continue;
        if (!rest[0]) continue;
        sl = strchr(rest, '/');
        nl = sl ? (size_t)(sl - rest) : strlen(rest);
        if (nl >= sizeof(name)) continue;
        memcpy(name, rest, nl); name[nl] = 0;
        { uint32_t mt = k->files[i].mode & 0170000u;
          uk_dir_add(h, name, sl ? 4 :
              mt == 0040000u ? 4 : mt == 0120000u ? 10 :
              mt == 0140000u ? 12 : mt == 0010000u ? 1 :
              mt == 0020000u ? 2 : mt == 0060000u ? 6 : 8,
              uk_file_ino(k, (int32_t)i)); } /* phase29 d_ino 同源 */
    }
    /* linux_kernel phase30: 挂载点名合成入父目录枚举。
     * 无下层占位的挂载 (fstab bind 文件/目录占位盖 below
     * 身份 live 时不可见、guest 挂载无占位) 此前父 ls
     * 不见挂载点名, 路径直达却通。live 挂载与 automount
     * pending (autofs 挂载点恒可见) 按父路径命中合成,
     * 类型按后端 (bind 宿主 stat, tmpfs/guest_base 目录),
     * 同名既有条目 uk_dir_add 去重不覆盖。 */
    { int j; uk_proc *p = uk_cur_proc(k);
      char joined[UK_PATH_CAP];
      const char *parents[2];
      parents[0] = guest; parents[1] = NULL;
      if (p && strcmp(p->root_prefix, "/") &&
          snprintf(joined, sizeof(joined), "%s%s",
                   p->root_prefix,
                   strcmp(guest, "/") ? guest : "") <
              (int)sizeof(joined))
          parents[1] = joined;
      for (j = 0; j < UK_NMOUNT; j++) {
          const uk_mount *m = &k->mounts[j];
          const char *sl, *base;
          size_t pl;
          int c, hit = 0;
          if (!m->used || m->mnt_hidden) continue;
          if (!m->automount && !uk_mount_live(k, m)) continue;
          if (m->automount && !uk_mount_visible(k, m)) continue;
          sl = strrchr(m->guest, '/');
          if (!sl || !sl[1]) continue;
          base = sl + 1;
          pl = (size_t)(sl - m->guest);
          if (!pl) pl = 1;
          for (c = 0; c < 2; c++) {
              if (!parents[c]) continue;
              if (strlen(parents[c]) == pl &&
                  !strncmp(m->guest, parents[c], pl))
                  hit = 1;
          }
          if (!hit) continue;
          { uint8_t ty = 4; struct stat st;
            if (m->host[0] && !stat(m->host, &st))
                ty = S_ISDIR(st.st_mode) ? 4 :
                     S_ISLNK(st.st_mode) ? 10 : 8;
            uk_dir_add(h, base, ty, 0); }
      } }
    /* linux_kernel phase37: getdents 双面枚举 (phase36 边界
     * 销账)。host/memfs/挂载点段已按打开面合并; 以下合成
     * 段须双面区分: 视图形被非合成 fstype 挂载盖住时合成
     * 条目不漏入挂载目录枚举 (旧面 cpuinfo/self 等照常
     * 合并); 编码形 (dirfd "." 重开 /../../proc) 解码回
     * 合成正典再走合成段 (旧面合成段全不认只剩 . ..)。
     * proc/sysfs 本身挂载不算盖 (uk_synth_covered 口径);
     * phase38 起 /dev 设备面同入盖住判定。 */
    if (uk_synth_decode(guest, canon37, sizeof(canon37)))
        /* 编码形 memfs 段已按折叠 abs 匹配 (挂载文件在
         * 当前根 abs 下不命中), 合成段按正典补齐;
         * canon37 函数级缓冲, 合成段只读不保存指针。 */
        guest = canon37;
    else if (uk_synth_covered(k, guest)) return;
    if (!strcmp(guest, "/dev")) {
        uk_dir_add(h, "null", 2, 100); uk_dir_add(h, "zero", 2, 101);
        uk_dir_add(h, "full", 2, 102); uk_dir_add(h, "tty", 2, 103);
        uk_dir_add(h, "ptmx", 2, 104); uk_dir_add(h, "console", 2, 105);
        uk_dir_add(h, "pts", 4, 106);
        uk_dir_add(h, "fd", 10, 112); /* guest phase39 */
        uk_dir_add(h, "stdin", 10, 107); uk_dir_add(h, "stdout", 10, 108);
        uk_dir_add(h, "stderr", 10, 109);
        uk_dir_add(h, "random", 2, 110); uk_dir_add(h, "urandom", 2, 111);
        /* distro phase134: 分类设备入 /dev 枚举 (d_ino
         * 同节点单源; absent display/GPU 不列) */
        uk_dir_add(h, "binder", 2, 120);
        uk_dir_add(h, "hwbinder", 2, 121);
        uk_dir_add(h, "vndbinder", 2, 122);
        uk_dir_add(h, "ashmem", 2, 125);
        uk_dir_add(h, "sw_sync", 2, 126);
        uk_dir_add(h, "uk_periph", 2, 128);
        uk_dir_add(h, "dma_heap", 4, 136);
        uk_dir_add(h, "input", 4, 137);
        uk_dir_add(h, "shm", 4, 139); /* distro136 */
        uk_dir_add(h, "mqueue", 4, 140); /* distro136 */
        /* distro phase135: display/GPU 声明 present 时入
         * /dev 枚举 (d_ino 同节点单源 114+idx; absent
         * 不列维持), dri 子目录 ino138。 */
        if (k->disp_present)
            uk_dir_add(h, "uk_display", 2, 129);
        if (k->gpu.caps.present) {
            uk_dir_add(h, "uk_gpu", 2, 131);
            uk_dir_add(h, "fb0", 2, 133);
            uk_dir_add(h, "kgsl-3d0", 2, 134);
            uk_dir_add(h, "mali0", 2, 135);
            uk_dir_add(h, "dri", 4, 138);
        }
    }
    if (!strcmp(guest, "/dev/dri") && /* distro135 */
        k->gpu.caps.present) {
        uk_dir_add(h, "card0", 2, 132);
        uk_dir_add(h, "renderD128", 2, 130);
    }
    if (!strcmp(guest, "/dev/dma_heap")) { /* distro134 */
        uk_dir_add(h, "system", 2, 123);
        uk_dir_add(h, "system-uncached", 2, 124);
    }
    if (!strcmp(guest, "/dev/input")) /* distro134 */
        uk_dir_add(h, "event0", 2, 127);
    if (!strcmp(guest, "/dev/pts")) {
        /* distro phase131: devpts 枚举 ptmx + 各 slave
         * 数字条目 (宿主实测; 旧面无条目, console 不入列) */
        int j;
        uk_dir_add(h, "ptmx", 2, 104); /* distro phase132: 同 /dev/ptmx ino */
        for (j = 0; j < UK_NTTY; j++)
            if (k->ttys[j].used && !k->ttys[j].console &&
                k->ttys[j].pts_no >= 0) {
                char nm[16];
                snprintf(nm, sizeof(nm), "%d", k->ttys[j].pts_no);
                uk_dir_add(h, nm, 2,
                           0x1000u + (uint32_t)k->ttys[j].pts_no);
            }
    }
    if (!strcmp(guest, "/dev/mqueue")) /* distro phase143 */
        uk_mq_dir_snapshot143(k, h);
    if (!strcmp(guest, "/proc")) {
        int j;
        uk_dir_add(h, "self", 10, 200);
        uk_dir_add(h, "version", 8, 201); uk_dir_add(h, "cmdline", 8, 202);
        uk_dir_add(h, "cpuinfo", 8, 203); uk_dir_add(h, "meminfo", 8, 204);
        uk_dir_add(h, "mounts", 8, 205); uk_dir_add(h, "uptime", 8, 206);
        /* Linux内核 phase3: loadavg/stat/sys 内核面条目 */
        uk_dir_add(h, "loadavg", 8, 207); uk_dir_add(h, "stat", 8, 208);
        uk_dir_add(h, "modules", 8, 210); /* phase23 */
        uk_dir_add(h, "sys", 4, 209);
        uk_dir_add(h, "pressure", 4, 227); /* ark phase7 */
        uk_dir_add(h, "schedstat", 8, 232); /* INIT33 */
        /* phase13: pidns 内枚举只见 ns 内进程且名为 ns_pid
         * (此前全局号枚举 + ns 外父进程可见); ns 外维持
         * 全局号 + 模拟 PID1。 */
        { uk_proc *viewer = uk_cur_proc(k);
          if (!viewer || !viewer->ns_pid)
              uk_dir_add(h, "1", 4, 301); /* 模拟 PID1 init */
          for (j = 0; j < UK_NPROC; j++)
              if (k->procs[j].used && k->procs[j].state != 3) {
                  char nm[16]; uint32_t vid;
                  if (viewer && viewer->ns_pid) {
                      if (!k->procs[j].ns_pid) continue;
                      vid = k->procs[j].ns_pid;
                  } else vid = k->procs[j].pid;
                  snprintf(nm, sizeof(nm), "%u", vid);
                  uk_dir_add(h, nm, 4, 300 + vid);
              } }
    }
    if (!strcmp(guest, "/sys")) {
        uk_dir_add(h, "devices", 4, 219); /* phase37 枚举补齐 */
        uk_dir_add(h, "power", 4, 220); /* ark phase6 */
        uk_dir_add(h, "fs", 4, 3556); /* ark44 */
        uk_dir_add(h, "kernel", 4, 3565); /* ark45 */
    }
    /* ark45: /sys/kernel 面 (真内核 sysfs 子树此前
     * 全缺席 stat ENOENT): RO 标量 + rcu/profiling
     * 开关 + debug/tracing/config/security 空挂载点
     * 目录 (无内容不虚构)。 */
    if (!strcmp(guest, "/sys/kernel")) {
        uk_dir_add(h, "uevent_seqnum", 8, 3566); /* ark45 */
        uk_dir_add(h, "cpu_byteorder", 8, 3567); /* ark45 */
        uk_dir_add(h, "oops_count", 8, 3568); /* ark45 */
        uk_dir_add(h, "warn_count", 8, 3569); /* ark45 */
        uk_dir_add(h, "softlockup_count", 8, 3570); /* ark45 */
        uk_dir_add(h, "hardlockup_count", 8, 3571); /* ark45 */
        uk_dir_add(h, "rcu_stall_count", 8, 3572); /* ark45 */
        uk_dir_add(h, "rcu_expedited", 8, 3573); /* ark45 */
        uk_dir_add(h, "rcu_normal", 8, 3574); /* ark45 */
        uk_dir_add(h, "profiling", 8, 3575); /* ark45 */
        uk_dir_add(h, "debug", 4, 3576); /* ark45 */
        uk_dir_add(h, "tracing", 4, 3577); /* ark45 */
        uk_dir_add(h, "config", 4, 3578); /* ark45 */
        uk_dir_add(h, "security", 4, 3579); /* ark45 */
        uk_dir_add(h, "mm", 4, 3580); /* ark46 */
    }
    /* ark46: /sys/kernel/mm 子树枚举 (THP/KSM/
     * hugepages 此前全缺席)。 */
    if (!strcmp(guest, "/sys/kernel/mm")) { /* ark46 */
        uk_dir_add(h, "transparent_hugepage", 4, 3581);
        uk_dir_add(h, "ksm", 4, 3582); /* ark46 */
        uk_dir_add(h, "hugepages", 4, 3583); /* ark46 */
    }
    if (!strcmp(guest, "/sys/kernel/mm/transparent_hugepage")) {
        uk_dir_add(h, "enabled", 8, 3584); /* ark46 */
        uk_dir_add(h, "defrag", 8, 3585); /* ark46 */
        uk_dir_add(h, "shmem_enabled", 8, 3586); /* ark46 */
        uk_dir_add(h, "khugepaged", 4, 3601); /* ark47 */
    }
    /* ark47: khugepaged 子目录枚举 (此前缺席)。 */
    if (!strcmp(guest,
            "/sys/kernel/mm/transparent_hugepage/khugepaged")) {
        uk_dir_add(h, "defrag", 8, 3602); /* ark47 */
        uk_dir_add(h, "pages_to_scan", 8, 3603); /* ark47 */
        uk_dir_add(h, "scan_sleep_millisecs", 8, 3604);
        uk_dir_add(h, "alloc_sleep_millisecs", 8, 3605);
        uk_dir_add(h, "max_ptes_none", 8, 3606); /* ark47 */
        uk_dir_add(h, "max_ptes_swap", 8, 3607); /* ark47 */
        uk_dir_add(h, "max_ptes_shared", 8, 3608); /* ark47 */
    }
    if (!strcmp(guest, "/sys/kernel/mm/ksm")) { /* ark46 */
        uk_dir_add(h, "run", 8, 3587); /* ark46 */
        uk_dir_add(h, "pages_to_scan", 8, 3588); /* ark46 */
        uk_dir_add(h, "sleep_millisecs", 8, 3589); /* ark46 */
        uk_dir_add(h, "pages_shared", 8, 3590); /* ark46 */
        uk_dir_add(h, "pages_sharing", 8, 3591); /* ark46 */
        uk_dir_add(h, "pages_unshared", 8, 3592); /* ark46 */
        uk_dir_add(h, "pages_volatile", 8, 3593); /* ark46 */
        uk_dir_add(h, "full_scans", 8, 3594); /* ark46 */
    }
    if (!strcmp(guest, "/sys/kernel/mm/hugepages")) { /* ark46 */
        uk_dir_add(h, "hugepages-2048kB", 4, 3595); /* ark46 */
        uk_dir_add(h, "hugepages-32768kB", 4, 3609); /* ark48 */
        uk_dir_add(h, "hugepages-1048576kB", 4, 3610); /* ark48 */
    }
    if (!strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-2048kB")) {
        uk_dir_add(h, "nr_hugepages", 8, 3596); /* ark46 */
        uk_dir_add(h, "free_hugepages", 8, 3597); /* ark46 */
        uk_dir_add(h, "resv_hugepages", 8, 3598); /* ark46 */
        uk_dir_add(h, "surplus_hugepages", 8, 3599); /* ark46 */
        uk_dir_add(h, "nr_overcommit_hugepages", 8, 3600);
    }
    /* ark48: hugepages 其余尺寸枚举 (32MB/1GB 此前缺席) */
    if (!strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-32768kB")) {
        uk_dir_add(h, "nr_hugepages", 8, 3611); /* ark48 */
        uk_dir_add(h, "free_hugepages", 8, 3612); /* ark48 */
        uk_dir_add(h, "resv_hugepages", 8, 3613); /* ark48 */
        uk_dir_add(h, "surplus_hugepages", 8, 3614); /* ark48 */
        uk_dir_add(h, "nr_overcommit_hugepages", 8, 3615);
    }
    if (!strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-1048576kB")) {
        uk_dir_add(h, "nr_hugepages", 8, 3616); /* ark48 */
        uk_dir_add(h, "free_hugepages", 8, 3617); /* ark48 */
        uk_dir_add(h, "resv_hugepages", 8, 3618); /* ark48 */
        uk_dir_add(h, "surplus_hugepages", 8, 3619); /* ark48 */
        uk_dir_add(h, "nr_overcommit_hugepages", 8, 3620);
    }
    if (!strcmp(guest, "/sys/power")) { /* ark phase6 */
        uk_dir_add(h, "wake_lock", 8, 221);
        uk_dir_add(h, "wake_unlock", 8, 222);
        uk_dir_add(h, "wakeup_count", 8, 223);
        uk_dir_add(h, "autosleep", 8, 224);
        uk_dir_add(h, "state", 8, 225);
        uk_dir_add(h, "mem_sleep", 8, 226);
    }
    if (!strcmp(guest, "/proc/pressure")) { /* ark phase7 */
        uk_dir_add(h, "cpu", 8, 228);
        uk_dir_add(h, "memory", 8, 229);
        uk_dir_add(h, "io", 8, 230);
        uk_dir_add(h, "irq", 8, 3554); /* ark43 */
    }
    if (!strcmp(guest, "/sys/fs")) { /* ark phase8 */
        uk_dir_add(h, "cgroup", 4, 231);
        uk_dir_add(h, "incrementalfs", 4, 3557); /* ark44 */
    }
    /* ark44: Incremental FS sysfs 面 (ACK incfs
     * sysfs clean-room): features 五只读标志 +
     * instances 空目录 (无挂载登记不虚构实例)。 */
    if (!strcmp(guest, "/sys/fs/incrementalfs")) {
        uk_dir_add(h, "features", 4, 3558); /* ark44 */
        uk_dir_add(h, "instances", 4, 3559); /* ark44 */
    }
    if (!strcmp(guest, "/sys/fs/incrementalfs/features")) {
        uk_dir_add(h, "corefs", 8, 3560); /* ark44 */
        uk_dir_add(h, "zstd", 8, 3561); /* ark44 */
        uk_dir_add(h, "v2", 8, 3562); /* ark44 */
        uk_dir_add(h, "bugfix_throttling", 8, 3563); /* ark44 */
        uk_dir_add(h, "bugfix_inode_eviction", 8, 3564); /* ark44 */
    }
    if (!strcmp(guest, "/sys/fs/cgroup")) { /* ark phase8/9 */
        uk_dir_add(h, "cpu.pressure", 8, 232);
        uk_dir_add(h, "memory.pressure", 8, 233);
        uk_dir_add(h, "io.pressure", 8, 234);
        uk_dir_add(h, "irq.pressure", 8, 3555); /* ark43 */
        uk_dir_add(h, "cgroup.controllers", 8, 235);
        uk_dir_add(h, "cgroup.subtree_control", 8, 236);
        uk_dir_add(h, "cgroup.procs", 8, 237);
        uk_dir_add(h, "cgroup.threads", 8, 238);
        uk_dir_add(h, "cgroup.stat", 8, 239);
        uk_dir_add(h, "cgroup.max.descendants", 8, 270);
        uk_dir_add(h, "cgroup.max.depth", 8, 271);
        uk_dir_add(h, "cgroup.kill", 8, 288); /* ark phase11 */
        uk_dir_add(h, "cgroup.pressure", 8, 391); /* ark27 */
        uk_dir_add(h, "cgroup.stat.local", 8, 392);
        uk_dir_add(h, "cpu.stat", 8, 393);
        uk_dir_add(h, "cpu.stat.local", 8, 394); /* ark28 */
        uk_dir_add(h, "cgroup.type", 8, 388); /* ark phase26 */
        uk_dir_add(h, "cgroup.events", 8, 389);
        uk_dir_add(h, "cgroup.freeze", 8, 390);
        uk_dir_add(h, "memory.reclaim", 8, 340); /* ark phase13 */
        uk_dir_add(h, "io.cost.qos", 8, 341); /* ark phase13 */
        uk_dir_add(h, "io.cost.model", 8, 342); /* ark phase13 */
        uk_dir_add(h, "misc.capacity", 8, 375); /* ark phase20 */
        uk_dir_add(h, "dmem.capacity", 8, 387); /* ark phase22 */
        uk_dir_add(h, "cpuset.cpus.isolated", 8, 399); /* ark35 */
        /* ark phase10: 直接子 cgroup 目录条目 */
        { int ci;
          for (ci = 0; ci < UK_NCG_CHILD; ci++)
              if (k->cg_child[ci].used &&
                  !strchr(k->cg_child[ci].rel, '/'))
                  uk_dir_add(h, k->cg_child[ci].rel, 4,
                             272 + (uint64_t)ci); }
    }
    /* ark phase10: 子 cgroup 目录枚举 (接口叶 + 直接子级) */
    if (!strncmp(guest, "/sys/fs/cgroup/", 15) &&
        uk_cg_find(k, guest + 15) >= 0) {
        static const char *const leaves[] = {
            "cgroup.controllers", "cgroup.subtree_control",
            "cgroup.procs", "cgroup.threads", "cgroup.stat",
            "cgroup.max.descendants", "cgroup.max.depth",
            "cgroup.type", "cgroup.events", "cgroup.freeze",
            "cgroup.kill", "cgroup.pressure", /* ark27 */
            "cgroup.stat.local",
            "cpu.stat", "cpu.stat.local", /* ark28 */
            "cpu.pressure", "memory.pressure",
            "io.pressure", "irq.pressure", /* ark43 */
            "memory.reclaim", /* ark phase13 */
            NULL };
        int li, ci;
        size_t rl = strlen(guest + 15);
        { int cidx0 = uk_cg_find(k, guest + 15);
          for (li = 0; leaves[li]; li++) {
              /* ark phase27: pressure=0 隐藏三 PSI 叶枚举 */
              if (cidx0 >= 0 && k->cg_child[cidx0].psi_off &&
                  (!strcmp(leaves[li], "cpu.pressure") ||
                   !strcmp(leaves[li], "memory.pressure") ||
                   !strcmp(leaves[li], "io.pressure") ||
                   !strcmp(leaves[li], "irq.pressure"))) /* ark43 */
                  continue;
              uk_dir_add(h, leaves[li], 8, 300 + (uint64_t)li);
          } }
        /* ark phase11: 控制器叶只在父启用后枚举 (同生成面) */
        { int cidx = uk_cg_find(k, guest + 15);
          uint16_t pm = cidx >= 0 /* ark phase24 */
              ? uk_cg_leaf_mask(k, cidx) : 0;
          if (pm & 1u) {
              uk_dir_add(h, "cpu.weight", 8, 320);
              uk_dir_add(h, "cpu.max", 8, 321);
              uk_dir_add(h, "cpu.weight.nice", 8, 331);
              uk_dir_add(h, "cpu.max.burst", 8, 332);
              uk_dir_add(h, "cpu.idle", 8, 333);
              uk_dir_add(h, "cpu.uclamp.min", 8, 343);
              uk_dir_add(h, "cpu.uclamp.max", 8, 344);
          }
          if (pm & 2u) {
              uk_dir_add(h, "io.weight", 8, 322);
              uk_dir_add(h, "io.max", 8, 323);
              uk_dir_add(h, "io.stat", 8, 324);
              uk_dir_add(h, "io.latency", 8, 359); /* ark phase18 */
              uk_dir_add(h, "io.prio", 8, 360);
          }
          if (pm & 8u) { /* ark phase14 cpuset */
              uk_dir_add(h, "cpuset.cpus", 8, 346);
              uk_dir_add(h, "cpuset.cpus.effective", 8, 347);
              uk_dir_add(h, "cpuset.mems", 8, 348);
              uk_dir_add(h, "cpuset.mems.effective", 8, 349);
              uk_dir_add(h, "cpuset.cpus.partition", 8, 350);
              uk_dir_add(h, "cpuset.sched_load_balance", 8, 351);
              uk_dir_add(h, "cpuset.memory_migrate", 8, 352);
              uk_dir_add(h, "cpuset.cpus.exclusive", 8, 353);
              uk_dir_add(h, "cpuset.mems.exclusive", 8, 354);
              uk_dir_add(h, "cpuset.cpus.exclusive.effective", 8, 3550); /* ark35 */
          }
          if (pm & 32u) { /* ark phase19 hugetlb */
              uk_dir_add(h, "hugetlb.2MB.current", 8, 363);
              uk_dir_add(h, "hugetlb.2MB.max", 8, 364);
              uk_dir_add(h, "hugetlb.2MB.events", 8, 365);
              uk_dir_add(h, "hugetlb.2MB.events.local", 8, 366);
              uk_dir_add(h, "hugetlb.2MB.rsvd.current", 8, 367);
              uk_dir_add(h, "hugetlb.2MB.rsvd.max", 8, 368);
              uk_dir_add(h, "hugetlb.1GB.current", 8, 369);
              uk_dir_add(h, "hugetlb.1GB.max", 8, 370);
              uk_dir_add(h, "hugetlb.1GB.events", 8, 371);
              uk_dir_add(h, "hugetlb.1GB.events.local", 8, 372);
              uk_dir_add(h, "hugetlb.1GB.rsvd.current", 8, 373);
              uk_dir_add(h, "hugetlb.1GB.rsvd.max", 8, 374);
              uk_dir_add(h, "hugetlb.2MB.numa_stat", 8, 3551); /* ark38 */
              uk_dir_add(h, "hugetlb.1GB.numa_stat", 8, 3552); /* ark38 */
          }
          if (pm & 128u) { /* ark phase21 rdma */
              uk_dir_add(h, "rdma.current", 8, 381);
              uk_dir_add(h, "rdma.max", 8, 382);
          }
          if (pm & 256u) { /* ark phase22 dmem */
              uk_dir_add(h, "dmem.current", 8, 383);
              uk_dir_add(h, "dmem.min", 8, 384);
              uk_dir_add(h, "dmem.low", 8, 385);
              uk_dir_add(h, "dmem.max", 8, 386);
          }
          if (pm & 64u) { /* ark phase20 misc */
              uk_dir_add(h, "misc.current", 8, 376);
              uk_dir_add(h, "misc.peak", 8, 377);
              uk_dir_add(h, "misc.max", 8, 378);
              uk_dir_add(h, "misc.events", 8, 379);
              uk_dir_add(h, "misc.events.local", 8, 380);
          }
          if (pm & 16u) { /* ark phase14 pids */
              uk_dir_add(h, "pids.current", 8, 355);
              uk_dir_add(h, "pids.peak", 8, 356);
              uk_dir_add(h, "pids.max", 8, 357);
              uk_dir_add(h, "pids.events", 8, 358);
              uk_dir_add(h, "pids.events.local", 8, 3553); /* ark39 */
          }
          if (pm & 4u) {
              uk_dir_add(h, "memory.current", 8, 325);
              uk_dir_add(h, "memory.min", 8, 326);
              uk_dir_add(h, "memory.low", 8, 327);
              uk_dir_add(h, "memory.high", 8, 328);
              uk_dir_add(h, "memory.max", 8, 329);
              uk_dir_add(h, "memory.events", 8, 330);
              uk_dir_add(h, "memory.peak", 8, 334);
              uk_dir_add(h, "memory.stat", 8, 335);
              uk_dir_add(h, "memory.swap.current", 8, 336);
              uk_dir_add(h, "memory.swap.peak", 8, 337);
              uk_dir_add(h, "memory.swap.max", 8, 338);
              uk_dir_add(h, "memory.swap.events", 8, 339);
              uk_dir_add(h, "memory.oom.group", 8, 345);
              uk_dir_add(h, "memory.events.local", 8, 361);
              uk_dir_add(h, "memory.numa_stat", 8, 362); /* ark phase18 */
              uk_dir_add(h, "memory.zswap.current", 8, 395); /* ark33 */
              uk_dir_add(h, "memory.zswap.max", 8, 396);
              uk_dir_add(h, "memory.zswap.writeback", 8, 397);
              uk_dir_add(h, "memory.swap.high", 8, 398); /* ark34 */
          } }
        for (ci = 0; ci < UK_NCG_CHILD; ci++) {
            const char *rest;
            if (!k->cg_child[ci].used ||
                strncmp(k->cg_child[ci].rel, guest + 15, rl) ||
                k->cg_child[ci].rel[rl] != '/') continue;
            rest = k->cg_child[ci].rel + rl + 1;
            if (!strchr(rest, '/'))
                uk_dir_add(h, rest, 4, 272 + (uint64_t)ci);
        }
    }
    if (!strcmp(guest, "/proc/sys")) {
        uk_dir_add(h, "kernel", 4, 240);
        /* Linux内核 phase4: sys/vm, sys/fs 子树 */
        uk_dir_add(h, "vm", 4, 250); uk_dir_add(h, "fs", 4, 260);
    }
    if (!strcmp(guest, "/proc/sys/kernel")) {
        uk_dir_add(h, "ostype", 8, 241); uk_dir_add(h, "osrelease", 8, 242);
        uk_dir_add(h, "version", 8, 243); uk_dir_add(h, "hostname", 8, 244);
        uk_dir_add(h, "domainname", 8, 245); uk_dir_add(h, "pid_max", 8, 246);
        /* Linux内核 phase5: guest 表真上限项 */
        uk_dir_add(h, "threads-max", 8, 247);
        uk_dir_add(h, "cap_last_cap", 8, 248);
        uk_dir_add(h, "ngroups_max", 8, 249);
        uk_dir_add(h, "random", 4, 265); /* phase6 boot_id */
    }
    if (!strcmp(guest, "/proc/sys/kernel/random"))
        uk_dir_add(h, "boot_id", 8, 266);
    if (!strcmp(guest, "/proc/sys/vm")) {
        uk_dir_add(h, "swappiness", 8, 251);
        uk_dir_add(h, "overcommit_memory", 8, 252);
        uk_dir_add(h, "overcommit_ratio", 8, 253);
        uk_dir_add(h, "max_map_count", 8, 254);
    }
    if (!strcmp(guest, "/proc/sys/fs")) {
        uk_dir_add(h, "nr_open", 8, 261);
        uk_dir_add(h, "file-nr", 8, 262);
        uk_dir_add(h, "inode-nr", 8, 263);
        uk_dir_add(h, "file-max", 8, 264); /* phase5 */
        uk_dir_add(h, "lease-break-time", 8, 267); /* guest phase55 */
    }
    if (!strcmp(guest, "/")) {
        uk_dir_add(h, "proc", 4, 400); uk_dir_add(h, "sys", 4, 401);
        uk_dir_add(h, "dev", 4, 402); uk_dir_add(h, "tmp", 4, 403);
    }
    { /* /proc/self/fd 与 /proc/<pid>/fd: 数值 fd 条目 (closefrom/ttyname)
       * phase17: fdinfo 目录同枚举 (普通文件形 type8, fd 为链接10) */
      const char *rest = NULL; uk_proc *q = NULL; int is_fdi = 0;
      if (!strcmp(guest, "/proc/self/fd") ||
          !strcmp(guest, "/dev/fd") || /* guest phase39 */
          !strcmp(guest, "/proc/thread-self/fd")) q = uk_cur_proc(k);
      else if (!strcmp(guest, "/proc/self/fdinfo") ||
               !strcmp(guest, "/proc/thread-self/fdinfo")) {
          q = uk_cur_proc(k); is_fdi = 1;
      }
      else if (uk_proc_task_form(guest)) { /* phase15 task/<tid>/fd */
          uint32_t tv; const char *lf;
          q = uk_proc_task_parse(k, guest, &tv, &lf);
          if (q && !strcmp(lf, "fdinfo")) is_fdi = 1;
          else if (q && strcmp(lf, "fd")) q = NULL;
      }
      else if (!strncmp(guest, "/proc/", 6) &&
               (rest = strstr(guest + 6, "/fdinfo")) && !rest[7]) {
          q = uk_proc_lookup_path(k, (uint32_t)atoi(guest + 6));
          is_fdi = 1;
      }
      else if (!strncmp(guest, "/proc/", 6) &&
               (rest = strstr(guest + 6, "/fd")) && !rest[3])
          q = uk_proc_lookup_path(k, (uint32_t)atoi(guest + 6)); /* phase13 视图 */
      if (q) {
          int j;
          uk_fd *tab = q->pid == k->cur_pid ? k->fds : q->fds;
          for (j = 0; j < UK_NFD; j++) if (tab[j].used) {
              char nm[16];
              snprintf(nm, sizeof(nm), "%d", j);
              uk_dir_add(h, nm, is_fdi ? 8 : 10,
                         (is_fdi ? 650 : 500) + (uint64_t)j);
          }
      } }
    { /* rootfs-boot phase14: /proc/{self,thread-self,<id>} 合成
       * 条目 + /task 线程枚举 (此前 task 面未建, <id> 目录
       * 只有 fd 数值项)。<id> 按观察者视图查找, ns 内全局号
       * 无条目; task 名 ns 内 ns_tid、ns 外全局 tid。 */
      uk_proc *viewer = uk_cur_proc(k), *q = NULL;
      const char *rest = NULL; int is_task = 0, is_pid = 0;
      if (!strcmp(guest, "/proc/self") ||
          !strcmp(guest, "/proc/thread-self")) {
          q = viewer; is_pid = 1;
      } else if (!strcmp(guest, "/proc/self/task") ||
                 !strcmp(guest, "/proc/thread-self/task")) {
          q = viewer; is_task = 1;
      } else if (!strncmp(guest, "/proc/", 6) &&
                 guest[6] >= '0' && guest[6] <= '9') {
          const char *r = guest + 6;
          while (*r >= '0' && *r <= '9') r++;
          if (!*r) { is_pid = 1; rest = r; }
          else if (!strcmp(r, "/task")) { is_task = 1; rest = r; }
          if (rest)
              q = uk_proc_lookup_path(k,
                      (uint32_t)atoi(guest + 6));
      }
      if (!is_pid && !is_task && uk_proc_task_form(guest)) {
          /* phase15: task/<tid> 目录条目同进程面, 无嵌套 task */
          uint32_t tv; const char *lf;
          if (uk_proc_task_parse(k, guest, &tv, &lf) && !lf[0])
              is_pid = 2;
      }
      if (is_pid && (q || is_pid == 2 ||
                     (viewer && !viewer->ns_pid &&
                      !strncmp(guest, "/proc/1", 7) &&
                      !guest[7]))) {
          static const char *const files[] = {
              "status", "stat", "cmdline", "comm", "maps",
              "environ", /* DIRECT-EXEC-INIT17 */
              "auxv", /* DIRECT-EXEC-INIT18 */
              "limits", /* DIRECT-EXEC-INIT20 */
              "statm", /* DIRECT-EXEC-INIT21 */
              "mountinfo", /* DIRECT-EXEC-INIT22 */
              "cgroup", /* DIRECT-EXEC-INIT23 */
              "personality", /* DIRECT-EXEC-INIT24 */
              "oom_score_adj", "oom_score", /* DIRECT-EXEC-INIT25 */
              "loginuid", "sessionid", /* DIRECT-EXEC-INIT26 */
              "io", "wchan", /* DIRECT-EXEC-INIT27 */
              "syscall", /* DIRECT-EXEC-INIT28 */
              "smaps", "uid_map", "gid_map", "setgroups",
              "smaps_rollup", /* DIRECT-EXEC-INIT29 */
              "mountstats", /* DIRECT-EXEC-INIT30 */
              "sched", /* DIRECT-EXEC-INIT31 */
              "schedstat" /* DIRECT-EXEC-INIT32 */ };
          static const char *const links[] = {
              "exe", "cwd", "root" };
          size_t fi2;
          for (fi2 = 0; fi2 < sizeof(files) / sizeof(files[0]); fi2++)
              uk_dir_add(h, files[fi2], 8, 600 + (uint64_t)fi2);
          for (fi2 = 0; fi2 < sizeof(links) / sizeof(links[0]); fi2++)
              uk_dir_add(h, links[fi2], 10, 620 + (uint64_t)fi2);
          uk_dir_add(h, "fd", 4, 630);
          uk_dir_add(h, "fdinfo", 4, 632); /* phase17 */
          uk_dir_add(h, "ns", 4, 633); /* linux_kernel phase26 */
          if (is_pid == 1) uk_dir_add(h, "task", 4, 631);
      }
      if (is_task && q) {
          int j; char nm[16]; uint32_t main_id;
          main_id = viewer && viewer->ns_pid ? q->ns_pid : q->pid;
          if (main_id) {
              snprintf(nm, sizeof(nm), "%u", main_id);
              uk_dir_add(h, nm, 4, 640 + main_id);
          }
          for (j = 0; j < UK_NGTHR; j++) {
              uint32_t vid;
              if (!k->gthr[j].used || !k->gthr[j].alive ||
                  k->gthr[j].pid != q->pid ||
                  k->gthr[j].tid == q->pid)
                  continue;
              vid = viewer && viewer->ns_pid
                        ? k->gthr[j].ns_tid : k->gthr[j].tid;
              if (!vid) continue;
              snprintf(nm, sizeof(nm), "%u", vid);
              uk_dir_add(h, nm, 4, 640 + vid);
          }
      } }
    { /* linux_kernel phase26: ns 目录十叶 (链接形 type10) */
      uk_proc *nq; int nidx, nfc;
      if (uk_proc_ns_parse(k, guest, &nq, &nidx, &nfc) && nidx < 0) {
          static const char *const leaves[10] = {
              "cgroup", "ipc", "mnt", "net", "pid",
              "pid_for_children", "time", "time_for_children",
              "user", "uts" };
          size_t li;
          for (li = 0; li < 10; li++)
              uk_dir_add(h, leaves[li], 10, 700 + (uint64_t)li);
      } }
    uk_netview_dir_add(k, h, guest); /* 接线点 2/6: net/sys/etc 条目 */
    uk_secore_dir_add(k, h, guest); /* SELinux 本体目录条目 */
    uk_sys_module_dir_add(k, h, guest); /* phase24 /sys/module */
}
/* rootfs-boot phase67: 目录 st_nlink 单源。Linux 语义
 * nlink=2+直接子目录数 (每子目录 .. 回指); 旧面恒 2
 * (phase51/52 钳制) 或照抄下层宿主值 (overlay 可报
 * 1), mkdir/rmdir 子目录父目录不增减 (phase66 登记)。
 * 以 uk_dir_snapshot 合并视图 (下层+上层+whiteout+
 * 挂载点名) 数 type=4 条目, 与 getdents 同源不分叉;
 * 链接指向目录先展开正典。合成 fs (/proc /sys /dev)
 * phase68 起同枚举计数 (旧面恒 2 登记销账)。只放行。 */
static uint32_t uk_dir_nlink_face(uk_kernel *k, const char *guest) {
    char canon[UK_PATH_CAP];
    uk_hostfile h;
    uint32_t i, cnt = 2;
    if (!guest || !guest[0]) return 2;
    snprintf(canon, sizeof(canon), "%s", guest);
    if (strcmp(canon, "/..") && strncmp(canon, "/../", 4))
        (void)uk_expand_links(k, canon, sizeof(canon), 1, 0,
                              "/", NULL);
    /* rootfs-boot phase68: 合成 fs 目录同合并视图计数,
     * uk_dir_snapshot 合成段子目录 type=4 与 getdents
     * 同源 (旧面 /proc /sys /dev 恒 2)。被非合成挂载
     * 盖住时 snapshot 合成段不入, 只数挂载视图。 */
    memset(&h, 0, sizeof(h));
    h.dir_fi = -1;
    if (uk_host_resolve(k, canon, h.host, sizeof(h.host), 1) != 0)
        h.host[0] = 0;
    uk_dir_snapshot(k, &h, canon);
    for (i = 0; i < h.nents; i++)
        if (h.ents[i].type == 4 &&
            strcmp(h.ents[i].name, ".") &&
            strcmp(h.ents[i].name, ".."))
            cnt++;
    free(h.ents);
    return cnt;
}

/* /proc/{self,thread-self,<pid>}/{exe,cwd,root} 链接目标 (guest
 * 视角)。0 成功, -1 非此面/进程不存在。旧面只有 readlink 的
 * exe 特判 (且恒回当前进程 exe, /proc/<pid>/exe 错位), stat/
 * lstat/open/access 恒 ENOENT (真机 ls /proc/self/exe 实证),
 * cwd/root 全缺。 */
static int uk_proc_link_target(uk_kernel *k, const char *guest,
                               char *out, size_t cap) {
    const char *rest, *leaf;
    uk_proc *q;
    uint32_t pid;
    if (uk_proc_task_form(guest)) { /* phase15 task/<tid> 链接 */
        uint32_t tv;
        q = uk_proc_task_parse(k, guest, &tv, &leaf);
        if (!q) return -1;
    } else if (!strncmp(guest, "/proc/self/", 11)) {
        q = uk_cur_proc(k); leaf = guest + 11;
    } else if (!strncmp(guest, "/proc/thread-self/", 18)) {
        q = uk_cur_proc(k); leaf = guest + 18;
    } else if (!strncmp(guest, "/proc/", 6) &&
               guest[6] >= '0' && guest[6] <= '9') {
        char *end;
        long v = strtol(guest + 6, &end, 10);
        if (v <= 0 || *end != '/') return -1;
        pid = (uint32_t)v; leaf = end + 1;
        if (pid == 1 && !uk_cur_proc(k)->ns_pid &&
            !uk_proc_find(k, 1)) { /* phase13 ns 内 PID1 为真进程 */
            if (!strcmp(leaf, "exe"))
                { snprintf(out, cap, "/sbin/init"); return 0; }
            if (!strcmp(leaf, "cwd") || !strcmp(leaf, "root"))
                { snprintf(out, cap, "/"); return 0; }
            if (!strncmp(leaf, "ns/", 3)) { /* phase26 初始身份 */
                uk_proc *nq; int nidx, nfc;
                if (uk_proc_ns_parse(k, guest, &nq, &nidx, &nfc) &&
                    nidx >= 0) {
                    snprintf(out, cap, "%s:[%u]", uk_ns_names[nidx],
                             uk_ns_ino_of(NULL, nidx, nfc));
                    return 0;
                }
            }
            return -1;
        }
        q = uk_proc_lookup_path(k, pid); /* phase13 视图 */
        if (!q) return -1;
    } else return -1;
    rest = leaf;
    if (!strncmp(rest, "ns/", 3)) { /* linux_kernel phase26 */
        uk_proc *nq; int nidx, nfc;
        if (uk_proc_ns_parse(k, guest, &nq, &nidx, &nfc) &&
            nidx >= 0) {
            snprintf(out, cap, "%s:[%u]", uk_ns_names[nidx],
                     uk_ns_ino_of(q, nidx, nfc));
            return 0;
        }
        return -1;
    }
    if (strchr(rest, '/')) return -1;
    if (!strcmp(leaf, "exe")) {
        uk_sanitize_guest_path(k, q->exe[0] ? q->exe : "/bin/uksh",
                               out, cap);
        if (q->exe_deleted) { /* phase15 */
            size_t gl15 = strlen(out);
            snprintf(out + gl15, cap - gl15, " (deleted)");
        }
        return 0;
    }
    if (!strcmp(leaf, "cwd")) {
        char cwd_buf[UK_PATH_CAP];
        const char *c;
        /* phase41: 已删 cwd 标 (deleted), 改名跟随当前路径 */
        if (q->pid == k->cur_pid) {
            if (uk_cwd_deleted(k)) {
                snprintf(out, cap, "%s (deleted)", k->cwd);
                return 0;
            }
            uk_cwd_view(k, cwd_buf, sizeof(cwd_buf)); c = cwd_buf;
        } else if (q->cwd_deleted ||
                   uk_dir_entry_deleted(k, q->cwd_fi, q->cwd_gen)) {
            snprintf(out, cap, "%s (deleted)", q->cwd);
            return 0;
        } else c = q->cwd;
        /* phase15: 根外 cwd 真内核标 (unreachable), abs 形回 */
        if (uk_cwd_outside(c)) {
            char joined[1024], abs_c[UK_PATH_CAP];
            if (!strcmp(q->root_prefix, "/"))
                snprintf(joined, sizeof(joined), "%s", c);
            else
                snprintf(joined, sizeof(joined), "%s%s",
                         q->root_prefix, c);
            if (uk_path_normalize("/", joined, abs_c, sizeof(abs_c)))
                snprintf(abs_c, sizeof(abs_c), "%s", joined);
            snprintf(out, cap, "%s (unreachable)", abs_c);
            return 0;
        }
        uk_sanitize_guest_path(k, c[0] ? c : "/", out, cap);
        return 0;
    }
    if (!strcmp(leaf, "root")) {
        uk_sanitize_guest_path(k,
            q->root_prefix[0] ? q->root_prefix : "/", out, cap);
        return 0;
    }
    return -1;
}
/* exec 时登记 cmdline: argv 逐个 NUL 分隔, argv0 去宿主前缀。 */
static void uk_proc_set_cmdline(uk_kernel *k, uk_proc *p,
                                char *const argv[]) {
    size_t o = 0;
    int i;
    p->cmdline_len = 0; p->cmdline[0] = 0;
    if (!argv) return;
    for (i = 0; argv[i]; i++) {
        char tmp[UK_PATH_CAP];
        const char *s = argv[i];
        size_t l;
        if (i == 0) {
            uk_sanitize_guest_path(k, s, tmp, sizeof(tmp));
            s = tmp;
        }
        l = strlen(s) + 1;
        /* DIRECT-EXEC-INIT9: 超界做字节前缀截断 (同 Linux
         * arg_start..arg_end 字节流前缀), 不整参丢弃后
         * 还让后续小参冒充完整参表。 */
        if (o + l > sizeof(p->cmdline)) {
            size_t room = sizeof(p->cmdline) - o;
            memcpy(p->cmdline + o, s, room);
            o += room;
            break;
        }
        memcpy(p->cmdline + o, s, l);
        o += l;
    }
    p->cmdline_len = (uint32_t)o;
}
/* DIRECT-EXEC-INIT17: exec 登记 environ 快照, 超界字节
 * 前缀截断同 cmdline INIT9 口径。 */
static void uk_proc_set_environ(uk_proc *p, char *const envp[]) {
    size_t o = 0;
    int i;
    p->environ_len = 0; p->environ[0] = 0;
    if (!envp) return;
    for (i = 0; envp[i]; i++) {
        size_t l = strlen(envp[i]) + 1;
        if (o + l > sizeof(p->environ)) {
            size_t room = sizeof(p->environ) - o;
            memcpy(p->environ + o, envp[i], room);
            o += room;
            break;
        }
        memcpy(p->environ + o, envp[i], l);
        o += l;
    }
    p->environ_len = (uint32_t)o;
}
/* Linux内核 phase3: guest 负载真值 (进程表同源, 不借宿主 load)。
 * running=state1 进程数, total=非 zombie 进程数, lastpid=最大 pid。
 * loadavg 三窗暂同为瞬时 running 值 (无 EMA 历史, 登记)。 */
static void uk_guest_load(uk_kernel *k, unsigned *running,
                          unsigned *total, unsigned *lastpid) {
    unsigned r = 0, t = 0, lp = 1; int j;
    for (j = 0; j < UK_NPROC; j++) {
        if (!k->procs[j].used || k->procs[j].state == 3) continue;
        t++;
        if (k->procs[j].state == 1) r++;
        if (k->procs[j].pid > lp) lp = k->procs[j].pid;
    }
    if (!t) { t = 1; r = 1; }
    *running = r; *total = t; *lastpid = lp;
}
static const char *uk_extra_hostname(uk_kernel *k); /* uk_sys_extra.inc */
static const char *uk_extra_domainname(uk_kernel *k);
static int uk_extra_personality(uk_kernel *k, uint32_t pid); /* INIT24 */
static int uk_extra_oom_score_adj(uk_kernel *k, uint32_t pid); /* INIT25 */
static int uk_extra_set_oom_score_adj(uk_kernel *k, uint32_t pid,
                                      int v); /* INIT25 */
static uint32_t uk_extra_loginuid(uk_kernel *k, uint32_t pid);
static uint32_t uk_extra_sessionid(uk_kernel *k, uint32_t pid);
static int uk_extra_set_loginuid(uk_kernel *k, uint32_t pid,
                                 uint32_t v); /* INIT26 */
static int uk_extra_io_gen(uk_kernel *k, uint32_t pid,
                           char *out, size_t cap); /* INIT27 */
static int uk_extra_sc_gen(uk_kernel *k, uint32_t pid,
                           char *out, size_t cap); /* INIT28 */
static int uk_extra_sched_gen(uk_kernel *k, uint32_t pid,
                              const char *comm, uint32_t tid_view,
                              int nthreads, int sim,
                              char *out, size_t cap); /* INIT31 */
static int uk_extra_schedstat_gen(char *out, size_t cap); /* INIT32 */
static int uk_extra_schedstat_global_gen(char *out, size_t cap); /* INIT33 */
static void uk_extra_set_hostname(uk_kernel *k, const char *name,
                                  int is_domain); /* uk_sys_extra.inc */

/* Linux内核 phase4: calc_load EMA (真内核 kernel/sched/loadavg.c
 * 口径): FSHIFT=11, 每 5s (LOAD_FREQ) 采样 active=running 数,
 * avenrun = avenrun*exp + active*(FIXED_1-exp) >> FSHIFT,
 * exp_1/5/15 = 1884/2014/2037。无 tick 线程, 读 loadavg/sysinfo
 * 时按单调钟流逝懒采样补窗 (上限 720 窗=1h, 超出直接收敛)。
 * 首读定基线 (avenrun=0 自 0 爬升, 与真内核开机同形; 基线时刻
 * 为首读而非会话始, 登记近似)。active 不含 D 状态 (无此模型)。 */
static void uk_load_sample(uk_kernel *k, uint32_t out[3]) {
    static const uint32_t expv[3] = { 1884, 2014, 2037 };
    struct timespec ts; int64_t now_ns, elapsed; unsigned r, t, lp;
    int i; long windows;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    now_ns = (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
    if (!k->load_last_ns) { k->load_last_ns = now_ns; goto done; }
    elapsed = now_ns - k->load_last_ns;
    windows = (long)(elapsed / 5000000000ll);
    if (windows <= 0) goto done;
    if (windows > 720) windows = 720;
    uk_guest_load(k, &r, &t, &lp);
    while (windows-- > 0)
        for (i = 0; i < 3; i++)
            k->avenrun[i] = (uint32_t)(((uint64_t)k->avenrun[i] * expv[i] +
                (uint64_t)r * (2048u - expv[i]) * 2048u) >> 11);
    k->load_last_ns += (int64_t)(elapsed / 5000000000ll) * 5000000000ll;
done:
    out[0] = k->avenrun[0]; out[1] = k->avenrun[1]; out[2] = k->avenrun[2];
}

/* Linux内核 phase4: sysctl 状态默认值 (真内核默认: swappiness=60,
 * overcommit_memory=0, overcommit_ratio=50)。写面真落此状态并
 * 校验范围; max_map_count/nr_open/file-nr/inode-nr 为 guest 表
 * 真上限/真计数只读面, 不编造宿主数值。 */
static void uk_sysctl_defaults(uk_kernel *k) {
    if (k->sysctl_init) return;
    k->sysctl_init = 1;
    k->sysctl_swappiness = 60;
    k->sysctl_overcommit_mem = 0;
    k->sysctl_overcommit_ratio = 50;
    /* phase6: 默认即 guest 表真上限; boot_id per-boot 生成
     * (宿主熵源, 会话内稳定/跨会话不同, 不确定性伪造)。 */
    k->sysctl_threads_max = UK_NPROC;
    k->sysctl_file_max = UK_NFD;
    k->sysctl_pid_max = 4194304; /* phase7 */
    k->sysctl_lease_break_time = 45; /* guest phase55 */
    { uint8_t b[16]; FILE *uf = fopen("/dev/urandom", "rb");
      size_t got = uf ? fread(b, 1, 16, uf) : 0;
      if (uf) fclose(uf);
      if (got != 16) { /* 熵源不可用: 时钟+pid 混合兜底登记 */
          uint64_t x = (uint64_t)time(NULL) * 6364136223846793005ull
                     ^ (uint64_t)getpid() << 32 ^ (uintptr_t)k;
          int i; for (i = 0; i < 16; i++) { x ^= x << 13; x ^= x >> 7;
              b[i] = (uint8_t)x; } }
      b[6] = (uint8_t)((b[6] & 0x0f) | 0x40);
      b[8] = (uint8_t)((b[8] & 0x3f) | 0x80);
      snprintf(k->sysctl_boot_id, sizeof(k->sysctl_boot_id),
          "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
          "%02x%02x%02x%02x%02x%02x",
          b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],
          b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]); }
}
static int uk_sysctl_writable(const char *guest) {
    return !strcmp(guest, "/proc/sys/vm/swappiness") ||
           !strcmp(guest, "/proc/sys/vm/overcommit_memory") ||
           !strcmp(guest, "/proc/sys/vm/overcommit_ratio") ||
           !strcmp(guest, "/proc/sys/kernel/hostname") ||
           !strcmp(guest, "/proc/sys/kernel/domainname") ||
           !strcmp(guest, "/proc/sys/kernel/threads-max") ||
           !strcmp(guest, "/proc/sys/kernel/pid_max") ||
           !strcmp(guest, "/proc/sys/fs/file-max") ||
           !strcmp(guest, "/proc/sys/fs/lease-break-time");
}
/* linux_kernel phase10: /proc/self/{uid_map,gid_map,setgroups}
 * 写面。真内核口径: map 只写一次, 形 "inside outside count";
 * 非特权 gid_map 前须先写 setgroups=deny; setgroups deny
 * 后不可回 allow。未进 userns 写 map EPERM。SELinux 只放行。 */
static int uk_idmap_writable(const char *guest) {
    return !strcmp(guest, "/proc/self/uid_map") ||
           !strcmp(guest, "/proc/self/gid_map") ||
           !strcmp(guest, "/proc/self/setgroups");
}
static int32_t uk_idmap_write(uk_kernel *k, const char *guest,
                              const uint8_t *buf, uint32_t n) {
    uk_proc *p = uk_cur_proc(k);
    char tmp[80]; size_t l = n < sizeof(tmp) - 1 ? n : sizeof(tmp) - 1;
    if (!p) return -UK_EPERM;
    memcpy(tmp, buf, l); tmp[l] = 0;
    while (l && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' ||
                 tmp[l - 1] == ' ' || tmp[l - 1] == '\t'))
        tmp[--l] = 0;
    if (!strcmp(guest, "/proc/self/setgroups")) {
        if (!strcmp(tmp, "deny")) { p->setgroups_deny = 1; return (int32_t)n; }
        if (!strcmp(tmp, "allow")) {
            if (p->setgroups_deny) return -UK_EPERM;
            return (int32_t)n;
        }
        return -UK_EINVAL;
    }
    if (!p->in_userns) return -UK_EPERM;
    { int is_uid = !strcmp(guest, "/proc/self/uid_map");
      char *slot = is_uid ? p->uid_map : p->gid_map;
      unsigned in, out, cnt; char extra;
      if (slot[0]) return -UK_EPERM;      /* 只写一次 */
      if (!is_uid && p->outer_gid != 0 && !p->setgroups_deny)
          return -UK_EPERM;                /* 须先 deny */
      if (sscanf(tmp, "%u %u %u %c", &in, &out, &cnt, &extra) != 3 ||
          cnt == 0)
          return -UK_EINVAL;
      snprintf(slot, 64, "%u %u %u\n", in, out, cnt);
      return (int32_t)n; }
}
/* DIRECT-EXEC-INIT25: /proc/{self,thread-self,<pid>}/
 * oom_score_adj 写面。真内核口径: -1000..1000 越界 EINVAL
 * 状态不变; 降低 (更不易杀) 须 CAP_SYS_RESOURCE, 升高
 * 本人可写; 写他进程须同 euid 或 CAP_SYS_RESOURCE; 模拟
 * PID1 保护面 EPERM。SELinux process:setattr 只放行。 */
static int uk_oom_adj_writable(const char *guest) {
    const char *r;
    if (!strcmp(guest, "/proc/self/oom_score_adj") ||
        !strcmp(guest, "/proc/thread-self/oom_score_adj"))
        return 1;
    if (strncmp(guest, "/proc/", 6)) return 0;
    r = guest + 6;
    if (*r < '0' || *r > '9') return 0;
    while (*r >= '0' && *r <= '9') r++;
    return !strcmp(r, "/oom_score_adj");
}
static int32_t uk_oom_adj_write(uk_kernel *k, const char *guest,
                                const uint8_t *buf, uint32_t n) {
    uk_proc *p = uk_cur_proc(k), *q = NULL;
    char tmp[80], *end; size_t l = n < sizeof(tmp) - 1
        ? n : sizeof(tmp) - 1;
    long v; int old;
    if (!p) return -UK_EPERM;
    if (!strcmp(guest, "/proc/self/oom_score_adj") ||
        !strcmp(guest, "/proc/thread-self/oom_score_adj"))
        q = p;
    else {
        uint32_t pid = (uint32_t)atoi(guest + 6);
        q = uk_proc_lookup_path(k, pid);
        if (!q) return -UK_EPERM; /* 模拟 PID1/不存在 */
    }
    memcpy(tmp, buf, l); tmp[l] = 0;
    while (l && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' ||
                 tmp[l - 1] == ' ' || tmp[l - 1] == '\t'))
        tmp[--l] = 0;
    v = strtol(tmp, &end, 10);
    if (end == tmp || *end || v < -1000 || v > 1000)
        return -UK_EINVAL;
    old = uk_extra_oom_score_adj(k, q->pid);
    if (!uk_has_cap(p, 24) && /* CAP_SYS_RESOURCE */
        (q->euid != p->euid || v < old))
        return -UK_EPERM;
    uk_secore_proc_hook(k, q, "setattr", "oom_score_adj");
    if (uk_extra_set_oom_score_adj(k, q->pid, (int)v) < 0)
        return -UK_ENOSPC;
    return (int32_t)n;
}
/* DIRECT-EXEC-INIT26: /proc/{self,thread-self,<pid>}/
 * loginuid 写面。真内核口径: 只收有效 uid, -1/未设置值/
 * 垃圾 EINVAL 状态不变; 未设置时本人可设 (首次分配
 * sessionid), 已设置改值或写他进程须 CAP_AUDIT_CONTROL;
 * 模拟 PID1 保护面 EPERM; sessionid 只读无写面 (生成
 * 文件 EROFS)。SELinux process:setattr 只放行。 */
static int uk_loginuid_writable(const char *guest) {
    const char *r;
    if (!strcmp(guest, "/proc/self/loginuid") ||
        !strcmp(guest, "/proc/thread-self/loginuid"))
        return 1;
    if (strncmp(guest, "/proc/", 6)) return 0;
    r = guest + 6;
    if (*r < '0' || *r > '9') return 0;
    while (*r >= '0' && *r <= '9') r++;
    return !strcmp(r, "/loginuid");
}
static int32_t uk_loginuid_write(uk_kernel *k, const char *guest,
                                 const uint8_t *buf, uint32_t n) {
    uk_proc *p = uk_cur_proc(k), *q = NULL;
    char tmp[80], *end; size_t l = n < sizeof(tmp) - 1
        ? n : sizeof(tmp) - 1;
    unsigned long v;
    if (!p) return -UK_EPERM;
    if (!strcmp(guest, "/proc/self/loginuid") ||
        !strcmp(guest, "/proc/thread-self/loginuid"))
        q = p;
    else {
        uint32_t pid = (uint32_t)atoi(guest + 6);
        q = uk_proc_lookup_path(k, pid);
        if (!q) return -UK_EPERM; /* 模拟 PID1/不存在 */
    }
    memcpy(tmp, buf, l); tmp[l] = 0;
    while (l && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' ||
                 tmp[l - 1] == ' ' || tmp[l - 1] == '\t'))
        tmp[--l] = 0;
    if (!l || tmp[0] == '-' || tmp[0] == '+')
        return -UK_EINVAL;
    v = strtoul(tmp, &end, 10);
    if (end == tmp || *end || v >= 0xfffffffful)
        return -UK_EINVAL;
    if (!uk_has_cap(p, 30) && /* CAP_AUDIT_CONTROL */
        (q != p ||
         uk_extra_loginuid(k, q->pid) != 0xffffffffu))
        return -UK_EPERM;
    uk_secore_proc_hook(k, q, "setattr", "loginuid");
    if (uk_extra_set_loginuid(k, q->pid, (uint32_t)v) < 0)
        return -UK_ENOSPC;
    return (int32_t)n;
}
/* sysctl 写面: 非 root (无 CAP_SYS_ADMIN) EPERM (DAC 面, SELinux
 * 只放行不变); 数值解析失败/越界 EINVAL 且状态不变; hostname
 * 去尾换行后与 sethostname 同存储 (uname 同源)。返回字节数或
 * 负 errno。 */
static int32_t uk_sysctl_write(uk_kernel *k, const char *guest,
                               const uint8_t *buf, uint32_t n) {
    uk_proc *p = uk_cur_proc(k);
    char tmp[80]; size_t l = n < sizeof(tmp) - 1 ? n : sizeof(tmp) - 1;
    if (p && !uk_has_cap(p, 21))
        return -UK_EPERM; /* guest phase25 CAP_SYS_ADMIN */
    memcpy(tmp, buf, l); tmp[l] = 0;
    while (l && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' ||
                 tmp[l - 1] == ' ' || tmp[l - 1] == '\t'))
        tmp[--l] = 0;
    if (!strcmp(guest, "/proc/sys/kernel/hostname") ||
        !strcmp(guest, "/proc/sys/kernel/domainname")) {
        if (!l || l > 64 || strchr(tmp, '/')) return -UK_EINVAL;
        uk_extra_set_hostname(k, tmp,
            !strcmp(guest, "/proc/sys/kernel/domainname"));
        return (int32_t)n;
    }
    { char *end; long v = strtol(tmp, &end, 10);
      int32_t *slot; long lo, hi;
      uk_sysctl_defaults(k);
      if (!strcmp(guest, "/proc/sys/vm/swappiness"))
          { slot = &k->sysctl_swappiness; lo = 0; hi = 200; }
      else if (!strcmp(guest, "/proc/sys/vm/overcommit_memory"))
          { slot = &k->sysctl_overcommit_mem; lo = 0; hi = 2; }
      else if (!strcmp(guest, "/proc/sys/vm/overcommit_ratio"))
          { slot = &k->sysctl_overcommit_ratio; lo = 0; hi = 100000; }
      else if (!strcmp(guest, "/proc/sys/kernel/threads-max"))
          { slot = &k->sysctl_threads_max; lo = 1; hi = UK_NPROC; }
      else if (!strcmp(guest, "/proc/sys/fs/file-max"))
          { slot = &k->sysctl_file_max; lo = 1; hi = UK_NFD; }
      else if (!strcmp(guest, "/proc/sys/kernel/pid_max"))
          { slot = &k->sysctl_pid_max; lo = 1; hi = 4194304; }
      else if (!strcmp(guest, "/proc/sys/fs/lease-break-time"))
          { slot = &k->sysctl_lease_break_time; lo = 0; hi = 86400; }
      else return -UK_EROFS;
      if (end == tmp || *end || v < lo || v > hi) return -UK_EINVAL;
      *slot = (int32_t)v;
      return (int32_t)n; }
}

/* android-real-kernel phase6: /sys/power wakelock 面 (ACK
 * sysfs-power ABI clean-room, research/android-real-kernel/
 * sysfs-power-ack-android16-6.12.txt)。wake_lock 写
 * "name[ timeout_ns]" 建+激活 (超时单调时钟懒过期),
 * wake_unlock 写名释放 (未知 EINVAL), 两读面分别为活跃/
 * 不活跃名空格表; wakeup_count 读计数, 写须与计数相符且
 * 无活跃锁否则 EBUSY, 相符武装 (新激活计数+1 并解武装);
 * state 读 "freeze mem", 写有活跃锁 EBUSY, 无锁为模型
 * 即时恢复 (计数+1, 不冒充真挂起/宿主电源动作);
 * autosleep off/freeze/mem 校验存读; mem_sleep 只读
 * [s2idle]。写面须 CAP_SYS_ADMIN (DAC, SELinux 只放行)。 */
static int64_t uk_power_now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
}
static void uk_wakelock_expire(uk_kernel *k) {
    int64_t now = uk_power_now_ns(); int i;
    for (i = 0; i < 16; i++)
        if (k->wakelocks[i].used && k->wakelocks[i].active &&
            k->wakelocks[i].deadline_ns &&
            now >= k->wakelocks[i].deadline_ns) {
            k->wakelocks[i].active = 0;
            k->wakelocks[i].deadline_ns = 0;
        }
}
static int uk_power_any_active(uk_kernel *k) {
    int i; uk_wakelock_expire(k);
    for (i = 0; i < 16; i++)
        if (k->wakelocks[i].used && k->wakelocks[i].active) return 1;
    return 0;
}
static int uk_power_writable(const char *guest) {
    return !strcmp(guest, "/sys/power/wake_lock") ||
           !strcmp(guest, "/sys/power/wake_unlock") ||
           !strcmp(guest, "/sys/power/wakeup_count") ||
           !strcmp(guest, "/sys/power/autosleep") ||
           !strcmp(guest, "/sys/power/state");
}
static int32_t uk_power_write(uk_kernel *k, const char *guest,
                              const uint8_t *buf, uint32_t n) {
    uk_proc *p = uk_cur_proc(k);
    char tmp[160]; size_t l = n < sizeof(tmp) - 1 ? n : sizeof(tmp) - 1;
    if (p && !uk_has_cap(p, 21)) return -UK_EPERM;
    memcpy(tmp, buf, l); tmp[l] = 0;
    while (l && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' ||
                 tmp[l - 1] == ' ' || tmp[l - 1] == '\t'))
        tmp[--l] = 0;
    if (!strcmp(guest, "/sys/power/wake_lock") ||
        !strcmp(guest, "/sys/power/wake_unlock")) {
        int lock = !strcmp(guest, "/sys/power/wake_lock");
        char name[64]; long long timeout = -1; int i, slot = -1;
        char *sp = strchr(tmp, ' ');
        size_t nl = sp ? (size_t)(sp - tmp) : l;
        if (!nl || nl >= sizeof(name)) return -UK_EINVAL;
        memcpy(name, tmp, nl); name[nl] = 0;
        if (strchr(name, '/') || strchr(name, '\t'))
            return -UK_EINVAL;
        if (sp) {
            char *end;
            if (!lock) return -UK_EINVAL;
            timeout = strtoll(sp + 1, &end, 10);
            if (end == sp + 1 || *end || timeout < 0)
                return -UK_EINVAL;
        }
        uk_wakelock_expire(k);
        for (i = 0; i < 16; i++) {
            if (k->wakelocks[i].used &&
                !strcmp(k->wakelocks[i].name, name)) { slot = i; break; }
            if (!k->wakelocks[i].used && slot < 0) slot = i;
        }
        if (!lock) {
            if (slot < 0 || !k->wakelocks[slot].used ||
                strcmp(k->wakelocks[slot].name, name))
                return -UK_EINVAL; /* 未知锁不建 */
            k->wakelocks[slot].active = 0;
            k->wakelocks[slot].deadline_ns = 0;
            return (int32_t)n;
        }
        if (slot < 0) return -UK_ENOSPC;
        if (!k->wakelocks[slot].used) {
            k->wakelocks[slot].used = 1;
            snprintf(k->wakelocks[slot].name, 64, "%s", name);
        }
        if (!k->wakelocks[slot].active) {
            k->wakelocks[slot].active = 1;
            k->wakeup_count++;      /* 新激活 = 唤醒事件 */
            k->wakeup_armed = 0;
        }
        k->wakelocks[slot].deadline_ns = timeout > 0
            ? uk_power_now_ns() + timeout : 0;
        return (int32_t)n;
    }
    if (!strcmp(guest, "/sys/power/wakeup_count")) {
        char *end; unsigned long long v = strtoull(tmp, &end, 10);
        if (end == tmp || *end) return -UK_EINVAL;
        if (uk_power_any_active(k) || v != k->wakeup_count)
            return -UK_EBUSY;
        k->wakeup_armed = 1;
        return (int32_t)n;
    }
    if (!strcmp(guest, "/sys/power/state")) {
        if (strcmp(tmp, "freeze") && strcmp(tmp, "mem"))
            return -UK_EINVAL;
        if (uk_power_any_active(k)) return -UK_EBUSY;
        k->wakeup_count++;          /* 模型即时恢复唤醒事件 */
        k->wakeup_armed = 0;
        return (int32_t)n;
    }
    if (!strcmp(guest, "/sys/power/autosleep")) {
        if (strcmp(tmp, "off") && strcmp(tmp, "freeze") &&
            strcmp(tmp, "mem"))
            return -UK_EINVAL;
        snprintf(k->autosleep, sizeof(k->autosleep), "%s", tmp);
        return (int32_t)n;
    }
    return -UK_EROFS;
}
static int uk_power_gen(uk_kernel *k, const char *guest,
                        char *out, size_t cap) {
    int i, n = 0;
    if (!strcmp(guest, "/sys/power/wake_lock") ||
        !strcmp(guest, "/sys/power/wake_unlock")) {
        int want_active = !strcmp(guest, "/sys/power/wake_lock");
        uk_wakelock_expire(k);
        for (i = 0; i < 16 && n >= 0 && (size_t)n < cap; i++)
            if (k->wakelocks[i].used &&
                !!k->wakelocks[i].active == want_active)
                n += snprintf(out + n, cap - (size_t)n, "%s%s",
                              n ? " " : "", k->wakelocks[i].name);
        if (n >= 0 && (size_t)n < cap)
            n += snprintf(out + n, cap - (size_t)n, "\n");
        return n;
    }
    if (!strcmp(guest, "/sys/power/wakeup_count"))
        return snprintf(out, cap, "%llu\n",
                        (unsigned long long)k->wakeup_count);
    if (!strcmp(guest, "/sys/power/autosleep"))
        return snprintf(out, cap, "%s\n",
                        k->autosleep[0] ? k->autosleep : "off");
    if (!strcmp(guest, "/sys/power/state"))
        return snprintf(out, cap, "freeze mem\n");
    if (!strcmp(guest, "/sys/power/mem_sleep"))
        return snprintf(out, cap, "[s2idle]\n");
    return -1;
}


/* android-real-kernel phase7: PSI /proc/pressure/{cpu,memory,io}
 * (ACK psi.rst clean-room, research/android-real-kernel/
 * psi-ack-android16-6.12.rst)。some/full avg10/60/300 total 形,
 * cpu full 恒零 (5.13 后兼容口径)。guest 停滞计量源未接线,
 * avg/total 如实零不编造宿主压力; 触发写
 * "<some|full> <threshold_us> <window_us>" per-fd 注册 (同 fd
 * 二写 EBUSY, 窗口 500ms..10s, 阈值不超窗口, 无
 * CAP_SYS_RESOURCE 窗口须 2s 倍数), 关 fd 注销。poll 无
 * 压力不报 POLLPRI (uk_sock.inc HOSTFILE 面)。lmkd 开/写/
 * poll 流程可走通, 真触发待停滞计量接线。SELinux 只放行。 */
/* ark phase10: 子 cgroup 路径表查找 (rel 相对
 * /sys/fs/cgroup, 可嵌套)。PSI 子面存在性与 cgroup
 * 核心面共用单源。 */
static int uk_cg_find(uk_kernel *k, const char *rel) {
    int i;
    for (i = 0; i < UK_NCG_CHILD; i++)
        if (k->cg_child[i].used && !strcmp(k->cg_child[i].rel, rel))
            return i;
    return -1;
}
static int uk_psi_res(const char *guest) {
    if (!strcmp(guest, "/proc/pressure/cpu")) return 0;
    if (!strcmp(guest, "/proc/pressure/memory")) return 1;
    if (!strcmp(guest, "/proc/pressure/io")) return 2;
    /* ark43: irq PSI (CONFIG_IRQ_TIME_ACCOUNTING 面,
     * cgroup-v2.rst irq.pressure + psi.rst 同形; guest
     * irq 停滞计量源未接线, avg/total 如实零)。 */
    if (!strcmp(guest, "/proc/pressure/irq")) return 3;
    /* ark phase8: cgroup2 根 *.pressure 同形 (psi.rst
     * Cgroup2 interface; guest 恒根 0::/ 同 /proc/<pid>/
     * cgroup 面, 子 cgroup 未建模不冒充)。生成/触发写/
     * stat 0644 全经本判据同源, 盖住挂载时 gen 让行。 */
    if (!strcmp(guest, "/sys/fs/cgroup/cpu.pressure")) return 0;
    if (!strcmp(guest, "/sys/fs/cgroup/memory.pressure")) return 1;
    if (!strcmp(guest, "/sys/fs/cgroup/io.pressure")) return 2;
    if (!strcmp(guest, "/sys/fs/cgroup/irq.pressure")) return 3; /* ark43 */
    /* ark phase10: 子 cgroup *.pressure 同形 (路径形判据,
     * 存在性由 uk_psi_gen 查子表, 不存在子不生成)。 */
    if (!strncmp(guest, "/sys/fs/cgroup/", 15)) {
        const char *leaf = strrchr(guest, '/') + 1;
        if (leaf > guest + 15) {
            if (!strcmp(leaf, "cpu.pressure")) return 0;
            if (!strcmp(leaf, "memory.pressure")) return 1;
            if (!strcmp(leaf, "io.pressure")) return 2;
            if (!strcmp(leaf, "irq.pressure")) return 3; /* ark43 */
        }
    }
    return -1;
}
static int uk_psi_writable(const char *guest) {
    return uk_psi_res(guest) >= 0;
}
static int uk_psi_gen(uk_kernel *k, const char *guest,
                      char *out, size_t cap) {
    if (uk_psi_res(guest) < 0) return -1;
    /* ark phase10: 子面须子 cgroup 真存在才生成。 */
    if (!strncmp(guest, "/sys/fs/cgroup/", 15)) {
        const char *leaf = strrchr(guest, '/');
        if (leaf > guest + 15) {
            char rel[128];
            if ((size_t)(leaf - (guest + 15)) >= sizeof(rel))
                return -1;
            snprintf(rel, sizeof(rel), "%.*s",
                     (int)(leaf - (guest + 15)), guest + 15);
            { int ci = uk_cg_find(k, rel);
              if (ci < 0 || k->cg_child[ci].psi_off)
                  return -1; /* ark phase27 pressure=0 */ }
        }
    }
    return snprintf(out, cap,
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n");
}
/* ark44: incfs features 只读标志生成面 (每标志读
 * "supported", 同 ACK DECLARE_FEATURE_FLAG 形;
 * 未知标志/实例不生成 ENOENT 不冒充挂载)。 */
static int uk_incfs_gen(const char *guest, char *out,
                        size_t cap) {
    static const char *const flags[] = {
        "corefs", "zstd", "v2", "bugfix_throttling",
        "bugfix_inode_eviction", NULL };
    const char *leaf;
    int i;
    if (strncmp(guest, "/sys/fs/incrementalfs/features/",
                31))
        return -1;
    leaf = guest + 31;
    for (i = 0; flags[i]; i++)
        if (!strcmp(leaf, flags[i]))
            return snprintf(out, cap, "supported\n");
    return -1;
}
/* ark45: /sys/kernel 生成/写面。uevent 发射/oops/
 * lockup 计量源未建模, 计数如实零不编造;
 * cpu_byteorder 小端同 guest; rcu_expedited/
 * rcu_normal 0/1 开关、profiling 0..2 存值读回,
 * 坏值 EINVAL 不变; 未知叶不生成 ENOENT。 */
static int uk_kernel_writable(const char *guest) {
    return !strcmp(guest, "/sys/kernel/rcu_expedited") ||
           !strcmp(guest, "/sys/kernel/rcu_normal") ||
           !strcmp(guest, "/sys/kernel/profiling") || /* ark45 */
           /* ark46: mm 子树可写面同源 */
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/enabled") ||
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/defrag") ||
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/shmem_enabled") ||
           !strcmp(guest, "/sys/kernel/mm/ksm/run") ||
           !strcmp(guest, "/sys/kernel/mm/ksm/pages_to_scan") ||
           !strcmp(guest, "/sys/kernel/mm/ksm/sleep_millisecs") ||
           !strcmp(guest, "/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages") ||
           !strcmp(guest, "/sys/kernel/mm/hugepages/hugepages-2048kB/nr_overcommit_hugepages") ||
           /* ark48: 其余尺寸可写面同源 */
           !strcmp(guest, "/sys/kernel/mm/hugepages/hugepages-32768kB/nr_hugepages") ||
           !strcmp(guest, "/sys/kernel/mm/hugepages/hugepages-32768kB/nr_overcommit_hugepages") ||
           !strcmp(guest, "/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages") ||
           !strcmp(guest, "/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_overcommit_hugepages") ||
           /* ark47: khugepaged 可写面同源 */
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/khugepaged/defrag") ||
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/khugepaged/pages_to_scan") ||
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/khugepaged/scan_sleep_millisecs") ||
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/khugepaged/alloc_sleep_millisecs") ||
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_none") ||
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_swap") ||
           !strcmp(guest, "/sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_shared");
}
static int uk_kernel_gen(uk_kernel *k, const char *guest,
                         char *out, size_t cap) {
    static const char *const zero[] = {
        "uevent_seqnum", "oops_count", "warn_count",
        "softlockup_count", "hardlockup_count",
        "rcu_stall_count", NULL }; /* ark45 */
    const char *leaf;
    int i;
    if (strncmp(guest, "/sys/kernel/", 12)) return -1;
    leaf = guest + 12;
    for (i = 0; zero[i]; i++)
        if (!strcmp(leaf, zero[i]))
            return snprintf(out, cap, "0\n"); /* ark45 */
    if (!strcmp(leaf, "cpu_byteorder"))
        return snprintf(out, cap, "little\n"); /* ark45 */
    if (!strcmp(leaf, "rcu_expedited"))
        return snprintf(out, cap, "%u\n",
                        k->rcu_expedited); /* ark45 */
    if (!strcmp(leaf, "rcu_normal"))
        return snprintf(out, cap, "%u\n",
                        k->rcu_normal); /* ark45 */
    if (!strcmp(leaf, "profiling"))
        return snprintf(out, cap, "%u\n",
                        k->profiling); /* ark45 */
    /* ark46: mm 子树生成面。THP 无真大页分配、KSM
     * 无真合并、hugepages 无真预留, 只存选择/计数
     * 如实登记不冒充; KSM 计数恒零。 */
    if (!strcmp(leaf, "mm/transparent_hugepage/enabled"))
        return snprintf(out, cap, "%s\n", /* ark46 */
            k->thp_enabled == 1 ? "always [madvise] never" :
            k->thp_enabled == 2 ? "[always] madvise never" :
                                  "always madvise [never]");
    if (!strcmp(leaf, "mm/transparent_hugepage/defrag"))
        return snprintf(out, cap, "%s\n", /* ark46 */
            k->thp_defrag == 1 ? "[always] defer defer+madvise madvise never" :
            k->thp_defrag == 2 ? "always [defer] defer+madvise madvise never" :
            k->thp_defrag == 3 ? "always defer [defer+madvise] madvise never" :
            k->thp_defrag == 4 ? "always defer defer+madvise [madvise] never" :
                                 "always defer defer+madvise madvise [never]");
    if (!strcmp(leaf, "mm/transparent_hugepage/shmem_enabled"))
        return snprintf(out, cap, "%s\n", /* ark46 */
            k->thp_shmem == 1 ? "[always] within_size advise never deny force" :
            k->thp_shmem == 2 ? "always [within_size] advise never deny force" :
            k->thp_shmem == 3 ? "always within_size [advise] never deny force" :
            k->thp_shmem == 4 ? "always within_size advise never [deny] force" :
            k->thp_shmem == 5 ? "always within_size advise never deny [force]" :
                                "always within_size advise [never] deny force");
    if (!strcmp(leaf, "mm/ksm/run"))
        return snprintf(out, cap, "%u\n", k->ksm_run); /* ark46 */
    if (!strcmp(leaf, "mm/ksm/pages_to_scan"))
        return snprintf(out, cap, "%u\n", /* ark46 */
            k->ksm_pages_to_scan ? k->ksm_pages_to_scan : 100u);
    if (!strcmp(leaf, "mm/ksm/sleep_millisecs"))
        return snprintf(out, cap, "%u\n", /* ark46 */
            k->ksm_sleep_ms ? k->ksm_sleep_ms : 20u);
    if (!strcmp(leaf, "mm/ksm/pages_shared") ||
        !strcmp(leaf, "mm/ksm/pages_sharing") ||
        !strcmp(leaf, "mm/ksm/pages_unshared") ||
        !strcmp(leaf, "mm/ksm/pages_volatile") ||
        !strcmp(leaf, "mm/ksm/full_scans")) /* ark46 */
        return snprintf(out, cap, "0\n"); /* ark46 */
    if (!strcmp(leaf, "mm/hugepages/hugepages-2048kB/nr_hugepages") ||
        !strcmp(leaf, "mm/hugepages/hugepages-2048kB/free_hugepages"))
        return snprintf(out, cap, "%u\n", k->hp_nr); /* ark46 */
    if (!strcmp(leaf, "mm/hugepages/hugepages-2048kB/resv_hugepages") ||
        !strcmp(leaf, "mm/hugepages/hugepages-2048kB/surplus_hugepages"))
        return snprintf(out, cap, "0\n"); /* ark46 */
    if (!strcmp(leaf,
            "mm/hugepages/hugepages-2048kB/nr_overcommit_hugepages"))
        return snprintf(out, cap, "%u\n", k->hp_overcommit);
    /* ark48: 其余尺寸生成面 (free=nr, resv/surplus 恒零
     * 无真预留如实登记, 各尺寸独立存值)。 */
    if (!strcmp(leaf, "mm/hugepages/hugepages-32768kB/nr_hugepages") ||
        !strcmp(leaf, "mm/hugepages/hugepages-32768kB/free_hugepages"))
        return snprintf(out, cap, "%u\n", k->hp32_nr); /* ark48 */
    if (!strcmp(leaf, "mm/hugepages/hugepages-32768kB/resv_hugepages") ||
        !strcmp(leaf, "mm/hugepages/hugepages-32768kB/surplus_hugepages"))
        return snprintf(out, cap, "0\n"); /* ark48 */
    if (!strcmp(leaf,
            "mm/hugepages/hugepages-32768kB/nr_overcommit_hugepages"))
        return snprintf(out, cap, "%u\n", k->hp32_overcommit);
    if (!strcmp(leaf, "mm/hugepages/hugepages-1048576kB/nr_hugepages") ||
        !strcmp(leaf, "mm/hugepages/hugepages-1048576kB/free_hugepages"))
        return snprintf(out, cap, "%u\n", k->hp1g_nr); /* ark48 */
    if (!strcmp(leaf, "mm/hugepages/hugepages-1048576kB/resv_hugepages") ||
        !strcmp(leaf, "mm/hugepages/hugepages-1048576kB/surplus_hugepages"))
        return snprintf(out, cap, "0\n"); /* ark48 */
    if (!strcmp(leaf,
            "mm/hugepages/hugepages-1048576kB/nr_overcommit_hugepages"))
        return snprintf(out, cap, "%u\n", k->hp1g_overcommit);
    /* ark47: khugepaged 生成面 (存值+1, 0=内核缺省;
     * 无真 khugepaged 线程, 只存调参如实登记)。 */
    if (!strcmp(leaf, "mm/transparent_hugepage/khugepaged/defrag"))
        return snprintf(out, cap, "%u\n", /* ark47 */
            k->kh_defrag ? k->kh_defrag - 1 : 1u);
    if (!strcmp(leaf,
            "mm/transparent_hugepage/khugepaged/pages_to_scan"))
        return snprintf(out, cap, "%u\n", /* ark47 */
            k->kh_pages ? k->kh_pages - 1 : 4096u);
    if (!strcmp(leaf,
            "mm/transparent_hugepage/khugepaged/scan_sleep_millisecs"))
        return snprintf(out, cap, "%u\n", /* ark47 */
            k->kh_scan_ms ? k->kh_scan_ms - 1 : 10000u);
    if (!strcmp(leaf,
            "mm/transparent_hugepage/khugepaged/alloc_sleep_millisecs"))
        return snprintf(out, cap, "%u\n", /* ark47 */
            k->kh_alloc_ms ? k->kh_alloc_ms - 1 : 60000u);
    if (!strcmp(leaf,
            "mm/transparent_hugepage/khugepaged/max_ptes_none"))
        return snprintf(out, cap, "%u\n", /* ark47 */
            k->kh_ptes_none ? k->kh_ptes_none - 1 : 511u);
    if (!strcmp(leaf,
            "mm/transparent_hugepage/khugepaged/max_ptes_swap"))
        return snprintf(out, cap, "%u\n", /* ark47 */
            k->kh_ptes_swap ? k->kh_ptes_swap - 1 : 64u);
    if (!strcmp(leaf,
            "mm/transparent_hugepage/khugepaged/max_ptes_shared"))
        return snprintf(out, cap, "%u\n", /* ark47 */
            k->kh_ptes_shared ? k->kh_ptes_shared - 1 : 256u);
    return -1;
}
static int32_t uk_kernel_write(uk_kernel *k, const char *guest,
                               const uint8_t *buf, uint32_t n) {
    char tmp[32]; size_t l = n < sizeof(tmp) - 1
        ? n : sizeof(tmp) - 1;
    char *end; long v;
    memcpy(tmp, buf, l); tmp[l] = 0;
    while (l && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' ||
                 tmp[l - 1] == ' ' || tmp[l - 1] == '\t'))
        tmp[--l] = 0;
    /* ark46: THP 括号选择词面 (坏词 EINVAL 不变) */
    if (!strncmp(guest, "/sys/kernel/mm/transparent_hugepage/", 36) &&
        strncmp(guest + 36, "khugepaged/", 10)) { /* ark47 */
        const char *lf = guest + 36; /* ark46 */
        if (!strcmp(lf, "enabled")) {
            if (!strcmp(tmp, "never")) k->thp_enabled = 0;
            else if (!strcmp(tmp, "madvise")) k->thp_enabled = 1;
            else if (!strcmp(tmp, "always")) k->thp_enabled = 2;
            else return -UK_EINVAL;
            return (int32_t)n; /* ark46 */
        }
        if (!strcmp(lf, "defrag")) {
            if (!strcmp(tmp, "never")) k->thp_defrag = 0;
            else if (!strcmp(tmp, "always")) k->thp_defrag = 1;
            else if (!strcmp(tmp, "defer")) k->thp_defrag = 2;
            else if (!strcmp(tmp, "defer+madvise")) k->thp_defrag = 3;
            else if (!strcmp(tmp, "madvise")) k->thp_defrag = 4;
            else return -UK_EINVAL;
            return (int32_t)n; /* ark46 */
        }
        if (!strcmp(lf, "shmem_enabled")) {
            if (!strcmp(tmp, "never")) k->thp_shmem = 0;
            else if (!strcmp(tmp, "always")) k->thp_shmem = 1;
            else if (!strcmp(tmp, "within_size")) k->thp_shmem = 2;
            else if (!strcmp(tmp, "advise")) k->thp_shmem = 3;
            else if (!strcmp(tmp, "deny")) k->thp_shmem = 4;
            else if (!strcmp(tmp, "force")) k->thp_shmem = 5;
            else return -UK_EINVAL;
            return (int32_t)n; /* ark46 */
        }
        return -UK_EROFS; /* ark46 */
    }
    v = strtol(tmp, &end, 10);
    if (end == tmp || *end) return -UK_EINVAL; /* ark45 */
    if (!strcmp(guest, "/sys/kernel/rcu_expedited")) {
        if (v < 0 || v > 1) return -UK_EINVAL;
        k->rcu_expedited = (uint8_t)v; /* ark45 */
    } else if (!strcmp(guest, "/sys/kernel/rcu_normal")) {
        if (v < 0 || v > 1) return -UK_EINVAL;
        k->rcu_normal = (uint8_t)v; /* ark45 */
    } else if (!strcmp(guest, "/sys/kernel/profiling")) {
        if (v < 0 || v > 2) return -UK_EINVAL;
        k->profiling = (uint8_t)v; /* ark45 */
    } else if (!strcmp(guest, "/sys/kernel/mm/ksm/run")) {
        if (v < 0 || v > 2) return -UK_EINVAL; /* ark46 */
        k->ksm_run = (uint8_t)v; /* ark46 */
    } else if (!strcmp(guest, "/sys/kernel/mm/ksm/pages_to_scan")) {
        if (v < 1 || v > 1000000) return -UK_EINVAL; /* ark46 */
        k->ksm_pages_to_scan = (uint32_t)v; /* ark46 */
    } else if (!strcmp(guest, "/sys/kernel/mm/ksm/sleep_millisecs")) {
        if (v < 0 || v > 86400000) return -UK_EINVAL; /* ark46 */
        k->ksm_sleep_ms = (uint32_t)(v ? v : 20); /* ark46 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages")) {
        if (v < 0 || v > 1048576) return -UK_EINVAL; /* ark46 */
        k->hp_nr = (uint32_t)v; /* ark46 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-2048kB/nr_overcommit_hugepages")) {
        if (v < 0 || v > 1048576) return -UK_EINVAL; /* ark46 */
        k->hp_overcommit = (uint32_t)v; /* ark46 */
    } else if (!strcmp(guest, /* ark48 */
            "/sys/kernel/mm/hugepages/hugepages-32768kB/nr_hugepages")) {
        if (v < 0 || v > 65536) return -UK_EINVAL; /* ark48 */
        k->hp32_nr = (uint32_t)v; /* ark48 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-32768kB/nr_overcommit_hugepages")) {
        if (v < 0 || v > 65536) return -UK_EINVAL; /* ark48 */
        k->hp32_overcommit = (uint32_t)v; /* ark48 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_hugepages")) {
        if (v < 0 || v > 4096) return -UK_EINVAL; /* ark48 */
        k->hp1g_nr = (uint32_t)v; /* ark48 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-1048576kB/nr_overcommit_hugepages")) {
        if (v < 0 || v > 4096) return -UK_EINVAL; /* ark48 */
        k->hp1g_overcommit = (uint32_t)v; /* ark48 */
    } else if (!strcmp(guest, /* ark47 */
            "/sys/kernel/mm/transparent_hugepage/khugepaged/defrag")) {
        if (v < 0 || v > 1) return -UK_EINVAL; /* ark47 */
        k->kh_defrag = (uint32_t)v + 1; /* ark47 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/transparent_hugepage/khugepaged/pages_to_scan")) {
        if (v < 1 || v > 1000000) return -UK_EINVAL;
        k->kh_pages = (uint32_t)v + 1; /* ark47 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/transparent_hugepage/khugepaged/scan_sleep_millisecs")) {
        if (v < 0 || v > 86400000) return -UK_EINVAL;
        k->kh_scan_ms = (uint32_t)v + 1; /* ark47 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/transparent_hugepage/khugepaged/alloc_sleep_millisecs")) {
        if (v < 0 || v > 86400000) return -UK_EINVAL;
        k->kh_alloc_ms = (uint32_t)v + 1; /* ark47 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_none")) {
        if (v < 0 || v > 65536) return -UK_EINVAL;
        k->kh_ptes_none = (uint32_t)v + 1; /* ark47 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_swap")) {
        if (v < 0 || v > 65536) return -UK_EINVAL;
        k->kh_ptes_swap = (uint32_t)v + 1; /* ark47 */
    } else if (!strcmp(guest,
            "/sys/kernel/mm/transparent_hugepage/khugepaged/max_ptes_shared")) {
        if (v < 0 || v > 65536) return -UK_EINVAL;
        k->kh_ptes_shared = (uint32_t)v + 1; /* ark47 */
    } else return -UK_EROFS;
    return (int32_t)n;
}
static int32_t uk_psi_write(uk_kernel *k, uk_hostfile *h,
                            const uint8_t *buf, uint32_t n) {
    uk_proc *p = uk_cur_proc(k);
    char tmp[128], word[8]; size_t l = n < sizeof(tmp) - 1
        ? n : sizeof(tmp) - 1;
    unsigned long long thr, win; int wl = 0;
    if (h->psi_trig) return -UK_EBUSY;
    memcpy(tmp, buf, l); tmp[l] = 0;
    while (l && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' ||
                 tmp[l - 1] == ' ' || tmp[l - 1] == '\t'))
        tmp[--l] = 0;
    if (sscanf(tmp, "%7s %llu %llu%n", word, &thr, &win, &wl) != 3 ||
        tmp[wl])
        return -UK_EINVAL;
    if (strcmp(word, "some") && strcmp(word, "full"))
        return -UK_EINVAL;
    if (win < 500000ull || win > 10000000ull || !thr || thr > win)
        return -UK_EINVAL;
    if (p && !uk_has_cap(p, 24) && win % 2000000ull)
        return -UK_EINVAL; /* 无特权窗口须 2s 倍数 */
    h->psi_trig = 1;
    h->psi_full = !strcmp(word, "full");
    h->psi_threshold_us = thr;
    h->psi_window_us = win;
    return (int32_t)n;
}

/* android-real-kernel phase9: cgroup2 根核心文件面 (ACK
 * cgroup-v2.rst Core Interface Files clean-room, research/
 * android-real-kernel/cgroup-v2-phase9.md)。guest 恒根:
 * controllers 只报已建模 cpu/io/memory (PSI 三资源同源,
 * 不虚报 cpuset/pids 等未建模控制器); subtree_control
 * +/- 原子 (全成全败/同名末胜/坏名 EINVAL 不变);
 * procs/threads 列进程表真 pid (zombie 不列, ns 视图
 * 同 /proc 枚举口径), 写 0=自身/已在根成功, 不存在
 * ESRCH, 坏形 EINVAL (一次一 pid); stat 后代恒 0
 * (子 cgroup 未建模不冒充); max.descendants/depth
 * 缺省 max, 写数/max 读回, 坏值 EINVAL 不变。
 * cgroup.type/events/freeze 非根专属, 根上不生成
 * (ENOENT)。盖住挂载时 gen 让行同 phase8。SELinux
 * 只放行。 */
/* ark phase14: 位序 cpu/io/memory/cpuset/pids (旧位不变),
 * controllers 呈现序 cpuset cpu io memory pids。
 * ark phase19: hugetlb 第六控制器位5 追加 (旧位不变),
 * 呈现序 cpuset cpu io memory hugetlb pids (内核序)。
 * ark phase20: misc 第七控制器位6 追加 (旧位不变),
 * 呈现序 ... hugetlb pids misc; 本模型平台无已登记
 * misc 资源容量 (arm64 无 sev 类资源), flat-keyed 面
 * 恒空, misc.max 写未知资源 EINVAL 不虚构资源。
 * ark phase21: rdma 第八控制器位7 追加 (旧位不变),
 * 呈现序 ... pids rdma misc (内核子系统序); 本模型
 * 平台无 RDMA 设备, rdma.current/max flat-keyed 面
 * 恒空, rdma.max 写未知设备 EINVAL 不虚构设备。
 * ark phase22: dmem 第九控制器位8 追加 (旧位不变,
 * 掩码 uint8->uint16 扩宽), 呈现序 ... rdma misc
 * dmem; 本模型平台无已登记设备内存区域 (无 drm
 * vram/stolen 类 region, 不虚构), dmem.capacity
 * 根专属恒空, current/min/low/max nested-keyed 面
 * 恒空, min/low/max 写未知区域 EINVAL。 */
static const char *const uk_cg_ctrl_names[9] = {
    "cpu", "io", "memory", "cpuset", "pids", "hugetlb",
    "misc", "rdma", "dmem" };
/* ark phase10: 子 cgroup 核心面 (cgroup-v2.rst clean-room,
 * research/android-real-kernel/cgroup-child-phase10.md)。
 * 路径表 rel 相对 /sys/fs/cgroup 可嵌套; 解析单源:
 * idx=-1 根, >=0 子槽, leaf="" 为子目录本身。成员存
 * uk_proc.cg_child (0=根, 槽+1), procs/threads 按成员
 * 列/写 pid 真迁移; controllers 子面=父启用集;
 * no-internal-process 双向 EBUSY (root/threaded 豁免);
 * 父禁用子已启用控制器 EBUSY 原子不变; type threaded
 * 单向; freeze/events 状态面 (真停调度未建模登记);
 * cpu.stat 非根恒有 (usage 步数折算模型值, cpu 启用后
 * throttling 三项恒 0); stat 后代真计数; max.* 真强制
 * 在 mkdir 面。控制器控制文件/kill 未建模登记。 */
static int uk_cg_parse(uk_kernel *k, const char *guest,
                       int *idx, const char **leaf) {
    const char *rest, *sl;
    char rel[128];
    if (strncmp(guest, "/sys/fs/cgroup/", 15)) return 0;
    rest = guest + 15;
    if (!*rest) return 0;
    if (strlen(rest) < sizeof(rel)) {
        int i = uk_cg_find(k, rest);
        if (i >= 0) { *idx = i; *leaf = rest + strlen(rest);
                      return 1; }
    }
    sl = strrchr(rest, '/');
    if (!sl) { *idx = -1; *leaf = rest; return 1; }
    if ((size_t)(sl - rest) >= sizeof(rel)) return 0;
    snprintf(rel, sizeof(rel), "%.*s", (int)(sl - rest), rest);
    *idx = uk_cg_find(k, rel);
    if (*idx < 0) return 0;
    *leaf = sl + 1;
    return 1;
}
static int uk_cg_is_child_dir(uk_kernel *k, const char *guest) {
    int idx; const char *leaf;
    return uk_cg_parse(k, guest, &idx, &leaf) && idx >= 0 &&
           !*leaf;
}
static uint16_t uk_cg_parent_subtree(uk_kernel *k, int idx) { /* ark phase22 */
    const char *sl;
    char rel[128];
    int pi;
    if (idx < 0) return 511; /* ark phase22 根全九已建模 */
    sl = strrchr(k->cg_child[idx].rel, '/');
    if (!sl) return k->cg_subtree;
    snprintf(rel, sizeof(rel), "%.*s",
             (int)(sl - k->cg_child[idx].rel),
             k->cg_child[idx].rel);
    pi = uk_cg_find(k, rel);
    return pi >= 0 ? k->cg_child[pi].subtree : 0;
}
static int uk_cg_populated(uk_kernel *k, int idx) {
    int j;
    size_t rl = strlen(k->cg_child[idx].rel);
    for (j = 0; j < UK_NPROC; j++) {
        int ci;
        if (!k->procs[j].used || k->procs[j].state == 3 ||
            k->procs[j].cg_child <= 0) continue;
        ci = k->procs[j].cg_child - 1;
        if (ci < UK_NCG_CHILD && k->cg_child[ci].used &&
            (!strncmp(k->cg_child[ci].rel,
                      k->cg_child[idx].rel, rl) &&
             (k->cg_child[ci].rel[rl] == 0 ||
              k->cg_child[ci].rel[rl] == '/')))
            return 1;
    }
    return 0;
}
/* ark phase23: domain invalid = 本级非 threaded 且有
 * threaded 祖先 (宿主 7.0.0-58 实测: 子/孙皆然, 转
 * threaded 后其子仍 domain invalid)。 */
static int uk_cg_domain_invalid(uk_kernel *k, int idx) {
    int i;
    size_t rl;
    if (idx < 0 || k->cg_child[idx].threaded) return 0;
    rl = strlen(k->cg_child[idx].rel);
    for (i = 0; i < UK_NCG_CHILD; i++) {
        size_t al;
        if (i == idx || !k->cg_child[i].used ||
            !k->cg_child[i].threaded) continue;
        al = strlen(k->cg_child[i].rel);
        if (al < rl &&
            !strncmp(k->cg_child[idx].rel,
                     k->cg_child[i].rel, al) &&
            k->cg_child[idx].rel[al] == '/')
            return 1;
    }
    return 0;
}
/* ark30: 有效冻结 = 本级 cgroup.freeze=1 或任一祖先
 * 冻结 (宿主 7.0 实测: 父冻结子 events frozen=1 而子
 * freeze 文件仍 0, 父子 stat.local frozen_usec 同步
 * 累计; 重写 1 不重置; 本级+祖先重叠不双计; 解冻
 * 停计; 冻结父下新建子自创建起计)。sync 在 freeze
 * 写/mkdir 后按有效态边沿起停计时, 读面 acc+在计时
 * 段。真停调度未建, 只累计时长面。 */
static int uk_cg_effective_frozen(uk_kernel *k, int idx) {
    int i;
    size_t rl;
    if (idx < 0) return 0;
    if (k->cg_child[idx].frozen) return 1;
    rl = strlen(k->cg_child[idx].rel);
    for (i = 0; i < UK_NCG_CHILD; i++) {
        size_t al;
        if (i == idx || !k->cg_child[i].used ||
            !k->cg_child[i].frozen) continue;
        al = strlen(k->cg_child[i].rel);
        if (al < rl &&
            !strncmp(k->cg_child[idx].rel,
                     k->cg_child[i].rel, al) &&
            k->cg_child[idx].rel[al] == '/')
            return 1;
    }
    return 0;
}
static void uk_cg_frozen_sync(uk_kernel *k) {
    int i;
    int64_t now = uk_wall_ms();
    for (i = 0; i < UK_NCG_CHILD; i++) {
        if (!k->cg_child[i].used) continue;
        if (uk_cg_effective_frozen(k, i)) {
            if (!k->cg_child[i].frozen_since_ms)
                k->cg_child[i].frozen_since_ms = now;
        } else if (k->cg_child[i].frozen_since_ms) {
            if (now > k->cg_child[i].frozen_since_ms)
                k->cg_child[i].frozen_usec_acc +=
                    (uint64_t)(now -
                        k->cg_child[i].frozen_since_ms) * 1000u;
            k->cg_child[i].frozen_since_ms = 0;
        }
    }
}
/* ark phase24: threaded 控制器集 (cgroup-v2.rst: cpu/
 * cpuset/perf_event/pids; perf_event 为 implicit 控制器
 * 不在九控制器表, ark phase25 见 subtree_control 写面,
 * 已建模位 cpu0/cpuset3/pids4)。threaded 子树只能
 * 启用 threaded 控制器; domain invalid 不能启用任何
 * 控制器 (controllers 恒空, +x EOPNOTSUPP, -x 成功
 * 宿主实测); domain 控制器叶不在 threaded/invalid
 * 面生成。domain threaded = 非 threaded 且有直接
 * threaded 子级 (宿主实测父级读 domain threaded,
 * 删 threaded 子级回 domain, 写 domain 成功不变);
 * threaded 控制器启用+本级有进程的另一触发面受既有
 * no-internal 模型限制未建, 登记边界。 */
#define UK_CG_THREADED_MASK ((uint16_t)((1u << 0) | \
                                        (1u << 3) | \
                                        (1u << 4)))
static int uk_cg_domain_threaded(uk_kernel *k, int idx) {
    int i;
    size_t rl;
    if (idx < 0 || k->cg_child[idx].threaded ||
        uk_cg_domain_invalid(k, idx)) return 0;
    rl = strlen(k->cg_child[idx].rel);
    for (i = 0; i < UK_NCG_CHILD; i++) {
        const char *rest;
        if (i == idx || !k->cg_child[i].used ||
            !k->cg_child[i].threaded) continue;
        if (strncmp(k->cg_child[i].rel,
                    k->cg_child[idx].rel, rl) ||
            k->cg_child[i].rel[rl] != '/') continue;
        rest = k->cg_child[i].rel + rl + 1;
        if (!strchr(rest, '/')) return 1; /* 直接子级 */
    }
    return 0;
}
static uint16_t uk_cg_ctrl_avail(uk_kernel *k, int idx) {
    uint16_t m = uk_cg_parent_subtree(k, idx);
    if (idx < 0) return m;
    if (uk_cg_domain_invalid(k, idx)) return 0;
    if (k->cg_child[idx].threaded)
        return (uint16_t)(m & UK_CG_THREADED_MASK);
    return m;
}
static uint16_t uk_cg_leaf_mask(uk_kernel *k, int idx) {
    return uk_cg_ctrl_avail(k, idx); /* ark phase24 同源 */
}
static int uk_cg_parent_idx(uk_kernel *k, int idx) {
    const char *sl;
    char rel[128];
    if (idx < 0) return -1;
    sl = strrchr(k->cg_child[idx].rel, '/');
    if (!sl) return -1; /* 父为根 */
    snprintf(rel, sizeof(rel), "%.*s",
             (int)(sl - k->cg_child[idx].rel),
             k->cg_child[idx].rel);
    return uk_cg_find(k, rel);
}
static int uk_cg_descendants(uk_kernel *k, int idx) {
    int i, c = 0;
    size_t rl = idx < 0 ? 0 : strlen(k->cg_child[idx].rel);
    for (i = 0; i < UK_NCG_CHILD; i++) {
        if (!k->cg_child[i].used || i == idx) continue;
        if (idx < 0) { c++; continue; }
        if (!strncmp(k->cg_child[i].rel, k->cg_child[idx].rel,
                     rl) && k->cg_child[i].rel[rl] == '/')
            c++;
    }
    return c;
}
/* ark phase11: 控制器叶 -> 控制器位 (cpu=0/io=1/
 * memory=2 同 uk_cg_ctrl_names 序), 非控制器叶 -1。
 * 存在性单源: 非根 + 父 subtree 启用该位才生成/枚举/
 * 可写; 根恒不存在 (根豁免资源控制)。cpu.stat 例外
 * 非根恒有 (phase10), 不在此表。 */
static int uk_cg_ctrl_of_leaf(const char *leaf) {
    if (!strcmp(leaf, "cpu.weight") ||
        !strcmp(leaf, "cpu.weight.nice") ||
        !strcmp(leaf, "cpu.max") ||
        !strcmp(leaf, "cpu.max.burst") ||
        !strcmp(leaf, "cpu.idle") ||
        !strcmp(leaf, "cpu.uclamp.min") ||
        !strcmp(leaf, "cpu.uclamp.max")) return 0; /* ark phase13 */
    if (!strcmp(leaf, "io.weight") ||
        !strcmp(leaf, "io.max") ||
        !strcmp(leaf, "io.latency") ||
        !strcmp(leaf, "io.prio") || /* ark phase18 */
        !strcmp(leaf, "io.stat")) return 1;
    if (!strcmp(leaf, "memory.current") ||
        !strcmp(leaf, "memory.min") ||
        !strcmp(leaf, "memory.low") ||
        !strcmp(leaf, "memory.high") ||
        !strcmp(leaf, "memory.max") ||
        !strcmp(leaf, "memory.events") ||
        !strcmp(leaf, "memory.events.local") ||
        !strcmp(leaf, "memory.numa_stat") || /* ark phase18 */
        !strcmp(leaf, "memory.peak") ||
        !strcmp(leaf, "memory.stat") ||
        !strcmp(leaf, "memory.swap.current") ||
        !strcmp(leaf, "memory.swap.peak") ||
        !strcmp(leaf, "memory.swap.max") ||
        !strcmp(leaf, "memory.swap.events") ||
        !strcmp(leaf, "memory.zswap.current") || /* ark33 */
        !strcmp(leaf, "memory.zswap.max") ||
        !strcmp(leaf, "memory.zswap.writeback") ||
        !strcmp(leaf, "memory.swap.high") || /* ark34 */
        !strcmp(leaf, "memory.oom.group")) return 2; /* ark phase13 */
    /* ark40: cpuset 已知叶表 (旧面前缀任意 cpuset.*
     * 冒充控制器叶: mkdir 未知名误 EEXIST、unlink
     * 误 EPERM; 未知叶不认, 同 hugetlb 已知后缀
     * 口径。cpuset.cpus.isolated 根专属不在此表) */
    if (!strcmp(leaf, "cpuset.cpus") ||
        !strcmp(leaf, "cpuset.cpus.effective") ||
        !strcmp(leaf, "cpuset.mems") ||
        !strcmp(leaf, "cpuset.mems.effective") ||
        !strcmp(leaf, "cpuset.cpus.partition") ||
        !strcmp(leaf, "cpuset.sched_load_balance") ||
        !strcmp(leaf, "cpuset.memory_migrate") ||
        !strcmp(leaf, "cpuset.cpus.exclusive") ||
        !strcmp(leaf, "cpuset.mems.exclusive") ||
        !strcmp(leaf, "cpuset.cpus.exclusive.effective"))
        return 3; /* ark40 */
    /* ark phase19: hugetlb 已知叶 (2MB/1GB 两档) 位5,
     * 未知尺寸/叶不认 (ENOENT 不冒充) */
    if (!strncmp(leaf, "hugetlb.2MB.", 12) ||
        !strncmp(leaf, "hugetlb.1GB.", 12)) {
        const char *suf = leaf + 12;
        if (!strcmp(suf, "current") || !strcmp(suf, "max") ||
            !strcmp(suf, "events") ||
            !strcmp(suf, "events.local") ||
            !strcmp(suf, "rsvd.current") ||
            !strcmp(suf, "numa_stat") || /* ark38 */
            !strcmp(suf, "rsvd.max")) return 5;
        return -1;
    }
    if (!strcmp(leaf, "rdma.current") ||
        !strcmp(leaf, "rdma.max"))
        return 7; /* ark phase21 */
    if (!strcmp(leaf, "dmem.current") ||
        !strcmp(leaf, "dmem.min") ||
        !strcmp(leaf, "dmem.low") ||
        !strcmp(leaf, "dmem.max"))
        return 8; /* ark phase22 */
    if (!strcmp(leaf, "misc.current") ||
        !strcmp(leaf, "misc.peak") ||
        !strcmp(leaf, "misc.max") ||
        !strcmp(leaf, "misc.events") ||
        !strcmp(leaf, "misc.events.local"))
        return 6; /* ark phase20 */
    if (!strcmp(leaf, "pids.current") ||
        !strcmp(leaf, "pids.peak") ||
        !strcmp(leaf, "pids.max") ||
        !strcmp(leaf, "pids.events") ||
        !strcmp(leaf, "pids.events.local")) return 4; /* ark39 */
    return -1;
}
static int uk_cg_leaf_writable(const char *leaf) {
    return !strcmp(leaf, "cgroup.subtree_control") ||
           !strcmp(leaf, "cgroup.procs") ||
           !strcmp(leaf, "cgroup.threads") ||
           !strcmp(leaf, "cgroup.max.descendants") ||
           !strcmp(leaf, "cgroup.max.depth") ||
           !strcmp(leaf, "cgroup.type") ||
           !strcmp(leaf, "cgroup.events") || /* ark phase26 */
           !strcmp(leaf, "cgroup.freeze") ||
           !strcmp(leaf, "cgroup.kill") || /* ark phase11 */
           !strcmp(leaf, "cgroup.pressure") || /* ark27 */
           !strcmp(leaf, "cpu.weight") ||
           !strcmp(leaf, "cpu.weight.nice") ||
           !strcmp(leaf, "cpu.max") ||
           !strcmp(leaf, "cpu.max.burst") ||
           !strcmp(leaf, "cpu.idle") || /* ark phase12 */
           !strcmp(leaf, "cpu.uclamp.min") ||
           !strcmp(leaf, "cpu.uclamp.max") ||
           !strcmp(leaf, "memory.oom.group") ||
           !strcmp(leaf, "memory.reclaim") ||
           !strcmp(leaf, "io.cost.qos") ||
           !strcmp(leaf, "io.cost.model") || /* ark phase13 */
           !strcmp(leaf, "io.weight") ||
           !strcmp(leaf, "io.max") ||
           !strcmp(leaf, "io.latency") ||
           !strcmp(leaf, "io.prio") || /* ark phase18 */
           !strcmp(leaf, "memory.min") ||
           !strcmp(leaf, "memory.low") ||
           !strcmp(leaf, "memory.high") ||
           !strcmp(leaf, "memory.max") ||
           !strcmp(leaf, "memory.peak") ||
           !strcmp(leaf, "memory.swap.peak") ||
           !strcmp(leaf, "memory.swap.max") ||
           !strcmp(leaf, "memory.zswap.max") || /* ark33 */
           !strcmp(leaf, "memory.zswap.writeback") ||
           !strcmp(leaf, "memory.swap.high") || /* ark34 */
           !strcmp(leaf, "hugetlb.2MB.max") ||
           !strcmp(leaf, "hugetlb.2MB.rsvd.max") ||
           !strcmp(leaf, "hugetlb.1GB.max") ||
           !strcmp(leaf, "hugetlb.1GB.rsvd.max") ||
           !strcmp(leaf, "misc.max") || /* ark phase20 */
           !strcmp(leaf, "rdma.max") || /* ark phase21 */
           !strcmp(leaf, "dmem.min") || /* ark phase22 */
           !strcmp(leaf, "dmem.low") ||
           !strcmp(leaf, "dmem.max") ||
           !strcmp(leaf, "pids.max") ||
           !strcmp(leaf, "pids.peak") ||
           !strcmp(leaf, "cpuset.cpus") ||
           !strcmp(leaf, "cpuset.mems") ||
           !strcmp(leaf, "cpuset.cpus.partition") ||
           !strcmp(leaf, "cpuset.sched_load_balance") ||
           !strcmp(leaf, "cpuset.memory_migrate") ||
           !strcmp(leaf, "cpuset.cpus.exclusive") ||
           !strcmp(leaf, "cpuset.mems.exclusive"); /* ark phase14 */
}
static int uk_cgroup_writable(const char *guest) {
    const char *leaf;
    if (strncmp(guest, "/sys/fs/cgroup/", 15)) return 0;
    leaf = strrchr(guest, '/') + 1;
    /* 根 type/freeze 非根专属不生成, 可写判据不冒充存在
     * (open 由 gen 存在性把关, 同 PSI 子面口径)。 */
    return uk_cg_leaf_writable(leaf);
}
/* ark phase27: 核心只读叶 (0444) 写路由: 不入 writable
 * 表保 stat 0444, 写面根 EPERM/子 EINVAL (宿主实测,
 * 旧面 EROFS 分叉销账)。 */
static int uk_cg_core_ro_write(const char *guest) {
    const char *leaf;
    if (strncmp(guest, "/sys/fs/cgroup/", 15)) return 0;
    leaf = strrchr(guest, '/') + 1;
    return !strcmp(leaf, "cgroup.stat") ||
           !strcmp(leaf, "cgroup.controllers") ||
           !strcmp(leaf, "cgroup.stat.local") ||
           !strcmp(leaf, "cpu.stat") ||
           !strcmp(leaf, "cpu.stat.local"); /* ark28 */
}
static int uk_cg_ctrl_list(uint16_t mask, char *out, size_t cap) {
    static const int ord[9] = { 3, 0, 1, 2, 5, 4, 7, 6, 8 };
    int i, n = 0; /* ark phase22 dmem 呈现序 */
    for (i = 0; i < 9; i++)
        if (mask & (1u << ord[i]))
            n += snprintf(out + n, cap - (size_t)n, "%s%s",
                          n ? " " : "", uk_cg_ctrl_names[ord[i]]);
    if (n >= 0 && (size_t)n < cap)
        n += snprintf(out + n, cap - (size_t)n, "\n");
    return n;
}
/* ark phase13: 百分比有理数解析 (cgroup_parse_float 形):
 * "12", "12.3", "12.34" -> 百分之一百分比; 小数超 2 位
 * 四舍五入且长小数串安全截断 (不溢出/不除零); 负数/
 * 坏形 -1, 超上限由调用方判 ERANGE/EINVAL。 */
static int uk_cg_parse_pct(const char *s, uint32_t *out) {
    uint64_t ip = 0, frac = 0;
    int nd = 0, fd = 0, round_up = 0;
    const char *p = s;
    if (!*p) return -1;
    while (*p >= '0' && *p <= '9') {
        ip = ip * 10 + (uint64_t)(*p - '0');
        if (ip > 1000000) return -1;
        p++; nd++;
    }
    if (!nd) return -1;
    if (*p == '.') {
        p++;
        if (!(*p >= '0' && *p <= '9')) return -1;
        while (*p >= '0' && *p <= '9') {
            if (fd < 2) frac = frac * 10 + (uint64_t)(*p - '0');
            else if (fd == 2 && *p >= '5') round_up = 1;
            fd++; p++;
        }
        while (fd < 2) { frac *= 10; fd++; }
    }
    if (*p) return -1;
    *out = (uint32_t)(ip * 100 + frac + (uint64_t)round_up);
    return 0;
}
/* ark phase16: 单进程任务数 (pids 计任务不计进程:
 * leader+worker 线程各一, gthr alive 且 pid 归属本
 * 进程; 无线程登记的进程按 1 计不漏)。 */
static int uk_cg_proc_tasks(uk_kernel *k, uk_proc *p) {
    int i, c = 0;
    for (i = 0; i < UK_NGTHR; i++)
        if (k->gthr[i].used && k->gthr[i].alive &&
            k->gthr[i].pid == p->pid) c++;
    return c ? c : 1;
}
/* ark phase14/16: 子树任务计数 (pids.current 口径:
 * 本级+后代 cgroup 全部任务含线程, zombie 不计);
 * cpulist 解析/呈现 (mask 位 i=CPU i, 规范形合并
 * 区间)。current/peak/clone 强制/迁移强制同单源。 */
static int uk_cg_subtree_members(uk_kernel *k, int idx) {
    int j, c = 0;
    size_t rl = strlen(k->cg_child[idx].rel);
    for (j = 0; j < UK_NPROC; j++) {
        int ci;
        if (!k->procs[j].used || k->procs[j].state == 3 ||
            k->procs[j].cg_child <= 0) continue;
        ci = k->procs[j].cg_child - 1;
        if (ci < UK_NCG_CHILD && k->cg_child[ci].used &&
            !strncmp(k->cg_child[ci].rel,
                     k->cg_child[idx].rel, rl) &&
            (k->cg_child[ci].rel[rl] == 0 ||
             k->cg_child[ci].rel[rl] == '/'))
            c += uk_cg_proc_tasks(k, &k->procs[j]);
    }
    return c;
}
/* ark phase17: pids.peak eager update (closes phase16
 * lazy-read peak leak: task created and exited before any
 * peak read lost the high-water mark). Called at task-count
 * increase points (fork/thread create success, migration
 * in): own cgroup plus every ancestor raises peak from the
 * subtree task count immediately, no read needed. Lazy
 * read update kept as backstop; write-0 reset unchanged. */
static void uk_cg_pids_peak_touch(uk_kernel *k, uk_proc *p) {
    int idx;
    const char *prel;
    if (!p || p->cg_child <= 0 || p->cg_child > UK_NCG_CHILD ||
        !k->cg_child[p->cg_child - 1].used) return;
    prel = k->cg_child[p->cg_child - 1].rel;
    for (idx = 0; idx < UK_NCG_CHILD; idx++) {
        size_t rl;
        int cur;
        if (!k->cg_child[idx].used) continue;
        rl = strlen(k->cg_child[idx].rel);
        if (strncmp(prel, k->cg_child[idx].rel, rl) ||
            (prel[rl] != 0 && prel[rl] != '/')) continue;
        cur = uk_cg_subtree_members(k, idx);
        if (cur > 0 &&
            (uint32_t)cur > k->cg_child[idx].pids_peak)
            k->cg_child[idx].pids_peak = (uint32_t)cur;
    }
}
/* ark phase15: pids.max fork/clone 强制 (销 phase14
 * 「fork/clone 达限不拒」边界)。创建者所在 cgroup 的
 * 祖先链 (含本级) 逐级查: 父启用 pids 且 pids.max
 * 有限且子树成员已达限 -> 该级 pids.events max +1 并
 * 拒 (调用方回 EAGAIN, 同迁移强制口径); 多级同达限
 * 各级各计。根成员/未启用/未设限不拒。current 计
 * 任务含线程 (phase16 销 phase14/15 登记)。 */
static int uk_cg_pids_clone_check(uk_kernel *k, uk_proc *par) {
    int idx, blocked = 0;
    const char *prel;
    if (!par || par->cg_child <= 0) return 0;
    if (par->cg_child > UK_NCG_CHILD ||
        !k->cg_child[par->cg_child - 1].used) return 0;
    prel = k->cg_child[par->cg_child - 1].rel;
    for (idx = 0; idx < UK_NCG_CHILD; idx++) {
        size_t rl;
        if (!k->cg_child[idx].used) continue;
        rl = strlen(k->cg_child[idx].rel);
        if (strncmp(prel, k->cg_child[idx].rel, rl) ||
            (prel[rl] != 0 && prel[rl] != '/')) continue;
        if (!(uk_cg_parent_subtree(k, idx) & 16u)) continue;
        if (k->cg_child[idx].pids_max == UINT64_MAX) continue;
        if ((uint64_t)uk_cg_subtree_members(k, idx) >=
            k->cg_child[idx].pids_max) {
            k->cg_child[idx].pids_events_local_max++; /* ark39 */
            blocked = 1;
        }
    }
    return blocked;
}
static int uk_cg_parse_list(const char *s, uint64_t *out) {
    uint64_t m = 0;
    const char *p = s;
    if (!*p) { *out = 0; return 0; } /* 空=清除 */
    while (*p) {
        char *end; unsigned long a, b;
        if (*p < '0' || *p > '9') return -1;
        a = strtoul(p, &end, 10); p = end; b = a;
        if (*p == '-') {
            p++;
            if (*p < '0' || *p > '9') return -1;
            b = strtoul(p, &end, 10); p = end;
        }
        if (a > 63 || b > 63 || b < a) return -1;
        for (; a <= b; a++) m |= 1ull << a;
        if (*p == ',') { p++; if (!*p) return -1; continue; }
        if (*p) return -1;
    }
    *out = m; return 0;
}
static int uk_cg_fmt_list(uint64_t m, char *out, size_t cap) {
    int i = 0, n = 0;
    if (!m) return 0; /* 未设读空 (cpuset.cpus 口径) */
    while (i < 64) {
        int j;
        if (!(m & (1ull << i))) { i++; continue; }
        j = i;
        while (j + 1 < 64 && (m & (1ull << (j + 1)))) j++;
        if (j > i)
            n += snprintf(out + n, cap - (size_t)n, "%s%d-%d",
                          n ? "," : "", i, j);
        else
            n += snprintf(out + n, cap - (size_t)n, "%s%d",
                          n ? "," : "", i);
        i = j + 1;
    }
    if ((size_t)n < cap)
        n += snprintf(out + n, cap - (size_t)n, "\n");
    return n;
}
/* ark37: cpuset.cpus.effective (cgroup-v2.rst 6.9:
 * 本级与全部祖先已设 cpuset.cpus 交集, 未设继承
 * 祖先 effective, 全未设模型 8 核 0-7; 与祖先
 * 不交读空。旧面只看本级, 子级未设恒 0-7、
 * 已设越父界照读, 本轮销账。动态计算不存状态,
 * 改/清任一级 cpus 即时反映。 */
static uint64_t uk_cg_cpus_eff(uk_kernel *k, int idx) {
    uint64_t m = 0xffull;
    int i = idx, guard = 0;
    while (i >= 0 && guard++ < 64) {
        uint64_t cpus = k->cg_child[i].cpuset_cpus;
        if (cpus) m &= cpus & 0xffull; /* ark37 */
        i = uk_cg_parent_idx(k, i);
    }
    return m;
}
/* ark35: cpuset.cpus.exclusive.effective (cgroup-v2.rst
 * 6.9: 非根 cpuset 启用只读; 子集于 cpuset.cpus、
 * 已设 exclusive (未设隐含 cpus) 与父级
 * exclusive.effective; 模型 8 核 0-7)。逐祖先交集。 */
static uint64_t uk_cg_excl_eff(uk_kernel *k, int idx) {
    uint64_t m = 0xffull;
    int i = idx, guard = 0;
    while (i >= 0 && guard++ < 64) {
        uint64_t cpus = k->cg_child[i].cpuset_cpus;
        uint64_t excl = k->cg_child[i].cpuset_cpus_excl;
        uint64_t eff = cpus ? (cpus & 0xffull) : 0xffull;
        m &= eff & (excl ? excl : eff);
        i = uk_cg_parent_idx(k, i);
    }
    return m;
}
/* ark36: partition 有效性 (cgroup-v2.rst 6.9, 理由串
 * 同内核 perr_strings 口径, clean-room 只取语义):
 * member 恒有效回 NULL; root/isolated 逐项判——父为
 * member 且非 remote (本级+全部祖先 exclusive 已设
 * 才 remote) 回 NOTPART, 父分区本身 invalid 回
 * INVPARENT, exclusive.effective 空回 NOCPUS, 与
 * 兄弟分区 exclusive.effective 重叠回 NOTEXCL。
 * 动态计算不存状态: 改 cpus/exclusive/partition/
 * 删兄弟后自动复活。cpus+exclusive 双空模型隐含
 * 0-7 (phase14 口径) 不判 CPUSEMPTY, 登记边界。 */
static const char *uk_cg_partition_err(uk_kernel *k,
                                       int idx, int depth) {
    int pi, i;
    uint64_t eff;
    if (idx < 0 || !k->cg_child[idx].cpuset_partition ||
        depth > 64)
        return NULL;
    pi = uk_cg_parent_idx(k, idx);
    if (pi >= 0 && !k->cg_child[pi].cpuset_partition) {
        int remote = k->cg_child[idx].cpuset_cpus_excl != 0;
        for (i = pi; remote && i >= 0;
             i = uk_cg_parent_idx(k, i))
            if (!k->cg_child[i].cpuset_cpus_excl)
                remote = 0;
        if (!remote)
            return "Parent is not a partition root"; /* ark36 */
    } else if (pi >= 0 &&
               uk_cg_partition_err(k, pi, depth + 1))
        return "Parent is an invalid partition root"; /* ark36 */
    eff = uk_cg_excl_eff(k, idx);
    if (!eff)
        return "Parent unable to distribute cpu downstream"; /* ark36 */
    for (i = 0; i < UK_NCG_CHILD; i++) {
        if (i == idx || !k->cg_child[i].used ||
            !k->cg_child[i].cpuset_partition ||
            uk_cg_parent_idx(k, i) != pi)
            continue;
        if (eff & uk_cg_excl_eff(k, i))
            return "Cpu list in cpuset.cpus not exclusive"; /* ark36 */
    }
    return NULL;
}
static int uk_cgroup_gen(uk_kernel *k, const char *guest,
                         char *out, size_t cap) {
    int idx, n = 0;
    const char *leaf;
    if (!uk_cg_parse(k, guest, &idx, &leaf) || !*leaf)
        return -1;
    if (!strcmp(leaf, "cgroup.controllers"))
        return idx < 0 ? snprintf(out, cap,
            "cpuset cpu io memory hugetlb pids rdma misc dmem\n") /* ark22 */
            : uk_cg_ctrl_list(uk_cg_ctrl_avail(k, idx),
                              out, cap); /* ark phase24 */
    /* ark phase20: misc.capacity 根专属只读, 无已登记
     * 资源容量恒空; 非根不存在。 */
    if (!strcmp(leaf, "misc.capacity"))
        return idx < 0 ? 0 : -1;
    /* ark phase22: dmem.capacity 根专属只读, 无已登记
     * 设备内存区域恒空; 非根不存在。 */
    if (!strcmp(leaf, "dmem.capacity"))
        return idx < 0 ? 0 : -1;
    /* ark35: cpuset.cpus.isolated 根专属只读, 已有
     * isolated 分区 exclusive.effective 并集, 无则空
     * (cgroup-v2.rst 6.9); 非根不存在。 */
    if (!strcmp(leaf, "cpuset.cpus.isolated")) {
        uint64_t m = 0;
        int i;
        if (idx >= 0) return -1;
        for (i = 0; i < UK_NCG_CHILD; i++)
            if (k->cg_child[i].used &&
                k->cg_child[i].cpuset_partition == 2 &&
                !uk_cg_partition_err(k, i, 0)) /* ark36 */
                m |= uk_cg_excl_eff(k, i);
        return uk_cg_fmt_list(m, out, cap);
    }
    if (!strcmp(leaf, "cgroup.subtree_control"))
        return uk_cg_ctrl_list(idx < 0 ? k->cg_subtree
            : k->cg_child[idx].subtree, out, cap);
    /* ark phase23: threaded cgroup.procs 读 EOPNOTSUPP
     * (宿主实测 open 成功读 -95, 写迁移照常);
     * domain invalid 读照常 (空/成员面)。 */
    if (!strcmp(leaf, "cgroup.procs") && idx >= 0 &&
        k->cg_child[idx].threaded)
        return -95;
    if (!strcmp(leaf, "cgroup.procs") ||
        !strcmp(leaf, "cgroup.threads")) {
        uk_proc *viewer = uk_cur_proc(k);
        int j;
        /* ark phase16: threads 列真 tid (leader+worker),
         * procs 只列 leader pid; 两面同成员口径。 */
        if (!strcmp(leaf, "cgroup.threads")) {
            int gi;
            for (gi = 0; gi < UK_NGTHR && n >= 0 &&
                 (size_t)n < cap; gi++) {
                uint32_t vid;
                if (!k->gthr[gi].used || !k->gthr[gi].alive)
                    continue;
                for (j = 0; j < UK_NPROC; j++)
                    if (k->procs[j].used &&
                        k->procs[j].state != 3 &&
                        k->procs[j].pid == k->gthr[gi].pid)
                        break;
                if (j >= UK_NPROC ||
                    k->procs[j].cg_child != idx + 1) continue;
                if (viewer && viewer->ns_pid) {
                    if (!k->gthr[gi].ns_tid) continue;
                    vid = k->gthr[gi].ns_tid;
                } else vid = k->gthr[gi].tid;
                n += snprintf(out + n, cap - (size_t)n,
                              "%u\n", vid);
            }
            return n;
        }
        for (j = 0; j < UK_NPROC && n >= 0 && (size_t)n < cap;
             j++) {
            uint32_t vid;
            if (!k->procs[j].used || k->procs[j].state == 3)
                continue; /* zombie 不列 (cgroup-v2.rst) */
            if (k->procs[j].cg_child != idx + 1) continue;
            if (viewer && viewer->ns_pid) {
                if (!k->procs[j].ns_pid) continue;
                vid = k->procs[j].ns_pid;
            } else vid = k->procs[j].pid;
            n += snprintf(out + n, cap - (size_t)n, "%u\n", vid);
        }
        return n;
    }
    if (!strcmp(leaf, "cgroup.stat")) { /* ark phase28 */
        /* nr_subsys_* 全行 (宿主 7.0.0-58 实测序
         * cpuset cpu io memory perf_event hugetlb pids
         * rdma misc dmem): 显式控制器计后代中父启用
         * 该位者 (css 存在面, threaded/invalid 同
         * leaf_mask 口径), 本级不计 (根 cpu 恒 0
         * 宿主实测); perf_event implicit 计后代+本级
         * (根 2 后代读 3 宿主实测); dying 无模型恒 0。 */
        static const int ord[9] = { 3, 0, 1, 2, 5, 4, 7, 6, 8 };
        int desc = uk_cg_descendants(k, idx), cnt[9] = {0};
        int i, j;
        size_t rl = idx < 0 ? 0 : strlen(k->cg_child[idx].rel);
        for (i = 0; i < UK_NCG_CHILD; i++) {
            uint16_t m;
            if (!k->cg_child[i].used || i == idx) continue;
            if (idx >= 0 &&
                (strncmp(k->cg_child[i].rel,
                         k->cg_child[idx].rel, rl) ||
                 k->cg_child[i].rel[rl] != '/')) continue;
            m = uk_cg_leaf_mask(k, i);
            for (j = 0; j < 9; j++)
                if (m & (1u << j)) cnt[j]++;
        }
        n = snprintf(out, cap, "nr_descendants %d\n", desc);
        for (i = 0; i < 9 && n >= 0 && (size_t)n < cap; i++) {
            if (i == 4 && n >= 0 && (size_t)n < cap)
                n += snprintf(out + n, cap - (size_t)n,
                    "nr_subsys_perf_event %d\n", desc + 1);
            n += snprintf(out + n, cap - (size_t)n,
                "nr_subsys_%s %d\n",
                uk_cg_ctrl_names[ord[i]], cnt[ord[i]]);
        }
        if (n >= 0 && (size_t)n < cap)
            n += snprintf(out + n, cap - (size_t)n,
                "nr_dying_descendants 0\n");
        for (i = 0; i < 9 && n >= 0 && (size_t)n < cap; i++) {
            if (i == 4 && n >= 0 && (size_t)n < cap)
                n += snprintf(out + n, cap - (size_t)n,
                    "nr_dying_subsys_perf_event 0\n");
            n += snprintf(out + n, cap - (size_t)n,
                "nr_dying_subsys_%s 0\n",
                uk_cg_ctrl_names[ord[i]]);
        }
        return n;
    }
    if (!strcmp(leaf, "cgroup.max.descendants")) {
        uint32_t v = idx < 0 ? k->cg_max_desc
                             : k->cg_child[idx].max_desc;
        return v ? snprintf(out, cap, "%u\n", v - 1)
                 : snprintf(out, cap, "max\n");
    }
    if (!strcmp(leaf, "cgroup.max.depth")) {
        uint32_t v = idx < 0 ? k->cg_max_depth
                             : k->cg_child[idx].max_depth;
        return v ? snprintf(out, cap, "%u\n", v - 1)
                 : snprintf(out, cap, "max\n");
    }
    /* ark phase26: 根 type/events/freeze 恒存在 (宿主
     * 实测读 domain/populated/frozen 0, 写 EPERM 见
     * 写面); 子面同前。 */
    if (!strcmp(leaf, "cgroup.type"))
        return snprintf(out, cap, "%s\n", /* ark phase24 */
            idx < 0 ? "domain"
            : k->cg_child[idx].threaded ? "threaded"
            : uk_cg_domain_invalid(k, idx)
                  ? "domain invalid"
                  : uk_cg_domain_threaded(k, idx)
                        ? "domain threaded" : "domain");
    if (!strcmp(leaf, "cgroup.events")) {
        int pop;
        if (idx >= 0) pop = uk_cg_populated(k, idx);
        else { int j; pop = 0;
            for (j = 0; j < UK_NPROC; j++)
                if (k->procs[j].used &&
                    k->procs[j].state != 3) { pop = 1; break; } }
        return snprintf(out, cap, "populated %d\nfrozen %d\n",
            pop, uk_cg_effective_frozen(k, idx) ? 1 : 0); /* ark30 */
    }
    if (!strcmp(leaf, "cgroup.freeze"))
        return snprintf(out, cap, "%d\n",
                        idx >= 0 && k->cg_child[idx].frozen
                            ? 1 : 0);
    /* ark phase27: cgroup.pressure 根恒 1 (写 EPERM),
     * 子缺省 1, 写 0 隐藏本级三 PSI 叶 (父关不连带
     * 子, 宿主实测)。ark30: stat.local frozen_usec
     * 按有效冻结时长累计 (根恒 0), 真停调度未建。 */
    if (!strcmp(leaf, "cgroup.pressure"))
        return snprintf(out, cap, "%d\n",
                        idx >= 0 && k->cg_child[idx].psi_off
                            ? 0 : 1);
    if (!strcmp(leaf, "cgroup.stat.local")) {
        uint64_t us = 0;
        if (idx >= 0) {
            int64_t now;
            us = k->cg_child[idx].frozen_usec_acc;
            now = uk_wall_ms();
            if (k->cg_child[idx].frozen_since_ms &&
                now > k->cg_child[idx].frozen_since_ms)
                us += (uint64_t)(now -
                    k->cg_child[idx].frozen_since_ms) * 1000u;
        }
        return snprintf(out, cap, "frozen_usec %llu\n",
                        (unsigned long long)us);
    }
    if (!strcmp(leaf, "cpu.stat")) { /* ark27 根同面 */
        unsigned long long us =
            (unsigned long long)(k->steps / 1000);
        n = snprintf(out, cap,
            "usage_usec %llu\nuser_usec %llu\n"
            "system_usec 0\nnice_usec 0\n"
            "core_sched.force_idle_usec 0\n", /* ark28 */
            us, us);
        if (idx >= 0 && (uk_cg_parent_subtree(k, idx) & 1u) &&
            n >= 0 &&
            (size_t)n < cap)
            n += snprintf(out + n, cap - (size_t)n,
                "nr_periods 0\nnr_throttled 0\n"
                "throttled_usec 0\n"
                /* ark41: CFS bandwidth burst 统计两行
                 * (5.14+ cpu.stat, cgroup-v2.rst CPU 节;
                 * 模型零记账同 throttling 三行单源,
                 * 根/cpu 未启用不呈现同旧口径) */
                "nr_bursts 0\nburst_usec 0\n"); /* ark41 */
        return n;
    }
    /* ark phase28: cpu.stat.local 根/子恒存在 (宿主
     * 实测 0444), cpu 未对本级启用读空 (根/子同)。
     * ark42: 启用后 local 同 cpu.stat 全字段 (只计
     * 本级, cgroup-v2.rst cpu.stat.local 同形口径),
     * throttling 三项 + burst 两项零行同入 local
     * (模型零记账单源, 销 phase28/41 登记分叉)。 */
    if (!strcmp(leaf, "cpu.stat.local")) {
        unsigned long long us;
        if (idx < 0 ||
            !(uk_cg_leaf_mask(k, idx) & 1u)) return 0;
        us = (unsigned long long)(k->steps / 1000);
        return snprintf(out, cap,
            "usage_usec %llu\nuser_usec %llu\n"
            "system_usec 0\nnice_usec 0\n"
            "core_sched.force_idle_usec 0\n"
            "nr_periods 0\nnr_throttled 0\n"
            "throttled_usec 0\n"
            "nr_bursts 0\nburst_usec 0\n", /* ark42 */
            us, us);
    }
    /* ark phase26: cgroup.kill 只写, 读 EINVAL (宿主
     * 实测根/子/threaded 同; 旧面读空登记销账)。
     * gen_err 通路泛化 -22 同 -95。 */
    if (!strcmp(leaf, "cgroup.kill")) return -22;
    /* ark phase13: memory.reclaim 只写 (全 cgroup 存在,
     * 读为空); io.cost.* 根专属, 未登记设备读空, 登记
     * 后整行读回 (qos/model 同设备单源)。 */
    if (!strcmp(leaf, "memory.reclaim")) return 0;
    if (!strcmp(leaf, "io.cost.qos") ||
        !strcmp(leaf, "io.cost.model")) {
        if (idx >= 0) return -1;
        if (!k->cg_iocost_dev[0]) return 0;
        if (!strcmp(leaf, "io.cost.qos"))
            return snprintf(out, cap,
                "%s enable=%u ctrl=%s rpct=%u.%02u "
                "rlat=%llu wpct=%u.%02u wlat=%llu "
                "min=%u.%02u max=%u.%02u\n",
                k->cg_iocost_dev, k->cg_iocost_enable,
                k->cg_iocost_qos_user ? "user" : "auto",
                k->cg_iocost_rpct / 100, k->cg_iocost_rpct % 100,
                (unsigned long long)k->cg_iocost_rlat,
                k->cg_iocost_wpct / 100, k->cg_iocost_wpct % 100,
                (unsigned long long)k->cg_iocost_wlat,
                k->cg_iocost_min / 100, k->cg_iocost_min % 100,
                k->cg_iocost_max / 100, k->cg_iocost_max % 100);
        return snprintf(out, cap,
            "%s ctrl=%s model=linear rbps=%llu wbps=%llu "
            "rseqiops=%llu wseqiops=%llu rrandiops=%llu "
            "wrandiops=%llu\n",
            k->cg_iocost_dev,
            k->cg_iocost_model_user ? "user" : "auto",
            (unsigned long long)k->cg_iocost_rbps,
            (unsigned long long)k->cg_iocost_wbps,
            (unsigned long long)k->cg_iocost_rseqiops,
            (unsigned long long)k->cg_iocost_wseqiops,
            (unsigned long long)k->cg_iocost_rrandiops,
            (unsigned long long)k->cg_iocost_wrandiops);
    }
    /* ark phase11: 控制器控制文件 (父启用才生成, 根无)。
     * current/events/io.stat 模型零值不编造记账。 */
    { int cb = uk_cg_ctrl_of_leaf(leaf);
      if (cb >= 0) {
          if (idx < 0 ||
              !(uk_cg_leaf_mask(k, idx) & (1u << cb)))
              return -1; /* ark phase24 */
          /* ark phase19: hugetlb 面 (current/rsvd.current
           * 模型零记账, events/events.local max 零计数,
           * max/rsvd.max 登记值/max 形; 只登记不真限流) */
          if (!strncmp(leaf, "misc.", 5) ||
              !strncmp(leaf, "rdma.", 5) ||
              !strncmp(leaf, "dmem.", 5))
              return 0; /* ark phase20/21/22 无资源/设备/区域恒空 */
          if (!strncmp(leaf, "hugetlb.", 8)) {
              int hi = leaf[8] == '1' ? 1 : 0;
              const char *suf = leaf + 12;
              if (!strcmp(suf, "current") ||
                  !strcmp(suf, "rsvd.current"))
                  return snprintf(out, cap, "0\n");
              /* ark38: hugetlb.<size>.numa_stat 只读
               * (cgroup-v2.rst: total=<bytes> N0=<bytes>,
               * 单节点模型零记账同 current 0 单源) */
              if (!strcmp(suf, "numa_stat"))
                  return snprintf(out, cap,
                                  "total=0 N0=0\n"); /* ark38 */
              if (!strcmp(suf, "events") ||
                  !strcmp(suf, "events.local"))
                  return snprintf(out, cap, "max 0\n");
              { uint64_t hv = !strcmp(suf, "rsvd.max")
                    ? k->cg_child[idx].hugetlb_rsvd_max[hi]
                    : k->cg_child[idx].hugetlb_max[hi];
                if (hv == UINT64_MAX)
                    return snprintf(out, cap, "max\n");
                return snprintf(out, cap, "%llu\n",
                    (unsigned long long)hv); }
          }
          /* ark phase14: pids 面 (current 子树真计数,
           * peak 懒更新水位, events max 命中计数) */
          if (!strcmp(leaf, "pids.current") ||
              !strcmp(leaf, "pids.peak")) {
              int cur = uk_cg_subtree_members(k, idx);
              if ((uint32_t)cur > k->cg_child[idx].pids_peak)
                  k->cg_child[idx].pids_peak = (uint32_t)cur;
              return snprintf(out, cap, "%u\n",
                  !strcmp(leaf, "pids.current")
                      ? (uint32_t)cur
                      : k->cg_child[idx].pids_peak);
          }
          if (!strcmp(leaf, "pids.max")) {
              if (k->cg_child[idx].pids_max == UINT64_MAX)
                  return snprintf(out, cap, "max\n");
              return snprintf(out, cap, "%llu\n",
                  (unsigned long long)k->cg_child[idx].pids_max);
          }
          /* ark39: pids.events.local 本级 max 命中计数;
           * pids.events 层级面 = 子树 local 计数和
           * (后代命中计入祖先 events 不计入 local) */
          if (!strcmp(leaf, "pids.events.local"))
              return snprintf(out, cap, "max %llu\n",
                  (unsigned long long)
                  k->cg_child[idx].pids_events_local_max);
          if (!strcmp(leaf, "pids.events")) {
              uint64_t tot = 0; int ci;
              size_t rl = strlen(k->cg_child[idx].rel);
              for (ci = 0; ci < UK_NCG_CHILD; ci++) {
                  if (!k->cg_child[ci].used) continue;
                  if (!strncmp(k->cg_child[ci].rel,
                               k->cg_child[idx].rel, rl) &&
                      (k->cg_child[ci].rel[rl] == 0 ||
                       k->cg_child[ci].rel[rl] == '/'))
                      tot += k->cg_child[ci]
                                 .pids_events_local_max;
              }
              return snprintf(out, cap, "max %llu\n",
                  (unsigned long long)tot);
          }
          /* ark phase14: cpuset 面 (effective: cpus 未设
           * 模型 8 核 0-7, 已设取交集; mems 单节点 0) */
          if (!strcmp(leaf, "cpuset.cpus"))
              return uk_cg_fmt_list(k->cg_child[idx].cpuset_cpus,
                                    out, cap);
          if (!strcmp(leaf, "cpuset.cpus.effective"))
              return uk_cg_fmt_list(uk_cg_cpus_eff(k, idx),
                                    out, cap); /* ark37 */
          if (!strcmp(leaf, "cpuset.mems"))
              return uk_cg_fmt_list(k->cg_child[idx].cpuset_mems,
                                    out, cap);
          if (!strcmp(leaf, "cpuset.mems.effective"))
              return snprintf(out, cap, "0\n");
          if (!strcmp(leaf, "cpuset.cpus.exclusive"))
              return uk_cg_fmt_list(
                  k->cg_child[idx].cpuset_cpus_excl, out, cap);
          if (!strcmp(leaf,
                      "cpuset.cpus.exclusive.effective")) /* ark35 */
              return uk_cg_fmt_list(uk_cg_excl_eff(k, idx),
                                    out, cap);
          if (!strcmp(leaf, "cpuset.mems.exclusive"))
              return uk_cg_fmt_list(
                  k->cg_child[idx].cpuset_mems_excl, out, cap);
          if (!strcmp(leaf, "cpuset.cpus.partition")) {
              const char *err =
                  uk_cg_partition_err(k, idx, 0); /* ark36 */
              const char *nm =
                  k->cg_child[idx].cpuset_partition == 1
                      ? "root"
                  : k->cg_child[idx].cpuset_partition == 2
                      ? "isolated" : "member";
              return err
                  ? snprintf(out, cap, "%s invalid (%s)\n",
                             nm, err)
                  : snprintf(out, cap, "%s\n", nm);
          }
          if (!strcmp(leaf, "cpuset.sched_load_balance"))
              return snprintf(out, cap, "%u\n",
                  k->cg_child[idx].cpuset_sched_lb);
          if (!strcmp(leaf, "cpuset.memory_migrate"))
              return snprintf(out, cap, "%u\n",
                  k->cg_child[idx].cpuset_mem_migrate);
          if (!strcmp(leaf, "cpu.weight"))
              return snprintf(out, cap, "%u\n",
                              k->cg_child[idx].cpu_weight);
          /* ark phase12: weight.nice 同 weight 单源, nice
           * -20..19 映射表为 sched prio weight 缩放
           * (nice0=100) 模型近似, 读回最接近 nice。 */
          if (!strcmp(leaf, "cpu.weight.nice")) {
              static const uint16_t wt[40] = {
                  8668,7007,5516,4519,3544,2847,2271,1827,
                  1460,1164,932,744,596,479,381,305,244,194,
                  155,125,100,80,64,51,41,33,27,21,17,13,11,
                  8,7,5,4,4,3,2,2,1 };
              int bi = 20, i;
              uint32_t bw = 100, w = k->cg_child[idx].cpu_weight;
              for (i = 0; i < 40; i++) {
                  uint32_t d = w > wt[i] ? w - wt[i]
                                          : wt[i] - w;
                  uint32_t bd = w > bw ? w - bw : bw - w;
                  if (d * (uint32_t)bw < bd * (uint32_t)wt[i]) {
                      bi = i; bw = wt[i];
                  }
              }
              return snprintf(out, cap, "%d\n", bi - 20);
          }
          if (!strcmp(leaf, "cpu.max.burst"))
              return snprintf(out, cap, "%u\n",
                              k->cg_child[idx].cpu_burst);
          if (!strcmp(leaf, "cpu.idle"))
              return snprintf(out, cap, "%u\n",
                              k->cg_child[idx].cpu_idle);
          /* ark phase13: uclamp min 缺省 0.00, max 缺省
           * "max" (10000), 其余百分之一百分比形 */
          if (!strcmp(leaf, "cpu.uclamp.min"))
              return snprintf(out, cap, "%u.%02u\n",
                  k->cg_child[idx].cpu_uclamp_min / 100,
                  k->cg_child[idx].cpu_uclamp_min % 100);
          if (!strcmp(leaf, "cpu.uclamp.max")) {
              if (k->cg_child[idx].cpu_uclamp_max >= 10000)
                  return snprintf(out, cap, "max\n");
              return snprintf(out, cap, "%u.%02u\n",
                  k->cg_child[idx].cpu_uclamp_max / 100,
                  k->cg_child[idx].cpu_uclamp_max % 100);
          }
          if (!strcmp(leaf, "memory.oom.group"))
              return snprintf(out, cap, "%u\n",
                              k->cg_child[idx].mem_oom_group);
          if (!strcmp(leaf, "cpu.max")) {
              if (k->cg_child[idx].cpu_max_quota)
                  return snprintf(out, cap, "%u %u\n",
                      k->cg_child[idx].cpu_max_quota,
                      k->cg_child[idx].cpu_max_period);
              return snprintf(out, cap, "max %u\n",
                              k->cg_child[idx].cpu_max_period);
          }
          if (!strcmp(leaf, "io.weight"))
              return snprintf(out, cap, "%u\n",
                              k->cg_child[idx].io_weight);
          if (!strcmp(leaf, "io.max"))
              return snprintf(out, cap, "%s\n",
                              k->cg_child[idx].io_max);
          if (!strcmp(leaf, "io.stat")) return 0;
          /* ark phase18: io.latency/io.prio 登记行读回
           * (未登记读空, 同 io.cost 未登记口径; latency
           * miss/total 模型零计数不编造) */
          if (!strcmp(leaf, "io.latency")) {
              if (!k->cg_child[idx].io_latency[0]) return 0;
              return snprintf(out, cap, "%s miss=0 total=0\n",
                              k->cg_child[idx].io_latency);
          }
          if (!strcmp(leaf, "io.prio")) {
              if (!k->cg_child[idx].io_prio[0]) return 0;
              return snprintf(out, cap, "%s\n",
                              k->cg_child[idx].io_prio);
          }
          if (!strcmp(leaf, "memory.current"))
              return snprintf(out, cap, "0\n");
          /* ark phase18: events.local 本地计数面 (键同
           * events, 模型零记账同源不分叉) */
          if (!strcmp(leaf, "memory.events") ||
              !strcmp(leaf, "memory.events.local"))
              return snprintf(out, cap,
                  "low 0\nhigh 0\nmax 0\noom 0\n"
                  "oom_kill 0\noom_group_kill 0\n");
          /* ark phase18: numa_stat 单节点模型 (mems
           * effective 恒 0 同源, 逐节点键子集形) */
          if (!strcmp(leaf, "memory.numa_stat"))
              return snprintf(out, cap,
                  "anon N0=0\nfile N0=0\nkernel_stack N0=0\n"
                  "pagetables N0=0\nshmem N0=0\n"
                  "file_mapped N0=0\nfile_dirty N0=0\n"
                  "file_writeback N0=0\nswapcached N0=0\n"
                  "anon_thp N0=0\nfile_thp N0=0\n"
                  "shmem_thp N0=0\ninactive_anon N0=0\n"
                  "active_anon N0=0\ninactive_file N0=0\n"
                  "active_file N0=0\nunevictable N0=0\n"
                  "slab_reclaimable N0=0\n"
                  "slab_unreclaimable N0=0\nslab N0=0\n"
                  "workingset_refault_anon N0=0\n"
                  "workingset_refault_file N0=0\n"
                  "workingset_activate_anon N0=0\n"
                  "workingset_activate_file N0=0\n"
                  "workingset_restore_anon N0=0\n"
                  "workingset_restore_file N0=0\n"
                  "workingset_nodereclaim N0=0\n"
                  "pgfault N0=0\npgmajfault N0=0\n"
                  "pgrefill N0=0\npgscan N0=0\npgsteal N0=0\n"
                  "pgactivate N0=0\npgdeactivate N0=0\n"
                  "pglazyfree N0=0\npglazyfreed N0=0\n"
                  "thp_fault_alloc N0=0\n"
                  "thp_collapse_alloc N0=0\n");
          if (!strcmp(leaf, "memory.peak") ||
              !strcmp(leaf, "memory.swap.current") ||
              !strcmp(leaf, "memory.zswap.current") || /* ark33 */
              !strcmp(leaf, "memory.swap.peak"))
              return snprintf(out, cap, "0\n");
          if (!strcmp(leaf, "memory.stat"))
              return snprintf(out, cap,
                  "anon 0\nfile 0\nkernel 0\nkernel_stack 0\n"
                  "pagetables 0\nsec_pagetables 0\npercpu 0\n"
                  "sock 0\nvmalloc 0\nshmem 0\nzswap 0\n"
                  "zswapped 0\nfile_mapped 0\nfile_dirty 0\n"
                  "file_writeback 0\nswapcached 0\n"
                  "file_thp 0\nanon_thp 0\nshmem_thp 0\n"
                  "inactive_anon 0\nactive_anon 0\n"
                  "inactive_file 0\nactive_file 0\n"
                  "unevictable 0\nslab_reclaimable 0\n"
                  "slab_unreclaimable 0\nslab 0\n"
                  "workingset_refault_anon 0\n"
                  "workingset_refault_file 0\n"
                  "workingset_activate_anon 0\n"
                  "workingset_activate_file 0\n"
                  "workingset_restore_anon 0\n"
                  "workingset_restore_file 0\n"
                  "workingset_nodereclaim 0\n"
                  "pgfault 0\npgmajfault 0\n"
                  "pgrefill 0\npgscan 0\npgsteal 0\n"
                  "pgactivate 0\npgdeactivate 0\n"
                  "pglazyfree 0\npglazyfreed 0\n"
                  "thp_fault_alloc 0\nthp_collapse_alloc 0\n");
          if (!strcmp(leaf, "memory.swap.events"))
              return snprintf(out, cap,
                  "high 0\nmax 0\nfail 0\n");
          if (!strcmp(leaf, "memory.swap.max")) {
              if (k->cg_child[idx].mem_swap_max == UINT64_MAX)
                  return snprintf(out, cap, "max\n");
              return snprintf(out, cap, "%llu\n",
                  (unsigned long long)
                  k->cg_child[idx].mem_swap_max);
          }
          if (!strcmp(leaf, "memory.zswap.max")) { /* ark33 */
              if (k->cg_child[idx].mem_zswap_max == UINT64_MAX)
                  return snprintf(out, cap, "max\n");
              return snprintf(out, cap, "%llu\n",
                  (unsigned long long)
                  k->cg_child[idx].mem_zswap_max);
          }
          if (!strcmp(leaf, "memory.zswap.writeback"))
              return snprintf(out, cap, "%u\n",
                              k->cg_child[idx].mem_zswap_writeback);
          if (!strcmp(leaf, "memory.swap.high")) { /* ark34 */
              if (k->cg_child[idx].mem_swap_high == UINT64_MAX)
                  return snprintf(out, cap, "max\n");
              return snprintf(out, cap, "%llu\n",
                  (unsigned long long)
                  k->cg_child[idx].mem_swap_high);
          }
          if (!strncmp(leaf, "cpuset.", 7) ||
              !strncmp(leaf, "hugetlb.", 8) ||
              !strncmp(leaf, "misc.", 5) ||
              !strncmp(leaf, "rdma.", 5) ||
              !strncmp(leaf, "dmem.", 5) ||
              !strncmp(leaf, "pids.", 5)) /* ark phase22 */
              return -1; /* ark phase14 未知叶不冒充 */
          { uint64_t v = !strcmp(leaf, "memory.min")
                  ? k->cg_child[idx].mem_min
                  : !strcmp(leaf, "memory.low")
                  ? k->cg_child[idx].mem_low
                  : !strcmp(leaf, "memory.high")
                  ? k->cg_child[idx].mem_high
                  : k->cg_child[idx].mem_max;
            if (v == UINT64_MAX)
                return snprintf(out, cap, "max\n");
            return snprintf(out, cap, "%llu\n",
                            (unsigned long long)v); }
      } }
    return -1;
}
/* ark phase26: cgroup 核心 bool/int 写解析 (宿主
 * 7.0.0-58 实测 kstrtoint 口径): 前导空白/+/-/前导零
 * 可, 尾随空白已由调用方裁; 无数字/尾随垃圾 EINVAL,
 * 溢出 int 范围 ERANGE。值域判据由调用方 (kill 须 1,
 * freeze 须 0/1, max 须 >=0, 非法值 ERANGE 非 EINVAL,
 * 旧面一律 EINVAL 分叉销账)。 */
static int uk_cg_parse_int(const char *s, long long *out) {
    int neg = 0, nd = 0, ovf = 0;
    unsigned long long v = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '+' || *s == '-') { neg = *s == '-'; s++; }
    while (*s >= '0' && *s <= '9') {
        nd++;
        if (v > 300000000ull) ovf = 1;
        else v = v * 10 + (unsigned long long)(*s - '0');
        s++;
    }
    if (!nd || *s) return -UK_EINVAL;
    if (ovf || (!neg && v > 2147483647ull) ||
        (neg && v > 2147483648ull)) return -UK_ERANGE;
    *out = neg ? -(long long)v : (long long)v;
    return 0;
}
static int32_t uk_cgroup_write(uk_kernel *k, const char *guest,
                               const uint8_t *buf, uint32_t n) {
    char tmp[256]; size_t l = n < sizeof(tmp) - 1
        ? n : sizeof(tmp) - 1;
    int idx;
    const char *leaf;
    memcpy(tmp, buf, l); tmp[l] = 0;
    while (l && (tmp[l - 1] == '\n' || tmp[l - 1] == '\r' ||
                 tmp[l - 1] == ' ' || tmp[l - 1] == '\t'))
        tmp[--l] = 0;
    if (!uk_cg_parse(k, guest, &idx, &leaf) || !*leaf)
        return -UK_EROFS;
    if (!strcmp(leaf, "cgroup.subtree_control")) {
        uint16_t avail = uk_cg_ctrl_avail(k, idx); /* ark24 */
        uint16_t mask = idx < 0 ? k->cg_subtree
                               : k->cg_child[idx].subtree;
        char *s = tmp; int any = 0;
        while (*s) {
            char *tok; int i, on;
            while (*s == ' ' || *s == '\t' || *s == '\n') s++;
            if (!*s) break;
            tok = s;
            while (*s && *s != ' ' && *s != '\t' && *s != '\n')
                s++;
            if (*s) *s++ = 0;
            if (tok[0] != '+' && tok[0] != '-') return -UK_EINVAL;
            on = tok[0] == '+';
            /* ark phase25: perf_event 是 implicit controller
             * (cgroup-v2.rst; 宿主 7.0.0-58 实测 domain/
             * threaded/domain-invalid 三面同): 恒隐式启用,
             * 不入 cgroup.controllers/subtree_control 呈现,
             * 无第十控制器位、无常规接口文件 (perf_event.*
             * 不生成, 同名子 cgroup 可建)。名可识别:
             * -perf_event 成功无操作 (不改显式掩码),
             * +perf_event ENOENT (不在 controllers, 非
             * 未知名 EINVAL); 混合写原子不变 (mask 局部)。 */
            if (!strcmp(tok + 1, "perf_event")) {
                if (on) return -UK_ENOENT; /* ark phase25 */
                any = 1; continue;
            }
            for (i = 0; i < 9; i++) /* ark phase22 */
                if (!strcmp(tok + 1, uk_cg_ctrl_names[i])) break;
            if (i == 9) return -UK_EINVAL; /* 原子: 不变 */
            if (on && idx >= 0 &&
                uk_cg_domain_invalid(k, idx))
                return -95; /* ark phase24 invalid 不能启用 */
            if (on && !(avail & (1u << i)))
                return -UK_EINVAL; /* 不在 controllers */
            if (on) mask |= (uint16_t)(1u << i);
            else mask &= (uint16_t)~(1u << i);
            any = 1;
        }
        if (!any) return -UK_EINVAL;
        /* 父禁用而子已启用: EBUSY 原子不变 */
        { int i, c;
          uint16_t removed = (uint16_t)((idx < 0 ? k->cg_subtree /* ark22 */
              : k->cg_child[idx].subtree) & ~mask);
          size_t rl = idx < 0 ? 0
                              : strlen(k->cg_child[idx].rel);
          for (c = 0; removed && c < 16; c++) {
              if (!k->cg_child[c].used || c == idx) continue;
              if (idx >= 0 &&
                  (strncmp(k->cg_child[c].rel,
                           k->cg_child[idx].rel, rl) ||
                   k->cg_child[c].rel[rl] != '/'))
                  continue;
              /* 只查直接子级启用集 */
              { const char *rest = k->cg_child[c].rel +
                      (idx < 0 ? 0 : rl + 1);
                if (strchr(rest, '/')) continue; }
              if (k->cg_child[c].subtree & removed)
                  return -UK_EBUSY;
          }
          (void)i; }
        /* no internal process: 非根 domain 有成员且启用集
         * 非空拒绝 (threaded 豁免) */
        if (idx >= 0 && mask && !k->cg_child[idx].threaded &&
            uk_cg_populated(k, idx))
            return -UK_EBUSY;
        if (idx < 0) k->cg_subtree = mask;
        else k->cg_child[idx].subtree = mask;
        return (int32_t)n;
    }
    if (!strcmp(leaf, "cgroup.procs") ||
        !strcmp(leaf, "cgroup.threads")) {
        /* ark phase23: domain invalid 写 procs/threads
         * EOPNOTSUPP (宿主实测); threaded 写照常迁移。 */
        if (idx >= 0 && uk_cg_domain_invalid(k, idx))
            return -95;
        char *end; unsigned long v; int j;
        uk_proc *tgt = NULL;
        if (!tmp[0]) return -UK_EINVAL;
        v = strtoul(tmp, &end, 10);
        if (end == tmp || *end) return -UK_EINVAL;
        if (v == 0) tgt = uk_cur_proc(k); /* 0=自身 */
        else for (j = 0; j < UK_NPROC; j++)
            if (k->procs[j].used && k->procs[j].state != 3 &&
                (k->procs[j].pid == v ||
                 k->procs[j].ns_pid == v)) {
                tgt = &k->procs[j]; break;
            }
        if (!tgt) return -UK_ESRCH;
        if (tgt->cg_child == idx + 1) return (int32_t)n;
        /* no internal process: 目标已启用 subtree 且非
         * threaded 时进程不得入内 (根豁免) */
        if (idx >= 0 && k->cg_child[idx].subtree &&
            !k->cg_child[idx].threaded)
            return -UK_EBUSY;
        /* ark phase14/16: pids.max 迁移强制 (父启用 pids
         * 且目标不在子树内且子树任务+目标全部任务超限:
         * EAGAIN+events, 多线程进程按任务数计费不漏;
         * fork/clone 强制 phase15 已接线) */
        if (idx >= 0 &&
            (uk_cg_parent_subtree(k, idx) & 16u) &&
            k->cg_child[idx].pids_max != UINT64_MAX) {
            int inside = 0;
            if (tgt->cg_child > 0) {
                int ci = tgt->cg_child - 1;
                size_t rl = strlen(k->cg_child[idx].rel);
                if (ci < UK_NCG_CHILD && k->cg_child[ci].used &&
                    !strncmp(k->cg_child[ci].rel,
                             k->cg_child[idx].rel, rl) &&
                    (k->cg_child[ci].rel[rl] == 0 ||
                     k->cg_child[ci].rel[rl] == '/'))
                    inside = 1;
            }
            if (!inside &&
                (uint64_t)uk_cg_subtree_members(k, idx) +
                    (uint64_t)uk_cg_proc_tasks(k, tgt) >
                    k->cg_child[idx].pids_max) {
                k->cg_child[idx].pids_events_local_max++; /* ark39 */
                return -UK_EAGAIN;
            }
        }
        tgt->cg_child = idx + 1;
        uk_cg_pids_peak_touch(k, tgt); /* ark phase17 */
        return (int32_t)n;
    }
    if (!strcmp(leaf, "cgroup.max.descendants") ||
        !strcmp(leaf, "cgroup.max.depth")) {
        uint32_t *slot = !strcmp(leaf, "cgroup.max.descendants")
            ? (idx < 0 ? &k->cg_max_desc
                       : &k->cg_child[idx].max_desc)
            : (idx < 0 ? &k->cg_max_depth
                       : &k->cg_child[idx].max_depth);
        long long v; int e; /* ark phase26 */
        if (!strcmp(tmp, "max")) { *slot = 0; return (int32_t)n; }
        e = uk_cg_parse_int(tmp, &v);
        if (e) return e;
        if (v < 0) return -UK_ERANGE;
        /* INT_MAX 为 max 哨兵 (宿主实测写 2147483647
         * 读回 max), slot 0 同 max 不限。 */
        *slot = v == 2147483647ll ? 0 : (uint32_t)v + 1;
        return (int32_t)n;
    }
    if (idx < 0 && (!strcmp(leaf, "cgroup.type") ||
                    !strcmp(leaf, "cgroup.events") ||
                    !strcmp(leaf, "cgroup.freeze") ||
                    !strcmp(leaf, "cgroup.pressure") ||
                    !strcmp(leaf, "cgroup.stat.local") ||
                    !strcmp(leaf, "cgroup.stat") ||
                    !strcmp(leaf, "cgroup.controllers") ||
                    !strcmp(leaf, "cpu.stat") ||
                    !strcmp(leaf, "cpu.stat.local"))) /* ark28 */
        return -UK_EPERM; /* ark phase26/27 根写面 */
    if (!strcmp(leaf, "cgroup.events") ||
        !strcmp(leaf, "cgroup.stat") ||
        !strcmp(leaf, "cgroup.controllers") ||
        !strcmp(leaf, "cgroup.stat.local") ||
        !strcmp(leaf, "cpu.stat") ||
        !strcmp(leaf, "cpu.stat.local")) /* ark28 */
        return -UK_EINVAL; /* ark phase26/27 只读叶写 */
    if (idx >= 0 && !strcmp(leaf, "cgroup.pressure")) {
        long long v; int e = uk_cg_parse_int(tmp, &v);
        if (e) return e; /* ark phase27 */
        if (v != 0 && v != 1) return -UK_ERANGE;
        k->cg_child[idx].psi_off = (uint8_t)!v;
        return (int32_t)n;
    }
    if (idx >= 0 && !strcmp(leaf, "cgroup.type")) {
        if (!strcmp(tmp, "threaded")) {
            /* ark phase23: 子树 populated 转 threaded
             * EOPNOTSUPP (宿主实测本级/后代有成员皆然,
             * type 不变); 已 threaded 重写成功。 */
            if (!k->cg_child[idx].threaded &&
                uk_cg_populated(k, idx))
                return -95;
            /* ark phase24: 父为未 threaded domain 时,
             * 父启用 domain 控制器或有 populated domain
             * 子级则转换 EOPNOTSUPP (cgroup-v2.rst;
             * 根/ threaded 父/ domain-threaded 父豁免) */
            if (!k->cg_child[idx].threaded) {
                int pi = uk_cg_parent_idx(k, idx);
                if (pi >= 0 && !k->cg_child[pi].threaded &&
                    !uk_cg_domain_threaded(k, pi)) {
                    int c;
                    size_t prl = strlen(k->cg_child[pi].rel);
                    if (k->cg_child[pi].subtree &
                        (uint16_t)~UK_CG_THREADED_MASK)
                        return -95;
                    for (c = 0; c < 16; c++) {
                        const char *rest;
                        if (c == idx || !k->cg_child[c].used ||
                            k->cg_child[c].threaded) continue;
                        if (strncmp(k->cg_child[c].rel,
                                    k->cg_child[pi].rel, prl) ||
                            k->cg_child[c].rel[prl] != '/')
                            continue;
                        rest = k->cg_child[c].rel + prl + 1;
                        if (!strchr(rest, '/') &&
                            uk_cg_populated(k, c))
                            return -95;
                    }
                }
            }
            k->cg_child[idx].threaded = 1;
            return (int32_t)n;
        }
        if (!strcmp(tmp, "domain") &&
            !k->cg_child[idx].threaded &&
            !uk_cg_domain_invalid(k, idx)) /* ark phase23 */
            return (int32_t)n;
        return -UK_EINVAL; /* 单向, 不可回 domain */
    }
    if (idx >= 0 && !strcmp(leaf, "cgroup.freeze")) {
        long long v; int e = uk_cg_parse_int(tmp, &v);
        if (e) return e; /* ark phase26 */
        if (v != 0 && v != 1) return -UK_ERANGE;
        k->cg_child[idx].frozen = (uint8_t)v;
        uk_cg_frozen_sync(k); /* ark30 有效冻结边沿计时 */
        return (int32_t)n;
    }
    /* ark phase11/26: cgroup.kill 写 1 真发 SIGKILL 给
     * 子树全部成员 (含后代 cgroup); 解析/值域先于
     * threaded 判据 (宿主实测 threaded 0/2 ERANGE、
     * abc EINVAL、1 EOPNOTSUPP)。 */
    if (!strcmp(leaf, "cgroup.kill")) {
        int j; long long v; int e = uk_cg_parse_int(tmp, &v);
        if (e) return e;
        if (v != 1) return -UK_ERANGE;
        if (idx >= 0 && k->cg_child[idx].threaded)
            return -95; /* ark phase24 */
        size_t rl = idx < 0 ? 0 : strlen(k->cg_child[idx].rel);
        for (j = 0; j < UK_NPROC; j++) {
            int ci;
            if (!k->procs[j].used || k->procs[j].state == 3)
                continue;
            if (idx < 0) { uk_sig_send(k, &k->procs[j], 9);
                           continue; }
            if (k->procs[j].cg_child <= 0) continue;
            ci = k->procs[j].cg_child - 1;
            if (ci < UK_NCG_CHILD && k->cg_child[ci].used &&
                !strncmp(k->cg_child[ci].rel,
                         k->cg_child[idx].rel, rl) &&
                (k->cg_child[ci].rel[rl] == 0 ||
                 k->cg_child[ci].rel[rl] == '/'))
                uk_sig_send(k, &k->procs[j], 9);
        }
        return (int32_t)n;
    }
    /* ark phase13: memory.reclaim 只写触发面 (全 cgroup):
     * "<bytes>[KMGT] [swappiness=0..200]" 两 token 任意序,
     * 模型 current 恒 0, 请求 >0 回收不足 -EAGAIN,
     * 0 成功; 坏形/未知键 EINVAL。 */
    if (!strcmp(leaf, "memory.reclaim")) {
        char *s = tmp; int have_amt = 0;
        unsigned long long amt = 0;
        while (*s) {
            char *tok, *end;
            while (*s == ' ' || *s == '\t') s++;
            if (!*s) break;
            tok = s;
            while (*s && *s != ' ' && *s != '\t') s++;
            if (*s) *s++ = 0;
            if (!strncmp(tok, "swappiness=", 11)) {
                unsigned long long sw;
                if (!tok[11] || tok[11] == '-')
                    return -UK_EINVAL;
                sw = strtoull(tok + 11, &end, 10);
                if (end == tok + 11 || *end || sw > 200)
                    return -UK_EINVAL;
                continue;
            }
            if (have_amt || tok[0] == '-') return -UK_EINVAL;
            amt = strtoull(tok, &end, 10);
            if (end == tok) return -UK_EINVAL;
            if (*end) {
                int sh = (*end == 'K' || *end == 'k') ? 10
                    : (*end == 'M' || *end == 'm') ? 20
                    : (*end == 'G' || *end == 'g') ? 30
                    : (*end == 'T' || *end == 't') ? 40 : -1;
                if (sh < 0 || end[1]) return -UK_EINVAL;
                if (amt > (UINT64_MAX >> sh))
                    return -UK_EINVAL;
                amt <<= sh;
            }
            have_amt = 1;
        }
        if (!have_amt) return -UK_EINVAL;
        return amt ? -UK_EAGAIN : (int32_t)n;
    }
    /* ark phase13: io.cost.qos/model 根专属写面:
     * "MAJ:MIN k=v..." 单设备登记 (异设备 EINVAL 模型
     * 上限登记), 键/范围校验原子不变; 写参数 (非 ctrl)
     * 置 ctrl=user, ctrl=auto 恢复自动。只登记不真限流。 */
    if (!strcmp(leaf, "io.cost.qos") ||
        !strcmp(leaf, "io.cost.model")) {
        int is_qos = !strcmp(leaf, "io.cost.qos");
        char dev[24], *s = tmp, *tok, *end;
        /* 暂存副本, 全校验后提交 */
        uint8_t en = k->cg_iocost_enable;
        uint8_t user = is_qos ? k->cg_iocost_qos_user
                              : k->cg_iocost_model_user;
        uint32_t rp = k->cg_iocost_rpct, wp = k->cg_iocost_wpct;
        uint32_t mn = k->cg_iocost_min, mx = k->cg_iocost_max;
        uint64_t rl = k->cg_iocost_rlat, wl = k->cg_iocost_wlat;
        uint64_t par[6]; int any = 0, i;
        par[0] = k->cg_iocost_rbps; par[1] = k->cg_iocost_wbps;
        par[2] = k->cg_iocost_rseqiops;
        par[3] = k->cg_iocost_wseqiops;
        par[4] = k->cg_iocost_rrandiops;
        par[5] = k->cg_iocost_wrandiops;
        if (idx >= 0) return -UK_ENODEV;
        tok = s;
        while (*s && *s != ' ' && *s != '\t') s++;
        if (*s) *s++ = 0;
        { char *colon = strchr(tok, ':');
          unsigned long long a, b;
          if (!colon || colon == tok || !colon[1] ||
              strlen(tok) >= sizeof(dev)) return -UK_EINVAL;
          *colon = 0;
          a = strtoull(tok, &end, 10);
          if (end == tok || *end) return -UK_EINVAL;
          b = strtoull(colon + 1, &end, 10);
          if (end == colon + 1 || *end) return -UK_EINVAL;
          snprintf(dev, sizeof(dev), "%llu:%llu", a, b); }
        if (k->cg_iocost_dev[0] &&
            strcmp(k->cg_iocost_dev, dev))
            return -UK_EINVAL; /* 单设备模型上限 */
        if (!k->cg_iocost_dev[0]) { /* 首次登记缺省 */
            mn = 2500; mx = 40000;
        }
        while (*s) {
            char *eq, *val;
            while (*s == ' ' || *s == '\t') s++;
            if (!*s) break;
            tok = s;
            while (*s && *s != ' ' && *s != '\t') s++;
            if (*s) *s++ = 0;
            eq = strchr(tok, '=');
            if (!eq || eq == tok || !eq[1]) return -UK_EINVAL;
            *eq = 0; val = eq + 1; any = 1;
            if (!strcmp(tok, "ctrl")) {
                if (!strcmp(val, "auto")) user = 0;
                else if (!strcmp(val, "user")) user = 1;
                else return -UK_EINVAL;
                continue;
            }
            user = 1; /* 写参数置 user (文档口径) */
            if (is_qos && !strcmp(tok, "enable")) {
                if (!strcmp(val, "0")) en = 0;
                else if (!strcmp(val, "1")) en = 1;
                else return -UK_EINVAL;
            } else if (is_qos && (!strcmp(tok, "rpct") ||
                       !strcmp(tok, "wpct") ||
                       !strcmp(tok, "min") ||
                       !strcmp(tok, "max"))) {
                uint32_t pct;
                if (uk_cg_parse_pct(val, &pct))
                    return -UK_EINVAL;
                if (!strcmp(tok, "rpct")) {
                    if (pct > 10000) return -UK_EINVAL;
                    rp = pct;
                } else if (!strcmp(tok, "wpct")) {
                    if (pct > 10000) return -UK_EINVAL;
                    wp = pct;
                } else if (!strcmp(tok, "min")) {
                    if (pct < 100 || pct > 1000000)
                        return -UK_EINVAL;
                    mn = pct;
                } else {
                    if (pct < 100 || pct > 1000000)
                        return -UK_EINVAL;
                    mx = pct;
                }
            } else if (is_qos && (!strcmp(tok, "rlat") ||
                       !strcmp(tok, "wlat"))) {
                unsigned long long v;
                if (val[0] == '-') return -UK_EINVAL;
                v = strtoull(val, &end, 10);
                if (end == val || *end) return -UK_EINVAL;
                if (tok[0] == 'r') rl = v; else wl = v;
            } else if (!is_qos && !strcmp(tok, "model")) {
                if (strcmp(val, "linear")) return -UK_EINVAL;
            } else if (!is_qos) {
                static const char *const pk[6] = {
                    "rbps", "wbps", "rseqiops", "wseqiops",
                    "rrandiops", "wrandiops" };
                unsigned long long v;
                for (i = 0; i < 6; i++)
                    if (!strcmp(tok, pk[i])) break;
                if (i == 6 || val[0] == '-') return -UK_EINVAL;
                v = strtoull(val, &end, 10);
                if (end == val || *end) return -UK_EINVAL;
                par[i] = v;
            } else return -UK_EINVAL;
        }
        if (!any) return -UK_EINVAL;
        if (is_qos && mn > mx) return -UK_EINVAL;
        snprintf(k->cg_iocost_dev, sizeof(k->cg_iocost_dev),
                 "%s", dev);
        k->cg_iocost_enable = en;
        if (is_qos) k->cg_iocost_qos_user = user;
        else k->cg_iocost_model_user = user;
        k->cg_iocost_rpct = rp; k->cg_iocost_wpct = wp;
        k->cg_iocost_min = mn; k->cg_iocost_max = mx;
        k->cg_iocost_rlat = rl; k->cg_iocost_wlat = wl;
        k->cg_iocost_rbps = par[0]; k->cg_iocost_wbps = par[1];
        k->cg_iocost_rseqiops = par[2];
        k->cg_iocost_wseqiops = par[3];
        k->cg_iocost_rrandiops = par[4];
        k->cg_iocost_wrandiops = par[5];
        return (int32_t)n;
    }
    /* ark phase11: 控制器控制文件写面 (父未启用/根上
     * 已打开 fd 写回 ENODEV kernfs 撤销模型口径; 坏值
     * EINVAL 原子不变; 值只登记不真限流)。 */
    { int cb = uk_cg_ctrl_of_leaf(leaf);
      if (cb >= 0) {
          char *end;
          unsigned long long v;
          if (idx < 0 ||
              !(uk_cg_leaf_mask(k, idx) & (1u << cb)))
              return -UK_ENODEV; /* ark phase24 */
          /* ark phase20: misc.max 写面 (无已登记资源,
           * 任何资源名 EINVAL; 其余叶只读 EROFS) */
          if (!strncmp(leaf, "misc.", 5)) {
              if (strcmp(leaf, "misc.max"))
                  return -UK_EROFS;
              return -UK_EINVAL;
          }
          /* ark phase21: rdma.max 写面 (无 RDMA 设备,
           * 任何设备名 EINVAL; current 只读 EROFS) */
          if (!strncmp(leaf, "rdma.", 5)) {
              if (strcmp(leaf, "rdma.max"))
                  return -UK_EROFS;
              return -UK_EINVAL;
          }
          /* ark phase22: dmem.min/low/max 写面 (无已登记
           * 设备内存区域, 任何区域名 EINVAL; current
           * 只读 EROFS) */
          if (!strncmp(leaf, "dmem.", 5)) {
              if (strcmp(leaf, "dmem.min") &&
                  strcmp(leaf, "dmem.low") &&
                  strcmp(leaf, "dmem.max"))
                  return -UK_EROFS;
              return -UK_EINVAL;
          }
          /* ark phase19: hugetlb max/rsvd.max 写面
           * (字节/max, K/M/G/T 后缀同 memory 口径,
           * 坏形 EINVAL 原子不变; 其余叶只读 EROFS) */
          if (!strncmp(leaf, "hugetlb.", 8)) {
              int hi = leaf[8] == '1' ? 1 : 0;
              const char *suf = leaf + 12;
              uint64_t *slot;
              if (strcmp(suf, "max") &&
                  strcmp(suf, "rsvd.max"))
                  return -UK_EROFS;
              slot = !strcmp(suf, "rsvd.max")
                  ? &k->cg_child[idx].hugetlb_rsvd_max[hi]
                  : &k->cg_child[idx].hugetlb_max[hi];
              if (!strcmp(tmp, "max")) {
                  *slot = UINT64_MAX;
                  return (int32_t)n;
              }
              if (!tmp[0] || tmp[0] == '-') return -UK_EINVAL;
              v = strtoull(tmp, &end, 10);
              if (end == tmp) return -UK_EINVAL;
              if (*end) {
                  int sh = (*end == 'K' || *end == 'k') ? 10
                      : (*end == 'M' || *end == 'm') ? 20
                      : (*end == 'G' || *end == 'g') ? 30
                      : (*end == 'T' || *end == 't') ? 40 : -1;
                  if (sh < 0 || end[1]) return -UK_EINVAL;
                  if (v > (UINT64_MAX >> sh))
                      return -UK_EINVAL;
                  v <<= sh;
              }
              *slot = v;
              return (int32_t)n;
          }
          /* ark phase14: pids.max/peak 写面 */
          if (!strcmp(leaf, "pids.max")) {
              if (!strcmp(tmp, "max")) {
                  k->cg_child[idx].pids_max = UINT64_MAX;
                  return (int32_t)n;
              }
              if (!tmp[0] || tmp[0] == '-') return -UK_EINVAL;
              v = strtoull(tmp, &end, 10);
              if (end == tmp || *end) return -UK_EINVAL;
              k->cg_child[idx].pids_max = v;
              return (int32_t)n;
          }
          if (!strcmp(leaf, "pids.peak")) {
              if (strcmp(tmp, "0")) return -UK_EINVAL;
              k->cg_child[idx].pids_peak =
                  (uint32_t)uk_cg_subtree_members(k, idx);
              return (int32_t)n;
          }
          /* ark phase14: cpuset 写面 (list 校验原子不变;
           * cpus 与模型 0-7 交集空 EINVAL, mems 只认
           * 单节点 0, 空写清除) */
          if (!strcmp(leaf, "cpuset.cpus") ||
              !strcmp(leaf, "cpuset.mems") ||
              !strcmp(leaf, "cpuset.cpus.exclusive") ||
              !strcmp(leaf, "cpuset.mems.exclusive")) {
              uint64_t m, *slot =
                  !strcmp(leaf, "cpuset.cpus")
                      ? &k->cg_child[idx].cpuset_cpus
                  : !strcmp(leaf, "cpuset.mems")
                      ? &k->cg_child[idx].cpuset_mems
                  : !strcmp(leaf, "cpuset.cpus.exclusive")
                      ? &k->cg_child[idx].cpuset_cpus_excl
                      : &k->cg_child[idx].cpuset_mems_excl;
              int is_mem = strstr(leaf, "mems") != NULL;
              if (uk_cg_parse_list(tmp, &m)) return -UK_EINVAL;
              if (m && is_mem && m != 1ull) return -UK_EINVAL;
              if (m && !is_mem && !(m & 0xffull))
                  return -UK_EINVAL;
              *slot = m;
              return (int32_t)n;
          }
          if (!strcmp(leaf, "cpuset.cpus.partition")) {
              if (!strcmp(tmp, "member"))
                  k->cg_child[idx].cpuset_partition = 0;
              else if (!strcmp(tmp, "root"))
                  k->cg_child[idx].cpuset_partition = 1;
              else if (!strcmp(tmp, "isolated"))
                  k->cg_child[idx].cpuset_partition = 2;
              else return -UK_EINVAL;
              return (int32_t)n;
          }
          if (!strcmp(leaf, "cpuset.sched_load_balance") ||
              !strcmp(leaf, "cpuset.memory_migrate")) {
              if (strcmp(tmp, "0") && strcmp(tmp, "1"))
                  return -UK_EINVAL;
              if (leaf[7] == 's')
                  k->cg_child[idx].cpuset_sched_lb = tmp[0] == '1';
              else
                  k->cg_child[idx].cpuset_mem_migrate =
                      tmp[0] == '1';
              return (int32_t)n;
          }
          if (!strcmp(leaf, "cpu.weight") ||
              !strcmp(leaf, "io.weight")) {
              if (!tmp[0] || tmp[0] == '-') return -UK_EINVAL;
              v = strtoull(tmp, &end, 10);
              if (end == tmp || *end || v < 1 || v > 10000)
                  return -UK_EINVAL;
              if (leaf[0] == 'c')
                  k->cg_child[idx].cpu_weight = (uint32_t)v;
              else k->cg_child[idx].io_weight = (uint32_t)v;
              return (int32_t)n;
          }
          /* ark phase12: weight.nice 写同步 weight 单源 */
          if (!strcmp(leaf, "cpu.weight.nice")) {
              static const uint16_t wt[40] = {
                  8668,7007,5516,4519,3544,2847,2271,1827,
                  1460,1164,932,744,596,479,381,305,244,194,
                  155,125,100,80,64,51,41,33,27,21,17,13,11,
                  8,7,5,4,4,3,2,2,1 };
              long nv = strtol(tmp, &end, 10);
              if (end == tmp || *end || nv < -20 || nv > 19)
                  return -UK_EINVAL;
              k->cg_child[idx].cpu_weight = wt[nv + 20];
              return (int32_t)n;
          }
          if (!strcmp(leaf, "cpu.max.burst")) {
              if (!tmp[0] || tmp[0] == '-') return -UK_EINVAL;
              v = strtoull(tmp, &end, 10);
              if (end == tmp || *end || v > 1000000000ull ||
                  (k->cg_child[idx].cpu_max_quota &&
                   v > k->cg_child[idx].cpu_max_quota))
                  return -UK_EINVAL;
              k->cg_child[idx].cpu_burst = (uint32_t)v;
              return (int32_t)n;
          }
          if (!strcmp(leaf, "cpu.idle")) {
              if (strcmp(tmp, "0") && strcmp(tmp, "1"))
                  return -UK_EINVAL;
              k->cg_child[idx].cpu_idle = tmp[0] == '1';
              return (int32_t)n;
          }
          if (!strcmp(leaf, "cpu.max")) {
              char q[32], per[32]; int wl = 0;
              uint32_t quota, period =
                  k->cg_child[idx].cpu_max_period;
              if (sscanf(tmp, "%31s %31s%n", q, per, &wl) < 1 ||
                  (wl && tmp[wl] && tmp[wl] != ' '))
                  return -UK_EINVAL;
              if (!strcmp(q, "max")) quota = 0;
              else {
                  if (q[0] == '-') return -UK_EINVAL;
                  v = strtoull(q, &end, 10);
                  if (end == q || *end || v < 1000 ||
                      v > 1000000000ull) return -UK_EINVAL;
                  quota = (uint32_t)v;
              }
              if (sscanf(tmp, "%*31s %31s", per) == 1) {
                  if (per[0] == '-') return -UK_EINVAL;
                  v = strtoull(per, &end, 10);
                  if (end == per || *end || v < 1000 ||
                      v > 1000000) return -UK_EINVAL;
                  period = (uint32_t)v;
              }
              k->cg_child[idx].cpu_max_quota = quota;
              k->cg_child[idx].cpu_max_period = period;
              /* ark phase12: quota 降至 burst 以下钳 burst */
              if (quota && k->cg_child[idx].cpu_burst > quota)
                  k->cg_child[idx].cpu_burst = quota;
              return (int32_t)n;
          }
          if (!strcmp(leaf, "io.max")) {
              /* "MAJ:MIN|default k=v..." 形校验后整串登记 */
              char save[160]; char *s = tmp, *tok; int any = 0;
              if (strlen(tmp) >= sizeof(save))
                  return -UK_EINVAL;
              snprintf(save, sizeof(save), "%s", tmp);
              tok = s;
              while (*s && *s != ' ' && *s != '\t') s++;
              if (*s) *s++ = 0;
              if (strcmp(tok, "default")) {
                  char *colon = strchr(tok, ':');
                  if (!colon || colon == tok || !colon[1])
                      return -UK_EINVAL;
                  *colon = 0;
                  v = strtoull(tok, &end, 10);
                  if (end == tok || *end) return -UK_EINVAL;
                  v = strtoull(colon + 1, &end, 10);
                  if (end == colon + 1 || *end)
                      return -UK_EINVAL;
              }
              while (*s) {
                  char *eq;
                  while (*s == ' ' || *s == '\t') s++;
                  if (!*s) break;
                  tok = s;
                  while (*s && *s != ' ' && *s != '\t') s++;
                  if (*s) *s++ = 0;
                  eq = strchr(tok, '=');
                  if (!eq) return -UK_EINVAL;
                  *eq = 0;
                  if (strcmp(tok, "rbps") &&
                      strcmp(tok, "wbps") &&
                      strcmp(tok, "riops") &&
                      strcmp(tok, "wiops"))
                      return -UK_EINVAL;
                  if (strcmp(eq + 1, "max")) {
                      if (eq[1] == '-') return -UK_EINVAL;
                      v = strtoull(eq + 1, &end, 10);
                      if (end == eq + 1 || *end)
                          return -UK_EINVAL;
                  }
                  any = 1;
              }
              (void)any;
              snprintf(k->cg_child[idx].io_max,
                       sizeof(k->cg_child[idx].io_max),
                       "%s", save);
              return (int32_t)n;
          }
          /* ark phase18: io.latency "MAJ:MIN target=USEC"
           * / io.prio "MAJ:MIN class=CLASS prio=0..7"
           * 登记面 (cgroup-v2.rst io 形 clean-room):
           * 全校验后整行规范登记, 坏形 EINVAL 原子不变;
           * prio 部分更新保留另一字段 (缺省 class=
           * no-change/prio=0 模型口径); 只登记不真限流。 */
          if (!strcmp(leaf, "io.latency") ||
              !strcmp(leaf, "io.prio")) {
              int is_lat = !strcmp(leaf, "io.latency");
              char dev[24], *s = tmp, *tok;
              unsigned long long maj, minv;
              long long target = -1;
              char cls[24] = "no-change";
              long prio = 0;
              int any = 0;
              tok = s;
              while (*s && *s != ' ' && *s != '\t') s++;
              if (*s) *s++ = 0;
              { char *colon = strchr(tok, ':');
                if (!colon || colon == tok || !colon[1] ||
                    strlen(tok) >= sizeof(dev))
                    return -UK_EINVAL;
                *colon = 0;
                if (tok[0] == '-' || colon[1] == '-')
                    return -UK_EINVAL;
                maj = strtoull(tok, &end, 10);
                if (end == tok || *end) return -UK_EINVAL;
                minv = strtoull(colon + 1, &end, 10);
                if (end == colon + 1 || *end)
                    return -UK_EINVAL;
                snprintf(dev, sizeof(dev), "%llu:%llu",
                         maj, minv); }
              if (!is_lat && k->cg_child[idx].io_prio[0]) {
                  /* 部分更新: 先取已登记 class/prio */
                  const char *cp = strstr(
                      k->cg_child[idx].io_prio, "class=");
                  const char *pp = strstr(
                      k->cg_child[idx].io_prio, "prio=");
                  if (cp) sscanf(cp + 6, "%23s", cls);
                  if (pp) prio = strtol(pp + 5, NULL, 10);
              }
              while (*s) {
                  char *eq;
                  while (*s == ' ' || *s == '\t') s++;
                  if (!*s) break;
                  tok = s;
                  while (*s && *s != ' ' && *s != '\t') s++;
                  if (*s) *s++ = 0;
                  eq = strchr(tok, '=');
                  if (!eq || eq == tok || !eq[1])
                      return -UK_EINVAL;
                  *eq = 0; any = 1;
                  if (is_lat && !strcmp(tok, "target")) {
                      if (eq[1] == '-') return -UK_EINVAL;
                      v = strtoull(eq + 1, &end, 10);
                      if (end == eq + 1 || *end)
                          return -UK_EINVAL;
                      target = (long long)v;
                  } else if (!is_lat && !strcmp(tok, "class")) {
                      if (strcmp(eq + 1, "no-change") &&
                          strcmp(eq + 1, "promote-to-rt") &&
                          strcmp(eq + 1, "restrict-to-be"))
                          return -UK_EINVAL;
                      snprintf(cls, sizeof(cls), "%s", eq + 1);
                  } else if (!is_lat && !strcmp(tok, "prio")) {
                      char *e2;
                      long pv = strtol(eq + 1, &e2, 10);
                      if (e2 == eq + 1 || *e2 || pv < 0 ||
                          pv > 7) return -UK_EINVAL;
                      prio = pv;
                  } else return -UK_EINVAL;
              }
              if (!any || (is_lat && target < 0))
                  return -UK_EINVAL;
              if (is_lat)
                  snprintf(k->cg_child[idx].io_latency,
                      sizeof(k->cg_child[idx].io_latency),
                      "%s target=%lld", dev, target);
              else
                  snprintf(k->cg_child[idx].io_prio,
                      sizeof(k->cg_child[idx].io_prio),
                      "%s class=%s prio=%ld", dev, cls, prio);
              return (int32_t)n;
          }
          /* ark phase13: cpu.uclamp.min/max 百分比有理数
           * 或 "max"; >100 ERANGE, min>max / max<min
           * EINVAL 原子不变; 只登记不真调度 */
          if (!strcmp(leaf, "cpu.uclamp.min") ||
              !strcmp(leaf, "cpu.uclamp.max")) {
              uint32_t pct;
              int is_min = !strcmp(leaf, "cpu.uclamp.min");
              if (!strcmp(tmp, "max")) pct = 10000;
              else if (uk_cg_parse_pct(tmp, &pct))
                  return -UK_EINVAL;
              if (pct > 10000) return -UK_ERANGE;
              if (is_min &&
                  pct > k->cg_child[idx].cpu_uclamp_max)
                  return -UK_EINVAL;
              if (!is_min &&
                  pct < k->cg_child[idx].cpu_uclamp_min)
                  return -UK_EINVAL;
              if (is_min) k->cg_child[idx].cpu_uclamp_min = pct;
              else k->cg_child[idx].cpu_uclamp_max = pct;
              return (int32_t)n;
          }
          /* ark phase13: memory.oom.group 0/1 登记 */
          if (!strcmp(leaf, "memory.oom.group")) {
              if (strcmp(tmp, "0") && strcmp(tmp, "1"))
                  return -UK_EINVAL;
              k->cg_child[idx].mem_oom_group = tmp[0] == '1';
              return (int32_t)n;
          }
          /* ark33: memory.zswap.writeback 0/1 登记 */
          if (!strcmp(leaf, "memory.zswap.writeback")) {
              if (strcmp(tmp, "0") && strcmp(tmp, "1"))
                  return -UK_EINVAL;
              k->cg_child[idx].mem_zswap_writeback =
                  tmp[0] == '1';
              return (int32_t)n;
          }
          /* ark phase12: peak 写 0 重置水位 (模型 current
           * 恒 0; 真核 6.12 fd 局部重置未建模登记) */
          if (!strcmp(leaf, "memory.peak") ||
              !strcmp(leaf, "memory.swap.peak")) {
              if (strcmp(tmp, "0")) return -UK_EINVAL;
              return (int32_t)n;
          }
          if (!strncmp(leaf, "memory.", 7) &&
              strcmp(leaf, "memory.current") &&
              strcmp(leaf, "memory.events") &&
              strcmp(leaf, "memory.events.local") &&
              strcmp(leaf, "memory.numa_stat") && /* ark phase18 */
              strcmp(leaf, "memory.stat") &&
              strcmp(leaf, "memory.swap.current") &&
              strcmp(leaf, "memory.zswap.current") && /* ark33 */
              strcmp(leaf, "memory.swap.events")) {
              uint64_t *slot = !strcmp(leaf, "memory.min")
                  ? &k->cg_child[idx].mem_min
                  : !strcmp(leaf, "memory.low")
                  ? &k->cg_child[idx].mem_low
                  : !strcmp(leaf, "memory.high")
                  ? &k->cg_child[idx].mem_high
                  : !strcmp(leaf, "memory.swap.max")
                  ? &k->cg_child[idx].mem_swap_max
                  : !strcmp(leaf, "memory.zswap.max") /* ark33 */
                  ? &k->cg_child[idx].mem_zswap_max
                  : !strcmp(leaf, "memory.swap.high") /* ark34 */
                  ? &k->cg_child[idx].mem_swap_high
                  : &k->cg_child[idx].mem_max;
              if (!strcmp(tmp, "max")) {
                  if (slot == &k->cg_child[idx].mem_min ||
                      slot == &k->cg_child[idx].mem_low)
                      return -UK_EINVAL; /* min/low 无 max 形 */
                  *slot = UINT64_MAX;
                  return (int32_t)n;
              }
              if (!tmp[0] || tmp[0] == '-') return -UK_EINVAL;
              v = strtoull(tmp, &end, 10);
              if (end == tmp) return -UK_EINVAL;
              if (*end) {
                  int sh = (*end == 'K' || *end == 'k') ? 10
                      : (*end == 'M' || *end == 'm') ? 20
                      : (*end == 'G' || *end == 'g') ? 30
                      : (*end == 'T' || *end == 't') ? 40 : -1;
                  if (sh < 0 || end[1]) return -UK_EINVAL;
                  if (v > (UINT64_MAX >> sh)) return -UK_EINVAL;
                  v <<= sh;
              }
              *slot = v;
              return (int32_t)n;
          }
          return -UK_EROFS; /* current/events/stat 只读 */
      } }
    return -UK_EROFS;
}
/* ark phase10: mkdir/rmdir 子 cgroup 面 (uk_f_sys case34 /
 * unlinkat case35 调用)。返回 >=0 已处理 (0 成功/负 errno
 * 取反前), -100 非 cgroup 面回落既有路径。 */
static int uk_cg_leaf_known(const char *leaf, int is_root) {
    static const char *const root_leaves[] = {
        "cgroup.controllers", "cgroup.subtree_control",
        "cgroup.procs", "cgroup.threads", "cgroup.stat",
        "cgroup.max.descendants", "cgroup.max.depth",
        "cgroup.type", "cgroup.events", "cgroup.freeze",
        "cgroup.kill", /* ark phase11/26 */
        "cgroup.pressure", "cgroup.stat.local", "cpu.stat",
        "cpu.stat.local", /* ark28 */
        "memory.reclaim", "io.cost.qos", "io.cost.model",
        "misc.capacity", "dmem.capacity", /* ark phase22 */
        "cpuset.cpus.isolated", /* ark35 */
        "cpu.pressure", "memory.pressure", "io.pressure",
        "irq.pressure", NULL }; /* ark43 */
    static const char *const child_leaves[] = {
        "cgroup.controllers", "cgroup.subtree_control",
        "cgroup.procs", "cgroup.threads", "cgroup.stat",
        "cgroup.max.descendants", "cgroup.max.depth",
        "cgroup.type", "cgroup.events", "cgroup.freeze",
        "cgroup.kill", /* ark phase11 */
        "cgroup.pressure", "cgroup.stat.local", /* ark27 */
        "cpu.stat", "cpu.stat.local", /* ark28 */
        "cpu.pressure", "memory.pressure",
        "io.pressure", "irq.pressure", /* ark43 */
        "memory.reclaim", NULL }; /* ark phase13 */
    const char *const *t = is_root ? root_leaves : child_leaves;
    int i;
    for (i = 0; t[i]; i++) if (!strcmp(leaf, t[i])) return 1;
    return 0;
}
static int uk_cg_mkdir(uk_kernel *k, const char *guest) {
    const char *rel, *sl, *name;
    char parent[128];
    int i, depth = 1;
    if (strncmp(guest, "/sys/fs/cgroup/", 15)) return -100;
    rel = guest + 15;
    if (!*rel || strlen(rel) >= 128) return -UK_EINVAL;
    sl = strrchr(rel, '/');
    name = sl ? sl + 1 : rel;
    if (!*name || !strcmp(name, ".") || !strcmp(name, ".."))
        return -UK_EINVAL;
    if (uk_cg_find(k, rel) >= 0) return -UK_EEXIST;
    if (!sl && uk_cg_leaf_known(name, 1)) return -UK_EEXIST;
    if (sl) {
        int pi;
        snprintf(parent, sizeof(parent), "%.*s",
                 (int)(sl - rel), rel);
        pi = uk_cg_find(k, parent);
        if (pi < 0) return -UK_ENOENT;
        if (uk_cg_leaf_known(name, 0) &&
            uk_cg_find(k, rel) < 0) {
            /* 接口名与子目录同名冲突面: kernfs 同名 EEXIST,
             * 但 name 为接口叶时父下已有该文件 */
            return -UK_EEXIST;
        }
        /* ark phase11: 控制器叶文件存在 (祖父启用) 时同名
         * mkdir EEXIST; 未启用无此文件可建同名子 cgroup */
        { int cb = uk_cg_ctrl_of_leaf(name);
          if (cb >= 0 &&
              (uk_cg_leaf_mask(k, pi) & (1u << cb)))
              return -UK_EEXIST; } /* ark phase24 */
    }
    { const char *p;
      for (p = rel; *p; p++) if (*p == '/') depth++; }
    /* max.descendants/depth 沿祖先链真强制 (达限 EAGAIN,
     * ark31 宿主 7.0 实测, 旧面 ENOSPC 销账; 子表满
     * UK_NCG_CHILD(ark32 16->64) 仍 ENOSPC 模型容量面) */
    { int a;
      if (k->cg_max_desc &&
          uk_cg_descendants(k, -1) >= (int)(k->cg_max_desc - 1))
          return -UK_EAGAIN; /* ark31 */
      if (k->cg_max_depth &&
          depth > (int)(k->cg_max_depth - 1))
          return -UK_EAGAIN; /* ark31 */
      for (a = 0; a < UK_NCG_CHILD; a++) {
          size_t rl;
          int adepth = 1;
          const char *p;
          if (!k->cg_child[a].used) continue;
          rl = strlen(k->cg_child[a].rel);
          if (strncmp(rel, k->cg_child[a].rel, rl) ||
              rel[rl] != '/') continue;
          if (k->cg_child[a].max_desc &&
              uk_cg_descendants(k, a) >=
                  (int)(k->cg_child[a].max_desc - 1))
              return -UK_EAGAIN; /* ark31 */
          for (p = k->cg_child[a].rel; *p; p++)
              if (*p == '/') adepth++;
          if (k->cg_child[a].max_depth &&
              depth - adepth >
                  (int)(k->cg_child[a].max_depth - 1))
              return -UK_EAGAIN; /* ark31 */
      } }
    for (i = 0; i < UK_NCG_CHILD; i++) if (!k->cg_child[i].used) break;
    if (i == UK_NCG_CHILD) return -UK_ENOSPC;
    memset(&k->cg_child[i], 0, sizeof(k->cg_child[i]));
    snprintf(k->cg_child[i].rel, sizeof(k->cg_child[i].rel),
             "%s", rel);
    k->cg_child[i].used = 1;
    /* ark phase11: 控制器缺省 (删后重建回缺省) */
    k->cg_child[i].cpu_weight = 100;
    k->cg_child[i].cpu_max_period = 100000;
    k->cg_child[i].io_weight = 100;
    k->cg_child[i].mem_high = UINT64_MAX;
    k->cg_child[i].mem_max = UINT64_MAX;
    k->cg_child[i].mem_swap_max = UINT64_MAX; /* ark phase12 */
    k->cg_child[i].mem_zswap_max = UINT64_MAX; /* ark33 */
    k->cg_child[i].mem_zswap_writeback = 1;
    k->cg_child[i].mem_swap_high = UINT64_MAX; /* ark34 */
    k->cg_child[i].cpu_uclamp_max = 10000; /* ark phase13 */
    k->cg_child[i].pids_max = UINT64_MAX; /* ark phase14 */
    k->cg_child[i].hugetlb_max[0] = UINT64_MAX;
    k->cg_child[i].hugetlb_max[1] = UINT64_MAX;
    k->cg_child[i].hugetlb_rsvd_max[0] = UINT64_MAX;
    k->cg_child[i].hugetlb_rsvd_max[1] = UINT64_MAX; /* ark19 */
    k->cg_child[i].cpuset_sched_lb = 1; /* ark phase14 */
    snprintf(k->cg_child[i].io_max,
             sizeof(k->cg_child[i].io_max), "default");
    uk_cg_frozen_sync(k); /* ark30 冻结父下新建自创建计 */
    return 0;
}
static int uk_cg_rmdir(uk_kernel *k, const char *guest,
                       int removedir) {
    int idx;
    const char *leaf;
    if (strncmp(guest, "/sys/fs/cgroup/", 15)) return -100;
    if (!uk_cg_parse(k, guest, &idx, &leaf)) return -100;
    if (*leaf) { /* 接口文件不可 unlink/rmdir */
        int cb = uk_cg_ctrl_of_leaf(leaf); /* ark phase11 */
        /* ark phase27: pressure=0 时 PSI 叶不存在
         * (unlink ENOENT 宿主实测; mkdir 名仍保留
         * EEXIST 见 leaf_known)。 */
        if (idx >= 0 && k->cg_child[idx].psi_off &&
            (!strcmp(leaf, "cpu.pressure") ||
             !strcmp(leaf, "memory.pressure") ||
             !strcmp(leaf, "io.pressure") ||
             !strcmp(leaf, "irq.pressure"))) /* ark43 */
            return -UK_ENOENT;
        if (uk_cg_leaf_known(leaf, idx < 0) ||
            (cb >= 0 && idx >= 0 &&
             (uk_cg_leaf_mask(k, idx) & (1u << cb)))) /* ark24 */
            return removedir ? -UK_ENOTDIR : -UK_EPERM;
        return -100;
    }
    if (!removedir) return -UK_EISDIR;
    if (uk_cg_populated(k, idx) ||
        uk_cg_descendants(k, idx) > 0)
        return -UK_EBUSY; /* 有进程/子级不可删 */
    memset(&k->cg_child[idx], 0, sizeof(k->cg_child[idx]));
    return 0;
}

/* guest CPU 画像 Features 派生 (cpuinfo-profile): 与 auxv
 * AT_HWCAP/HWCAP2 同源——chip 预设走 runnable hwcap, 无预设
 * 走默认解释器画像 (SVE128/SME128, uk_f_exec.inc auxv 同口径);
 * 基线九词为解释器恒实现面 (旧 cpuinfo 硬编码面保留)。
 * 只呈现 guest 模拟画像, 不读宿主 cpuinfo/hwcap 冒充宿主;
 * 宿主真能力只走 UK_HW_CAPS(1065) 私有只读面。未知位少报
 * 不编造 Linux 名。返回写入长度 (不含 NUL)。 */
static int uk_cpuinfo_features(char *out, size_t cap) {
    /* ARM-INSN-EXTENSION phase1: 通用扩展名全映射 (公开
     * Linux UAPI hwcap 位号; 只呈现画像已宣称位, 基线九词
     * 在下方恒呈现不重复入表; 不含任何设备标识)。 */
    static const struct { int bit; const char *name; } h1[] = {
        {9, "fphp"}, {10, "asimdhp"}, {11, "cpuid"},
        {12, "asimdrdm"}, {13, "jscvt"}, {14, "fcma"},
        {15, "lrcpc"}, {16, "dcpop"}, {17, "sha3"},
        {18, "sm3"}, {19, "sm4"}, {20, "asimddp"},
        {21, "sha512"}, {22, "sve"}, {23, "asimdfhm"},
        {24, "dit"}, {25, "uscat"}, {26, "ilrcpc"},
        {27, "flagm"}, {28, "ssbs"}, {29, "sb"},
        {30, "paca"}, {31, "pacg"}, {37, "svef16mm"},
        {38, "sveeltperm"}, {39, "sveaes2"}, {40, "svebfscale"},
        {41, "sve2p2"}, {42, "sme2p2"},
    };
    static const struct { int bit; const char *name; } h2[] = {
        {0, "dcpodp"}, {1, "sve2"}, {2, "sveaes"},
        {3, "svepmull"}, {4, "svebitperm"}, {5, "svesha3"},
        {6, "svesm4"}, {7, "flagm2"}, {8, "frint"},
        {9, "svei8mm"}, {10, "svef32mm"}, {11, "svef64mm"},
        {12, "svebf16"}, {13, "i8mm"}, {14, "bf16"},
        {16, "rng"}, {17, "bti"}, {19, "ecv"}, {20, "afp"},
        {21, "rpres"}, {23, "sme"}, {24, "smei16i64"},
        {25, "smef64f64"}, {26, "smei8i32"}, {27, "smef16f32"},
        {28, "smeb16f32"}, {29, "smef32f32"}, {30, "smefa64"},
        {36, "sve2p1"}, {37, "sme2"}, {38, "sme2p1"},
        {41, "smeb16b16"}, {42, "smef16f16"}, {45, "sveb16b16"},
        {46, "lrcpc3"}, {58, "smef8f16"}, {59, "smef8f32"},
    };
    uint64_t hw = 0, hw2 = 0, s = 0, s2 = 0;
    int n; unsigned i;
    if (uk_guest_chip) {
        if (uk_chip_profile_runnable_hwcap(uk_guest_chip,
                                           &hw, &hw2, NULL))
            hw = hw2 = 0; /* 非法画像少报, 不虚报 */
    } else {
        (void)uk_arm64_sve_hwcap(0, 0, 0, &hw, &hw2);
        if (uk_arm64_sme_hwcap_pair(0, 0, &s, &s2) == 0) {
            hw |= s; hw2 |= s2;
        }
    }
    n = snprintf(out, cap,
        "fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics");
    for (i = 0; i < sizeof(h1) / sizeof(h1[0]) && n > 0 &&
                (size_t)n < cap; i++)
        if (hw & (1ull << h1[i].bit))
            n += snprintf(out + n, cap - (size_t)n, " %s", h1[i].name);
    for (i = 0; i < sizeof(h2) / sizeof(h2[0]) && n > 0 &&
                (size_t)n < cap; i++)
        if (hw2 & (1ull << h2[i].bit))
            n += snprintf(out + n, cap - (size_t)n, " %s", h2[i].name);
    return n;
}

/* DIRECT-EXEC-INIT20: /proc/<pid>/limits 生成 (Linux 形)。
 * 值走 uk_rlimit_get per-proc 单源 (prlimit64/getrlimit/
 * setrlimit 同表), RLIM_INFINITY 印 unlimited; q=NULL 为
 * 模拟 PID1 默认面。旧面叶面整缺 ENOENT、目录枚举无条目,
 * ulimit 改值在 proc 面不可核对。 */
static int uk_proc_limits_gen(uk_kernel *k, uk_proc *q,
                              char *out, size_t cap) {
    static const char *const names[16] = {
        "Max cpu time", "Max file size", "Max data size",
        "Max stack size", "Max core file size",
        "Max resident set", "Max processes", "Max open files",
        "Max locked memory", "Max address space",
        "Max file locks", "Max pending signals",
        "Max msgqueue size", "Max nice priority",
        "Max realtime priority", "Max realtime timeout" };
    static const char *const units[16] = {
        "seconds", "bytes", "bytes", "bytes", "bytes", "bytes",
        "processes", "files", "bytes", "bytes", "locks",
        "signals", "bytes", "", "", "us" };
    int n = snprintf(out, cap,
        "Limit                     Soft Limit           "
        "Hard Limit           Units\n");
    uint32_t res;
    for (res = 0; res < 16 && n >= 0 && (size_t)n < cap; res++) {
        uint64_t cur, max; char cs[24], ms[24];
        uk_rlimit_get(k, q, res, &cur, &max);
        if (cur == ~(uint64_t)0) snprintf(cs, sizeof(cs), "unlimited");
        else snprintf(cs, sizeof(cs), "%llu",
                      (unsigned long long)cur);
        if (max == ~(uint64_t)0) snprintf(ms, sizeof(ms), "unlimited");
        else snprintf(ms, sizeof(ms), "%llu",
                      (unsigned long long)max);
        n += snprintf(out + n, cap - (size_t)n,
                      "%-26s%-21s%-21s%s\n",
                      names[res], cs, ms, units[res]);
    }
    return n;
}

/* DIRECT-EXEC-INIT21: /proc/<pid>/statm 生成 (Linux 七字段
 * 页数: size resident shared text lib data dt)。与 maps
 * 叶面同源 k->maps 当前 mm: size=区域页和, resident=
 * 区域内 pg_state==1 页数 (无表时回 size 上界口径登记),
 * shared=shared 区域页, text=可执行页, data=可写私有页,
 * lib/dt 恒 0 同真内核。旧面整缺 ENOENT、枚举无条目。 */
static int uk_proc_statm_gen(uk_kernel *k, char *out, size_t cap) {
    unsigned long long size = 0, res = 0, shr = 0, txt = 0,
                       dat = 0;
    int mi;
    for (mi = 0; mi < UK_NMAP; mi++) {
        uk_mmap_region *m = &k->maps[mi];
        unsigned long long pg;
        uint32_t a;
        if (!m->used || !m->len) continue;
        pg = (m->len + UK_PG - 1) / UK_PG;
        size += pg;
        if (m->shared) shr += pg;
        if (m->prot & 4) txt += pg;
        if ((m->prot & 2) && !m->shared) dat += pg;
        if (k->pg_state) {
            for (a = m->addr; a < m->addr + m->len; a += UK_PG)
                if (a / UK_PG < UK_NPG &&
                    k->pg_state[a / UK_PG] == 1) res++;
        } else res += pg;
    }
    if (res > size) res = size;
    return snprintf(out, cap, "%llu %llu %llu %llu 0 %llu 0\n",
                    size, res, shr, txt, dat);
}

/* DIRECT-EXEC-INIT29: /proc/<pid>/smaps_rollup 生成。真内核形
 * 首行 start-end ---p 00000000 00:00 0 [rollup] + 二十二行
 * kB 汇总。数值 maps 表 + pg_state 驻留页同 statm 面单源:
 * 共享/私有 x 文件(file!=-1)/匿名(file==-1) x 可写脏/只读
 * 净分类 (dmabuf file==-4 计 Shmem); 单 mm 模型无跨进程
 * 共享计数, Pss=Rss 近似登记; Referenced=Rss (无页引用位
 * 模型); KSM/LazyFree/HugePages/Hugetlb/Swap/Locked 无对应
 * 机制恒 0。sim=1 模拟 PID1 全零形。 */
static int uk_proc_smaps_rollup_gen(uk_kernel *k, int sim,
                                    char *out, size_t cap) {
    unsigned long long sc = 0, sd = 0, pc = 0, pd = 0;
    unsigned long long anon = 0, file = 0, shmem = 0;
    unsigned long long dirty = 0, rss;
    uint32_t lo = 0, hi = 0;
    int mi;
    if (!sim) {
        for (mi = 0; mi < UK_NMAP; mi++) {
            uk_mmap_region *m = &k->maps[mi];
            unsigned long long pg = 0;
            uint32_t a;
            if (!m->used || !m->len) continue;
            if (!lo || m->addr < lo) lo = m->addr;
            if (m->addr + m->len > hi) hi = m->addr + m->len;
            if (k->pg_state) {
                for (a = m->addr; a < m->addr + m->len; a += UK_PG)
                    if (a / UK_PG < UK_NPG &&
                        k->pg_state[a / UK_PG] == 1) pg++;
            } else pg = (m->len + UK_PG - 1) / UK_PG;
            if (m->shared && (m->prot & 2)) sd += pg;
            else if (m->shared) sc += pg;
            else if (m->prot & 2) pd += pg;
            else pc += pg;
            if (m->file == -1) anon += pg;
            else if (m->file == -4) shmem += pg;
            else file += pg;
            if (m->prot & 2) dirty += pg;
        }
    }
    rss = sc + sd + pc + pd;
#define UK_ROLLUP_LINE(name, pages) \
    n += snprintf(out + n, cap - (size_t)n, \
                  "%-16s %8llu kB\n", name ":", \
                  (pages) * (UK_PG / 1024u))
    { int n = snprintf(out, cap,
            "%08x-%08x ---p 00000000 00:00 0 %26s\n",
            lo, hi, "[rollup]");
      UK_ROLLUP_LINE("Rss", rss);
      UK_ROLLUP_LINE("Pss", rss);
      UK_ROLLUP_LINE("Pss_Dirty", dirty);
      UK_ROLLUP_LINE("Pss_Anon", anon);
      UK_ROLLUP_LINE("Pss_File", file);
      UK_ROLLUP_LINE("Pss_Shmem", shmem);
      UK_ROLLUP_LINE("Shared_Clean", sc);
      UK_ROLLUP_LINE("Shared_Dirty", sd);
      UK_ROLLUP_LINE("Private_Clean", pc);
      UK_ROLLUP_LINE("Private_Dirty", pd);
      UK_ROLLUP_LINE("Referenced", rss);
      UK_ROLLUP_LINE("Anonymous", anon);
      UK_ROLLUP_LINE("KSM", 0);
      UK_ROLLUP_LINE("LazyFree", 0);
      UK_ROLLUP_LINE("AnonHugePages", 0);
      UK_ROLLUP_LINE("ShmemPmdMapped", 0);
      UK_ROLLUP_LINE("FilePmdMapped", 0);
      UK_ROLLUP_LINE("Shared_Hugetlb", 0);
      UK_ROLLUP_LINE("Private_Hugetlb", 0);
      UK_ROLLUP_LINE("Swap", 0);
      UK_ROLLUP_LINE("SwapPss", 0);
      UK_ROLLUP_LINE("Locked", 0);
      return n; }
#undef UK_ROLLUP_LINE
}

/* DIRECT-EXEC-INIT25: /proc/<pid>/oom_score 生成。真内核形
 * 基分 (驻留占比 x1000) + oom_score_adj 钳 0..2000,
 * adj=-1000 (OOM_SCORE_ADJ_MIN) 恒 0 不杀。驻留取 maps
 * pg_state 同 statm 面单源 (单实例 maps 模型, 他进程读
 * 同基分登记近似); adj 取 px 表单源。 */
static int uk_proc_oom_score_gen(uk_kernel *k, uint32_t pid,
                                 char *out, size_t cap) {
    unsigned long long res = 0, total = UK_NPG ? UK_NPG : 1;
    int mi, adj = uk_extra_oom_score_adj(k, pid), score;
    if (adj <= -1000) return snprintf(out, cap, "0\n");
    for (mi = 0; mi < UK_NMAP; mi++) {
        uk_mmap_region *m = &k->maps[mi]; uint32_t a;
        if (!m->used || !m->len) continue;
        if (k->pg_state) {
            for (a = m->addr; a < m->addr + m->len; a += UK_PG)
                if (a / UK_PG < UK_NPG &&
                    k->pg_state[a / UK_PG] == 1) res++;
        } else res += (m->len + UK_PG - 1) / UK_PG;
    }
    score = (int)(res * 1000 / total) + adj;
    if (score < 0) score = 0;
    if (score > 2000) score = 2000;
    return snprintf(out, cap, "%d\n", score);
}

/* DIRECT-EXEC-INIT22: /proc/<pid>/mountinfo 生成 (Linux 形
 * id parent major:minor root mountpoint options - fstype
 * source superopts)。与 /proc/mounts 同源枚举: 固定六面 +
 * 动态挂载表 live 项; parent 取最长前缀挂载点 (根 parent
 * 自身), 挂载点空白符八进制转义同真内核, bind 源只给
 * "bind" 不泄漏宿主路径 (同 mounts 面口径)。旧面整缺
 * ENOENT、枚举无条目。 */
static void uk_mountinfo_escape(const char *s, char *out, size_t cap) {
    size_t n = 0;
    for (; *s && n + 5 < cap; s++) {
        if (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\\')
            n += (size_t)snprintf(out + n, cap - n, "\\%03o",
                                  (unsigned char)*s);
        else out[n++] = *s;
    }
    out[n] = 0;
}
static int uk_proc_mountinfo_gen(uk_kernel *k, char *out, size_t cap) {
    static const struct { const char *pt, *fs; } fixed[6] = {
        { "/", "rootfs" }, { "/proc", "proc" },
        { "/sys", "sysfs" }, { "/dev/pts", "devpts" },
        { "/tmp", "tmpfs" }, { "/sys/fs/selinux", "selinuxfs" } };
    const char *pts[6 + UK_NMOUNT]; int ids[6 + UK_NMOUNT], np = 0;
    int n = 0, i, j;
    uk_automount_idle_sweep(k); /* 同 mounts 面: 到期先摘再列 */
    for (i = 0; i < 6; i++) { pts[np] = fixed[i].pt; ids[np++] = i + 1; }
    for (i = 0; i < UK_NMOUNT; i++)
        if (uk_mount_live(k, &k->mounts[i])) {
            pts[np] = k->mounts[i].guest; ids[np++] = 10 + i;
        }
    for (i = 0; i < np && n >= 0 && (size_t)n < cap; i++) {
        int parent = 1; size_t best = 0, plen = strlen(pts[i]);
        char esc[UK_PATH_CAP + 64];
        const char *fs, *src, *opts = "rw,relatime";
        char dyn_opts[64];
        for (j = 0; j < np; j++) {
            size_t l = strlen(pts[j]);
            if (j == i || l >= plen || l <= best) continue;
            if (!strncmp(pts[i], pts[j], l) &&
                (l == 1 || pts[i][l] == '/')) {
                parent = ids[j]; best = l;
            }
        }
        if (i == 0) parent = 1; /* 根 parent 自身 */
        uk_mountinfo_escape(pts[i], esc, sizeof(esc));
        if (i < 6) { fs = fixed[i].fs; src = fixed[i].fs; }
        else {
            uk_mount *m = NULL;
            for (j = 0; j < UK_NMOUNT; j++)
                if (10 + j == ids[i]) m = &k->mounts[j];
            fs = m->fstype[0] ? m->fstype : "none";
            src = m->is_tmpfs ? "tmpfs" : "bind";
            snprintf(dyn_opts, sizeof(dyn_opts), "%s,relatime%s%s%s",
                     m->readonly ? "ro" : "rw",
                     m->nosuid ? ",nosuid" : "",
                     m->nodev ? ",nodev" : "",
                     m->noexec ? ",noexec" : "");
            opts = dyn_opts;
        }
        n += snprintf(out + n, cap - (size_t)n,
            "%d %d 0:%d / %s %s - %s %s %s\n",
            ids[i], parent, ids[i], esc, opts, fs, src, opts);
    }
    return n;
}

/* DIRECT-EXEC-INIT30: /proc/<pid>/mountstats 生成 (Linux 形
 * device <src> mounted on <point> with fstype <fs> 每挂载
 * 一行)。与 /proc/mounts、mountinfo 同源枚举: 固定六面 +
 * 动态挂载表 live 项, 同序; bind 源只给 "bind" 不泄漏
 * 宿主路径 (同 mounts 面口径), 挂载点空白符八进制转义
 * 同 mountinfo。本树文件系统类型均无附加统计块 (NFS/
 * CIFS 等 per-fs stats 未建模登记)。旧面整缺 ENOENT、
 * 枚举无条目、写打开回落 memfs 假成功。 */
static int uk_proc_mountstats_gen(uk_kernel *k, char *out,
                                  size_t cap) {
    static const struct { const char *pt, *fs; } fixed[6] = {
        { "/", "rootfs" }, { "/proc", "proc" },
        { "/sys", "sysfs" }, { "/dev/pts", "devpts" },
        { "/tmp", "tmpfs" }, { "/sys/fs/selinux", "selinuxfs" } };
    int n = 0, i;
    uk_automount_idle_sweep(k); /* 同 mounts 面: 到期先摘再列 */
    for (i = 0; i < 6 && n >= 0 && (size_t)n < cap; i++)
        n += snprintf(out + n, cap - (size_t)n,
            "device %s mounted on %s with fstype %s\n",
            fixed[i].fs, fixed[i].pt, fixed[i].fs);
    for (i = 0; i < UK_NMOUNT && n >= 0 && (size_t)n < cap; i++) {
        char esc[UK_PATH_CAP + 64];
        if (!uk_mount_live(k, &k->mounts[i])) continue;
        uk_mountinfo_escape(k->mounts[i].guest, esc, sizeof(esc));
        n += snprintf(out + n, cap - (size_t)n,
            "device %s mounted on %s with fstype %s\n",
            k->mounts[i].is_tmpfs ? "tmpfs" : "bind", esc,
            k->mounts[i].fstype[0] ? k->mounts[i].fstype : "none");
    }
    return n;
}

/* rwd phase5: 文件条目对外显示路径单源 (maps/fd readlink
 * 同面)。已删隐藏名回原路径+" (deleted)"; memfd 合成名回
 * /memfd:<name> (deleted) (同 Linux); O_TMPFILE 合成名回
 * <dir>/#<条目> (deleted) 形, 均不泄漏 .uk-tmpfile 合成名
 * (旧面 readlink/maps 直显合成路径)。root_prefix 剥离同
 * 既有面。 */
static void uk_file_display_path(uk_kernel *k, int32_t fi,
                                 const char *root_prefix,
                                 char *out, size_t cap) {
    const char *mp = k->files[fi].path;
    size_t rl = root_prefix ? strlen(root_prefix) : 0;
    int deleted = 0;
    if (k->files[fi].is_memfd) {
        const char *nm = strstr(mp, "/.uk-tmpfile-memfd-");
        if (nm) {
            nm += strlen("/.uk-tmpfile-memfd-");
            while (*nm >= '0' && *nm <= '9') nm++;
            if (*nm == '-') nm++;
            snprintf(out, cap, "/memfd:%s (deleted)", nm);
            return;
        }
    }
    if (!strncmp(mp, "\001ukunlinked", 11)) {
        const char *colon = strchr(mp, ':');
        if (colon) { mp = colon + 1; deleted = 1; }
    }
    { const char *syn = strstr(mp, "/.uk-tmpfile-");
      if (syn) {
          snprintf(out, cap, "%.*s/#%d (deleted)",
                   (int)(syn - mp), mp, (int)fi);
          return;
      } }
    if (rl > 1 && !strncmp(mp, root_prefix, rl) && mp[rl] == '/')
        mp += rl;
    snprintf(out, cap, "%s%s", mp, deleted ? " (deleted)" : "");
}

/* DIRECT-EXEC-INIT23: /proc/<pid>/cgroup 生成 (Linux 形
 * hierarchy-id:controllers:path)。与挂载表同源: cgroup v1
 * 挂载逐层级一行 (id 槽位派生模型值, controllers 取挂载点
 * 末段, systemd 形 name= 末段保留 name= 前缀), 统一层级
 * 恒 0::/ (进程恒在 cgroup2 根, 无 cgroup 挂载同真内核
 * 无 v1 时的面; rootfs-boot 委托挂载 /sys/fs/cgroup 亦
 * 此行)。旧面整缺 ENOENT、枚举无条目, systemd/docker
 * 类工具读不到层级面。路径恒 /: 子 cgroup 归属未建模,
 * 不冒充委托子树。 */
static int uk_proc_cgroup_gen(uk_kernel *k, uk_proc *q,
                              char *out, size_t cap) {
    int n = 0, i;
    uk_automount_idle_sweep(k); /* 同 mounts 面: 到期先摘再列 */
    for (i = 0; i < UK_NMOUNT && n >= 0 && (size_t)n < cap; i++) {
        const char *base;
        if (!uk_mount_live(k, &k->mounts[i]) ||
            strcmp(k->mounts[i].fstype, "cgroup")) continue;
        base = strrchr(k->mounts[i].guest, '/');
        base = base && base[1] ? base + 1 : k->mounts[i].guest;
        if (!base[0] || strchr(base, ':')) continue;
        n += snprintf(out + n, cap - (size_t)n, "%d:%s:/\n",
                      10 + i, base);
    }
    if (n >= 0 && (size_t)n < cap) {
        /* ark phase10: 统一层级路径同成员面 (q=NULL 模拟
         * PID1 恒根) */
        if (q && q->cg_child > 0 && q->cg_child <= UK_NCG_CHILD &&
            k->cg_child[q->cg_child - 1].used)
            n += snprintf(out + n, cap - (size_t)n, "0::/%s\n",
                          k->cg_child[q->cg_child - 1].rel);
        else
            n += snprintf(out + n, cap - (size_t)n, "0::/\n");
    }
    return n;
}

/* procfs 生成内容 (open 时快照, <=8KiB)。返回长度或 -1 非生成文件。
 * 网络视图/DNS 面委托 uk_netview_gen (接线点 3/6)。 */
static int uk_procfs_gen_canon36(uk_kernel *k, const char *guest,
                                 char *out, size_t cap);
static int uk_procfs_gen(uk_kernel *k, const char *guest, char *out,
                         size_t cap) {
    /* linux_kernel phase36: 编码形 (dirfd 换根) 直达合成
     * 正典不吃盖住判定; 视图形被同名挂载盖住时生成面
     * 让行挂载内容。 */
    char canon36[UK_PATH_CAP];
    if (uk_synth_decode(guest, canon36, sizeof(canon36)))
        return uk_procfs_gen_canon36(k, canon36, out, cap);
    if (uk_synth_covered(k, guest)) return -1;
    return uk_procfs_gen_canon36(k, guest, out, cap);
}
static int uk_procfs_gen_canon36(uk_kernel *k, const char *guest,
                                 char *out, size_t cap) {
    uk_proc *p = uk_cur_proc(k);
    { int nv = uk_netview_gen(k, guest, out, cap);
      if (nv >= 0) return nv; }
    { int sc = uk_secore_gen(k, guest, out, cap); /* SELinux 本体 */
      if (sc >= 0) return sc; }
    if (!strcmp(guest, "/proc/modules")) /* phase23 模块登记同源 */
        return uk_modules_gen(k, out, cap);
    { /* phase17: fdinfo/<n> 生成 (pos=fd off, flags 八进制同
       * 真内核形, mnt_id/ino 为模型值与目录枚举 ino 同源);
       * 未用 fd/异视图恒 -1 ENOENT, 目录形不在此面。 */
      int fdi; uk_proc *q = uk_proc_fdinfo_parse(k, guest, &fdi);
      if (q && fdi >= 0) {
          uk_fd *f = &uk_proc_fd_tab(k, q)[fdi];
          int n;
          if (!f->used) return -1;
          n = snprintf(out, cap,
              "pos:\t%u\nflags:\t%02o\nmnt_id:\t1\nino:\t%llu\n",
              f->off, f->flags | ((f->flags & 0x200000u) ? 0u : 0x8000u),
              650ull + (unsigned long long)fdi); /* fuzz phase2: fdinfo flags 同 F_GETFL 带 O_LARGEFILE */
          /* phase19: 类型专属行 (宿主 Linux 形实测钉版;
           * eventfd-id/ino/sdev 为模型值同 mnt_id 口径,
           * pipe/socket/普通文件无专属行不虚构)。 */
          if (n > 0 && (size_t)n < cap &&
              f->kind == UK_FD_EVENTFD && f->obj >= 0 &&
              f->obj < UK_NEVENTFD && k->eventfds[f->obj].used)
              n += snprintf(out + n, cap - (size_t)n,
                  "eventfd-count: %16llu\neventfd-id: %d\n"
                  "eventfd-semaphore: %d\n",
                  (unsigned long long)k->eventfds[f->obj].counter,
                  f->obj + 1, k->eventfds[f->obj].semaphore ? 1 : 0);
          else if (n > 0 && (size_t)n < cap &&
                   f->kind == UK_FD_EPOLL && f->obj >= 0 &&
                   f->obj < UK_NEPOLL && k->epolls[f->obj].used) {
              int i;
              for (i = 0; i < k->epolls[f->obj].n &&
                          (size_t)n < cap; i++) {
                  uk_epoll_ent *e = &k->epolls[f->obj].ent[i];
                  uk_fd *tab = uk_proc_fd_tab(k, q);
                  uint32_t tpos = (e->fd >= 0 && e->fd < UK_NFD &&
                                   tab[e->fd].used) ? tab[e->fd].off : 0;
                  n += snprintf(out + n, cap - (size_t)n,
                      "tfd: %8d events: %8x data: %16llx "
                      " pos:%u ino:%llx sdev:0\n",
                      e->fd, e->events,
                      (unsigned long long)e->data, tpos,
                      650ull + (unsigned long long)(e->fd > 0 ? e->fd : 0));
              }
          } else if (n > 0 && (size_t)n < cap)
              n += uk_extra_fdinfo(k, f, out + n, cap - (size_t)n);
          return n;
      } }
    { int sm = uk_sys_module_gen(k, guest, out, cap); /* phase24 */
      if (sm >= 0) return sm; }
    { int pw = uk_power_gen(k, guest, out, cap); /* ark phase6 */
      if (pw >= 0) return pw; }
    { int ps = uk_psi_gen(k, guest, out, cap); /* ark phase7 */
      if (ps >= 0) return ps; }
    { int ic = uk_incfs_gen(guest, out, cap); /* ark44 */
      if (ic >= 0) return ic; }
    { int kn = uk_kernel_gen(k, guest, out, cap); /* ark45 */
      if (kn >= 0) return kn; }
    { int cg = uk_cgroup_gen(k, guest, out, cap); /* ark phase9 */
      if (cg >= 0 || cg == -95 || cg == -22)
          return cg; /* ark phase23/26 */ }
    if (!strcmp(guest, "/proc/version"))
        return snprintf(out, cap,
            "Linux version %s-gki (ukernel) #1 SMP PREEMPT aarch64\n",
            k->prof ? k->prof->kernel : "0.0");
    if (!strcmp(guest, "/proc/loadavg")) {
        /* Linux内核 phase4: 三窗为 calc_load EMA 定点值
         * (LOAD_INT/LOAD_FRAC 口径), running/total/lastpid 仍
         * guest 进程表真值。 */
        unsigned r, t, lp; uint32_t av[3]; uk_guest_load(k, &r, &t, &lp);
        uk_load_sample(k, av);
        if (p && p->ns_pid) { /* phase13 lastpid ns 视图 */
            int j; lp = 1;
            for (j = 0; j < UK_NPROC; j++)
                if (k->procs[j].used && k->procs[j].ns_pid > lp)
                    lp = k->procs[j].ns_pid;
        }
        return snprintf(out, cap,
            "%u.%02u %u.%02u %u.%02u %u/%u %u\n",
            av[0] >> 11, ((av[0] & 2047) * 100) >> 11,
            av[1] >> 11, ((av[1] & 2047) * 100) >> 11,
            av[2] >> 11, ((av[2] & 2047) * 100) >> 11, r, t, lp);
    }
    if (!strcmp(guest, "/proc/schedstat")) /* INIT33 */
        return uk_extra_schedstat_global_gen(out, cap);
    if (!strcmp(guest, "/proc/stat")) {
        unsigned r, t, lp, ci; int n = 0;
        struct timespec rt, mt; long long btime = 0;
        uk_guest_load(k, &r, &t, &lp);
        if (!clock_gettime(CLOCK_REALTIME, &rt) &&
            !clock_gettime(CLOCK_MONOTONIC, &mt))
            btime = (long long)rt.tv_sec - (long long)mt.tv_sec;
        /* cpu 时间以 guest 步数折算 ticks (与 times(153) 同源近似) */
        n += snprintf(out + n, cap - (size_t)n,
            "cpu  %llu 0 %llu 0 0 0 0 0 0 0\n",
            (unsigned long long)(k->steps / 1000),
            (unsigned long long)(k->steps / 1000));
        for (ci = 0; ci < uk_guest_cpus && n > 0 && (size_t)n < cap; ci++)
            n += snprintf(out + n, cap - (size_t)n,
                "cpu%u %llu 0 %llu 0 0 0 0 0 0 0\n", ci,
                (unsigned long long)(k->steps / 1000 / uk_guest_cpus),
                (unsigned long long)(k->steps / 1000 / uk_guest_cpus));
        n += snprintf(out + n, cap - (size_t)n,
            "intr 0\nctxt %llu\nbtime %lld\nprocesses %u\n"
            "procs_running %u\nprocs_blocked 0\n",
            (unsigned long long)(k->steps / 1000), btime, t, r);
        return n;
    }
    if (!strncmp(guest, "/proc/sys/kernel/", 17)) {
        const char *leaf = guest + 17;
        const char *rel = k->prof ? k->prof->kernel : "0.0";
        if (!strcmp(leaf, "ostype"))
            return snprintf(out, cap, "Linux\n");
        if (!strcmp(leaf, "osrelease"))
            return snprintf(out, cap, "%s-gki\n", rel);
        if (!strcmp(leaf, "version"))
            return snprintf(out, cap,
                "#1 SMP PREEMPT aarch64 (ukernel)\n");
        if (!strcmp(leaf, "hostname"))
            return snprintf(out, cap, "%s\n", uk_extra_hostname(k));
        if (!strcmp(leaf, "domainname"))
            return snprintf(out, cap, "%s\n", uk_extra_domainname(k));
        if (!strcmp(leaf, "pid_max")) { /* phase7 可写 */
            uk_sysctl_defaults(k);
            return snprintf(out, cap, "%d\n", k->sysctl_pid_max); }
        /* Linux内核 phase5: 与 guest 表同源真上限, 只读不编造:
         * threads-max=UK_NPROC 进程表, cap_last_cap=40 (capability
         * 全集 UK_CAP_FULL_HI 9 位 -> 32+9-1), ngroups_max=32
         * (uk_proc.groups[32] 补充组表)。 */
        if (!strcmp(leaf, "threads-max")) {
            uk_sysctl_defaults(k);
            return snprintf(out, cap, "%d\n", k->sysctl_threads_max); }
        if (!strcmp(leaf, "random/boot_id")) {
            uk_sysctl_defaults(k);
            return snprintf(out, cap, "%s\n", k->sysctl_boot_id); }
        if (!strcmp(leaf, "cap_last_cap"))
            return snprintf(out, cap, "40\n");
        if (!strcmp(leaf, "ngroups_max"))
            return snprintf(out, cap, "32\n");
        return -1;
    }
    if (!strncmp(guest, "/proc/sys/vm/", 13)) {
        /* Linux内核 phase4: sys/vm 基础项。swappiness/overcommit
         * 为可写 sysctl 状态; max_map_count = guest mmap 表真
         * 上限 (UK_NMAP), 只读。 */
        const char *leaf = guest + 13;
        uk_sysctl_defaults(k);
        if (!strcmp(leaf, "swappiness"))
            return snprintf(out, cap, "%d\n", k->sysctl_swappiness);
        if (!strcmp(leaf, "overcommit_memory"))
            return snprintf(out, cap, "%d\n", k->sysctl_overcommit_mem);
        if (!strcmp(leaf, "overcommit_ratio"))
            return snprintf(out, cap, "%d\n", k->sysctl_overcommit_ratio);
        if (!strcmp(leaf, "max_map_count"))
            return snprintf(out, cap, "%d\n", UK_NMAP);
        return -1;
    }
    if (!strncmp(guest, "/proc/sys/fs/", 13)) {
        /* Linux内核 phase4: sys/fs 基础项。nr_open = guest fd 表
         * 真上限 (UK_NFD); file-nr/inode-nr 为已分配真计数
         * (ofd 表/memfs 表 used 数) + 上限, 只读。 */
        const char *leaf = guest + 13; int j; unsigned used = 0;
        if (!strcmp(leaf, "nr_open"))
            return snprintf(out, cap, "%d\n", UK_NFD);
        if (!strcmp(leaf, "file-max")) { /* phase6 可写下调 */
            uk_sysctl_defaults(k);
            return snprintf(out, cap, "%d\n", k->sysctl_file_max); }
        if (!strcmp(leaf, "lease-break-time")) { /* guest phase55 */
            uk_sysctl_defaults(k);
            return snprintf(out, cap, "%d\n",
                            k->sysctl_lease_break_time); }
        if (!strcmp(leaf, "file-nr")) {
            uk_sysctl_defaults(k);
            for (j = 0; j < UK_NFD; j++) if (k->ofds[j].used) used++;
            return snprintf(out, cap, "%u\t0\t%d\n", used,
                            k->sysctl_file_max);
        }
        if (!strcmp(leaf, "inode-nr")) {
            if (k->files)
                for (j = 0; j < k->file_cap; j++)
                    if (k->files[j].used) used++;
            return snprintf(out, cap, "%u\t%d\n", used, UK_NFILE_MAX);
        }
        return -1;
    }
    if (!strcmp(guest, "/proc/cmdline"))
        return snprintf(out, cap, "ukernel rootfs=%s console=tty0\n",
                        k->rootfs_host[0] ? "overlay" : "memfs");
    if (!strcmp(guest, "/proc/cpuinfo")) {
        /* phase70: processor 数与 online 集同源。
         * cpuinfo-profile: Features 按能力画像 runnable hwcap
         * 同源派生 (uk_cpuinfo_features), Hardware 明示
         * simulated guest profile——模拟画像面, 不冒充宿主
         * SoC/核数, 不泄漏宿主路径; 宿主真能力只读面为
         * UK_HW_CAPS(1065), 不进 cpuinfo。 */
        int n = 0; unsigned ci; char feat[512];
        uk_cpuinfo_features(feat, sizeof(feat));
        for (ci = 0; ci < uk_guest_cpus && n >= 0 && (size_t)n < cap; ci++)
            n += snprintf(out + n, cap - (size_t)n,
                "processor\t: %u\nmodel name\t: ARMv8 Processor rev 0 (v8l)\n"
                "Features\t: %s\n"
                "CPU architecture: 8\n"
                "Hardware\t: ukernel arm64-v8a simulated guest profile%s%s\n"
                "ukernel_cpuinfo\t: guest-simulated-profile (NOT host hardware; "
                "single-core generic ARMv8; real SoC/CPU/GPU via SeltranShell sysinfo)\n%s",
                ci, feat, uk_guest_chip ? " chip=" : "",
                uk_guest_chip ? uk_guest_chip->name : "",
                ci + 1 < uk_guest_cpus ? "\n" : "");
        return n;
    }
    if (!strncmp(guest, "/sys/devices/system/cpu/", 24)) {
        /* phase71: sysconf(_SC_NPROCESSORS_ONLN/CONF) 的 sysfs
         * 面与 online/possible 同源 (glibc 读 online/possible)。
         * online=guest_cpus, possible/present=芯片预设总核数
         * (无预设时 =online)。范围形 "0" / "0-N"。 */
        const char *leaf = guest + 24;
        unsigned cnt;
        if (!strcmp(leaf, "online")) cnt = uk_guest_cpus;
        else if (!strcmp(leaf, "possible") ||
                 !strcmp(leaf, "present"))
            cnt = uk_guest_possible_cpus();
        else return -1;
        if (!cnt) return -1;
        return cnt == 1 ? snprintf(out, cap, "0\n")
                        : snprintf(out, cap, "0-%u\n", cnt - 1);
    }
    if (!strcmp(guest, "/proc/meminfo"))
        return snprintf(out, cap,
            "MemTotal:       %u kB\nMemFree:          %u kB\n"
            "MemAvailable:     %u kB\n",
            UK_MEM / 1024,
            (UK_MEM - k->brk_cur) / 1024, (UK_MEM - k->brk_cur) / 1024);
    if (!strcmp(guest, "/proc/uptime")) {
        struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
        return snprintf(out, cap, "%lld.00 0.00\n", (long long)ts.tv_sec);
    }
    if (!strcmp(guest, "/proc/mounts")) {
        int n;
        uk_automount_idle_sweep(k); /* phase9: 到期先摘再列 */
        n = snprintf(out, cap,
            "rootfs / rootfs rw 0 0\nproc /proc proc rw 0 0\n"
            "sysfs /sys sysfs rw 0 0\ndevpts /dev/pts devpts rw 0 0\n"
            "tmpfs /tmp tmpfs rw 0 0\n"
            "selinuxfs /sys/fs/selinux selinuxfs rw 0 0\n");
        int i;
        for (i = 0; i < UK_NMOUNT && n > 0 && (size_t)n < cap; i++)
            if (uk_mount_live(k, &k->mounts[i]))
                n += snprintf(out + n, cap - (size_t)n,
                    "%s %s %s %s%s%s%s 0 0\n",
                    k->mounts[i].is_tmpfs ? "tmpfs" : "bind", /* EXEC-PATH-fix: 不泄漏 bind 宿主源路径 */
                    k->mounts[i].guest, k->mounts[i].fstype,
                    k->mounts[i].readonly ? "ro" : "rw",
                    k->mounts[i].nosuid ? ",nosuid" : "",
                    k->mounts[i].nodev ? ",nodev" : "",
                    k->mounts[i].noexec ? ",noexec" : "");
        return n;
    }
    if (!strncmp(guest, "/proc/self/", 11) ||
        !strncmp(guest, "/proc/thread-self/", 18) ||
        (guest[6] && strchr(guest + 6, '/') &&
         atoi(guest + 6) > 0)) {
        const char *leaf = strrchr(guest, '/') + 1;
        uint32_t pid = !strncmp(guest, "/proc/self/", 11) ||
                       !strncmp(guest, "/proc/thread-self/", 18)
                       ? p->pid : (uint32_t)atoi(guest + 6);
        /* phase13: /proc/<id> 按调用者视图查找, ns 内全局号
         * 不可达 (此前全局号优先命中泄漏); self 恒自身。
         * phase15: task/<tid> 叶面与 thread-self 叶面, Pid/
         * stat 首字段为 tid 视图 (旧面 strrchr 误落主进程,
         * thread-self 恒 ENOENT); task 形校验不过恒 -1。 */
        uk_proc *q = NULL;
        uint32_t tid_view = 0;
        if (uk_proc_task_form(guest)) {
            q = uk_proc_task_parse(k, guest, &tid_view, &leaf);
            if (!q || !leaf[0] || !strcmp(leaf, "fd") ||
                !strcmp(leaf, "fdinfo")) return -1; /* phase17 */
            pid = q->pid;
        } else if (!strncmp(guest, "/proc/thread-self/", 18)) {
            if (strchr(guest + 18, '/')) return -1;
            q = p; leaf = guest + 18;
            tid_view = uk_view_tid(k, p,
                                   uk_tls_tid ? uk_tls_tid : p->pid);
        } else {
            q = !strncmp(guest, "/proc/self/", 11)
                ? p : uk_proc_lookup_path(k, pid);
            if (q) tid_view = uk_pid_for_viewer(k, p, q->pid);
        }
        if (!q && pid == 1 && !(p && p->ns_pid)) { /* 模拟 PID1 */
            if (!strcmp(leaf, "status"))
                return snprintf(out, cap,
                    "Name:\tinit\nState:\tS (sleeping)\nPid:\t1\n"
                    "PPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n"
                    /* android-root phase1: init root 凭据面
                     * 同真 status (Groups/Cap 五线) */
                    "Groups:\t0 \n"
                    "CapInh:\t0000000000000000\n"
                    "CapPrm:\t000001ffffffffff\n"
                    "CapEff:\t000001ffffffffff\n"
                    "CapBnd:\t000001ffffffffff\n"
                    "CapAmb:\t0000000000000000\n"
                    "Dumpable:\t1\nNoNewPrivs:\t0\n"
                    "Seccomp:\t0\nSeccomp_filters:\t0\n");
            if (!strcmp(leaf, "cmdline"))
                return snprintf(out, cap, "/sbin/init") + 1;
            if (!strcmp(leaf, "stat"))
                return snprintf(out, cap,
                    "1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0\n");
            if (!strcmp(leaf, "environ")) return 0; /* INIT17 */
            if (!strcmp(leaf, "auxv")) { /* INIT18: PID1 仅 AT_NULL */
                if (cap < 16) return 0;
                memset(out, 0, 16); return 16;
            }
            if (!strcmp(leaf, "comm"))
                return snprintf(out, cap, "init\n");
            if (!strcmp(leaf, "limits")) /* INIT20: 默认面 */
                return uk_proc_limits_gen(k, NULL, out, cap);
            if (!strcmp(leaf, "statm")) /* INIT21: 模拟面零值 */
                return snprintf(out, cap, "0 0 0 0 0 0 0\n");
            if (!strcmp(leaf, "mountinfo")) /* INIT22: 同 ns 面 */
                return uk_proc_mountinfo_gen(k, out, cap);
            if (!strcmp(leaf, "cgroup")) /* INIT23: 同层级面 */
                return uk_proc_cgroup_gen(k, NULL, out, cap);
            if (!strcmp(leaf, "personality")) /* INIT24: PER_LINUX */
                return snprintf(out, cap, "%08x\n", 0u);
            if (!strcmp(leaf, "oom_score_adj")) /* INIT25: init 保护 */
                return snprintf(out, cap, "-1000\n");
            if (!strcmp(leaf, "oom_score")) /* INIT25 */
                return snprintf(out, cap, "0\n");
            if (!strcmp(leaf, "loginuid") || /* INIT26 未设置 */
                !strcmp(leaf, "sessionid"))
                return snprintf(out, cap, "4294967295\n");
            if (!strcmp(leaf, "io")) /* INIT27: 模拟面全零 */
                return uk_extra_io_gen(k, 1, out, cap);
            if (!strcmp(leaf, "wchan")) /* INIT27: 运行态 0 无换行 */
                return snprintf(out, cap, "0");
            if (!strcmp(leaf, "syscall")) /* INIT28: 模拟面 -1 形 */
                return uk_extra_sc_gen(k, 1, out, cap);
            if (!strcmp(leaf, "smaps_rollup")) /* INIT29: 全零形 */
                return uk_proc_smaps_rollup_gen(k, 1, out, cap);
            if (!strcmp(leaf, "mountstats")) /* INIT30: 同 ns 面 */
                return uk_proc_mountstats_gen(k, out, cap);
            if (!strcmp(leaf, "sched")) /* INIT31: 模拟面 */
                return uk_extra_sched_gen(k, 1, "init", 1, 1, 1,
                                          out, cap);
            if (!strcmp(leaf, "schedstat")) /* INIT32: 模拟面 */
                return uk_extra_schedstat_gen(out, cap);
            return -1;
        }
        if (!q) return -1;
        if (!strcmp(leaf, "status")) {
            /* android-root phase1: root 凭据可观测面。旧面
             * status 无 Groups/CapInh/CapPrm/CapEff/CapBnd/
             * CapAmb 六线, guest root 全集与降权后清集在
             * /proc 面不可核对 (capget 有、status 无, 两面
             * 分叉)。现六线真值: Groups 取补充组表; Cap
             * 五集 cap_init 时取存储值, 未物化按 uk_cap_ensure
             * 同派生 (euid0 eff/prm 全集 0..40、bnd 全集,
             * 非 root eff/prm 空) 但不改目标进程状态。 */
            char grp[384]; int gn = 0; uint32_t gi;
            unsigned long long cinh, cprm, ceff, cbnd, camb;
            grp[0] = 0;
            for (gi = 0; gi < q->ngroups && gi < 32; gi++)
                gn += snprintf(grp + gn, sizeof(grp) - (size_t)gn,
                               "%u ", q->groups[gi]);
            if (q->cap_init) {
                cinh = ((unsigned long long)q->cap_inh[1] << 32) |
                       q->cap_inh[0];
                cprm = ((unsigned long long)q->cap_perm[1] << 32) |
                       q->cap_perm[0];
                ceff = ((unsigned long long)q->cap_eff[1] << 32) |
                       q->cap_eff[0];
                cbnd = ((unsigned long long)q->cap_bset[1] << 32) |
                       q->cap_bset[0];
                camb = ((unsigned long long)q->cap_amb[1] << 32) |
                       q->cap_amb[0];
            } else {
                cinh = camb = 0;
                cbnd = 0x1ffffffffffULL;
                cprm = ceff = q->euid ? 0 : 0x1ffffffffffULL;
            }
            return snprintf(out, cap,
                "Name:\t%s\nState:\t%s\nTgid:\t%u\nPid:\t%u\nPPid:\t%u\n"
                "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n"
                "Groups:\t%s\n"
                "CapInh:\t%016llx\nCapPrm:\t%016llx\n"
                "CapEff:\t%016llx\nCapBnd:\t%016llx\n"
                "CapAmb:\t%016llx\n"
                "Dumpable:\t%d\n" /* CVE phase27 */
                /* CVE phase29: 硬化状态可观测面。旧面 status
                 * 无 NoNewPrivs/Seccomp/Seccomp_filters 三行,
                 * 沙箱自检工具读不到 NNP/filter 真状态,
                 * 硬化动作装了也无法核对。现三行真值:
                 * NNP 取进程位, Seccomp 取逐线程模式,
                 * Seccomp_filters 取适用槽+祖先链计数。
                 * CVE phase30: 逐线程取目标 tid 槽
                 * (uk_task_global_tid 反查 tid_view:
                 * 进程面/self=leader, thread-self=调用
                 * 线程, task/<tid>=该 tid), 不再取
                 * 调用者/主线程冒充。 */
                "NoNewPrivs:\t%d\n"
                "Seccomp:\t%d\n"
                "Seccomp_filters:\t%d\n"
                "Threads:\t%d\n",
                uk_thread_comm(k, p, q, tid_view), q->state == 2 ? "T (stopped)" :
                q->state == 3 ? "Z (zombie)" : "R (running)",
                /* phase13/15: Tgid=pid 视图, Pid=tid 视图
                 * (进程面两者同), PPid 按观察者视图 */
                uk_pid_for_viewer(k, p, q->pid), tid_view,
                q->ns_pid == 1 && p && p->ns_pid ? 0 :
                uk_pid_for_viewer(k, p, q->ppid) ?
                    uk_pid_for_viewer(k, p, q->ppid) :
                    (p && p->ns_pid ? 0 : (q->ppid ? q->ppid : 1)),
                /* guest phase3: Uid/Gid 四元组真值
                 * (real/eff/saved/fs), 此前 saved/fs 冒充 real */
                q->uid, q->euid, q->suid, uk_p_fsuid(q),
                q->gid, q->egid, q->sgid, uk_p_fsgid(q),
                grp, cinh, cprm, ceff, cbnd, camb,
                !q->not_dumpable, /* CVE phase27 */
                /* CVE phase31: NoNewPrivs 同 Seccomp 取
                 * 目标 tid 槽 (旧面进程单值全脸同报) */
                uk_nnp_get(k, q,
                    uk_task_global_tid(k, p, q, tid_view)),
                uk_extra_seccomp_mode(k, q->pid,
                    uk_task_global_tid(k, p, q, tid_view)),
                uk_extra_seccomp_filter_count(k, q->pid,
                    uk_task_global_tid(k, p, q, tid_view)),
                uk_thread_count(k, q));
        }
        if (!strcmp(leaf, "cmdline")) {
            /* EXEC-PATH-fix: 真 argv (旧面只有 exe 一项) */
            if (q->cmdline_len) {
                size_t l = q->cmdline_len;
                if (l > cap) l = cap;
                memcpy(out, q->cmdline, l);
                return (int)l;
            }
            return snprintf(out, cap, "%s", q->exe[0] ? q->exe : q->comm) + 1;
        }
        if (!strcmp(leaf, "environ")) {
            /* DIRECT-EXEC-INIT17: exec envp 快照; 空 env
             * 回 0 字节同 Linux, 不 ENOENT。 */
            size_t l = q->environ_len;
            if (l > cap) l = cap;
            memcpy(out, q->environ, l);
            return (int)l;
        }
        if (!strcmp(leaf, "auxv")) {
            /* DIRECT-EXEC-INIT18: exec 建栈快照 (小端
             * type/val 对, AT_NULL 收尾); 未 exec 回单个
             * AT_NULL 不 ENOENT。 */
            size_t l = q->auxv_len;
            if (!l) {
                if (cap < 16) return 0;
                memset(out, 0, 16); return 16;
            }
            if (l > cap) l = cap;
            memcpy(out, q->auxv, l);
            return (int)l;
        }
        if (!strcmp(leaf, "comm"))
            return snprintf(out, cap, "%s\n",
                            uk_thread_comm(k, p, q, tid_view));
        if (!strcmp(leaf, "limits")) /* INIT20: rlimit 单源 */
            return uk_proc_limits_gen(k, q, out, cap);
        if (!strcmp(leaf, "statm")) /* INIT21: maps 同源 */
            return uk_proc_statm_gen(k, out, cap);
        if (!strcmp(leaf, "mountinfo")) /* INIT22: mounts 同源 */
            return uk_proc_mountinfo_gen(k, out, cap);
        if (!strcmp(leaf, "cgroup")) /* INIT23: 挂载表同源 */
            return uk_proc_cgroup_gen(k, q, out, cap);
        if (!strcmp(leaf, "personality")) /* INIT24: syscall92 同源 */
            return snprintf(out, cap, "%08x\n",
                            (unsigned)uk_extra_personality(k, q->pid));
        if (!strcmp(leaf, "oom_score_adj")) /* INIT25: px 单源 */
            return snprintf(out, cap, "%d\n",
                            uk_extra_oom_score_adj(k, q->pid));
        if (!strcmp(leaf, "oom_score")) /* INIT25 */
            return uk_proc_oom_score_gen(k, q->pid, out, cap);
        if (!strcmp(leaf, "loginuid")) /* INIT26: px 单源 */
            return snprintf(out, cap, "%u\n",
                            uk_extra_loginuid(k, q->pid));
        if (!strcmp(leaf, "sessionid")) /* INIT26 */
            return snprintf(out, cap, "%u\n",
                            uk_extra_sessionid(k, q->pid));
        if (!strcmp(leaf, "io")) /* INIT27: px 计数单源 */
            return uk_extra_io_gen(k, q->pid, out, cap);
        if (!strcmp(leaf, "wchan")) /* INIT27: 运行态 0 无换行,
                                     * 阻塞符号面未建模登记 */
            return snprintf(out, cap, "0");
        if (!strcmp(leaf, "syscall")) /* INIT28: px 快照单源 */
            return uk_extra_sc_gen(k, q->pid, out, cap);
        if (!strcmp(leaf, "smaps_rollup")) /* INIT29: maps 同源 */
            return uk_proc_smaps_rollup_gen(k, 0, out, cap);
        if (!strcmp(leaf, "mountstats")) /* INIT30: mounts 同源 */
            return uk_proc_mountstats_gen(k, out, cap);
        if (!strcmp(leaf, "sched")) /* INIT31: px 调度单源 */
            return uk_extra_sched_gen(k, q->pid,
                uk_thread_comm(k, p, q, tid_view), tid_view,
                uk_thread_count(k, q), 0, out, cap);
        if (!strcmp(leaf, "schedstat")) /* INIT32: 零模型单源 */
            return uk_extra_schedstat_gen(out, cap);
        if (!strcmp(leaf, "uid_map"))   /* phase10 */
            return snprintf(out, cap, "%s", q->uid_map);
        if (!strcmp(leaf, "gid_map"))
            return snprintf(out, cap, "%s", q->gid_map);
        if (!strcmp(leaf, "setgroups"))
            return snprintf(out, cap, "%s\n",
                            q->setgroups_deny ? "deny" : "allow");
        if (!strcmp(leaf, "maps") || !strcmp(leaf, "smaps")) {
            /* EXEC-PATH-fix 审计: maps 此前恒 ENOENT; 现按 maps
             * 表生成, 路径名只给 guest exe/[stack], 无宿主路径。
             * rwd phase4: 文件映射显 guest 路径, 已删文件加
             * " (deleted)", 不泄漏 \001ukunlinked 隐藏名。 */
            int n = 0, mi;
            for (mi = 0; mi < UK_NMAP && n >= 0 && (size_t)n < cap; mi++) {
                uk_mmap_region *m = &k->maps[mi];
                const char *pn = "";
                char exe_g[UK_PATH_CAP];
                if (!m->used || !m->len) continue;
                if (m->heap)
                    pn = "[heap]"; /* SELinux phase31/32 堆区:
                                    * 分裂/洞后新段全标 (宿主同) */
                else if (m->file == -2 &&
                    m->addr + m->len >= UK_MEM - (1u << 20))
                    pn = "[stack]";
                else if (m->file == -2 && m->image &&
                         m->image_path[0]) {
                    /* SELinux phase10: 镜像区路径名按区客体
                     * (dep 库/interp 各显自身, 旧面全显 exe);
                     * sanitize 剥 rootfs 前缀不泄漏宿主路径。 */
                    uk_sanitize_guest_path(k, m->image_path,
                                           exe_g, sizeof(exe_g));
                    if (m->image_deleted) { /* phase15 */
                        size_t gl15 = strlen(exe_g);
                        snprintf(exe_g + gl15,
                                 sizeof(exe_g) - gl15,
                                 " (deleted)");
                    }
                    pn = exe_g;
                } else if (m->file == -2 && m->addr < k->memused) {
                    uk_sanitize_guest_path(k,
                        q->exe[0] ? q->exe : "/bin/uksh",
                        exe_g, sizeof(exe_g));
                    if (q->exe_deleted) { /* phase15 */
                        size_t gl15 = strlen(exe_g);
                        snprintf(exe_g + gl15,
                                 sizeof(exe_g) - gl15,
                                 " (deleted)");
                    }
                    pn = exe_g;
                } else if (m->file == -3 && m->host_obj >= 0 &&
                           m->host_obj < UK_NHOSTF &&
                           k->hostfiles[m->host_obj].used &&
                           k->hostfiles[m->host_obj].guest[0]) {
                    /* SELinux 可执行机制 phase11: 真 ld.so 路径
                     * guest 自行 mmap 的 hostfile 库区显 guest
                     * 路径 (旧面恒空), sanitize 剥 rootfs
                     * 前缀不泄漏宿主路径。phase12: 已删身份
                     * 加 " (deleted)" (同名重建不复活旧区)。 */
                    uk_sanitize_guest_path(k,
                        k->hostfiles[m->host_obj].guest,
                        exe_g, sizeof(exe_g));
                    if (uk_hostfile_deleted_any(k,
                            &k->hostfiles[m->host_obj])) {
                        size_t gl12 = strlen(exe_g);
                        snprintf(exe_g + gl12,
                                 sizeof(exe_g) - gl12,
                                 " (deleted)");
                    }
                    pn = exe_g;
                } else if (m->devfile && m->image_path[0]) {
                    /* SELinux 可执行机制 phase26/27: devfile 区
                     * (/dev/zero/binder/status/prime) maps 显
                     * guest 路径 (旧面恒空名), sanitize 剥
                     * rootfs 前缀不泄漏宿主路径。 */
                    uk_sanitize_guest_path(k, m->image_path,
                                           exe_g, sizeof(exe_g));
                    pn = exe_g;
                } else if (m->file >= 0 && m->file < k->file_cap &&
                           k->files[m->file].used) {
                    /* rwd phase5: display 单源 (memfd/tmpfile
                     * 合成名不泄漏) */
                    uk_file_display_path(k, m->file,
                                         q->root_prefix,
                                         exe_g, sizeof(exe_g));
                    pn = exe_g;
                }
                n += snprintf(out + n, cap - (size_t)n,
                    "%08x-%08x %c%c%c%c 00000000 00:00 0 %s\n",
                    m->addr, m->addr + m->len,
                    (m->prot & 1) ? 'r' : '-', (m->prot & 2) ? 'w' : '-',
                    (m->prot & 4) ? 'x' : '-', 'p', pn);
            }
            return n;
        }
        if (!strcmp(leaf, "stat"))
            /* phase13/15: stat 首字段 tid 视图, ppid 观察者视图 */
            return snprintf(out, cap, "%u (%s) %c %u %u %u 0 -1 0 0 0 0 0 0 0 0 0 20 0 %d 0 0 0 0\n",
                tid_view, uk_thread_comm(k, p, q, tid_view),
                q->state == 2 ? 'T' : q->state == 3 ? 'Z' : 'R',
                q->ns_pid == 1 && p && p->ns_pid ? 0 :
                uk_pid_for_viewer(k, p, q->ppid) ?
                    uk_pid_for_viewer(k, p, q->ppid) :
                    (p && p->ns_pid ? 0 : (q->ppid ? q->ppid : 1)),
                q->pgid, q->sid, uk_thread_count(k, q));
        return -1;
    }
    return -1;
}
static int uk_is_dir_guest(uk_kernel *k, const char *guest) {
    char mpath[UK_PATH_CAP], host[512]; int32_t fi; size_t gl; uint32_t i;
    /* linux_kernel phase36: 编码形直达合成目录; 视图形被
     * 同名挂载盖住时合成目录面让行 (挂载点/memfs 面下
     * 方照常判定)。 */
    { char canon36[UK_PATH_CAP];
      if (uk_synth_decode(guest, canon36, sizeof(canon36)))
          return uk_is_dir_guest(k, canon36); }
    int cov36 = uk_synth_covered(k, guest);
    if (!cov36 && uk_netview_is_dir(k, guest)) return 1; /* 接线点 4/6 */
    if (!cov36 && uk_secore_is_dir(k, guest)) return 1; /* SELinux 本体 */
    if (!cov36 && uk_sys_module_is_dir(k, guest)) return 1; /* phase24 */
    if (!cov36 && (!strcmp(guest, "/") || !strcmp(guest, "/proc") ||
        !strcmp(guest, "/sys") || !strcmp(guest, "/dev") ||
        !strcmp(guest, "/dev/fd") || /* guest phase39 */
        !strcmp(guest, "/dev/pts") ||
        !strcmp(guest, "/dev/dma_heap") || /* distro134 */
        !strcmp(guest, "/dev/input") ||
        (!strcmp(guest, "/dev/dri") && /* distro135 */
         k->gpu.caps.present) ||
        !strcmp(guest, "/dev/shm") || /* distro136 */
        !strcmp(guest, "/dev/mqueue") || !strcmp(guest, "/tmp") ||
        !strcmp(guest, "/proc/self") || !strcmp(guest, "/proc/self/fd") ||
        /* rootfs-boot phase14: task 目录 + thread-self 面 */
        !strcmp(guest, "/proc/self/task") ||
        !strcmp(guest, "/proc/thread-self") ||
        !strcmp(guest, "/proc/thread-self/fd") ||
        !strcmp(guest, "/proc/self/fdinfo") || /* phase17 */
        !strcmp(guest, "/proc/thread-self/fdinfo") ||
        !strcmp(guest, "/proc/self/ns") || /* phase26 */
        !strcmp(guest, "/proc/thread-self/ns") ||
        !strcmp(guest, "/proc/thread-self/task") ||
        /* Linux内核 phase3/4: /proc/sys 合成子树目录存在性
         * (此前只有目录条目, stat/ls 恒 ENOENT) */
        !strcmp(guest, "/proc/sys") ||
        !strcmp(guest, "/proc/sys/kernel") ||
        !strcmp(guest, "/proc/sys/vm") ||
        !strcmp(guest, "/proc/sys/fs") ||
        !strcmp(guest, "/proc/sys/kernel/random") ||
        !strcmp(guest, "/sys/devices") ||
        !strcmp(guest, "/sys/devices/system") ||
        !strcmp(guest, "/sys/power") || /* ark phase6 */
        !strcmp(guest, "/proc/pressure") || /* ark phase7 */
        !strcmp(guest, "/sys/fs") || /* ark44 */
        !strcmp(guest, "/sys/fs/incrementalfs") || /* ark44 */
        !strcmp(guest, "/sys/fs/incrementalfs/features") ||
        !strcmp(guest, "/sys/fs/incrementalfs/instances") ||
        !strcmp(guest, "/sys/kernel") || /* ark45 */
        !strcmp(guest, "/sys/kernel/debug") || /* ark45 */
        !strcmp(guest, "/sys/kernel/tracing") || /* ark45 */
        !strcmp(guest, "/sys/kernel/config") || /* ark45 */
        !strcmp(guest, "/sys/kernel/security") || /* ark45 */
        !strcmp(guest, "/sys/kernel/mm") || /* ark46 */
        !strcmp(guest, "/sys/kernel/mm/transparent_hugepage") ||
        !strcmp(guest, /* ark47 */
            "/sys/kernel/mm/transparent_hugepage/khugepaged") ||
        !strcmp(guest, "/sys/kernel/mm/ksm") || /* ark46 */
        !strcmp(guest, "/sys/kernel/mm/hugepages") || /* ark46 */
        !strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-2048kB") ||
        !strcmp(guest, /* ark48 */
            "/sys/kernel/mm/hugepages/hugepages-32768kB") ||
        !strcmp(guest,
            "/sys/kernel/mm/hugepages/hugepages-1048576kB") ||
        !strcmp(guest, "/sys/fs/cgroup") || /* ark phase8 */
        !strcmp(guest, "/sys/devices/system/cpu")))
        return 1;
    if (!cov36 && uk_cg_is_child_dir(k, guest)) /* ark phase10 */
        return 1;
    if (!cov36 && !strncmp(guest, "/sys/devices/system/cpu/cpu", 27) &&
        guest[27] >= '0' && guest[27] <= '9') {
        const char *rest = guest + 27; unsigned v = 0;
        while (*rest >= '0' && *rest <= '9')
            v = v * 10 + (unsigned)(*rest++ - '0');
        if (!*rest && v < uk_guest_possible_cpus()) return 1;
    }
    if (!cov36 && !strncmp(guest, "/proc/", 6) && atoi(guest + 6) > 0) {
        const char *rest = guest + 6;
        while (*rest >= '0' && *rest <= '9') rest++;
        /* rootfs-boot phase14: 目录存在性走视图查找 (此前全局
         * uk_proc_find, ns 内 /proc/<全局号> 可开目录泄漏);
         * 模拟 PID1 只在 ns 外视图。 */
        if ((!*rest || !strcmp(rest, "/fd") ||
             !strcmp(rest, "/fdinfo") || /* phase17 */
             !strcmp(rest, "/ns") || /* phase26 */
             !strcmp(rest, "/task")) &&
            (uk_proc_lookup_path(k, (uint32_t)atoi(guest + 6)) ||
             (atoi(guest + 6) == 1 && uk_cur_proc(k) &&
              !uk_cur_proc(k)->ns_pid)))
            return 1;
    }
    if (!cov36 && uk_proc_task_form(guest)) { /* phase15 task/<tid>[/fd] */
        uint32_t tv; const char *lf;
        if (uk_proc_task_parse(k, guest, &tv, &lf) &&
            (!lf[0] || !strcmp(lf, "fd") ||
             !strcmp(lf, "ns") || /* phase26 */
             !strcmp(lf, "fdinfo"))) /* phase17 */
            return 1;
    }
    { int mi, best = -1; /* guest phase18: 目录挂载点本身恒
       * 为目录 (tmpfs 上层隐藏 memfs 占位后 host_resolve
       * 回 -2, 此前叠挂载到 tmpfs 挂载点恒 ENOENT)。
       * linux_kernel phase29: bind 文件挂载点不是目录
       * (旧面恒目录致 open 得目录 fd 读不到源内容、
       * 堆叠 bind 误判 ENOTDIR); 以最上层精确挂载的
       * 后端类型判定。 */
      for (mi = 0; mi < UK_NMOUNT; mi++)
          if (uk_mount_live(k, &k->mounts[mi]) &&
              !strcmp(k->mounts[mi].guest, guest) &&
              (best < 0 ||
               k->mounts[mi].seq > k->mounts[best].seq))
              best = mi;
      if (best >= 0) {
          const uk_mount *m = &k->mounts[best];
          struct stat mst;
          if (m->is_tmpfs || m->guest_base[0]) return 1;
          if (m->host[0] && stat(m->host, &mst) == 0)
              return S_ISDIR(mst.st_mode) ? 1 : 0;
          return 1;
      } }
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    if (!strcmp(mpath, "/")) return 1; /* 根恒目录 (含 phase8
                                        * pivot 旧根 put_old 映射) */
    fi = uk_file_find(k, mpath);
    if (fi >= 0 && (k->files[fi].mode & 0170000u) == 0040000u) return 1;
    /* rwd phase2: 上层非目录条目权威遮蔽下层同名目录
     * (EXCHANGE 目录<->文件后下层目录仍在宿主, 旧面
     * fallthrough 子项扫描/host stat 误判目录, 上层文件
     * 读回 EISDIR、写删被目录面挡)。symlink 仍 fallthrough
     * 跟随目标判定, mode 类型 0 占位维持旧面。 */
    if (fi >= 0 && (k->files[fi].mode & 0170000u) &&
        (k->files[fi].mode & 0170000u) != 0120000u)
        return 0;
    gl = strlen(mpath);
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used && !strncmp(k->files[i].path, mpath, gl) &&
            k->files[i].path[gl] == '/') return 1;
    if (uk_persist_whiteouted(k, guest)) return 0; /* whiteout 遮蔽下层目录 */
    if (uk_host_resolve(k, guest, host, sizeof(host), 1) == 0) {
        struct stat st;
        if (stat(host, &st) == 0 && S_ISDIR(st.st_mode)) return 1;
    }
    return 0;
}

/* /proc/<pid>/fd/<n> 解析: 返回目标进程与 fd 号, 失败 NULL。 */
static int uk_parent_missing(uk_kernel *k, const char *guest) {
    char par[UK_PATH_CAP]; const char *sl = strrchr(guest, '/');
    if (!sl || sl == guest) return 0;
    snprintf(par, sizeof(par), "%.*s", (int)(sl - guest), guest);
    return !uk_is_dir_guest(k, par);
}
static uk_proc *uk_proc_fd_parse(uk_kernel *k, const char *guest,
                                int *fd_out) {
    const char *rest;
    uk_proc *q;
    long v;
    char *end = NULL;
    /* phase38: 编码形直达合成; 视图形 /dev 盖住时
     * std/fd 链接面让行挂载内容。 */
    char canon38[UK_PATH_CAP];
    if (uk_synth_decode(guest, canon38, sizeof(canon38)))
        guest = canon38;
    else if (uk_synth_covered(k, guest) &&
             (!strncmp(guest, "/dev/fd/", 8) ||
              !strcmp(guest, "/dev/stdin") ||
              !strcmp(guest, "/dev/stdout") ||
              !strcmp(guest, "/dev/stderr")))
        return NULL;
    if (!strcmp(guest, "/dev/stdin") ||
        !strcmp(guest, "/dev/stdout") ||
        !strcmp(guest, "/dev/stderr")) {
        /* guest phase40: /dev/std* 是 /proc/self/fd/{0,1,2}
         * 链接, 与 /dev/fd/N 同面共用本解析 (open/stat/
         * truncate/statx/faccessat); readlink/lstat 链接
         * 本身面另行先行 (目标串 /proc/self/fd/N)。 */
        *fd_out = !strcmp(guest, "/dev/stdin") ? 0 :
                  !strcmp(guest, "/dev/stdout") ? 1 : 2;
        return uk_cur_proc(k);
    }
    if (!strncmp(guest, "/dev/fd/", 8)) {
        /* guest phase39: /dev/fd 是 /proc/self/fd 链接,
         * /dev/fd/N 与 /proc/self/fd/N 同面 (open/stat/
         * readlink/truncate/statx 共用本解析)。 */
        q = uk_cur_proc(k); rest = guest + 8;
    } else if (!strncmp(guest, "/proc/self/fd/", 14)) {
        q = uk_cur_proc(k); rest = guest + 14;
    } else if (!strncmp(guest, "/proc/thread-self/fd/", 21)) {
        /* phase16: thread-self fd 链接同 self (共享 fd 表) */
        q = uk_cur_proc(k); rest = guest + 21;
    } else if (uk_proc_task_form(guest)) {
        /* phase16: task/<tid>/fd/<n>, tid 视图校验同 phase15 */
        uint32_t tv; const char *lf;
        q = uk_proc_task_parse(k, guest, &tv, &lf);
        if (!q || strncmp(lf, "fd/", 3)) return NULL;
        rest = lf + 3;
    } else if (!strncmp(guest, "/proc/", 6) && atoi(guest + 6) > 0) {
        const char *p = guest + 6;
        while (*p >= '0' && *p <= '9') p++;
        if (strncmp(p, "/fd/", 4)) return NULL;
        /* phase16: <pid> 走观察者视图查找 (旧全局 uk_proc_find,
         * ns 内 /proc/<全局号>/fd/<n> 可达泄漏) */
        q = uk_proc_lookup_path(k, (uint32_t)atoi(guest + 6));
        rest = p + 4;
    } else return NULL;
    if (!q || !*rest) return NULL;
    v = strtol(rest, &end, 10);
    if (!end || *end || v < 0 || v >= UK_NFD) return NULL;
    *fd_out = (int)v;
    return q;
}
static uk_fd *uk_proc_fd_tab(uk_kernel *k, uk_proc *q) {
    return q->pid == k->cur_pid ? k->fds : q->fds;
}
/* phase17: /proc/{self,thread-self,<pid>,task/<tid>}/fdinfo[/<n>]
 * 解析, 视图校验同 fd 面 (phase15/16)。fd_out=-1 为目录形,
 * >=0 为条目形; 失败 NULL (恒 ENOENT, 不落回主进程冒充)。 */
static uk_proc *uk_proc_fdinfo_parse(uk_kernel *k, const char *guest,
                                     int *fd_out) {
    const char *rest = NULL;
    uk_proc *q = NULL;
    long v;
    char *end = NULL;
    *fd_out = -1;
    if (!strcmp(guest, "/proc/self/fdinfo") ||
        !strcmp(guest, "/proc/thread-self/fdinfo"))
        return uk_cur_proc(k);
    if (!strncmp(guest, "/proc/self/fdinfo/", 18)) {
        q = uk_cur_proc(k); rest = guest + 18;
    } else if (!strncmp(guest, "/proc/thread-self/fdinfo/", 25)) {
        q = uk_cur_proc(k); rest = guest + 25;
    } else if (uk_proc_task_form(guest)) {
        uint32_t tv; const char *lf;
        q = uk_proc_task_parse(k, guest, &tv, &lf);
        if (!q) return NULL;
        if (!strcmp(lf, "fdinfo")) return q;
        if (strncmp(lf, "fdinfo/", 7)) return NULL;
        rest = lf + 7;
    } else if (!strncmp(guest, "/proc/", 6) && atoi(guest + 6) > 0) {
        const char *p = guest + 6;
        while (*p >= '0' && *p <= '9') p++;
        if (!strcmp(p, "/fdinfo"))
            return uk_proc_lookup_path(k,
                       (uint32_t)atoi(guest + 6));
        if (strncmp(p, "/fdinfo/", 8)) return NULL;
        q = uk_proc_lookup_path(k, (uint32_t)atoi(guest + 6));
        rest = p + 8;
    } else return NULL;
    if (!q || !rest || !*rest) return NULL;
    v = strtol(rest, &end, 10);
    if (!end || *end || v < 0 || v >= UK_NFD) return NULL;
    *fd_out = (int)v;
    return q;
}
/* fd 的 readlink 目标 (ttyname/closefrom 真路径)。0 成功。 */
static int uk_fd_link_target(uk_kernel *k, uk_fd *f, char *out, size_t cap) {
    switch (f->kind) {
    case UK_FD_PTY_SLAVE:
        /* distro phase130: console fd ttyname 真名
         * /dev/console (旧面恒 /dev/pts/N 撒谎)。 */
        if (f->obj >= 0 && f->obj < UK_NTTY &&
            k->ttys[f->obj].console)
            snprintf(out, cap, "/dev/console");
        else snprintf(out, cap, "/dev/pts/%d", /* distro phase131 */
                      k->ttys[f->obj].pts_no >= 0
                      ? k->ttys[f->obj].pts_no : f->obj);
        return 0;
    case UK_FD_PTY_MASTER:
        snprintf(out, cap, "/dev/ptmx"); return 0;
    case UK_FD_PIPE:
        /* rwd phase7: FIFO 节点 fd readlink 回节点路径
         * (删后 +(deleted), rename 跟新名), 匿名 pipe 才
         * pipe:[...]。 */
        if (f->file < k->file_cap && k->files[f->file].used &&
            (k->files[f->file].mode & 0170000u) == 0010000u &&
            k->files[f->file].fifo_pipe == (uint32_t)(f->obj + 1)) {
            uk_file_display_path(k, (int32_t)f->file,
                                 uk_cur_proc(k)->root_prefix,
                                 out, cap);
            return 0;
        }
        snprintf(out, cap, "pipe:[%d]", 1000 + f->obj); return 0;
    case UK_FD_SOCK:
        snprintf(out, cap, "socket:[%d]", 2000 + f->obj); return 0;
    case UK_FD_EPOLL:
        snprintf(out, cap, "anon_inode:[eventpoll]"); return 0;
    case UK_FD_EVENTFD:
        snprintf(out, cap, "anon_inode:[eventfd]"); return 0;
    case UK_FD_DEVNULL:
        snprintf(out, cap, "%s", f->dev == 1 ? "/dev/zero" :
                 f->dev == 2 ? "/dev/full" :
                 f->dev == 3 ? "/dev/random" :
                 f->dev == 4 ? "/dev/urandom" : "/dev/null"); return 0;
    case UK_FD_HOSTFILE: case UK_FD_DIR:
        if (f->obj >= 0 && f->obj < UK_NHOSTF && k->hostfiles[f->obj].used) {
            /* rootfs-boot phase48: 已删目录 readlink 回
             * "<path> (deleted)" (宿主实测), 同名重建
             * 旧 fd 不复活; 与 fstat nlink=0 同源判定。
             * SELinux phase12: 已删普通文件 hostfile 同面。 */
            snprintf(out, cap, "%s%s", k->hostfiles[f->obj].guest,
                     uk_hostfile_deleted_any(k,
                         &k->hostfiles[f->obj])
                     ? " (deleted)" : "");
            return 0;
        }
        return -1;
    case UK_FD_BINDER:
        snprintf(out, cap, "%s", f->dev == 1 ? "/dev/hwbinder" :
                 f->dev == 2 ? "/dev/vndbinder" : "/dev/binder");
        return 0;
    case UK_FD_INPUT:
        snprintf(out, cap, "/dev/input/event0"); return 0;
    case UK_FD_PERIPH:
        snprintf(out, cap, "/dev/uk_periph"); return 0;
    case UK_FD_DISPLAY:
        snprintf(out, cap, "/dev/uk_display"); return 0;
    case UK_FD_GPU:
        /* gpu phase130: render 节点回真名, primary 维持旧名 */
        snprintf(out, cap, "%s", f->dev == 1 ?
                 "/dev/dri/renderD128" : "/dev/uk_gpu"); return 0;
    case UK_FD_NS: /* linux_kernel phase26 */
        snprintf(out, cap, "%s:[%u]", uk_ns_names[f->obj & 7],
                 f->file);
        return 0;
    case UK_FD_STDIO: {   /* N1: 按宿主通道真类型, 不伪造 pts */
        struct stat hs;
        if (fstat(f->obj, &hs) == 0 && S_ISFIFO(hs.st_mode))
            snprintf(out, cap, "pipe:[%d]", 1000 + f->obj);
        else if (isatty(f->obj))
            snprintf(out, cap, "/dev/tty");
        else
            snprintf(out, cap, "%s", f->obj == 0 ? "/dev/stdin" :
                     f->obj == 1 ? "/dev/stdout" : "/dev/stderr");
        return 0; }
    default:
        if (f->file < k->file_cap && k->files[f->file].used) {
            /* rwd phase3/5: display 单源, 已删/memfd/tmpfile
             * 不泄漏隐藏/合成名 */
            uk_file_display_path(k, (int32_t)f->file,
                                 uk_cur_proc(k)->root_prefix,
                                 out, cap);
            return 0;
        }
        return -1;
    }
}
/* 打开 host/rootfs/proc/dev 文件。返回 fd 或负 errno; -100 表示不适用
 * (回落 memfs 路径)。 */
/* rootfs-boot phase4: 只读挂载写强制。最长前缀命中 readonly
 * 挂载 (/sys bind 只读视图等) 的写/建/删回 -EROFS, 读照常;
 * 更长 rw 挂载 (cgroup2 委托) 覆盖 ro 父。UID0 不绕过。 */
static int uk_mount_ro_check(uk_kernel *k, const char *guest) {
    size_t best = 0; int ro = 0, i; uint32_t bseq = 0;
    for (i = 0; i < UK_NMOUNT; i++) {
        size_t l;
        if (!uk_mount_live(k, &k->mounts[i])) continue;
        l = strlen(k->mounts[i].guest);
        if ((l > best || (l == best && best &&
                           k->mounts[i].seq > bseq)) &&
            !strncmp(guest, k->mounts[i].guest, l) &&
            (guest[l] == '/' || guest[l] == 0)) {
            best = l; bseq = k->mounts[i].seq;
            ro = k->mounts[i].readonly;
        }
    }
    return ro ? -30 : 0; /* -EROFS */
}
/* guest phase13/14: MS_NOSUID/MS_NODEV/MS_NOEXEC 挂载判定。
 * 最长前缀命中挂载的对应位 (嵌套 suid/dev/exec 挂载覆盖
 * 父, 同 ro 口径); which: 0=nosuid 1=nodev 2=noexec。
 * nosuid 下 setuid/setgid/文件能力不生效, nodev 下打开
 * 设备节点 EACCES, noexec 下 execve EACCES。 */
static int uk_mount_flag_check(uk_kernel *k, const char *guest,
                               int which) {
    size_t best = 0; int v = 0, i; uint32_t bseq = 0;
    for (i = 0; i < UK_NMOUNT; i++) {
        size_t l;
        if (!uk_mount_live(k, &k->mounts[i])) continue;
        l = strlen(k->mounts[i].guest);
        if ((l > best || (l == best && best &&
                           k->mounts[i].seq > bseq)) &&
            !strncmp(guest, k->mounts[i].guest, l) &&
            (guest[l] == '/' || guest[l] == 0)) {
            best = l; bseq = k->mounts[i].seq;
            v = which == 0 ? k->mounts[i].nosuid :
                which == 1 ? k->mounts[i].nodev :
                             k->mounts[i].noexec;
        }
    }
    return v;
}
static int uk_mount_nosuid_check(uk_kernel *k, const char *guest) {
    return uk_mount_flag_check(k, guest, 0);
}
static int uk_mount_nodev_check(uk_kernel *k, const char *guest) {
    return uk_mount_flag_check(k, guest, 1);
}
static int uk_mount_noexec_check(uk_kernel *k, const char *guest) {
    return uk_mount_flag_check(k, guest, 2);
}
/* guest phase15: fd/region 面以 memfs 路径判定 noexec,
 * 先剥 root_prefix 回 guest 路径 (同 ro_check_mpath)。 */
static int uk_mount_noexec_check_mpath(uk_kernel *k,
                                       const char *mpath) {
    uk_proc *p = uk_cur_proc(k);
    size_t rl = strlen(p->root_prefix);
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
        (mpath[rl] == '/' || mpath[rl] == 0))
        mpath += rl;
    if (!*mpath) mpath = "/";
    return uk_mount_noexec_check(k, mpath);
}
/* rootfs-boot phase5: fd 面 (ftruncate/fchmod/fchown/futimens)
 * 以 memfs 路径判定, 先剥 root_prefix 回 guest 路径。 */
static int uk_mount_ro_check_mpath(uk_kernel *k, const char *mpath) {
    uk_proc *p = uk_cur_proc(k);
    size_t rl = strlen(p->root_prefix);
    if (rl > 1 && !strncmp(mpath, p->root_prefix, rl) &&
        (mpath[rl] == '/' || mpath[rl] == 0))
        mpath += rl;
    if (!*mpath) mpath = "/";
    return uk_mount_ro_check(k, mpath);
}
static int uk_synth_stat_exists84(uk_kernel *k, const char *guest,
                                  uint32_t *mode_out);
static int32_t uk_f_open(uk_kernel *k, const char *guest, uint32_t flags) {
    int fd;
    /* intercept phase85: O_CREAT|O_EXCL 盖既有节点
     * EEXIST 单源 (phase84 登记候选)。旧面合成设备/
     * procfs 生成/合成目录/下层既有文件直开假成功
     * (/dev/null、/proc/version、/proc、/etc/hosts
     * 均得 fd, 宿主实测 EEXIST; 分类设备/memfs/
     * proc-fd/链接面此前已 EEXIST)。判定: 合成存在
     * 探针 (phase84 同源, absent/stat 缺席不算) 或
     * 既有目录或下层既有条目 (whiteout 遮蔽让行
     * 重建); O_PATH 忽略 O_CREAT 照常, EXCL 单独
     * 不判, 新名创建照常。失败不决策, 只放行,
     * 写/读/删保留。 */
    if ((flags & 0xc0u) == 0xc0u && !(flags & UK_O_PATH)) {
        char host85[512]; struct stat lst85;
        if (uk_synth_stat_exists84(k, guest, NULL))
            return -UK_EEXIST;
        if (uk_is_dir_guest(k, guest)) return -UK_EEXIST;
        /* /etc 生成三件套不在合成前缀内, 生成面存在
         * 同判 (/etc/hosts 旧面直开假成功)。 */
        if (!strncmp(guest, "/etc/", 5)) {
            char gen85[256];
            int gl85 = uk_procfs_gen(k, guest, gen85,
                                     sizeof(gen85));
            if (gl85 >= 0 || gl85 == -95 || gl85 == -22)
                return -UK_EEXIST;
        }
        if (!uk_persist_whiteouted(k, guest) &&
            uk_host_resolve(k, guest, host85, sizeof(host85),
                            0) == 0 &&
            lstat(host85, &lst85) == 0)
            return -UK_EEXIST;
    }
    /* EXEC-PATH-fix: open /proc/self/exe|cwd|root 跟随到 guest
     * 目标 (O_NOFOLLOW 除外); 旧面恒 ENOENT。 */
    { char tgt[UK_PATH_CAP];
      uk_proc *nq; int nidx, nfc;
      /* linux_kernel phase26: ns 叶打开得 ns fd 本身, 不跟随
       * 到 "mnt:[ino]" 伪路径 (下方建 fd); O_NOFOLLOW 同面
       * (登记近似, 真内核回链接 fd)。 */
      if (!(uk_proc_ns_parse(k, guest, &nq, &nidx, &nfc) &&
            nidx >= 0) &&
          !(flags & UK_O_NOFOLLOW) &&
          uk_proc_link_target(k, guest, tgt, sizeof(tgt)) == 0 &&
          strcmp(tgt, guest))
          return uk_f_open(k, tgt, flags); }
    /* phase7 file-max 收紧: 不再入口一刀切 ENFILE (不存在路径
     * 应 ENOENT 先行, /proc/self/fd 与 /dev/std* 共享 OFD 应
     * 豁免); 各新建 fd 分支在存在性判定后逐点查。 */
    if ((flags & 3u) || (flags & 0x40u) || (flags & 0x200u)) {
        int re_ = uk_mount_ro_check(k, guest);
        if (re_) return re_; /* phase4 ro 挂载写/建/截断 EROFS */
    }
    fd = uk_alloc_fd(k);
    uk_fd *f;
    if (fd < 0) return -UK_EMFILE;
    f = &k->fds[fd];
    { /* linux_kernel phase26: ns fd (只读面, 写开 EPERM 同
       * 宿主实测; read/write 由 kind!=0 面回 EINVAL) */
      uk_proc *nq; int nidx, nfc;
      if (uk_proc_ns_parse(k, guest, &nq, &nidx, &nfc) &&
          nidx >= 0) {
          /* guest phase41: 写开/RDWR/O_TRUNC 一律 EPERM
           * (宿主实测含 RDONLY|O_TRUNC; O_PATH 照常) */
          if (((flags & 3u) || (flags & 0x200u)) &&
              !(flags & 0x200000u))
              return -UK_EPERM;
          if (flags & UK_O_DIRECTORY) return -UK_ENOTDIR;
          if (uk_file_max_reached(k)) return -UK_ENFILE;
          memset(f, 0, sizeof(*f));
          f->used = 1; f->kind = UK_FD_NS; f->obj = nidx;
          f->dev = (uint8_t)nfc;
          f->file = uk_ns_ino_of(nq, nidx, nfc);
          f->flags = flags; f->ofd = -1;
          f->ctx = uk_label_for_path(k->pol, guest);
          f->gen = ++k->fd_gen_ctr;
          return fd;
      } }
    { int srcfd; uk_proc *q = uk_proc_fd_parse(k, guest, &srcfd);
      if (q) {
          uk_fd *tab = uk_proc_fd_tab(k, q);
          if (!tab[srcfd].used) return -UK_ENOENT;
          /* intercept phase91: O_DIRECTORY|O_NOFOLLOW 对
           * magic 链接恒 ENOTDIR (链接本身非目录, 宿主
           * 实测含 O_PATH 形与目录源; 旧面目录源落
           * ELOOP/O_PATH 放行)。只放行, 写/读/删保留。 */
          if ((flags & UK_O_DIRECTORY) && (flags & UK_O_NOFOLLOW))
              return -UK_ENOTDIR;
          /* aarch64 O_DIRECTORY=0x4000 (DN1 纠正 x86 值) */
          if ((flags & UK_O_DIRECTORY) && tab[srcfd].kind != UK_FD_DIR)
              return -UK_ENOTDIR;
          /* guest phase37: 非普通文件 proc-fd 重开面 (宿主
           * 实测, phase36 登记销账)。非 O_PATH 时
           * O_NOFOLLOW 一律 ELOOP、O_CREAT|O_EXCL 一律
           * EEXIST (O_PATH 两者照常); socket 重开 ENXIO;
           * 目录写开/RDWR/O_TRUNC EISDIR。普通文件面
           * phase36 已同口径, 此处统一先行。 */
          if (!(flags & UK_O_PATH)) {
              if (flags & UK_O_NOFOLLOW) return -UK_ELOOP;
              if ((flags & 0xc0u) == 0xc0u) return -UK_EEXIST;
              if (tab[srcfd].kind == UK_FD_SOCK) return -UK_ENXIO;
              /* guest phase38: anon_inode 类 fd 重开一律
               * EACCES (宿主实测 epoll/eventfd/timerfd/
               * signalfd/inotify/pidfd/fsopen 同形, 与
               * accmode/O_TRUNC 无关; O_PATH 照常)。
               * kind 15..26 为 uk_sys_extra.inc 切片
               * (本文件先于其 include, 数值直写):
               * 15 inotify 16 signalfd 17 timerfd
               * 19 pidfd 20 mountapi(fsopen/fspick)
               * 21 io_uring 22 fanotify 23 perf
               * 24 bpf 25 uffd 26 landlock。18 mq 是
               * mqueue 文件形 (宿主重开照常) 不入;
               * ns fd (28) 宿主只读重开照常不入。 */
              if (tab[srcfd].kind == UK_FD_EPOLL ||
                  tab[srcfd].kind == UK_FD_EVENTFD ||
                  (tab[srcfd].kind >= 15 &&
                   tab[srcfd].kind <= 26 &&
                   tab[srcfd].kind != 18))
                  return -UK_EACCES;
              if (tab[srcfd].kind == UK_FD_DIR &&
                  ((flags & 3u) || (flags & 0x200u)))
                  return -UK_EISDIR;
              /* guest phase41: ns fd 重开写面同直开 EPERM
               * (宿主实测 WRONLY/RDWR/O_TRUNC; O_PATH 照常) */
              if (tab[srcfd].kind == UK_FD_NS &&
                  ((flags & 3u) || (flags & 0x200u)))
                  return -UK_EPERM;
              /* guest phase43: binder 重开 accmode 同直开
               * 须 RDWR, 否则 EACCES (旧共享复制绕过直开
               * 面判定, RDONLY 重开照常成功冒充新开)。 */
              if (tab[srcfd].kind == UK_FD_BINDER &&
                  (flags & 3u) != 2u)
                  return -UK_EACCES;
              /* guest phase45: 经 O_PATH 重开 pty 身份面
               * (宿主实测): slave 面 master 仍在照常新
               * OFD (下方 phase37 面), 两端全关 EIO (旧
               * 面 O_PATH 计数保活冒充成功); master 面
               * 恒为新 pty (路径落 ptmx 设备, 写不达旧
               * slave、pts 号不同; 旧面同 tty 共享)。 */ 
              if ((tab[srcfd].flags & UK_O_PATH) &&
                  tab[srcfd].obj >= 0 &&
                  tab[srcfd].obj < UK_NTTY &&
                  tab[srcfd].kind == UK_FD_PTY_SLAVE &&
                  k->ttys[tab[srcfd].obj].master_open <= 0)
                  return -UK_EIO;
              if ((tab[srcfd].flags & UK_O_PATH) &&
                  tab[srcfd].kind == UK_FD_PTY_MASTER) {
                  int i;
                  if (uk_file_max_reached(k)) return -UK_ENFILE;
                  for (i = 0; i < UK_NTTY; i++)
                      if (!k->ttys[i].used) break;
                  if (i == UK_NTTY) return -UK_ENOSPC;
                  memset(&k->ttys[i], 0, sizeof(uk_tty));
                  k->ttys[i].pts_no = uk_pts_alloc_no(k); /* distro phase131: used 置位前分配, 否则自占 0 号 */
                  k->ttys[i].used = 1; k->ttys[i].locked = 1;
                  k->ttys[i].master_open = 1;
                  k->ttys[i].fg_pgrp = -1;
                  uk_tty_default_tio(&k->ttys[i]);
                  memset(f, 0, sizeof(*f));
                  f->used = 1; f->kind = UK_FD_PTY_MASTER;
                  f->obj = i; f->flags = flags | 2;
                  f->ofd = uk_ofd_new_host(k);
                  f->ctx = tab[srcfd].ctx;
                  f->gen = ++k->fd_gen_ctr;
                  return fd;
              }
          }
          /* guest phase36: 普通文件经 /proc/<pid>/fd/N 重开
           * 是新 OFD (宿主实测): accmode/offset/O_APPEND
           * 按本次 flags (旧面复制源 fd 条目共享 offset
           * 与 accmode, RDONLY 重开仍可写), O_TRUNC 真
           * 截断 (含 RDONLY|O_TRUNC; SHRINK seal 且
           * len>0 EPERM, WRITE/FUTURE 不挡, 同 phase33
           * ftruncate 口径), O_CREAT|O_EXCL EEXIST,
           * O_NOFOLLOW ELOOP。O_PATH 与非普通文件
           * (pipe/socket/dir/dev) 维持共享 OFD 复制面
           * 登记; file-max 豁免维持 phase7 口径 (OFD
           * 分配失败回落共享源 OFD)。 */
          if (tab[srcfd].kind == UK_FD_FILE &&
              tab[srcfd].file < k->file_cap &&
              k->files[tab[srcfd].file].used &&
              ((k->files[tab[srcfd].file].mode & 0170000u) == 0 ||
               (k->files[tab[srcfd].file].mode & 0170000u) ==
                   0100000u) &&
              !(flags & UK_O_PATH)) {
              int32_t fi = (int32_t)tab[srcfd].file;
              if (flags & UK_O_NOFOLLOW) return -UK_ELOOP;
              if ((flags & 0xc0u) == 0xc0u) return -UK_EEXIST;
              if ((flags & 0x200u) && k->files[fi].len > 0 &&
                  (k->files[fi].seals & 0x02u))
                  return -UK_EPERM;
              *f = tab[srcfd];
              uk_fd_link_times_clear(f); /* rwd phase21 proc-fd 重开 */
              f->flags = flags;
              f->off = (flags & 0x400u) ? k->files[fi].len : 0;
              f->ofd = uk_ofd_new(k, (uint32_t)fi);
              if (f->ofd < 0) {
                  f->ofd = tab[srcfd].ofd;
                  if (f->ofd >= 0) k->ofds[f->ofd].ref++;
              }
              f->gen = ++k->fd_gen_ctr;
              if (flags & 0x200u) {
                  k->files[fi].len = 0;
                  uk_killpriv(k, fi);
                  uk_file_touch(k, fi, 6);
                  (void)uk_persist_sync_idx(k, fi);
              }
              return fd;
          }
          *f = tab[srcfd];
          uk_fd_link_times_clear(f); /* rwd phase21 proc-fd 重开 */
          /* guest phase37: pipe/dir/dev/pty 重开是新 OFD,
           * accmode/NONBLOCK 按本次 flags (旧面复制源
           * accmode: pipe 读端重开 WRONLY 仍 EBADF、
           * dev RDONLY 重开仍可写); pipe readers/writers
           * 按新 accmode 计数 (uk_fd_obj_ref), 原端关闭
           * 后重开端独立。O_PATH 维持共享复制面
           * (phase43 起设备/hostfile 非 O_PATH 入新 OFD);
           * anon_inode 类 phase38 已 EACCES 先行。 */
          /* distro phase127: slave EXCL 挡 proc-fd 普通重开
           * EBUSY, O_PATH 放行, dup 不经此面 (宿主实测);
           * master EXCL 不挡 master 重开 (实测) */
          if (!(flags & UK_O_PATH) &&
              tab[srcfd].kind == UK_FD_PTY_SLAVE &&
              tab[srcfd].obj >= 0 && tab[srcfd].obj < UK_NTTY &&
              k->ttys[tab[srcfd].obj].excl_slave) {
              memset(f, 0, sizeof(*f));
              return -UK_EBUSY;
          }
          if (!(flags & UK_O_PATH) &&
              (tab[srcfd].kind == UK_FD_PIPE ||
               tab[srcfd].kind == UK_FD_DIR ||
               tab[srcfd].kind == UK_FD_DEVNULL ||
               tab[srcfd].kind == UK_FD_PTY_MASTER ||
               tab[srcfd].kind == UK_FD_PTY_SLAVE ||
               /* guest phase40: stdio 通道重开同新 OFD,
                * accmode 按本次 flags (旧共享复制 RDONLY
                * 重开 /dev/stdout 仍可写)。 */
               tab[srcfd].kind == UK_FD_STDIO ||
               /* guest phase41: mq (kind18, 数值直写同
                * phase38)/ns 重开同新 OFD, accmode/
                * NONBLOCK 按本次 flags (宿主实测; 旧共享
                * 复制 RDONLY 重开 mq 仍可 send、ns WRONLY
                * 重开照常)。mq ref 经 uk_fd_obj_ref 同步。 */
               tab[srcfd].kind == 18 ||
               tab[srcfd].kind == UK_FD_NS ||
               /* guest phase43: hostfile (procfs 生成/下层)
                * 与 binder/input/periph/display 设备重开
                * 同新 OFD, accmode/NONBLOCK/offset 按本次
                * flags (宿主实测 /proc/version 重开回文件
                * 头、字符设备重开换向生效; 旧共享复制
                * offset/accmode 继承源)。hostfile ref 经
                * uk_fd_obj_ref 同步, 原端关闭后重开端
                * 独立。GPU 面 phase44 销账见下。 */
               tab[srcfd].kind == UK_FD_HOSTFILE ||
               tab[srcfd].kind == UK_FD_BINDER ||
               tab[srcfd].kind == UK_FD_INPUT ||
               tab[srcfd].kind == UK_FD_PERIPH ||
               tab[srcfd].kind == UK_FD_DISPLAY ||
               /* guest phase44: GPU 重开同新 OFD 且新
                * per-open 表项/client (宿主 DRM 每 open
                * 一 client, magic per-client 唯一, master
                * 身份不继承; 旧共享复制同表项同 magic,
                * 原端 SET_MASTER 后重开端亦 master)。
                * 表满 -ENOSPC 不共用他人 client 冒充
                * (同直开 phase131 口径); O_PATH 维持
                * 共享复制不建新 client。 */ 
               tab[srcfd].kind == UK_FD_GPU)) {
              f->flags = flags;
              f->off = 0;
              f->ofd = uk_ofd_new_host(k);
              if (f->ofd < 0) {
                  f->ofd = tab[srcfd].ofd;
                  if (f->ofd >= 0) k->ofds[f->ofd].ref++;
              }
              f->gen = ++k->fd_gen_ctr;
              if (f->kind == UK_FD_GPU) {
                  int32_t oe = uk_vgpu_open_alloc(k,
                                                  f->dev == 1);
                  if (oe < 0) {
                      if (f->ofd >= 0 &&
                          f->ofd == tab[srcfd].ofd)
                          k->ofds[f->ofd].ref--;
                      memset(f, 0, sizeof(*f));
                      return oe;
                  }
                  f->obj = oe;
              } else {
                  uk_fd_obj_ref(k, f, 1);
              }
              return fd;
          }
          if (flags & 0x80000u) f->flags |= 0x80000u;
          else f->flags &= ~0x80000u;
          /* guest phase41: O_PATH 重开共享复制须带 O_PATH
           * 位 (旧面丢位, ns O_PATH 读误回 EINVAL 而非
           * EBADF)。guest phase42: DIRECTORY/NOFOLLOW
           * 按本次重开 flags 不继承源位 (宿主实测目录
           * fd 重开 O_PATH 无 DIRECTORY 位); accmode
           * 等其余位 F_GETFL 呈现面掩码 (fcntl 面),
           * pipe 计数面 phase42 起 O_PATH 不计数。 */
          if (flags & UK_O_PATH) {
              f->flags |= UK_O_PATH;
              f->flags &= ~(UK_O_DIRECTORY | UK_O_NOFOLLOW);
              f->flags |= flags & (UK_O_DIRECTORY | UK_O_NOFOLLOW);
          }
          uk_fd_obj_ref(k, f, 1);
          if (f->ofd >= 0) k->ofds[f->ofd].ref++;
          return fd;
      } }
    /* 设备节点 */
    /* linux_kernel phase38: /dev 盖住面设备让行挂载内容
     * (视图形被非 devtmpfs 挂载盖住时下行设备分支全跳,
     * 落 memfs/host 挂载面; 编码形 dirfd 解码直达合成)。 */
    char canon38[UK_PATH_CAP];
    const char *dg38 = uk_synth_decode(guest, canon38,
                                       sizeof(canon38))
                       ? canon38 : guest;
    int cov38 = uk_synth_covered(k, guest);
    /* intercept phase87: O_DIRECTORY 单独开字符设备节点
     * 恒 ENOTDIR 单源 (phase86 登记候选)。宿主实测
     * null/zero/full/random/urandom/ptmx/console/tty
     * DIR (含 O_PATH/O_NOFOLLOW/写面) 全 ENOTDIR,
     * /dev/tty 无 ctty 亦先 ENOTDIR 非 ENXIO; 旧客体
     * 设备分支不判 DIRECTORY 直开得 fd (分类设备面
     * phase50 已判、生成面 ark23 已判, 本面漏判)。
     * 盖住面让行挂载内容; pts 编号不存在仍 ENOENT
     * (查找先于类型判), 存在 slave 同 ENOTDIR。
     * 失败不决策, 只放行, 写/读/删保留。 */
    if (!cov38 && (flags & UK_O_DIRECTORY) &&
        (!strcmp(dg38, "/dev/null") || !strcmp(dg38, "/dev/zero") ||
         !strcmp(dg38, "/dev/full") || !strcmp(dg38, "/dev/random") ||
         !strcmp(dg38, "/dev/urandom") || !strcmp(dg38, "/dev/ptmx") ||
         !strcmp(dg38, "/dev/pts/ptmx") || !strcmp(dg38, "/dev/tty") ||
         !strcmp(dg38, "/dev/console") ||
         (!strncmp(dg38, "/dev/pts/", 9) && dg38[9] &&
          uk_pts_lookup(k, atoi(dg38 + 9)) >= 0)))
        return -UK_ENOTDIR;
    /* guest phase14: 合成设备面 nodev 同判 (bind nodev 盖
     * /dev 时 /dev/null 等 EACCES; O_PATH 照常) */
    if (!(flags & 0x200000u) && uk_mount_nodev_check(k, dg38) &&
        (!strcmp(dg38, "/dev/null") || !strcmp(dg38, "/dev/zero") ||
         !strcmp(dg38, "/dev/full") || !strcmp(dg38, "/dev/random") ||
         !strcmp(dg38, "/dev/urandom") || !strcmp(dg38, "/dev/ptmx") ||
         !strcmp(dg38, "/dev/tty") || !strcmp(dg38, "/dev/console") ||
         !strncmp(dg38, "/dev/pts/", 9)))
        return -UK_EACCES;
    if (!cov38 && (!strcmp(dg38, "/dev/null") || !strcmp(dg38, "/dev/zero") ||
        !strcmp(dg38, "/dev/full") || !strcmp(dg38, "/dev/random") ||
        !strcmp(dg38, "/dev/urandom"))) {
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_DEVNULL; f->flags = flags; f->ofd = -1;
        /* init-boot phase2: random=3 (1:8) urandom=4 (1:9) */
        f->dev = !strcmp(dg38, "/dev/zero") ? 1 :
                 !strcmp(dg38, "/dev/full") ? 2 :
                 !strcmp(dg38, "/dev/random") ? 3 :
                 !strcmp(dg38, "/dev/urandom") ? 4 : 0;
        f->ctx = uk_label_for_path(k->pol, dg38);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!cov38 && (!strcmp(dg38, "/dev/ptmx") ||
                   !strcmp(dg38, "/dev/pts/ptmx"))) { /* distro phase131 */
        int i;
        for (i = 0; i < UK_NTTY; i++) if (!k->ttys[i].used) break;
        if (i == UK_NTTY) return -UK_ENOSPC;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        memset(&k->ttys[i], 0, sizeof(uk_tty));
        k->ttys[i].pts_no = uk_pts_alloc_no(k); /* distro phase131: used 置位前分配 */
        k->ttys[i].used = 1; k->ttys[i].locked = 1;
        /* guest phase45: ptmx O_PATH 直开不计 master */
        if (flags & UK_O_PATH) k->ttys[i].opath_refs = 1;
        else k->ttys[i].master_open = 1;
        k->ttys[i].fg_pgrp = -1;
        uk_tty_default_tio(&k->ttys[i]);
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_MASTER; f->obj = i;
        f->flags = flags | 2; f->ofd = uk_ofd_new_host(k); /* lk23 owner 面 */
        f->ctx = uk_label_for_path(k->pol, dg38);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!cov38 && !strncmp(dg38, "/dev/pts/", 9) && dg38[9] &&
        strcmp(dg38, "/dev/pts/ptmx")) {
        /* distro phase131: 按 devpts 编号查槽 (console
         * 不入 devpts, phase130 猜号面同源销账) */
        int idx = uk_pts_lookup(k, atoi(dg38 + 9));
        uk_proc *p = uk_cur_proc(k);
        /* distro phase140: devpts 内 O_CREAT 新名 EACCES
         * (宿主实测含数字名), 无 O_CREAT 不存在仍
         * ENOENT, 既有 slave 打开照常。 */
        if (idx < 0)
            return (flags & 0x40u) && !(flags & UK_O_PATH)
                       ? -UK_EACCES : -UK_ENOENT;
        if (k->ttys[idx].locked) return -UK_EIO;
        /* distro phase127: slave EXCL 挡普通 open EBUSY,
         * O_PATH 放行 (宿主实测 rdonly/wronly 同挡) */
        if (k->ttys[idx].excl_slave && !(flags & UK_O_PATH))
            return -UK_EBUSY;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        /* guest phase45: pts O_PATH 直开不计 slave
         * (宿主实测持有时原 slave 关 master 读 EIO) */ 
        if (flags & UK_O_PATH) k->ttys[idx].opath_refs++;
        else k->ttys[idx].slave_open++;
        if (p->ctty < 0 && p->sid == p->pid && !(flags & 0x100u) &&
            !(flags & UK_O_PATH) &&
            (k->ttys[idx].session <= 0 ||
             k->ttys[idx].session == (int)p->sid)) {
            /* phase45: O_PATH 不夺 ctty; DIRECT-EXEC-INIT57:
             * 已属他会话不夺 (旧面 open 即偷), fg 重置首领。 */
            p->ctty = idx;
            k->ttys[idx].fg_pgrp = (int)p->pgid;
            k->ttys[idx].session = (int)p->sid;
        }
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_SLAVE; f->obj = idx;
        f->flags = flags; f->ofd = uk_ofd_new_host(k); /* lk23 */
        f->ctx = uk_label_for_path(k->pol, dg38);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!cov38 && (!strcmp(dg38, "/dev/tty") || !strcmp(dg38, "/dev/console"))) {
        uk_proc *p = uk_cur_proc(k);
        /* distro phase129: console 身份与 ctty 分离 (宿主
         * 实测 setsid 无 ctty 时 /dev/tty ENXIO 而
         * /dev/console 照常可开)。/dev/tty 只认 ctty;
         * /dev/console 只认 console_tty, 无 console 时懒建
         * 虚拟 console (master 无源: 写照常接受、读 EOF,
         * 同 console_setup 无输入面), EXCL/termios/输出
         * 与 ctty pty 互不串扰。旧面双名同走 ctty。 */
        int is_console = !strcmp(dg38, "/dev/console");
        int idx = is_console ? k->console_tty : p->ctty;
        if (!is_console && idx < 0) return -UK_ENXIO;
        /* distro phase127: slave EXCL 挡普通 open 同 pts 面
         * (tty 认 ctty 的 EXCL, console 认自身的 EXCL) */
        if (idx >= 0 && k->ttys[idx].excl_slave &&
            !(flags & UK_O_PATH))
            return -UK_EBUSY;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        if (idx < 0) {
            int i;
            for (i = 0; i < UK_NTTY; i++) if (!k->ttys[i].used) break;
            if (i == UK_NTTY) return -UK_ENOSPC;
            memset(&k->ttys[i], 0, sizeof(uk_tty));
            k->ttys[i].used = 1; k->ttys[i].console = 1;
            k->ttys[i].pts_no = -1; /* distro phase131 */
            k->ttys[i].fg_pgrp = -1; k->ttys[i].session = -1;
            k->ttys[i].raw_eof = 1;
            uk_tty_default_tio(&k->ttys[i]);
            k->console_tty = idx = i;
        }
        if (flags & UK_O_PATH) k->ttys[idx].opath_refs++;
        else k->ttys[idx].slave_open++;
        /* phase129: session leader 无 NOCTTY 开 console 夺
         * 为 ctty (同 pts 面口径), 此后 /dev/tty 同面;
         * console 已属他 session 时不夺。 */
        if (is_console && p->ctty < 0 && p->sid == p->pid &&
            !(flags & 0x100u) && !(flags & UK_O_PATH) &&
            (k->ttys[idx].session < 0 ||
             k->ttys[idx].session == (int)p->sid)) {
            p->ctty = idx;
            k->ttys[idx].session = (int)p->sid;
            if (k->ttys[idx].fg_pgrp < 0)
                k->ttys[idx].fg_pgrp = (int)p->pgid;
        }
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_SLAVE; f->obj = idx;
        /* rwd phase14: tty/console 直开标记节点号, fd
         * setattr/fstat 同 dev_inode[22]/[23] 单源。 */
        f->dev = !strcmp(dg38, "/dev/console") ? 23 : 22;
        f->flags = flags; f->ofd = uk_ofd_new_host(k); /* lk23 */
        f->ctx = uk_label_for_path(k->pol, dg38);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!cov38 && (!strcmp(dg38, "/dev/stdin") || !strcmp(dg38, "/dev/stdout") ||
        !strcmp(dg38, "/dev/stderr"))) {
        int src = !strcmp(dg38, "/dev/stdin") ? 0 :
                  !strcmp(dg38, "/dev/stdout") ? 1 : 2;
        if (!k->fds[src].used) return -UK_ENOENT;
        *f = k->fds[src];
        uk_fd_link_times_clear(f); /* rwd phase21 /dev/std* 重开 */
        uk_fd_obj_ref(k, f, 1);
        if (f->ofd >= 0) k->ofds[f->ofd].ref++;
        return fd;
    }
    /* procfs 生成文件 */
    { char gen[131072]; int gl = uk_procfs_gen /* INIT11 */(k, guest, gen, sizeof(gen));
      /* 接线点 5/6: /etc 三件套写打开不拦截生成面, 回落 copy-up/memfs
       * (guest 改 resolv.conf 后读回自己写的内容); 生成文件
       * O_DIRECTORY 明确 ENOTDIR。 */
      if ((gl >= 0 || gl == -95 || gl == -22) &&
          (flags & UK_O_DIRECTORY))
          return -UK_ENOTDIR; /* ark phase23 */
      /* SELinux 本体只读面写打开 EACCES (真内核 selinuxfs/attr
       * 权限面; 可写面 enforce/attr 放行, 只放行决策不变) */
      if (gl >= 0 && (flags & 3) && uk_secore_is_core_path(guest) &&
          !uk_secore_writable(guest))
          return -UK_EACCES;
      /* Linux内核 phase5: sysctl open 权限面 (phase4 登记偏差
       * 销账)。真内核 /proc/sys 文件 root 属主 0644/0444, 非
       * root 无 CAP_SYS_ADMIN 写打开即 EACCES, 不等到 write
       * 才 EPERM; root/CAP 持有者照常打开, 写面校验不变。
       * DAC 面, SELinux 只放行不变。 */
      if (gl >= 0 && (flags & 3) && !strncmp(guest, "/proc/sys/", 10)) {
          uk_proc *cp = uk_cur_proc(k);
          if (cp && !uk_has_cap(cp, 21)) /* guest phase25 */
              return -UK_EACCES;
      }
      if ((gl >= 0 || gl == -95 || gl == -22) &&
          !((flags & 3) && (!strncmp(guest, "/etc/", 5) ||
             /* debian13 phase4: dbus machine-id 合成面写打开
              * 同 /etc 面回落 copy-up/memfs 接管, 不拦截。 */
             !strcmp(guest, "/var/lib/dbus/machine-id") ||
             /* apt-keyring stubborn phase1: Signed-By keyring
              * 修复视图只读面, 写打开回落 copy-up 不拦截。 */
             !strcmp(guest, "/usr/share/keyrings/"
                            "ubuntu-archive-keyring.gpg")))) {
          if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
          int hi = uk_hostfile_alloc(k, guest, "", -1, 0);
          if (hi < 0) return -UK_ENOSPC;
          if (gl == -95 || gl == -22) { /* ark phase23/26 */
              k->hostfiles[hi].gen = (uint8_t *)xmalloc(1);
              k->hostfiles[hi].gen_len = 0;
              k->hostfiles[hi].gen_err = -gl;
          } else {
              k->hostfiles[hi].gen =
                  (uint8_t *)xmalloc((size_t)gl + 1);
              memcpy(k->hostfiles[hi].gen, gen, (size_t)gl);
              k->hostfiles[hi].gen_len = (uint32_t)gl;
          }
          memset(f, 0, sizeof(*f));
          f->used = 1; f->kind = UK_FD_HOSTFILE; f->obj = hi;
          f->flags = flags; f->ofd = uk_ofd_new_host(k); /* phase57 */
          f->ctx = uk_label_for_path(k->pol, guest);
          f->gen = ++k->fd_gen_ctr;
          return fd;
      } }
    /* ark phase10: cgroupfs 内 O_CREAT 普通文件 EPERM
     * (接口文件已由生成面处理, 子目录走目录面; 盖住
     * 挂载让行)。旧面落 memfs 假建普通文件。 */
    if (!cov38 && (flags & 0x40u) &&
        !strncmp(guest, "/sys/fs/cgroup/", 15) &&
        !uk_cg_is_child_dir(k, guest))
        return -UK_EPERM;
    /* distro phase140: 合成面 O_CREAT 新名按宿主 errno
     * 拒 (proc ENOENT/sys EROFS/pts EACCES), 旧面落
     * memfs 假建影子。既有目录/合成/上层/下层条目
     * 不误伤 (生成面已在上方返回), O_PATH 忽略
     * O_CREAT 照常, mqueue creat mq 面保留。 */
    if (!cov38 && (flags & 0x40u) && !(flags & UK_O_PATH)) {
        int ce140 = uk_synth_create_errno140(guest, 0);
        if (ce140 && !uk_is_dir_guest(k, guest) &&
            !uk_synth_stat_exists84(k, guest, NULL)) {
            char mp140[UK_PATH_CAP];
            uk_memfs_path(k, guest, mp140, sizeof(mp140));
            if (uk_file_find(k, mp140) < 0 &&
                (uk_persist_whiteouted(k, guest) ||
                 !uk_persist_lower_exists(k, mp140)))
                return ce140;
        }
    }
    /* rootfs 最终分量符号链接 (phase22): O_NOFOLLOW(aarch64 0x8000) 不跟随
     * 恒 ELOOP (带 O_DIRECTORY 为 ENOTDIR, 宿主实测); O_PATH|
     * O_NOFOLLOW 取链接本身 fd (copy-up 上层链接条目同源 fstat/
     * readlink; 带 O_DIRECTORY ENOTDIR); O_CREAT|O_EXCL 链接已存
     * (含悬空) EEXIST, 不建上层文件遮蔽。memfs 条目遮蔽时不走
     * 此面 (overlay 循环处理), whiteout 不复活。O_PATH 单独跟随
     * 目标同普通打开, 悬空 ENOENT 由下行路径判定。 */
    if ((flags & UK_O_NOFOLLOW) ||
        ((flags & 0xc0u) == 0xc0u && !(flags & 0x200000u))) {
        char mpath[UK_PATH_CAP], host[512];
        struct stat lst;
        uk_memfs_path(k, guest, mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_whiteouted(k, guest) &&
            uk_host_resolve(k, guest, host, sizeof(host), 0) == 0 &&
            lstat(host, &lst) == 0 && S_ISLNK(lst.st_mode)) {
            if ((flags & 0xc0u) == 0xc0u && !(flags & 0x200000u))
                return -UK_EEXIST;
            if (flags & UK_O_DIRECTORY) return -UK_ENOTDIR;
            if (!(flags & 0x200000u)) return -UK_ELOOP;
            if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
            { int32_t fi = uk_overlay_copyup(k, guest, mpath);
              if (fi < 0) return -UK_ENOENT;
              memset(f, 0, sizeof(*f));
              f->used = 1; f->file = (uint32_t)fi; f->flags = flags;
              f->ctx = k->files[fi].ctx;
              f->ofd = uk_ofd_new(k, (uint32_t)fi);
              return fd; }
        }
    }
    /* guest phase39: /dev/fd 本身是链接, O_NOFOLLOW 非
     * O_PATH ELOOP、O_CREAT|O_EXCL EEXIST (宿主实测),
     * 其余跟随到 fd 目录走下方目录面。 */
    if (!cov38 && !strcmp(dg38, "/dev/fd") && !(flags & 0x200000u)) {
        if (flags & UK_O_NOFOLLOW) return -UK_ELOOP;
        if ((flags & 0xc0u) == 0xc0u) return -UK_EEXIST;
    }
    /* 目录 (写打开 EISDIR 同真内核; O_PATH accmode 忽略) */
    if (uk_is_dir_guest(k, guest)) {
        char host[1024]; int hi;
        if ((flags & 3) && !(flags & 0x200000u)) return -UK_EISDIR;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        if (uk_host_resolve(k, guest, host, sizeof(host), 1) != 0)
            host[0] = 0;
        hi = uk_hostfile_alloc(k, guest, host, -1, 1);
        if (hi < 0) return -UK_ENOSPC;
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_DIR; f->obj = hi;
        uk_dir_snapshot(k, &k->hostfiles[hi], guest); /* P0 含本 fd */
        f->flags = flags; f->ofd = uk_ofd_new_host(k); /* phase57 */
        f->ctx = uk_label_for_path(k->pol, guest);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    /* rootfs-boot phase46: O_DIRECTORY 不在此提前 ENOTDIR
     * (aarch64 O_DIRECTORY=0x4000; O_DIRECT=0x10000 普通
     * 文件忽略 DN1)。最终分量为符号链接时 uk_is_dir_guest
     * 不跟随 memfs 链接, 旧面链接->目录恒 ENOTDIR 而
     * flags=0 可开; 现落 overlay 展开后按目标类型判定
     * (目录可开/写 EISDIR, 文件 ENOTDIR, 悬空 ENOENT),
     * 下层普通文件在 host 面判定, 上层普通文件回落
     * openat memfs 面判定。 */
    /* overlay 上层优先: memfs 条目遮蔽下层同名文件 (copy-up 后
     * 读打开必须见新内容); whiteout 遮蔽下层 -> ENOENT;
     * 上层符号链接跟随目标在 guest 视图内解析。 */
    { char cur[UK_PATH_CAP]; int hop;
      snprintf(cur, sizeof(cur), "%s", guest);
      for (hop = 0; hop < 8; hop++) {
          char mpath[UK_PATH_CAP]; int32_t fi; uint32_t mt;
          uk_memfs_path(k, cur, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath);
          if (fi < 0) {
              if (uk_persist_whiteouted(k, cur))
                  return (flags & 0x40u) && hop == 0 ? -100 : -UK_ENOENT;
              /* RW-DELETE phase1: 下层符号链接 (memfs 无条目)
               * 旧面落宿主 follow 打开下层目标, 目标已 copy-up
               * 覆写时读到陈旧下层内容 (实测 link->lower.txt
               * 覆写后仍读 LOWER)。先在 guest 视图展开链接
               * 再走上层优先循环, 目标上层条目照常遮蔽。 */
              if (!(flags & UK_O_NOFOLLOW) &&
                  !((flags & 0xc0u) == 0xc0u &&
                    !(flags & 0x200000u))) {
                  char exp_[UK_PATH_CAP], host_[512];
                  snprintf(exp_, sizeof(exp_), "%s", cur);
                  if (uk_host_resolve(k, cur, host_,
                                      sizeof(host_), 0) == 0 &&
                      uk_expand_links(k, exp_, sizeof(exp_), 1,
                                      0, "/", NULL) == 0 &&
                      strcmp(exp_, cur)) {
                      snprintf(cur, sizeof(cur), "%s", exp_);
                      continue;
                  }
              }
              if (hop) {
                  /* 经上层链接到达下层/不存在目标 (phase22):
                   * 递归 -100 不再回落 openat 打开链接本身 (旧
                   * 悬空链接可读目标串)。写打开 rootfs 普通文件
                   * copy-up 目标; O_CREAT 悬空链接建目标文件;
                   * 其余 ENOENT (O_PATH 悬空同)。 */
                  int32_t fr = uk_f_open(k, cur, flags);
                  if (fr != -100) return fr;
                  /* phase46: 悬空链接 O_DIRECTORY 不 copy-up/
                   * 不建目标文件冒充目录: O_CREAT EINVAL,
                   * 其余 ENOENT 同宿主。 */
                  if (flags & UK_O_DIRECTORY)
                      return (flags & 0x40u) && !(flags & 0x200000u)
                                 ? -UK_EINVAL : -UK_ENOENT;
                  if (!(flags & 0x200000u) && (flags & 3)) {
                      if (uk_file_max_reached(k))
                          return -UK_ENFILE; /* phase7 */
                      int32_t cf = uk_overlay_copyup(k, cur, mpath);
                      if (cf >= 0 &&
                          (k->files[cf].mode & 0170000u) == 0100000u) {
                          memset(f, 0, sizeof(*f));
                          f->used = 1; f->file = (uint32_t)cf;
                          f->flags = flags; f->ctx = k->files[cf].ctx;
                          f->ofd = uk_ofd_new(k, (uint32_t)cf);
                          f->off = (flags & 0x400) ? k->files[cf].len : 0;
                          if (flags & 0x200) {
                              k->files[cf].len = 0;
                              uk_file_touch(k, cf, 6);
                              (void)uk_persist_sync_idx(k, cf);
                          }
                          return fd;
                      }
                  }
                  if (!(flags & 0x200000u) && (flags & 0x40u)) {
                      if (uk_file_max_reached(k))
                          return -UK_ENFILE; /* phase7 */
                      int32_t nf = uk_file_new(
                          k, mpath, uk_label_for_path(k->pol, cur));
                      if (nf < 0) return -UK_ENOSPC;
                      uk_secore_fscreate_apply(k, nf);
                      k->files[nf].mode =
                          0100000u | (0644u & ~k->umask_val);
                      memset(f, 0, sizeof(*f));
                      f->used = 1; f->file = (uint32_t)nf;
                      f->flags = flags; f->ctx = k->files[nf].ctx;
                      f->ofd = uk_ofd_new(k, (uint32_t)nf);
                      (void)uk_persist_sync_idx(k, nf);
                      return fd;
                  }
                  return -UK_ENOENT;
              }
              /* guest phase62: 下层硬链接另一名已 copy-up
               * 且可能已改内容时, 本名读打开先 copy-up 入
               * 组克隆组员当前内容, 回 -100 走 openat memfs
               * 面 (含 DAC/EXCL/TRUNC 同口径); 无组员维持
               * 下层直读。O_PATH 不 copy-up (phase22)。 */
              if (!(flags & 0x200000u) &&
                  uk_overlay_lower_sibling(k, cur) >= 0 &&
                  uk_overlay_copyup(k, cur, mpath) >= 0)
                  return -100;
              break;
          }
          mt = k->files[fi].mode & 0170000u;
          if (mt == 0120000u && (flags & UK_O_NOFOLLOW)) {
              /* memfs 链接 O_NOFOLLOW (phase22, 宿主实测口径):
               * O_CREAT|O_EXCL EEXIST; 带 O_DIRECTORY ENOTDIR;
               * O_PATH|O_NOFOLLOW 链接本身 fd; 其余 ELOOP。 */
              if ((flags & 0xc0u) == 0xc0u && !(flags & 0x200000u))
                  return -UK_EEXIST;
              if (flags & UK_O_DIRECTORY) return -UK_ENOTDIR;
              if (!(flags & 0x200000u)) return -UK_ELOOP;
              if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
              memset(f, 0, sizeof(*f));
              f->used = 1; f->file = (uint32_t)fi; f->flags = flags;
              f->ctx = k->files[fi].ctx;
              f->ofd = uk_ofd_new(k, (uint32_t)fi);
              return fd;
          }
          if (mt == 0120000u && (flags & 0xc0u) == 0xc0u &&
              !(flags & 0x200000u))
              return -UK_EEXIST; /* 悬空链接 CREAT|EXCL 同 */
          if (mt == 0120000u) {
              char tgt[UK_PATH_CAP], ncur[UK_PATH_CAP];
              uint32_t tl = k->files[fi].len;
              if (tl >= sizeof(tgt)) return -UK_ENAMETOOLONG;
              memcpy(tgt, k->files[fi].data, tl); tgt[tl] = 0;
              if (tgt[0] == '/') {
                  if (uk_path_normalize("/", tgt, ncur, sizeof(ncur)))
                      return -UK_ENAMETOOLONG;
              } else {
                  char dir[UK_PATH_CAP]; char *sl;
                  snprintf(dir, sizeof(dir), "%s", cur);
                  sl = strrchr(dir, '/');
                  if (sl) *sl = 0;
                  if (uk_path_normalize(dir[0] ? dir : "/", tgt, ncur,
                                        sizeof(ncur)))
                      return -UK_ENAMETOOLONG;
              }
              if (!strcmp(ncur, cur)) return -UK_ELOOP;
              /* guest phase11: 链接目标中间分量搜索 x */
              if (uk_path_search_check(k, ncur))
                  return -UK_EACCES;
              snprintf(cur, sizeof(cur), "%s", ncur);
              continue;
          }
          if (mt == 0 || mt == 0100000u) {
              if (!hop) return -100; /* 上层普通文件: openat memfs 路径 */
              /* phase46: 经链接到达普通文件 O_DIRECTORY
               * ENOTDIR 同宿主 (旧面提前判定同值, 现展开后)。 */
              if (flags & UK_O_DIRECTORY) return -UK_ENOTDIR;
              /* 经上层符号链接到达: 直接构造 memfs fd (回落 openat
               * 会按原链接路径打开链接本身, 故不能返回 -100) */
              /* guest phase36: O_TRUNC 遇 SHRINK seal EPERM
               * (链接目标为 sealed memfd 合成路径形)。 */
              if ((flags & 0x200) && !(flags & 0x200000u) &&
                  k->files[fi].len > 0 &&
                  (k->files[fi].seals & 0x02u))
                  return -UK_EPERM;
              if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
              memset(f, 0, sizeof(*f));
              f->used = 1; f->file = (uint32_t)fi; f->flags = flags;
              f->ctx = k->files[fi].ctx; f->ofd = uk_ofd_new(k, (uint32_t)fi);
              f->off = (flags & 0x400) ? k->files[fi].len : 0;
              if ((flags & 0x200) &&
                  !(flags & 0x200000u)) { /* O_PATH 忽略 O_TRUNC;
                   * guest phase36: RDONLY|O_TRUNC 同宿主截断 */
                  k->files[fi].len = 0;
                  uk_file_touch(k, fi, 6);
                  (void)uk_persist_sync_idx(k, fi);
              }
              return fd;
          }
          /* guest phase14: MS_NODEV 下打开字符/块设备节点
           * EACCES (O_PATH 不打开设备照常); 旧面落 -100 回落
           * openat 当普通 memfs 文件打开。普通文件不受影响。 */
          if ((mt == 0020000u || mt == 0060000u) &&
              !(flags & 0x200000u) && uk_mount_nodev_check(k, cur))
              return -UK_EACCES;
          if (mt == 0040000u && hop) {
              char host[1024]; int hi;
              /* phase46: 经链接到达目录写打开 EISDIR 同
               * 直开目录面 (旧面展开后无判定假成功)。 */
              if ((flags & 3) && !(flags & 0x200000u))
                  return -UK_EISDIR;
              if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
              if (uk_host_resolve(k, cur, host, sizeof(host), 1) != 0)
                  host[0] = 0;
              hi = uk_hostfile_alloc(k, cur, host, -1, 1);
              if (hi < 0) return -UK_ENOSPC;
              memset(f, 0, sizeof(*f));
              f->used = 1; f->kind = UK_FD_DIR; f->obj = hi;
              uk_dir_snapshot(k, &k->hostfiles[hi], cur); /* P0 含本 fd */
              f->flags = flags; f->ofd = uk_ofd_new_host(k); /* phase57 */
              f->ctx = uk_label_for_path(k->pol, cur);
              f->gen = ++k->fd_gen_ctr;
              return fd;
          }
          /* phase46: 其余类型 (socket/设备节点等) 经链接
           * 到达 O_DIRECTORY ENOTDIR 同宿主。 */
          if (flags & UK_O_DIRECTORY) return -UK_ENOTDIR;
          break;
      }
      if (hop >= 8) return -UK_ELOOP; }
    /* rootfs host 文件 (只读; 写打开小文件 copy-up 到 memfs 由调用方) */
    { char host[1024]; int rc = uk_host_resolve(k, guest, host, sizeof(host), 1);
      struct stat st;
      if (rc == -3) return -UK_ELOOP;
      if (rc == 0 && stat(host, &st) == 0 && S_ISREG(st.st_mode)) {
          int hfd, hi;
          /* phase46: 下层普通文件 O_DIRECTORY ENOTDIR
           * (含经下层链接到达; 旧面提前判定同值)。 */
          if (flags & UK_O_DIRECTORY) return -UK_ENOTDIR;
          if ((flags & 3) != 0 && !(flags & 0x200000u))
              return -100; /* 写: 回落 copy-up/memfs; O_PATH 不 copy-up */
          if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
          hfd = open(host, O_RDONLY);
          if (hfd < 0) return -UK_EACCES;
          hi = uk_hostfile_alloc(k, guest, host, hfd, 0);
          if (hi < 0) { close(hfd); return -UK_ENOSPC; }
          memset(f, 0, sizeof(*f));
          f->used = 1; f->kind = UK_FD_HOSTFILE; f->obj = hi;
          f->flags = flags; f->ofd = uk_ofd_new_host(k); /* phase57 */
          f->ctx = uk_label_for_path(k->pol, guest);
          f->gen = ++k->fd_gen_ctr;
          return fd;
      }
      if (rc == 0 && stat(host, &st) == 0 && !S_ISREG(st.st_mode)) {
          /* guest phase14: 宿主下层设备文件 nodev 同判 EACCES */
          if ((S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) &&
              !(flags & 0x200000u) && uk_mount_nodev_check(k, guest))
              return -UK_EACCES;
          return -UK_EINVAL;
      }
    }
    return -100;
}

/* 阶段 F fd 读。返回字节数/-errno; 阻塞时置 block_req 并返回 -EAGAIN
 * (wrapper 据此 BLOCK, VM 路径直接见 EAGAIN 登记)。 */
static int32_t uk_f_read(uk_kernel *k, uint32_t fd, uint32_t buf, uint32_t n) {
    uk_fd *f = &k->fds[fd];
    uk_proc *p = uk_cur_proc(k);
    if (uk_mem_check(k, buf, n, 2)) return -UK_EFAULT;
    if (!n) return 0;
    switch (f->kind) {
    case 15: case 16: case 17: case 18: case 19: case 20:
    case 21: case 22: case 23: case 24: case 25: case 26:
        return uk_extra_read(k, fd, buf, n); /* inotify/signalfd/timerfd */
    case UK_FD_SOCK: case UK_FD_EVENTFD:
        return uk_sock_read(k, fd, buf, n);
    case UK_FD_DEVNULL:
        /* guest phase37: dev accmode 强制 (WRONLY/O_PATH
         * 读 EBADF, 同宿主; proc-fd 重开换向后生效)。 */
        if ((f->flags & 3) == 1 || (f->flags & UK_O_PATH))
            return -UK_EBADF;
        /* distro phase100: /dev/full 读面同 /dev/zero 回零
         * 字节 (宿主实测), 旧面回 0 冒充 EOF; 写面仍
         * ENOSPC 不变。 */
        if (f->dev == 1 || f->dev == 2) {
            memset(k->mem + buf, 0, n); return (int32_t)n;
        }
        if (f->dev == 3 || f->dev == 4) {
            /* init-boot phase2: 熵源同 getrandom (宿主熵;
             * --seed 确定性同源明示), 永不 EOF */
            uint32_t i;
            if (k->rng) {
                for (i = 0; i < n; i++) {
                    k->rng = k->rng*6364136223846793005ULL
                             + 1442695040888963407ULL;
                    k->mem[buf+i] = (uint8_t)(k->rng>>33);
                }
                return (int32_t)n;
            }
            { FILE *rf = fopen("/dev/urandom", "rb"); size_t got;
              if (!rf) return -UK_EAGAIN;
              got = fread(k->mem + buf, 1, n, rf); fclose(rf);
              if (got < n) return got ? (int32_t)got : -UK_EAGAIN;
              return (int32_t)n; }
        }
        return 0;
    case UK_FD_DIR: return -UK_EISDIR;
    case UK_FD_PIPE: {
        uk_pipe *pp = &k->pipes[f->obj];
        if ((f->flags & 3) == 1) return -UK_EBADF;
        if (pp->len) {
            uint32_t got = uk_ring_get(pp->buf, UK_PIPE_CAP, &pp->head,
                                       &pp->len, k->mem + buf, n);
            if (got) uk_fd_owner_notify(k, UK_FD_PIPE, f->obj, 1);
            uk_service_waiters(k); /* phase83 腾空唤醒写者 */
            return (int32_t)got;
        }
        if (pp->writers <= 0) return 0;
        if (f->flags & 0x800u) return -UK_EAGAIN;
        k->block_req.kind = 1; k->block_req.obj = f->obj;
        k->block_req.buf = buf; k->block_req.len = n;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    }
    case UK_FD_PTY_SLAVE: {
        uk_tty *t = &k->ttys[f->obj];
        if (t->console) uk_console_feed(k);
        /* 后台进程组读控制终端: SIGTTIN (阻塞/忽略时 EIO;
         * 孤儿进程组直接 EIO 不发信号, POSIX) */
        if (p->ctty == f->obj && t->fg_pgrp > 0 &&
            (int)p->pgid != t->fg_pgrp && p->sid == (uint32_t)t->session) {
            if (uk_pgrp_orphaned(k, p->pgid)) return -UK_EIO;
            if (!(p->blocked & (1ull << 20)) && p->handler[21] != 1) {
                uk_sig_send(k, p, 21);
                return -UK_EINTR;
            }
            return -UK_EIO;
        }
        /* distro phase113: raw VTIME>0 读者串行队列。排队者
         * 即使数据已足也阻塞等晋升 (宿主 tty 读串行化);
         * O_NONBLOCK 不入队立即处置同宿主。 */
        { uint32_t rtid = uk_tls_tid ? uk_tls_tid : p->pid;
          int vraw = !(t->tio.lflag & UK_TC_ICANON) && t->tio.cc[5];
          if (vraw && !(f->flags & 0x800u) && t->master_open > 0 &&
              uk_tty_vtime_queued(t, rtid)) {
              uk_tty_vtime_register(t, rtid);
              k->block_req.kind = 2; k->block_req.obj = f->obj;
              k->block_req.buf = buf; k->block_req.len = n;
              k->block_req.options = 0;
              k->block_req.timeout_ms = -1;
              return -UK_EAGAIN;
          }
          if (t->in_len) {
            if ((t->tio.lflag & UK_TC_ICANON) &&
                t->inq[t->in_head] == 0x04) {
                uint8_t tmp;
                uk_ring_get(t->inq, sizeof(t->inq), &t->in_head,
                            &t->in_len, &tmp, 1);
                uk_service_waiters(k);
                return 0;
            }
            if (!(t->tio.lflag & UK_TC_ICANON) && t->tio.cc[6] &&
                !(f->flags & 0x800u) && t->master_open > 0 &&
                t->in_len < (n < t->tio.cc[6] ? n : t->tio.cc[6])) {
                int64_t now = uk_wall_ms();
                if (!t->tio.cc[5]) {
                    k->block_req.kind = 2; k->block_req.obj = f->obj;
                    k->block_req.buf = buf; k->block_req.len = n;
                    k->block_req.options = 0;
                    k->block_req.timeout_ms = -1;
                    return -UK_EAGAIN;
                }
                { int qi = uk_tty_vtime_register(t, rtid);
                  int64_t dl = qi >= 0 ? t->vtime_dls[qi] : -1;
                  if (qi > 0 || dl > now) {
                      k->block_req.kind = 2; k->block_req.obj = f->obj;
                      k->block_req.buf = buf; k->block_req.len = n;
                      k->block_req.options = 0;
                      k->block_req.timeout_ms = qi > 0 ? -1 : dl - now;
                      return -UK_EAGAIN;
                  }
                  uk_tty_vtime_done(k, t, rtid); /* 到期回部分 */
                }
            }
            { uint32_t got = n, i;
              if (got > t->in_len) got = t->in_len;
              if (t->tio.lflag & UK_TC_ICANON)
                  got = uk_tty_canon_seg(t, got); /* phase122 段边界 */
              (void)i;
              got = uk_ring_get(t->inq, sizeof(t->inq), &t->in_head,
                                &t->in_len, k->mem + buf, got);
              uk_tty_vtime_done(k, t, rtid);
              uk_service_waiters(k);
              return (int32_t)got; }
          }
          if (t->master_open <= 0) {
              uk_tty_vtime_done(k, t, rtid);
              return 0;
          }
          if (f->flags & 0x800u) return -UK_EAGAIN;
          if (!(t->tio.lflag & UK_TC_ICANON) && t->tio.cc[6] == 0 &&
              t->tio.cc[5] == 0)
              return 0;
          k->block_req.kind = 2; k->block_req.obj = f->obj;
          k->block_req.buf = buf; k->block_req.len = n;
          k->block_req.options = 0;
          k->block_req.timeout_ms = -1;
          if (vraw) {
              int qi = uk_tty_vtime_register(t, rtid);
              int64_t now = uk_wall_ms();
              int64_t dl = qi >= 0 ? t->vtime_dls[qi] : -1;
              if (qi == 0 && dl > 0) {
                  if (now >= dl) {
                      uk_tty_vtime_done(k, t, rtid);
                      return 0; /* VMIN=0 VTIME 到期回 0 */
                  }
                  k->block_req.timeout_ms = dl - now;
              }
              /* VMIN>0 空等首字节不起计时; 排队者晋升后
               * uk_tty_vtime_done 按状态置 waiter deadline。 */
          }
          return -UK_EAGAIN;
        }
    }
    case UK_FD_PTY_MASTER: {
        uk_tty *t = &k->ttys[f->obj];
        if (t->packet && t->pkt_status) {
            uint8_t st = (uint8_t)t->pkt_status; t->pkt_status = 0;
            if (vm_write(k, buf, &st, 1)) return -UK_EFAULT;
            return 1;                    /* 状态变化单独投递 (batch-83) */
        }
        if (t->out_len) { /* phase112 已排队照常读 */
            uint32_t off = 0, got;
            if (t->packet) {             /* TIOCPKT_DATA=0 前缀 */
                uint8_t z = 0;
                if (n < 2) return -UK_EINVAL;
                if (vm_write(k, buf, &z, 1)) return -UK_EFAULT;
                off = 1;
            }
            got = uk_ring_get(t->outq, sizeof(t->outq),
                &t->out_head, &t->out_len, k->mem + buf + off, n - off);
            uk_service_waiters(k); /* phase83 腾空唤醒 slave 写者 */
            return (int32_t)(got + off);
        }
        if (t->slave_open <= 0) return -UK_EIO;
        if (f->flags & 0x800u) return -UK_EAGAIN;
        k->block_req.kind = 3; k->block_req.obj = f->obj;
        k->block_req.buf = buf; k->block_req.len = n;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    }
    case UK_FD_HOSTFILE: {
        uk_hostfile *h = &k->hostfiles[f->obj];
        /* guest phase43: accmode 强制 (WRONLY/O_PATH 读
         * EBADF 同宿主; proc-fd 重开换向后生效, 旧面
         * 无守卫 WRONLY 重开仍可读)。 */
        if ((f->flags & 3) == 1 || (f->flags & UK_O_PATH))
            return -UK_EBADF;
        if (h->gen_err) return -h->gen_err; /* ark phase23 */
        if (h->gen) {
            uint32_t got = 0;
            if (f->off < h->gen_len) {
                got = h->gen_len - f->off;
                if (got > n) got = n;
                memcpy(k->mem + buf, h->gen + f->off, got);
                f->off += got;
            }
            return (int32_t)got;
        }
        { ssize_t got = pread(h->hostfd, k->mem + buf, n, f->off);
          if (got < 0) return -UK_EIO;
          f->off += (uint32_t)got;
          if (got > 0) /* guest phase51 DN_ACCESS lower */
              uk_notify_event(k, h->guest, 1);
          return (int32_t)got; }
    }
    default: return -UK_EINVAL;
    }
}
static int32_t uk_f_write(uk_kernel *k, uint32_t fd, uint32_t buf, uint32_t n) {
    uk_fd *f = &k->fds[fd];
    uk_proc *p = uk_cur_proc(k);
    if (uk_mem_check(k, buf, n, 1)) return -UK_EFAULT;
    switch (f->kind) {
    case 18: case 21: case 22: case 23: case 24: case 25:
    case 26: /* distro phase143: mq 写面 EINVAL 入 extra */
        return uk_extra_write(k, fd, buf, n);
    case UK_FD_SOCK: case UK_FD_EVENTFD:
        return uk_sock_write(k, fd, buf, n);
    case UK_FD_DEVNULL:
        /* guest phase37: RDONLY/O_PATH 写 EBADF 同宿主。 */
        if ((f->flags & 3) == 0 || (f->flags & UK_O_PATH))
            return -UK_EBADF;
        if (f->dev == 2) return -28; /* ENOSPC /dev/full */
        return (int32_t)n;
    case UK_FD_DIR: return -UK_EISDIR;
    case UK_FD_PIPE: {
        uk_pipe *pp = &k->pipes[f->obj];
        uint32_t put;
        if (!((f->flags & 3) == 1 || (f->flags & 3) == 2)) return -UK_EBADF;
        if (pp->readers <= 0) {
            uk_sig_send(k, p, 13);          /* SIGPIPE */
            return -UK_EPIPE;
        }
        /* distro phase64: <=PIPE_BUF 原子写 (pipe(7)): 空间不足
         * 零字节落入回 EAGAIN, 阻塞 fd 由 svc_thread 外层
         * kind8 重放等待 (信号 EINTR/SA_RESTART 分类同源),
         * 非阻塞 fd 直接 EAGAIN。旧面无条件部分写回短计数,
         * 破原子性/多写者交错。
         * distro phase68: >PIPE_BUF 阻塞写全量口径 (phase64
         * 登记偏差): n<=管道容量且阻塞 fd 空间不足零落入
         * EAGAIN 整段等待重放 (信号 EINTR 零落入, 不冒充
         * Linux 部分已写量); 非阻塞/>容量保留部分写推进。 */
        if (n && uk_pipe_space(pp) < n &&
            (n <= 4096 || (n <= uk_pipe_cap(pp) && !(f->flags & 0x800u)))) { /* init-boot phase32 */
            /* distro phase84: 阻塞 fd 置 kind8 options=3 waiter
             * (sibling 交调度器等腾空 copy-in, 无 sibling 宿主
             * 重放同 TTY); 非阻塞不置, 直接 EAGAIN。旧面不置
             * block_req, sibling 阻塞写误回 EAGAIN。 */
            if (!(f->flags & 0x800u)) {
                k->block_req.kind = 8; k->block_req.obj = f->obj;
                k->block_req.buf = buf; k->block_req.len = n;
                k->block_req.options = 3; /* phase84 pipe 写 */
                k->block_req.timeout_ms = -1;
            }
            return -UK_EAGAIN;
        }
        /* init-boot phase32: 落入量按逻辑容量封顶
         * (非阻塞 >PIPE_BUF 部分写不越 PipeSize) */
        put = uk_ring_put(pp->buf, UK_PIPE_CAP, &pp->head, &pp->len,
                          k->mem + buf,
                          n < uk_pipe_space(pp) ? n
                                                : uk_pipe_space(pp));
        if (put) { pp->gen++;   /* epoll ET drain+refill 边沿 */
            uk_fd_owner_notify(k, UK_FD_PIPE, f->obj, 0); }
        uk_service_waiters(k);
        if (!put && n) {
            if (f->flags & 0x800u) return -UK_EAGAIN;
            /* phase84: >容量写满零推进同置 kind8 options=3,
             * 腾空后部分推进回已写量。 */
            k->block_req.kind = 8; k->block_req.obj = f->obj;
            k->block_req.buf = buf; k->block_req.len = n;
            k->block_req.options = 3;
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        return (int32_t)put;
    }
    case UK_FD_PTY_SLAVE: {
        uk_tty *t = &k->ttys[f->obj];
        if (!t->console && t->master_open <= 0) return -UK_EIO; /* hangup */
        if ((t->tio.lflag & UK_TC_TOSTOP) && p->ctty == f->obj &&
            t->fg_pgrp > 0 && (int)p->pgid != t->fg_pgrp &&
            p->sid == (uint32_t)t->session &&
            !(p->blocked & (1ull << 21)) && p->handler[22] != 1) {
            if (uk_pgrp_orphaned(k, p->pgid)) return -UK_EIO;
            uk_sig_send(k, p, 22);          /* SIGTTOU */
            return -UK_EINTR;
        } /* 阻塞/忽略 SIGTTOU: 写放行 (POSIX) */
        { int32_t w = uk_tty_slave_write(k, t, k->mem + buf, n);
          /* distro phase79: outq 满零接受 — 非阻塞 EAGAIN,
           * 阻塞 fd kind8 重放等待 master 腾空 (信号 EINTR/
           * SA_RESTART 分类同 pipe 写满); 短写回已接受量。 */
          if (!w && n) {
              if (f->flags & 0x800u) return -UK_EAGAIN;
              k->block_req.kind = 8; k->block_req.obj = f->obj;
              k->block_req.buf = buf; k->block_req.len = n;
              k->block_req.options = 1; /* phase83 slave 写 */
              k->block_req.timeout_ms = -1;
              return -UK_EAGAIN;
          }
          return w; }
    }
    case UK_FD_PTY_MASTER: {
        uk_tty *t = &k->ttys[f->obj];
        uint32_t w = uk_tty_input(k, t, k->mem + buf, n);
        /* distro phase80: inq 满零消费 — 非阻塞 EAGAIN, 阻塞
         * kind8 重放等 slave 腾空 (同 slave 写满 phase79)。 */
        if (!w && n) {
            if (f->flags & 0x800u) return -UK_EAGAIN;
            k->block_req.kind = 8; k->block_req.obj = f->obj;
            k->block_req.buf = buf; k->block_req.len = n;
            k->block_req.options = 2; /* phase83 master 写 */
            k->block_req.timeout_ms = -1;
            return -UK_EAGAIN;
        }
        return (int32_t)w;
    }
    case UK_FD_HOSTFILE: { /* SELinux 本体写面 (enforce/attr/事务) */
        uk_hostfile *h = &k->hostfiles[f->obj];
        /* guest phase43: RDONLY/O_PATH 写 EBADF 先于
         * EROFS/可写面 (同宿主, 与 root 无关; 旧面
         * RDONLY 写生成文件回 EROFS)。 */
        if ((f->flags & 3) == 0 || (f->flags & UK_O_PATH))
            return -UK_EBADF;
        if (h->gen && uk_secore_writable(h->guest))
            return uk_secore_write(k, h, h->guest, k->mem + buf, n);
        /* Linux内核 phase4: sysctl 写面 (vm/hostname), 其余生成
         * 文件仍 EROFS 响亮拒绝不假成功。 */
        if (h->gen && uk_idmap_writable(h->guest))
            return uk_idmap_write(k, h->guest, k->mem + buf, n);
        if (h->gen && uk_oom_adj_writable(h->guest)) /* INIT25 */
            return uk_oom_adj_write(k, h->guest, k->mem + buf, n);
        if (h->gen && uk_loginuid_writable(h->guest)) /* INIT26 */
            return uk_loginuid_write(k, h->guest, k->mem + buf, n);
        if (h->gen && uk_sysctl_writable(h->guest))
            return uk_sysctl_write(k, h->guest, k->mem + buf, n);
        if (h->gen && uk_power_writable(h->guest)) /* ark phase6 */
            return uk_power_write(k, h->guest, k->mem + buf, n);
        if (h->gen && uk_kernel_writable(h->guest)) /* ark45 */
            return uk_kernel_write(k, h->guest, k->mem + buf, n);
        if (h->gen && uk_psi_writable(h->guest)) /* ark phase7 */
            return uk_psi_write(k, h, k->mem + buf, n);
        if (h->gen && (uk_cgroup_writable(h->guest) ||
                       uk_cg_core_ro_write(h->guest))) /* ark9/27 */
            return uk_cgroup_write(k, h->guest, k->mem + buf, n);
        return -UK_EROFS; }
    default: return -UK_EINVAL;
    }
}
/* rootfs-boot phase53: 合成叶 stat 三时间取 guest
 * 墙钟当前值 (含 clock_settime 偏移同源)。 */
static void uk_stat_wall53(uk_kernel *k, uint8_t *st) {
    struct timespec ts53;
    uk_now_real(k, &ts53);
    uk_put64(st, 72, (uint64_t)ts53.tv_sec);
    uk_put64(st, 80, (uint64_t)ts53.tv_nsec);
    uk_put64(st, 88, (uint64_t)ts53.tv_sec);
    uk_put64(st, 96, (uint64_t)ts53.tv_nsec);
    uk_put64(st, 104, (uint64_t)ts53.tv_sec);
    uk_put64(st, 112, (uint64_t)ts53.tv_nsec);
}
/* host/设备 stat 填充 (asm-generic 128B)。0 成功, -1 不适用。 */
static int uk_f_stat(uk_kernel *k, const char *guest, uint32_t buf,
                     int follow) {
    uint8_t st[128]; struct stat hs; char host[1024];
    uint32_t mode = 0; uint64_t size = 0, ino = 1;
    int have = 0, owner_set = 0; /* host-rootfix phase144++: 显式属主
                    * 标记, 尾部 0/0 兜底只在真未写属主时生效 */
    /* phase38: 编码形 (dirfd 换根) 直达合成正典 stat;
     * 视图形盖住判定在各设备面内同源。 */
    char canon38[UK_PATH_CAP];
    const char *orig38 = guest;
    int cov38;
    if (uk_synth_decode(guest, canon38, sizeof(canon38))) {
        guest = canon38; cov38 = 0; /* 编码形不吃盖住判定 */
    } else cov38 = uk_synth_covered(k, guest);
    memset(st, 0, sizeof(st));
    if (!cov38) { /* distro phase143: mq 对象 stat 面
                     * (mode 按 creat 参数, size=80 宿主钉版) */
        uint32_t mm143, mu143, mg143; uint64_t mi143;
        if (uk_mq_file_stat143(k, guest, &mm143, &mu143,
                               &mg143, &mi143)) {
            uk_put64(st, 0, 0x756b); uk_put64(st, 8, mi143);
            uk_put32(st, 16, mm143); uk_put32(st, 20, 1);
            uk_put32(st, 24, mu143); uk_put32(st, 28, mg143);
            uk_put64(st, 48, 80); uk_put32(st, 56, 4096);
            uk_put64(st, 64, 0);
            uk_stat_wall53(k, st);
            return uk_copy_to_user_partial(k, buf, st,
                sizeof(st)) ? -UK_EFAULT : 0;
        }
    }
    { /* linux_kernel phase26: ns 叶 lstat 链接/stat 普通文件
       * 0444 且 ino 与链接内 ino 同源 (宿主实测形) */
      uk_proc *nq; int nidx, nfc;
      if (uk_proc_ns_parse(k, guest, &nq, &nidx, &nfc) &&
          nidx >= 0) {
          uint32_t nino = uk_ns_ino_of(nq, nidx, nfc);
          if (follow) { mode = 0100444u; ino = nino; size = 0; }
          else {
              char tgt[64];
              snprintf(tgt, sizeof(tgt), "%s:[%u]",
                       uk_ns_names[nidx], nino);
              mode = 0120777u; size = strlen(tgt);
              ino = 0x6e730000u + (uint32_t)nidx * 2u + (uint32_t)nfc;
          }
          uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
          uk_put32(st, 16, mode); uk_put32(st, 20, 1);
          uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
          uk_put64(st, 48, size); uk_put32(st, 56, 4096);
          uk_put64(st, 64, (size + 511) / 512);
          uk_stat_wall53(k, st); /* rootfs-boot phase54 ns 叶 */
          return uk_copy_to_user_partial(k, buf, st, sizeof(st)) /* CVE phase51 */ ? -UK_EFAULT : 0;
      } }
    { /* EXEC-PATH-fix: /proc/{self,<pid>}/{exe,cwd,root} stat/
       * lstat。lstat 报链接本身 (size=目标长), stat 跟随目标。 */
      char tgt[UK_PATH_CAP];
      if (uk_proc_link_target(k, guest, tgt, sizeof(tgt)) == 0) {
          if (follow) {
              int sr = uk_f_stat(k, tgt, buf, 1);
              if (sr != -1) return sr;
              /* 目标不在 rootfs/memfs (如 /bin/uksh 合成): 报
               * 普通文件存在, 不假 ENOENT。 */
              mode = 0100755u; size = 0; ino = 212; have = 1;
          } else {
              mode = 0120777u; size = strlen(tgt);
              ino = 212; have = 1;
          }
          uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
          uk_put32(st, 16, mode); uk_put32(st, 20, 1);
          uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
          uk_put64(st, 48, size); uk_put32(st, 56, 4096);
          uk_put64(st, 64, (size + 511) / 512);
          uk_stat_wall53(k, st); /* rootfs-boot phase54 proc 链接叶 */
          return uk_copy_to_user_partial(k, buf, st, sizeof(st)) /* CVE phase51 */ ? -UK_EFAULT : 0;
      } }
    if (!cov38 &&
        (!strcmp(guest, "/dev/stdin") ||
         !strcmp(guest, "/dev/stdout") ||
         !strcmp(guest, "/dev/stderr")) && !follow) {
        /* guest phase40: lstat 报链接本身 (目标
         * /proc/self/fd/N 长 15, fd 已关链接仍在),
         * stat 跟随走下方 fd 解析面。 */
        mode = 0120777u; size = 15;
        ino = 107 + (!strcmp(guest, "/dev/stdin") ? 0 :
                     !strcmp(guest, "/dev/stdout") ? 1 : 2);
        have = 1;
        uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
        uk_put32(st, 16, mode); uk_put32(st, 20, 1);
        uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
        uk_put64(st, 48, size); uk_put32(st, 56, 4096);
        uk_put64(st, 64, (size + 511) / 512);
        uk_stat_wall53(k, st); /* rootfs-boot phase54 /dev/std* */
        return uk_copy_to_user_partial(k, buf, st, sizeof(st)) /* CVE phase51 */ ? -UK_EFAULT : 0;
    }
    if (!cov38 &&
        !strcmp(guest, "/dev/fd") && !follow) {
        /* guest phase39: lstat 报链接本身, stat 跟随目录
         * 走下方 is_dir 面。 */
        /* rootfs-boot phase54: 目标 /proc/self/fd 长 13
         * (旧面 12 与 readlink 串长不一致)。 */
        mode = 0120777u; size = 13; ino = 112; have = 1;
        uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
        uk_put32(st, 16, mode); uk_put32(st, 20, 1);
        uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
        uk_put64(st, 48, size); uk_put32(st, 56, 4096);
        uk_put64(st, 64, (size + 511) / 512);
        uk_stat_wall53(k, st); /* rootfs-boot phase54 /dev/fd */
        return uk_copy_to_user_partial(k, buf, st, sizeof(st)) /* CVE phase51 */ ? -UK_EFAULT : 0;
    }
    { /* P0 apt ExecFork / ls /proc/self/fd: fd 链接 stat/lstat。
       * 旧面恒 ENOENT (目录列得出、stat 不到), apt 回落扫描与
       * closefrom 类工具误判 fd 已关。lstat 报链接本身,
       * stat 跟随到 fd 对象类型 (与 fstat 同口径)。 */
      int srcfd; uk_proc *q = uk_proc_fd_parse(k, guest, &srcfd);
      if (q) {
          uk_fd *tab = uk_proc_fd_tab(k, q);
          char tgt[UK_PATH_CAP];
          if (!tab[srcfd].used) return -1;
          if (!follow) {
              if (uk_fd_link_target(k, &tab[srcfd], tgt, sizeof(tgt)))
                  snprintf(tgt, sizeof(tgt), "/dev/pts/0");
              mode = 0120777u; size = strlen(tgt);
              ino = 500 + (uint64_t)srcfd; have = 1;
          } else {
              uk_fd *f = &tab[srcfd];
              { uint32_t fm17, fu17, fg17;
                mode = uk_fd_inode_face(k, f, &fm17, &fu17, &fg17)
                     ? fm17 /* rwd phase17 */
                     : (f->kind == UK_FD_PIPE ||
                      f->kind == UK_FD_SOCK)
                     ? uk_stream_fd_mode(k, f) /* rwd phase8 */
                     : f->kind == UK_FD_DIR ? 0040755u :
                     f->kind == UK_FD_HOSTFILE ? 0100644u :
                     f->kind == UK_FD_FILE ? 0100644u :
                     uk_chardev_mode(k, f, 0020620u); } /* rwd phase10 */
              ino = 0;
              if ((f->kind == UK_FD_FILE || f->kind == UK_FD_PIPE) &&
                  f->file < k->file_cap && k->files[f->file].used &&
                  (f->kind == UK_FD_FILE ||
                   ((k->files[f->file].mode & 0170000u) == 0010000u &&
                    k->files[f->file].fifo_pipe ==
                        (uint32_t)(f->obj + 1)))) {
                  /* rwd phase7: FIFO 节点 proc-fd stat 同 fstat
                   * 节点面 (mode/nlink/ino), 匿名 pipe 不变。 */
                  if (k->files[f->file].mode & 0170000u)
                      mode = k->files[f->file].mode;
                  if (f->kind == UK_FD_FILE)
                      size = k->files[f->file].len;
                  ino = uk_file_ino(k, (int32_t)f->file);
                  uk_put32(st, 20,
                           uk_file_nlink_face(k, (int32_t)f->file));
              }
              /* rootfs-boot phase55: proc-fd stat follow
               * 生成面同路径面 size/mode (旧面 0/0644)。 */
              if (f->kind == UK_FD_HOSTFILE && f->obj >= 0 &&
                  f->obj < UK_NHOSTF && k->hostfiles[f->obj].gen) {
                  mode = !strncmp(k->hostfiles[f->obj].guest,
                                  "/etc/", 5) ? 0100644u
                                               : 0100444u;
                  size = k->hostfiles[f->obj].gen_len;
              }
              /* rootfs-boot phase56: proc-fd stat follow
               * 非生成 hostfile/dir 同快照面 mode/size/
               * nlink (已删 nlink=0, 旧面恒 0644/0/1)。 */
              if ((f->kind == UK_FD_HOSTFILE ||
                   f->kind == UK_FD_DIR) && f->obj >= 0 &&
                  f->obj < UK_NHOSTF &&
                  !k->hostfiles[f->obj].gen &&
                  k->hostfiles[f->obj].snap_mode) {
                  uk_hostfile *hf56 = &k->hostfiles[f->obj];
                  mode = hf56->snap_mode;
                  size = hf56->snap_size;
                  /* GLIBC P0: proc-fd stat ino 同身份快照,
                   * 不回 fd 号 (顺序复用碰撞) */
                  ino = hf56->snap_ino;
                  uk_put32(st, 20,
                           uk_hostfile_deleted_any(k, hf56)
                           ? 0 : f->kind == UK_FD_DIR
                           ? uk_dir_nlink_face(k, /* phase67 */
                                 hf56->dir_canon[0]
                                 ? hf56->dir_canon : hf56->guest)
                           : hf56->snap_nlink
                           ? hf56->snap_nlink : 1);
              }
              if (!ino)
                  ino = f->kind == UK_FD_PTY_SLAVE &&
                          f->obj >= 0 && f->obj < UK_NTTY &&
                          k->ttys[f->obj].console
                      ? 105u /* distro phase132: console 同路径 ino */
                      : f->kind == UK_FD_PTY_SLAVE
                      ? 0x1000u + (uint32_t)(f->obj >= 0 &&
                          f->obj < UK_NTTY &&
                          k->ttys[f->obj].pts_no >= 0
                          ? k->ttys[f->obj].pts_no : f->obj)
                      : uk_chardev_ino132(uk_chardev_idx(f))
                      ? uk_chardev_ino132(uk_chardev_idx(f))
                      : (uint64_t)srcfd + 1; /* distro phase132 */
              have = 1;
          }
          uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
          uk_put32(st, 16, mode);
          if (!uk_e32(st + 20) && follow &&
              /* rootfs-boot phase56: 已删 hostfile nlink=0
               * 不被缺省 1 覆盖。 */
              !((tab[srcfd].kind == UK_FD_HOSTFILE ||
                 tab[srcfd].kind == UK_FD_DIR) &&
                tab[srcfd].obj >= 0 &&
                tab[srcfd].obj < UK_NHOSTF &&
                uk_hostfile_deleted_any(
                    k, &k->hostfiles[tab[srcfd].obj])) &&
              tab[srcfd].kind != UK_FD_FILE &&
              !(tab[srcfd].kind == UK_FD_PIPE &&
                tab[srcfd].file < k->file_cap &&
                k->files[tab[srcfd].file].used &&
                (k->files[tab[srcfd].file].mode & 0170000u) ==
                    0010000u &&
                k->files[tab[srcfd].file].fifo_pipe ==
                    (uint32_t)(tab[srcfd].obj + 1)))
              uk_put32(st, 20, 1);
          else if (!follow) uk_put32(st, 20, 1);
          { uint32_t ou9 = k->uid, og9 = k->gid; /* rwd phase9 */
            if (follow) {
                (void)uk_stream_fd_owner(k, &tab[srcfd],
                                         &ou9, &og9);
                (void)uk_chardev_owner(k, &tab[srcfd],
                                       &ou9, &og9); /* rwd phase10 */
                { uint32_t fm17; /* rwd phase17 */
                  (void)uk_fd_inode_face(k, &tab[srcfd], &fm17,
                                         &ou9, &og9); }
                /* rootfs-boot phase56: hostfile proc-fd
                 * 属主同快照面。 */
                if ((tab[srcfd].kind == UK_FD_HOSTFILE ||
                     tab[srcfd].kind == UK_FD_DIR) &&
                    tab[srcfd].obj >= 0 &&
                    tab[srcfd].obj < UK_NHOSTF &&
                    k->hostfiles[tab[srcfd].obj].snap_owner_set) {
                    ou9 = k->hostfiles[tab[srcfd].obj].snap_uid;
                    og9 = k->hostfiles[tab[srcfd].obj].snap_gid;
                }
            }
            if (!follow && tab[srcfd].link_owner_set) {
                /* rwd phase22: lstat 链接属主单源。 */
                ou9 = tab[srcfd].link_uid;
                og9 = tab[srcfd].link_gid;
            }
            uk_put32(st, 24, ou9); uk_put32(st, 28, og9); }
          uk_put64(st, 48, size); uk_put32(st, 56, 4096);
          uk_put64(st, 64, (size + 511) / 512);
          /* rootfs-boot phase54: proc fd 链接/对象面时间
           * 取墙钟 (旧面恒零); 真文件条目已有时间不覆盖。 */
          if (follow && tab[srcfd].kind == UK_FD_FILE &&
              tab[srcfd].file < k->file_cap &&
              k->files[tab[srcfd].file].used &&
              k->files[tab[srcfd].file].atime_s) {
              uk_file *fe54 = &k->files[tab[srcfd].file];
              uk_put64(st, 72, (uint64_t)fe54->atime_s);
              uk_put64(st, 80, (uint64_t)fe54->atime_ns);
              uk_put64(st, 88, (uint64_t)fe54->mtime_s);
              uk_put64(st, 96, (uint64_t)fe54->mtime_ns);
              uk_put64(st, 104, (uint64_t)fe54->ctime_s);
              uk_put64(st, 112, (uint64_t)fe54->ctime_ns);
          } else if (follow &&
              (tab[srcfd].kind == UK_FD_HOSTFILE ||
               tab[srcfd].kind == UK_FD_DIR) &&
              tab[srcfd].obj >= 0 &&
              tab[srcfd].obj < UK_NHOSTF &&
              k->hostfiles[tab[srcfd].obj].snap_mtime_s) {
              /* rootfs-boot phase56: hostfile proc-fd
               * 三时间同快照面 (旧面墙钟)。 */
              uk_hostfile *hf56 = &k->hostfiles[tab[srcfd].obj];
              uk_put64(st, 72, (uint64_t)hf56->snap_atime_s);
              uk_put64(st, 80, (uint64_t)hf56->snap_atime_ns);
              uk_put64(st, 88, (uint64_t)hf56->snap_mtime_s);
              uk_put64(st, 96, (uint64_t)hf56->snap_mtime_ns);
              uk_put64(st, 104, (uint64_t)hf56->snap_ctime_s);
              uk_put64(st, 112, (uint64_t)hf56->snap_ctime_ns);
          } else uk_stat_wall53(k, st);
          if (follow) { /* rwd phase19 */
              int64_t as19, ans19, ms19, mns19;
              if (uk_fd_times_face(k, &tab[srcfd], &as19,
                                   &ans19, &ms19, &mns19)) {
                  uk_put64(st, 72, (uint64_t)as19);
                  uk_put64(st, 80, (uint64_t)ans19);
                  uk_put64(st, 88, (uint64_t)ms19);
                  uk_put64(st, 96, (uint64_t)mns19);
              } }
          /* rwd phase23: stat 首触实例化链接面 (follow
           * 同宿主), NOFOLLOW a/m 回存储单源。 */
          uk_fd_link_face_seed(k, &tab[srcfd]);
          if (!follow && tab[srcfd].link_times_set) {
              /* rwd phase20: lstat proc-fd 链接时间
               * 回读 utimensat NOFOLLOW 设定值。 */
              uk_put64(st, 72, (uint64_t)
                  tab[srcfd].link_atime_s);
              uk_put64(st, 80, (uint64_t)
                  tab[srcfd].link_atime_ns);
              uk_put64(st, 88, (uint64_t)
                  tab[srcfd].link_mtime_s);
              uk_put64(st, 96, (uint64_t)
                  tab[srcfd].link_mtime_ns);
          }
          if (!follow) {
              /* rwd phase22: lstat 链接 ctime 存储单源
               * 稳定 (旧面恒墙钟随 stat 推进)。 */
              uk_put64(st, 104, (uint64_t)
                  tab[srcfd].link_ctime_s);
              uk_put64(st, 112, (uint64_t)
                  tab[srcfd].link_ctime_ns);
          }
          return uk_copy_to_user_partial(k, buf, st, sizeof(st)) /* CVE phase51 */ ? -UK_EFAULT : 0;
      } }
    { /* intercept phase51: 合成设备 stat 存在面 (未 open
       * 无占位条目亦报字符设备 0020660 同 open 占位;
       * absent 设备 ENOENT; 经链接目标由调用面以 cur
       * 入本函数同面)。 */
      uint8_t dv = 0; int kind = cov38
          ? 0 : uk_dev_classify(k, guest, &dv); /* phase38 */
      if (kind < 0) return -1;
      if (kind > 0) {
          /* rwd phase11: stat 路径面 mode/属主同 dev_inode
           * (未 open 路径 chmod/chown 后回读)。 */
          int idx = uk_chardev_path_idx(guest);
          uint32_t ou, og;
          uk_devnode_owner(k, idx, &ou, &og);
          mode = 0020000u | uk_devnode_mode(k, idx); have = 1;
          ino = uk_chardev_ino132(idx) /* distro phase133 */
              ? uk_chardev_ino132(idx)
              : 0x64657600u + (uint32_t)kind * 4u + dv;
          uk_put32(st, 24, ou); uk_put32(st, 28, og);
          uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
          uk_put32(st, 16, mode); uk_put32(st, 20, 1);
          uk_put64(st, 48, 0); uk_put32(st, 56, 4096);
          uk_stat_wall53(k, st); /* rootfs-boot phase53 */
          if (idx >= 0 && k->dev_inode[idx].times_set) {
              /* rwd phase19 */
              uk_put64(st, 72, (uint64_t)
                  k->dev_inode[idx].atime_s);
              uk_put64(st, 80, (uint64_t)
                  k->dev_inode[idx].atime_ns);
              uk_put64(st, 88, (uint64_t)
                  k->dev_inode[idx].mtime_s);
              uk_put64(st, 96, (uint64_t)
                  k->dev_inode[idx].mtime_ns);
          }
          return uk_copy_to_user_partial(k, buf, st, sizeof(st)) /* CVE phase51 */ ? -UK_EFAULT : 0;
      } }
    if (!cov38 &&
        (!strcmp(guest, "/dev/null") || !strcmp(guest, "/dev/zero") ||
        !strcmp(guest, "/dev/full") || !strcmp(guest, "/dev/random") ||
        !strcmp(guest, "/dev/urandom") || !strcmp(guest, "/dev/tty") ||
        !strcmp(guest, "/dev/console") || /* rwd phase13 */
        !strcmp(guest, "/dev/ptmx") || !strncmp(guest, "/dev/pts/", 9))) {
        /* distro phase131: pts 按 devpts 编号查槽,
         * 不存在的编号 stat 回 ENOENT (旧面恒成功) */
        int pidx131 = -1;
        if (!strncmp(guest, "/dev/pts/", 9) &&
            strcmp(guest, "/dev/pts/ptmx")) {
            pidx131 = uk_pts_lookup(k, atoi(guest + 9));
            if (pidx131 < 0) return -1;
        }
        mode = !strcmp(guest, "/dev/console") ? 0020620u
               : 0020666u; have = 1; /* rwd phase13 */
        /* rwd phase10: 路径 stat 字符设备 mode/属主同
         * dev_inode/tty slave 单源 (未设回 0666/k 属主)。 */
        { int cidx = uk_chardev_path_idx(guest);
          if (cidx >= 0) {
              if (k->dev_inode[cidx].mode_set)
                  mode = 0020000u |
                         (k->dev_inode[cidx].mode & 07777u);
              if (k->dev_inode[cidx].owner_set) {
                  uk_put32(st, 24, k->dev_inode[cidx].uid);
                  uk_put32(st, 28, k->dev_inode[cidx].gid);
              }
              if (k->dev_inode[cidx].times_set) { /* rwd19 */
                  uk_put64(st, 72, (uint64_t)
                      k->dev_inode[cidx].atime_s);
                  uk_put64(st, 80, (uint64_t)
                      k->dev_inode[cidx].atime_ns);
                  uk_put64(st, 88, (uint64_t)
                      k->dev_inode[cidx].mtime_s);
                  uk_put64(st, 96, (uint64_t)
                      k->dev_inode[cidx].mtime_ns);
              }
          } else if (pidx131 >= 0) {
              int sidx = pidx131;
              if (1) {
                  if (k->ttys[sidx].slave_mode_set)
                      mode = 0020000u |
                             (k->ttys[sidx].slave_mode & 07777u);
                  if (k->ttys[sidx].slave_owner_set) {
                      uk_put32(st, 24, k->ttys[sidx].slave_uid);
                      uk_put32(st, 28, k->ttys[sidx].slave_gid);
                  }
                  if (k->ttys[sidx].slave_times_set) {
                      uk_put64(st, 72, (uint64_t)
                          k->ttys[sidx].slave_atime_s);
                      uk_put64(st, 80, (uint64_t)
                          k->ttys[sidx].slave_atime_ns);
                      uk_put64(st, 88, (uint64_t)
                          k->ttys[sidx].slave_mtime_s);
                      uk_put64(st, 96, (uint64_t)
                          k->ttys[sidx].slave_mtime_ns);
                  }
              }
          } }
        if (pidx131 >= 0)
            ino = 0x1000u + (uint32_t)atoi(guest + 9); /* 与 fstat 同源 */
        else if (!strcmp(guest, "/dev/pts/ptmx"))
            ino = 104; /* distro phase132: 同 /dev/ptmx */
        else if (uk_chardev_ino132(uk_chardev_path_idx(guest)))
            ino = uk_chardev_ino132(
                      uk_chardev_path_idx(guest)); /* distro phase132 */
        uk_put64(st, 32, !strcmp(guest, "/dev/null") ? (1ull << 8) | 3 :
                 !strcmp(guest, "/dev/zero") ? (1ull << 8) | 5 :
                 !strcmp(guest, "/dev/full") ? (1ull << 8) | 7 :
                 !strcmp(guest, "/dev/random") ? (1ull << 8) | 8 :
                 !strcmp(guest, "/dev/urandom") ? (1ull << 8) | 9 :
                 !strcmp(guest, "/dev/tty") ? (5ull << 8) :
                 !strcmp(guest, "/dev/console") ? (5ull << 8) | 1 :
                 !strcmp(guest, "/dev/ptmx") ||
                 !strcmp(guest, "/dev/pts/ptmx") ? (5ull << 8) | 2 :
                 (136ull << 8) | (uint32_t)atoi(guest + 9));
    } else if (uk_is_dir_guest(k, orig38)) {
        mode = uk_dev_subdir_mode136(guest); /* distro136 */
        size = 4096; have = 1;
        { char mpath[UK_PATH_CAP]; int32_t fi;
          uk_memfs_path(k, guest, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath);
          if (fi >= 0 && (k->files[fi].mode & 0170000u)) {
              /* rootfs-boot phase69: 目录 ino 与 uk_stat_fill(getdents/
               * newfstatat) 同源 uk_file_ino(k,fi)。旧面 fi+1 与
               * link_grp 基数 0x10000 差 65536, 致 shutil.rmtree 的
               * samestat(lstat, fstat(open(dir))) 判 False 误报
               * "Cannot call rmtree on a symbolic link", pip 临时目录
               * 清理全线报 Failed to remove contents 警告。 */
              mode = k->files[fi].mode; ino = uk_file_ino(k, fi);
              uk_put32(st, 24, k->files[fi].uid);
              uk_put32(st, 28, k->files[fi].gid);
              owner_set = 1; /* phase144: 0:0 是 guest root, 不得被
                              * 尾部回填成查询者 uid (_apt 42) */
              /* rootfs-boot phase51: 存活目录 fstat/
               * newfstatat 时间戳与 nlink 真面 (旧面
               * 时间恒零、nlink 恒 1, 同 statx 面)。 */
              uk_put32(st, 20, uk_file_nlink_face(k, fi));
              uk_put64(st, 72, (uint64_t)k->files[fi].atime_s);
              uk_put64(st, 80, (uint64_t)k->files[fi].atime_ns);
              uk_put64(st, 88, (uint64_t)k->files[fi].mtime_s);
              uk_put64(st, 96, (uint64_t)k->files[fi].mtime_ns);
              uk_put64(st, 104, (uint64_t)k->files[fi].ctime_s);
              uk_put64(st, 112, (uint64_t)k->files[fi].ctime_ns);
          } else if (uk_host_resolve(k, guest, host, sizeof(host),
                                      follow) == 0 &&
                     (follow ? stat(host, &hs) : lstat(host, &hs)) == 0) {
              /* 第十九阶段线D: lstat(/bin) 此前恒 stat 跟随, merged-usr
               * 符号链接报目录模式; gcc driver realpath(argv0) 因此
               * 得 /bin/... 前缀错位, liblto_plugin.so 搜索失败。 */
              uint32_t ou, og;
              mode = (uint32_t)hs.st_mode; ino = (uint64_t)hs.st_ino;
              if (S_ISLNK(hs.st_mode)) size = (uint64_t)hs.st_size;
              /* rootfs-boot phase51: 下层目录同上真面,
               * 属主 0/0 重映射同 statx 下层面。 */
              uk_lower_owner(k, &hs, &ou, &og);
              owner_set = 1;
              { uint32_t nl66 = uk_lower_nlink_face(k, &hs);
                uk_put32(st, 20, S_ISDIR(hs.st_mode)
                         ? uk_dir_nlink_face(k, guest)
                         : nl66); } /* phase66/67 */
              uk_put32(st, 24, ou); uk_put32(st, 28, og);
              uk_put64(st, 72, (uint64_t)hs.st_atim.tv_sec);
              uk_put64(st, 80, (uint64_t)hs.st_atim.tv_nsec);
              uk_put64(st, 88, (uint64_t)hs.st_mtim.tv_sec);
              uk_put64(st, 96, (uint64_t)hs.st_mtim.tv_nsec);
              uk_put64(st, 104, (uint64_t)hs.st_ctim.tv_sec);
              uk_put64(st, 112, (uint64_t)hs.st_ctim.tv_nsec);
          } else {
              /* rootfs-boot phase52/68: 合成目录 (无 memfs
               * 条目、无下层 host, /proc、/sys、/dev/pts
               * 类) nlink=2+合成子目录数 (phase68, 旧面
               * 恒 2)、三时间取 guest 墙钟当前值。 */
              struct timespec ts52;
              uk_now_real(k, &ts52);
              uk_put32(st, 20, uk_dir_nlink_face(k, guest));
              uk_put64(st, 72, (uint64_t)ts52.tv_sec);
              uk_put64(st, 80, (uint64_t)ts52.tv_nsec);
              uk_put64(st, 88, (uint64_t)ts52.tv_sec);
              uk_put64(st, 96, (uint64_t)ts52.tv_nsec);
              uk_put64(st, 104, (uint64_t)ts52.tv_sec);
              uk_put64(st, 112, (uint64_t)ts52.tv_nsec);
              /* intercept phase79: synth_dir inode 表
               * mode/属主/时间同 statx 单源回读。 */
              { int si79 = uk_synth_dir_inode_find(k, guest);
                if (si79 >= 0) {
                    if (k->synth_dir_inode[si79].mode_set)
                        mode = 0040000u |
                            (k->synth_dir_inode[si79].mode &
                             07777u);
                    if (k->synth_dir_inode[si79].owner_set) {
                        uk_put32(st, 24,
                            k->synth_dir_inode[si79].uid);
                        uk_put32(st, 28,
                            k->synth_dir_inode[si79].gid);
                        owner_set = 1;
                    }
                    if (k->synth_dir_inode[si79].times_set) {
                        uk_put64(st, 72, (uint64_t)
                            k->synth_dir_inode[si79].atime_s);
                        uk_put64(st, 80, (uint64_t)
                            k->synth_dir_inode[si79].atime_ns);
                        uk_put64(st, 88, (uint64_t)
                            k->synth_dir_inode[si79].mtime_s);
                        uk_put64(st, 96, (uint64_t)
                            k->synth_dir_inode[si79].mtime_ns);
                    }
                } }
          } }
    } else {
        char gen[131072]; int gl = uk_procfs_gen /* INIT11 */(k, orig38, gen, sizeof(gen));
        if (gl == -95 || gl == -22) gl = 0; /* ark23/26 */
        if (gl >= 0) { /* 接线点 6/6: etc 生成面 0644, proc/sys 0444 */
            /* phase5: 可写 sysctl 0644, 只读生成面 0444 同真内核 */
            mode = (!strncmp(guest, "/proc/", 6) &&
                    strlen(guest) > 9 &&
                    !strcmp(guest + strlen(guest) - 3, "/io")) ||
                   (!strncmp(guest, "/proc/", 6) &&
                    strlen(guest) > 14 &&
                    !strcmp(guest + strlen(guest) - 8, "/syscall")) ||
                   (!strncmp(guest, "/proc/", 6) &&
                    strlen(guest) > 17 &&
                    !strcmp(guest + strlen(guest) - 11, "/mountstats"))
                       ? 0100400u /* INIT27/28/30: io/syscall/mountstats 0400 */
                   : !strncmp(guest, "/etc/", 5) ||
                   uk_secore_writable(guest) ||
                   uk_sysctl_writable(guest) ||
                   uk_power_writable(guest) || /* ark phase6 */
                   uk_kernel_writable(guest) || /* ark45 */
                   uk_psi_writable(guest) || /* ark phase7 */
                   uk_cgroup_writable(guest) || /* ark phase9 */
                   uk_idmap_writable(guest) ||
                   uk_oom_adj_writable(guest) ||
                   uk_loginuid_writable(guest) || /* INIT26 */
                   (!strncmp(guest, "/proc/", 6) && /* INIT31: sched 0644 同真内核 (写面仍拒) */
                    strlen(guest) > 12 &&
                    !strcmp(guest + strlen(guest) - 6, "/sched"))
                       ? 0100644u : 0100444u;
            size = (uint64_t)gl; have = 1;
            /* phase144: 生成面 /etc 配置属主固定 root:root (真
             * Linux 同形); /proc /sys 生成面维持 k->uid 缺省。 */
            if (!strncmp(guest, "/etc/", 5)) {
                uk_put32(st, 24, 0); uk_put32(st, 28, 0);
                owner_set = 1;
            }
            uk_stat_wall53(k, st); /* rootfs-boot phase53 */ }
        else if (uk_host_resolve(k, guest, host, sizeof(host), follow) == 0 &&
                 (follow ? stat(host, &hs) : lstat(host, &hs)) == 0) {
            uint32_t ou, og;
            mode = (uint32_t)hs.st_mode; size = (uint64_t)hs.st_size;
            ino = (uint64_t)hs.st_ino; have = 1;
            /* host-rootfix: 普通下层文件属主同目录/statx 单源
             * uk_lower_owner (旧面直抄宿主 st_uid, App 解包
             * rootfs 落成 10506 泄漏到 guest stat/ls)。 */
            uk_lower_owner(k, &hs, &ou, &og);
            owner_set = 1;
            uk_put32(st, 24, ou);
            uk_put32(st, 28, og);
            uk_put64(st, 72, (uint64_t)hs.st_atime);
            uk_put64(st, 88, (uint64_t)hs.st_mtime);
            uk_put64(st, 104, (uint64_t)hs.st_ctime);
            uk_put32(st, 20, S_ISDIR(hs.st_mode)
                     ? uk_dir_nlink_face(k, guest)
                     : uk_lower_nlink_face(k, &hs)); /* phase66/67 */
        }
    }
    if (!have) return -1;
    /* rootfs-boot phase53: 合成字符设备叶 (/dev/null
     * 类) 三时间仍零时取墙钟; 真面已有时间不覆盖。 */
    if (!uk_e32(st + 72) && !uk_e32(st + 76) &&
        !uk_e32(st + 88) && !uk_e32(st + 92) &&
        !uk_e32(st + 104) && !uk_e32(st + 108))
        uk_stat_wall53(k, st);
    /* distro phase133: /dev/pts 目录 ino 同枚举 106
     * (合成面; 被挂载盖住走挂载真面不覆盖) */
    if (!cov38 && uk_dev_subdir_ino134(guest))
        ino = uk_dev_subdir_ino134(guest); /* distro134 */
    uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
    uk_put32(st, 16, mode);
    if (!uk_e32(st + 20)) uk_put32(st, 20, 1);
    if (!owner_set && !uk_e32(st + 24) && !uk_e32(st + 28)) {
        uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
    }
    uk_put64(st, 48, size); uk_put32(st, 56, 4096);
    uk_put64(st, 64, (size + 511) / 512);
    return uk_copy_to_user_partial(k, buf, st, sizeof(st)) /* CVE phase51 */ ? -UK_EFAULT : 0;
}
/* intercept phase58: uk_f_stat 存在性探针 (statfs 路径面)。
 * uk_f_stat 写 128B stat 形, statfs 缓冲只有 120B 且坏
 * 缓冲时存在性须先于 EFAULT 判定 (lookup 先于 copy)。
 * 借可写暂存区跑探针后逐字节恢复 guest 内存, 结果
 * 只取存在性; 暂存区与目标缓冲均不可写回 -2 由调用
 * 面走合成/下层存在面兜底。 */
static int uk_f_stat_probe58(uk_kernel *k, const char *guest,
                             uint32_t buf) {
    uint8_t save[128]; uint32_t scratch = 8192; int r;
    if (uk_mem_check(k, scratch, 128, 2)) scratch = buf;
    if (uk_mem_check(k, scratch, 128, 2)) return -2;
    memcpy(save, k->mem + scratch, 128);
    r = uk_f_stat(k, guest, scratch, 1);
    memcpy(k->mem + scratch, save, 128);
    return r;
}
static int32_t uk_f_ioctl(uk_kernel *k, uint32_t fd, uint32_t cmd,
                          uint32_t arg) {
    uk_fd *f = &k->fds[fd];
    /* distro phase44: extra fd kind 15-26 全路由 (旧 21-26 漏
     * inotify=15, 其 FIONREAD 恒 ENOTTY) */
    if (f->kind >= 15 && f->kind <= 26)
        return uk_extra_ioctl(k, fd, cmd, arg);
    if (f->kind == UK_FD_SOCK && cmd == 0x541bu) {
        /* FIONREAD (十九阶段 A): 合成队列 (AF_UNIX/DNS stub 应答)
         * 与宿主 socket 队列求和。uk_sock_ioctl 对 hostfd>=0 只报
         * 宿主值, DNS stub 应答在合成队列里恒报 0, glibc resolver
         * 据此 recvfrom(len=0) 丢弃 AAAA 应答后 Temporary failure
         * (apt update DNS 失败根因)。统筹可后移 uk_sock.inc。 */
        uint8_t v[4]; uint32_t n = 0;
        if (f->obj >= 0 && f->obj < UK_NSOCK && k->socks[f->obj].used) {
            uk_sock *s = &k->socks[f->obj];
            n = s->qbytes;
            if (s->hostfd >= 0) {
                int hn = 0;
                if (ioctl(s->hostfd, FIONREAD, &hn) == 0 && hn > 0)
                    n += (uint32_t)hn;
            }
        }
        uk_put32(v, 0, n);
        return uk_copy_to_user_partial(k, arg, v, 4) /* CVE phase51 */ ? -UK_EFAULT : 0;
    }
    if (f->kind == UK_FD_SOCK || f->kind == UK_FD_EVENTFD ||
        f->kind == UK_FD_EPOLL)
        return uk_sock_ioctl(k, fd, cmd, arg);
    if (f->kind == UK_FD_PIPE) {
        if (cmd == 0x541bu) {               /* FIONREAD */
            uint8_t v[4];
            uk_put32(v, 0, k->pipes[f->obj].len);
            return uk_copy_to_user_partial(k, arg, v, 4) /* CVE phase51 */ ? -UK_EFAULT : 0;
        }
        return -UK_ENOTTY;
    }
    if (f->kind != UK_FD_PTY_MASTER && f->kind != UK_FD_PTY_SLAVE)
        return -UK_ENOTTY;
    { uk_tty *t = &k->ttys[f->obj]; uk_proc *p = uk_cur_proc(k);
      switch (cmd) {
      case 0x5401u: /* TCGETS */
          return uk_copy_to_user_partial(k, arg, (const uint8_t *)&t->tio, 36) /* CVE phase51 */
                 ? -UK_EFAULT : 0;
      case 0x5402u: case 0x5403u: case 0x5404u: /* TCSETS/W/F */
          if (uk_mem_check(k, arg, 36, 1)) return -UK_EFAULT;
          { int was_canon = (t->tio.lflag & UK_TC_ICANON) != 0;
            uint32_t new_lflag;
            memcpy(&new_lflag, k->mem + arg + 12, 4);
            memcpy(&t->tio, k->mem + arg, 36);
            /* distro phase122: canonical->raw (TCSETS/W)
             * 未提交行即时提交可读并唤醒阻塞读者 (宿主
             * pty 实测); TCSETSF 走下方 flush 丢弃。 */
            if (was_canon && !(new_lflag & UK_TC_ICANON) &&
                cmd != 0x5404u && t->line_len) {
                uk_tty_commit_line(t);
                uk_fd_owner_notify(k, UK_FD_PTY_SLAVE, f->obj, 0);
                uk_service_waiters(k);
            }
            /* distro phase122: raw->canonical 未读 raw 段
             * 封尾成独立段 (宿主实测 raw ab 切 canon 即读
             * ab, 后续新行另段)。 */
            if (!was_canon && (new_lflag & UK_TC_ICANON) &&
                cmd != 0x5404u && t->in_len)
                t->inq_bound[(t->in_head + t->in_len - 1) %
                             sizeof(t->inq)] = 1; }
          if (t->packet) t->pkt_status = 0x40; /* TIOCPKT_IOCTL */
          /* phase121: TCSETSF 输入 flush 清 ECHOPRT 串,
           * VLNEXT 字面态保留 (宿主实测)。 */
          if (cmd == 0x5404u) { t->in_len = 0; t->in_head = 0; t->line_len = 0; t->echoprt = 0; }
          return 0;
      case 0x5413u: { /* TIOCGWINSZ */
          uint8_t v[8]; memset(v, 0, sizeof(v));
          memcpy(v, &t->ws_row, 2); memcpy(v + 2, &t->ws_col, 2);
          memcpy(v + 4, &t->ws_xpixel, 2); memcpy(v + 6, &t->ws_ypixel, 2);
          return uk_copy_to_user_partial(k, arg, v, 8) /* CVE phase51 */ ? -UK_EFAULT : 0; }
      case 0x5414u: { /* TIOCSWINSZ: 值真变才 SIGWINCH (batch-83) */
          uint16_t nr, nc, nx, ny;
          if (uk_mem_check(k, arg, 8, 1)) return -UK_EFAULT;
          memcpy(&nr, k->mem + arg, 2); memcpy(&nc, k->mem + arg + 2, 2);
          memcpy(&nx, k->mem + arg + 4, 2); memcpy(&ny, k->mem + arg + 6, 2);
          if (nr != t->ws_row || nc != t->ws_col ||
              nx != t->ws_xpixel || ny != t->ws_ypixel) {
              t->ws_row = nr; t->ws_col = nc;
              t->ws_xpixel = nx; t->ws_ypixel = ny;
              if (t->fg_pgrp > 0)
                  uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, 28);
          }
          return 0; }
      case 0x5420u: { /* TIOCPKT (master only) */
          uint32_t v;
          if (f->kind != UK_FD_PTY_MASTER) return -UK_EINVAL;
          if (uk_mem_check(k, arg, 4, 1)) return -UK_EFAULT;
          memcpy(&v, k->mem + arg, 4);
          t->packet = v ? 1 : 0;
          return 0; }
      case 0x80045438u: { /* TIOCGPKT */
          uint8_t v[4];
          if (f->kind != UK_FD_PTY_MASTER) return -UK_EINVAL;
          uk_put32(v, 0, (uint32_t)t->packet);
          return uk_copy_to_user_partial(k, arg, v, 4) /* CVE phase51 */ ? -UK_EFAULT : 0; }
      case 0x540fu: { /* TIOCGPGRP */
          uint8_t v[4];
          /* DIRECT-EXEC-INIT57: 无 session 前台组 ENOTTY
           * (宿主实测, 旧面回 -1)。 */
          if (t->fg_pgrp < 0) return -UK_ENOTTY;
          uk_put32(v, 0, (uint32_t)t->fg_pgrp);
          return uk_copy_to_user_partial(k, arg, v, 4) /* CVE phase51 */ ? -UK_EFAULT : 0; }
      case 0x5410u: { /* TIOCSPGRP */
          uint32_t pg;
          /* 后台进程组 tcsetpgrp: SIGTTOU (阻塞/忽略放行,
           * 孤儿组 EIO), POSIX tcsetpgrp 语义 */
          if (p->ctty == f->obj && t->fg_pgrp > 0 &&
              (int)p->pgid != t->fg_pgrp &&
              p->sid == (uint32_t)t->session &&
              !(p->blocked & (1ull << 21)) && p->handler[22] != 1) {
              /* 阻塞/忽略 SIGTTOU 放行 (glibc tcsetpgrp 先阻塞);
               * 孤儿组 EIO; 其余 SIGTTOU 停止 */
              if (uk_pgrp_orphaned(k, p->pgid)) return -UK_EIO;
              uk_sig_send(k, p, 22);
              return -UK_EINTR;
          }
          if (uk_mem_check(k, arg, 4, 1)) return -UK_EFAULT;
          memcpy(&pg, k->mem + arg, 4);
          if (!uk_proc_find(k, pg)) {
              int i, found = 0;
              for (i = 0; i < UK_NPROC; i++)
                  if (k->procs[i].used && k->procs[i].pgid == pg) found = 1;
              if (!found) return -UK_EINVAL;
          }
          t->fg_pgrp = (int)pg;
          return 0; }
      case 0x540eu: { /* TIOCSCTTY */
          /* DIRECT-EXEC-INIT57: 宿主实测 -- 仅会话首领;
           * 同 tty 幂等; 已有他 ctty 时夺第二 tty arg0/1
           * 均 EPERM; tty 已属他会话 arg0/1 均 EPERM
           * (偷夺须 CAP_SYS_ADMIN, 宿主无此能力面);
           * 成功 fg 重置为首领 pgid。旧面只查首领即
           * 覆盖自身 ctty 并偷夺他会话 tty。 */
          uint32_t me = p->ns_pid ? p->ns_pid : p->pid;
          int i;
          if (p->sid != me) return -UK_EPERM;
          if (p->ctty == f->obj) return 0;
          if (p->ctty >= 0) return -UK_EPERM;
          if (t->session > 0 && (uint32_t)t->session != p->sid)
              return -UK_EPERM;
          for (i = 0; i < UK_NPROC; i++)
              if (k->procs[i].used && k->procs[i].ctty == f->obj &&
                  k->procs[i].sid != p->sid)
                  return -UK_EPERM;
          p->ctty = f->obj; t->session = (int)p->sid;
          t->fg_pgrp = (int)p->pgid;
          return 0; }
      case 0x542au: { /* TIOCNOTTY */
          /* DIRECT-EXEC-INIT57: 宿主实测 -- fd 非自身
           * ctty ENOTTY; 非首领只失自身; 首领放弃全
           * 会话失 ctty、tty session/fg 清除、前台组
           * 收 SIGHUP+SIGCONT。旧面只清自身恒回 0。 */
          uint32_t me = p->ns_pid ? p->ns_pid : p->pid;
          int i, fg;
          if (p->ctty != f->obj) return -UK_ENOTTY;
          if (p->sid != me) { p->ctty = -1; return 0; }
          fg = t->fg_pgrp;
          for (i = 0; i < UK_NPROC; i++)
              if (k->procs[i].used && k->procs[i].sid == p->sid &&
                  k->procs[i].ctty == f->obj)
                  k->procs[i].ctty = -1;
          t->session = -1; t->fg_pgrp = -1;
          if (fg > 0) {
              uk_sig_send_pgrp(k, (uint32_t)fg, 1);
              uk_sig_send_pgrp(k, (uint32_t)fg, 18);
          }
          return 0; }
      case 0x80045430u: { /* TIOCGPTN */
          uint8_t v[4];
          if (f->kind != UK_FD_PTY_MASTER) return -UK_EINVAL;
          uk_put32(v, 0, (uint32_t)(t->pts_no >= 0 ? t->pts_no : f->obj)); /* distro phase131 */
          return uk_copy_to_user_partial(k, arg, v, 4) /* CVE phase51 */ ? -UK_EFAULT : 0; }
      case 0x40045431u: { /* TIOCSPTLCK */
          uint32_t v;
          if (f->kind != UK_FD_PTY_MASTER) return -UK_EINVAL;
          if (uk_mem_check(k, arg, 4, 1)) return -UK_EFAULT;
          memcpy(&v, k->mem + arg, 4);
          t->locked = v ? 1 : 0;
          return 0; }
      case 0x541bu: { /* FIONREAD */
          uint8_t v[4];
          uk_put32(v, 0, f->kind == UK_FD_PTY_SLAVE ? t->in_len : t->out_len);
          return uk_copy_to_user_partial(k, arg, v, 4) /* CVE phase51 */ ? -UK_EFAULT : 0; }
      case 0x540bu: /* TCFLSH */
          /* distro phase127: 非法 arg EINVAL 且不 flush
           * (宿主 pty 实测 3/-1/99 双面同; 旧面回 0)。 */
          if (arg > 2) return -UK_EINVAL;
          /* phase121: 输入 flush 清 ECHOPRT 串不清 VLNEXT
           * 字面态; TCOFLUSH 两者保留 (宿主实测)。 */
          if (arg == 0 || arg == 2) { t->in_len = 0; t->line_len = 0; t->echoprt = 0; }
          if (arg == 1 || arg == 2) t->out_len = 0;
          return 0;
      case 0x5422u: /* TIOCGSID */
          { uint8_t v[4];
            /* DIRECT-EXEC-INIT57: 无 session ENOTTY (旧面回 0)。 */
            if (t->session <= 0) return -UK_ENOTTY;
            uk_put32(v, 0, (uint32_t)t->session);
            return uk_copy_to_user_partial(k, arg, v, 4) /* CVE phase51 */ ? -UK_EFAULT : 0; }
      case 0x5441u: { /* TIOCGPTPEER(flags): master 直接开 slave fd */
          int nfd;
          if (f->kind != UK_FD_PTY_MASTER) return -UK_EINVAL;
          if (t->locked) return -UK_EIO;
          /* distro phase127: slave EXCL 时普通 peer 开 EBUSY,
           * O_PATH peer 放行 (宿主实测)。
           * distro phase128: O_PATH peer 为真 O_PATH fd
           * (宿主实测 F_GETFL 带 O_PATH、读写 EBADF、不计
           * slave_open 原 slave 关后 master 读 EIO、无
           * NOCTTY 不夺 ctty、proc-fd 普通重开仍 EBUSY);
           * 旧面建成普通 slave 计数/夺 ctty。 */
          if (t->excl_slave && !(arg & UK_O_PATH)) return -UK_EBUSY;
          nfd = uk_alloc_fd(k);
          if (nfd < 0) return -UK_EMFILE;
          if (arg & UK_O_PATH) t->opath_refs++;
          else t->slave_open++;
          memset(&k->fds[nfd], 0, sizeof(uk_fd));
          k->fds[nfd].used = 1; k->fds[nfd].kind = UK_FD_PTY_SLAVE;
          k->fds[nfd].obj = f->obj;
          k->fds[nfd].ofd = uk_ofd_new_host(k); /* lk23 owner 面 */
          k->fds[nfd].flags = 2u | (arg & (0x800u | 0x80000u | 0x100u |
                                            UK_O_PATH | UK_O_DIRECTORY |
                                            UK_O_NOFOLLOW));
          k->fds[nfd].ctx = f->ctx;
          k->fds[nfd].gen = ++k->fd_gen_ctr;
          if (!(arg & UK_O_PATH) && p->ctty < 0 && p->sid == p->pid &&
              !(arg & 0x100u) &&
              (t->session <= 0 || t->session == (int)p->sid)) {
              /* DIRECT-EXEC-INIT57: 已属他会话不夺, fg 重置。 */
              p->ctty = f->obj;
              t->fg_pgrp = (int)p->pgid;
              t->session = (int)p->sid;
          }
          return nfd; }
      case 0x40045436u: /* TIOCSIG(sig): 发前台进程组 */
          if (arg < 1 || arg > 64) return -UK_EINVAL;
          if (t->fg_pgrp > 0)
              uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, (int)arg);
          return 0;
      case 0x540au: /* TCXONC: TCOOFF/TCOON/TCIOFF/TCION */
          if (arg == 0) { t->tco_stopped = 1; uk_tty_stop_sync(t); }
          else if (arg == 1) { t->tco_stopped = 0; uk_tty_stop_sync(t);
                               uk_service_waiters(k); } /* phase126: TCOON 不即时刷 echoq, 下一输出懒刷 */
          else if (arg == 2 || arg == 3) {
              /* distro phase111: TCIOFF/TCION (宿主实测) slave 面
               * 向 master 发 cc[VSTOP]/cc[VSTART] 字节, 按队列顺序
               * 排在既有输出后; 自定义 cc 值生效, IXON 关仍发,
               * VDISABLE(0) 不发; master 面 no-op。暂停期字节
               * 经 uk_tty_echo 丢弃不补发 (phase112 宿主实测)。 */
              if (f->kind == UK_FD_PTY_SLAVE) {
                  uint8_t c = t->tio.cc[arg == 2 ? 9 : 8];
                  if (c) {
                      t->echo_bypass = 1; /* phase126 */
                      uk_tty_echo(k, t, &c, 1);
                      t->echo_bypass = 0;
                      uk_service_waiters(k);
                  }
              }
          }
          else return -UK_EINVAL;
          return 0;
      case 0x5411u: { /* TIOCOUTQ: 输出队列字节 */
          uint8_t v[4];
          uk_put32(v, 0, f->kind == UK_FD_PTY_SLAVE ? t->out_len
                                                    : t->in_len);
          return uk_copy_to_user_partial(k, arg, v, 4) /* CVE phase51 */ ? -UK_EFAULT : 0; }
      case 0x5437u: /* TIOCVHANGUP */
          if (t->fg_pgrp > 0)
              uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, 1);
          t->in_len = 0; t->line_len = 0;
          uk_service_waiters(k);
          return 0;
      case 0x5409u: /* TCSBRK */
      case 0x5425u: /* TCSBRKP */
      case 0x5427u: /* TIOCSBRK */
      case 0x5428u: /* TIOCCBRK */
          /* distro phase127: break 面宿主 pty 双面任意 arg
           * 成功、输出数据不丢 (实测); pty 无串口 break
           * 条件可观测面, 不编造输入字节/信号。旧面 ENOTTY。 */
          return 0;
      case 0x540cu: /* TIOCEXCL */
          /* distro phase127: master/slave 各自独立面 */
          if (f->kind == UK_FD_PTY_MASTER) t->excl_master = 1;
          else t->excl_slave = 1;
          return 0;
      case 0x540du: /* TIOCNXCL */
          if (f->kind == UK_FD_PTY_MASTER) t->excl_master = 0;
          else t->excl_slave = 0;
          return 0;
      case 0x80045440u: { /* TIOCGEXCL */
          uint8_t v[4];
          uk_put32(v, 0, (uint32_t)(f->kind == UK_FD_PTY_MASTER
                                    ? t->excl_master : t->excl_slave));
          return uk_copy_to_user_partial(k, arg, v, 4) ? -UK_EFAULT : 0; }
      default: return -UK_ENOTTY;
      } }
}

static int32_t uk_execve_sys(uk_kernel *k, const char *guest,
                             uint32_t argv_addr, uint32_t envp_addr);
/* killwait P0 phase1: tid 线程是否挂有 "将默认终止" 的未决信号
 * (SIGKILL 等不可忽略面); 返回信号号, 0=无。与 uk_sig_deliver
 * 投递判定同口径 (lk53 双队: 进程 pending 按目标匹配本线程 或
 * 本线程 own pending; 阻塞 mask 除 KILL/STOP 外拦截; SIG_IGN、
 * 已装 handler、stop 类与默认忽略不终止), 但取显式 tid 的
 * per-thread mask/own 队 (解释器检查点不在 SVC 上下文, 不能看
 * uk_tls_tid)。 */
static int uk_sig_fatal_pending(uk_kernel *k, uk_proc *p, uint32_t tid) {
    int gi = uk_gthr_find(k, tid);
    uint64_t own = 0, mask;
    int sig;
    if (!p || !p->used) return 0;
    if (gi >= 0 && k->gthr[gi].pid == p->pid) {
        own = k->gthr[gi].sig_pending;
        mask = k->gthr[gi].sig_blocked_valid ? k->gthr[gi].sig_blocked
                                             : p->blocked;
    } else mask = p->blocked;
    for (sig = 1; sig <= 64; sig++) {
        uint64_t bit = 1ull << (sig - 1);
        int in_proc = (p->pending & bit) &&
            (!p->pending_target[sig] || p->pending_target[sig] == tid);
        int in_own = (own & bit) != 0;
        if (!in_proc && !in_own) continue;
        if ((mask & bit) && sig != 9 && sig != 19) continue;
        if (sig == 18 && p->handler[sig] <= 1) continue;
        if (p->handler[sig] == 1 && sig != 9 && sig != 19) continue;
        if (p->handler[sig] > 1 && sig != 9 && sig != 19) continue;
        if (uk_sig_is_stop(sig)) continue;
        if (uk_sig_default_ignore(sig)) continue;
        return sig;
    }
    return 0;
}
/* 信号投递 (SVC 入口): handler 重定向 / 停止阻塞 / 默认终止。
 * 返回 1 表示本 syscall 不再执行 (ctx 已置 action/redir)。 */
static int uk_sig_deliver(uk_kernel *k, uk_arm64_thread_ctx *ctx) {
    uk_proc *p = uk_cur_proc(k);
    uint64_t *mp = uk_cur_sigmask(k, p);   /* per-thread mask */
    int sig;
    for (sig = 1; sig <= 64; sig++) {
        uint64_t bit = 1ull << (sig - 1);
        { uint64_t *own = uk_own_pending(k, p); /* lk53 */
          int in_proc = (p->pending & bit) &&
              (!p->pending_target[sig] ||
               p->pending_target[sig] == uk_tls_tid);
          int in_own = own && (*own & bit);
          /* 定向 pending 只在目标线程投递, 余线程未阻塞
           * 也不落 handler (宿主 tgkill 实测); 进程/定向
           * 两队并存时一次投递只消费一队。 */
          if (!in_proc && !in_own) continue;
          if ((*mp & bit) && sig != 9 && sig != 19) continue;
          if (in_own) *own &= ~bit;
          else { p->pending &= ~bit; p->pending_target[sig] = 0; } }
        /* lk55: SIGCONT 默认/忽略面已在发送面处理 (唤醒停止
         * 进程), 但装了 handler 时须真投递 (宿主实测运行态
         * kill SIGCONT handler 被调用, 阻塞时 pending 可见
         * 解阻塞后投递); 旧面无条件 continue handler 永不跑。 */
        if (sig == 18 && p->handler[sig] <= 1) continue;
        if (p->handler[sig] == 1 && sig != 9 && sig != 19) {
            if (sig == 31) p->sig_sys_valid = 0; /* CVE phase22 */
            continue;
        }
        if (p->handler[sig] > 1 && sig != 9 && sig != 19) {
            /* 第九阶段 C: 真 rt_sigframe 写 guest 栈。先校验整帧
             * 区可写 + 宿主缓冲组装, 一次写入; 任一步失败无半帧、
             * 不进 handler, SIGSEGV 终止 (force_sigsegv)。 */
            uk_sigframe *fr;
            uint8_t frame[UK_SIGFRAME_SIZE];
            uint64_t base_sp, frame_addr, restorer = p->restorer[sig];
            int onstack = (p->sa_flags[sig] & 0x08000000ull) && p->alt_sp;
            uk_arm64_cpu_snapshot *snap = NULL;
            /* CVE phase46: 已在 altstack 内 (嵌套 handler)
             * 帧续当前 SP 向下, 不回 alt 顶覆写外层帧
             * (宿主嵌套查询 ONSTACK 且正常返回; 旧面
             * 嵌套帧同址覆写外层致 rc139)。 */
            /* CVE phase48: 减法形 onstack + 顶址溢出饱和
             * (超 UK_MEM 走既有 SIGSEGV 终止面, 同宿主帧
             * 落不可写顶址 fault)。 */
            base_sp = onstack && !(ctx->sp > p->alt_sp &&
                        ctx->sp - p->alt_sp <= p->alt_size)
                ? (p->alt_size > ~0ull - p->alt_sp ? ~0ull
                   : p->alt_sp + p->alt_size) : ctx->sp;
            frame_addr = base_sp >= UK_SIGFRAME_SIZE
                ? (base_sp - UK_SIGFRAME_SIZE) & ~15ull : 0;
            if (p->frame_depth < 16 && base_sp >= UK_SIGFRAME_SIZE &&
                base_sp <= UK_MEM &&
                !uk_mem_check(k, (uint32_t)frame_addr, UK_SIGFRAME_SIZE, 2))
                snap = (uk_arm64_cpu_snapshot *)malloc(sizeof(*snap));
            if (!snap) {
                int status = 11;   /* SIGSEGV, 含 core 位形态同默认终止 */
                if (p->ppid == 0) {
                    ctx->action = 4; /* EXIT_GROUP */
                    ctx->exit_code = 128 + 11;
                } else {
                    uk_proc_exit(k, p, status);
                    ctx->action = 3; /* EXIT */
                    ctx->exit_code = 128 + 11;
                }
                ctx->result = 0;
                return 1;
            }
            *snap = ctx->snap;
            /* lk50: uc 基准取 saved 原 mask, handler 基准取
             * 投递时当前 (临时) mask, 两面分开 */
            uint64_t handler_base = *mp;
            uint64_t frame_mask = uk_sig_frame_mask(k, p, mp);
            /* distro phase61/62: 阻塞重放被信号打断的 EINTR/
             * SA_RESTART 分类 (Linux signal(7) 口径): 可重启面
             * kind1/2/3 (pipe/TTY 读) 4 (wait4) 8 (pipe 写/
             * sendfile) 9 (锁/socket 等) 无 SA_RESTART
             * (0x10000000) 时帧 pc=svc 下一条、x0=-EINTR,
             * handler 返回后 syscall 以 EINTR 返回 (锁不获取);
             * 有 SA_RESTART 保持 pc=svc 重执行继续等待。永不
             * 重启面 kind5 (poll/ppoll/pselect/epoll) 10
             * (io_getevents) 11 (semop/semtimedop) 13
             * (SysV msgsnd/msgrcv) 无论 SA_RESTART 都
             * EINTR (宿主实测 msgrcv SA_RESTART 仍 EINTR)。
             * kind12 (POSIX mq 收发) 可重启: 宿主实测
             * mq_receive/mq_timedreceive SA_RESTART 信号后
             * 继续等待收到 (phase77 修正 phase70 分类)。
             * kind6 停止/7 sigsuspend
             * 由重放循环单独回 EINTR, 不在此列。首轮 (信号
             * 在等待前到达, block_kind=0) 不在此列。kind9
             * EINTR 返回不再重入锁入口, POSIX 等待边在此清
             * 防陈旧环。 */
            if ((uk_tls_block_kind == 5 || uk_tls_block_kind == 10 ||
                 uk_tls_block_kind == 11 ||
                 uk_tls_block_kind == 13 ||
                 ((uk_tls_block_kind == 1 || uk_tls_block_kind == 2 ||
                   uk_tls_block_kind == 3 || uk_tls_block_kind == 4 ||
                   uk_tls_block_kind == 8 || uk_tls_block_kind == 9 ||
                   uk_tls_block_kind == 12 ||
                   uk_tls_block_kind == 14) &&
                  !(p->sa_flags[sig] & 0x10000000ull)))) {
                uint64_t save_x0 = ctx->x[0], save_pc = ctx->pc;
                ctx->x[0] = (uint64_t)(int64_t)-UK_EINTR;
                ctx->pc = save_pc + 4;
                uk_sigframe_build(k, frame, p, sig, ctx, onstack, restorer, frame_mask); /* lk49 */
                ctx->x[0] = save_x0; ctx->pc = save_pc;
                snap->x[0] = (uint64_t)(int64_t)-UK_EINTR;
                snap->pc = save_pc + 4;
                uk_lock_wait_clear(k, p->pid, 0);
            } else
                uk_sigframe_build(k, frame, p, sig, ctx, onstack, restorer, frame_mask); /* lk49 */
            /* CVE phase45: SS_AUTODISARM 投递禁用 (宿主
             * 实测: handler 内查询 SS_DISABLE/sp=0, 嵌套
             * SA_ONSTACK 帧 uc_stack SS_DISABLE, sigreturn
             * 按帧 uc_stack 恢复; 无 SA_ONSTACK 同禁用)。
             * 区登记同步清, 恢复面重标。 */
            if (p->alt_sp && (p->alt_flags & (int)0x80000000)) {
                uk_altstack_region_mark(k, 0, 0, 0); /* phase18 */
                p->alt_sp = 0; p->alt_size = 0; p->alt_flags = 2;
            }
            memcpy(k->mem + frame_addr, frame, UK_SIGFRAME_SIZE);
            fr = &p->frames[p->frame_depth++];
            fr->used = 1; fr->sig = sig; fr->frame_addr = frame_addr;
            fr->mask = frame_mask; fr->snap = snap; /* lk49 */
            *mp = handler_base | p->sa_mask[sig] |
                ((p->sa_flags[sig] & 0x40000000ull) ? 0 : bit); /* SA_NODEFER batch-87, lk50 临时基准 */
            if (uk_tls_tid == p->pid) p->blocked = *mp; /* lk49 */
            if (p->sa_flags[sig] & 0x80000000ull) /* SA_RESETHAND */
                p->handler[sig] = 0;
            memcpy(ctx->redir_x, ctx->x, sizeof(ctx->x));
            ctx->redir_x[0] = (uint64_t)sig;
            ctx->redir_x[1] = frame_addr;            /* &siginfo */
            ctx->redir_x[2] = frame_addr + UK_SF_UC; /* &ucontext */
            ctx->redir_x[30] = restorer ? restorer
                                        : frame_addr + UK_SIGFRAME_SIZE - 16u;
            ctx->redir_sp = frame_addr;
            ctx->redir_pc = p->handler[sig];
            /* handler 入口全 CPU 面 = 中断面 (V/NZCV/FPCR 不清零,
             * 真语义), 仅 x0/x1/x2/x30/sp/pc 改 */
            ctx->redir_snap = ctx->snap;
            ctx->redir_snap.pacm = 0; /* phase39: 待消费 PACM 只存帧
                                         pstate bit35, handler 入口清 0 */
            memcpy(ctx->redir_snap.x, ctx->redir_x, sizeof(ctx->redir_x));
            ctx->redir_snap.sp = ctx->redir_sp;
            ctx->redir_snap.pc = ctx->redir_pc;
            ctx->redir_snap_set = 1;
            ctx->redir = 1;
            ctx->result = 0;
            return 1;
        }
        if (uk_sig_is_stop(sig)) {
            /* lk57: 阻塞 syscall 重放轮 (block_kind 非零)
             * 遇默认停止且发送面已标停止态: 跳过投递,
             * 原等待继续 (CONT 后照超时/就绪返回, 宿主
             * ppoll 实测); 旧面转 kind6 停止等待, CONT
             * 后原 syscall 回 EINTR。首轮 (kill 自停/
             * 计算后下一 syscall) 照 kind6 停。 */
            if (p->handler[sig] == 0 && p->state == 2 &&
                uk_tls_block_kind && uk_tls_block_kind != 6)
                continue;
            if (p->state == 1) {
                p->state = 2; p->stop_sig = sig; p->stop_reported = 0;
                { uk_proc *par = uk_proc_find(k, p->ppid);
                  if (par) uk_sig_send(k, par, 17); }
                uk_service_waiters(k);
            }
            k->block_req.kind = 6; k->block_req.obj = -1;
            k->block_req.timeout_ms = -1;
            if (uk_waiter_add(k, ctx, 6) == 0) {
                ctx->action = 2; /* UK_THR_BLOCK */
                ctx->futex_addr = 0xFFFFFFF0u;
                ctx->timeout_ns = -1;
            }
            ctx->result = -UK_EINTR;
            return 1;
        }
        if (uk_sig_default_ignore(sig)) {
            if (sig == 31) p->sig_sys_valid = 0; /* CVE phase22 */
            continue;
        }
        if (sig == 31) p->sig_sys_valid = 0; /* CVE phase22 */
        /* 默认终止 (含 SIGKILL) */
        { int status = uk_sig_core_status(k, p, sig); /* CVE phase25 */
          if (p->ppid == 0) {
              ctx->action = 4; /* EXIT_GROUP */
              ctx->exit_code = 128 + sig;
          } else {
              uk_proc_exit(k, p, status);
              ctx->action = 3; /* EXIT */
              ctx->exit_code = 128 + sig;
          }
          ctx->result = 0;
          return 1; }
    }
    return 0;
}
/* ---- distro phase32: mount shadow 树 ----
 * Linux mount 遮蔽挂载点下整棵树; 旧口径 memfs 上层恒遮蔽
 * 下层 (overlay), bind/tmpfs 后挂载前文件仍可见/同名遮蔽源,
 * umount 后挂载期新建仍留原地。mount 时把挂载点下 (不含
 * 挂载点本身) 预存 memfs 条目与会话 whiteout 改名前缀
 * \001ukshadow<gen> 隐藏 (路径面全扫描自动不见, persist
 * 面另有守卫); umount 删挂载期新建条目/whiteout 并改名
 * 恢复。open fd 仍引用挂载期条目时改名隐藏保活 (fd 按下标
 * 工作, 路径不可见, 会话内泄漏登记)。 */
static int uk_shadow_under(const char *path, const char *mprefix) {
    size_t l = strlen(mprefix);
    return !strncmp(path, mprefix, l) && path[l] == '/';
}
static int uk_mount_hide_tree(uk_kernel *k, const char *tgt,
                              uint32_t gen) {
    char mp[UK_PATH_CAP], pre[32];
    uint32_t i;
    int j;
    uk_memfs_path(k, tgt, mp, sizeof(mp));
    snprintf(pre, sizeof(pre), "\001ukshadow%u", gen);
    /* 预检长度: 任一隐藏名超限整 mount 失败零副作用 */
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used && uk_shadow_under(k->files[i].path, mp) &&
            strlen(pre) + strlen(k->files[i].path) >= UK_PATH_CAP)
            return -UK_ENAMETOOLONG;
    for (j = 0; j < uk_wh_n; j++)
        if (uk_shadow_under(uk_wh_paths[j], mp) &&
            strlen(pre) + strlen(uk_wh_paths[j]) >= UK_PATH_CAP)
            return -UK_ENAMETOOLONG;
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used && uk_shadow_under(k->files[i].path, mp)) {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s%s", pre, k->files[i].path);
            snprintf(k->files[i].path, UK_PATH_CAP, "%s", np);
            uk_file_hash_dirty(k);
        }
    for (j = 0; j < uk_wh_n; j++)
        if (uk_shadow_under(uk_wh_paths[j], mp)) {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s%s", pre, uk_wh_paths[j]);
            snprintf(uk_wh_paths[j], UK_PERSIST_MAXPATH, "%s", np);
        }
    return 0;
}
static int uk_file_fd_refs(uk_kernel *k, uint32_t fi) {
    uint32_t i;
    int j;
    /* rwd phase7: FIFO 节点 fd (kind PIPE + fifo_pipe 关联)
     * 同 FILE 计引用, 删节点条目隐藏保活供 fstat/readlink;
     * 匿名 pipe file=0 无关联不误保 files[0]。 */
    for (j = 0; j < UK_NFD; j++)
        if (k->fds[j].used && k->fds[j].file == fi &&
            (k->fds[j].kind == UK_FD_FILE ||
             (k->fds[j].kind == UK_FD_PIPE && fi < k->file_cap &&
              k->files[fi].used &&
              (k->files[fi].mode & 0170000u) == 0010000u &&
              k->files[fi].fifo_pipe ==
                  (uint32_t)(k->fds[j].obj + 1))))
            return 1;
    for (i = 0; i < UK_NPROC; i++) {
        if (!k->procs[i].used) continue;
        for (j = 0; j < UK_NFD; j++)
            if (k->procs[i].fds[j].used &&
                k->procs[i].fds[j].file == fi &&
                (k->procs[i].fds[j].kind == UK_FD_FILE ||
                 (k->procs[i].fds[j].kind == UK_FD_PIPE &&
                  fi < k->file_cap && k->files[fi].used &&
                  (k->files[fi].mode & 0170000u) == 0010000u &&
                  k->files[fi].fifo_pipe ==
                      (uint32_t)(k->procs[i].fds[j].obj + 1))))
                return 1;
    }
    return 0;
}
static void uk_mount_restore_tree(uk_kernel *k, const char *tgt,
                                  uint32_t gen, uint32_t mnt_id) {
    char mp[UK_PATH_CAP], pre[32];
    size_t pl;
    uint32_t i;
    int j;
    uk_memfs_path(k, tgt, mp, sizeof(mp));
    snprintf(pre, sizeof(pre), "\001ukshadow%u", gen);
    pl = strlen(pre);
    /* 删本挂载内容 (盖章 mnt_id 且非下层条目); lk28: 父 ns
     * 挂载期在挂载点下建的下层条目 (mnt_below_id=本挂载)
     * 与兄弟 ns 内容不删。open fd 引用者改名隐藏保活不删
     * (Linux umount EBUSY 面登记偏差)。 */
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used && uk_shadow_under(k->files[i].path, mp) &&
            k->files[i].mnt_id == mnt_id &&
            !k->files[i].mnt_below_id) {
            if (uk_file_fd_refs(k, i)) {
                char np[UK_PATH_CAP], leak[40];
                snprintf(leak, sizeof(leak), "\001ukshadowleak%u", gen);
                if (strlen(leak) + strlen(k->files[i].path)
                        < UK_PATH_CAP) {
                    snprintf(np, sizeof(np), "%s%s", leak,
                             k->files[i].path);
                    snprintf(k->files[i].path, UK_PATH_CAP, "%s", np);
                    uk_file_hash_dirty(k);
                    continue;
                }
            }
            k->files[i].used = 0;
        }
    for (j = uk_wh_n - 1; j >= 0; j--)
        if (uk_shadow_under(uk_wh_paths[j], mp) &&
            uk_wh_mnt_id[j] == mnt_id && !uk_wh_below_id[j])
            uk_wh_remove(uk_wh_paths[j]);
    if (!gen) return;
    /* 恢复隐藏树 (改名去前缀); 与挂载期残留同名时隐藏者胜
     * (残留已删/改名, 正常不冲突)。lk28: 恢复条目盖章
     * 不变, 兄弟挂载仍 live 时其视图仍由盖章过滤。 */
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used &&
            !strncmp(k->files[i].path, pre, pl) &&
            k->files[i].path[pl] == '/') {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s", k->files[i].path + pl);
            snprintf(k->files[i].path, UK_PATH_CAP, "%s", np);
            uk_file_hash_dirty(k);
        }
    for (j = 0; j < uk_wh_n; j++)
        if (!strncmp(uk_wh_paths[j], pre, pl) &&
            uk_wh_paths[j][pl] == '/') {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s", uk_wh_paths[j] + pl);
            snprintf(uk_wh_paths[j], UK_PERSIST_MAXPATH, "%s", np);
        }
}
static int uk_f_str(uk_kernel *k, uint32_t addr, char *buf, size_t cap) {
    return vm_str(k, addr, buf, cap);   /* N3: -EFAULT/-ENAMETOOLONG 透传 */
}
/* ---- distro phase36: 目录 rename 子树迁移 ----
 * 旧口径只改目录条目本身, memfs 子项挂旧前缀 (新目录空、
 * 旧路径子项仍可达), 下层子项不随迁。现整棵子树改名前缀,
 * 下层子项先递归 copy-up 再随迁 (旧名 whiteout 遮蔽下层),
 * 会话 whiteout 与 persist 跟踪表同迁。SELinux 只放行不变。 */
static int uk_rename_path_under(const char *path, const char *prefix) {
    size_t l = strlen(prefix);
    if (l == 1 && prefix[0] == '/') return path[0] == '/' && path[1];
    return !strncmp(path, prefix, l) && path[l] == '/';
}
/* 下层目录子树递归 copy-up (whiteout 子项不复活);
 * 任一下层条目 copy-up 失败 (超限/表满) 返回 -ENOSPC,
 * 调用方在改名前中止 (已 copy-up 者内容同下层, 无可见副作用)。 */
static int uk_rename_lower_copyup(uk_kernel *k, const char *guest_old) {
    uint32_t cap = 64, sp = 0, visited = 0;
    char (*stack)[UK_PATH_CAP] =
        (char (*)[UK_PATH_CAP])xmalloc(sizeof(*stack) * cap);
    int rc = 0;
    snprintf(stack[sp++], UK_PATH_CAP, "%s", guest_old);
    while (sp && !rc) {
        char guest[UK_PATH_CAP], mpath[UK_PATH_CAP], host[1024];
        struct stat lst;
        snprintf(guest, sizeof(guest), "%s", stack[--sp]);
        if (++visited > (1u << 20)) { rc = -UK_ENOSPC; break; }
        if (uk_persist_whiteouted(k, guest)) continue;
        if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0 ||
            lstat(host, &lst) != 0)
            continue; /* 下层无此条目 */
        uk_memfs_path(k, guest, mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) < 0 &&
            uk_overlay_copyup(k, guest, mpath) < 0) {
            rc = -UK_ENOSPC; break;
        }
        if (S_ISDIR(lst.st_mode)) {
            DIR *d = opendir(host);
            struct dirent *de;
            if (!d) continue;
            while ((de = readdir(d)) != NULL) {
                size_t gl;
                if (!strcmp(de->d_name, ".") ||
                    !strcmp(de->d_name, ".."))
                    continue;
                if (sp == cap) {
                    cap *= 2;
                    stack = (char (*)[UK_PATH_CAP])xrealloc(
                        stack, sizeof(*stack) * cap);
                }
                { char gn[256];
                  if (uk_host_public(host))
                      uk_name_decode_comp(de->d_name, gn, sizeof(gn));
                  else snprintf(gn, sizeof(gn), "%s", de->d_name);
                  gl = strlen(guest);
                  if (gl + 1 + strlen(gn) >= UK_PATH_CAP) {
                    rc = -UK_ENAMETOOLONG; break;
                }
                if (gl == 1 && guest[0] == '/') {
                    stack[sp][0] = '/';
                    strcpy(stack[sp] + 1, gn);
                } else {
                    memcpy(stack[sp], guest, gl);
                    stack[sp][gl] = '/';
                    strcpy(stack[sp] + gl + 1, gn);
                }
                sp++; }
            }
            closedir(d);
        }
    }
    free(stack);
    return rc;
}
/* 目标目录是否非空 (memfs 子项或未 whiteout 的下层子项) */
static int uk_dir_nonempty(uk_kernel *k, const char *guest,
                           const char *mpath) {
    uint32_t i;
    char host[1024];
    DIR *d;
    struct dirent *de;
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used && uk_rename_path_under(k->files[i].path, mpath))
            return 1;
    if (uk_host_resolve(k, guest, host, sizeof(host), 0) != 0)
        return 0;
    d = opendir(host);
    if (!d) return 0;
    while ((de = readdir(d)) != NULL) {
        char child[UK_PATH_CAP];
        size_t gl;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        { char gn[256];
          if (uk_host_public(host))
              uk_name_decode_comp(de->d_name, gn, sizeof(gn));
          else snprintf(gn, sizeof(gn), "%s", de->d_name);
          gl = strlen(guest);
          if (gl + 1 + strlen(gn) >= UK_PATH_CAP) {
              closedir(d); return 1;
          }
          if (gl == 1 && guest[0] == '/') {
              child[0] = '/'; strcpy(child + 1, gn);
          } else {
              memcpy(child, guest, gl); child[gl] = '/';
              strcpy(child + gl + 1, gn);
          } }
        if (!uk_persist_whiteouted(k, child)) {
            closedir(d); return 1;
        }
    }
    closedir(d);
    return 0;
}
/* 子树改名前缀预检: 任一新路径超限整 rename 失败零副作用 */
static int uk_rename_subtree_fits(uk_kernel *k, const char *mo,
                                  const char *mn) {
    size_t ol = strlen(mo), nl = strlen(mn);
    uint32_t i;
    int j;
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used &&
            (!strcmp(k->files[i].path, mo) ||
             uk_rename_path_under(k->files[i].path, mo)) &&
            nl + (strlen(k->files[i].path) - ol) >= UK_PATH_CAP)
            return 0;
    for (j = 0; j < uk_wh_n; j++)
        if ((!strcmp(uk_wh_paths[j], mo) ||
             uk_rename_path_under(uk_wh_paths[j], mo)) &&
            nl + (strlen(uk_wh_paths[j]) - ol) >= UK_PATH_CAP)
            return 0;
    return 1;
}
/* lk28: rename 后按目标路径当前视图重盖章 (跨视图改名
 * 如父 ns 把下层文件改入子 ns 挂载点下, 归属随目标)。 */
static void uk_restamp_under(uk_kernel *k, const char *mn) {
    uint32_t i; int j;
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used &&
            (!strcmp(k->files[i].path, mn) ||
             uk_rename_path_under(k->files[i].path, mn)))
            uk_mnt_stamp(k, k->files[i].path, &k->files[i].mnt_id,
                         &k->files[i].mnt_below_id);
    for (j = 0; j < uk_wh_n; j++)
        if (!strcmp(uk_wh_paths[j], mn) ||
            uk_rename_path_under(uk_wh_paths[j], mn))
            uk_mnt_stamp(k, uk_wh_paths[j], &uk_wh_mnt_id[j],
                         &uk_wh_below_id[j]);
}
/* 子树改名: memfs 条目 + 会话 whiteout + persist 跟踪表。
 * 目标下旧 whiteout 先清 (被替换空目录的遮蔽不带入新树)。 */
static void uk_rename_subtree(uk_kernel *k, const char *mo,
                              const char *mn) {
    size_t ol = strlen(mo);
    uint32_t i;
    int j;
    for (j = uk_wh_n - 1; j >= 0; j--)
        if (uk_rename_path_under(uk_wh_paths[j], mn))
            uk_wh_remove(uk_wh_paths[j]);
    for (i = 0; i < k->file_cap; i++)
        if (k->files[i].used &&
            (!strcmp(k->files[i].path, mo) ||
             uk_rename_path_under(k->files[i].path, mo))) {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s%s", mn,
                     k->files[i].path + ol);
            snprintf(k->files[i].path, UK_PATH_CAP, "%s", np);
            uk_file_hash_dirty(k);
        }
    for (j = 0; j < uk_wh_n; j++)
        if (!strcmp(uk_wh_paths[j], mo) ||
            uk_rename_path_under(uk_wh_paths[j], mo)) {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s%s", mn,
                     uk_wh_paths[j] + ol);
            snprintf(uk_wh_paths[j], UK_PERSIST_MAXPATH, "%s", np);
        }
    for (j = 0; j < (int)uk_persist_ntrack; j++)
        if (uk_persist_tracks && uk_persist_tracks[j].used &&
            (!strcmp(uk_persist_tracks[j].path, mo) ||
             uk_rename_path_under(uk_persist_tracks[j].path, mo))) {
            char np[UK_PATH_CAP];
            if (strlen(mn) + (strlen(uk_persist_tracks[j].path) - ol)
                    >= UK_PERSIST_MAXPATH) {
                uk_persist_tracks[j].used = 0; /* 超限丢跟踪重落盘 */
                continue;
            }
            snprintf(np, sizeof(np), "%s%s", mn,
                     uk_persist_tracks[j].path + ol);
            snprintf(uk_persist_tracks[j].path,
                     UK_PERSIST_MAXPATH, "%s", np);
        }
    uk_persist_thash_rebuild(); /* phase142: 子树路径批量换名后重建路径哈希索引 */
    uk_restamp_under(k, mn); /* lk28 */
}
/* distro phase38: 合成面 (/proc//sys//dev) 既有条目判定,
 * rename/link 同面旧口径 copy-up 失败恒 ENOENT (条目明明
 * 存在)。现存在条目 EPERM (procfs/sysfs/devtmpfs 不支持
 * rename/link 同 Linux), 不存在仍 ENOENT, 跨面 EXDEV 由
 * 挂载身份检查先行。memfs 自建条目不走此面。 */
static int uk_synth_exists(uk_kernel *k, const char *guest) {
    static const char *devs[] = {
        "/dev/null", "/dev/zero", "/dev/full", "/dev/random",
        "/dev/urandom", "/dev/tty",
        "/dev/console", "/dev/ptmx", "/dev/stdin", "/dev/stdout",
        "/dev/stderr", "/dev/fd", "/dev/binder", "/dev/hwbinder",
        "/dev/vndbinder", "/dev/ashmem", "/dev/sw_sync",
        "/dev/dma_heap/system",
        "/dev/dma_heap/system-uncached",
        "/dev/uk_gpu", "/dev/uk_periph",
        "/dev/uk_display", "/dev/input/event0", NULL
    };
    char buf[256];
    int i;
    /* linux_kernel phase36: 编码形直达合成存在面 */
    { char canon36[UK_PATH_CAP];
      if (uk_synth_decode(guest, canon36, sizeof(canon36)))
          return uk_synth_exists(k, canon36); }
    if (strcmp(guest, "/proc") && strncmp(guest, "/proc/", 6) &&
        strcmp(guest, "/sys") && strncmp(guest, "/sys/", 5) &&
        strcmp(guest, "/dev") && strncmp(guest, "/dev/", 5))
        return 0;
    if (uk_is_dir_guest(k, guest)) return 1;
    { int gl23 = uk_procfs_gen(k, guest, buf, sizeof(buf));
      if (gl23 >= 0 || gl23 == -95 || gl23 == -22)
          return 1; } /* ark phase23/26 */
    if (!uk_synth_covered(k, guest)) { /* phase38 */
        for (i = 0; devs[i]; i++)
            if (!strcmp(guest, devs[i])) return 1;
        if (!strncmp(guest, "/dev/pts/", 9) && guest[9]) {
            /* distro phase131: 存在面按 devpts 编号 */
            if (!strcmp(guest, "/dev/pts/ptmx")) return 1;
            return uk_pts_lookup(k, atoi(guest + 9)) >= 0;
        }
        /* distro phase143: mq 对象存在面同源 */
        if (uk_mq_file_stat143(k, guest, NULL, NULL, NULL,
                               NULL))
            return 1;
    }
    if (!strncmp(guest, "/proc/self/fd/", 14) && guest[14]) return 1;
    { /* phase16: thread-self/task fd 链接存在性同 self 口径 */
      int srcfd; uk_proc *q = uk_proc_fd_parse(k, guest, &srcfd);
      if (q && uk_proc_fd_tab(k, q)[srcfd].used) return 1; }
    { char tgt[UK_PATH_CAP];
      if (uk_proc_link_target(k, guest, tgt, sizeof(tgt)) == 0)
          return 1; }
    return 0;
}

/* intercept phase83: 合成面 unlinkat 存在性单源。分类
 * 设备 unlink 已 EPERM (uk_dev_classify), 但基础字符
 * 设备与合成 proc/sys/dev 面落 lower 缺席恒 ENOENT,
 * 与 stat/open 存在面分叉。memfs/lower/whiteout 先行
 * 后调用本面: uk_synth_exists 与 uk_f_stat(lstat) 探针
 * 交集才算合成存在 (absent 设备 uk_gpu/uk_display 与
 * /sys/kernel 等 stat 缺席面仍 ENOENT 不冒充); 盖住
 * 挂载面让行。目录 unlink EISDIR、非目录 rmdir
 * ENOTDIR、其余 EPERM; 根 unlink EISDIR/rmdir EBUSY。
 * 返回 0=非合成存在续 ENOENT, 负=errno。失败不决策,
 * 写/读/删保留 (普通/盖住/下层删面不变)。只放行。 */
static int uk_synth_unlink83(uk_kernel *k, const char *guest,
                             int removedir) {
    uint8_t save[128]; uint32_t scratch = 8192, mode;
    if (!strcmp(guest, "/"))
        return removedir ? -16 : -UK_EISDIR; /* EBUSY/EISDIR */
    if (uk_synth_covered(k, guest)) return 0;
    if (!uk_synth_exists(k, guest)) return 0;
    if (uk_mem_check(k, scratch, 128, 2)) return 0;
    memcpy(save, k->mem + scratch, 128);
    if (uk_f_stat(k, guest, scratch, 0) != 0) {
        memcpy(k->mem + scratch, save, 128);
        return 0; /* stat 缺席面 (absent 设备等) 仍 ENOENT */
    }
    memcpy(&mode, k->mem + scratch + 16, 4);
    memcpy(k->mem + scratch, save, 128);
    if ((mode & 0170000u) == 0040000u)
        return removedir ? -UK_EPERM : -UK_EISDIR;
    return removedir ? -UK_ENOTDIR : -UK_EPERM;
}

/* intercept phase84: 合成既有节点存在性单源 (创建/覆盖
 * 面)。phase83 unlink 已 EPERM/类型错, 但 mkdir/
 * symlink/mknod 盖既有合成节点假成功造影子条目, 同
 * 挂载 rename/link 盖合成节点亦假成功。判定同
 * phase83: uk_synth_exists 与 uk_f_stat(lstat) 探针
 * 交集 (absent 设备 uk_gpu/uk_display 与 stat 缺席面
 * 不算存在, 新名/absent 创建照常); 盖住挂载让行。
 * 返回 1=合成存在 (mode_out 回类型), 0=非合成存在。
 * 失败不决策, 写/读/删保留。只放行。 */
static int uk_synth_stat_exists84(uk_kernel *k, const char *guest,
                                  uint32_t *mode_out) {
    uint8_t save[128]; uint32_t scratch = 8192, mode;
    if (uk_synth_covered(k, guest)) return 0;
    if (!uk_synth_exists(k, guest)) return 0;
    if (uk_mem_check(k, scratch, 128, 2)) return 0;
    memcpy(save, k->mem + scratch, 128);
    if (uk_f_stat(k, guest, scratch, 0) != 0) {
        memcpy(k->mem + scratch, save, 128);
        return 0;
    }
    memcpy(&mode, k->mem + scratch + 16, 4);
    memcpy(k->mem + scratch, save, 128);
    if (mode_out) *mode_out = mode;
    return 1;
}

/* guest phase49: 创建面父目录统一判定 (openat O_CREAT 此前
 * 无父校验, /nope/x 与 /dev/null/x 假成功造孤儿; mkdir/
 * symlink/link/rename 合成非目录父回 ENOENT 应 ENOTDIR;
 * mknodat lower 非目录父放行 phase48 登记)。祖先链逐级:
 * 目录放行, 存在非目录 (memfs/合成/lower) ENOTDIR,
 * whiteout/真不存在 ENOENT。合成 overlay 父 (/proc//sys/
 * /dev 本身) 为目录照常放行, 既有 guest 口径不变。 */
static int uk_parent_create_check(uk_kernel *k, const char *guest) {
    char par[UK_PATH_CAP]; const char *sl = strrchr(guest, '/');
    size_t pl, i;
    if (!sl || sl == guest) return 0;
    snprintf(par, sizeof(par), "%.*s", (int)(sl - guest), guest);
    if (uk_is_dir_guest(k, par)) return 0;
    pl = strlen(par);
    for (i = 1; i <= pl; i++) {
        char pre[UK_PATH_CAP], mp[UK_PATH_CAP];
        if (i < pl && par[i] != '/') continue;
        snprintf(pre, sizeof(pre), "%.*s", (int)i, par);
        if (uk_is_dir_guest(k, pre)) continue;
        if (uk_persist_whiteouted(k, pre)) return -UK_ENOENT;
        uk_memfs_path(k, pre, mp, sizeof(mp));
        { int32_t pf_ = uk_file_find(k, mp);
          if (pf_ >= 0)
              /* 链接祖先能达此面即悬空 (指向目录/文件者
               * resolve 已展开/ENOTDIR), 宿主 ENOENT */
              return (k->files[pf_].mode & 0170000u) == 0120000u
                         ? -UK_ENOENT : -UK_ENOTDIR; }
        if (uk_synth_exists(k, pre)) return -UK_ENOTDIR;
        if (uk_persist_lower_exists(k, mp)) return -UK_ENOTDIR;
        return -UK_ENOENT;
    }
    return -UK_ENOENT;
}
static int32_t uk_f_sys(uk_kernel *k, uint32_t nr) {
    uint32_t a0 = k->reg[0], a1 = k->reg[1], a2 = k->reg[2],
             a3 = k->reg[3];
    uk_proc *p = uk_cur_proc(k);
    char raw[UK_PATH_CAP], path[UK_PATH_CAP];
    int e;
    switch (nr) {
    case 59: { /* pipe2(fds, flags) */
        int i, rfd, wfd;
        if (a1 & ~0x80800u) return -UK_EINVAL; /* NONBLOCK|CLOEXEC */
        /* CVE phase51: fds 写回 copy_to_user 部分写 (宿主
         * 实测跨页前缀 fd 落地后 EFAULT 且两端已分配不
         * 回收), 不再整段预检全有全无。 */
        /* linux_kernel phase11: pipe 两端各一 OFD 计 file-max,
         * 须两格整拒不漏占。 */
        if (!uk_file_max_room(k, 2)) return -UK_ENFILE;
        for (i = 0; i < UK_NPIPE; i++) if (!k->pipes[i].used) break;
        if (i == UK_NPIPE) return -UK_ENOSPC;
        rfd = uk_alloc_fd(k); if (rfd < 0) return -UK_EMFILE;
        k->fds[rfd].used = 1; /* 占位防 wfd 同号 */
        wfd = uk_alloc_fd(k);
        if (wfd < 0) { k->fds[rfd].used = 0; return -UK_EMFILE; }
        memset(&k->pipes[i], 0, sizeof(uk_pipe));
        k->pipes[i].used = 1; k->pipes[i].readers = 1; k->pipes[i].writers = 1;
        k->pipes[i].owner_uid = uk_cur_proc(k)->euid; /* rwd phase8 */
        k->pipes[i].owner_gid = uk_cur_proc(k)->egid; /* rwd phase9 */
        memset(&k->fds[rfd], 0, sizeof(uk_fd));
        memset(&k->fds[wfd], 0, sizeof(uk_fd));
        k->fds[rfd].used = 1; k->fds[rfd].kind = UK_FD_PIPE;
        k->fds[rfd].obj = i; k->fds[rfd].flags = a1;
        k->fds[rfd].ofd = uk_ofd_new_host(k);
        k->fds[wfd].used = 1; k->fds[wfd].kind = UK_FD_PIPE;
        k->fds[wfd].obj = i; k->fds[wfd].flags = a1 | 1;
        k->fds[wfd].ofd = uk_ofd_new_host(k);
        k->fds[rfd].ctx = k->fds[wfd].ctx =
            uk_label_for_path(k->pol, "/dev/pipe");
        { uint32_t v[2] = { (uint32_t)rfd, (uint32_t)wfd };
          if (uk_copy_to_user_partial(k, a0,
                  (const uint8_t *)v, 8)) /* CVE phase51 */
              return -UK_EFAULT; }
        return 0;
    }
    case 34: { /* mkdirat(dirfd, path, mode) */
        char mpath[UK_PATH_CAP]; int32_t fi;
        { int e_ = uk_f_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
        { int le = uk_landlock_path_check(k, path, 1ull << 7);
          if (le) return le; } /* phase22 MAKE_DIR */
        { int re_ = uk_mount_ro_check(k, path);
          if (re_) return re_; } /* boot phase4 ro EROFS */
        /* ark phase10: cgroupfs mkdir 建子 cgroup (盖住
         * 挂载让行挂载内容, 不入合成表) */
        if (!uk_synth_covered(k, path)) {
            int ce_ = uk_cg_mkdir(k, path);
            if (ce_ != -100) {
                if (!ce_) {
                    uk_parent_dac_hook(k, path, "mkdirat");
                    uk_notify_event(k, path, 4);
                }
                return ce_;
            }
        }
        if (uk_is_dir_guest(k, path)) return -UK_EEXIST;
        { int pe_ = uk_parent_create_check(k, path);
          if (pe_) return pe_; } /* guest phase49 */
        /* intercept phase93: mkdir 尾形 (既有/ EEXIST、
         * 缺失/ 照常建、目录/. EEXIST、文件/. ENOTDIR)。 */
        { int e93 = uk_trail_create_delete93(k, a0, raw, path,
                                             0, NULL);
          if (e93) return e93; }
        /* intercept phase84: 盖既有合成节点 EEXIST */
        if (uk_synth_stat_exists84(k, path, NULL))
            return -UK_EEXIST;
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) >= 0) return -UK_EEXIST;
        if (!uk_persist_whiteouted(k, path) &&
            uk_persist_lower_exists(k, mpath)) return -UK_EEXIST;
        /* distro phase140: 合成面 mkdir 新名按宿主 errno
         * 拒 (proc ENOENT/sys EROFS/pts+mqueue EPERM),
         * cgroup 子目录已在上方处理, 盖住挂载让行。 */
        if (!uk_synth_covered(k, path)) {
            int ce140 = uk_synth_create_errno140(path, 1);
            if (ce140) return ce140;
        }
        fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, path));
        if (fi < 0) return -UK_ENOSPC;
        uk_secore_fscreate_apply(k, fi);
        /* guest phase4: 子目录继承父 setgid 位 (属组已在
         * uk_file_new 继承), 继承链不断; umask 不清该位 */
        k->files[fi].mode = 0040000u | ((a2 & 0777) & ~k->umask_val) |
            (uk_parent_setgid(k, mpath, NULL) ? 02000u : 0u);
        /* RW-DELETE phase1: 删/rename 走下层目录后同名重建
         * opaque (旧子项逐项 whiteout 不复活, persist 关
         * 会话面同); 非 whiteout 面 no-op。 */
        uk_persist_opaque_dir(k, mpath);
        (void)uk_persist_sync_idx(k, fi); /* 上层目录 (清 whiteout) */
        /* intercept phase40: 父目录 wx 位面 dac_override
         * (成功面, 失败 EEXIST/ENOENT/EROFS 不决策)。 */
        uk_parent_dac_hook(k, path, "mkdirat");
        /* intercept phase44: 父上祖先搜索 x 不双记父分量 */
        uk_ancestor_search_hook(k, path, "mkdirat", 1, 0);
        uk_notify_event(k, path, 4); /* guest phase50 DN_CREATE */
        return 0;
    }
    case 61: { /* getdents64(fd, buf, count) */
        uk_hostfile *h; uint32_t pos = 0;
        uk_fd *ltab24 = NULL; /* rwd phase24 */
        int lastnum25 = 0; /* rwd phase25: 末投递条目数值形 */
        int live26 = 0; /* rwd phase26: proc-fd/fdinfo 活枚举 */
        int live27 = 0; /* rwd phase27: /proc 与 task 活枚举 */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].flags & 0x200000u) return -UK_EBADF; /* O_PATH */
        if (k->fds[a0].kind != UK_FD_DIR) return -UK_ENOTDIR;
        /* rootfs-boot phase47: 已删目录 getdents64 恒
         * ENOENT (phase46 边界销账)。旧面按打开时快照
         * 枚举已删目录条目。宿主 Linux 实测: 部分读后
         * 删除续读/lseek 回绕/dup 后/坏缓冲/小缓冲/零长
         * 全 ENOENT 且先于缓冲校验, 同名重建旧 fd 不
         * 复活。绑定条目代际失效或无绑定 dir_deleted
         * 标记即已删 (上层/下层同面); touch/缓冲校验
         * 均不先行。 */
        { uk_hostfile *hf = &k->hostfiles[k->fds[a0].obj];
          if (hf->dir_deleted ||
              uk_dir_entry_deleted(k, hf->dir_fi, hf->dir_gen))
              return -UK_ENOENT; }
        /* rootfs-boot phase36: 目录 relatime atime 推进
         * (phase35 登记销账)。宿主 Linux relatime 实测:
         * getdents64 对目录 fd 推进 atime, 含 EOF 回 0/
         * 缓冲过小 EINVAL/坏缓冲 EFAULT 面, 故 touch 在
         * 缓冲校验之前; O_PATH (上行 EBADF)/非目录/
         * open/stat 子项不推进。memfs 目录条目才 touch
         * (合成/下层目录无条目不伪造), 推进值经 phase35
         * atime-only meta 面 flush 跨重启保留。
         * rootfs-boot phase37: touch 按打开时绑定的条目
         * 索引+代际走 (uk_hostfile_alloc), 不再按 guest
         * 路径回查——fd 打开后目录改名 (rename 原地改
         * 条目路径, 索引/代际不变) 仍推进原目录; 目录
         * 删除后同名重建 (新代际, 含槽位复用) 不误推进
         * 新目录。打开时无条目 (合成/下层) 回落路径查
         * 一次并闩定索引+代际 (copy-up 后入 memfs 面),
         * 查不到不伪造。 */
        { uk_hostfile *hf = &k->hostfiles[k->fds[a0].obj];
          int32_t fi = hf->dir_fi;
          if (fi < 0 && !hf->dir_deleted) {
              char mpath[UK_PATH_CAP];
              /* phase39: 回落先按正典路径查 (别名打开面) */
              uk_memfs_path(k, hf->dir_canon[0] ? hf->dir_canon
                                                : hf->guest,
                            mpath, sizeof(mpath));
              fi = uk_file_find(k, mpath);
              if (fi < 0 && hf->dir_canon[0] &&
                  strcmp(hf->dir_canon, hf->guest)) {
                  uk_memfs_path(k, hf->guest, mpath, sizeof(mpath));
                  fi = uk_file_find(k, mpath);
              }
              if (fi >= 0 &&
                  (k->files[fi].mode & 0170000u) == 0040000u) {
                  hf->dir_fi = fi; hf->dir_gen = k->files[fi].gen;
              } else fi = -1;
          }
          if (fi >= 0 && k->files[fi].used &&
              k->files[fi].gen == hf->dir_gen &&
              (k->files[fi].mode & 0170000u) == 0040000u)
              uk_file_touch(k, fi, 1); }
        /* guest phase52: getdents DN_ACCESS 本目录+父
         * 双面, 同 atime touch 点 (EOF/EINVAL/EFAULT
         * 亦投, 已删 ENOENT 上行不投)。 */
        { uk_hostfile *hf = &k->hostfiles[k->fds[a0].obj];
          uk_notify_event2(k, hf->dir_canon[0] ? hf->dir_canon
                                               : hf->guest,
                           1, 1); }
        /* CVE phase52: 不整段预检, 逐条 copy_to_user 部分写
         * (宿主实测首条跨页前缀落地 EFAULT 且偏移不推进;
         * 中途故障回已集字节数, 下次续读故障条)。 */
        h = &k->hostfiles[k->fds[a0].obj];
        /* rwd phase24: 列 /proc/self/fd (含 /dev/fd、<pid>/fd、
         * task/<tid>/fd) 时, 成功投递的数值链接条目实例化
         * 对应 fd 链接面 (a/m/c 同刻播种, 宿主实测); 未投递
         * 条目/fdinfo 枚举/仅 open 目录/列 /proc/self 不实例化。
         * 目标表按打开时 guest/dir_canon 解析, 解析不到不伪造。 */
        { int pi24;
          const char *paths24[2] = { h->guest, h->dir_canon };
          for (pi24 = 0; pi24 < 2 && !ltab24; pi24++) {
              const char *g24 = paths24[pi24]; uk_proc *q24 = NULL;
              if (!g24[0]) continue;
              if (!strcmp(g24, "/proc") ||
                  !strcmp(g24, "/proc/self/task") ||
                  !strcmp(g24, "/proc/thread-self/task"))
                  live27 = 1; /* rwd phase27 */
              else if (!strcmp(g24, "/proc/self/fd") ||
                  !strcmp(g24, "/dev/fd") ||
                  !strcmp(g24, "/proc/thread-self/fd"))
                  q24 = uk_cur_proc(k);
              else if (!strcmp(g24, "/proc/self/fdinfo") ||
                       !strcmp(g24, "/proc/thread-self/fdinfo"))
                  live26 = 1; /* rwd phase26 */
              else if (uk_proc_task_form(g24)) {
                  uint32_t tv24; const char *lf24;
                  q24 = uk_proc_task_parse(k, g24, &tv24, &lf24);
                  if (q24 && !strcmp(lf24, "fdinfo")) {
                      live26 = 1; q24 = NULL; /* rwd phase26 */
                  } else if (q24 && strcmp(lf24, "fd")) q24 = NULL;
              } else if (!strncmp(g24, "/proc/", 6) &&
                         g24[6] >= '0' && g24[6] <= '9') {
                  const char *r24 = g24 + 6;
                  while (*r24 >= '0' && *r24 <= '9') r24++;
                  if (!strcmp(r24, "/fd"))
                      q24 = uk_proc_lookup_path(
                          k, (uint32_t)atoi(g24 + 6));
                  else if (!strcmp(r24, "/fdinfo") &&
                           uk_proc_lookup_path(
                               k, (uint32_t)atoi(g24 + 6)))
                      live26 = 1; /* rwd phase26 */
                  else if (!strcmp(r24, "/task") &&
                           uk_proc_lookup_path(
                               k, (uint32_t)atoi(g24 + 6)))
                      live27 = 1; /* rwd phase27 */
              }
              if (q24)
                  ltab24 = q24->pid == k->cur_pid ? k->fds : q24->fds;
          }
        }
        /* rwd phase26: proc-fd/fdinfo 目录活枚举 (宿主实测:
         * 打开后关 fd 续读不列陈旧条目、新建 fd 入列、同号
         * 重开投递并播种新条目、fdinfo 同面; EOF 后新建不
         * 复活, lseek0 重列)。旧面打开时快照恒定, 陈旧条目
         * 照列/新建不列。未 EOF 时按旧游标条目名为阈值刷新
         * 快照重定位: dots 按位、数值条目取首个 >= 阈值号
         * (已投递号重开不重访), 无余条目落 EOF。
         * rwd phase27: /proc 与 task 目录同活枚举 (宿主实测:
         * 部分读后新建进程/线程入列、退出后未投递 pid/tid
         * 不列陈旧、EOF 后新建不复活、lseek0 重列; /dev/pts
         * 新 slave 续读不入列, 不接)。/proc 数值尾段与 task
         * 数值条目同阈值重定位, 非数值阈值游标位不变
         * (静态前缀计数不变)。 */
        if ((ltab24 || live26 || live27) &&
            k->fds[a0].off < h->nents) {
            char thr26[256]; uint32_t i26;
            snprintf(thr26, sizeof(thr26), "%s",
                     h->ents[k->fds[a0].off].name);
            uk_dir_snapshot(k, h, h->guest);
            if (!strcmp(thr26, ".")) k->fds[a0].off = 0;
            else if (!strcmp(thr26, ".."))
                k->fds[a0].off = h->nents > 1 ? 1 : h->nents;
            else if (thr26[0] >= '0' && thr26[0] <= '9') {
                long want26 = strtol(thr26, NULL, 10);
                k->fds[a0].off = h->nents;
                for (i26 = 2; i26 < h->nents; i26++) {
                    const char *nm26 = h->ents[i26].name;
                    if (nm26[0] >= '0' && nm26[0] <= '9' &&
                        strtol(nm26, NULL, 10) >= want26) {
                        k->fds[a0].off = i26; break;
                    }
                }
            } else if (k->fds[a0].off > h->nents)
                k->fds[a0].off = h->nents;
        } else if (k->fds[a0].off < h->nents) {
            /* rwd phase28: 普通/合成目录活枚举 (宿主 btrfs/
             * tmpfs 实测: 部分读后删未投递条目续读不列、
             * 新建条目续读不入列、改名旧名不列新名不入;
             * EOF 后新建不复活, lseek0/首读全刷新见新不
             * 见删)。旧面打开时快照恒定, 删照列/新建与
             * lseek0 均不见。首读 (off=0, 含 lseek0) 全
             * 刷新快照; 部分读后只按名过滤未投递段 (同名
             * 重建保留并更新 type/ino, 新名不入), 已投递
             * 段与游标不动。目录改名后绑定条目路径与打开
             * 时正典不符时不刷 (guest 形陈旧会误落同名新
             * 目录), 登记边界。只放行, 写/读/删保留。 */
            int renamed28 = 0;
            if (h->dir_fi >= 0 && h->dir_fi < k->file_cap &&
                k->files[h->dir_fi].used &&
                k->files[h->dir_fi].gen == h->dir_gen) {
                char mp28[UK_PATH_CAP];
                uk_memfs_path(k, h->dir_canon[0] ? h->dir_canon
                                                 : h->guest,
                              mp28, sizeof(mp28));
                if (strcmp(mp28, k->files[h->dir_fi].path))
                    renamed28 = 1;
            }
            if (!renamed28 && !k->fds[a0].off)
                uk_dir_snapshot(k, h, h->guest);
            else if (!renamed28) {
                uk_hostfile th28; uint32_t i28, w28;
                memset(&th28, 0, sizeof(th28));
                snprintf(th28.host, sizeof(th28.host), "%s",
                         h->host);
                uk_dir_snapshot(k, &th28, h->guest);
                w28 = k->fds[a0].off;
                for (i28 = k->fds[a0].off; i28 < h->nents;
                     i28++) {
                    uint32_t j28;
                    for (j28 = 0; j28 < th28.nents; j28++)
                        if (!strcmp(h->ents[i28].name,
                                    th28.ents[j28].name))
                            break;
                    if (j28 < th28.nents) {
                        h->ents[i28].type = th28.ents[j28].type;
                        h->ents[i28].ino = th28.ents[j28].ino;
                        h->ents[w28++] = h->ents[i28];
                    }
                }
                h->nents = w28;
                free(th28.ents);
            }
        }
        while (k->fds[a0].off < h->nents) {
            uk_dirent_ent *en = &h->ents[k->fds[a0].off];
            uint32_t reclen = (19 + (uint32_t)strlen(en->name) + 1 + 7) & ~7u;
            uint8_t ent[280];
            if (pos + reclen > a2) break;
            memset(ent, 0, reclen);
            uk_put64(ent, 0, en->ino);
            uk_put64(ent, 8, k->fds[a0].off + 1);
            ent[16] = (uint8_t)(reclen & 0xff);
            ent[17] = (uint8_t)(reclen >> 8);
            ent[18] = en->type;
            memcpy(ent + 19, en->name, strlen(en->name) + 1);
            if (uk_copy_to_user_partial(k, a1 + pos, ent, reclen)) {
                /* rwd phase25: 故障条目同 lookahead 实例化
                 * (宿主实测跨页故障数值条目已实例化, dots
                 * 故障/首条故障不实例化数值面)。 */
                if (pos && ltab24 && en->type == 10 &&
                    en->name[0] >= '0' && en->name[0] <= '9') {
                    char *end25; long n25 = strtol(en->name, &end25, 10);
                    if (!*end25 && n25 >= 0 && n25 < UK_NFD &&
                        ltab24[n25].used)
                        uk_fd_link_face_seed(k, &ltab24[n25]);
                }
                return pos ? (int32_t)pos : -UK_EFAULT;
            }
            pos += reclen;
            k->fds[a0].off++;
            /* rwd phase24: 投递成功才实例化该 fd 链接面 */
            lastnum25 = 0;
            if (ltab24 && en->type == 10 &&
                en->name[0] >= '0' && en->name[0] <= '9') {
                char *end24; long n24 = strtol(en->name, &end24, 10);
                if (!*end24 && n24 >= 0 && n24 < UK_NFD &&
                    ltab24[n24].used) {
                    uk_fd_link_face_seed(k, &ltab24[n24]);
                    lastnum25 = 1; /* rwd phase25 */
                }
            }
        }
        /* rwd phase25: 部分 getdents 另实例化紧随一条未投递
         * 数值条目 (宿主实测 lookahead: 缓冲余量不足一条或
         * 数值条目恰填满均实例化下一条; dots 恰填满/EINVAL
         * 零投递不实例化)。只播种一条, 其后不实例化。 */
        if (pos && ltab24 && k->fds[a0].off < h->nents &&
            (pos < a2 || lastnum25)) {
            uk_dirent_ent *en25 = &h->ents[k->fds[a0].off];
            if (en25->type == 10 &&
                en25->name[0] >= '0' && en25->name[0] <= '9') {
                char *end25; long n25 = strtol(en25->name, &end25, 10);
                if (!*end25 && n25 >= 0 && n25 < UK_NFD &&
                    ltab24[n25].used)
                    uk_fd_link_face_seed(k, &ltab24[n25]);
            }
        }
        if (!pos && k->fds[a0].off < h->nents) return -UK_EINVAL;
        return (int32_t)pos;
    }
    case 49: { /* chdir(path) */
        char orig[UK_PATH_CAP]; /* intercept phase47 展开前路径 */
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path));
        if (e) return e;
        snprintf(orig, sizeof(orig), "%s", path);
        /* distro phase23: 最终分量目录链接跟随, cwd 记物理路径
         * (getcwd 同真内核); 悬空/环由展开报错。 */
        e = uk_expand_links(k, path, sizeof(path), 1, 0, "/", NULL);
        if (e) return e;
        if (!uk_is_dir_guest(k, path)) {
            char host[1024], mpath[UK_PATH_CAP];
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            if (uk_file_find(k, mpath) >= 0 ||
                uk_host_resolve(k, path, host, sizeof(host), 1) == 0)
                return -UK_ENOTDIR; /* 存在但非目录 (含链接到文件) */
            return -UK_ENOENT;
        }
        /* guest phase10: chdir 目标目录本身须搜索 x (memfs
         * 上层条目; 合成/下层不接判定同 phase8; guest root
         * override 通)。中间分量已由 uk_resolve_path 判。 */
        { char mpath[UK_PATH_CAP]; int32_t fi;
          uk_memfs_path(k, path, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath);
          if (fi >= 0 &&
              (k->files[fi].mode & 0170000u) == 0040000u &&
              uk_dac_check(k, fi, 1u, 0))
              return -UK_EACCES; }
        /* guest phase11: 最终链接展开后目标中间分量搜索 x
         * (链接指向私有目录内子目录, resolve 只判链接父面) */
        { int e_ = uk_path_search_check(k, path);
          if (e_) return e_; }
        /* intercept phase43: chdir 祖先+目标目录搜索 x
         * 靠 cap 放行此前零决策 (phase10/11 只强制)。
         * 成功点逐分量记 dac_read_search。intercept
         * phase47: 链接链+展开目标双面去重并集含目标
         * 本身 (此前只记展开后目标侧, 私有目录内链接
         * 指向公开目录零决策)。 */
        uk_ancestor_search_hook_link(k, orig, path, "chdir", 1);
        snprintf(k->cwd, sizeof(k->cwd), "%s", path);
        /* phase41: cwd 绑定目标条目 (改名跟随/删除判定);
         * 无上层条目 (合成/下层) 不绑定。 */
        { char mpath[UK_PATH_CAP]; int32_t fi;
          uk_memfs_path(k, path, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath);
          if (fi >= 0 &&
              (k->files[fi].mode & 0170000u) == 0040000u) {
              k->cwd_fi = fi; k->cwd_gen = k->files[fi].gen;
          } else k->cwd_fi = -1; }
        k->cwd_deleted = 0; /* phase42 新 cwd 身份有效 */
        uk_proc_save_fds(k);
        return 0;
    }
    case 50: { /* fchdir(fd) */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].kind != UK_FD_DIR) return -UK_ENOTDIR;
        /* guest phase11: fchdir 目标目录本身须搜索 x (开 fd
         * 后目录被收紧 0700 不再通; root override 通) */
        { int e_ = uk_dir_search_check(
              k, k->hostfiles[k->fds[a0].obj].guest);
          if (e_) return e_; }
        /* intercept phase43: fchdir 只判目标本身搜索 x
         * (祖先已在 open fd 时遍历, 不重记) */
        uk_ancestor_search_hook(
            k, k->hostfiles[k->fds[a0].obj].guest,
            "fchdir", 2, 1);
        /* linux_kernel phase32: cwd 记当前根视图形 (打开时
         * abs 编码回视图, 根外为 "/.." 编码形同 phase15,
         * getcwd ENOENT/相对解析按 abs)。旧面直记打开时
         * view 形, 换根后 fchdir 落新根同名路径。 */
        { char enc[UK_PATH_CAP];
          char abs_buf[UK_PATH_CAP];
          /* rootfs-boot phase40: cwd 取目录 fd 当前身份
           * (绑定条目改名跟随/打开时正典), 非打开时别名
           * 形; 链接改指/同名重建不挪 cwd 落点, 相对
           * 读/写/删仍落原目录。 */
          uk_dirfd_abs(k, &k->hostfiles[k->fds[a0].obj],
                       abs_buf, sizeof(abs_buf));
          if (uk_encode_view(k, abs_buf, enc, sizeof(enc)))
              return -UK_ENAMETOOLONG;
          snprintf(k->cwd, sizeof(k->cwd), "%s", enc);
          /* phase41: cwd 继承 fd 绑定 (已删 fd fchdir
           * 成功但 getcwd/相对解析 ENOENT 同宿主)。 */
          k->cwd_fi = k->hostfiles[k->fds[a0].obj].dir_fi;
          k->cwd_gen = k->hostfiles[k->fds[a0].obj].dir_gen;
          k->cwd_deleted =
              k->hostfiles[k->fds[a0].obj].dir_deleted; }
        uk_proc_save_fds(k);
        return 0;
    }
    case 51: { /* chroot(path): linux_kernel phase2 真语义。
         * app 持有/加载 rootfs (运行时目录树), guest 内
         * root_prefix 为根视图 (pivot/chroot 语义, 非 proot 改写);
         * 需 CAP_SYS_CHROOT(18) (guest root 或 cap), 非 root
         * EPERM (DAC 面, SELinux 只放行不变); 文件 ENOTDIR。 */
        char joined[1024];
        if (!uk_has_cap(p, 18)) /* guest phase25 CAP_SYS_CHROOT */
            return -UK_EPERM;
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path));
        if (e) return e;
        if (!uk_is_dir_guest(k, path)) {
            char host[1024], mpath[UK_PATH_CAP];
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            if (uk_file_find(k, mpath) >= 0 ||
                uk_host_resolve(k, path, host, sizeof(host), 1) == 0)
                return -UK_ENOTDIR;
            return -UK_ENOENT;
        }
        if (!strcmp(p->root_prefix, "/"))
            snprintf(joined, sizeof(joined), "%s", path);
        else
            snprintf(joined, sizeof(joined), "%s%s", p->root_prefix, path);
        /* phase15: 根外相对 chroot 的 path 为编码形, joined 折叠 */
        { char norm[1024];
          if (!uk_path_normalize("/", joined, norm, sizeof(norm)))
              snprintf(joined, sizeof(joined), "%s", norm); }
        if (strlen(joined) >= sizeof(p->root_prefix)) return -UK_ENAMETOOLONG;
        /* intercept phase64: chroot 路径遍历祖先搜索
         * 此前零 dac 决策; 校验全过、换根前补链接链+
         * 暂存原路径并集含最终目录本身 (同 chdir
         * MAY_EXEC 口径), 只放行结果不变。 */
        uk_ancestor_search_hook_link(k, path, NULL, "chroot", 1);
        /* phase15: chroot 不改 cwd (同 pivot phase9)。先按旧根
         * 算 abs cwd, 换根后翻译: 根内剥前缀, 根外编码
         * "/.." * depth + abs (getcwd ENOENT, 相对仍解析)。 */
        { char abs_cwd[UK_PATH_CAP], enc[UK_PATH_CAP];
          uk_abs_from_view(k, k->cwd, abs_cwd, sizeof(abs_cwd));
          snprintf(p->root_prefix, sizeof(p->root_prefix), "%s", joined);
          if (!uk_encode_view(k, abs_cwd, enc, sizeof(enc)))
              snprintf(k->cwd, sizeof(k->cwd), "%s", enc);
          else
              snprintf(k->cwd, sizeof(k->cwd), "/"); }
        uk_cap_hook(k, "sys_chroot", "chroot"); /* phase13 */
        uk_proc_save_fds(k);
        return 0;
    }
    case 40: { /* mount(source, target, fstype, flags, data) */
        /* distro phase31: 全部校验在占槽前完成, 失败零副作用。
         * 旧口径先 used=1 再校验 fstype/bind 源, 失败留假挂载
         * (污染 NO_XDEV/CACHED 身份, 重复失败耗尽挂载表);
         * 目标普通文件恒 ENOENT (应 ENOTDIR), bind 文件->文件
         * 合法面恒 ENOENT, 未知 fstype 应 ENODEV。remount/
         * 传播面 (make-private 等) 不堆叠新挂载。 */
        char src[UK_PATH_CAP], tgt[UK_PATH_CAP], fst[32];
        char bind_host[1024], bind_guest[UK_PATH_CAP] = "";
        int i, tgt_dir, tgt_exists, is_tmp = 0, bind_file = 0;
        uint32_t bind_size = 0;
        /* linux_kernel phase40: mount 须 CAP_SYS_ADMIN
         * effective (真内核 may_mount, userns owning mnt
         * ns)。旧 guest phase25 口径只拒 euid0 清
         * effective 者, 非 root 无 cap 照挂; 现收紧:
         * 非 root 须先 unshare/clone NEWUSER 造 guest
         * UID0 全 caps (自有 userns 模型不变) 才可挂,
         * 降权/seteuid 降后无位恒 EPERM, 回 euid0
         * permitted 恢复 effective 照挂。DAC 面拒绝,
         * SELinux 只放行不变。 */
        if (!uk_has_cap(p, 21)) return -UK_EPERM;
        { int e_ = uk_f_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, tgt, sizeof(tgt));
        if (e) return e;
        fst[0] = 0; src[0] = 0; bind_host[0] = 0;
        /* N3: source/fstype NULL 合法 (部分 flags), 非空坏指针 EFAULT */
        if (a2) { int e_ = uk_f_str(k, a2, fst, sizeof(fst)); if (e_) return e_; }
        if (a0) { int e_ = uk_f_str(k, a0, src, sizeof(src)); if (e_) return e_; }
        tgt_dir = uk_is_dir_guest(k, tgt);
        tgt_exists = tgt_dir;
        if (!tgt_exists) {
            char mp[UK_PATH_CAP];
            uk_memfs_path(k, tgt, mp, sizeof(mp));
            if (uk_file_find(k, mp) >= 0) tgt_exists = 1;
            else if (!uk_persist_whiteouted(k, tgt)) {
                char host[1024]; struct stat st;
                if (uk_host_resolve(k, tgt, host, sizeof(host), 1) == 0 &&
                    stat(host, &st) == 0) tgt_exists = 1;
            }
        }
        if (a3 & 0x2000u) return -UK_EINVAL; /* MS_MOVE 未建模, 零副作用 */
        if (a3 & 0x20u) {                    /* MS_REMOUNT: 改既有挂载 */
            int bi = -1;
            for (i = 0; i < UK_NMOUNT; i++)
                if (uk_mount_live(k, &k->mounts[i]) &&
                    !strcmp(k->mounts[i].guest, tgt) &&
                    (bi < 0 || k->mounts[i].seq > k->mounts[bi].seq))
                    bi = i; /* phase18: 只改最上层 */
            i = bi;
            if (i >= 0) {
                    /* phase27: remount 继承挂载 COW 副本归
                     * 本 ns, 父 ns 记录 flags 不动 (shadow
                     * 指针不共享, 副本不带 shadow 面)。 */
                    if ((k->mounts[i].mnt_ns ?
                         k->mounts[i].mnt_ns :
                         uk_ns_initial_ino(0)) !=
                        uk_cur_mnt_ns(k)) {
                        int j;
                        for (j = 0; j < UK_NMOUNT; j++)
                            if (!k->mounts[j].used) break;
                        if (j == UK_NMOUNT) return -UK_ENOSPC;
                        k->mounts[j] = k->mounts[i];
                        k->mounts[j].shadow = NULL;
                        k->mounts[j].shadow_len = 0;
                        k->mounts[j].shadow_valid = 0;
                        k->mounts[j].shadow_created = 0;
                        k->mounts[j].shadow_gen = 0;
                        /* lk28: COW 副本继承内容身份, 既有
                         * 内容盖章不失效 */
                        k->mounts[j].mnt_id =
                            uk_mount_content_id(&k->mounts[i]);
                        k->mounts[j].mnt_ns = uk_cur_mnt_ns(k);
                        k->mounts[j].seq = ++k->mount_gen_ctr;
                        i = j;
                    }
                    k->mounts[i].readonly = !!(a3 & 1u);
                    k->mounts[i].nosuid = !!(a3 & 2u); /* MS_NOSUID */
                    k->mounts[i].nodev = !!(a3 & 4u);  /* MS_NODEV */
                    k->mounts[i].noexec = !!(a3 & 8u); /* MS_NOEXEC */
                    /* intercept phase30: remount 此前只有
                     * capability。真内核 security_sb_remount
                     * -> filesystem:remount。统一试走最好
                     * 只放行, 结果不变。 */
                    { static const char *rp[] = { "remount" };
                      uk_secore_obj_hook(k, "", "filesystem", rp, 1,
                                         "mount_remount"); }
                    /* intercept phase64: remount 目标路径
                     * 遍历祖先搜索补计 (同 mount 点)。 */
                    uk_ancestor_search_hook_link(k, tgt, NULL,
                                                 "mount", 0);
                    uk_cap_hook(k, "sys_admin", "mount"); /* phase13 */
                    return 0;
                }
            return -UK_EINVAL;
        }
        if ((a3 & 0x1e0000u) && !(a3 & 0x1000u) && !fst[0]) {
            /* 传播面 make-private/slave/shared/unbindable:
             * guest 模型无传播树, 目标目录存在即成功不建条目 */
            if (!tgt_exists) return -UK_ENOENT;
            if (!tgt_dir) return -UK_ENOTDIR;
            /* intercept phase64: 传播面目标路径遍历
             * 祖先搜索补计。 */
            uk_ancestor_search_hook_link(k, tgt, NULL, "mount", 0);
            uk_cap_hook(k, "sys_admin", "mount"); /* phase13 */
            return 0;
        }
        if (a3 & 0x1000u) {                  /* MS_BIND (fstype 忽略) */
            char sp[UK_PATH_CAP]; struct stat st;
            if (!tgt_exists) return -UK_ENOENT;
            e = uk_resolve_path(k, (uint32_t)-100, src, sp, sizeof(sp));
            if (e) return e;
            snprintf(bind_guest, sizeof(bind_guest), "%s", sp);
            /* intercept phase64: bind 源 guest 形留待
             * 成功点祖先补计。 */
            if (uk_host_resolve(k, sp, bind_host, sizeof(bind_host), 1) != 0 ||
                stat(bind_host, &st) != 0)
                return -UK_ENOENT;
            if (!!S_ISDIR(st.st_mode) != !!tgt_dir) return -UK_ENOTDIR;
            if (S_ISREG(st.st_mode)) {
                if (st.st_size > (off_t)UK_FILE_MAX) return -UK_ENOSPC;
                bind_file = 1; bind_size = (uint32_t)st.st_size;
            }
        } else if (!strcmp(fst, "tmpfs") || !strcmp(fst, "proc") ||
                   !strcmp(fst, "sysfs") || !strcmp(fst, "devpts") ||
                   !strcmp(fst, "devtmpfs")) { /* phase38 */
            if (!tgt_exists) return -UK_ENOENT;
            if (!tgt_dir) return -UK_ENOTDIR;
            is_tmp = 1;
        } else return -UK_ENODEV;            /* 未知 fstype (Linux 口径) */
        for (i = 0; i < UK_NMOUNT; i++) if (!k->mounts[i].used) break;
        if (i == UK_NMOUNT) return -UK_ENOSPC;
        memset(&k->mounts[i], 0, sizeof(uk_mount));
        k->mounts[i].used = 1;
        k->mounts[i].seq = ++k->mount_gen_ctr; /* phase18 */
        k->mounts[i].mnt_ns = uk_cur_mnt_ns(k); /* phase27 */
        k->mounts[i].readonly = !!(a3 & 1u);       /* MS_RDONLY */
        k->mounts[i].nosuid = !!(a3 & 2u);         /* MS_NOSUID */
        k->mounts[i].nodev = !!(a3 & 4u);          /* MS_NODEV */
        k->mounts[i].noexec = !!(a3 & 8u);         /* MS_NOEXEC */
        k->mounts[i].is_tmpfs = is_tmp;
        snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest), "%s", tgt);
        /* linux_kernel phase34: abs 挂载点快照 (NO_XDEV
         * abs 身份面; tgt 为视图形/编码形均折回 abs) */
        uk_abs_from_view(k, tgt, k->mounts[i].guest_abs,
                         sizeof(k->mounts[i].guest_abs));
        snprintf(k->mounts[i].fstype, 32, "%s",
                 is_tmp ? fst : "bind");
        if (!is_tmp)
            snprintf(k->mounts[i].host, sizeof(k->mounts[i].host),
                     "%s", bind_host);
        if (!bind_file) {
            /* phase32: shadow 树隐藏挂载点下预存 memfs 条目;
             * 隐藏名超限整 mount 失败零副作用 (预检)。 */
            int he;
            k->mounts[i].shadow_gen = ++k->mount_gen_ctr;
            he = uk_mount_hide_tree(k, tgt, k->mounts[i].shadow_gen);
            if (he) {
                memset(&k->mounts[i], 0, sizeof(uk_mount));
                return he;
            }
        }
        if (bind_file) {
            /* linux_kernel phase29: 源内容独立条目盖本挂载
             * 身份, 占位条目盖 below 身份 (per-ns 隔离;
             * 旧单条目载入父 ns 同见源内容)。占位仅下层
             * 时无 memfs 条目, 父 ns 回落下层。载入失败
             * 回滚新条目与占位 below, 零副作用。写仍
             * copy-up 不回穿宿主源 (既有模型登记)。 */
            char mp[UK_PATH_CAP]; int32_t fi, ni; FILE *hf;
            uint32_t mid = uk_mount_content_id(&k->mounts[i]);
            uk_memfs_path(k, tgt, mp, sizeof(mp));
            fi = uk_file_find(k, mp);
            ni = uk_file_new(k, mp, fi >= 0 ? k->files[fi].ctx :
                             uk_label_for_path(k->pol, tgt));
            if (ni < 0) {
                memset(&k->mounts[i], 0, sizeof(uk_mount));
                return -UK_ENOSPC;
            }
            k->files[ni].mode = fi >= 0 ? k->files[fi].mode
                                        : 0100644u;
            k->files[ni].mnt_id = mid;
            k->files[ni].mnt_below_id = 0;
            if (fi >= 0) {
                k->mounts[i].shadow_valid = 1;
                k->mounts[i].bind_below_prev =
                    k->files[fi].mnt_below_id;
                k->files[fi].mnt_below_id = mid;
            } else
                k->mounts[i].shadow_created = 1;
            hf = fopen(bind_host, "rb");
            if (!hf || uk_file_ensure(&k->files[ni], bind_size)) {
                if (hf) fclose(hf);
                k->files[ni].used = 0;
                if (fi >= 0)
                    k->files[fi].mnt_below_id =
                        k->mounts[i].bind_below_prev;
                memset(&k->mounts[i], 0, sizeof(uk_mount));
                return -UK_ENOSPC;
            }
            k->files[ni].len = (uint32_t)fread(k->files[ni].data, 1,
                                               bind_size, hf);
            fclose(hf);
        }
        /* intercept phase30: 新挂载此前只有 capability。
         * 真内核 security_sb_mount -> filesystem:mount
         * + 挂载点 dir/file:mounton。校验全过成功面
         * 评估, 统一试走最好只放行, 结果不变。filesystem
         * 类不在现行类表、dir/file 无 mounton 权限面,
         * class/perm-absent FINDING 为预期未冒充直通。 */
        { static const char *mp[] = { "mount" };
          static const char *mo[] = { "mounton" };
          char lab[128];
          uk_secore_obj_hook(k, "", "filesystem", mp, 1, "mount");
          uk_secore_label_for_mpath(k, tgt, lab, sizeof(lab));
          uk_secore_obj_hook(k, lab, tgt_dir ? "dir" : "file",
                             mo, 1, "mount"); }
        /* intercept phase64: mount 目标 (+bind 源) 路径
         * 遍历祖先搜索此前零 dac 决策; 成功点补链接
         * 链+暂存原路径并集 (同 guest 去重同
         * move_mount 口径), 只放行结果不变。 */
        uk_ancestor_search_hook_link(k, tgt, NULL, "mount", 0);
        if (bind_guest[0] && strcmp(bind_guest, tgt))
            uk_ancestor_search_hook_link(k, bind_guest, NULL,
                                         "mount", 0);
        uk_cap_hook(k, "sys_admin", "mount"); /* phase13 */
        return 0;
    }
    case 39: { /* umount2(target, flags) */
        int i, best = -1;
        char joined[1024];
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path));
        if (e) return e;
        /* linux_kernel phase40: umount2 同 mount 口径
         * (须 CAP_SYS_ADMIN effective, 非 root 无位拒)。 */
        if (!uk_has_cap(p, 21)) return -UK_EPERM;
        /* linux_kernel phase9: 挂载表 guest 为挂载时根视图绝对
         * 路径, pivot 后当前视图 path 与表内不一致 (put_old
         * 表内 /new/old, 视图 /old), 此前 umount put_old 恒
         * EINVAL 旧根摘不掉。按 path 或 root_prefix 展开
         * joined 任一命中匹配 (同 phase8 pivot 挂载点口径),
         * 嵌套 EBUSY 按命中表项 guest 前缀判。 */
        if (!strcmp(p->root_prefix, "/"))
            snprintf(joined, sizeof(joined), "%s", path);
        else if (!strcmp(path, "/"))
            snprintf(joined, sizeof(joined), "%s", p->root_prefix);
        else
            snprintf(joined, sizeof(joined), "%s%s",
                     p->root_prefix, path);
        /* phase32: 同点堆叠摘最上层 (shadow_gen 最大);
         * 嵌套挂载存在时 umount 祖先 EBUSY (Linux 口径)。 */
        for (i = 0; i < UK_NMOUNT; i++)
            if (uk_mount_live(k, &k->mounts[i]) &&
                (!strcmp(k->mounts[i].guest, path) ||
                 !strcmp(k->mounts[i].guest, joined)) &&
                (best < 0 ||
                 k->mounts[i].seq > k->mounts[best].seq))
                best = i;
        if (best >= 0) {
            size_t pl = strlen(k->mounts[best].guest);
            for (i = 0; i < UK_NMOUNT; i++)
                if (i != best &&
                    uk_mount_live(k, &k->mounts[i]) &&
                    !strncmp(k->mounts[i].guest,
                             k->mounts[best].guest, pl) &&
                    k->mounts[i].guest[pl] == '/')
                    return -16; /* EBUSY */
            i = best;
            /* phase27: 卸载继承挂载只落本 ns 墓碑, 父 ns
             * 记录与 shadow 内容面不动; 本 ns 自有挂载
             * 走下方真摘除。 */
            if ((k->mounts[i].mnt_ns ? k->mounts[i].mnt_ns
                                     : uk_ns_initial_ino(0)) !=
                uk_cur_mnt_ns(k)) {
                int j;
                for (j = 0; j < UK_NMOUNT; j++)
                    if (!k->mounts[j].used) break;
                if (j == UK_NMOUNT) return -UK_ENOSPC;
                memset(&k->mounts[j], 0, sizeof(uk_mount));
                k->mounts[j].used = 1;
                k->mounts[j].mnt_hidden = 1;
                k->mounts[j].mnt_hide_seq = k->mounts[i].seq;
                k->mounts[j].mnt_ns = uk_cur_mnt_ns(k);
                k->mounts[j].seq = ++k->mount_gen_ctr;
                snprintf(k->mounts[j].guest,
                         sizeof(k->mounts[j].guest), "%s",
                         k->mounts[i].guest);
                /* linux_kernel phase35: 墓碑同步 abs 快照 */
                snprintf(k->mounts[j].guest_abs,
                         sizeof(k->mounts[j].guest_abs), "%s",
                         k->mounts[i].guest_abs);
                { static const char *up[] = { "unmount" };
                  uk_secore_obj_hook(k, "", "filesystem", up, 1,
                                     "umount"); }
                /* intercept phase64: umount2 目标路径
                 * 遍历祖先搜索补计 (墓碑面同真摘除)。 */
                uk_ancestor_search_hook_link(k, path, NULL,
                                             "umount", 0);
                uk_cap_hook(k, "sys_admin", "umount");
                return 0;
            }
            {
                if (k->mounts[i].shadow_valid ||
                    k->mounts[i].shadow_created) {
                    /* linux_kernel phase29: 摘源条目 (盖本
                     * 挂载身份) + 占位 below 恢复原值; 父
                     * ns 占位内容含挂载期写不动。同内容
                     * 身份另一挂载仍在 (remount COW 副本)
                     * 时只摘本记录不删内容。open fd 引用
                     * 源条目改名隐藏保活同 restore_tree。 */
                    char mp[UK_PATH_CAP];
                    uint32_t mid = uk_mount_content_id(
                        &k->mounts[i]), fi2;
                    int shared = 0, j;
                    uk_memfs_path(k, k->mounts[i].guest, mp,
                                  sizeof(mp));
                    for (j = 0; j < UK_NMOUNT; j++)
                        if (j != i && k->mounts[j].used &&
                            !k->mounts[j].mnt_hidden &&
                            uk_mount_content_id(&k->mounts[j])
                                == mid &&
                            !strcmp(k->mounts[j].guest,
                                    k->mounts[i].guest))
                            shared = 1;
                    if (!shared) {
                        for (fi2 = 0; fi2 < k->file_cap; fi2++) {
                            if (!k->files[fi2].used ||
                                strcmp(k->files[fi2].path, mp))
                                continue;
                            if (k->files[fi2].mnt_id == mid &&
                                !k->files[fi2].mnt_below_id) {
                                if (uk_file_fd_refs(k, fi2)) {
                                    char np[UK_PATH_CAP];
                                    snprintf(np, sizeof(np),
                                             "\001ukshadowleak%u%s",
                                             k->mounts[i].seq,
                                             mp);
                                    if (strlen(np) < UK_PATH_CAP)
                                        snprintf(
                                            k->files[fi2].path,
                                            UK_PATH_CAP, "%s", np);
                                    else
                                        k->files[fi2].used = 0;
                                } else
                                    k->files[fi2].used = 0;
                            } else if (k->mounts[i].shadow_valid &&
                                       k->files[fi2].mnt_below_id
                                           == mid)
                                k->files[fi2].mnt_below_id =
                                    k->mounts[i].bind_below_prev;
                        }
                    }
                    free(k->mounts[i].shadow);
                }
                /* phase32: 删挂载期新建 + 恢复 shadow 隐藏树 */
                uk_mount_restore_tree(k, path,
                                      k->mounts[i].shadow_gen,
                                      uk_mount_content_id(
                                          &k->mounts[i]));
                memset(&k->mounts[i], 0, sizeof(uk_mount));
                /* intercept phase30: umount 此前只有
                 * capability。真内核 security_sb_umount
                 * -> filesystem:unmount。只放行结果不变。 */
                { static const char *up[] = { "unmount" };
                  uk_secore_obj_hook(k, "", "filesystem", up, 1,
                                     "umount"); }
                /* intercept phase64: umount2 目标路径
                 * 遍历祖先搜索此前零 dac 决策; 成功点
                 * 补并集, 只放行结果不变。 */
                uk_ancestor_search_hook_link(k, path, NULL,
                                             "umount", 0);
                uk_cap_hook(k, "sys_admin", "umount"); /* phase13 */
                return 0;
            }
        }
        return -UK_EINVAL;
    }
    case 41: { /* pivot_root(new_root, put_old): linux_kernel
         * phase2 真语义。需 CAP_SYS_ADMIN(21), 非 root EPERM;
         * put_old 此前被完全忽略, 现校验: 须在 new_root 之下
         * (否则 EINVAL) 且存在为目录; new_root 为当前根 EBUSY;
         * 文件 ENOTDIR。phase8: new_root 须挂载点 (否则
         * EINVAL), 旧根经 guest-bind 挂载在 put_old 下可见。 */
        char joined[1024], oldp[UK_PATH_CAP];
        size_t nl;
        if (!uk_has_cap(p, 21)) /* guest phase25 CAP_SYS_ADMIN */
            return -UK_EPERM;
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path));
        if (e) return e;
        if (!uk_is_dir_guest(k, path)) {
            char host[1024], mpath[UK_PATH_CAP];
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            if (uk_file_find(k, mpath) >= 0 ||
                uk_host_resolve(k, path, host, sizeof(host), 1) == 0)
                return -UK_ENOTDIR;
            return -UK_ENOENT;
        }
        if (!strcmp(path, "/")) return -16; /* EBUSY: 当前根 */
        { int e_ = uk_f_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, oldp, sizeof(oldp));
        if (e) return e;
        nl = strlen(path);
        if (strncmp(oldp, path, nl) || oldp[nl] != '/')
            return -UK_EINVAL; /* put_old 不在 new_root 下 */
        if (!uk_is_dir_guest(k, oldp)) {
            char host[1024], mpath[UK_PATH_CAP];
            uk_memfs_path(k, oldp, mpath, sizeof(mpath));
            if (uk_file_find(k, mpath) >= 0 ||
                uk_host_resolve(k, oldp, host, sizeof(host), 1) == 0)
                return -UK_ENOTDIR;
            return -UK_ENOENT;
        }
        if (!strcmp(p->root_prefix, "/"))
            snprintf(joined, sizeof(joined), "%s", path);
        else
            snprintf(joined, sizeof(joined), "%s%s", p->root_prefix, path);
        /* linux_kernel phase32: 根外 cwd 相对 pivot 的 path
         * 为编码形, joined 折叠回 abs (同 chroot phase15);
         * 旧面未折叠, 挂载点判定与 root_prefix 均带 ..
         * 分量, 自根外 pivot 恒 EINVAL。 */
        { char norm[1024];
          if (!uk_path_normalize("/", joined, norm, sizeof(norm)))
              snprintf(joined, sizeof(joined), "%s", norm); }
        if (strlen(joined) >= sizeof(p->root_prefix)) return -UK_ENAMETOOLONG;
        /* phase8: new_root 须为挂载点 (真内核语义; 此前任意
         * 目录可 pivot)。挂载表 guest 为挂载时根视图路径,
         * 与当前视图 path 或展开 joined 任一命中即挂载点。
         * 非挂载点 EINVAL 且零副作用。 */
        { int i, is_mnt = 0;
          for (i = 0; i < UK_NMOUNT; i++)
              if (uk_mount_live(k, &k->mounts[i]) &&
                  !k->mounts[i].guest_base[0] &&
                  (!strcmp(k->mounts[i].guest, path) ||
                   !strcmp(k->mounts[i].guest, joined)))
                  is_mnt = 1;
          if (!is_mnt) return -UK_EINVAL;
          /* phase8: 旧根在 put_old 下可见 — 注册 guest-bind
           * 挂载 (guest=put_old 绝对路径, guest_base=旧根),
           * 路径解析映射回旧根树, 可读/写/删。表满则
           * pivot 失败零副作用, 不假成功。 */
          for (i = 0; i < UK_NMOUNT; i++) if (!k->mounts[i].used) break;
          if (i == UK_NMOUNT) return -UK_ENOSPC;
          /* intercept phase64: pivot_root 双路径遍历
           * 祖先搜索此前零 dac 决策; 校验全过、换根前
           * 补 new_root+put_old 链接链/暂存原路径并集
           * (同 guest 去重), 只放行结果不变。 */
          uk_ancestor_search_hook_link(k, path, NULL,
                                       "pivot_root", 0);
          if (strcmp(oldp, path))
              uk_ancestor_search_hook_link(k, oldp, NULL,
                                           "pivot_root", 0);
          memset(&k->mounts[i], 0, sizeof(uk_mount));
          k->mounts[i].used = 1;
          k->mounts[i].seq = ++k->mount_gen_ctr; /* phase18 */
          k->mounts[i].mnt_ns = uk_cur_mnt_ns(k); /* phase27 */
          if (!strcmp(p->root_prefix, "/"))
              snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest),
                       "%s", oldp);
          else
              snprintf(k->mounts[i].guest, sizeof(k->mounts[i].guest),
                       "%s%s", p->root_prefix, oldp);
          /* phase32: oldp 编码形时 guest 折叠回 abs put_old */
          { char norm[UK_PATH_CAP];
            if (!uk_path_normalize("/", k->mounts[i].guest,
                                   norm, sizeof(norm)))
                snprintf(k->mounts[i].guest,
                         sizeof(k->mounts[i].guest), "%s", norm); }
          snprintf(k->mounts[i].guest_base,
                   sizeof(k->mounts[i].guest_base), "%s", p->root_prefix);
          /* phase34: pivot-old guest 本即 abs 形 */
          snprintf(k->mounts[i].guest_abs,
                   sizeof(k->mounts[i].guest_abs), "%s",
                   k->mounts[i].guest);
          snprintf(k->mounts[i].fstype, 32, "pivot-old");
        }
        /* linux_kernel phase9 pivot 时序: 真内核 pivot_root 不
         * 改 cwd, 引导链须 pivot 后显式 chdir("/")。此前强制
         * cwd="/" 掩盖缺 chdir 且相对路径语义错位。现按 cwd
         * dentry 位置翻译: 在 new_root 内剥前缀 (即新根视图),
         * 在旧根内经 put_old 可达 (oldp + 旧 cwd)。
         * phase32: 翻译按 abs cwd 判 (根外编码 cwd 旧面按
         * view 文本拼 put_old 形错位); abs 在旧根外亦不在
         * 新根内时编码回新根视图 (getcwd ENOENT 面)。 */
        { char abs_cwd[UK_PATH_CAP], old_root[UK_PATH_CAP];
          size_t jl = strlen(joined), cl = strlen(path);
          const char *po = oldp + cl;   /* /old 形 */
          uk_abs_from_view(k, k->cwd, abs_cwd, sizeof(abs_cwd));
          snprintf(old_root, sizeof(old_root), "%s",
                   p->root_prefix);
          snprintf(p->root_prefix, sizeof(p->root_prefix), "%s",
                   joined);
          if (!strcmp(abs_cwd, joined))
              snprintf(k->cwd, sizeof(k->cwd), "/");
          else if (!strncmp(abs_cwd, joined, jl) &&
                   abs_cwd[jl] == '/')
              snprintf(k->cwd, sizeof(k->cwd), "%s", abs_cwd + jl);
          else if (!strcmp(old_root, "/") ||
                   !strcmp(abs_cwd, old_root) ||
                   (!strncmp(abs_cwd, old_root, strlen(old_root)) &&
                    abs_cwd[strlen(old_root)] == '/')) {
              char nc[UK_PATH_CAP];
              const char *rest = !strcmp(old_root, "/")
                  ? (strcmp(abs_cwd, "/") ? abs_cwd : "")
                  : abs_cwd + strlen(old_root);
              if (snprintf(nc, sizeof(nc), "%s%s", po, rest)
                      < (int)sizeof(nc))
                  snprintf(k->cwd, sizeof(k->cwd), "%s", nc);
          } else {
              char enc[UK_PATH_CAP];
              if (!uk_encode_view(k, abs_cwd, enc, sizeof(enc)))
                  snprintf(k->cwd, sizeof(k->cwd), "%s", enc);
          } }
        /* intercept phase30: pivot 此前只有 capability。
         * 真内核 security_sb_pivotroot ->
         * filesystem:pivotroot。只放行结果不变。 */
        { static const char *pp[] = { "pivotroot" };
          uk_secore_obj_hook(k, "", "filesystem", pp, 1,
                             "pivot_root"); }
        uk_cap_hook(k, "sys_admin", "pivot_root"); /* phase13 */
        uk_proc_save_fds(k);
        return 0;
    }
    case 78: { /* readlinkat(dirfd, path, buf, bufsiz) */
        char host[1024], tgt[UK_PATH_CAP]; ssize_t tn; uint32_t n;
        { int e_ = uk_f_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        /* fuzz phase1 QEMU 差分: bufsiz<=0 恒 EINVAL 先于坏 dirfd;
         * AT_FDCWD 空路径 ENOENT (坏 dirfd 空路径仍 EBADF)。 */
        if ((int32_t)a3 <= 0) return -UK_EINVAL;
        if (!raw[0] && (int32_t)a0 == -100) return -UK_ENOENT;
        /* intercept phase88: readlinkat 坏 dirfd 空路径宿主
         * EBADF 先行 (与 open/unlink 等 ENOENT 先行分叉),
         * 有效 dirfd 空路径落 resolve 单源 ENOENT。 */
        if (!raw[0] && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
        /* intercept phase92: 尾形须目录, 目录尾形 EINVAL
         * (链接到目录/ 亦然, 宿主实测)。 */
        { int e92 = uk_trail_dir_check92(k, a0, raw, path,
                                         0, NULL, 0);
          if (e92 < 0) return e92;
          if (e92 == 1) return -UK_EINVAL; }
        if (uk_proc_link_target(k, path, tgt, sizeof(tgt)) == 0) {
            /* EXEC-PATH-fix: exe/cwd/root 统一面, <pid> 回该进程
             * 自身 exe (旧面恒回当前进程)。 */
            tn = (ssize_t)strlen(tgt);
        } else if (!uk_synth_covered(k, path) &&
                   (!strcmp(path, "/dev/stdin") ||
                   !strcmp(path, "/dev/stdout") ||
                   !strcmp(path, "/dev/stderr"))) {
            /* guest phase40: readlink 回链接目标本身
             * /proc/self/fd/N (旧面回 fd 对象目标), fd
             * 已关链接仍在照常回。 */
            tn = snprintf(tgt, sizeof(tgt), "/proc/self/fd/%d",
                          !strcmp(path, "/dev/stdin") ? 0 :
                          !strcmp(path, "/dev/stdout") ? 1 : 2);
        } else if (!uk_synth_covered(k, path) &&
                   !strcmp(path, "/dev/fd")) {
            /* guest phase39 */
            tn = snprintf(tgt, sizeof(tgt), "/proc/self/fd");
        } else if (!strcmp(path, "/proc/self") ||
                   !strcmp(path, "/proc/thread-self")) {
            tn = snprintf(tgt, sizeof(tgt), "%u", p->pid);
        } else if (uk_proc_fd_parse(k, path, &(int){0}) ||
                   !strncmp(path, "/proc/self/fd/", 14)) {
            int srcfd; uk_proc *q = uk_proc_fd_parse(k, path, &srcfd);
            uk_fd *tab;
            if (!q) return -UK_ENOENT;
            tab = uk_proc_fd_tab(k, q);
            if (!tab[srcfd].used) return -UK_ENOENT;
            /* rwd phase23: readlink 首触实例化链接面。 */
            uk_fd_link_face_seed(k, &tab[srcfd]);
            if (uk_fd_link_target(k, &tab[srcfd], tgt, sizeof(tgt)))
                return -UK_ENOENT;
            tn = (ssize_t)strlen(tgt);
        } else {
            char mpath[UK_PATH_CAP]; int32_t fi;
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            fi = uk_file_find(k, mpath);
            if (fi >= 0 && (k->files[fi].mode & 0170000u) == 0120000u) {
                tn = k->files[fi].len;
                if (tn >= (ssize_t)sizeof(tgt)) tn = sizeof(tgt) - 1;
                memcpy(tgt, k->files[fi].data, (size_t)tn);
                tgt[tn] = 0;
                { char san[UK_PATH_CAP];
                  uk_sanitize_guest_path(k, tgt, san, sizeof(san));
                  snprintf(tgt, sizeof(tgt), "%s", san);
                  tn = (ssize_t)strlen(tgt); }
            } else if (fi < 0 && uk_persist_whiteouted(k, path)) {
                return -UK_ENOENT;
            } else if (fi >= 0) {
                /* fuzz phase2 QEMU 差分: 存在非链接 readlink
                 * 恒 EINVAL (旧面落 host resolve, 无下层
                 * 文件回 ENOENT, /dev/null 实测分叉)。 */
                return -UK_EINVAL;
            } else if (uk_synth_stat_exists84(k, path, NULL)) {
                return -UK_EINVAL; /* fuzz phase2: 合成非链接同口径 */
            } else {
                if (uk_host_resolve(k, path, host, sizeof(host), 0) != 0)
                    return -UK_ENOENT;
                tn = readlink(host, tgt, sizeof(tgt) - 1);
                if (tn < 0) return -UK_EINVAL;
                tgt[tn] = 0;
                /* EXEC-PATH-fix: rootfs 链接目标若为宿主绝对路径
                 * (抽取器改写), 剥回 guest 视角, 防 sys.executable
                 * 类泄漏。 */
                { char san[UK_PATH_CAP];
                  uk_sanitize_guest_path(k, tgt, san, sizeof(san));
                  snprintf(tgt, sizeof(tgt), "%s", san);
                  tn = (ssize_t)strlen(tgt); }
            }
        }
        n = (uint32_t)tn; if (n > a3) n = a3;
        { int wr = uk_copy_to_user_partial(k, a2, (const uint8_t *)tgt, n) /* CVE phase51 */;
          /* intercept phase44: readlinkat 祖先搜索 x */
          if (!wr) uk_ancestor_search_hook(k, path,
                                           "readlinkat", 0, 0);
          return wr ? -UK_EFAULT : (int32_t)n; }
    }
    case 129: case 130: case 131: { /* kill/tkill/tgkill */
        int32_t target; int sig; int i, found = 0, denied = 0;
        uint32_t target_tid = 0; /* lk52 */
        if (nr == 129) { target = (int32_t)a0; sig = (int)a1; }
        else if (nr == 130) { target = (int32_t)a0; sig = (int)a1; }
        else { target = (int32_t)a1; sig = (int)a2; }
        if (sig < 0 || sig > 64) return -UK_EINVAL;
        if (nr != 129) {                    /* tid 目标 = 所属进程 */
            int gi;
            /* phase10: ns 内 tid 按视图反查 (主线程 ns_pid +
             * 线程 ns_tid), 全局号在 ns 内 ESRCH */
            gi = uk_gthr_find_view(k, p, (uint32_t)target);
            if (gi < 0) return -3; /* ESRCH (BA3) */
            target_tid = k->gthr[gi].tid; /* lk52 定向唤醒 */
            target = (int32_t)k->gthr[gi].pid;
        }
        if (target > 0) {
            /* phase9: kill 目标按调用者视图 (ns 内 ns_pid) */
            uk_proc *q = nr == 129
                ? uk_proc_find_view(k, p, (uint32_t)target)
                : uk_proc_find(k, (uint32_t)target);
            if (!q || q->state == 3) return -3; /* ESRCH */
            { int le = uk_landlock_signal_check(k, q);
              if (le) return le; } /* phase27 scoped SIGNAL */
            uk_secore_proc_hook(k, q, "signal", "kill");
            if (sig) uk_sig_send_tid(k, q, sig, target_tid); /* lk52 */
            return 0;
        }
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *q = &k->procs[i];
            if (!q->used || q->state == 3) continue;
            if (target == 0 && q->pgid != p->pgid) continue;
            if (target < -1 && (int32_t)q->pgid != -target) continue;
            if (uk_landlock_signal_check(k, q)) { denied = 1; continue; }
            found = 1;
            uk_secore_proc_hook(k, q, "signal", "kill");
            if (sig) uk_sig_send(k, q, sig);
        }
        return found ? 0 : (denied ? -UK_EPERM : -3);
    }
    case 134: { /* rt_sigaction(sig, act, oact, sigsetsize) */
        int sig = (int)a0;
        if (sig < 1 || sig > 64 || sig == 9 || sig == 19) return -UK_EINVAL;
        if (a3 != 8) return -UK_EINVAL;
        if (a2) {
            uint8_t v[32]; memset(v, 0, sizeof(v));
            uk_put64(v, 0, p->handler[sig]);
            uk_put64(v, 8, p->sa_flags[sig]);
            uk_put64(v, 16, p->restorer[sig]);
            uk_put64(v, 24, p->sa_mask[sig]);
            if (uk_copy_to_user_partial(k, a2, v, 32) /* CVE phase51 */) return -UK_EFAULT;
        }
        if (a1) {
            uint64_t h, fl, rs, mk;
            if (uk_mem_check(k, a1, 32, 1)) return -UK_EFAULT;
            memcpy(&h, k->mem + a1, 8); memcpy(&fl, k->mem + a1 + 8, 8);
            memcpy(&rs, k->mem + a1 + 16, 8); memcpy(&mk, k->mem + a1 + 24, 8);
            p->handler[sig] = h; p->sa_flags[sig] = fl;
            p->restorer[sig] = rs; p->sa_mask[sig] = mk;
        }
        return 0;
    }
    case 135: { /* rt_sigprocmask: per-thread mask (Linux 语义);
                 * 主线程同步镜像 p->blocked 供旧面 (poll/sigsuspend) */
        uint64_t *mp = uk_cur_sigmask(k, p);
        uint64_t old = *mp, set = 0;
        if (a3 != 8) return -UK_EINVAL;
        if (a2) {
            uint8_t v[8]; uk_put64(v, 0, old);
            if (uk_copy_to_user_partial(k, a2, v, 8) /* CVE phase51 */) return -UK_EFAULT;
        }
        if (a1) {
            if (uk_mem_check(k, a1, 8, 1)) return -UK_EFAULT;
            memcpy(&set, k->mem + a1, 8);
            set &= ~((1ull << 8) | (1ull << 18)); /* KILL/STOP 不可阻塞 */
            if (a0 == 0) *mp |= set;        /* SIG_BLOCK */
            else if (a0 == 1) *mp &= ~set;  /* SIG_UNBLOCK */
            else if (a0 == 2) *mp = set;    /* SIG_SETMASK */
            else return -UK_EINVAL;
            if (uk_tls_tid == p->pid) p->blocked = *mp;
        }
        return 0;
    }
    case 136: { /* rt_sigpending(set, sigsetsize) */
        uint8_t v[8];
        if (a1 != 8) return -UK_EINVAL;
        { uint64_t pend = p->pending; int s2;
          uint64_t *own = uk_own_pending(k, p); /* lk53 */
          /* 定向 pending 只目标线程 sigpending 可见 */
          for (s2 = 1; s2 <= 64; s2++)
              if (p->pending_target[s2] &&
                  p->pending_target[s2] != uk_tls_tid)
                  pend &= ~(1ull << (s2 - 1));
          if (own) pend |= *own;
          uk_put64(v, 0, pend & *uk_cur_sigmask(k, p)); }
        return uk_copy_to_user_partial(k, a0, v, 8) ? -UK_EFAULT : 0; /* CVE phase50 */
    }
    case 139: { /* rt_sigreturn: 解析 SP 处 guest 帧恢复全寄存器面
                 * (x/sp/pc/NZCV/FPCR/FPSR/V/Z/P/FFR + mask);
                 * 坏帧/无帧置 sig_fault, wrapper 以 SIGSEGV 终止,
                 * 不返回错误码 (真内核 badframe)。 */
        uk_sigframe *fr;
        uint64_t mask, alt[3];
        if (p->frame_depth <= 0) { k->sig_fault = 1; return -UK_EFAULT; }
        fr = &p->frames[p->frame_depth - 1];
        if (uk_sigframe_parse(k, fr, &k->sig_redir_snap, &mask, alt)) {
            k->sig_fault = 1;
            return -UK_EFAULT;
        }
        p->frame_depth--;
        free(fr->snap); fr->snap = NULL; fr->used = 0;
        /* CVE phase44: uc_stack 恢复 altstack + 区登记
         * 同 sigaltstack 面 (execstack 评估口径)。 */
        uk_altstack_region_mark(k, alt[0], alt[2],
                                !(alt[1] & 2u)); /* phase18 */
        if (alt[1] & 2u) { p->alt_sp = 0; p->alt_size = 0; }
        else { p->alt_sp = alt[0]; p->alt_size = alt[2]; } /* CVE phase48 全宽 */
        /* CVE phase45: 只存 DISABLE/AUTODISARM, ONSTACK
         * 为查询/帧面瞬时位不落存。 */
        p->alt_flags = (int)(alt[1] & (2u | 0x80000000u));
        *uk_cur_sigmask(k, p) = mask;
        if (uk_tls_tid == p->pid) p->blocked = mask;
        k->sig_redir = 1;
        return (int32_t)k->sig_redir_snap.x[0];
    }
    case 132: { /* sigaltstack(ss, oss) */
        /* CVE phase46: SS_ONSTACK 瞬时位按当前 SP 是否在
         * altstack 内判定 (宿主实测 SA_ONSTACK handler
         * 查询 flags=1, 主线/恢复后 0, 嵌套 1, uc_stack
         * flags 仍 0); onstack 时 set/disable/同栈重设
         * 一律 EPERM 且 oss 不写 (哨兵保留实测),
         * AUTODISARM handler altstack 已禁用可 set-new,
         * sigreturn 恢复原栈覆写。旧面查询只回存位
         * (handler 内 0), onstack set 放行。 */
        /* CVE phase48: 减法形 (alt_sp, alt_sp+size] 防溢出;
         * 宿主 sz=-1 查询 ONSTACK=1、disable EPERM 实测。 */
        int onstack = p->alt_sp && uk_tls_svc_sp > p->alt_sp &&
                      uk_tls_svc_sp - p->alt_sp <= p->alt_size;
        if (a0 && onstack) {
            if (uk_mem_check(k, a0, 24, 1)) return -UK_EFAULT;
            return -1; /* EPERM */
        }
        /* CVE phase47: 顺序按宿主实测 -- 先校验 a0
         * (坏指针 EFAULT/坏 flags EINVAL/尺寸<2048
         * ENOMEM, onstack 时坏指针后 EPERM 先于
         * flags/尺寸校验), 校验失败 oss 不写不应用;
         * 应用后再写旧值到 oss, oss 坏指针回 EFAULT
         * 但新栈已应用。旧面先写 oss 再校验, 坏
         * flags 时 oss 已被覆写、valid+bad-oss 不
         * 应用、小尺寸回 EINVAL。边界 SP 宿主实测
         * (alt_sp, alt_sp+size] 与 phase46 同口径:
         * sp=alt_sp 查询 0, sp=top 查询 1, top+8 为 0。 */
        uint8_t ov[24]; memset(ov, 0, sizeof(ov));
        uk_put64(ov, 0, p->alt_sp);
        /* CVE phase45: 查询回 AUTODISARM 存位 (宿主
         * 实测恢复后 query=0x80000000, DISABLE 组合
         * 0x80000002)。 */
        uk_put32(ov, 8, (p->alt_sp ? (onstack ? 1u : 0u) : 2u) |
                 ((uint32_t)p->alt_flags & 0x80000000u));
        uk_put64(ov, 16, p->alt_size);
        if (a0) {
            uint64_t sp, sz; uint32_t fl;
            if (uk_mem_check(k, a0, 24, 1)) return -UK_EFAULT;
            memcpy(&sp, k->mem + a0, 8); memcpy(&fl, k->mem + a0 + 8, 4);
            memcpy(&sz, k->mem + a0 + 16, 8);
            /* CVE phase45: SS_AUTODISARM 接受 (宿主实测
             * 单独/与 DISABLE 组合均可, ONSTACK 单独接受
             * 忽略, ONSTACK|DISABLE EINVAL, 未知位
             * EINVAL); 旧面 AUTODISARM 一律 EINVAL。 */
            if ((fl & ~(3u | 0x80000000u)) || (fl & 3u) == 3u)
                return -UK_EINVAL;
            if (!(fl & 2) && sz < 2048) return -UK_ENOMEM; /* CVE phase47: 宿主实测 <2048 回 ENOMEM(12); 帧 4688, 过小 altstack 写帧按栈耗尽处理 */
            /* SELinux 可执行机制 phase6: sigaltstack 区登记。
             * 先清旧 alt-only 栈标记 (原有 MAP_STACK/clone/主栈
             * 标记不带 altstack 位, 不误清), 再把新备用栈范围
             * 重叠的匿名区标 stack, 后续 mprotect 升执行评估
             * process:execstack 而非 execmem (phase5 登记边界);
             * SS_DISABLE 只清不标。只放行, 不削弱读写删。 */
            uk_altstack_region_mark(k, sp, sz, !(fl & 2)); /* phase18 */
            if (fl & 2) { p->alt_sp = 0; p->alt_size = 0; }
            else { p->alt_sp = sp; p->alt_size = sz; } /* CVE phase48 全宽 */
            p->alt_flags = (int)(fl & (2u | 0x80000000u));
        }
        /* CVE phase49: oss 写回 copy_to_user 部分写语义
         * (宿主实测 oss 跨页入 PROT_NONE: 可写前缀先
         * 落地再 EFAULT, 新栈已应用; 旧面 vm_write
         * 全有全无, 前缀保持旧内容)。逐字节校验写,
         * 首坏字节停。 */
        if (a1) {
            uint32_t wi;
            for (wi = 0; wi < 24; wi++) {
                if (uk_mem_check(k, a1 + wi, 1, 2))
                    return -UK_EFAULT;
                k->mem[a1 + wi] = ov[wi];
            }
        }
        return 0;
    }
    case 133: { /* rt_sigsuspend(mask, sigsetsize): 阻塞至信号 */
        uint64_t mask;
        if (a1 != 8 || uk_mem_check(k, a0, 8, 1)) return -UK_EFAULT;
        memcpy(&mask, k->mem + a0, 8);
        /* lk46: suspend mask 只落本线程 (旧面写进程面,
         * sibling sigsuspend 清主线程阻塞致 ppoll 误
         * EINTR); 原 mask per-thread 保存供唤醒恢复,
         * 主线程同步镜像 p->blocked 供旧面。 */
        { uint64_t *mp = uk_cur_sigmask(k, p); int gi;
          for (gi = 0; gi < UK_NGTHR; gi++)
              if (k->gthr[gi].used && k->gthr[gi].tid == uk_tls_tid &&
                  k->gthr[gi].pid == p->pid) {
                  if (!k->gthr[gi].sigsuspend_active) {
                      k->gthr[gi].sigsuspend_saved = *mp;
                      k->gthr[gi].sigsuspend_active = 1;
                  }
                  break; }
          *mp = mask & ~((1ull << 8) | (1ull << 18));
          if (uk_tls_tid == p->pid) p->blocked = *mp; }
        k->block_req.kind = 7; k->block_req.obj = -1;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    }
    case 154: { /* setpgid(pid, pgid): phase9 参数/存值视图 */
        /* DIRECT-EXEC-INIT55: 宿主钉版序 -- 负 pid/pgid 先
         * EINVAL (先于不存在 pid); 不存在/非子 ESRCH;
         * 会话首领 (含自身/zombie) EPERM; 已 exec 子
         * EACCES; pgid 不存在或跨会话 EPERM (旧面
         * EINVAL); 普通 zombie 可改 pgid 且生效 (旧面
         * ESRCH)。SELinux 钩子只放行, 校验后登记。 */
        uk_proc *q;
        uint32_t pg;
        if ((int32_t)a0 < 0 || (int32_t)a1 < 0) return -UK_EINVAL;
        q = a0 ? uk_proc_find_view(k, p, a0) : p;
        pg = a1 ? a1 : (q ? uk_view_pid(q) : 0);
        if (!q) return -3;
        if (q != p && q->ppid != p->pid) return -3;
        uk_secore_proc_hook(k, q, "setpgid", "setpgid");
        if (q->sid == uk_view_pid(q)) return -UK_EPERM;
        if (q != p && q->execed) return -UK_EACCES;
        /* DIRECT-EXEC-INIT56: 目标组须真存在于同会话 --
         * pgid 恰为某存在的 pid 但无同名组, 或组在他
         * 会话, 宿主均 EPERM (旧面 find_view 命中即
         * 放行误放)。自建组 (pg==自身 pid) 除外。 */
        if (pg != uk_view_pid(q)) {
            int i, found = 0;
            for (i = 0; i < UK_NPROC; i++)
                if (k->procs[i].used && k->procs[i].pgid == pg &&
                    k->procs[i].sid == q->sid) found = 1;
            if (!found) return -UK_EPERM;
        }
        q->pgid = pg;
        return 0;
    }
    case 155: { /* getpgid(pid): phase9 查找按视图, 存值即视图 */
        uk_proc *q = a0 ? uk_proc_find_view(k, p, a0) : p;
        if (q) uk_secore_proc_hook(k, q, "getpgid", "getpgid");
        return q ? (int32_t)q->pgid : -3;
    }
    case 156: { /* getsid(pid) */
        uk_proc *q = a0 ? uk_proc_find_view(k, p, a0) : p;
        return q ? (int32_t)q->sid : -3;
    }
    case 157: { /* setsid */
        /* AZ2: guest 初进程已是会话首领 (sid=pgid=pid), 首次
         * setsid 幂等成功并以 ctty=-2 标记, 重复调用 -EPERM。
         * DIRECT-EXEC-INIT56: 进程组首领 (pgid==pid) setsid
         * 宿主 EPERM, 含非会话首领组首领 (旧面误成功);
         * 仅初进程幂等面 (sid==pid 且 ctty 未标记) 放行。
         * rootfs-boot phase8: pidns 内 sid/pgid/回值 ns 视图。 */
        uint32_t me = p->ns_pid ? p->ns_pid : p->pid;
        /* DIRECT-EXEC-INIT57: 幂等一次性标记独立字段 --
         * 旧面以 ctty=-2 标记, 夺 ctty/放弃后覆盖标记,
         * 首领可重复 setsid (宿主恒 EPERM)。 */
        if (p->pgid == me && !(p->sid == me && !p->setsid_done))
            return -UK_EPERM;
        p->sid = me; p->pgid = me; p->ctty = -2;
        p->setsid_done = 1;
        return (int32_t)me;
    }
    case 260: { /* wait4(pid, status, options, rusage) */
        int i, have_child = 0;
        if (a2 & ~0xbu) return -UK_EINVAL;
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i];
            int st = -1;
            if (!c->used || c->ppid != p->pid) continue;
            /* phase9: wait4 参数/回值按等待者视图 */
            if ((int32_t)a0 > 0 &&
                (int32_t)(p->ns_pid ? uk_view_pid(c) : c->pid)
                    != (int32_t)a0) continue;
            if ((int32_t)a0 < -1 && (int32_t)c->pgid != -(int32_t)a0) continue;
            if ((int32_t)a0 == 0 && c->pgid != p->pgid) continue;
            have_child = 1;
            if (c->state == 3) st = c->exit_status;
            else if (c->state == 2 && (a2 & 2) && !c->stop_reported) {
                st = 0x7f | (c->stop_sig << 8); c->stop_reported = 1;
            } else if (c->state == 1 && (a2 & 8) && !c->cont_reported) {
                st = 0xffff; c->cont_reported = 1;
            }
            if (st >= 0) {
                int32_t wpid = (int32_t)(p->ns_pid
                                         ? uk_view_pid(c) : c->pid);
                /* CVE phase52: 宿主实测先回收再写回: status
                 * put_user 整写失败前缀不动、rusage 不写、
                 * 子进程已回收; rusage 跨页部分写 EFAULT,
                 * status 已落地。旧面 rusage 恒不填、status
                 * 故障僵尸未回收。rusage 值零登记同
                 * getrusage(RUSAGE_CHILDREN) 口径。 */
                if (c->state == 3) c->used = 0;
                if (a1) {
                    uint8_t v[4]; uk_put32(v, 0, (uint32_t)st);
                    if (vm_write(k, a1, v, 4)) return -UK_EFAULT;
                }
                if (a3) {
                    uint8_t ru[144]; memset(ru, 0, sizeof(ru));
                    if (uk_copy_to_user_partial(k, a3,
                                                ru, sizeof(ru)))
                        return -UK_EFAULT;
                }
                return wpid;
            }
        }
        if (!have_child) return -UK_ECHILD;
        if (a2 & 1) return 0;               /* WNOHANG */
        k->block_req.kind = 4; k->block_req.obj = -1;
        k->block_req.wait_pid = (int32_t)a0;
        k->block_req.options = a2;
        k->block_req.status_addr = a1;
        /* CVE phase55: buf=rusage, poll_addr 0=wait4 */
        k->block_req.buf = a3; k->block_req.len = 0;
        k->block_req.poll_addr = 0; k->block_req.poll_nfds = 0;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    }
    case 221: case 281: { /* execve / execveat */
        uint32_t path_addr = nr == 221 ? a0 : a1;
        uint32_t argv_addr = nr == 221 ? a1 : a2;
        uint32_t envp_addr = nr == 221 ? a2 : a3;
        { int e_ = uk_f_str(k, path_addr, raw, sizeof(raw)); if (e_) return e_; }
        /* 宿主 --rootfs 绝对路径回映射到 guest 路径: 若程序仍持宿主后端
         * 路径 (如脚本/容器外注入的 sys.executable), 去掉 rootfs 前缀后
         * 按 guest 路径解析, 避免 ENOENT。仅精确前缀匹配时生效。 */
        if (k->rootfs_host[0]) {
            size_t rflen = strlen(k->rootfs_host);
            if (!strncmp(raw, k->rootfs_host, rflen) && raw[rflen] == '/')
                memmove(raw, raw + rflen, strlen(raw + rflen) + 1);
        }
        /* guest phase12: execveat flags/空路径/fd 目标 (Linux)。
         * 旧面 flags 全忽略、空路径经 dirfd 目录解析落 cwd,
         * fd 本身执行面不存在。flags 仅 AT_SYMLINK_NOFOLLOW
         * (0x100)|AT_EMPTY_PATH(0x1000), 余 EINVAL; 空路径
         * 无 EMPTY ENOENT; EMPTY 以 fd 本身为目标 (坏 fd
         * EBADF, AT_FDCWD/无路径 fd ENOENT, 目录 EACCES),
         * 目标 x 位 DAC 由 uk_execve_argv 同 execve 判。
         * guest phase30: AT_EXECVE_CHECK(0x10000) 只判
         * 可执行性不执行 (securebits EXEC_RESTRICT_FILE
         * 的内核面, 宿主实测 argv 可 NULL)。 */
        if (nr == 281 && (k->reg[4] & ~0x11100u)) return -UK_EINVAL;
        if (nr == 281 && !raw[0]) {
            const char *fp;
            if (!(k->reg[4] & 0x1000u)) return -UK_ENOENT;
            if ((int32_t)a0 == -100) return -UK_ENOENT;
            if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
            if (k->fds[a0].kind == UK_FD_DIR) return -UK_EACCES;
            if (k->fds[a0].kind == UK_FD_FILE &&
                k->fds[a0].file < k->file_cap &&
                (k->files[k->fds[a0].file].mode & 0170000u) ==
                    0040000u)
                return -UK_EACCES;
            fp = uk_fd_guest_path(k, &k->fds[a0]);
            if (!fp || !fp[0]) return -UK_ENOENT;
            snprintf(path, sizeof(path), "%s", fp);
            k->exec_fd_target = 1;
        } else {
            e = uk_resolve_path(k, nr == 221 ? (uint32_t)-100 : a0,
                                raw, path, sizeof(path));
            if (e) return e;
            /* AT_SYMLINK_NOFOLLOW: 最终分量链接 ELOOP
             * (memfs/persist 上层条目; 宿主下层链接登记)。 */
            if (nr == 281 && (k->reg[4] & 0x100u)) {
                char mpath[UK_PATH_CAP]; int32_t fi;
                uk_memfs_path(k, path, mpath, sizeof(mpath));
                fi = uk_file_find(k, mpath);
                if (fi >= 0 &&
                    (k->files[fi].mode & 0170000u) == 0120000u)
                    return -UK_ELOOP;
            }
        }
        { int le = uk_landlock_path_check(k, path, 1ull << 0);
          if (le) { k->exec_fd_target = 0; return le; } } /* phase22 */
        { static const char *xp[] = { "execute" };
          int he = uk_hook_named_path(k, uk_label_for_path(k->pol, path),
                                 path, "file", xp, 1, "execve");
          if (he) { k->exec_fd_target = 0; return he; } }
        if (nr == 281 && (k->reg[4] & 0x10000u)) {
            /* guest phase30 AT_EXECVE_CHECK: landlock/SELinux
             * 只放行钩子已评估 (同 exec 面), 此处只判类型+
             * x 位 DAC+noexec 挂载, 回 0 不执行不切域。
             * 宿主口径: 普通文件有 x 回 0, 无 x/目录/fifo/
             * 设备/管道 EACCES, 不存在 ENOENT。 */
            char resolved[UK_PATH_CAP], mpath[UK_PATH_CAP];
            int32_t fi = -1, cr = -UK_ENOENT;
            if (k->exec_fd_target && a0 < UK_NFD &&
                k->fds[a0].kind != UK_FD_FILE &&
                k->fds[a0].kind != UK_FD_HOSTFILE)
                cr = -UK_EACCES; /* 管道/socket/pty 等 */
            else if (k->exec_fd_target && a0 < UK_NFD &&
                     k->fds[a0].kind == UK_FD_FILE &&
                     k->fds[a0].file < k->file_cap)
                fi = (int32_t)k->fds[a0].file;
            else {
                snprintf(resolved, sizeof(resolved), "%s", path);
                if (!k->exec_fd_target) {
                    int32_t de = uk_path_search_check(k, resolved);
                    if (de) { k->exec_fd_target = 0; return de; }
                }
                { int ee = uk_expand_links(k, resolved,
                                           sizeof(resolved),
                                           1, 0, "/", NULL);
                  if (ee) { k->exec_fd_target = 0; return ee; } }
                if (!k->exec_fd_target) {
                    int32_t de = uk_path_search_check(k, resolved);
                    if (de) { k->exec_fd_target = 0; return de; }
                }
                if (uk_mount_noexec_check(k, resolved))
                    cr = -UK_EACCES;
                else {
                    uk_memfs_path(k, resolved, mpath,
                                  sizeof(mpath));
                    fi = uk_file_find(k, mpath);
                    /* guest phase65: 未入组下层硬链名 x 位判
                     * 认已上层组员 mode (同 inode, 组员 chmod
                     * 去/加 x 本名同源; 旧面落下层 stat 陈旧
                     * x 位)。check 只判不执行, 不 copy-up。 */
                    if (fi < 0) {
                        int32_t sib65 =
                            uk_overlay_lower_sibling(k, resolved);
                        if (sib65 >= 0) fi = sib65;
                    }
                    if (fi < 0 && !uk_persist_whiteouted(k, resolved)) {
                        char host[1024]; struct stat hst;
                        if (uk_host_resolve(k, resolved, host,
                                            sizeof(host), 1) == 0 &&
                            stat(host, &hst) == 0)
                            /* DIRECT-EXEC-INIT12: 下层类
                             * 选择同 exec 本体。 */
                            cr = uk_lower_exec_x_path(k, &hst, host);
                        else if (uk_is_dir_guest(k, resolved))
                            cr = -UK_EACCES;
                    }
                }
            }
            if (fi >= 0) {
                uint32_t mt = k->files[fi].mode & 0170000u;
                if (mt == 0040000u || mt == 0120000u ||
                    (mt && mt != 0100000u))
                    cr = -UK_EACCES; /* 目录/链接/特殊文件 */
                else
                    cr = uk_dac_check(k, fi, 1u, 0)
                         ? -UK_EACCES : 0;
            }
            /* intercept phase56: AT_EXECVE_CHECK 成功面此前
             * 祖先搜索零决策 (私有中间链接展开后消失)。
             * 成功点补链接链+展开目标+暂存原路径并集
             * dac_read_search; 本体 class 位不授 x 靠 cap
             * 通补 dac_override。fd 目标无路径遍历不计。
             * 只放行, 结果不变, 写/读/删不经本面保留。 */
            if (!cr && !k->exec_fd_target) {
                uk_ancestor_search_hook_link(k, path, resolved,
                                             "execveat", 0);
                if (fi >= 0 &&
                    !(uk_mode_class_bits(k, fi) & 1u))
                    uk_cap_hook(k, "dac_override", "execveat");
            }
            k->exec_fd_target = 0;
            return cr;
        }
        { /* phase21: exec 真切换 guest 域, 嵌套运行返回回落登记。
           * SELinux 本体 phase3: attr/exec 优先于路径 transition
           * 真消费 (切域+清槽+prev), exec 失败全回滚保留槽位。 */
          uk_secore_exec_state es;
          int applied = uk_secore_exec_apply(k, &es, path);
          uint32_t gsaved = applied ? k->guest_curctx
                                    : uk_guest_exec_transition(k, path);
          /* SELinux 可执行机制 phase2: 无域转换 (含 nnp 抑制/
           * 同域/无目标) 评估 file:execute_no_trans; 身份/
           * 请求/证明 verbose 记录 (proof=FNV 摘要, 非密码学
           * 证明不冒充)。只放行, exec 结果不变。 */
          if (applied == 2 ||
              (applied == 1 && !strcmp(es.prev, es.slot)) ||
              (!applied && k->guest_curctx == gsaved))
              uk_secore_exec_no_trans_hook(k, path);
          if (k->verbose) {
              uk_proc *qp = uk_cur_proc(k);
              uint64_t h = 1469598103934665603ull; const char *c;
              for (c = path; *c; c++) { h ^= (uint8_t)*c;
                  h *= 1099511628211ull; }
              fprintf(stderr, "selinux_exec request path=%s uid=%u "
                      "euid=%u nnp=%d transition=%d granted=1 "
                      "proof_fnv=%016llx\n", path,
                      qp ? qp->uid : 0, qp ? qp->euid : 0,
                      qp ? uk_nnp_get(k, qp, uk_tls_tid) : 0,
                      applied == 1, (unsigned long long)h);
          }
          int32_t er = uk_execve_sys(k, path, argv_addr, envp_addr);
          k->exec_fd_target = 0;
          if (applied) {
              if (er < 0) uk_secore_exec_rollback(k, &es);
          } else uk_guest_exec_restore(k, gsaved);
          return er; }
    }
    case 146: case 144: { /* setuid/setgid (guest phase1 Linux 语义) */
        /* guest phase24: CAP_SETUID(7)/CAP_SETGID(6) effective
         * 才任意改三元组全置; 无位 (含 euid0 清 effective) 按
         * 非特权: 只能把 effective 置为 real/eff/saved 之一。
         * SELinux 只放行不参与拒绝。 */
        if (nr == 146) {
            uint32_t orr = p->uid, oe = p->euid, os = p->suid;
            uint32_t ofs27 = uk_p_fsuid(p); /* CVE phase27 */
            /* intercept phase20: 凭据写面 capability 决策,
             * 校验全过、生效前评估; allow 直通, would-deny
             * FINDING granted=1, 只放行结果不变。 */
            if (!uk_has_cap(p, 7) && a0 != p->uid && a0 != p->euid &&
                a0 != p->suid) return -UK_EPERM;
            uk_cap_hook(k, "setuid", "setuid");
            if (uk_has_cap(p, 7)) { p->uid = p->euid = p->suid = a0; }
            else if (a0 == p->uid || a0 == p->euid || a0 == p->suid)
                p->euid = a0;
            else return -UK_EPERM;
            uk_cap_uid_transition(p, orr, oe, os); /* phase5 */
            { k->uid = p->euid;
              p->fsuid = p->euid; p->fsuid_set = 1; /* phase3 同步 */
              uk_dumpable_cred_change(p, oe, p->egid, ofs27,
                                      uk_p_fsgid(p)); }
        } else {
            uint32_t oge = p->egid, ofg = uk_p_fsgid(p);
            if (!uk_has_cap(p, 6) && a0 != p->gid && a0 != p->egid &&
                a0 != p->sgid) return -UK_EPERM;
            uk_cap_hook(k, "setgid", "setgid"); /* intercept phase20 */
            if (uk_has_cap(p, 6)) { p->gid = p->egid = p->sgid = a0; }
            else if (a0 == p->gid || a0 == p->egid || a0 == p->sgid)
                p->egid = a0;
            else return -UK_EPERM;
            k->gid = p->egid;
            p->fsgid = p->egid; p->fsgid_set = 1;
            uk_dumpable_cred_change(p, p->euid, oge,
                                    uk_p_fsuid(p), ofg);
        }
        return 0;
    }
    case 145: case 143: { /* setreuid/setregid (guest phase1) */
        /* -1 不变; 非 root: real 只能置为旧 real/eff, eff 只能置
         * 为旧 real/eff/saved; real 被置或 eff 置为非旧 real 时
         * saved := 新 eff (Linux 规则)。旧实现无检查直写。 */
        int32_t r = (int32_t)a0, e = (int32_t)a1;
        if (nr == 145) {
            uint32_t orr = p->uid, oe = p->euid, os = p->suid;
            uint32_t ofs27 = uk_p_fsuid(p); /* CVE phase27 */
            if (!uk_has_cap(p, 7)) { /* guest phase24 */
                if (r >= 0 && (uint32_t)r != p->uid &&
                    (uint32_t)r != p->euid) return -UK_EPERM;
                if (e >= 0 && (uint32_t)e != p->uid &&
                    (uint32_t)e != p->euid &&
                    (uint32_t)e != p->suid) return -UK_EPERM;
            }
            uk_cap_hook(k, "setuid", "setreuid"); /* intercept phase20 */
            if (r >= 0) p->uid = (uint32_t)r;
            if (e >= 0) {
                if (r >= 0 || (uint32_t)e != p->uid) p->suid = (uint32_t)e;
                p->euid = (uint32_t)e; k->uid = p->euid;
                p->fsuid = p->euid; p->fsuid_set = 1; /* phase3 */
            } else if (r >= 0) p->suid = p->euid;
            uk_cap_uid_transition(p, orr, oe, os); /* phase5 */
            uk_dumpable_cred_change(p, oe, p->egid, ofs27,
                                    uk_p_fsgid(p));
        } else {
            uint32_t oge = p->egid, ofg = uk_p_fsgid(p);
            if (!uk_has_cap(p, 6)) { /* guest phase24 */
                if (r >= 0 && (uint32_t)r != p->gid &&
                    (uint32_t)r != p->egid) return -UK_EPERM;
                if (e >= 0 && (uint32_t)e != p->gid &&
                    (uint32_t)e != p->egid &&
                    (uint32_t)e != p->sgid) return -UK_EPERM;
            }
            uk_cap_hook(k, "setgid", "setregid"); /* intercept phase20 */
            if (r >= 0) p->gid = (uint32_t)r;
            if (e >= 0) {
                if (r >= 0 || (uint32_t)e != p->gid) p->sgid = (uint32_t)e;
                p->egid = (uint32_t)e; k->gid = p->egid;
                p->fsgid = p->egid; p->fsgid_set = 1; /* phase3 */
            } else if (r >= 0) p->sgid = p->egid;
            uk_dumpable_cred_change(p, p->euid, oge,
                                    uk_p_fsuid(p), ofg);
        }
        return 0;
    }
    case 147: case 149: { /* setresuid/setresgid (guest phase1) */
        /* -1 不变; 非 root: 每个新值须为旧 real/eff/saved 之一,
         * 否则 EPERM 且三元组全不动 (先全校验后写)。 */
        int32_t r = (int32_t)a0, e = (int32_t)a1, sv = (int32_t)a2;
        if (nr == 147) {
            uint32_t orr = p->uid, oe = p->euid, os = p->suid;
            uint32_t ofs27 = uk_p_fsuid(p); /* CVE phase27 */
            if (!uk_has_cap(p, 7)) { /* guest phase24 */
                int32_t v[3] = { r, e, sv }; int i;
                for (i = 0; i < 3; i++)
                    if (v[i] >= 0 && (uint32_t)v[i] != p->uid &&
                        (uint32_t)v[i] != p->euid &&
                        (uint32_t)v[i] != p->suid) return -UK_EPERM;
            }
            uk_cap_hook(k, "setuid", "setresuid"); /* intercept phase20 */
            if (r >= 0) p->uid = (uint32_t)r;
            if (e >= 0) { p->euid = (uint32_t)e; k->uid = p->euid;
                          p->fsuid = p->euid; p->fsuid_set = 1; }
            if (sv >= 0) p->suid = (uint32_t)sv;
            uk_cap_uid_transition(p, orr, oe, os); /* phase5 */
            uk_dumpable_cred_change(p, oe, p->egid, ofs27,
                                    uk_p_fsgid(p));
        } else {
            uint32_t oge = p->egid, ofg = uk_p_fsgid(p);
            if (!uk_has_cap(p, 6)) { /* guest phase24 */
                int32_t v[3] = { r, e, sv }; int i;
                for (i = 0; i < 3; i++)
                    if (v[i] >= 0 && (uint32_t)v[i] != p->gid &&
                        (uint32_t)v[i] != p->egid &&
                        (uint32_t)v[i] != p->sgid) return -UK_EPERM;
            }
            uk_cap_hook(k, "setgid", "setresgid"); /* intercept phase20 */
            if (r >= 0) p->gid = (uint32_t)r;
            if (e >= 0) { p->egid = (uint32_t)e; k->gid = p->egid;
                          p->fsgid = p->egid; p->fsgid_set = 1; }
            if (sv >= 0) p->sgid = (uint32_t)sv;
            uk_dumpable_cred_change(p, p->euid, oge,
                                    uk_p_fsuid(p), ofg);
        }
        return 0;
    }
    case 148: case 150: { /* getresuid/getresgid: 真三元组 */
        uint8_t v[4];
        uk_put32(v, 0, nr == 148 ? p->uid : p->gid);
        if (vm_write(k, a0, v, 4)) return -UK_EFAULT;
        uk_put32(v, 0, nr == 148 ? p->euid : p->egid);
        if (vm_write(k, a1, v, 4)) return -UK_EFAULT;
        uk_put32(v, 0, nr == 148 ? p->suid : p->sgid);
        if (vm_write(k, a2, v, 4)) return -UK_EFAULT;
        return 0;
    }
    case 158: { /* getgroups(size, list): 真补充组表 */
        uint32_t i;
        if (!a0) return (int32_t)p->ngroups;
        if (a0 < p->ngroups) return -UK_EINVAL;
        for (i = 0; i < p->ngroups; i++) {
            uint8_t v[4]; uk_put32(v, 0, p->groups[i]);
            if (vm_write(k, a1 + i * 4, v, 4)) return -UK_EFAULT;
        }
        return (int32_t)p->ngroups;
    }
    case 159: { /* setgroups(size, list): 真存表, 上限 32 登记 */
        uint32_t i;
        if (!uk_has_cap(p, 6)) return -UK_EPERM; /* phase24 CAP_SETGID */
        if (a0 > 32) return -UK_EINVAL;
        if (a0 && uk_mem_check(k, a1, a0 * 4, 1)) return -UK_EFAULT;
        uk_cap_hook(k, "setgid", "setgroups"); /* intercept phase20 */
        for (i = 0; i < a0; i++)
            memcpy(&p->groups[i], k->mem + a1 + i * 4, 4);
        p->ngroups = a0;
        return 0;
    }
    case 43: case 44: { /* statfs/fstatfs: 120B; 持久上层报 guest
                         * 配额视图 (batch-046), 非宿主分区真实值 */
        uint8_t v[120]; int followed58 = 0;
        char sfpath137[UK_PATH_CAP] = ""; /* distro137 f_type 面 */
        if (nr == 44 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF; /* AY2: fstatfs 坏 fd 不假成功 */
        /* intercept phase58: statfs 路径面此前不解析路径,
         * 不存在/悬空路径假成功且私有祖先零 capability
         * 决策。现按 newfstatat 口径判存在: memfs 条目
         * 非链接直达, 最终链接跟随 (悬空 ENOENT/环
         * ELOOP), whiteout 遮蔽, 合成/下层经 uk_f_stat
         * 探针; 成功点补祖先并集 dac_read_search (见
         * 下), 失败不决策。fstatfs 无路径遍历不记。 */
        if (nr == 43) {
            char mpath[UK_PATH_CAP]; int32_t fi;
            { int e_ = uk_f_str(k, a0, raw, sizeof(raw));
              if (e_) return e_; }
            if (!raw[0]) return -UK_ENOENT;
            e = uk_resolve_path(k, (uint32_t)-100, raw, path,
                                sizeof(path));
            if (e) return e;
            snprintf(sfpath137, sizeof(sfpath137), "%s", path);
            uk_memfs_path(k, path, mpath, sizeof(mpath));
            fi = uk_file_find(k, mpath);
            if (fi >= 0 &&
                (k->files[fi].mode & 0170000u) == 0120000u) {
                char cur[UK_PATH_CAP]; int32_t fr =
                    uk_memfs_follow(k, path, cur, sizeof(cur));
                if (fr == -2) return -UK_ELOOP;
                if (fr == -3) return -UK_ENAMETOOLONG;
                if (fr == -4) return -UK_EACCES;
                followed58 = 1;
                /* distro137: f_type 按链接目标面, 非链接名 */
                if (cur[0]) snprintf(sfpath137, sizeof(sfpath137),
                                     "%s", cur);
                if (fr < 0) {
                    int sr;
                    if (uk_persist_whiteouted(k, cur))
                        return -UK_ENOENT;
                    sr = uk_f_stat_probe58(k, cur, a1);
                    if (sr == -1) return -UK_ENOENT;
                    if (sr == -2 &&
                        !uk_synth_exists(k, cur) &&
                        !uk_is_dir_guest(k, cur))
                        return -UK_ENOENT;
                    if (sr < 0 && sr != -2) return sr;
                }
            } else if (fi < 0) {
                int sr;
                if (uk_persist_whiteouted(k, path))
                    return -UK_ENOENT;
                sr = uk_f_stat_probe58(k, path, a1);
                if (sr == -1) return -UK_ENOENT;
                if (sr == -2 && !uk_synth_exists(k, path) &&
                    !uk_is_dir_guest(k, path))
                    return -UK_ENOENT;
                if (sr < 0 && sr != -2) return sr;
            }
        }
        /* distro137: fstatfs fd 面路径同源 (hostfile
         * guest/dir_canon; memfs 条目名剥 root_prefix) */
        if (nr == 44) {
            uk_fd *f137 = &k->fds[a0];
            if ((f137->kind == UK_FD_HOSTFILE ||
                 f137->kind == UK_FD_DIR) &&
                f137->obj >= 0 && f137->obj < UK_NHOSTF &&
                k->hostfiles[f137->obj].used)
                snprintf(sfpath137, sizeof(sfpath137), "%s",
                         k->hostfiles[f137->obj].dir_canon[0]
                             ? k->hostfiles[f137->obj].dir_canon
                             : k->hostfiles[f137->obj].guest);
            else if (f137->kind == UK_FD_FILE &&
                     f137->file < k->file_cap &&
                     k->files[f137->file].used) {
                const char *fp137 = k->files[f137->file].path;
                size_t rl137 = strlen(p->root_prefix);
                if (strcmp(p->root_prefix, "/") &&
                    !strncmp(fp137, p->root_prefix, rl137) &&
                    (fp137[rl137] == '/' || !fp137[rl137]))
                    fp137 += rl137;
                snprintf(sfpath137, sizeof(sfpath137), "%s", fp137);
            }
        }
        memset(v, 0, sizeof(v));
        /* distro137: f_type 按文件系统面单源, 其余 RAMFS */
        uk_put64(v, 0, uk_statfs_type137(sfpath137));
        uk_put64(v, 8, 4096);               /* f_bsize */
        if (uk_persist_active()) {
            uint64_t quota = uk_persist_quota();
            uint64_t freeb = quota > uk_persist_used
                                 ? quota - uk_persist_used : 0;
            uk_put64(v, 16, quota / 4096);
            uk_put64(v, 24, freeb / 4096);
            uk_put64(v, 32, freeb / 4096);
        } else {
            /* 内存线: 非持久 memfs 视图旧值仅 4MiB 总/2MiB 空,
             * apt/dpkg 空间检查恒判不足。memfs 宿主堆后备, 总量
             * 按 persist 同口径配额 (宿主可用), 空闲扣 memfs
             * 已用字节真账。 */
            uint64_t quota = uk_persist_quota(), used = 0, freeb;
            uint32_t fi2;
            for (fi2 = 0; fi2 < k->file_cap; fi2++)
                if (k->files[fi2].used) used += k->files[fi2].len;
            freeb = quota > used ? quota - used : 0;
            uk_put64(v, 16, quota / 4096);
            uk_put64(v, 24, freeb / 4096);
            uk_put64(v, 32, freeb / 4096);
        }
        uk_put64(v, 40, UK_NFILE_MAX);      /* f_files: 动态扩容硬上限 */
        { uint32_t fi2, nused = 0;          /* f_ffree 真账 (phase26:
                                               旧恒 =UK_NFILE 假空闲) */
          for (fi2 = 0; fi2 < k->file_cap; fi2++)
              if (k->files[fi2].used) nused++;
          uk_put64(v, 48, UK_NFILE_MAX - nused); }
        /* distro137: f_fsid 随文件系统面区分, 根面旧值不变 */
        uk_put64(v, 56, uk_statfs_type137(sfpath137) == 0x858458f6ull
                             ? 0x756bull
                             : ((uk_statfs_type137(sfpath137) << 16) |
                                0x756bull));
        uk_put64(v, 64, 255); uk_put64(v, 72, 4096);
        /* distro138: f_flags 挂载面单源 (偏移 80) */
        uk_put64(v, 80, uk_statfs_flags138(sfpath137));
        /* distro139: 容量字段按面覆盖 (proc/pts/mqueue
         * 零容量、sys 固定 1024; shm/root 配额真账不变) */
        { int cap139 = uk_statfs_capface139(sfpath137);
          if (cap139 == 1) {
              uk_put64(v, 16, 0); uk_put64(v, 24, 0);
              uk_put64(v, 32, 0); uk_put64(v, 40, 0);
              uk_put64(v, 48, 0);
          } else if (cap139 == 2) {
              uk_put64(v, 16, 1024); uk_put64(v, 24, 1024);
              uk_put64(v, 32, 1024); uk_put64(v, 40, 1024);
              uk_put64(v, 48, 1024);
          } }
        { int wr = vm_write(k, a1, v, sizeof(v))
                       ? -UK_EFAULT : 0;
          /* intercept phase59: statfs/fstatfs sb 面此前
           * 零决策。真内核 vfs_statfs ->
           * security_sb_statfs -> selinux_sb_statfs 评
           * filesystem:getattr, 两面同经 (fstatfs 无
           * 路径遍历不记 capability, getattr 照评)。
           * 成功点自域评估只放行; ENOENT/EBADF/EFAULT
           * 失败不决策。filesystem 类不在现行类表,
           * class-absent FINDING 为预期 (同 quotactl/
           * mount 口径), 策略线补类后转 per-perm。 */
          if (!wr) {
              const char *pn59[1] = { "getattr" };
              uk_secore_obj_hook(k, "", "filesystem", pn59, 1,
                                 nr == 43 ? "statfs" : "fstatfs");
          }
          /* intercept phase58: statfs 成功面祖先搜索 x
           * (最终链接双面并集, 中间链接暂存原路径并集
           * 由 ancestor_hook 内 orig 槽计入) */
          if (!wr && nr == 43) {
              if (followed58)
                  uk_ancestor_search_hook_link(k, path, NULL,
                                               "statfs", 0);
              else
                  uk_ancestor_search_hook(k, path, "statfs",
                                          0, 0);
          }
          return wr; }
    }
    case 36: { /* symlinkat(target, dirfd, linkpath): memfs 链接文件 */
        char tgt[UK_PATH_CAP], mpath[UK_PATH_CAP]; int32_t fi;
        { int e_ = uk_f_str(k, a0, tgt, sizeof(tgt)); if (e_) return e_; }
        { int e_ = uk_f_str(k, a2, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, a1, raw, path, sizeof(path)); if (e) return e;
        { int le = uk_landlock_path_check(k, path, 1ull << 12);
          if (le) return le; } /* phase22 MAKE_SYM */
        { int re_ = uk_mount_ro_check(k, path);
          if (re_) return re_; } /* boot phase5 ro EROFS */
        { int pe_ = uk_parent_create_check(k, path);
          if (pe_) return pe_; } /* guest phase49 */
        /* intercept phase93: symlink 新名尾形 (既有/
         * EEXIST、缺失/ ENOENT 不假建)。 */
        { int e93 = uk_trail_create_delete93(k, a1, raw, path,
                                             1, NULL);
          if (e93) return e93; }
        /* intercept phase84: 盖既有合成节点 EEXIST */
        if (uk_synth_stat_exists84(k, path, NULL))
            return -UK_EEXIST;
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) >= 0) return -UK_EEXIST;
        if (!uk_persist_whiteouted(k, path) &&
            uk_persist_lower_exists(k, mpath)) return -UK_EEXIST;
        /* distro phase140: 合成面 symlink 新名同 mkdir
         * errno 面, 盖住挂载让行。 */
        if (!uk_synth_covered(k, path)) {
            int ce140 = uk_synth_create_errno140(path, 1);
            if (ce140) return ce140;
        }
        fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, path));
        if (fi < 0) return -UK_ENOSPC;
        uk_secore_fscreate_apply(k, fi);
        k->files[fi].mode = 0120777u;
        snprintf((char *)k->files[fi].data, UK_FILESZ, "%s", tgt);
        k->files[fi].len = (uint32_t)strlen(tgt);
        (void)uk_persist_sync_idx(k, fi);
        uk_parent_dac_hook(k, path, "symlinkat"); /* phase40 */
        /* intercept phase44: 父上祖先搜索 x 不双记父分量 */
        uk_ancestor_search_hook(k, path, "symlinkat", 1, 0);
        uk_notify_event(k, path, 4); /* guest phase50 */
        return 0;
    }
    case 37: case 38: { /* linkat/renameat (memfs) */
        char oldp[UK_PATH_CAP], newp[UK_PATH_CAP], mo[UK_PATH_CAP], mn[UK_PATH_CAP]; int32_t fi;
        char raw_old93[UK_PATH_CAP], raw_new93[UK_PATH_CAP];
        uint32_t od = nr == 37 ? a0 : a0, nd = nr == 37 ? a2 : a2;
        uint32_t op = a1, np = a3;
        if (nr == 37 && (k->reg[4] & ~(0x400u|0x1000u))) return -UK_EINVAL; /* AY3 linkat flags */
        { int e_ = uk_f_str(k, op, raw, sizeof(raw)); if (e_) return e_; }
        snprintf(raw_old93, sizeof(raw_old93), "%s", raw);
        if (nr == 37 && (k->reg[4] & 0x1000u) && !raw[0]) {
            /* rwd phase4: AT_EMPTY_PATH 本体链接 (O_TMPFILE
             * 落名同 Linux); 旧面 dirfd 非目录 ENOTDIR,
             * 匿名文件永不可落名。源取 fd 条目路径。 */
            if (od >= UK_NFD || !k->fds[od].used ||
                k->fds[od].kind != UK_FD_FILE ||
                k->fds[od].file >= k->file_cap ||
                !k->files[k->fds[od].file].used)
                return -UK_EBADF;
            snprintf(oldp, sizeof(oldp), "%s",
                     k->files[k->fds[od].file].path);
        } else {
            e = uk_resolve_path(k, od, raw, oldp, sizeof(oldp));
            if (e) return e;
            /* rwd phase5: linkat AT_SYMLINK_FOLLOW 经
             * /proc/{self,thread-self,<pid>}/fd/N 落名
             * (O_TMPFILE/memfd 经典形, phase4 边界; 旧面
             * 合成面 EPERM/跨挂载 EXDEV, 匿名文件除
             * AT_EMPTY_PATH 外不可落名)。源改写为 fd
             * 条目路径同 AT_EMPTY_PATH 面。坏 fd/非文件
             * fd 回 ENOENT (proc 链接悬空同 Linux)。 */
            if (nr == 37 && (k->reg[4] & 0x400u)) {
                const char *fp = NULL;
                if (!strncmp(oldp, "/proc/self/fd/", 14))
                    fp = oldp + 14;
                else if (!strncmp(oldp, "/proc/thread-self/fd/", 21))
                    fp = oldp + 21;
                else if (!strncmp(oldp, "/proc/", 6)) {
                    const char *q = oldp + 6;
                    while (*q >= '0' && *q <= '9') q++;
                    if (q > oldp + 6 && !strncmp(q, "/fd/", 4))
                        fp = q + 4;
                }
                if (fp && *fp) {
                    char *end; long v = strtol(fp, &end, 10);
                    if (end && !*end) {
                        if (v < 0 || v >= UK_NFD ||
                            !k->fds[v].used ||
                            k->fds[v].kind != UK_FD_FILE ||
                            k->fds[v].file >= k->file_cap ||
                            !k->files[k->fds[v].file].used)
                            return -UK_ENOENT;
                        snprintf(oldp, sizeof(oldp), "%s",
                                 k->files[k->fds[v].file].path);
                    }
                }
            }
        }
        { int e_ = uk_f_str(k, np, raw, sizeof(raw)); if (e_) return e_; }
        snprintf(raw_new93, sizeof(raw_new93), "%s", raw);
        e = uk_resolve_path(k, nd, raw, newp, sizeof(newp)); if (e) return e;
        /* intercept phase93: link/rename 双路径尾形 (源
         * 文件/ ENOTDIR、目录/ rename 照常 link EPERM、
         * 源/. rename EBUSY; link 新名/ 缺失 ENOENT,
         * rename 目标/ 源非目录 ENOTDIR 源目录照常、
         * 目标/. EBUSY)。AT_EMPTY_PATH 空源无尾形。 */
        { int e93 = uk_trail_create_delete93(
              k, od, raw_old93, oldp, nr == 37 ? 5 : 4, NULL);
          if (e93) return e93;
          e93 = uk_trail_create_delete93(
              k, nd, raw_new93, newp, nr == 37 ? 1 : 6, oldp);
          if (e93) return e93; }
        uk_memfs_path(k, oldp, mo, sizeof(mo));
        uk_memfs_path(k, newp, mn, sizeof(mn));
        { int32_t sfi = uk_file_find(k, mo);
          uint32_t smode = sfi >= 0 ? k->files[sfi].mode
                                    : (uk_is_dir_guest(k, oldp)
                                           ? 0040755u : 0100644u);
          int le = uk_landlock_refer_check(k, oldp, newp, smode,
                                           nr == 38,
                                           uk_tls_rename_flags);
          if (le) return le; } /* phase25 REFER 真语义 */
        /* distro phase141: link/rename 落入合成面新名 errno
         * 同源 (phase140 候选)。旧面 link 普通文件入
         * /proc、/sys 新名一律跨挂载 EXDEV, mqueue memfs
         * 文件同面 link/rename 假成功搬名。宿主实测序:
         * 源缺失 ENOENT 先行, link 目标既有 EEXIST,
         * link 入 proc 新名 ENOENT、sys 新名 EROFS
         * (uk_synth_create_errno140 单源), mqueue 对象
         * 同面 link/rename EPERM (rename 同路径成功),
         * proc 同面 rename 新名 ENOENT、同路径成功。
         * 盖住挂载让行; 跨面其余 EXDEV 不变。只放行,
         * 写/读/删保留, 零副作用先行判定。 */
        if (!uk_synth_covered(k, newp) &&
            !uk_synth_covered(k, oldp)) {
            int src_missing141 = uk_file_find(k, mo) < 0 &&
                !uk_synth_exists(k, oldp) &&
                !uk_synth_stat_exists84(k, oldp, NULL) &&
                (uk_persist_whiteouted(k, oldp) ||
                 !uk_persist_lower_exists(k, mo));
            int mq141 = !strncmp(oldp, "/dev/mqueue/", 12) &&
                        oldp[12] &&
                        !strncmp(newp, "/dev/mqueue/", 12) &&
                        newp[12];
            if (mq141 && !src_missing141) {
                /* distro phase142: renameat2 NOREPLACE 盖
                 * 既有/同路径 EEXIST 先行 (宿主通用序),
                 * EXCHANGE/plain 维持 EPERM。 */
                if (nr == 38 && (uk_tls_rename_flags & 1u) &&
                    (!strcmp(oldp, newp) ||
                     uk_file_find(k, mn) >= 0 ||
                     uk_synth_stat_exists84(k, newp, NULL)))
                    return -UK_EEXIST;
                if (nr == 38 && !strcmp(oldp, newp)) return 0;
                if (nr == 37 && (uk_file_find(k, mn) >= 0 ||
                    uk_synth_stat_exists84(k, newp, NULL)))
                    return -UK_EEXIST;
                return -UK_EPERM;
            }
            if (nr == 37 &&
                ((!strncmp(newp, "/proc/", 6) && newp[6]) ||
                 (!strncmp(newp, "/sys/", 5) && newp[5]))) {
                if (src_missing141) return -UK_ENOENT;
                if (uk_file_find(k, mn) >= 0 ||
                    uk_synth_stat_exists84(k, newp, NULL) ||
                    uk_is_dir_guest(k, newp) ||
                    (!uk_persist_whiteouted(k, newp) &&
                     uk_persist_lower_exists(k, mn)))
                    return -UK_EEXIST;
                return uk_synth_create_errno140(newp, 1);
            }
            if (nr == 38 && !strncmp(oldp, "/proc/", 6) &&
                !strncmp(newp, "/proc/", 6) &&
                !src_missing141) {
                /* distro phase142: proc 同面 renameat2
                 * 宿主实测序: 同路径 NOREPLACE EEXIST/
                 * 其余成功; 盖既有 NOREPLACE EEXIST、
                 * plain/EXCHANGE/WHITEOUT EACCES; 入新名
                 * ENOENT。旧面一律 ENOENT/同路径成功。 */
                if (!strcmp(oldp, newp))
                    return (uk_tls_rename_flags & 1u)
                        ? -UK_EEXIST : 0;
                if (uk_file_find(k, mn) >= 0 ||
                    uk_synth_stat_exists84(k, newp, NULL) ||
                    uk_is_dir_guest(k, newp))
                    return (uk_tls_rename_flags & 1u)
                        ? -UK_EEXIST : -UK_EACCES;
                return -UK_ENOENT;
            }
            /* distro phase142: sys 同面 rename 宿主实测
             * 一律 ENOENT (含同路径、NOREPLACE 盖既有,
             * sysfs 无 rename 面); 旧面落合成既有
             * EPERM。memfs 上层条目 (遗留影子) 不入,
             * 照常走普通面。 */
            if (nr == 38 && !strncmp(oldp, "/sys/", 5) &&
                !strncmp(newp, "/sys/", 5) &&
                !src_missing141 &&
                uk_file_find(k, mo) < 0)
                return -UK_ENOENT;
        }
        /* distro phase35: 跨挂载 rename/link EXDEV (Linux
         * vfs_rename/link 口径)。旧 memfs 改名/复制假成功,
         * dpkg/apt 跨 fs 回退 copy+unlink 永不触发, 挂载期
         * 文件被搬出挂载面 umount 后冒充下层。身份同
         * NO_XDEV uk_mount_id 最长前缀: bind 同源两挂载点
         * 身份不同亦 EXDEV (vfsmount)。errno 序同 Linux
         * lookup: 源不存在/目标父缺失先 ENOENT, 且检查在
         * copy-up 前零副作用。 */
        /* boot phase5: link 入 ro 挂载 EROFS (宿主实测先于
         * EXDEV); rename 跨挂载 EXDEV 先行 (宿主实测), 同
         * ro 挂载内改名在 EXDEV 判定后 EROFS。 */
        if (nr == 37) { int re_ = uk_mount_ro_check(k, newp);
                        if (re_) return re_; }
        { char mid_o[UK_PATH_CAP], mid_n[UK_PATH_CAP];
          uk_mount_id(k, oldp, mid_o, sizeof(mid_o));
          uk_mount_id(k, newp, mid_n, sizeof(mid_n));
          if (strcmp(mid_o, mid_n)) {
              if (uk_file_find(k, mo) < 0 &&
                  !uk_synth_exists(k, oldp) &&
                  (uk_persist_whiteouted(k, oldp) ||
                   !uk_persist_lower_exists(k, mo)))
                  return -UK_ENOENT;
              { int pe_ = uk_parent_create_check(k, newp);
              if (pe_) return pe_; } /* guest phase49 */
              return -UK_EXDEV;
          } }
        if (nr == 38) { int re_ = uk_mount_ro_check(k, oldp);
                        if (re_) return re_;
                        re_ = uk_mount_ro_check(k, newp);
                        if (re_) return re_; } /* boot phase5 */
        fi = uk_file_find(k, mo);
        /* phase38: 合成面既有条目同面 rename/link EPERM
         * (memfs 自建条目除外, 走正常路径) */
        if (fi < 0 && uk_synth_exists(k, oldp)) return -UK_EPERM;
        if (fi < 0) fi = uk_overlay_copyup(k, oldp, mo); /* 下层先 copy-up */
        if (fi < 0) return -UK_ENOENT;
        /* rwd phase5: linkat AT_SYMLINK_FOLLOW 跟随链接链
         * 建目标硬链 (同 Linux; 旧面 flags 接受但忽略,
         * 建的是 symlink 本体硬链, 删目标后新名悬空)。
         * 无 FOLLOW 维持链接本体硬链旧面。悬空目标
         * ENOENT, 环 ELOOP。 */
        if (nr == 37 && (k->reg[4] & 0x400u) &&
            (k->files[fi].mode & 0170000u) == 0120000u) {
            char cur[UK_PATH_CAP];
            int32_t nfi = uk_memfs_follow(k, oldp, cur,
                                          sizeof(cur));
            if (nfi == -2) return -UK_ELOOP;
            if (nfi == -4) return -UK_EACCES;
            if (nfi == -3) return -UK_ENAMETOOLONG;
            snprintf(oldp, sizeof(oldp), "%s", cur);
            uk_memfs_path(k, oldp, mo, sizeof(mo));
            if (nfi < 0) nfi = uk_overlay_copyup(k, oldp, mo);
            if (nfi < 0) return -UK_ENOENT;
            fi = nfi;
        }
        { int pe_ = uk_parent_create_check(k, newp);
              if (pe_) return pe_; } /* guest phase49 */
        if (nr == 37 && (k->files[fi].mode & 0170000u) == 0040000u)
            return -UK_EPERM;  /* link 目录 */
        if (nr == 38) {
            int32_t ex = uk_file_find(k, mn);
            /* intercept phase41: 被覆盖目标属主成功前捕获
             * (sticky fowner 面, 槽位删除/复用后不可靠)。 */
            int32_t rn_dst_owner = ex >= 0
                ? (int32_t)k->files[ex].uid : -1;
            /* rwd phase5: 被覆盖 dest 为 socket 文件时其
             * bound 名字随覆盖释放 (rn_done detach) */
            int rn_dst_sock = ex >= 0 &&
                (k->files[ex].mode & 0170000u) == 0140000u;
            uint32_t rn_src_owner = k->files[fi].uid;
            int src_dir = (k->files[fi].mode & 0170000u) == 0040000u;
            int dst_dir = uk_is_dir_guest(k, newp);
            int dst_lower = !uk_persist_whiteouted(k, newp) &&
                            uk_persist_lower_exists(k, mn);
            /* intercept phase84: rename 盖既有合成节点
             * (同挂载面; 跨挂载 EXDEV 先行不变, memfs/
             * 下层既有目标走原覆盖面)。NOREPLACE
             * EEXIST, 目录源盖非目录 ENOTDIR, 非目录源
             * 盖目录 EISDIR, 其余 (含 EXCHANGE) EPERM
             * 同 phase83 unlink 不可删口径, 零副作用。 */
            if (ex < 0 && !dst_lower) {
                uint32_t sm84 = 0;
                if (uk_synth_stat_exists84(k, newp, &sm84)) {
                    if (uk_tls_rename_flags & 1u)
                        return -UK_EEXIST;
                    if (src_dir &&
                        (sm84 & 0170000u) != 0040000u)
                        return -UK_ENOTDIR;
                    if (!src_dir &&
                        (sm84 & 0170000u) == 0040000u)
                        return -UK_EISDIR;
                    return -UK_EPERM;
                }
            }
            /* SELinux 可执行机制 phase13: 被覆盖普通文件
             * 身份成功前捕获 (上层条目或下层独有均算,
             * 硬链余员在不打已删闩同 phase12 unlink 口径;
             * EXCHANGE 独立早返不入此面)。 */
            int rn_dst_file = !src_dir && !dst_dir &&
                ((ex >= 0 && ex != fi) || dst_lower);
            uint32_t rn_dst_grp = ex >= 0 && ex != fi
                ? k->files[ex].link_grp : 0;
            /* rootfs-boot phase59: 覆盖递减结果 (-2 未入
             * 覆盖面; delta 返回 1 余名/0 归零/-1 无匹配/
             * 2 链接本身), rn_done 打闩判定同源。 */
            int rn_nl59 = -2;
            /* distro phase73: renameat2 flags (能动的目录=
             * rootfs 全操作)。NOREPLACE 目标存在含同路径
             * EEXIST 零副作用; EXCHANGE 两边须存在, 文件<->
             * 目录/非空目录可交换 (宿主实测), 子树整树互换;
             * WHITEOUT 改名后源处留 char dev 0/0。 */
            if ((uk_tls_rename_flags & 1u) &&
                (ex >= 0 || dst_lower || dst_dir))
                return -UK_EEXIST;
            if (uk_tls_rename_flags & 2u) {
                char tmp[UK_PATH_CAP];
                uint32_t i; int pass;
                if (!strcmp(mo, mn)) return 0; /* 同路径成功 */
                if (ex < 0 && dst_lower)
                    ex = uk_overlay_copyup(k, newp, mn);
                if (ex < 0) return dst_dir ? -UK_EPERM : -UK_ENOENT;
                if (uk_rename_path_under(mn, mo) ||
                    uk_rename_path_under(mo, mn))
                    return -UK_EINVAL; /* 祖先/后代互换 */
                /* 下层子项先递归 copy-up 再随迁 (两边) */
                { int rc_ = uk_rename_lower_copyup(k, oldp);
                  if (rc_) return rc_; }
                { int rc_ = uk_rename_lower_copyup(k, newp);
                  if (rc_) return rc_; }
                ex = uk_file_find(k, mn);
                if (ex < 0) return -UK_ENOENT;
                rn_dst_owner = (int32_t)k->files[ex].uid;
                rn_src_owner = k->files[fi].uid; /* phase41 */
                snprintf(tmp, sizeof(tmp), "/.uk73-xchg-%u",
                         (unsigned)k->cur_pid);
                if (uk_file_find(k, tmp) >= 0) return -UK_EEXIST;
                if (!uk_rename_subtree_fits(k, mo, tmp) ||
                    !uk_rename_subtree_fits(k, mn, mo) ||
                    !uk_rename_subtree_fits(k, tmp, mn))
                    return -UK_ENAMETOOLONG;
                for (pass = 0; pass < 3; pass++) {
                    const char *from = pass == 0 ? mo :
                                       pass == 1 ? mn : tmp;
                    const char *to = pass == 0 ? tmp :
                                     pass == 1 ? mo : mn;
                    size_t fl = strlen(from);
                    for (i = 0; i < k->file_cap; i++)
                        if (k->files[i].used &&
                            (!strcmp(k->files[i].path, from) ||
                             uk_rename_path_under(k->files[i].path,
                                                  from))) {
                            char np[UK_PATH_CAP];
                            snprintf(np, sizeof(np), "%s%s", to,
                                     k->files[i].path + fl);
                            snprintf(k->files[i].path, UK_PATH_CAP,
                                     "%s", np);
                            uk_file_hash_dirty(k);
                        }
                }
                /* distro phase75: 持久整树同步 (whiteout/跟踪
                 * 互换、消失下层子项立 whiteout、陈旧上层清、
                 * 两树整树写穿透), 不靠退出 flush 兜底。 */
                uk_restamp_under(k, mo); /* lk28 */
                uk_restamp_under(k, mn);
                uk_persist_exchange(k, oldp, mo, newp, mn, tmp);
                /* rootfs-boot phase43: 互换两目录内无绑定
                 * cwd/dirfd 身份跟随互换 (已删身份不跟)。 */
                uk_exchange_follow_dir_identity(k, oldp, newp);
                /* SELinux 可执行机制 phase14: 互换子树内
                 * 已打开非目录 hostfile 身份各落对方路径。 */
                uk_exchange_follow_file_identity(k, oldp, newp);
                /* SELinux 可执行机制 phase15: 互换子树内
                 * 镜像区/exe 身份各落对方路径。 */
                uk_exchange_follow_image_identity(k, oldp, newp);
                uk_sock_name_swap(k, oldp, newp); /* rwd phase5 */
                /* intercept phase40: 双亲 wx 位面 (同父只记
                 * 一次由位面判定自然去重不了, 同父显式跳过
                 * 第二次)。 */
                uk_parent_dac_hook(k, oldp, "renameat");
                /* intercept phase44: 双边父上祖先搜索 x
                 * (父 wx 已记不双记父分量, 同父只记一边) */
                uk_ancestor_search_hook(k, oldp, "renameat",
                                        1, 0);
                { char po[UK_PATH_CAP], pn2[UK_PATH_CAP];
                  const char *so = strrchr(oldp, '/');
                  const char *sn = strrchr(newp, '/');
                  snprintf(po, sizeof(po), "%.*s",
                           so ? (int)(so - oldp) : 0, oldp);
                  snprintf(pn2, sizeof(pn2), "%.*s",
                           sn ? (int)(sn - newp) : 0, newp);
                  if (strcmp(po, pn2)) {
                      uk_parent_dac_hook(k, newp, "renameat");
                      uk_ancestor_search_hook(k, newp,
                                              "renameat",
                                              1, 0);
                  } }
                /* intercept phase41: EXCHANGE 双边各离原
                 * sticky 父目录, 两属主面各判。 */
                uk_sticky_hook(k, oldp, rn_src_owner, "renameat");
                if (rn_dst_owner >= 0)
                    uk_sticky_hook(k, newp,
                                   (uint32_t)rn_dst_owner,
                                   "renameat");
                uk_notify_event(k, oldp, 16); /* guest phase50 DN_RENAME */
                uk_notify_event(k, newp, 16);
                return 0;
            }
            if (!strcmp(mo, mn)) return 0; /* 同路径 no-op */
            /* rootfs-boot phase29: 同 inode 两名 rename
             * no-op 成功双名保留 (宿主实测, rename(2))。 */
            if (ex >= 0 && ex != fi && k->files[fi].link_grp &&
                k->files[ex].link_grp == k->files[fi].link_grp)
                return 0;
            /* rootfs-boot phase59: 下层同 inode 两名 rename
             * 同 no-op (源 copy-up 盖章与目标下层 inode
             * 同源, 双名保留不递减; 旧面只认 memfs 组,
             * 下层硬链覆盖误毁一名)。目标为链接时 lstat
             * inode 为链接本身, 与源目标 inode 不同不入。 */
            if (!src_dir && rn_dst_file &&
                k->files[fi].lower_ino) {
                uint64_t ddev = 0, dino = 0;
                if (ex >= 0 && ex != fi) {
                    ddev = k->files[ex].lower_dev;
                    dino = k->files[ex].lower_ino;
                } else if (ex < 0) {
                    char host59[1024]; struct stat hs59;
                    if (uk_host_resolve(k, newp, host59,
                                        sizeof(host59), 0) == 0 &&
                        lstat(host59, &hs59) == 0) {
                        ddev = (uint64_t)hs59.st_dev;
                        dino = (uint64_t)hs59.st_ino;
                    }
                }
                if (dino && dino == k->files[fi].lower_ino &&
                    ddev == k->files[fi].lower_dev)
                    return 0;
            }
            if (!src_dir && dst_dir) return -UK_EISDIR;
            if (src_dir && (ex >= 0 || dst_lower) && !dst_dir)
                return -UK_ENOTDIR;
            if (src_dir) {
                /* phase36: 入自身子树 EINVAL; 覆盖非空目录
                 * ENOTEMPTY; 均零副作用 (Linux vfs_rename) */
                if (uk_rename_path_under(mn, mo)) return -UK_EINVAL;
                if (dst_dir && uk_dir_nonempty(k, newp, mn))
                    return -UK_ENOTEMPTY;
                if (!uk_rename_subtree_fits(k, mo, mn))
                    return -UK_ENAMETOOLONG;
                /* 下层子项先递归 copy-up 再随迁 */
                { int rc_ = uk_rename_lower_copyup(k, oldp);
                  if (rc_) return rc_; }
                ex = uk_file_find(k, mn);
                rn_dst_owner = ex >= 0 && ex != fi
                    ? (int32_t)k->files[ex].uid : -1; /* phase41 */
                rn_dst_sock = ex >= 0 && ex != fi &&
                    (k->files[ex].mode & 0170000u) == 0140000u;
                if (ex >= 0 && ex != fi) {
                    uk_link_leave(k, ex); /* phase29 组面 */
                    k->files[ex].used = 0;
                }
                uk_rename_subtree(k, mo, mn);
                ukx_xattr_rename(k, mo, mn); /* phase30 键迁移 */
                uk_persist_rename(k, mo, mn);
                goto rn_done;
            }
            /* guest phase64: rename 覆盖末上层员同 unlink
             * 删名面 (phase63 边界): 被覆盖名已改内容/xattr、
             * 下层硬链余名未入组时, 覆盖前扫下层同 inode
             * 余名 copy-up 转移入组, 改动不随覆盖丢失;
             * 转移后组号刷新供余名/nlink/已删闩判定同源。
             * 校验全过后才转移, 失败 rename 零副作用。
             * 写/读/删保留, 只放行。 */
            if (rn_dst_file && ex >= 0 && ex != fi) {
                uk_overlay_transfer_lower(k, ex, newp);
                rn_dst_grp = k->files[ex].link_grp;
            }
            /* guest phase64: 覆盖未入组下层名时上层余员
             * nlink 真值递减 (覆盖前下层尚可对账) */
            if (rn_dst_file && ex < 0) {
                /* rootfs-boot phase63: 覆盖无条目下层名
                 * 同迁合成键 (源键迁移清 mn 不误清)。 */
                (void)ukx_xattr_hostfile_migrate(k, mn, -1);
                uk_overlay_lower_name_destroyed(k, newp);
            }
            /* rootfs-boot phase59: rename 覆盖目标名递减
             * 已打开被覆盖身份 snap_nlink (phase58 边界
             * 销账; 条目/下层尚在先对账, 归零打已删闩,
             * 余名在不打)。余名存活身份改绑 memfs 组
             * 余员名或置陈旧名标记, 防新名 (源身份)
             * setattr/unlink 误动被覆盖 fd; 覆盖链接名
             * 只动链接本体 fd, 目标 fd 置陈旧名标记。 */
            if (rn_dst_file) {
                char remain59[UK_PATH_CAP];
                remain59[0] = 0;
                if (rn_dst_grp) {
                    uint32_t i59;
                    for (i59 = 0; i59 < k->file_cap; i59++)
                        if (k->files[i59].used &&
                            (int32_t)i59 != ex &&
                            k->files[i59].link_grp == rn_dst_grp) {
                            snprintf(remain59, sizeof(remain59),
                                     "%s", k->files[i59].path);
                            break;
                        }
                }
                rn_nl59 = uk_hostfile_nlink_delta(
                    k, newp, ex >= 0 && ex != fi ? ex : -1, -1);
                uk_rename_dst_name_replaced(
                    k, newp, remain59[0] ? remain59 : NULL);
            }
            if (ex >= 0 && ex != fi) {
                uk_link_leave(k, ex); /* phase29 覆盖组员余员减一 */
                /* rootfs-boot phase59: 被覆盖条目有 memfs
                 * fd 引用时改名隐藏保活同 unlink 面 (旧面
                 * used=0 使 fd fstat 回通用面/content 丢失;
                 * 隐藏条目 nlink_face 回余员数/0, 内容照
                 * 读, 末次 close 回收)。 */
                if (uk_file_fd_refs(k, (uint32_t)ex)) {
                    char orig59[UK_PATH_CAP];
                    snprintf(orig59, sizeof(orig59), "%s",
                             k->files[ex].path);
                    snprintf(k->files[ex].path, UK_PATH_CAP,
                             "\001ukunlinked%u-%u:%s",
                             (unsigned)ex,
                             (unsigned)++k->fd_gen_ctr, orig59);
                    uk_file_hash_dirty(k);
                    /* rootfs-boot phase61: 被覆盖条目 xattr
                     * 键先迁隐藏名, 后续源键迁移清 mn 键
                     * 不误清被覆盖 inode 值。 */
                    ukx_xattr_rename(k, mn, k->files[ex].path);
                } else {
                    /* rootfs-boot phase62: 被覆盖身份有
                     * hostfile fd 引用且无余组员承接时键迁
                     * 身份合成键, 源键迁移清 mn 不误清。 */
                    (void)ukx_xattr_hostfile_migrate(k, mn, ex);
                    k->files[ex].used = 0;
                }
            }
            snprintf(k->files[fi].path, sizeof(k->files[fi].path), "%s", mn);
            uk_file_hash_dirty(k);
            ukx_xattr_rename(k, mo, mn); /* phase30 键迁移 */
            uk_restamp_under(k, mn); /* lk28 */
            uk_persist_rename(k, mo, mn); /* 宿主 rename 原子迁移 */
          rn_done:
            /* rwd phase5: socket 名字面跟随 rename (子树
             * 前缀含), 被覆盖 socket 名先释放 */
            if (rn_dst_sock) uk_sock_name_detach(k, newp);
            uk_sock_name_rename(k, oldp, newp);
            /* SELinux 可执行机制 phase13: rename 覆盖普通
             * 文件成功点给被覆盖身份已打开 hostfile 打已
             * 删闩 (真 ld.so 库区原子替换后 maps/readlink
             * 显 (deleted), mprotect 升执行仍按原文件面
             * 记); 硬链余员仍存不打闩。 */
            if (rn_dst_file) {
                int remain13 = 0;
                if (rn_dst_grp) {
                    uint32_t i_;
                    for (i_ = 0; i_ < k->file_cap; i_++)
                        if (k->files[i_].used &&
                            k->files[i_].link_grp == rn_dst_grp)
                            remain13 = 1;
                }
                /* phase59: delta 余名在 (1) 或链接本身
                 * (2) 不打目标/镜像闩, 同 unlink 面口径 */
                if (!remain13 && rn_nl59 != 1 &&
                    rn_nl59 != 2) {
                    uk_mark_hostfile_deleted(k, newp);
                    /* phase15: 被覆盖镜像/exe 同打已删闩 */
                    uk_mark_image_deleted(k, newp);
                }
            }
            /* SELinux 可执行机制 phase14: 源身份已打开
             * hostfile 跟随 rename 到新名 (被覆盖身份先
             * 打闩再迁移, 两面不互覆; 目录子树内文件
             * 前缀同迁)。 */
            uk_rename_follow_file_identity(k, oldp, newp);
            /* SELinux 可执行机制 phase15: 镜像区/exe 身份
             * 跟随 rename (被覆盖身份先打闩再迁移)。 */
            uk_rename_follow_image_identity(k, oldp, newp);
            if (src_dir) {
                /* rootfs-boot phase43: 覆盖既有空目录时被
                 * 覆盖无绑定身份先标已删 (相对创建 ENOENT/
                 * getcwd ENOENT 同 rmdir 面), 再源目录内
                 * 无绑定 cwd/dirfd 身份跟随移走。 */
                if (dst_dir)
                    uk_mark_unbound_dir_deleted(k, newp);
                uk_rename_follow_dir_identity(k, oldp, newp);
            }
            if (uk_tls_rename_flags & 4u) {
                /* WHITEOUT: 源处留 char dev 0/0 (mode 0020000,
                 * 属主随原条目); 会话 whiteout 遮蔽表同名项
                 * 清除防把 whiteout 本体遮没。distro phase74:
                 * 节点 meta-only 落盘, 同步面一并清持久
                 * whiteout 标记 (旧面标记残留重启遮没本体)。 */
                int32_t nf = uk_file_new(k, mo, k->files[fi].ctx);
                if (nf < 0) return -UK_ENOSPC;
                k->files[nf].mode = 0020000u;
                k->files[nf].len = 0;
                k->files[nf].rdev = 0;
                k->files[nf].uid = k->files[fi].uid;
                k->files[nf].gid = k->files[fi].gid;
                (void)uk_persist_sync_force(k, nf);
                uk_wh_remove(mo);
            }
            /* intercept phase40: rename 双亲 wx 位面
             * dac_override (成功面; 同路径 no-op 早返不
             * 决策, 同父只记一次)。 */
            uk_parent_dac_hook(k, oldp, "renameat");
            /* intercept phase44: 双边父上祖先搜索 x
             * (父 wx 已记不双记父分量, 同父只记一边) */
            uk_ancestor_search_hook(k, oldp, "renameat", 1, 0);
            { char po[UK_PATH_CAP], pn2[UK_PATH_CAP];
              const char *so = strrchr(oldp, '/');
              const char *sn = strrchr(newp, '/');
              snprintf(po, sizeof(po), "%.*s",
                       so ? (int)(so - oldp) : 0, oldp);
              snprintf(pn2, sizeof(pn2), "%.*s",
                       sn ? (int)(sn - newp) : 0, newp);
              if (strcmp(po, pn2)) {
                  uk_parent_dac_hook(k, newp, "renameat");
                  uk_ancestor_search_hook(k, newp, "renameat",
                                          1, 0);
              } }
            /* intercept phase41: 源离 sticky 父 + 覆盖目标
             * 在 sticky 父内被删, 两属主面各判; 无覆盖
             * 目标只判源面。 */
            uk_sticky_hook(k, oldp, rn_src_owner, "renameat");
            if (rn_dst_owner >= 0)
                uk_sticky_hook(k, newp, (uint32_t)rn_dst_owner,
                               "renameat");
            uk_notify_event(k, oldp, 16); /* guest phase50 */
            uk_notify_event(k, newp, 16);
            return 0;
        }
        if (uk_file_find(k, mn) >= 0) return -UK_EEXIST;
        if (!uk_persist_whiteouted(k, newp) &&
            uk_persist_lower_exists(k, mn)) return -UK_EEXIST;
        /* intercept phase84: link 盖既有合成节点 EEXIST */
        if (uk_synth_stat_exists84(k, newp, NULL))
            return -UK_EEXIST;
        { int32_t nf = uk_file_new(k, mn, k->files[fi].ctx);
          if (nf < 0) return -UK_ENOSPC;
          if (uk_file_ensure(&k->files[nf], k->files[fi].len)) {
              k->files[nf].used = 0; return -UK_ENOSPC;
          }
          k->files[nf].len = k->files[fi].len;
          k->files[nf].mode = k->files[fi].mode;
          k->files[nf].uid = k->files[fi].uid;
          k->files[nf].gid = k->files[fi].gid;
          memcpy(k->files[nf].data, k->files[fi].data, k->files[fi].len);
          uk_link_join(k, fi, nf); /* phase28 nlink/ATTRIB */
          /* rootfs-boot phase58: 硬链新成员继承下层盖章,
           * 本名删后余名 setattr/unlink 仍按同 inode
           * 对账已打开 fd。 */
          k->files[nf].lower_dev = k->files[fi].lower_dev;
          k->files[nf].lower_ino = k->files[fi].lower_ino;
          /* rootfs-boot phase58: 新增名递增已打开
           * hostfile snap_nlink, 防后续 unlink 误归零。 */
          (void)uk_hostfile_nlink_delta(k, oldp, fi, 1);
          ukx_xattr_link_sync(k, k->files[fi].path, mn); /* phase30 */
          (void)uk_persist_sync_idx(k, nf);
          uk_parent_dac_hook(k, newp, "linkat"); /* phase40 */
          /* intercept phase44: 源祖先搜索 x 全计 + 目标
           * 父上祖先 (目标父 wx 已记不双记) */
          uk_ancestor_search_hook(k, oldp, "linkat", 0, 0);
          uk_ancestor_search_hook(k, newp, "linkat", 1, 0);
          uk_notify_event(k, newp, 4); /* guest phase50 */
          return 0; }
    }
    default: return -UK_ENOSYS;
    }
}
static int uk_f_handles(uint32_t nr) {
    switch (nr) {
    case 34: case 36: case 37: case 38: case 39: case 40: case 41:
    case 43: case 44: case 49: case 50: case 51: case 59: case 61:
    case 78: case 129: case 130: case 131: case 132: case 133:
    case 134: case 135: case 136: case 139: case 143: case 144:
    case 145: case 146: case 147: case 148: case 149: case 150:
    case 154: case 155: case 156: case 157: case 158: case 159:
    case 221: case 260: case 281:
        return 1;
    default: return 0;
    }
}
