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
/* rootfs-boot phase19: fdinfo 类型专属行 (signalfd/timerfd/
 * inotify 状态在 sys_extra 旁表, 定义在 uk_sys_extra.inc;
 * 返回追加字节数, 无专属行回 0, 不建旁表)。 */
static int uk_extra_fdinfo(uk_kernel *k, uk_fd *f, char *out,
                           size_t cap);
static void uk_extra_fd_ref(uk_kernel *k, uk_fd *f, int delta);
static int32_t uk_extra_write(uk_kernel *k, uint32_t fd, uint32_t buf,
                              uint32_t n);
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
/* 把同 depth、同进程、同 result 的待唤醒名单填入 ctx (解释器单
 * wake_result)。pid 判定: ctx tid 经 gthr 归属进程, 主线程 tid=pid。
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
        if (k->pend_wake[i].result == res && ctx->nwake < UK_NWAKE) {
            ctx->wake_results[ctx->nwake] = res;
            ctx->wake_tids[ctx->nwake++] = k->pend_wake[i].tid;
        } else k->pend_wake[w++] = k->pend_wake[i];
    }
    k->npw = w;
    if (have) ctx->wake_result = res;
}
static void uk_service_waiters(uk_kernel *k);
static void uk_sock_connect_waiter_service(uk_kernel *k, uk_waiter *w); /* syscall_fail phase35 */
static void uk_sig_send(uk_kernel *k, uk_proc *p, int sig);
static void uk_fd_owner_notify(uk_kernel *k, int kind, int obj, int side);
/* 墙钟单调 ms (ppoll/pselect/epoll waiter 超时判定; guest
 * clock_gettime 同为宿主墙钟, 两者同源)。 */
static int64_t uk_wall_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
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
    } else if (f->kind >= 15 && f->kind <= 26) {
        uk_extra_fd_ref(k, f, delta);  /* 销账切片 fd kind */
    } else if (f->kind == UK_FD_SOCK || f->kind == UK_FD_EPOLL ||
        f->kind == UK_FD_EVENTFD) {
        uk_sock_fd_ref(k, f, delta);   /* 第十五阶段 C */
    } else if (f->kind == UK_FD_PIPE && f->obj >= 0 && f->obj < UK_NPIPE) {
        uk_pipe *pp = &k->pipes[f->obj];
        if ((f->flags & 3) == 1) pp->writers += delta;
        else pp->readers += delta;
        /* lk23: 写者全关 EOF 通知读端 owner, 读者全关通知
         * 写端 owner (宿主实测; FASYNC+owner 才发)。 */
        if (delta < 0 && pp->writers <= 0)
            uk_fd_owner_notify(k, UK_FD_PIPE, f->obj, 0);
        if (delta < 0 && pp->readers <= 0)
            uk_fd_owner_notify(k, UK_FD_PIPE, f->obj, 1);
        if (pp->readers <= 0 && pp->writers <= 0) pp->used = 0;
    } else if ((f->kind == UK_FD_PTY_MASTER || f->kind == UK_FD_PTY_SLAVE) &&
               f->obj >= 0 && f->obj < UK_NTTY) {
        uk_tty *t = &k->ttys[f->obj];
        if (f->kind == UK_FD_PTY_MASTER) t->master_open += delta;
        else t->slave_open += delta;
        if (t->master_open <= 0 && t->slave_open <= 0 && !t->console) {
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
    if (f->kind == UK_FD_FILE && f->file < UK_NFILE)
        (void)uk_persist_sync_idx(k, (int32_t)f->file); /* apt phase2: close 改可 defer (dpkg 逐文件 close force+fsync 使 tzdata 解包数小时); fsync/flush/exit 仍强制 */
    if (f->kind == UK_FD_BINDER) uk_binder_fd_close(k, (uint32_t)fd);
    if (f->kind == UK_FD_INPUT) k->input_grabbed = 0;
    /* phase57: POSIX fcntl 锁随进程关闭该文件任一 fd 释放;
     * flock/OFD 锁归 OFD, 在 uk_ofd_unref ref 归零时释放
     * (继承 fd 的子进程退出不释放父进程仍持有的 OFD 锁)。 */
    uk_lock_drop_posix_close(k, f, uk_cur_proc(k)->pid);
    { int32_t tfi = (f->kind == UK_FD_FILE && f->file < UK_NFILE &&
                     k->files[f->file].used &&
                     strstr(k->files[f->file].path, "/.uk-tmpfile-"))
                        ? (int32_t)f->file : -1;
      uk_fd_obj_ref(k, f, -1);
      uk_ofd_unref(k, f->ofd);
      memset(f, 0, sizeof(*f));
      if (tfi >= 0) { /* O_TMPFILE: 无 fd 引用即回收匿名条目 */
          int refs = 0, pi, fj;
          for (fj = 0; fj < UK_NFD; fj++)
              if (k->fds[fj].used && k->fds[fj].kind == UK_FD_FILE &&
                  k->fds[fj].file == (uint32_t)tfi) refs++;
          for (pi = 0; pi < UK_NPROC; pi++) {
              if (!k->procs[pi].used || k->procs[pi].pid == k->cur_pid)
                  continue;
              for (fj = 0; fj < UK_NFD; fj++)
                  if (k->procs[pi].fds[fj].used &&
                      k->procs[pi].fds[fj].kind == UK_FD_FILE &&
                      k->procs[pi].fds[fj].file == (uint32_t)tfi) refs++;
          }
          if (!refs) k->files[tfi].used = 0;
      } }
    uk_service_waiters(k);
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

/* ---- 信号 ---- */
static int uk_sig_is_stop(int sig) {
    return sig == 19 || sig == 20 || sig == 21 || sig == 22;
}
static int uk_sig_default_ignore(int sig) {
    return sig == 17 || sig == 23 || sig == 28; /* CHLD URG WINCH */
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
        uk_put32(f, 28, 0xC00000B7u); /* AUDIT_ARCH_AARCH64 */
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
        uk_put32(f, 152, (ctx->sp > p->alt_sp &&
                          ctx->sp <= p->alt_sp + p->alt_size) ? 1u : 0u);
        uk_put64(f, 160, p->alt_size);
    } else uk_put32(f, 152, 2u);                   /* SS_DISABLE */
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
                             uk_arm64_cpu_snapshot *out, uint64_t *mask_out) {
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
static void uk_sig_send(uk_kernel *k, uk_proc *p, int sig) {
    if (!p || sig < 1 || sig > 64 || p->state == 3) return;
    if (getenv("UK_TRACE_SVC") && sig >= 18 && sig <= 22)
        fprintf(stderr, "sig-send sig=%d to pid=%u pgid=%u sid=%u "
                "ctty=%d from cur_pid=%u\n", sig, p->pid, p->pgid,
                p->sid, p->ctty, k->cur_pid);
    if (sig == 18) { /* SIGCONT: 清停止待处理, 唤醒停止进程 */
        p->pending &= ~((1ull << 18) | (1ull << 19) |
                        (1ull << 20) | (1ull << 21));
        if (p->state == 2) {
            int i;
            p->state = 1; p->cont_reported = 0;
            for (i = 0; i < UK_NWAIT; i++)
                if (k->waiters[i].used && k->waiters[i].kind == 6 &&
                    k->waiters[i].pid == p->pid) {
                    uk_wake_tid(k, k->waiters[i].tid, -UK_EINTR, k->waiters[i].depth, k->waiters[i].pid);
                    k->waiters[i].used = 0;
                }
            uk_service_waiters(k);
        }
    }
    if (uk_sig_is_stop(sig)) p->pending &= ~(1ull << 17); /* 清 CONT */
    if (!(p->pending & (1ull << (sig - 1)))) {
        /* siginfo 来源: 标准信号合并保留首个发送者 */
        uk_proc *sender = uk_cur_proc(k);
        p->sig_sender_pid[sig] = sender ? sender->pid : 0;
        p->sig_sender_uid[sig] = sender ? sender->uid : 0;
    }
    p->pending |= 1ull << (sig - 1);
    /* 唤醒阻塞中的目标 (读/wait/ppoll/pause) 以 EINTR 返回。
     * distro phase78: sibling waiter 信号分类同 uk_sig_deliver
     * 重放面 (phase61/62/77) —— SIG_IGN 不打断; 可重启面
     * kind1/2/3/4/8/9/12 有 SA_RESTART handler 时不唤醒
     * (pending 由任一未阻塞线程投递 handler, 等待继续 =
     * 重启语义; 全线程阻塞时 handler 延至就绪后投递, 登记);
     * 永不重启面 kind5/10/11/13 与无 SA_RESTART 照 EINTR。
     * 旧面一律 EINTR 唤醒, SA_RESTART/SIG_IGN 的 sibling
     * 等待被误打断。 */
    { int i;
      for (i = 0; i < UK_NWAIT; i++) {
          uk_waiter *w = &k->waiters[i];
          if (!w->used || w->pid != p->pid || w->kind == 6) continue;
          if (p->blocked & (1ull << (sig - 1))) continue;
          if (w->kind == 4 && sig == 17) continue; /* wait4 由子退出唤醒 */
          if (p->handler[sig] == 1 && sig != 9 && sig != 19)
              continue; /* SIG_IGN 不打断 */
          if (p->handler[sig] > 1 &&
              (p->sa_flags[sig] & 0x10000000ull) &&
              (w->kind == 1 || w->kind == 2 || w->kind == 3 ||
               w->kind == 4 || w->kind == 8 || w->kind == 9 ||
               w->kind == 12 || w->kind == 14))
              continue; /* SA_RESTART 可重启面继续等待
                           (14=DRM 事件读 gpu phase132) */
          uk_wake_tid(k, w->tid, -UK_EINTR, w->depth, w->pid);
          w->used = 0;
      } }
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
/* 进程退出: zombie + SIGCHLD + 唤醒 wait4 + 关 fd + 子进程过继
 * init 收养 (uk_init_on_proc_exit: 孤儿/会话首领/自动回收)。 */
static void uk_proc_exit(uk_kernel *k, uk_proc *p, int status) {
    if (p->state == 3) return;
    uk_sig_frames_clear(p);
    p->state = 3; p->exit_status = status;
    uk_init_on_proc_exit(k, p);
    uk_extra_on_proc_exit(k, p->pid);
    uk_lock_drop_posix_pid(k, p->pid); /* phase57 POSIX 锁兜底 */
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
/* waiter 服务单趟: 数据/子进程状态就绪时 copy-out 并排队唤醒。 */
static void uk_service_waiters_once(uk_kernel *k) {
    int i;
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
                if (t->in_len || t->master_open <= 0) {
                    uint32_t n = uk_ring_get(t->inq, sizeof(t->inq),
                        &t->in_head, &t->in_len, w->mem + w->buf, w->len);
                    uk_wake_tid(k, w->tid, (int32_t)n, w->depth, w->pid); w->used = 0;
                }
            } else if (t->out_len || t->slave_open <= 0) {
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
            uint32_t space = UK_PIPE_CAP - pp->len;
            if (pp->readers <= 0) {
                uk_proc *wp = uk_proc_find(k, w->pid);
                w->used = 0;
                if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
                uk_wake_tid(k, w->tid, -UK_EPIPE, w->depth, w->pid);
            } else if (space && (w->len > UK_PIPE_CAP ||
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
            uint32_t space = UK_PIPE_CAP - pp->len;
            if (pp->readers <= 0) {
                uk_proc *wp = uk_proc_find(k, w->pid);
                w->used = 0;
                if (wp) uk_sig_send(k, wp, 13); /* SIGPIPE */
                uk_wake_tid(k, w->tid, -UK_EPIPE, w->depth, w->pid);
            } else if (space >= w->len ||
                       (w->len > UK_PIPE_CAP && space)) {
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
            uint32_t space = UK_PIPE_CAP - pp->len;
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
            uint32_t space = UK_PIPE_CAP - pp->len;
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
                if (skind == 0 && sidx < UK_NFILE) {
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
                        if (skind != 2 || w->iov[1][1]) {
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
                    if (tidx >= UK_NFILE || off >= UK_FILE_MAX) {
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
                if (tkind == 2 && tidx >= UK_NTTY) err = -UK_EINVAL;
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
             * options=0/sock 满 kind9, sibling 永不唤醒。 */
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
            if (skind == 0 && sidx < UK_NFILE) {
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
            uint32_t space = UK_PIPE_CAP - pp->len;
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
                    uint32_t avail = skind == 2 ? t->in_len
                                                : t->out_len;
                    if (avail) {
                        if (n > avail) n = avail;
                        moved = skind == 2
                            ? uk_ring_get(t->inq, sizeof(t->inq),
                                          &t->in_head,
                                          &t->in_len, bounce, n)
                            : uk_ring_get(t->outq,
                                          sizeof(t->outq),
                                          &t->out_head,
                                          &t->out_len, bounce, n);
                    } else if ((skind == 2 &&
                                t->master_open <= 0) ||
                               (skind == 4 &&
                                t->slave_open <= 0))
                        err = -UK_EIO;
                    else wait_src = 1;
                } else err = -UK_EINVAL;
                if (!wait_src) {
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
            int j;
            for (j = 0; j < UK_NPROC; j++) {
                uk_proc *c = &k->procs[j];
                int st = -1;
                if (!c->used || c->ppid != w->pid) continue;
                /* phase9: wait_pid 为等待者视图值, 回值同视图
                 * (等待者在 ns 内比 ns_pid, ns 外比全局 pid) */
                { uk_proc *wp = uk_proc_find(k, w->pid);
                  uint32_t cid = wp && wp->ns_pid
                                 ? uk_view_pid(c) : c->pid;
                  if (w->wait_pid > 0 && (int32_t)cid != w->wait_pid)
                      continue; }
                if (w->wait_pid < -1 && (int32_t)c->pgid != -w->wait_pid) continue;
                if (c->state == 3) st = c->exit_status;
                else if (c->state == 2 && (w->options & 2) && !c->stop_reported) {
                    st = 0x7f | (c->stop_sig << 8); c->stop_reported = 1;
                } else if (c->state == 1 && (w->options & 8) && !c->cont_reported) {
                    st = 0xffff; c->cont_reported = 1;
                }
                if (st >= 0) {
                    if (w->status_addr)
                        memcpy(w->mem + w->status_addr, &st, 4);
                    { uk_proc *wp = uk_proc_find(k, w->pid);
                      uk_wake_tid(k, w->tid,
                                  (int32_t)(wp && wp->ns_pid
                                            ? uk_view_pid(c) : c->pid),
                                  w->depth, w->pid); }
                    if (c->state == 3) c->used = 0;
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
                   w->pid == k->cur_pid) {
            /* syscall_fail phase35: sibling 线程阻塞 unix connect
             * 满队列 waiter 完成面 (uk_sock.inc 实现)。旧面 kind9
             * 无服务分支, 无 sibling 时靠宿主重放、sibling 时交
             * 调度器后永不唤醒。只服务同进程 waiter: 他进程
             * waiter 靠宿主重放自完成, 在此代完成会使其重放
             * connect 撞 EISCONN 且唤醒跨进程丢失 (实测)。 */
            uk_sock_connect_waiter_service(k, w);
        } else if (w->kind == 5) {
            /* ppoll: 复查就绪 (用 waiter 所属进程 fd 表) */
            uk_proc *p = uk_proc_find(k, w->pid);
            uint32_t j, ready = 0;
            if (!p) { w->used = 0; continue; }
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
                    if (!p->fds[fi].used) {
                        is[0] = is[1] = 1; is[2] = 0;
                    } else {
                        rev = uk_poll_rev(k, &p->fds[fi], NULL);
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
                    if (p->poll_mask_active) {
                        p->blocked = p->poll_saved_mask;
                        p->poll_mask_active = 0;
                    }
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
                if (pfd >= 0 && pfd < UK_NFD && p->fds[pfd].used)
                    rev = uk_poll_rev(k, &p->fds[pfd], NULL);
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
                if (p->poll_mask_active) {
                    p->blocked = p->poll_saved_mask;
                    p->poll_mask_active = 0;
                }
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
}
static int uk_waiter_add(uk_kernel *k, uk_arm64_thread_ctx *ctx, int kind) {
    int i;
    for (i = 0; i < UK_NWAIT; i++) if (!k->waiters[i].used) {
        uk_waiter *w = &k->waiters[i];
        memset(w, 0, sizeof(*w));
        w->used = 1; w->kind = kind; w->depth = k->run_depth;
        w->tid = ctx ? ctx->tid : k->cur_pid; w->pid = k->cur_pid;
        w->obj = k->block_req.obj; w->buf = k->block_req.buf;
        w->len = k->block_req.len; w->mem = k->mem;
        w->wait_pid = k->block_req.wait_pid;
        w->options = k->block_req.options;
        w->status_addr = k->block_req.status_addr;
        w->poll_addr = k->block_req.poll_addr;
        w->poll_nfds = k->block_req.poll_nfds;
        memcpy(w->iov, k->block_req.iov, sizeof(w->iov));
        w->iovcnt = k->block_req.iovcnt; /* phase85 writev 快照 */
        w->deadline_ms = ((kind == 5 || kind == 10 || kind == 11 ||
                          kind == 12) &&
                          k->block_req.timeout_ms >= 0)
            ? uk_wall_ms() + k->block_req.timeout_ms : -1;
        return 0;
    }
    return -1;
}

/* ---- TTY 行规程 ---- */
#define UK_TC_ICRNL 0x100u
#define UK_TC_OPOST 0x1u
#define UK_TC_ONLCR 0x2u
#define UK_TC_ISIG 0x1u
#define UK_TC_ICANON 0x2u
#define UK_TC_ECHO 0x8u
#define UK_TC_ECHOE 0x10u
#define UK_TC_TOSTOP 0x100u
#define UK_TC_NOFLSH 0x80u
#define UK_TC_IXON 0x400u
static void uk_tty_default_tio(uk_tty *t) {
    memset(&t->tio, 0, sizeof(t->tio));
    t->tio.iflag = 0x100 | 0x2 | 0x10 | UK_TC_IXON;      /* ICRNL BRKINT INPCK 近似 */
    t->tio.oflag = UK_TC_OPOST | UK_TC_ONLCR;
    t->tio.cflag = 0x30 | 0x80;             /* CS8 CREAD */
    t->tio.lflag = UK_TC_ISIG | UK_TC_ICANON | UK_TC_ECHO | UK_TC_ECHOE | 0x8000u;
    /* cc: VINTR3 VQUIT28 VERASE127 VKILL21 VEOF4 VTIME0 VMIN1
     *     VSTART17 VSTOP19 VSUSP26 VEOL0 VREPRINT18 VDISCARD15 VWERASE23 VLNEXT22 */
    t->tio.cc[0] = 3; t->tio.cc[1] = 28; t->tio.cc[2] = 127;
    t->tio.cc[3] = 21; t->tio.cc[4] = 4; t->tio.cc[5] = 0;
    t->tio.cc[6] = 1; t->tio.cc[8] = 17; t->tio.cc[9] = 19;
    t->tio.cc[10] = 26; t->tio.cc[12] = 18; t->tio.cc[13] = 15;
    t->tio.cc[14] = 23; t->tio.cc[15] = 22;
    t->ws_row = 24; t->ws_col = 80;
}
static void uk_tty_echo(uk_kernel *k, uk_tty *t, const uint8_t *src, uint32_t n) {
    if (t->console) {
        if (n > 2048) n = 2048;
        k->out_used += n;
        if (uk_out_sink) uk_out_sink(uk_out_opaque, 1, (const char *)src, n);
        else { fwrite(src, 1, n, stdout); fflush(stdout); }
    } else {
        if (uk_ring_put(t->outq, sizeof(t->outq), &t->out_head, &t->out_len, src, n))
            t->out_gen++;   /* epoll ET drain+refill 边沿 */
    }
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
    for (i = 0; i < n; i++) {
        uint8_t c = src[i];
        int onlcr = (t->tio.oflag & UK_TC_OPOST) &&
                    (t->tio.oflag & UK_TC_ONLCR) && c == '\n';
        if (!t->console &&
            sizeof(t->outq) - t->out_len < (uint32_t)(onlcr ? 2 : 1))
            break;
        if (onlcr) {
            uint8_t cr = '\r';
            uk_tty_echo(k, t, &cr, 1);
        }
        uk_tty_echo(k, t, &c, 1);
        done++;
    }
    if (done) uk_fd_owner_notify(k, UK_FD_PTY_MASTER,
                                  (int)(t - k->ttys), 0);
    uk_service_waiters(k);
    return (int32_t)done;
}
/* master 写 / console 输入: 行规程处理后入 slave 可读队列。
 * distro phase80: 回已消费字节数。旧面无条件消费 n, inq(4096)/
 * linebuf 满后字节静默丢弃而 master 写者以为写成 (粘贴大段输入
 * 截断无报错)。现 raw 模式 inq 满、canonical 已提交行填满 inq
 * 时停在未消费字节前回短计数, 零消费由调用方处置 EAGAIN/阻塞
 * kind8; canonical 单行超 4095 的 excess 按 Linux 行规程丢弃
 * 并消费 (行截断 4095+NL, 不阻塞写者等读者读未提交行)。 */
static uint32_t uk_tty_input(uk_kernel *k, uk_tty *t, const uint8_t *src, uint32_t n) {
    uint32_t i, in0 = t->in_len, out0 = t->out_len;
    for (i = 0; i < n; i++) {
        uint8_t c = src[i];
        if ((t->tio.iflag & UK_TC_ICRNL) && c == '\r') c = '\n';
        if (t->tio.lflag & UK_TC_ISIG) {
            int sig = 0;
            if (c == t->tio.cc[0] && c) sig = 2;        /* VINTR ^C */
            else if (c == t->tio.cc[1] && c) sig = 3;   /* VQUIT ^\ */
            else if (c == t->tio.cc[10] && c) sig = 20; /* VSUSP ^Z */
            if (sig) {
                if (t->tio.lflag & UK_TC_ECHO) {
                    uint8_t e[2] = { '^', (uint8_t)(c + 64) };
                    uk_tty_echo(k, t, e, 2);
                    if (sig != 20) { uint8_t nl = '\n'; uk_tty_echo(k, t, &nl, 1); }
                }
                if (!(t->tio.lflag & UK_TC_NOFLSH)) {
                    t->line_len = 0; t->in_len = 0; t->in_head = 0;
                }
                if (t->fg_pgrp > 0) uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, sig);
                uk_service_waiters(k);
                continue;
            }
        }
        if ((t->tio.iflag & UK_TC_IXON) && c == t->tio.cc[9] && c) {
            t->out_stopped = 1; continue;          /* VSTOP ^S 暂停输出 */
        }
        if ((t->tio.iflag & UK_TC_IXON) && c == t->tio.cc[8] && c) {
            t->out_stopped = 0; uk_service_waiters(k); continue; /* VSTART ^Q */
        }
        if (t->tio.lflag & UK_TC_ICANON) {
            if (c == t->tio.cc[14] && c) {         /* VWERASE ^W 删词 */
                while (t->line_len && t->linebuf[t->line_len-1] == ' ')
                    t->line_len--;
                while (t->line_len && t->linebuf[t->line_len-1] != ' ')
                    t->line_len--;
                continue;
            }
            if (c == t->tio.cc[4] && c) {          /* VEOF ^D: 提交当前行 */
                if (t->line_len && sizeof(t->inq) - t->in_len < t->line_len)
                    break; /* inq 装不下整行: 不消费 ^D, 短写重试 */
                if (!t->line_len && t->in_len >= sizeof(t->inq)) break;
                if (t->line_len) {
                    uk_ring_put(t->inq, sizeof(t->inq), &t->in_head,
                                &t->in_len, t->linebuf, t->line_len); t->in_gen++;
                    t->line_len = 0;
                } else {
                    /* 空行 ^D: 读返回 0 的 EOF 标记用一字节 0x04 占位,
                     * slave read 见行首 EOF 标记返回 0 并消费。 */
                    uint8_t eof = 0x04;
                    uk_ring_put(t->inq, sizeof(t->inq), &t->in_head,
                                &t->in_len, &eof, 1); t->in_gen++;
                }
                uk_service_waiters(k);
                continue;
            }
            if ((c == t->tio.cc[2] && c) || c == 8) {   /* VERASE */
                if (t->line_len) {
                    t->line_len--;
                    if (t->tio.lflag & UK_TC_ECHO) {
                        const uint8_t bs[3] = { 8, ' ', 8 };
                        uk_tty_echo(k, t, bs, 3);
                    }
                }
                continue;
            }
            if (c == t->tio.cc[3] && c) {          /* VKILL ^U */
                while (t->line_len) {
                    t->line_len--;
                    if (t->tio.lflag & UK_TC_ECHO) {
                        const uint8_t bs[3] = { 8, ' ', 8 };
                        uk_tty_echo(k, t, bs, 3);
                    }
                }
                continue;
            }
            if (c == '\n' && sizeof(t->inq) - t->in_len <
                    t->line_len + (t->line_len < 4095 ? 1u : 0u))
                break; /* 整行装不下 inq: 不消费 NL, 短写重试 */
            if (c != '\n' && t->line_len < 4095 &&
                t->in_len + t->line_len >= sizeof(t->inq))
                break; /* 已提交行填满 inq: 未消费字节留给重试 */
            if (t->tio.lflag & UK_TC_ECHO) uk_tty_echo(k, t, &c, 1);
            if (t->line_len < 4095 || c == '\n')
                t->linebuf[t->line_len++] = c;
            if (c == '\n') {
                uk_ring_put(t->inq, sizeof(t->inq), &t->in_head,
                            &t->in_len, t->linebuf, t->line_len); t->in_gen++;
                t->line_len = 0;
                uk_service_waiters(k);
            }
        } else {
            if (t->in_len >= sizeof(t->inq)) break; /* raw inq 满短写 */
            if (t->tio.lflag & UK_TC_ECHO) uk_tty_echo(k, t, &c, 1);
            uk_ring_put(t->inq, sizeof(t->inq), &t->in_head,
                        &t->in_len, &c, 1); t->in_gen++;
            uk_service_waiters(k);
        }
    }
    /* lk23: slave 可读增长通知 slave owner, echo 使 master
     * 可读增长通知 master owner (canonical 未提交行不发)。 */
    if (t->in_len > in0)
        uk_fd_owner_notify(k, UK_FD_PTY_SLAVE, (int)(t - k->ttys), 0);
    if (t->out_len > out0)
        uk_fd_owner_notify(k, UK_FD_PTY_MASTER, (int)(t - k->ttys), 0);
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
    uk_tty *t = &k->ttys[0];
    int fd;
    memset(t, 0, sizeof(*t));
    t->used = 1; t->console = 1; t->master_open = 1; t->slave_open = 3;
    /* rootfs-boot phase8: boot 会话 PID1 时 fg/session 同 ns 视图 */
    t->fg_pgrp = k->procs[0].ns_pid ? (int)k->procs[0].ns_pid : 1000;
    t->session = t->fg_pgrp;
    uk_tty_default_tio(t);
    k->console_tty = 0;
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
        f->used = 1; f->kind = UK_FD_PTY_SLAVE; f->obj = 0;
        f->flags = fd == 0 ? 0 : 1;
        f->ctx = k->pol ? uk_label_for_path(k->pol, "/dev/tty") : 0;
        f->file = 0; f->ofd = -1; f->gen = ++k->fd_gen_ctr;
    }
    k->procs[0].ctty = 0;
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
        uk_automount_idle_sweep(k);
        { int64_t now = uk_mono_ns();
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
        } else {
            if (uk_host_join(host, sizeof(host), base, rest[0] ? rest : "/"))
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
static int uk_hostfile_alloc(uk_kernel *k, const char *guest,
                             const char *host, int hostfd, int is_dir) {
    int i;
    if (strlen(guest) >= UK_PATH_CAP) return -1; /* phase25 不截断 */
    for (i = 0; i < UK_NHOSTF; i++) if (!k->hostfiles[i].used) {
        uk_hostfile *h = &k->hostfiles[i];
        memset(h, 0, sizeof(*h));
        h->used = 1; h->hostfd = hostfd; h->is_dir = is_dir;
        h->readonly = 1;
        snprintf(h->guest, sizeof(h->guest), "%s", guest);
        snprintf(h->host, sizeof(h->host), "%s", host ? host : "");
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
/* 目录条目快照: host 目录 + memfs 前缀 + 设备/proc 合成项合并。 */
static void uk_dir_snapshot(uk_kernel *k, uk_hostfile *h, const char *guest) {
    char mpath[UK_PATH_CAP]; size_t gl; uint32_t i;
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
    for (i = 0; i < UK_NFILE; i++) {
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
    if (!strcmp(guest, "/dev")) {
        uk_dir_add(h, "null", 2, 100); uk_dir_add(h, "zero", 2, 101);
        uk_dir_add(h, "full", 2, 102); uk_dir_add(h, "tty", 2, 103);
        uk_dir_add(h, "ptmx", 2, 104); uk_dir_add(h, "console", 2, 105);
        uk_dir_add(h, "pts", 4, 106);
        uk_dir_add(h, "stdin", 10, 107); uk_dir_add(h, "stdout", 10, 108);
        uk_dir_add(h, "stderr", 10, 109);
        uk_dir_add(h, "random", 2, 110); uk_dir_add(h, "urandom", 2, 111);
    }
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
    }
    if (!strcmp(guest, "/")) {
        uk_dir_add(h, "proc", 4, 400); uk_dir_add(h, "sys", 4, 401);
        uk_dir_add(h, "dev", 4, 402); uk_dir_add(h, "tmp", 4, 403);
    }
    { /* /proc/self/fd 与 /proc/<pid>/fd: 数值 fd 条目 (closefrom/ttyname)
       * phase17: fdinfo 目录同枚举 (普通文件形 type8, fd 为链接10) */
      const char *rest = NULL; uk_proc *q = NULL; int is_fdi = 0;
      if (!strcmp(guest, "/proc/self/fd") ||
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
              "smaps", "uid_map", "gid_map", "setgroups" };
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
        return 0;
    }
    if (!strcmp(leaf, "cwd")) {
        const char *c = q->pid == k->cur_pid ? k->cwd : q->cwd;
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
        if (o + l > sizeof(p->cmdline)) break;
        memcpy(p->cmdline + o, s, l);
        o += l;
    }
    p->cmdline_len = (uint32_t)o;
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
           !strcmp(guest, "/proc/sys/fs/file-max");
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
      else return -UK_EROFS;
      if (end == tmp || *end || v < lo || v > hi) return -UK_EINVAL;
      *slot = (int32_t)v;
      return (int32_t)n; }
}

/* procfs 生成内容 (open 时快照, <=8KiB)。返回长度或 -1 非生成文件。
 * 网络视图/DNS 面委托 uk_netview_gen (接线点 3/6)。 */
static int uk_procfs_gen(uk_kernel *k, const char *guest, char *out,
                         size_t cap) {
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
              f->off, f->flags, 650ull + (unsigned long long)fdi);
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
        if (!strcmp(leaf, "file-nr")) {
            uk_sysctl_defaults(k);
            for (j = 0; j < UK_NFD; j++) if (k->ofds[j].used) used++;
            return snprintf(out, cap, "%u\t0\t%d\n", used,
                            k->sysctl_file_max);
        }
        if (!strcmp(leaf, "inode-nr")) {
            if (k->files)
                for (j = 0; j < UK_NFILE; j++)
                    if (k->files[j].used) used++;
            return snprintf(out, cap, "%u\t%d\n", used, UK_NFILE);
        }
        return -1;
    }
    if (!strcmp(guest, "/proc/cmdline"))
        return snprintf(out, cap, "ukernel rootfs=%s console=tty0\n",
                        k->rootfs_host[0] ? "overlay" : "memfs");
    if (!strcmp(guest, "/proc/cpuinfo")) {
        /* phase70: processor 数与 online 集同源 (默认 1 核
         * 输出与旧版逐字一致) */
        int n = 0; unsigned ci;
        for (ci = 0; ci < uk_guest_cpus && n >= 0 && (size_t)n < cap; ci++)
            n += snprintf(out + n, cap - (size_t)n,
                "processor\t: %u\nmodel name\t: ARMv8 Processor rev 0 (v8l)\n"
                "Features\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics\n"
                "CPU architecture: 8\nHardware\t: ukernel arm64-v8a%s%s\n"
                "ukernel_cpuinfo\t: guest-simulated-profile (NOT host hardware; "
                "single-core generic ARMv8; real SoC/CPU/GPU via SeltranShell sysinfo/cpu)\n%s",
                ci, uk_guest_chip ? " chip=" : "",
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
                    "PPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\n");
            if (!strcmp(leaf, "cmdline"))
                return snprintf(out, cap, "/sbin/init") + 1;
            if (!strcmp(leaf, "stat"))
                return snprintf(out, cap,
                    "1 (init) S 0 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 0 0\n");
            if (!strcmp(leaf, "comm"))
                return snprintf(out, cap, "init\n");
            return -1;
        }
        if (!q) return -1;
        if (!strcmp(leaf, "status"))
            return snprintf(out, cap,
                "Name:\t%s\nState:\t%s\nTgid:\t%u\nPid:\t%u\nPPid:\t%u\n"
                "Uid:\t%u\t%u\t%u\t%u\nGid:\t%u\t%u\t%u\t%u\n"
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
                uk_thread_count(k, q));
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
        if (!strcmp(leaf, "comm"))
            return snprintf(out, cap, "%s\n",
                            uk_thread_comm(k, p, q, tid_view));
        if (!strcmp(leaf, "uid_map"))   /* phase10 */
            return snprintf(out, cap, "%s", q->uid_map);
        if (!strcmp(leaf, "gid_map"))
            return snprintf(out, cap, "%s", q->gid_map);
        if (!strcmp(leaf, "setgroups"))
            return snprintf(out, cap, "%s\n",
                            q->setgroups_deny ? "deny" : "allow");
        if (!strcmp(leaf, "maps") || !strcmp(leaf, "smaps")) {
            /* EXEC-PATH-fix 审计: maps 此前恒 ENOENT; 现按 maps
             * 表生成, 路径名只给 guest exe/[stack], 无宿主路径。 */
            int n = 0, mi;
            for (mi = 0; mi < UK_NMAP && n >= 0 && (size_t)n < cap; mi++) {
                uk_mmap_region *m = &k->maps[mi];
                const char *pn = "";
                char exe_g[UK_PATH_CAP];
                if (!m->used || !m->len) continue;
                if (m->file == -2 &&
                    m->addr + m->len >= UK_MEM - (1u << 20))
                    pn = "[stack]";
                else if (m->file == -2 && m->addr < k->memused) {
                    uk_sanitize_guest_path(k,
                        q->exe[0] ? q->exe : "/bin/uksh",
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
    if (uk_netview_is_dir(k, guest)) return 1; /* 接线点 4/6 */
    if (uk_secore_is_dir(k, guest)) return 1; /* SELinux 本体 */
    if (uk_sys_module_is_dir(k, guest)) return 1; /* phase24 */
    if (!strcmp(guest, "/") || !strcmp(guest, "/proc") ||
        !strcmp(guest, "/sys") || !strcmp(guest, "/dev") ||
        !strcmp(guest, "/dev/pts") || !strcmp(guest, "/tmp") ||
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
        !strcmp(guest, "/sys/devices/system/cpu"))
        return 1;
    if (!strncmp(guest, "/sys/devices/system/cpu/cpu", 27) &&
        guest[27] >= '0' && guest[27] <= '9') {
        const char *rest = guest + 27; unsigned v = 0;
        while (*rest >= '0' && *rest <= '9')
            v = v * 10 + (unsigned)(*rest++ - '0');
        if (!*rest && v < uk_guest_possible_cpus()) return 1;
    }
    if (!strncmp(guest, "/proc/", 6) && atoi(guest + 6) > 0) {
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
    if (uk_proc_task_form(guest)) { /* phase15 task/<tid>[/fd] */
        uint32_t tv; const char *lf;
        if (uk_proc_task_parse(k, guest, &tv, &lf) &&
            (!lf[0] || !strcmp(lf, "fd") ||
             !strcmp(lf, "ns") || /* phase26 */
             !strcmp(lf, "fdinfo"))) /* phase17 */
            return 1;
    }
    { int mi; /* guest phase18: 挂载点本身恒为目录 (tmpfs 上层
       * 隐藏 memfs 占位后 host_resolve 回 -2, 此前叠挂载到
       * tmpfs 挂载点恒 ENOENT) */
      for (mi = 0; mi < UK_NMOUNT; mi++)
          if (uk_mount_live(k, &k->mounts[mi]) &&
              !strcmp(k->mounts[mi].guest, guest))
              return 1; }
    uk_memfs_path(k, guest, mpath, sizeof(mpath));
    if (!strcmp(mpath, "/")) return 1; /* 根恒目录 (含 phase8
                                        * pivot 旧根 put_old 映射) */
    fi = uk_file_find(k, mpath);
    if (fi >= 0 && (k->files[fi].mode & 0170000u) == 0040000u) return 1;
    gl = strlen(mpath);
    for (i = 0; i < UK_NFILE; i++)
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
    if (!strncmp(guest, "/proc/self/fd/", 14)) {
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
        snprintf(out, cap, "/dev/pts/%d", f->obj); return 0;
    case UK_FD_PTY_MASTER:
        snprintf(out, cap, "/dev/ptmx"); return 0;
    case UK_FD_PIPE:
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
            snprintf(out, cap, "%s", k->hostfiles[f->obj].guest);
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
        if (f->file < UK_NFILE && k->files[f->file].used) {
            const char *mp = k->files[f->file].path;
            uk_proc *p = uk_cur_proc(k);
            size_t rl = strlen(p->root_prefix);
            if (rl > 1 && !strncmp(mp, p->root_prefix, rl) &&
                mp[rl] == '/')
                mp += rl;
            snprintf(out, cap, "%s", mp);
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
static int32_t uk_f_open(uk_kernel *k, const char *guest, uint32_t flags) {
    int fd;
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
          if ((flags & 3u) && !(flags & 0x200000u))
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
          /* aarch64 O_DIRECTORY=0x4000 (DN1 纠正 x86 值) */
          if ((flags & UK_O_DIRECTORY) && tab[srcfd].kind != UK_FD_DIR)
              return -UK_ENOTDIR;
          *f = tab[srcfd];
          if (flags & 0x80000u) f->flags |= 0x80000u;
          else f->flags &= ~0x80000u;
          uk_fd_obj_ref(k, f, 1);
          if (f->ofd >= 0) k->ofds[f->ofd].ref++;
          return fd;
      } }
    /* 设备节点 */
    /* guest phase14: 合成设备面 nodev 同判 (bind nodev 盖
     * /dev 时 /dev/null 等 EACCES; O_PATH 照常) */
    if (!(flags & 0x200000u) && uk_mount_nodev_check(k, guest) &&
        (!strcmp(guest, "/dev/null") || !strcmp(guest, "/dev/zero") ||
         !strcmp(guest, "/dev/full") || !strcmp(guest, "/dev/random") ||
         !strcmp(guest, "/dev/urandom") || !strcmp(guest, "/dev/ptmx") ||
         !strcmp(guest, "/dev/tty") || !strcmp(guest, "/dev/console") ||
         !strncmp(guest, "/dev/pts/", 9)))
        return -UK_EACCES;
    if (!strcmp(guest, "/dev/null") || !strcmp(guest, "/dev/zero") ||
        !strcmp(guest, "/dev/full") || !strcmp(guest, "/dev/random") ||
        !strcmp(guest, "/dev/urandom")) {
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_DEVNULL; f->flags = flags; f->ofd = -1;
        /* init-boot phase2: random=3 (1:8) urandom=4 (1:9) */
        f->dev = !strcmp(guest, "/dev/zero") ? 1 :
                 !strcmp(guest, "/dev/full") ? 2 :
                 !strcmp(guest, "/dev/random") ? 3 :
                 !strcmp(guest, "/dev/urandom") ? 4 : 0;
        f->ctx = uk_label_for_path(k->pol, guest);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!strcmp(guest, "/dev/ptmx")) {
        int i;
        for (i = 0; i < UK_NTTY; i++) if (!k->ttys[i].used) break;
        if (i == UK_NTTY) return -UK_ENOSPC;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        memset(&k->ttys[i], 0, sizeof(uk_tty));
        k->ttys[i].used = 1; k->ttys[i].locked = 1;
        k->ttys[i].master_open = 1; k->ttys[i].fg_pgrp = -1;
        uk_tty_default_tio(&k->ttys[i]);
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_MASTER; f->obj = i;
        f->flags = flags | 2; f->ofd = uk_ofd_new_host(k); /* lk23 owner 面 */
        f->ctx = uk_label_for_path(k->pol, guest);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!strncmp(guest, "/dev/pts/", 9) && guest[9]) {
        int idx = atoi(guest + 9);
        uk_proc *p = uk_cur_proc(k);
        if (idx < 0 || idx >= UK_NTTY || !k->ttys[idx].used)
            return -UK_ENOENT;
        if (k->ttys[idx].locked) return -UK_EIO;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        k->ttys[idx].slave_open++;
        if (p->ctty < 0 && p->sid == p->pid && !(flags & 0x100u)) {
            p->ctty = idx;
            if (k->ttys[idx].fg_pgrp < 0)
                k->ttys[idx].fg_pgrp = (int)p->pgid;
            k->ttys[idx].session = (int)p->sid;
        }
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_SLAVE; f->obj = idx;
        f->flags = flags; f->ofd = uk_ofd_new_host(k); /* lk23 */
        f->ctx = uk_label_for_path(k->pol, guest);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!strcmp(guest, "/dev/tty") || !strcmp(guest, "/dev/console")) {
        uk_proc *p = uk_cur_proc(k);
        int idx = p->ctty >= 0 ? p->ctty : k->console_tty;
        if (idx < 0) return -UK_ENXIO;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
        k->ttys[idx].slave_open++;
        memset(f, 0, sizeof(*f));
        f->used = 1; f->kind = UK_FD_PTY_SLAVE; f->obj = idx;
        f->flags = flags; f->ofd = uk_ofd_new_host(k); /* lk23 */
        f->ctx = uk_label_for_path(k->pol, guest);
        f->gen = ++k->fd_gen_ctr;
        return fd;
    }
    if (!strcmp(guest, "/dev/stdin") || !strcmp(guest, "/dev/stdout") ||
        !strcmp(guest, "/dev/stderr")) {
        int src = !strcmp(guest, "/dev/stdin") ? 0 :
                  !strcmp(guest, "/dev/stdout") ? 1 : 2;
        if (!k->fds[src].used) return -UK_ENOENT;
        *f = k->fds[src];
        uk_fd_obj_ref(k, f, 1);
        if (f->ofd >= 0) k->ofds[f->ofd].ref++;
        return fd;
    }
    /* procfs 生成文件 */
    { char gen[8192]; int gl = uk_procfs_gen(k, guest, gen, sizeof(gen));
      /* 接线点 5/6: /etc 三件套写打开不拦截生成面, 回落 copy-up/memfs
       * (guest 改 resolv.conf 后读回自己写的内容); 生成文件
       * O_DIRECTORY 明确 ENOTDIR。 */
      if (gl >= 0 && (flags & UK_O_DIRECTORY)) return -UK_ENOTDIR;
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
      if (gl >= 0 && !((flags & 3) && !strncmp(guest, "/etc/", 5))) {
          if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
          int hi = uk_hostfile_alloc(k, guest, "", -1, 0);
          if (hi < 0) return -UK_ENOSPC;
          k->hostfiles[hi].gen = (uint8_t *)xmalloc((size_t)gl + 1);
          memcpy(k->hostfiles[hi].gen, gen, (size_t)gl);
          k->hostfiles[hi].gen_len = (uint32_t)gl;
          memset(f, 0, sizeof(*f));
          f->used = 1; f->kind = UK_FD_HOSTFILE; f->obj = hi;
          f->flags = flags; f->ofd = uk_ofd_new_host(k); /* phase57 */
          f->ctx = uk_label_for_path(k->pol, guest);
          f->gen = ++k->fd_gen_ctr;
          return fd;
      } }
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
    if (flags & UK_O_DIRECTORY) return -UK_ENOTDIR; /* aarch64 O_DIRECTORY=0x4000; O_DIRECT=0x10000 普通文件忽略 (DN1) */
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
              if (hop) {
                  /* 经上层链接到达下层/不存在目标 (phase22):
                   * 递归 -100 不再回落 openat 打开链接本身 (旧
                   * 悬空链接可读目标串)。写打开 rootfs 普通文件
                   * copy-up 目标; O_CREAT 悬空链接建目标文件;
                   * 其余 ENOENT (O_PATH 悬空同)。 */
                  int32_t fr = uk_f_open(k, cur, flags);
                  if (fr != -100) return fr;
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
              /* 经上层符号链接到达: 直接构造 memfs fd (回落 openat
               * 会按原链接路径打开链接本身, 故不能返回 -100) */
              if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase7 */
              memset(f, 0, sizeof(*f));
              f->used = 1; f->file = (uint32_t)fi; f->flags = flags;
              f->ctx = k->files[fi].ctx; f->ofd = uk_ofd_new(k, (uint32_t)fi);
              f->off = (flags & 0x400) ? k->files[fi].len : 0;
              if ((flags & 0x200) && (flags & 3) &&
                  !(flags & 0x200000u)) { /* O_PATH 忽略 O_TRUNC */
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
          break;
      }
      if (hop >= 8) return -UK_ELOOP; }
    /* rootfs host 文件 (只读; 写打开小文件 copy-up 到 memfs 由调用方) */
    { char host[1024]; int rc = uk_host_resolve(k, guest, host, sizeof(host), 1);
      struct stat st;
      if (rc == -3) return -UK_ELOOP;
      if (rc == 0 && stat(host, &st) == 0 && S_ISREG(st.st_mode)) {
          int hfd, hi;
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
        if (t->in_len) {
            /* EOF 标记: 行首 0x04 且 canonical -> 返回 0 */
            if ((t->tio.lflag & UK_TC_ICANON) &&
                t->inq[t->in_head] == 0x04) {
                uint8_t tmp;
                uk_ring_get(t->inq, sizeof(t->inq), &t->in_head,
                            &t->in_len, &tmp, 1);
                uk_service_waiters(k); /* phase83 */
                return 0;
            }
            { uint32_t got = n, i;
              if (got > t->in_len) got = t->in_len;
              if (t->tio.lflag & UK_TC_ICANON) {
                  /* 一次只返回一行 */
                  for (i = 0; i < got; i++)
                      if (t->inq[(t->in_head + i) % sizeof(t->inq)] == '\n') {
                          got = i + 1; break;
                      }
              }
              got = uk_ring_get(t->inq, sizeof(t->inq), &t->in_head,
                                &t->in_len, k->mem + buf, got);
              uk_service_waiters(k); /* phase83 腾空唤醒 master 写者 */
              return (int32_t)got; }
        }
        if (t->master_open <= 0) return 0;
        if (f->flags & 0x800u) return -UK_EAGAIN;
        if (!(t->tio.lflag & UK_TC_ICANON) && t->tio.cc[6] == 0)
            return 0;                       /* VMIN=0 VTIME=0 轮询 */
        k->block_req.kind = 2; k->block_req.obj = f->obj;
        k->block_req.buf = buf; k->block_req.len = n;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    }
    case UK_FD_PTY_MASTER: {
        uk_tty *t = &k->ttys[f->obj];
        if (t->packet && t->pkt_status) {
            uint8_t st = (uint8_t)t->pkt_status; t->pkt_status = 0;
            if (vm_write(k, buf, &st, 1)) return -UK_EFAULT;
            return 1;                    /* 状态变化单独投递 (batch-83) */
        }
        if (t->out_len && !t->out_stopped) {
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
    case 21: case 22: case 23: case 24: case 25: case 26:
        return uk_extra_write(k, fd, buf, n);
    case UK_FD_SOCK: case UK_FD_EVENTFD:
        return uk_sock_write(k, fd, buf, n);
    case UK_FD_DEVNULL:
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
        if (n && UK_PIPE_CAP - pp->len < n &&
            (n <= 4096 || (n <= UK_PIPE_CAP && !(f->flags & 0x800u)))) {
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
        put = uk_ring_put(pp->buf, UK_PIPE_CAP, &pp->head, &pp->len,
                          k->mem + buf, n);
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
        if (h->gen && uk_secore_writable(h->guest))
            return uk_secore_write(k, h, h->guest, k->mem + buf, n);
        /* Linux内核 phase4: sysctl 写面 (vm/hostname), 其余生成
         * 文件仍 EROFS 响亮拒绝不假成功。 */
        if (h->gen && uk_idmap_writable(h->guest))
            return uk_idmap_write(k, h->guest, k->mem + buf, n);
        if (h->gen && uk_sysctl_writable(h->guest))
            return uk_sysctl_write(k, h->guest, k->mem + buf, n);
        return -UK_EROFS; }
    default: return -UK_EINVAL;
    }
}
/* host/设备 stat 填充 (asm-generic 128B)。0 成功, -1 不适用。 */
static int uk_f_stat(uk_kernel *k, const char *guest, uint32_t buf,
                     int follow) {
    uint8_t st[128]; struct stat hs; char host[1024];
    uint32_t mode = 0; uint64_t size = 0, ino = 1;
    int have = 0;
    memset(st, 0, sizeof(st));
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
          return vm_write(k, buf, st, sizeof(st)) ? -UK_EFAULT : 0;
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
          return vm_write(k, buf, st, sizeof(st)) ? -UK_EFAULT : 0;
      } }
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
              mode = f->kind == UK_FD_PIPE ? 0010600u :
                     f->kind == UK_FD_SOCK ? 0140777u :
                     f->kind == UK_FD_DIR ? 0040755u :
                     f->kind == UK_FD_HOSTFILE ? 0100644u :
                     f->kind == UK_FD_FILE ? 0100644u : 0020620u;
              if (f->kind == UK_FD_FILE && f->file < UK_NFILE &&
                  k->files[f->file].used) {
                  if (k->files[f->file].mode & 0170000u)
                      mode = k->files[f->file].mode;
                  size = k->files[f->file].len;
              }
              ino = f->kind == UK_FD_PTY_SLAVE
                  ? 0x1000u + (uint32_t)f->obj : (uint64_t)srcfd + 1;
              have = 1;
          }
          uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
          uk_put32(st, 16, mode); uk_put32(st, 20, 1);
          uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
          uk_put64(st, 48, size); uk_put32(st, 56, 4096);
          uk_put64(st, 64, (size + 511) / 512);
          return vm_write(k, buf, st, sizeof(st)) ? -UK_EFAULT : 0;
      } }
    if (!strcmp(guest, "/dev/null") || !strcmp(guest, "/dev/zero") ||
        !strcmp(guest, "/dev/full") || !strcmp(guest, "/dev/random") ||
        !strcmp(guest, "/dev/urandom") || !strcmp(guest, "/dev/tty") ||
        !strcmp(guest, "/dev/ptmx") || !strncmp(guest, "/dev/pts/", 9)) {
        mode = 0020666u; have = 1;
        if (!strncmp(guest, "/dev/pts/", 9))
            ino = 0x1000u + (uint32_t)atoi(guest + 9); /* 与 fstat 同源 */
        uk_put64(st, 32, !strcmp(guest, "/dev/null") ? (1ull << 8) | 3 :
                 !strcmp(guest, "/dev/zero") ? (1ull << 8) | 5 :
                 !strcmp(guest, "/dev/full") ? (1ull << 8) | 7 :
                 !strcmp(guest, "/dev/random") ? (1ull << 8) | 8 :
                 !strcmp(guest, "/dev/urandom") ? (1ull << 8) | 9 :
                 !strcmp(guest, "/dev/tty") ? (5ull << 8) :
                 !strcmp(guest, "/dev/ptmx") ? (5ull << 8) | 2 :
                 (136ull << 8) | (uint32_t)atoi(guest + 9));
    } else if (uk_is_dir_guest(k, guest)) {
        mode = 0040755u; size = 4096; have = 1;
        { char mpath[UK_PATH_CAP]; int32_t fi;
          uk_memfs_path(k, guest, mpath, sizeof(mpath));
          fi = uk_file_find(k, mpath);
          if (fi >= 0 && (k->files[fi].mode & 0170000u)) {
              mode = k->files[fi].mode; ino = (uint64_t)(fi + 1);
              uk_put32(st, 24, k->files[fi].uid);
              uk_put32(st, 28, k->files[fi].gid);
          } else if (uk_host_resolve(k, guest, host, sizeof(host),
                                      follow) == 0 &&
                     (follow ? stat(host, &hs) : lstat(host, &hs)) == 0) {
              /* 第十九阶段线D: lstat(/bin) 此前恒 stat 跟随, merged-usr
               * 符号链接报目录模式; gcc driver realpath(argv0) 因此
               * 得 /bin/... 前缀错位, liblto_plugin.so 搜索失败。 */
              mode = (uint32_t)hs.st_mode; ino = (uint64_t)hs.st_ino;
              if (S_ISLNK(hs.st_mode)) size = (uint64_t)hs.st_size;
          } }
    } else {
        char gen[8192]; int gl = uk_procfs_gen(k, guest, gen, sizeof(gen));
        if (gl >= 0) { /* 接线点 6/6: etc 生成面 0644, proc/sys 0444 */
            /* phase5: 可写 sysctl 0644, 只读生成面 0444 同真内核 */
            mode = !strncmp(guest, "/etc/", 5) ||
                   uk_secore_writable(guest) ||
                   uk_sysctl_writable(guest) ||
                   uk_idmap_writable(guest) ? 0100644u : 0100444u;
            size = (uint64_t)gl; have = 1; }
        else if (uk_host_resolve(k, guest, host, sizeof(host), follow) == 0 &&
                 (follow ? stat(host, &hs) : lstat(host, &hs)) == 0) {
            mode = (uint32_t)hs.st_mode; size = (uint64_t)hs.st_size;
            ino = (uint64_t)hs.st_ino; have = 1;
            uk_put32(st, 24, (uint32_t)hs.st_uid);
            uk_put32(st, 28, (uint32_t)hs.st_gid);
            uk_put64(st, 72, (uint64_t)hs.st_atime);
            uk_put64(st, 88, (uint64_t)hs.st_mtime);
            uk_put64(st, 104, (uint64_t)hs.st_ctime);
            uk_put32(st, 20, (uint32_t)hs.st_nlink);
        }
    }
    if (!have) return -1;
    uk_put64(st, 0, 0x756b); uk_put64(st, 8, ino);
    uk_put32(st, 16, mode);
    if (!uk_e32(st + 20)) uk_put32(st, 20, 1);
    if (!uk_e32(st + 24) && !uk_e32(st + 28)) {
        uk_put32(st, 24, k->uid); uk_put32(st, 28, k->gid);
    }
    uk_put64(st, 48, size); uk_put32(st, 56, 4096);
    uk_put64(st, 64, (size + 511) / 512);
    return vm_write(k, buf, st, sizeof(st)) ? -UK_EFAULT : 0;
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
        return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
    }
    if (f->kind == UK_FD_SOCK || f->kind == UK_FD_EVENTFD ||
        f->kind == UK_FD_EPOLL)
        return uk_sock_ioctl(k, fd, cmd, arg);
    if (f->kind == UK_FD_PIPE) {
        if (cmd == 0x541bu) {               /* FIONREAD */
            uint8_t v[4];
            uk_put32(v, 0, k->pipes[f->obj].len);
            return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
        }
        return -UK_ENOTTY;
    }
    if (f->kind != UK_FD_PTY_MASTER && f->kind != UK_FD_PTY_SLAVE)
        return -UK_ENOTTY;
    { uk_tty *t = &k->ttys[f->obj]; uk_proc *p = uk_cur_proc(k);
      switch (cmd) {
      case 0x5401u: /* TCGETS */
          return vm_write(k, arg, (const uint8_t *)&t->tio, 36)
                 ? -UK_EFAULT : 0;
      case 0x5402u: case 0x5403u: case 0x5404u: /* TCSETS/W/F */
          if (uk_mem_check(k, arg, 36, 1)) return -UK_EFAULT;
          memcpy(&t->tio, k->mem + arg, 36);
          if (t->packet) t->pkt_status = 0x40; /* TIOCPKT_IOCTL */
          if (cmd == 0x5404u) { t->in_len = 0; t->in_head = 0; t->line_len = 0; }
          return 0;
      case 0x5413u: { /* TIOCGWINSZ */
          uint8_t v[8]; memset(v, 0, sizeof(v));
          memcpy(v, &t->ws_row, 2); memcpy(v + 2, &t->ws_col, 2);
          memcpy(v + 4, &t->ws_xpixel, 2); memcpy(v + 6, &t->ws_ypixel, 2);
          return vm_write(k, arg, v, 8) ? -UK_EFAULT : 0; }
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
          return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0; }
      case 0x540fu: { /* TIOCGPGRP */
          uint8_t v[4]; uk_put32(v, 0, (uint32_t)t->fg_pgrp);
          return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0; }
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
      case 0x540eu: /* TIOCSCTTY */
          if (p->sid != p->pid) return -UK_EPERM;
          p->ctty = f->obj; t->session = (int)p->sid;
          if (t->fg_pgrp < 0) t->fg_pgrp = (int)p->pgid;
          return 0;
      case 0x542au: /* TIOCNOTTY */
          if (p->ctty == f->obj) p->ctty = -1;
          return 0;
      case 0x80045430u: { /* TIOCGPTN */
          uint8_t v[4];
          if (f->kind != UK_FD_PTY_MASTER) return -UK_EINVAL;
          uk_put32(v, 0, (uint32_t)f->obj);
          return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0; }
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
          return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0; }
      case 0x540bu: /* TCFLSH */
          if (arg == 0 || arg == 2) { t->in_len = 0; t->line_len = 0; }
          if (arg == 1 || arg == 2) t->out_len = 0;
          return 0;
      case 0x5422u: /* TIOCGSID */
          { uint8_t v[4]; uk_put32(v, 0, (uint32_t)t->session);
            return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0; }
      case 0x5441u: { /* TIOCGPTPEER(flags): master 直接开 slave fd */
          int nfd;
          if (f->kind != UK_FD_PTY_MASTER) return -UK_EINVAL;
          if (t->locked) return -UK_EIO;
          nfd = uk_alloc_fd(k);
          if (nfd < 0) return -UK_EMFILE;
          t->slave_open++;
          memset(&k->fds[nfd], 0, sizeof(uk_fd));
          k->fds[nfd].used = 1; k->fds[nfd].kind = UK_FD_PTY_SLAVE;
          k->fds[nfd].obj = f->obj;
          k->fds[nfd].ofd = uk_ofd_new_host(k); /* lk23 owner 面 */
          k->fds[nfd].flags = 2u | (arg & (0x800u | 0x80000u | 0x100u));
          k->fds[nfd].ctx = f->ctx;
          k->fds[nfd].gen = ++k->fd_gen_ctr;
          if (p->ctty < 0 && p->sid == p->pid && !(arg & 0x100u)) {
              p->ctty = f->obj;
              if (t->fg_pgrp < 0) t->fg_pgrp = (int)p->pgid;
              t->session = (int)p->sid;
          }
          return nfd; }
      case 0x40045436u: /* TIOCSIG(sig): 发前台进程组 */
          if (arg < 1 || arg > 64) return -UK_EINVAL;
          if (t->fg_pgrp > 0)
              uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, (int)arg);
          return 0;
      case 0x540au: /* TCXONC: TCOOFF/TCOON/TCIOFF/TCION */
          if (arg == 0) t->out_stopped = 1;
          else if (arg == 1) { t->out_stopped = 0; uk_service_waiters(k); }
          else if (arg > 3) return -UK_EINVAL;
          return 0;
      case 0x5411u: { /* TIOCOUTQ: 输出队列字节 */
          uint8_t v[4];
          uk_put32(v, 0, f->kind == UK_FD_PTY_SLAVE ? t->out_len
                                                    : t->in_len);
          return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0; }
      case 0x5437u: /* TIOCVHANGUP */
          if (t->fg_pgrp > 0)
              uk_sig_send_pgrp(k, (uint32_t)t->fg_pgrp, 1);
          t->in_len = 0; t->line_len = 0;
          uk_service_waiters(k);
          return 0;
      default: return -UK_ENOTTY;
      } }
}

static int32_t uk_execve_sys(uk_kernel *k, const char *guest,
                             uint32_t argv_addr, uint32_t envp_addr);
/* 信号投递 (SVC 入口): handler 重定向 / 停止阻塞 / 默认终止。
 * 返回 1 表示本 syscall 不再执行 (ctx 已置 action/redir)。 */
static int uk_sig_deliver(uk_kernel *k, uk_arm64_thread_ctx *ctx) {
    uk_proc *p = uk_cur_proc(k);
    uint64_t *mp = uk_cur_sigmask(k, p);   /* per-thread mask */
    int sig;
    for (sig = 1; sig <= 64; sig++) {
        uint64_t bit = 1ull << (sig - 1);
        if (!(p->pending & bit)) continue;
        if ((*mp & bit) && sig != 9 && sig != 19) continue;
        p->pending &= ~bit;
        if (sig == 18) continue;                    /* SIGCONT 已处理 */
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
            base_sp = onstack ? p->alt_sp + p->alt_size : ctx->sp;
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
                uk_sigframe_build(k, frame, p, sig, ctx, onstack, restorer, *mp);
                ctx->x[0] = save_x0; ctx->pc = save_pc;
                snap->x[0] = (uint64_t)(int64_t)-UK_EINTR;
                snap->pc = save_pc + 4;
                uk_lock_wait_clear(k, p->pid, 0);
            } else
                uk_sigframe_build(k, frame, p, sig, ctx, onstack, restorer, *mp);
            memcpy(k->mem + frame_addr, frame, UK_SIGFRAME_SIZE);
            fr = &p->frames[p->frame_depth++];
            fr->used = 1; fr->sig = sig; fr->frame_addr = frame_addr;
            fr->mask = *mp; fr->snap = snap;
            *mp |= p->sa_mask[sig] |
                ((p->sa_flags[sig] & 0x40000000ull) ? 0 : bit); /* SA_NODEFER batch-87 */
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
        { int status = sig | ((sig == 3) ? 0x80 : 0);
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
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && uk_shadow_under(k->files[i].path, mp) &&
            strlen(pre) + strlen(k->files[i].path) >= UK_PATH_CAP)
            return -UK_ENAMETOOLONG;
    for (j = 0; j < uk_wh_n; j++)
        if (uk_shadow_under(uk_wh_paths[j], mp) &&
            strlen(pre) + strlen(uk_wh_paths[j]) >= UK_PATH_CAP)
            return -UK_ENAMETOOLONG;
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used && uk_shadow_under(k->files[i].path, mp)) {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s%s", pre, k->files[i].path);
            snprintf(k->files[i].path, UK_PATH_CAP, "%s", np);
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
    for (j = 0; j < UK_NFD; j++)
        if (k->fds[j].used && k->fds[j].kind == UK_FD_FILE &&
            k->fds[j].file == fi)
            return 1;
    for (i = 0; i < UK_NPROC; i++) {
        if (!k->procs[i].used) continue;
        for (j = 0; j < UK_NFD; j++)
            if (k->procs[i].fds[j].used &&
                k->procs[i].fds[j].kind == UK_FD_FILE &&
                k->procs[i].fds[j].file == fi)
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
    for (i = 0; i < UK_NFILE; i++)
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
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            !strncmp(k->files[i].path, pre, pl) &&
            k->files[i].path[pl] == '/') {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s", k->files[i].path + pl);
            snprintf(k->files[i].path, UK_PATH_CAP, "%s", np);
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
    for (i = 0; i < UK_NFILE; i++)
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
    for (i = 0; i < UK_NFILE; i++)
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
    for (i = 0; i < UK_NFILE; i++)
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
    for (i = 0; i < UK_NFILE; i++)
        if (k->files[i].used &&
            (!strcmp(k->files[i].path, mo) ||
             uk_rename_path_under(k->files[i].path, mo))) {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s%s", mn,
                     k->files[i].path + ol);
            snprintf(k->files[i].path, UK_PATH_CAP, "%s", np);
        }
    for (j = 0; j < uk_wh_n; j++)
        if (!strcmp(uk_wh_paths[j], mo) ||
            uk_rename_path_under(uk_wh_paths[j], mo)) {
            char np[UK_PATH_CAP];
            snprintf(np, sizeof(np), "%s%s", mn,
                     uk_wh_paths[j] + ol);
            snprintf(uk_wh_paths[j], UK_PERSIST_MAXPATH, "%s", np);
        }
    for (j = 0; j < UK_PERSIST_NTRACK; j++)
        if (uk_persist_tracks[j].used &&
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
        "/dev/stderr", "/dev/binder", "/dev/hwbinder",
        "/dev/vndbinder", "/dev/uk_gpu", "/dev/uk_periph",
        "/dev/uk_display", "/dev/input/event0", NULL
    };
    char buf[256];
    int i;
    if (strcmp(guest, "/proc") && strncmp(guest, "/proc/", 6) &&
        strcmp(guest, "/sys") && strncmp(guest, "/sys/", 5) &&
        strcmp(guest, "/dev") && strncmp(guest, "/dev/", 5))
        return 0;
    if (uk_is_dir_guest(k, guest)) return 1;
    if (uk_procfs_gen(k, guest, buf, sizeof(buf)) >= 0) return 1;
    for (i = 0; devs[i]; i++)
        if (!strcmp(guest, devs[i])) return 1;
    if (!strncmp(guest, "/dev/pts/", 9) && guest[9]) return 1;
    if (!strncmp(guest, "/proc/self/fd/", 14) && guest[14]) return 1;
    { /* phase16: thread-self/task fd 链接存在性同 self 口径 */
      int srcfd; uk_proc *q = uk_proc_fd_parse(k, guest, &srcfd);
      if (q && uk_proc_fd_tab(k, q)[srcfd].used) return 1; }
    { char tgt[UK_PATH_CAP];
      if (uk_proc_link_target(k, guest, tgt, sizeof(tgt)) == 0)
          return 1; }
    return 0;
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
        if (uk_mem_check(k, a0, 8, 2)) return -UK_EFAULT;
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
          memcpy(k->mem + a0, v, 8); }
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
        if (uk_is_dir_guest(k, path)) return -UK_EEXIST;
        if (uk_parent_missing(k, path)) return -UK_ENOENT;
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) >= 0) return -UK_EEXIST;
        if (!uk_persist_whiteouted(k, path) &&
            uk_persist_lower_exists(k, mpath)) return -UK_EEXIST;
        fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, path));
        if (fi < 0) return -UK_ENOSPC;
        uk_secore_fscreate_apply(k, fi);
        /* guest phase4: 子目录继承父 setgid 位 (属组已在
         * uk_file_new 继承), 继承链不断; umask 不清该位 */
        k->files[fi].mode = 0040000u | ((a2 & 0777) & ~k->umask_val) |
            (uk_parent_setgid(k, mpath, NULL) ? 02000u : 0u);
        (void)uk_persist_sync_idx(k, fi); /* 上层目录 (清 whiteout) */
        /* intercept phase40: 父目录 wx 位面 dac_override
         * (成功面, 失败 EEXIST/ENOENT/EROFS 不决策)。 */
        uk_parent_dac_hook(k, path, "mkdirat");
        return 0;
    }
    case 61: { /* getdents64(fd, buf, count) */
        uk_hostfile *h; uint32_t pos = 0;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].flags & 0x200000u) return -UK_EBADF; /* O_PATH */
        if (k->fds[a0].kind != UK_FD_DIR) return -UK_ENOTDIR;
        if (uk_mem_check(k, a1, a2, 2)) return -UK_EFAULT;
        h = &k->hostfiles[k->fds[a0].obj];
        while (k->fds[a0].off < h->nents) {
            uk_dirent_ent *en = &h->ents[k->fds[a0].off];
            uint32_t reclen = (19 + (uint32_t)strlen(en->name) + 1 + 7) & ~7u;
            uint8_t hdr[19];
            if (pos + reclen > a2) break;
            memset(hdr, 0, sizeof(hdr));
            uk_put64(hdr, 0, en->ino);
            uk_put64(hdr, 8, k->fds[a0].off + 1);
            hdr[16] = (uint8_t)(reclen & 0xff);
            hdr[17] = (uint8_t)(reclen >> 8);
            hdr[18] = en->type;
            memcpy(k->mem + a1 + pos, hdr, 19);
            memset(k->mem + a1 + pos + 19, 0, reclen - 19);
            memcpy(k->mem + a1 + pos + 19, en->name, strlen(en->name) + 1);
            pos += reclen;
            k->fds[a0].off++;
        }
        if (!pos && k->fds[a0].off < h->nents) return -UK_EINVAL;
        return (int32_t)pos;
    }
    case 49: { /* chdir(path) */
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path));
        if (e) return e;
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
        snprintf(k->cwd, sizeof(k->cwd), "%s", path);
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
        snprintf(k->cwd, sizeof(k->cwd), "%s",
                 k->hostfiles[k->fds[a0].obj].guest);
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
    uk_channel_arbitrate(UK_CD_DEVICE,
        UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
        "chroot", NULL);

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
        char bind_host[1024];
        int i, tgt_dir, tgt_exists, is_tmp = 0, bind_file = 0;
        uint32_t bind_size = 0;
        /* guest phase25: mount 须 CAP_SYS_ADMIN effective
         * (真内核 may_mount)。guest mount ns 为自有 userns
         * 模型 (CLONE_NEWUSER), 非 root guest 挂载属 ns 内
         * 面维持放行 (distro phase31 门禁口径); euid0 已
         * capset 清 effective 者显式放弃特权须拒, 此前无
         * DAC 检查照挂。SELinux 只放行不变。 */
        if (p->euid == 0 && !uk_has_cap(p, 21)) return -UK_EPERM;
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
            uk_cap_hook(k, "sys_admin", "mount"); /* phase13 */
            return 0;
        }
        if (a3 & 0x1000u) {                  /* MS_BIND (fstype 忽略) */
            char sp[UK_PATH_CAP]; struct stat st;
            if (!tgt_exists) return -UK_ENOENT;
            e = uk_resolve_path(k, (uint32_t)-100, src, sp, sizeof(sp));
            if (e) return e;
            if (uk_host_resolve(k, sp, bind_host, sizeof(bind_host), 1) != 0 ||
                stat(bind_host, &st) != 0)
                return -UK_ENOENT;
            if (!!S_ISDIR(st.st_mode) != !!tgt_dir) return -UK_ENOTDIR;
            if (S_ISREG(st.st_mode)) {
                if (st.st_size > (off_t)UK_FILE_MAX) return -UK_ENOSPC;
                bind_file = 1; bind_size = (uint32_t)st.st_size;
            }
        } else if (!strcmp(fst, "tmpfs") || !strcmp(fst, "proc") ||
                   !strcmp(fst, "sysfs") || !strcmp(fst, "devpts")) {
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
            /* shadow 模型 (见 uk_mount): 占位原内容保存, 源内容
             * 载入占位供 guest 读/写 copy-up 面一致; umount 恢复。
             * 载入失败回滚占位与槽位, 零副作用。 */
            char mp[UK_PATH_CAP]; int32_t fi; FILE *hf;
            uk_memfs_path(k, tgt, mp, sizeof(mp));
            fi = uk_file_find(k, mp);
            if (fi < 0) {
                fi = uk_file_new(k, mp, uk_label_for_path(k->pol, tgt));
                if (fi < 0) { k->mounts[i].used = 0; return -UK_ENOSPC; }
                k->files[fi].mode = 0100644u;
                k->mounts[i].shadow_created = 1;
            } else {
                k->mounts[i].shadow = (uint8_t *)malloc(
                    k->files[fi].len ? k->files[fi].len : 1);
                if (!k->mounts[i].shadow) {
                    k->mounts[i].used = 0; return -UK_ENOSPC;
                }
                memcpy(k->mounts[i].shadow, k->files[fi].data,
                       k->files[fi].len);
                k->mounts[i].shadow_len = k->files[fi].len;
                k->mounts[i].shadow_valid = 1;
            }
            hf = fopen(bind_host, "rb");
            if (!hf || uk_file_ensure(&k->files[fi], bind_size)) {
                if (hf) fclose(hf);
                if (k->mounts[i].shadow_created) k->files[fi].used = 0;
                else {
                    memcpy(k->files[fi].data, k->mounts[i].shadow,
                           k->mounts[i].shadow_len);
                    k->files[fi].len = k->mounts[i].shadow_len;
                }
                free(k->mounts[i].shadow);
                memset(&k->mounts[i], 0, sizeof(uk_mount));
                return -UK_ENOSPC;
            }
            k->files[fi].len = (uint32_t)fread(k->files[fi].data, 1,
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
        uk_cap_hook(k, "sys_admin", "mount"); /* phase13 */
        return 0;        uk_channel_arbitrate(UK_CD_DEVICE,
            UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
            "mount", NULL);

    }
    case 39: { /* umount2(target, flags) */
        int i, best = -1;
        char joined[1024];
        { int e_ = uk_f_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, path, sizeof(path));
        if (e) return e;
        /* guest phase25: umount2 同 mount 口径 (自有 userns
         * ns 内面非 root 放行, euid0 清 effective 拒)。 */
        if (p->euid == 0 && !uk_has_cap(p, 21)) return -UK_EPERM;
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
                { static const char *up[] = { "unmount" };
                  uk_secore_obj_hook(k, "", "filesystem", up, 1,
                                     "umount"); }
                uk_cap_hook(k, "sys_admin", "umount");
                return 0;
            }
            {
                if (k->mounts[i].shadow_valid ||
                    k->mounts[i].shadow_created) {
                    /* phase31: 恢复 bind 文件占位原内容/移除新建占位 */
                    char mp[UK_PATH_CAP]; int32_t fi;
                    uk_memfs_path(k, path, mp, sizeof(mp));
                    fi = uk_file_find(k, mp);
                    if (fi >= 0 && k->mounts[i].shadow_created)
                        k->files[fi].used = 0;
                    else if (fi >= 0 &&
                             !uk_file_ensure(&k->files[fi],
                                             k->mounts[i].shadow_len)) {
                        memcpy(k->files[fi].data, k->mounts[i].shadow,
                               k->mounts[i].shadow_len);
                        k->files[fi].len = k->mounts[i].shadow_len;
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
          snprintf(k->mounts[i].guest_base,
                   sizeof(k->mounts[i].guest_base), "%s", p->root_prefix);
          snprintf(k->mounts[i].fstype, 32, "pivot-old");
        }
        snprintf(p->root_prefix, sizeof(p->root_prefix), "%s", joined);
        /* linux_kernel phase9 pivot 时序: 真内核 pivot_root 不
         * 改 cwd, 引导链须 pivot 后显式 chdir("/")。此前强制
         * cwd="/" 掩盖缺 chdir 且相对路径语义错位。现按 cwd
         * dentry 位置翻译: 在 new_root 内剥前缀 (即新根视图),
         * 在旧根内经 put_old 可达 (oldp + 旧 cwd)。 */
        { size_t cl = strlen(path);
          if (!strcmp(k->cwd, path))
              snprintf(k->cwd, sizeof(k->cwd), "/");
          else if (!strncmp(k->cwd, path, cl) && k->cwd[cl] == '/') {
              char nc[UK_PATH_CAP];
              snprintf(nc, sizeof(nc), "%s", k->cwd + cl);
              snprintf(k->cwd, sizeof(k->cwd), "%s", nc);
          } else if (strcmp(k->cwd, "/")) {
              char nc[UK_PATH_CAP];
              /* oldp 为新根视图下 put_old 路径 */
              const char *po = oldp + cl;   /* /old 形 */
              if (snprintf(nc, sizeof(nc), "%s%s", po, k->cwd)
                      < (int)sizeof(nc))
                  snprintf(k->cwd, sizeof(k->cwd), "%s", nc);
          } else {
              const char *po = oldp + cl;
              snprintf(k->cwd, sizeof(k->cwd), "%s", po);
          } }
        /* intercept phase30: pivot 此前只有 capability。
         * 真内核 security_sb_pivotroot ->
         * filesystem:pivotroot。只放行结果不变。 */
        { static const char *pp[] = { "pivotroot" };
          uk_secore_obj_hook(k, "", "filesystem", pp, 1,
                             "pivot_root"); }
        uk_cap_hook(k, "sys_admin", "pivot_root"); /* phase13 */
    uk_channel_arbitrate(UK_CD_DEVICE,
        UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
        "pivot_root", NULL);

        uk_proc_save_fds(k);
        return 0;
    }
    case 78: { /* readlinkat(dirfd, path, buf, bufsiz) */
        char host[1024], tgt[UK_PATH_CAP]; ssize_t tn; uint32_t n;
        { int e_ = uk_f_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, a0, raw, path, sizeof(path)); if (e) return e;
        if (uk_proc_link_target(k, path, tgt, sizeof(tgt)) == 0) {
            /* EXEC-PATH-fix: exe/cwd/root 统一面, <pid> 回该进程
             * 自身 exe (旧面恒回当前进程)。 */
            tn = (ssize_t)strlen(tgt);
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
            if (uk_fd_link_target(k, &tab[srcfd], tgt, sizeof(tgt)))
                return -UK_ENOENT;
            tn = (ssize_t)strlen(tgt);
        } else if (!strcmp(path, "/dev/stdin") ||
                   !strcmp(path, "/dev/stdout") ||
                   !strcmp(path, "/dev/stderr")) {
            int src = !strcmp(path, "/dev/stdin") ? 0 :
                      !strcmp(path, "/dev/stdout") ? 1 : 2;
            if (!k->fds[src].used ||
                uk_fd_link_target(k, &k->fds[src], tgt, sizeof(tgt))) {
                snprintf(tgt, sizeof(tgt), "/dev/pts/0");
            }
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
        return vm_write(k, a2, (const uint8_t *)tgt, n) ? -UK_EFAULT
                                                         : (int32_t)n;
    }
    case 129: case 130: case 131: { /* kill/tkill/tgkill */
        int32_t target; int sig; int i, found = 0, denied = 0;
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
            if (sig) uk_sig_send(k, q, sig);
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
            if (vm_write(k, a2, v, 32)) return -UK_EFAULT;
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
            if (vm_write(k, a2, v, 8)) return -UK_EFAULT;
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
        uk_put64(v, 0, p->pending & *uk_cur_sigmask(k, p));
        return vm_write(k, a0, v, 8) ? -UK_EFAULT : 0;
    }
    case 139: { /* rt_sigreturn: 解析 SP 处 guest 帧恢复全寄存器面
                 * (x/sp/pc/NZCV/FPCR/FPSR/V/Z/P/FFR + mask);
                 * 坏帧/无帧置 sig_fault, wrapper 以 SIGSEGV 终止,
                 * 不返回错误码 (真内核 badframe)。 */
        uk_sigframe *fr;
        uint64_t mask;
        if (p->frame_depth <= 0) { k->sig_fault = 1; return -UK_EFAULT; }
        fr = &p->frames[p->frame_depth - 1];
        if (uk_sigframe_parse(k, fr, &k->sig_redir_snap, &mask)) {
            k->sig_fault = 1;
            return -UK_EFAULT;
        }
        p->frame_depth--;
        free(fr->snap); fr->snap = NULL; fr->used = 0;
        *uk_cur_sigmask(k, p) = mask;
        if (uk_tls_tid == p->pid) p->blocked = mask;
        k->sig_redir = 1;
        return (int32_t)k->sig_redir_snap.x[0];
    }
    case 132: { /* sigaltstack(ss, oss) */
        if (a1) {
            uint8_t v[24]; memset(v, 0, sizeof(v));
            uk_put64(v, 0, p->alt_sp);
            uk_put32(v, 8, p->alt_sp ? 0 : 2);
            uk_put64(v, 16, p->alt_size);
            if (vm_write(k, a1, v, 24)) return -UK_EFAULT;
        }
        if (a0) {
            uint64_t sp, sz; uint32_t fl;
            if (uk_mem_check(k, a0, 24, 1)) return -UK_EFAULT;
            memcpy(&sp, k->mem + a0, 8); memcpy(&fl, k->mem + a0 + 8, 4);
            memcpy(&sz, k->mem + a0 + 16, 8);
            if (fl & ~3u) return -UK_EINVAL; /* BA2 SS_ONSTACK|DISABLE */
            if (fl & 2) { p->alt_sp = 0; p->alt_size = 0; }
            else {
                if (sz < 2048) return -UK_EINVAL; /* 兼容下限; 帧 4688, 过小 altstack 写帧按栈耗尽处理 */
                p->alt_sp = sp; p->alt_size = (uint32_t)sz;
            }
            p->alt_flags = (int)fl;
        }
        return 0;
    }
    case 133: { /* rt_sigsuspend(mask, sigsetsize): 阻塞至信号 */
        uint64_t mask;
        if (a1 != 8 || uk_mem_check(k, a0, 8, 1)) return -UK_EFAULT;
        memcpy(&mask, k->mem + a0, 8);
        p->blocked = mask & ~((1ull << 8) | (1ull << 18));
        k->block_req.kind = 7; k->block_req.obj = -1;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    }
    case 154: { /* setpgid(pid, pgid): phase9 参数/存值视图 */
        uk_proc *q = a0 ? uk_proc_find_view(k, p, a0) : p;
        uint32_t pg = a1 ? a1 : (q ? uk_view_pid(q) : 0);
        if (!q || q->state == 3) return -3;
        if (q != p && q->ppid != p->pid) return -UK_EACCES;
        if (q->sid == uk_view_pid(q) && q != p) return -UK_EACCES;
        uk_secore_proc_hook(k, q, "setpgid", "setpgid");
        if (pg != uk_view_pid(q) && !uk_proc_find_view(k, p, pg)) {
            int i, found = 0;
            for (i = 0; i < UK_NPROC; i++)
                if (k->procs[i].used && k->procs[i].pgid == pg &&
                    k->procs[i].sid == q->sid) found = 1;
            if (!found) return -UK_EINVAL;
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
         * setsid 幂等成功并以 ctty=-2 标记, 重复调用 -EPERM。 */
        if (p->pgid == p->pid && p->sid == p->pid && p->ctty == -2)
            return -UK_EPERM;
        /* rootfs-boot phase8: pidns 内 sid/pgid/回值 ns 视图 */
        if (p->ns_pid) {
            if (p->pgid == p->ns_pid && p->sid == p->ns_pid &&
                p->ctty == -2)
                return -UK_EPERM;
            p->sid = p->ns_pid; p->pgid = p->ns_pid; p->ctty = -2;
            return (int32_t)p->ns_pid;
        }
        p->sid = p->pid; p->pgid = p->pid; p->ctty = -2;
        return (int32_t)p->pid;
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
                if (a1) {
                    uint8_t v[4]; uk_put32(v, 0, (uint32_t)st);
                    if (vm_write(k, a1, v, 4)) return -UK_EFAULT;
                }
                if (c->state == 3) c->used = 0;
                return (int32_t)(p->ns_pid ? uk_view_pid(c) : c->pid);
            }
        }
        if (!have_child) return -UK_ECHILD;
        if (a2 & 1) return 0;               /* WNOHANG */
        k->block_req.kind = 4; k->block_req.obj = -1;
        k->block_req.wait_pid = (int32_t)a0;
        k->block_req.options = a2;
        k->block_req.status_addr = a1;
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
                k->fds[a0].file < UK_NFILE &&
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
                     k->fds[a0].file < UK_NFILE)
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
                    if (fi < 0 && !uk_persist_whiteouted(k, resolved)) {
                        char host[1024]; struct stat hst;
                        if (uk_host_resolve(k, resolved, host,
                                            sizeof(host), 1) == 0 &&
                            stat(host, &hst) == 0)
                            cr = S_ISREG(hst.st_mode) &&
                                 (hst.st_mode & 0111)
                                 ? 0 : -UK_EACCES;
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
            k->uid = p->euid;
            p->fsuid = p->euid; p->fsuid_set = 1; /* phase3 同步 */
        } else {
            if (!uk_has_cap(p, 6) && a0 != p->gid && a0 != p->egid &&
                a0 != p->sgid) return -UK_EPERM;
            uk_cap_hook(k, "setgid", "setgid"); /* intercept phase20 */
            if (uk_has_cap(p, 6)) { p->gid = p->egid = p->sgid = a0; }
            else if (a0 == p->gid || a0 == p->egid || a0 == p->sgid)
                p->egid = a0;
            else return -UK_EPERM;
            k->gid = p->egid;
            p->fsgid = p->egid; p->fsgid_set = 1;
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
        } else {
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
        }
        return 0;
    }
    case 147: case 149: { /* setresuid/setresgid (guest phase1) */
        /* -1 不变; 非 root: 每个新值须为旧 real/eff/saved 之一,
         * 否则 EPERM 且三元组全不动 (先全校验后写)。 */
        int32_t r = (int32_t)a0, e = (int32_t)a1, sv = (int32_t)a2;
        if (nr == 147) {
            uint32_t orr = p->uid, oe = p->euid, os = p->suid;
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
        } else {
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
        uint8_t v[120];
        if (nr == 44 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF; /* AY2: fstatfs 坏 fd 不假成功 */
        memset(v, 0, sizeof(v));
        uk_put64(v, 0, 0x858458f6ull);      /* f_type RAMFS 近似 */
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
            for (fi2 = 0; fi2 < UK_NFILE; fi2++)
                if (k->files[fi2].used) used += k->files[fi2].len;
            freeb = quota > used ? quota - used : 0;
            uk_put64(v, 16, quota / 4096);
            uk_put64(v, 24, freeb / 4096);
            uk_put64(v, 32, freeb / 4096);
        }
        uk_put64(v, 40, UK_NFILE);          /* f_files */
        { uint32_t fi2, nused = 0;          /* f_ffree 真账 (phase26:
                                               旧恒 =UK_NFILE 假空闲) */
          for (fi2 = 0; fi2 < UK_NFILE; fi2++)
              if (k->files[fi2].used) nused++;
          uk_put64(v, 48, UK_NFILE - nused); }
        uk_put64(v, 56, 0x756b);
        uk_put64(v, 64, 255); uk_put64(v, 72, 4096);
        return vm_write(k, nr == 43 ? a1 : a1, v, sizeof(v))
               ? -UK_EFAULT : 0;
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
        if (uk_parent_missing(k, path)) return -UK_ENOENT;
        uk_memfs_path(k, path, mpath, sizeof(mpath));
        if (uk_file_find(k, mpath) >= 0) return -UK_EEXIST;
        if (!uk_persist_whiteouted(k, path) &&
            uk_persist_lower_exists(k, mpath)) return -UK_EEXIST;
        fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, path));
        if (fi < 0) return -UK_ENOSPC;
        uk_secore_fscreate_apply(k, fi);
        k->files[fi].mode = 0120777u;
        snprintf((char *)k->files[fi].data, UK_FILESZ, "%s", tgt);
        k->files[fi].len = (uint32_t)strlen(tgt);
        (void)uk_persist_sync_idx(k, fi);
        uk_parent_dac_hook(k, path, "symlinkat"); /* phase40 */
        return 0;
    }
    case 37: case 38: { /* linkat/renameat (memfs) */
        char oldp[UK_PATH_CAP], newp[UK_PATH_CAP], mo[UK_PATH_CAP], mn[UK_PATH_CAP]; int32_t fi;
        uint32_t od = nr == 37 ? a0 : a0, nd = nr == 37 ? a2 : a2;
        uint32_t op = a1, np = a3;
        if (nr == 37 && (k->reg[4] & ~(0x400u|0x1000u))) return -UK_EINVAL; /* AY3 linkat flags */
        { int e_ = uk_f_str(k, op, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, od, raw, oldp, sizeof(oldp)); if (e) return e;
        { int e_ = uk_f_str(k, np, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, nd, raw, newp, sizeof(newp)); if (e) return e;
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
              if (uk_parent_missing(k, newp)) return -UK_ENOENT;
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
        if (uk_parent_missing(k, newp)) return -UK_ENOENT;
        if (nr == 37 && (k->files[fi].mode & 0170000u) == 0040000u)
            return -UK_EPERM;  /* link 目录 */
        if (nr == 38) {
            int32_t ex = uk_file_find(k, mn);
            int src_dir = (k->files[fi].mode & 0170000u) == 0040000u;
            int dst_dir = uk_is_dir_guest(k, newp);
            int dst_lower = !uk_persist_whiteouted(k, newp) &&
                            uk_persist_lower_exists(k, mn);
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
                    for (i = 0; i < UK_NFILE; i++)
                        if (k->files[i].used &&
                            (!strcmp(k->files[i].path, from) ||
                             uk_rename_path_under(k->files[i].path,
                                                  from))) {
                            char np[UK_PATH_CAP];
                            snprintf(np, sizeof(np), "%s%s", to,
                                     k->files[i].path + fl);
                            snprintf(k->files[i].path, UK_PATH_CAP,
                                     "%s", np);
                        }
                }
                /* distro phase75: 持久整树同步 (whiteout/跟踪
                 * 互换、消失下层子项立 whiteout、陈旧上层清、
                 * 两树整树写穿透), 不靠退出 flush 兜底。 */
                uk_restamp_under(k, mo); /* lk28 */
                uk_restamp_under(k, mn);
                uk_persist_exchange(k, oldp, mo, newp, mn, tmp);
                /* intercept phase40: 双亲 wx 位面 (同父只记
                 * 一次由位面判定自然去重不了, 同父显式跳过
                 * 第二次)。 */
                uk_parent_dac_hook(k, oldp, "renameat");
                { char po[UK_PATH_CAP], pn2[UK_PATH_CAP];
                  const char *so = strrchr(oldp, '/');
                  const char *sn = strrchr(newp, '/');
                  snprintf(po, sizeof(po), "%.*s",
                           so ? (int)(so - oldp) : 0, oldp);
                  snprintf(pn2, sizeof(pn2), "%.*s",
                           sn ? (int)(sn - newp) : 0, newp);
                  if (strcmp(po, pn2))
                      uk_parent_dac_hook(k, newp, "renameat"); }
                return 0;
            }
            if (!strcmp(mo, mn)) return 0; /* 同路径 no-op */
            /* rootfs-boot phase29: 同 inode 两名 rename
             * no-op 成功双名保留 (宿主实测, rename(2))。 */
            if (ex >= 0 && ex != fi && k->files[fi].link_grp &&
                k->files[ex].link_grp == k->files[fi].link_grp)
                return 0;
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
                if (ex >= 0 && ex != fi) {
                    uk_link_leave(k, ex); /* phase29 组面 */
                    k->files[ex].used = 0;
                }
                uk_rename_subtree(k, mo, mn);
                uk_persist_rename(k, mo, mn);
                goto rn_done;
            }
            if (ex >= 0 && ex != fi) {
                uk_link_leave(k, ex); /* phase29 覆盖组员余员减一 */
                k->files[ex].used = 0;
            }
            snprintf(k->files[fi].path, sizeof(k->files[fi].path), "%s", mn);
            uk_restamp_under(k, mn); /* lk28 */
            uk_persist_rename(k, mo, mn); /* 宿主 rename 原子迁移 */
          rn_done:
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
            { char po[UK_PATH_CAP], pn2[UK_PATH_CAP];
              const char *so = strrchr(oldp, '/');
              const char *sn = strrchr(newp, '/');
              snprintf(po, sizeof(po), "%.*s",
                       so ? (int)(so - oldp) : 0, oldp);
              snprintf(pn2, sizeof(pn2), "%.*s",
                       sn ? (int)(sn - newp) : 0, newp);
              if (strcmp(po, pn2))
                  uk_parent_dac_hook(k, newp, "renameat"); }
            return 0;
        }
        if (uk_file_find(k, mn) >= 0) return -UK_EEXIST;
        if (!uk_persist_whiteouted(k, newp) &&
            uk_persist_lower_exists(k, mn)) return -UK_EEXIST;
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
          (void)uk_persist_sync_idx(k, nf);
          uk_parent_dac_hook(k, newp, "linkat"); /* phase40 */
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
