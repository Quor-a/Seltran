/* uk_sys_extra.inc — 未处理 Linux syscall 号逐项销账 (第十九阶段)。
 * 由 ukernel.c 在 uk_sock.inc 之后 #include (同一翻译单元)。
 * 路由口径 (ARCH-LINUX-phase19): 本切片全部 SELF 自造内核自答或
 * FAIL 确定失败登记; HOST 转发仍在 uk_sock.inc, 不在此冒充。
 * guest SELinux 只放行不变: 本切片不因策略拒绝, 拒绝面只有
 * 参数校验/DAC 形态的确定 errno。状态挂 k->sys_extra, 跨 exec
 * 保留 (与 vgpu 同口径), 进程级状态按 pid 分表。 */
#define UK_FD_INOTIFY 15
#define UK_FD_SIGNALFD 16
#define UK_FD_TIMERFD 17
#define UK_FD_MQ 18
#define UK_FD_PIDFD 19
#define UK_FD_MOUNTAPI 20
/* phase20 FAIL 面真面 fd kind */
#define UK_FD_IOURING 21
#define UK_FD_FANOTIFY 22
#define UK_FD_PERF 23
#define UK_FD_BPF 24
#define UK_FD_UFFD 25
#define UK_FD_LANDLOCK 26
#define UKX_ENODATA 61
#define UKX_EROFS 30
#define UKX_ENOMSG 42
#define UKX_EIDRM 43
#define UKX_ENOLCK 37
#define UKX_EMSGSIZE 90
#define UKX_ENOBUFS 105
#define UKX_ESTALE 116
#define UKX_EDQUOT 122
#define UKX_EKEYREVOKED 128
#define UKX_E2BIG 7
#define UKX_EKEYEXPIRED 127

/* 目录子项快照 (inotify/fanotify 目录事件差分共用) */
typedef struct { char name[64]; uint32_t len, mode; int64_t mtime_ns; }
    ukx_child;
typedef struct {
    char hostname[65], domainname[65]; int hostname_set, domainname_set;
    uint64_t rlimit[16][2]; uint32_t rlimit_set; /* bitmask */
    struct { int used; uint32_t pid; int nice, ioprio, personality;
             int sched_policy, sched_prio; uint32_t fsuid, fsgid;
             uint32_t unshare_flags; } px[UK_NPROC];
    struct { int used; char path[UK_PATH_CAP], name[64]; uint8_t val[256];
             uint32_t vlen; } xattr[128];
    struct { int64_t interval_us, expire_us; } itimer[3];
    struct { int used, clockid, sig, overrun; uint64_t value;
             int64_t interval_ns, expire_ns; } timers[16];
    struct { int used, ref, clockid; int64_t interval_ns, expire_ns;
             uint64_t expirations; } timerfds[16];
    struct { int used, ref; uint64_t mask; } signalfds[8];
    struct { int used, ref, next_wd, qhead, qlen;
             struct { int wd; char path[UK_PATH_CAP]; uint32_t mask;
                      int exists; uint32_t len; int64_t mtime_ns;
                      uint32_t mode; int is_dir, nchild;
                      ukx_child child[48]; } watch[32];
             struct { int wd; uint32_t mask, cookie;
                      char name[64]; } q[64]; } inotify[8];
    struct { int used, ref, unlink_pending; char name[64];
             uint32_t maxmsg, msgsize, nmsg;
             struct { uint32_t prio, len; uint8_t data[512]; } msg[64];
             int notify_sig; uint32_t notify_pid; } mq[16];
    struct { int used; int32_t key; uint32_t nmsg;
             struct { int64_t type; uint32_t len;
                      uint8_t data[512]; } msg[64]; } msgq[16];
    struct { int used; int32_t key; int nsems; int val[32];
             uint32_t last_pid; } sem[16];
    /* SEM_UNDO 登记: 进程退出时回滚 (uk_extra_on_proc_exit) */
    struct { int used; uint32_t pid; int semid, num, adj; } semundo[64];
    /* phase20 shm 真共享: 段由 memfs 隐藏文件承载, shmat=MAP_SHARED
     * 映射该文件, 跨进程经 syscall 边界 sync/refresh 同源可见 */
    struct { int used; int32_t key; uint32_t size; int32_t file;
             int nattch, destroyed; } shm[16];
    struct { int used; uint32_t pid; int shmid; uint32_t addr; } shmatt[32];
    struct { int used, qhead, qlen;
             struct { uint64_t data, obj; int64_t res, res2; } q[64];
           } aio[8];
    struct { int used, revoked; int32_t id; char type[32], desc[64];
             uint8_t payload[512]; uint32_t plen; } keys[32];
    int pkey_used[16];
    struct { int used, ref; uint32_t pid; } pidfds[32];
    struct { int used, ref, kind; char fstype[32], source[128];
             uint32_t flags; } mountapi[8];
    char syslog_buf[8192]; uint32_t syslog_len;
    int seccomp_filters, seccomp_strict;
    char swap_path[UK_PATH_CAP]; int swap_active;
    struct { uint32_t addr, len; } mlock_ranges[32]; int mlockall_flags;
    int32_t next_key_id, next_ipc_id;
    uint32_t scratch_addr; /* splice 中转 guest 页 (mmap 分配) */
    /* ---- phase20 FAIL 面真面状态 ---- */
    struct { int used, ref; uint32_t sq_entries, cq_entries;
             uint32_t sq_ring, cq_ring, sqes; /* guest 地址, 0=未 mmap */
             int eventfd_obj; /* -1 无; 完成时计数++ */
             int files[64]; int nfiles; /* 注册 fd 表 (FIXED_FILE) */
             uint32_t nbuffers; uint64_t buffers[64][2];
           } uring[4];
    struct { int used, ref; uint32_t flags, event_flags;
             int qhead, qlen;
             struct { int used; char path[UK_PATH_CAP]; uint64_t mask;
                      int exists; uint32_t len, mode; int64_t mtime_ns;
                      int is_dir, nchild; ukx_child child[48]; } mark[16];
             struct { uint64_t mask; int32_t file; uint32_t pid; }
                 q[64]; } fan[4];
    struct { int used, ref; uint32_t type; uint64_t config;
             uint64_t read_format; int disabled;
             uint64_t accum, base_steps, base_vclock;
             int64_t base_ns, enabled_ns; } perf[16];
    struct { int used, ref; uint32_t type, key_size, value_size,
                 max_entries, nentries; uint8_t *entries;
             /* 每条目: used u8 + key[64] + val[512] 定长槽 */ } bpfmap[16];
    struct { int used, ref; uint32_t type, insn_cnt; uint8_t *insns;
             char license[64]; } bpfprog[8];
    struct { int used; char path[UK_PATH_CAP]; int is_prog, idx; } bpfpin[16];
    struct { int used, ref; uint32_t flags; int api_done;
             struct { uint64_t start, len; uint32_t mode; } range[16];
             int nrange; } uffd[4];
    struct { int used, ref; uint64_t handled_fs, handled_net, scoped;
             int nrules;
             struct { uint32_t type; uint64_t access; uint32_t port;
                      char path[UK_PATH_CAP]; } rule[32]; } landlock[8];
    /* guest seccomp filter 强制: 按 pid 登记 cBPF 程序 (堆拷贝),
     * 评估在 uk_sys_inner 入口 (uk_extra_seccomp_check)。
     * fork 继承经 ppid 链近似 (父后装影响已 fork 子进程为登记偏差) */
    struct { int used; uint32_t pid; int strict;
             struct { uint16_t len; uint8_t *insns; } filt[4];
             int nfilt; } seccomp_px[32];
    uint32_t move_cookie; /* inotify MOVED_FROM/TO 配对 cookie */
    /* ---- phase21 FAIL 面真面状态 ---- */
    /* quotactl: 按 (type,id) 存限额/宽限, curspace 由 memfs 用量派生;
     * 不做 EDQUOT 强制 (登记: 限额面真存取, 强制面未建) */
    struct { int used; uint32_t type, id;
             uint64_t bhard, bsoft, ihard, isoft, btime, itime;
             uint32_t valid; } quota[32];
    uint64_t quota_bgrace, quota_igrace; uint32_t quota_flags;
    int quota_on[3]; /* USRQUOTA/GRPQUOTA/PRJQUOTA 开关登记 */
    char acct_path[UK_PATH_CAP]; int acct_on; /* acct 记账文件 (memfs 路径) */
    struct { int used; uint32_t pid, addr, len, sig; } rseq[UK_NPROC];
    /* mseal 密封区间: munmap/mprotect/mremap 重叠即 EPERM 真强制 */
    struct { int used; uint32_t pid, addr, len; } mseal[64];
} uk_extra_state;

static uk_extra_state *uk_extra(uk_kernel *k) {
    if (!k->sys_extra) {
        uk_extra_state *s = (uk_extra_state *)xmalloc(sizeof(*s));
        memset(s, 0, sizeof(*s));
        s->next_key_id = 1000; s->next_ipc_id = 1;
        snprintf(s->hostname, sizeof(s->hostname), "ukernel");
        snprintf(s->domainname, sizeof(s->domainname), "(none)");
        k->sys_extra = s;
    }
    return (uk_extra_state *)k->sys_extra;
}
static const char *uk_extra_hostname(uk_kernel *k) {
    return uk_extra(k)->hostname;
}
static const char *uk_extra_domainname(uk_kernel *k) {
    return uk_extra(k)->domainname;
}
/* Seltran 适配: --distro ubuntu2404 时 uname -r 与用户态 /etc/os-release
 * (Ubuntu 24.04 LTS noble, glibc 2.39) 对齐, 避免 doctor 断言失配。
 * 未登记的发行版返回 NULL, 由调用方回退 Android GKI 内核画像。 */
static const char *uk_distro_uname_rel(const char *distro) {
    if (!distro || !distro[0]) return NULL;
    if (!strcmp(distro, "ubuntu2404")) return "6.8.0-31-generic";
    return NULL;
}
/* 内部合成 syscall 深度: guest seccomp filter 只评估 guest 直接
 * syscall, 合成号 (splice 读写/shmat mmap/uring exec 等) 不经 filter */
static __thread int ukx_internal_depth;
static int32_t ukx_sys_inner_nofilter(uk_kernel *k) {
    int32_t r;
    ukx_internal_depth++;
    r = uk_sys_inner(k);
    ukx_internal_depth--;
    return r;
}
static int64_t ukx_mono_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec;
}
static void ukx_put64(uint8_t *b, uint32_t off, uint64_t v) {
    memcpy(b + off, &v, 8);
}
static uint64_t ukx_get64(const uint8_t *b, uint32_t off) {
    uint64_t v; memcpy(&v, b + off, 8); return v;
}
static int ukx_write_ts(uk_kernel *k, uint32_t addr, int64_t ns) {
    uint8_t v[16];
    if (!addr) return 0;
    if (ns < 0) ns = 0;
    ukx_put64(v, 0, (uint64_t)(ns / 1000000000ll));
    ukx_put64(v, 8, (uint64_t)(ns % 1000000000ll));
    return vm_write(k, addr, v, 16) ? -UK_EFAULT : 0;
}
static int ukx_px(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i, free_i = -1;
    for (i = 0; i < UK_NPROC; i++) {
        if (s->px[i].used && s->px[i].pid == pid) return i;
        if (!s->px[i].used && free_i < 0) free_i = i;
    }
    if (free_i < 0) return -1;
    memset(&s->px[free_i], 0, sizeof(s->px[free_i]));
    s->px[free_i].used = 1; s->px[free_i].pid = pid;
    s->px[free_i].fsuid = s->px[free_i].fsgid = 0xffffffffu;
    return free_i;
}
/* 到期投递: itimer/POSIX timer 在每次 extra 分发入口检查,
 * 信号经 uk_sig_send 进 pending, 与 kill 同面。 */
static void uk_extra_tick(uk_kernel *k) {
    uk_extra_state *s = uk_extra(k);
    int64_t now_ns = ukx_mono_ns(), now_us = now_ns / 1000;
    uk_proc *p = uk_cur_proc(k); int i;
    static const int itimer_sig[3] = {14, 26, 27}; /* ALRM/VTALRM/PROF */
    for (i = 0; i < 3; i++) {
        if (s->itimer[i].expire_us && now_us >= s->itimer[i].expire_us) {
            uk_sig_send(k, p, itimer_sig[i]);
            if (s->itimer[i].interval_us)
                s->itimer[i].expire_us = now_us + s->itimer[i].interval_us;
            else s->itimer[i].expire_us = 0;
        }
    }
    for (i = 0; i < 16; i++) {
        if (s->timers[i].used && s->timers[i].expire_ns &&
            now_ns >= s->timers[i].expire_ns) {
            if (s->timers[i].sig) uk_sig_send(k, p, s->timers[i].sig);
            if (s->timers[i].interval_ns) {
                int64_t late = now_ns - s->timers[i].expire_ns;
                s->timers[i].overrun +=
                    (int)(late / s->timers[i].interval_ns);
                s->timers[i].expire_ns +=
                    (late / s->timers[i].interval_ns + 1) *
                    s->timers[i].interval_ns;
            } else s->timers[i].expire_ns = 0;
        }
    }
}
static uint64_t ukx_timerfd_count(uk_extra_state *s, int idx) {
    int64_t now = ukx_mono_ns();
    if (idx < 0 || idx >= 16 || !s->timerfds[idx].used) return 0;
    if (s->timerfds[idx].expire_ns &&
        now >= s->timerfds[idx].expire_ns) {
        int64_t late = now - s->timerfds[idx].expire_ns;
        uint64_t n = 1;
        if (s->timerfds[idx].interval_ns) {
            n += (uint64_t)(late / s->timerfds[idx].interval_ns);
            s->timerfds[idx].expire_ns +=
                (int64_t)n * s->timerfds[idx].interval_ns;
        } else s->timerfds[idx].expire_ns = 0;
        s->timerfds[idx].expirations += n;
    }
    return s->timerfds[idx].expirations;
}
/* 目录判定: memfs 条目 mode 为目录, 或有子路径条目 (隐式目录) */
static int ukx_path_is_dir(uk_kernel *k, const char *path) {
    int32_t fi = uk_file_find(k, path); uint32_t i; size_t pl;
    if (fi >= 0 && (k->files[fi].mode & 0170000u) == 0040000u) return 1;
    pl = strlen(path);
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used) continue;
        if (!strncmp(k->files[i].path, path, pl) &&
            k->files[i].path[pl] == '/' && k->files[i].path[pl + 1])
            return 1;
    }
    return 0;
}
/* 收集目录直接子项快照 (至多 48, 超出截断登记) */
static int ukx_collect_children(uk_kernel *k, const char *path,
                                ukx_child *out, int cap) {
    uint32_t i; size_t pl = strlen(path); int n = 0;
    for (i = 0; i < UK_NFILE && n < cap; i++) {
        const char *rest;
        if (!k->files[i].used) continue;
        if (strncmp(k->files[i].path, path, pl) ||
            k->files[i].path[pl] != '/') continue;
        rest = k->files[i].path + pl + 1;
        if (!*rest || strchr(rest, '/')) continue;
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "%s", rest);
        out[n].len = k->files[i].len;
        out[n].mode = k->files[i].mode;
        out[n].mtime_ns = k->files[i].mtime_ns;
        n++;
    }
    return n;
}
static void ukx_inotify_push(uk_kernel *k, int idx, int wd,
                             uint32_t mask, uint32_t cookie,
                             const char *name) {
    uk_extra_state *s = uk_extra(k); int pos;
    if (s->inotify[idx].qlen >= 64) return; /* 满丢弃 (IN_Q_OVERFLOW 未建模) */
    pos = (s->inotify[idx].qhead + s->inotify[idx].qlen) % 64;
    s->inotify[idx].q[pos].wd = wd;
    s->inotify[idx].q[pos].mask = mask;
    s->inotify[idx].q[pos].cookie = cookie;
    snprintf(s->inotify[idx].q[pos].name,
             sizeof(s->inotify[idx].q[pos].name), "%s", name ? name : "");
    s->inotify[idx].qlen++;
}
/* inotify 事件由快照差分生成: watch 记录 path 的存在/len/mtime,
 * 目录 watch 另记直接子项快照, 差分出 CREATE/DELETE/MODIFY/
 * ATTRIB/MOVED_FROM/MOVED_TO (rename 以 len+mtime 配对 cookie)。
 * 就绪检查时与 memfs 现状比对。不 hook 全部写路径, 差分同源;
 * 精确事件序/OPEN/CLOSE/ACCESS 不建模 (登记)。 */
static void ukx_inotify_scan(uk_kernel *k, int idx) {
    uk_extra_state *s = uk_extra(k); int w;
    if (idx < 0 || idx >= 8 || !s->inotify[idx].used) return;
    for (w = 0; w < 32; w++) {
        int32_t fi; int exists; uint32_t len = 0, mode = 0;
        int64_t mt = 0; uint32_t ev = 0;
        if (!s->inotify[idx].watch[w].wd) continue;
        fi = uk_file_find(k, s->inotify[idx].watch[w].path);
        exists = fi >= 0;
        if (exists) {
            len = k->files[fi].len; mode = k->files[fi].mode;
            mt = k->files[fi].mtime_ns;
        }
        if (s->inotify[idx].watch[w].exists && !exists &&
            !s->inotify[idx].watch[w].is_dir)
            ev |= 0x400; /* IN_DELETE_SELF */
        else if (!s->inotify[idx].watch[w].exists && exists &&
                 !s->inotify[idx].watch[w].is_dir)
            ev |= 0x100; /* IN_CREATE 形态 */
        else if (exists && !s->inotify[idx].watch[w].is_dir &&
                 (len != s->inotify[idx].watch[w].len ||
                  mt != s->inotify[idx].watch[w].mtime_ns))
            ev |= 0x2;   /* IN_MODIFY */
        else if (exists && mode != s->inotify[idx].watch[w].mode)
            ev |= 0x4;   /* IN_ATTRIB */
        if (ev && (ev & s->inotify[idx].watch[w].mask))
            ukx_inotify_push(k, idx, s->inotify[idx].watch[w].wd,
                             ev, 0, "");
        if (s->inotify[idx].watch[w].is_dir) {
            ukx_child cur[48]; int ncur, i, j;
            uint32_t mask = s->inotify[idx].watch[w].mask;
            ncur = ukx_collect_children(k,
                        s->inotify[idx].watch[w].path, cur, 48);
            /* 删除/移出 + 修改/属性 */
            for (i = 0; i < s->inotify[idx].watch[w].nchild; i++) {
                ukx_child *old = &s->inotify[idx].watch[w].child[i];
                int found = -1;
                for (j = 0; j < ncur; j++)
                    if (!strcmp(cur[j].name, old->name)) found = j;
                if (found < 0) {
                    /* rename 配对: 新子项同 len+mtime -> MOVED_FROM */
                    int pair = -1; uint32_t cookie = 0;
                    for (j = 0; j < ncur; j++) {
                        int seen = 0, t;
                        for (t = 0; t < s->inotify[idx].watch[w].nchild; t++)
                            if (!strcmp(s->inotify[idx].watch[w].child[t].name,
                                        cur[j].name)) seen = 1;
                        if (!seen && cur[j].len == old->len &&
                            cur[j].mtime_ns == old->mtime_ns) pair = j;
                    }
                    if (pair >= 0) cookie = ++s->move_cookie;
                    if ((mask & (pair >= 0 ? 0x40u : 0x200u)))
                        ukx_inotify_push(k, idx,
                            s->inotify[idx].watch[w].wd,
                            (pair >= 0 ? 0x40u : 0x200u) |
                            ((old->mode & 0170000u) == 0040000u
                                 ? 0x40000000u : 0),
                            cookie, old->name);
                    if (pair >= 0 && (mask & 0x80u))
                        ukx_inotify_push(k, idx,
                            s->inotify[idx].watch[w].wd,
                            0x80u | ((cur[pair].mode & 0170000u) ==
                                     0040000u ? 0x40000000u : 0),
                            cookie, cur[pair].name);
                } else {
                    uint32_t cev = 0;
                    if (cur[found].len != old->len ||
                        cur[found].mtime_ns != old->mtime_ns)
                        cev |= 0x2;
                    if (cur[found].mode != old->mode) cev |= 0x4;
                    if (cev && (cev & mask))
                        ukx_inotify_push(k, idx,
                            s->inotify[idx].watch[w].wd, cev, 0,
                            old->name);
                }
            }
            /* 新建 (rename 配对的新名已在上方发 MOVED_TO, 此处跳过
             * 已配对者: 以同 len+mtime 的已删子项判定) */
            for (j = 0; j < ncur; j++) {
                int seen = 0, paired = 0, i2;
                for (i2 = 0; i2 < s->inotify[idx].watch[w].nchild; i2++) {
                    ukx_child *old = &s->inotify[idx].watch[w].child[i2];
                    int still = 0, t;
                    if (!strcmp(old->name, cur[j].name)) seen = 1;
                    for (t = 0; t < ncur; t++)
                        if (!strcmp(cur[t].name, old->name)) still = 1;
                    if (!still && old->len == cur[j].len &&
                        old->mtime_ns == cur[j].mtime_ns) paired = 1;
                }
                if (!seen && !paired && (mask & 0x100u))
                    ukx_inotify_push(k, idx,
                        s->inotify[idx].watch[w].wd,
                        0x100u | ((cur[j].mode & 0170000u) == 0040000u
                                      ? 0x40000000u : 0),
                        0, cur[j].name);
            }
            memcpy(s->inotify[idx].watch[w].child, cur,
                   sizeof(ukx_child) * (size_t)ncur);
            s->inotify[idx].watch[w].nchild = ncur;
        }
        s->inotify[idx].watch[w].exists = exists;
        s->inotify[idx].watch[w].len = len;
        s->inotify[idx].watch[w].mtime_ns = mt;
        s->inotify[idx].watch[w].mode = mode;
        /* IN_ONESHOT: 发过事件后自动移除 + IN_IGNORED */
        if ((s->inotify[idx].watch[w].mask & 0x80000000u) &&
            s->inotify[idx].qlen) {
            ukx_inotify_push(k, idx, s->inotify[idx].watch[w].wd,
                             0x8000, 0, "");
            s->inotify[idx].watch[w].wd = 0;
        }
    }
}
static int32_t ukx_fan_read(uk_kernel *k, uk_fd *f, uint32_t buf,
                            uint32_t n);
static int32_t ukx_perf_read(uk_kernel *k, uk_fd *f, uint32_t buf,
                             uint32_t n);
static void ukx_fan_scan(uk_kernel *k, int idx);
static uint32_t ukx_rd32(uk_kernel *k, uint32_t addr);
static int32_t uk_extra_read(uk_kernel *k, uint32_t fd, uint32_t buf,
                             uint32_t n) {
    uk_extra_state *s = uk_extra(k); uk_fd *f = &k->fds[fd];
    if (uk_mem_check(k, buf, n, 2)) return -UK_EFAULT;
    switch (f->kind) {
    case UK_FD_TIMERFD: {
        uint64_t c = ukx_timerfd_count(s, f->obj); uint8_t v[8];
        if (n < 8) return -UK_EINVAL;
        if (!c) return (f->flags & 0x800u) ? -UK_EAGAIN : -UK_EAGAIN;
        ukx_put64(v, 0, c);
        if (vm_write(k, buf, v, 8)) return -UK_EFAULT;
        s->timerfds[f->obj].expirations = 0;
        return 8; }
    case UK_FD_SIGNALFD: {
        uk_proc *p = uk_cur_proc(k); int sig;
        uint8_t v[128];
        if (n < 128) return -UK_EINVAL;
        if (f->obj < 0 || f->obj >= 8 || !s->signalfds[f->obj].used)
            return -UK_EBADF;
        for (sig = 1; sig <= 64; sig++) {
            uint64_t bit = 1ull << (sig - 1);
            if ((p->pending & bit) &&
                (s->signalfds[f->obj].mask & bit)) {
                p->pending &= ~bit;
                memset(v, 0, sizeof(v));
                uk_put32(v, 0, (uint32_t)sig);
                uk_put32(v, 8, (uint32_t)p->sig_sender_pid[sig]);
                uk_put32(v, 12, (uint32_t)p->sig_sender_uid[sig]);
                if (vm_write(k, buf, v, 128)) return -UK_EFAULT;
                return 128;
            }
        }
        return -UK_EAGAIN; }
    case UK_FD_INOTIFY: {
        uint32_t pos = 0;
        if (f->obj < 0 || f->obj >= 8 || !s->inotify[f->obj].used)
            return -UK_EBADF;
        ukx_inotify_scan(k, f->obj);
        while (s->inotify[f->obj].qlen) {
            int h = s->inotify[f->obj].qhead;
            uint32_t nl = (uint32_t)strlen(s->inotify[f->obj].q[h].name);
            uint32_t reclen = 16 + (nl ? (nl + 1 + 3) & ~3u : 0);
            uint8_t hdr[16];
            if (pos + reclen > n) break;
            memset(hdr, 0, sizeof(hdr));
            uk_put32(hdr, 0, (uint32_t)s->inotify[f->obj].q[h].wd);
            uk_put32(hdr, 4, s->inotify[f->obj].q[h].mask);
            uk_put32(hdr, 8, s->inotify[f->obj].q[h].cookie);
            uk_put32(hdr, 12, reclen - 16);
            memcpy(k->mem + buf + pos, hdr, 16);
            if (reclen > 16) {
                memset(k->mem + buf + pos + 16, 0, reclen - 16);
                memcpy(k->mem + buf + pos + 16,
                       s->inotify[f->obj].q[h].name, nl + 1);
            }
            pos += reclen;
            s->inotify[f->obj].qhead = (h + 1) % 64;
            s->inotify[f->obj].qlen--;
        }
        if (!pos) return -UK_EAGAIN;
        return (int32_t)pos; }
    case UK_FD_FANOTIFY:
        return ukx_fan_read(k, f, buf, n);
    case UK_FD_PERF:
        return ukx_perf_read(k, f, buf, n);
    case UK_FD_UFFD:
        /* 缺页事件未接 fault 路径: 无事件可读 */
        if (f->flags & 0x800u) return -UK_EAGAIN;
        k->block_req.kind = 9; k->block_req.obj = f->obj;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    default:
        return -UK_EINVAL;
    }
}
static uint16_t uk_extra_poll_rev(uk_kernel *k, uk_fd *f,
                                  uint32_t *len_hint) {
    uk_extra_state *s = uk_extra(k); uint16_t rev = 0;
    if (len_hint) *len_hint = 0;
    switch (f->kind) {
    case UK_FD_TIMERFD:
        if (ukx_timerfd_count(s, f->obj)) rev = 1;
        break;
    case UK_FD_SIGNALFD: {
        uk_proc *p = uk_cur_proc(k);
        if (f->obj >= 0 && f->obj < 8 && s->signalfds[f->obj].used &&
            (p->pending & s->signalfds[f->obj].mask)) rev = 1;
        break; }
    case UK_FD_INOTIFY:
        ukx_inotify_scan(k, f->obj);
        if (f->obj >= 0 && f->obj < 8 && s->inotify[f->obj].qlen) rev = 1;
        break;
    case UK_FD_MQ:
        if (f->obj >= 0 && f->obj < 16 && s->mq[f->obj].used) {
            if (s->mq[f->obj].nmsg) rev |= 1;
            if (s->mq[f->obj].nmsg < s->mq[f->obj].maxmsg) rev |= 4;
        }
        break;
    case UK_FD_PIDFD: {
        uk_proc *q = NULL;
        if (f->obj >= 0 && f->obj < 32 && s->pidfds[f->obj].used)
            q = uk_proc_find(k, s->pidfds[f->obj].pid);
        if (!q || q->state == 3) rev = 1;
        break; }
    case UK_FD_FANOTIFY:
        ukx_fan_scan(k, f->obj);
        if (f->obj >= 0 && f->obj < 4 && s->fan[f->obj].qlen) rev = 1;
        break;
    case UK_FD_IOURING:
        if (f->obj >= 0 && f->obj < 4 && s->uring[f->obj].cq_ring &&
            ukx_rd32(k, s->uring[f->obj].cq_ring + 4) !=
            ukx_rd32(k, s->uring[f->obj].cq_ring + 0)) rev = 1;
        rev |= 4;
        break;
    case UK_FD_PERF:
        rev = 1;
        break;
    case UK_FD_UFFD:
        rev = 0; /* 无事件 (fault 路径未接) */
        break;
    default:
        rev = 1 | 4;
        break;
    }
    return rev;
}
static void uk_extra_fd_ref(uk_kernel *k, uk_fd *f, int delta) {
    uk_extra_state *s = uk_extra(k);
    switch (f->kind) {
    case UK_FD_TIMERFD:
        if (f->obj >= 0 && f->obj < 16) {
            s->timerfds[f->obj].ref += delta;
            if (s->timerfds[f->obj].ref <= 0)
                s->timerfds[f->obj].used = 0;
        } break;
    case UK_FD_SIGNALFD:
        if (f->obj >= 0 && f->obj < 8) {
            s->signalfds[f->obj].ref += delta;
            if (s->signalfds[f->obj].ref <= 0)
                s->signalfds[f->obj].used = 0;
        } break;
    case UK_FD_INOTIFY:
        if (f->obj >= 0 && f->obj < 8) {
            s->inotify[f->obj].ref += delta;
            if (s->inotify[f->obj].ref <= 0)
                s->inotify[f->obj].used = 0;
        } break;
    case UK_FD_MQ:
        if (f->obj >= 0 && f->obj < 16) {
            s->mq[f->obj].ref += delta;
            if (s->mq[f->obj].ref <= 0 &&
                s->mq[f->obj].unlink_pending)
                s->mq[f->obj].used = 0;
        } break;
    case UK_FD_PIDFD:
        if (f->obj >= 0 && f->obj < 32) {
            s->pidfds[f->obj].ref += delta;
            if (s->pidfds[f->obj].ref <= 0)
                s->pidfds[f->obj].used = 0;
        } break;
    case UK_FD_MOUNTAPI:
        if (f->obj >= 0 && f->obj < 8) {
            s->mountapi[f->obj].ref += delta;
            if (s->mountapi[f->obj].ref <= 0)
                s->mountapi[f->obj].used = 0;
        } break;
    case UK_FD_IOURING:
        if (f->obj >= 0 && f->obj < 4) {
            s->uring[f->obj].ref += delta;
            if (s->uring[f->obj].ref <= 0) s->uring[f->obj].used = 0;
        } break;
    case UK_FD_FANOTIFY:
        if (f->obj >= 0 && f->obj < 4) {
            s->fan[f->obj].ref += delta;
            if (s->fan[f->obj].ref <= 0) s->fan[f->obj].used = 0;
        } break;
    case UK_FD_PERF:
        if (f->obj >= 0 && f->obj < 16) {
            s->perf[f->obj].ref += delta;
            if (s->perf[f->obj].ref <= 0) s->perf[f->obj].used = 0;
        } break;
    case UK_FD_BPF:
        if (f->obj >= 0 && f->obj < 16) {
            s->bpfmap[f->obj].ref += delta;
            if (s->bpfmap[f->obj].ref <= 0) {
                free(s->bpfmap[f->obj].entries);
                s->bpfmap[f->obj].entries = NULL;
                s->bpfmap[f->obj].used = 0;
            }
        } else if (f->obj >= 16 && f->obj < 24) {
            int pi = f->obj - 16;
            s->bpfprog[pi].ref += delta;
            if (s->bpfprog[pi].ref <= 0) {
                free(s->bpfprog[pi].insns);
                s->bpfprog[pi].insns = NULL;
                s->bpfprog[pi].used = 0;
            }
        } break;
    case UK_FD_UFFD:
        if (f->obj >= 0 && f->obj < 4) {
            s->uffd[f->obj].ref += delta;
            if (s->uffd[f->obj].ref <= 0) s->uffd[f->obj].used = 0;
        } break;
    case UK_FD_LANDLOCK:
        if (f->obj >= 0 && f->obj < 8) {
            s->landlock[f->obj].ref += delta;
            if (s->landlock[f->obj].ref <= 0)
                s->landlock[f->obj].used = 0;
        } break;
    default: break;
    }
}
static int ukx_alloc_fd_kind(uk_kernel *k, int kind, int obj,
                             uint32_t flags) {
    int fd = uk_alloc_fd(k);
    if (fd < 0) return -UK_ENOSPC;
    memset(&k->fds[fd], 0, sizeof(uk_fd));
    k->fds[fd].used = 1; k->fds[fd].kind = (uint8_t)kind;
    k->fds[fd].obj = obj; k->fds[fd].flags = flags;
    k->fds[fd].ofd = -1;
    k->fds[fd].ctx = uk_label_for_path(k->pol, "/dev/uk_extra");
    return fd;
}

/* ---- 路径/xattr 助手 ---- */
static int ukx_path(uk_kernel *k, uint32_t dirfd, uint32_t addr,
                    char *mpath, size_t cap) {
    char raw[UK_PATH_CAP], path[UK_PATH_CAP]; int e;
    { int e_ = vm_str(k, addr, raw, sizeof(raw)); if (e_) return e_; }
    e = uk_resolve_path(k, dirfd, raw, path, sizeof(path));
    if (e) return e;
    uk_memfs_path(k, path, mpath, cap);
    return 0;
}
static int ukx_xattr_idx(uk_extra_state *s, const char *path,
                         const char *name, int create) {
    int i, free_i = -1;
    for (i = 0; i < 128; i++) {
        if (s->xattr[i].used && !strcmp(s->xattr[i].path, path) &&
            !strcmp(s->xattr[i].name, name)) return i;
        if (!s->xattr[i].used && free_i < 0) free_i = i;
    }
    if (!create || free_i < 0) return -1;
    memset(&s->xattr[free_i], 0, sizeof(s->xattr[free_i]));
    s->xattr[free_i].used = 1;
    snprintf(s->xattr[free_i].path, sizeof(s->xattr[free_i].path),
             "%s", path);
    snprintf(s->xattr[free_i].name, sizeof(s->xattr[free_i].name),
             "%s", name);
    return free_i;
}
/* xattr 通用: mode 0=set 1=get 2=list 3=remove; path 已是 memfs 路径,
 * fd 形态由调用方先转路径。security.selinux 只读回 guest 上下文名
 * 形态由策略面决定, 此处不编造: 未设即 ENODATA (ls -Z 降级)。 */
static int32_t ukx_xattr(uk_kernel *k, int mode, const char *mpath,
                         uint32_t name_addr, uint32_t val_addr,
                         uint32_t size, uint32_t flags) {
    uk_extra_state *s = uk_extra(k); char name[64]; int idx;
    if (mode == 2) { /* list: name_addr=buf, val_addr=size (listxattr 形态) */
        uint32_t need = 0, pos = 0; int i;
        size = val_addr; val_addr = name_addr;
        for (i = 0; i < 128; i++)
            if (s->xattr[i].used && !strcmp(s->xattr[i].path, mpath))
                need += (uint32_t)strlen(s->xattr[i].name) + 1;
        if (!size) return (int32_t)need;
        if (size < need) return -UK_ERANGE;
        if (uk_mem_check(k, val_addr, need, 2)) return -UK_EFAULT;
        for (i = 0; i < 128; i++)
            if (s->xattr[i].used && !strcmp(s->xattr[i].path, mpath)) {
                uint32_t nl = (uint32_t)strlen(s->xattr[i].name) + 1;
                memcpy(k->mem + val_addr + pos, s->xattr[i].name, nl);
                pos += nl;
            }
        return (int32_t)need;
    }
    { int e_ = vm_str(k, name_addr, name, sizeof(name));
      if (e_) return e_; /* BC3: 坏 name 指针 EFAULT */ }
    if (!name[0]) return -UK_EINVAL;
    idx = ukx_xattr_idx(s, mpath, name, 0);
    if (mode == 0) { /* set */
        if (size > 256) return -UK_EINVAL;
        if ((flags & 1) && idx >= 0) return -UK_EEXIST;      /* CREATE */
        if ((flags & 2) && idx < 0) return -UKX_ENODATA;     /* REPLACE */
        if (flags & ~3u) return -UK_EINVAL;
        if (uk_mem_check(k, val_addr, size, 1)) return -UK_EFAULT;
        if (idx < 0) idx = ukx_xattr_idx(s, mpath, name, 1);
        if (idx < 0) return -UK_ENOSPC;
        memcpy(s->xattr[idx].val, k->mem + val_addr, size);
        s->xattr[idx].vlen = size;
        return 0;
    }
    if (mode == 1) { /* get */
        if (idx < 0) return -UKX_ENODATA;
        if (!size) return (int32_t)s->xattr[idx].vlen;
        if (size < s->xattr[idx].vlen) return -UK_ERANGE;
        if (vm_write(k, val_addr, s->xattr[idx].val,
                     s->xattr[idx].vlen)) return -UK_EFAULT;
        return (int32_t)s->xattr[idx].vlen;
    }
    /* remove */
    if (idx < 0) return -UKX_ENODATA;
    s->xattr[idx].used = 0;
    return 0;
}
static int ukx_fd_path(uk_kernel *k, uint32_t fd, char *mpath,
                       size_t cap) {
    if (fd >= UK_NFD || !k->fds[fd].used) return -UK_EBADF;
    if (k->fds[fd].kind == UK_FD_FILE &&
        k->fds[fd].file < UK_NFILE && k->files[k->fds[fd].file].used) {
        snprintf(mpath, cap, "%s", k->files[k->fds[fd].file].path);
        return 0;
    }
    if (k->fds[fd].kind == UK_FD_HOSTFILE ||
        k->fds[fd].kind == UK_FD_DIR) {
        char guest[UK_PATH_CAP];
        if (k->fds[fd].obj < 0 || k->fds[fd].obj >= UK_NHOSTF)
            return -UK_EBADF;
        snprintf(guest, sizeof(guest), "%s",
                 k->hostfiles[k->fds[fd].obj].guest);
        uk_memfs_path(k, guest, mpath, cap);
        return 0;
    }
    return -UK_EINVAL;
}
/* preadv/pwritev 共用: 逐 iovec 调 pread64/pwrite64 (67/68),
 * offset -1 走当前文件偏移形态由 readv/writev 承接。 */
static int32_t ukx_preadv(uk_kernel *k, int is_write, uint32_t fd,
                          uint32_t iov, uint32_t iovcnt,
                          uint32_t off_lo, uint32_t flags) {
    uint32_t i, total = 0; uint64_t snap[16][2];
    if (flags & ~0xfu) return -UK_EINVAL;
    if ((int32_t)off_lo < -1) return -UK_EINVAL; /* BB3 */ /* RWF_* 已知位外拒绝 */
    if (iovcnt > 16) return -UK_EINVAL;
    if (uk_mem_check(k, iov, iovcnt * 16u, 1)) return -UK_EFAULT;
    memcpy(snap, k->mem + iov, iovcnt * 16u);
    for (i = 0; i < iovcnt; i++) {
        uint64_t base = snap[i][0], len = snap[i][1]; int32_t r;
        uint32_t save[9];
        if (!len) continue;
        if (base > UK_MEM || len > UK_MEM || base + len > UK_MEM)
            return total ? (int32_t)total : -UK_EFAULT;
        memcpy(save, k->reg, sizeof(save));
        k->reg[0] = fd; k->reg[1] = (uint32_t)base;
        k->reg[2] = (uint32_t)len;
        if ((int32_t)off_lo < 0) {
            k->reg[8] = is_write ? 66 : 65;
            k->reg[1] = iov + i * 16; k->reg[2] = 1;
        } else {
            k->reg[3] = off_lo + total;
            k->reg[8] = is_write ? 68 : 67;
        }
        r = ukx_sys_inner_nofilter(k);
        memcpy(k->reg, save, sizeof(save));
        if (r < 0) return total ? (int32_t)total : r;
        total += (uint32_t)r;
        if ((uint32_t)r < len) break;
    }
    return (int32_t)total;
}

/* ================= phase20 FAIL 面真面 =================
 * io_uring/fanotify/perf/bpf/userfaultfd/landlock(只建规则不强制)/
 * semop 阻塞/shm 真共享/seccomp filter 强制/inotify 目录/AIO 阻塞。
 * SELinux 只放行不变: 本段拒绝面只有参数校验与 guest 自装
 * seccomp filter (guest 自限, 非策略拒绝)。 */
static int32_t ukx_inner(uk_kernel *k, uint32_t nr, uint32_t a0,
                         uint32_t a1, uint32_t a2, uint32_t a3,
                         uint32_t a4, uint32_t a5) {
    uint32_t save[9]; int32_t r;
    memcpy(save, k->reg, sizeof(save));
    k->reg[0] = a0; k->reg[1] = a1; k->reg[2] = a2; k->reg[3] = a3;
    k->reg[4] = a4; k->reg[5] = a5; k->reg[8] = nr;
    r = ukx_sys_inner_nofilter(k);
    memcpy(k->reg, save, sizeof(save));
    return r;
}
static int ukx_gread(uk_kernel *k, uint32_t addr, void *dst, uint32_t n) {
    if (uk_mem_check(k, addr, n, 1)) return -1;
    memcpy(dst, k->mem + addr, n);
    return 0;
}
static int ukx_gwrite(uk_kernel *k, uint32_t addr, const void *src,
                      uint32_t n) {
    if (uk_mem_check(k, addr, n, 2)) return -1;
    memcpy(k->mem + addr, src, n);
    return 0;
}
static uint32_t ukx_rd32(uk_kernel *k, uint32_t addr) {
    uint32_t v = 0;
    if (!uk_mem_check(k, addr, 4, 1)) memcpy(&v, k->mem + addr, 4);
    return v;
}
static void ukx_wr32(uk_kernel *k, uint32_t addr, uint32_t v) {
    if (!uk_mem_check(k, addr, 4, 2)) memcpy(k->mem + addr, &v, 4);
}

/* ---- fanotify: mark 快照差分事件, read 投递 metadata+fd ---- */
static void ukx_fan_push(uk_kernel *k, int idx, uint64_t mask,
                         int32_t file) {
    uk_extra_state *s = uk_extra(k); int pos;
    if (s->fan[idx].qlen >= 64) return; /* 满丢弃登记 */
    pos = (s->fan[idx].qhead + s->fan[idx].qlen) % 64;
    s->fan[idx].q[pos].mask = mask;
    s->fan[idx].q[pos].file = file;
    s->fan[idx].q[pos].pid = k->cur_pid;
    s->fan[idx].qlen++;
}
static void ukx_fan_scan(uk_kernel *k, int idx) {
    uk_extra_state *s = uk_extra(k); int m;
    if (idx < 0 || idx >= 4 || !s->fan[idx].used) return;
    for (m = 0; m < 16; m++) {
        int32_t fi; int exists; uint32_t len = 0, mode = 0;
        int64_t mt = 0; uint64_t ev = 0;
        if (!s->fan[idx].mark[m].used) continue;
        fi = uk_file_find(k, s->fan[idx].mark[m].path);
        exists = fi >= 0;
        if (exists) {
            len = k->files[fi].len; mode = k->files[fi].mode;
            mt = k->files[fi].mtime_ns;
        }
        if (!s->fan[idx].mark[m].is_dir) {
            if (s->fan[idx].mark[m].exists && !exists) ev |= 0x400;
            else if (exists && (len != s->fan[idx].mark[m].len ||
                                mt != s->fan[idx].mark[m].mtime_ns))
                ev |= 0x2;   /* FAN_MODIFY */
            else if (exists && mode != s->fan[idx].mark[m].mode)
                ev |= 0x4;   /* FAN_ATTRIB */
            if (ev && (ev & s->fan[idx].mark[m].mask))
                ukx_fan_push(k, idx, ev, fi);
        } else {
            ukx_child cur[48]; int ncur, i, j;
            uint64_t mask = s->fan[idx].mark[m].mask;
            ncur = ukx_collect_children(k, s->fan[idx].mark[m].path,
                                        cur, 48);
            for (i = 0; i < s->fan[idx].mark[m].nchild; i++) {
                ukx_child *old = &s->fan[idx].mark[m].child[i];
                int found = -1;
                for (j = 0; j < ncur; j++)
                    if (!strcmp(cur[j].name, old->name)) found = j;
                if (found < 0) {
                    if (mask & 0x200u) { /* FAN_DELETE */
                        char cp[224]; int32_t cf;
                        snprintf(cp, sizeof(cp), "%s/%s",
                                 s->fan[idx].mark[m].path, old->name);
                        cf = uk_file_find(k, cp);
                        ukx_fan_push(k, idx, 0x200u |
                            ((old->mode & 0170000u) == 0040000u
                                 ? 0x40000000ull : 0), cf);
                    }
                } else if ((cur[found].len != old->len ||
                            cur[found].mtime_ns != old->mtime_ns) &&
                           (mask & 0x2u)) {
                    char cp[224];
                    snprintf(cp, sizeof(cp), "%s/%s",
                             s->fan[idx].mark[m].path, old->name);
                    ukx_fan_push(k, idx, 0x2, uk_file_find(k, cp));
                }
            }
            for (j = 0; j < ncur; j++) {
                int seen = 0, i2;
                for (i2 = 0; i2 < s->fan[idx].mark[m].nchild; i2++)
                    if (!strcmp(s->fan[idx].mark[m].child[i2].name,
                                cur[j].name)) seen = 1;
                if (!seen && (mask & 0x100u)) { /* FAN_CREATE */
                    char cp[224];
                    snprintf(cp, sizeof(cp), "%s/%s",
                             s->fan[idx].mark[m].path, cur[j].name);
                    ukx_fan_push(k, idx, 0x100u |
                        ((cur[j].mode & 0170000u) == 0040000u
                             ? 0x40000000ull : 0),
                        uk_file_find(k, cp));
                }
            }
            memcpy(s->fan[idx].mark[m].child, cur,
                   sizeof(ukx_child) * (size_t)ncur);
            s->fan[idx].mark[m].nchild = ncur;
        }
        s->fan[idx].mark[m].exists = exists;
        s->fan[idx].mark[m].len = len;
        s->fan[idx].mark[m].mtime_ns = mt;
        s->fan[idx].mark[m].mode = mode;
    }
}
static int32_t ukx_fan_read(uk_kernel *k, uk_fd *f, uint32_t buf,
                            uint32_t n) {
    uk_extra_state *s = uk_extra(k); uint32_t pos = 0;
    if (f->obj < 0 || f->obj >= 4 || !s->fan[f->obj].used)
        return -UK_EBADF;
    if (n < 24) return -UK_EINVAL;
    ukx_fan_scan(k, f->obj);
    while (s->fan[f->obj].qlen && pos + 24 <= n) {
        int h = s->fan[f->obj].qhead; uint8_t v[24]; int evfd = -1;
        memset(v, 0, sizeof(v));
        uk_put32(v, 0, 24);          /* event_len */
        v[4] = 3;                    /* vers FANOTIFY_METADATA_VERSION */
        v[6] = 24; v[7] = 0;         /* metadata_len u16@6 */
        ukx_put64(v, 8, s->fan[f->obj].q[h].mask);
        uk_put32(v, 20, (int32_t)s->fan[f->obj].q[h].pid);
        if (s->fan[f->obj].q[h].file >= 0 &&
            s->fan[f->obj].q[h].file < (int32_t)UK_NFILE &&
            k->files[s->fan[f->obj].q[h].file].used) {
            evfd = uk_alloc_fd(k);
            if (evfd >= 0) {
                memset(&k->fds[evfd], 0, sizeof(uk_fd));
                k->fds[evfd].used = 1; k->fds[evfd].kind = UK_FD_FILE;
                k->fds[evfd].file =
                    (uint32_t)s->fan[f->obj].q[h].file;
                k->fds[evfd].flags =
                    s->fan[f->obj].event_flags & 3u;
                k->fds[evfd].ofd = -1;
                k->fds[evfd].ctx =
                    k->files[s->fan[f->obj].q[h].file].ctx;
            }
        }
        uk_put32(v, 16, (uint32_t)evfd);
        if (ukx_gwrite(k, buf + pos, v, 24)) return -UK_EFAULT;
        pos += 24;
        s->fan[f->obj].qhead = (h + 1) % 64;
        s->fan[f->obj].qlen--;
    }
    if (!pos) return -UK_EAGAIN;
    return (int32_t)pos;
}

/* ---- perf_event_open: 计数面 (steps/vclock/墙钟), 采样环不建模 ---- */
static uint64_t ukx_perf_count(uk_kernel *k, int idx) {
    uk_extra_state *s = uk_extra(k); uint64_t cur = s->perf[idx].accum;
    if (s->perf[idx].disabled) return cur;
    if (s->perf[idx].type == 0) /* HARDWARE cycles/instructions ~ steps */
        cur += k->steps - s->perf[idx].base_steps;
    else if (s->perf[idx].config == 0 || s->perf[idx].config == 1)
        cur += (uint64_t)(ukx_mono_ns() - s->perf[idx].base_ns);
    else if (s->perf[idx].config == 3) /* context-switches ~ syscall 数 */
        cur += k->vclock - s->perf[idx].base_vclock;
    return cur;
}
static int32_t ukx_perf_read(uk_kernel *k, uk_fd *f, uint32_t buf,
                             uint32_t n) {
    uk_extra_state *s = uk_extra(k); uint8_t v[40]; uint32_t pos = 0;
    int64_t now = ukx_mono_ns();
    if (f->obj < 0 || f->obj >= 16 || !s->perf[f->obj].used)
        return -UK_EBADF;
    memset(v, 0, sizeof(v));
    ukx_put64(v, pos, ukx_perf_count(k, f->obj)); pos += 8;
    if (s->perf[f->obj].read_format & 1) { /* TOTAL_TIME_ENABLED */
        int64_t en = s->perf[f->obj].enabled_ns +
            (s->perf[f->obj].disabled ? 0 : now - s->perf[f->obj].base_ns);
        ukx_put64(v, pos, (uint64_t)en); pos += 8;
    }
    if (s->perf[f->obj].read_format & 2) { /* TOTAL_TIME_RUNNING */
        int64_t en = s->perf[f->obj].enabled_ns +
            (s->perf[f->obj].disabled ? 0 : now - s->perf[f->obj].base_ns);
        ukx_put64(v, pos, (uint64_t)en); pos += 8;
    }
    if (s->perf[f->obj].read_format & 4) { /* ID */
        ukx_put64(v, pos, (uint64_t)(f->obj + 1)); pos += 8;
    }
    if (n < pos) return -UK_EINVAL;
    if (ukx_gwrite(k, buf, v, pos)) return -UK_EFAULT;
    return (int32_t)pos;
}
static int32_t ukx_perf_ioctl(uk_kernel *k, uk_fd *f, uint32_t cmd,
                              uint32_t arg) {
    uk_extra_state *s = uk_extra(k); int idx = f->obj;
    (void)arg;
    if (idx < 0 || idx >= 16 || !s->perf[idx].used) return -UK_EBADF;
    switch (cmd) {
    case 0x2400: /* ENABLE */
        if (s->perf[idx].disabled) {
            s->perf[idx].disabled = 0;
            s->perf[idx].base_steps = k->steps;
            s->perf[idx].base_vclock = k->vclock;
            s->perf[idx].base_ns = ukx_mono_ns();
        }
        return 0;
    case 0x2401: /* DISABLE */
        if (!s->perf[idx].disabled) {
            s->perf[idx].accum = ukx_perf_count(k, idx);
            s->perf[idx].enabled_ns +=
                ukx_mono_ns() - s->perf[idx].base_ns;
            s->perf[idx].disabled = 1;
        }
        return 0;
    case 0x2403: /* RESET */
        s->perf[idx].accum = 0;
        s->perf[idx].base_steps = k->steps;
        s->perf[idx].base_vclock = k->vclock;
        s->perf[idx].base_ns = ukx_mono_ns();
        s->perf[idx].enabled_ns = 0;
        return 0;
    case 0x2402: /* REFRESH: 采样面未建模 */
        return -UK_EINVAL;
    default:
        return -UK_ENOTTY;
    }
}
/* ---- bpf: map CRUD + prog load 校验 + test_run 子集解释 ---- */
#define UKX_BPF_ENT 577 /* used u8 + key[64] + val[512] */
static int ukx_bpf_map_find(uk_extra_state *s, int idx,
                            const uint8_t *key) {
    uint32_t i;
    for (i = 0; i < s->bpfmap[idx].max_entries; i++) {
        uint8_t *e = s->bpfmap[idx].entries + i * UKX_BPF_ENT;
        if (e[0] && !memcmp(e + 1, key, s->bpfmap[idx].key_size))
            return (int)i;
    }
    return -1;
}
static int32_t ukx_bpf_map_create(uk_kernel *k, uint32_t attr) {
    uk_extra_state *s = uk_extra(k); uint8_t v[64]; int i;
    uint32_t type, ks, vs, maxe, flags;
    if (ukx_gread(k, attr, v, 32)) return -UK_EFAULT;
    memcpy(&type, v, 4); memcpy(&ks, v + 4, 4);
    memcpy(&vs, v + 8, 4); memcpy(&maxe, v + 12, 4);
    memcpy(&flags, v + 16, 4);
    if (type != 1 && type != 2) return -UK_EINVAL; /* HASH/ARRAY */
    if (!ks || ks > 64 || !vs || vs > 512) return -UK_EINVAL;
    if (type == 2 && ks != 4) return -UK_EINVAL;
    if (!maxe || maxe > 1024) return -UK_EINVAL;
    if (flags & ~0xfu) return -UK_EINVAL;
    for (i = 0; i < 16; i++) if (!s->bpfmap[i].used) break;
    if (i == 16) return -UK_ENOSPC;
    memset(&s->bpfmap[i], 0, sizeof(s->bpfmap[i]));
    s->bpfmap[i].entries =
        (uint8_t *)xmalloc((size_t)maxe * UKX_BPF_ENT);
    memset(s->bpfmap[i].entries, 0, (size_t)maxe * UKX_BPF_ENT);
    s->bpfmap[i].used = 1; s->bpfmap[i].ref = 1;
    s->bpfmap[i].type = type; s->bpfmap[i].key_size = ks;
    s->bpfmap[i].value_size = vs; s->bpfmap[i].max_entries = maxe;
    if (type == 2) { /* ARRAY 预分配零值 */
        uint32_t j;
        for (j = 0; j < maxe; j++) {
            uint8_t *e = s->bpfmap[i].entries + j * UKX_BPF_ENT;
            e[0] = 1; memcpy(e + 1, &j, 4);
        }
        s->bpfmap[i].nentries = maxe;
    }
    return ukx_alloc_fd_kind(k, UK_FD_BPF, i, 0);
}
static int ukx_bpf_fd_map(uk_kernel *k, uint32_t fd) {
    /* bpf fd obj 编码: map 0-15, prog 16-23 */
    if (fd >= UK_NFD || !k->fds[fd].used ||
        k->fds[fd].kind != UK_FD_BPF) return -1;
    if (k->fds[fd].obj < 0 || k->fds[fd].obj >= 16) return -1;
    return k->fds[fd].obj;
}
static int32_t ukx_bpf_map_op(uk_kernel *k, uint32_t cmd, uint32_t attr) {
    uk_extra_state *s = uk_extra(k); uint8_t v[64];
    uint32_t map_fd; uint64_t keyp, valp; int idx, ei;
    uint8_t key[64];
    if (ukx_gread(k, attr, v, 48)) return -UK_EFAULT;
    memcpy(&map_fd, v, 4);
    memcpy(&keyp, v + 8, 8); memcpy(&valp, v + 16, 8);
    idx = ukx_bpf_fd_map(k, map_fd);
    if (idx < 0 || !s->bpfmap[idx].used) return -UK_EBADF;
    if (keyp > UK_MEM || ukx_gread(k, (uint32_t)keyp, key,
                                    s->bpfmap[idx].key_size))
        return -UK_EFAULT;
    if (cmd == 4) { /* GET_NEXT_KEY: valp=next_key 输出 */
        uint32_t i; int start = ukx_bpf_map_find(s, idx, key);
        if (valp > UK_MEM) return -UK_EFAULT;
        for (i = (uint32_t)(start + 1); i < s->bpfmap[idx].max_entries;
             i++) {
            uint8_t *e = s->bpfmap[idx].entries + i * UKX_BPF_ENT;
            if (e[0]) {
                if (ukx_gwrite(k, (uint32_t)valp, e + 1,
                               s->bpfmap[idx].key_size))
                    return -UK_EFAULT;
                return 0;
            }
        }
        return -UK_ENOENT;
    }
    ei = ukx_bpf_map_find(s, idx, key);
    if (cmd == 1) { /* LOOKUP */
        if (ei < 0) return -UK_ENOENT;
        if (valp > UK_MEM ||
            ukx_gwrite(k, (uint32_t)valp,
                       s->bpfmap[idx].entries + ei * UKX_BPF_ENT + 65,
                       s->bpfmap[idx].value_size))
            return -UK_EFAULT;
        return 0;
    }
    if (cmd == 3) { /* DELETE */
        if (s->bpfmap[idx].type == 2) return -UK_EINVAL;
        if (ei < 0) return -UK_ENOENT;
        s->bpfmap[idx].entries[ei * UKX_BPF_ENT] = 0;
        s->bpfmap[idx].nentries--;
        return 0;
    }
    /* UPDATE cmd==2: flags 在 attr+24 (BPF_ANY0 NOEXIST1 EXIST2) */
    { uint64_t fl; memcpy(&fl, v + 24, 8);
      if (fl > 2) return -UK_EINVAL;
      if (ei >= 0 && fl == 1) return -UK_EEXIST;
      if (ei < 0 && fl == 2) return -UK_ENOENT;
      if (ei < 0) {
          uint32_t i;
          if (s->bpfmap[idx].nentries >= s->bpfmap[idx].max_entries)
              return -UK_ENOSPC;
          for (i = 0; i < s->bpfmap[idx].max_entries; i++)
              if (!s->bpfmap[idx].entries[i * UKX_BPF_ENT]) break;
          ei = (int)i;
          s->bpfmap[idx].entries[ei * UKX_BPF_ENT] = 1;
          memcpy(s->bpfmap[idx].entries + ei * UKX_BPF_ENT + 1, key,
                 s->bpfmap[idx].key_size);
          s->bpfmap[idx].nentries++;
      }
      if (valp > UK_MEM ||
          ukx_gread(k, (uint32_t)valp,
                    s->bpfmap[idx].entries + ei * UKX_BPF_ENT + 65,
                    s->bpfmap[idx].value_size))
          return -UK_EFAULT;
      return 0; }
}
static int32_t ukx_bpf_prog_load(uk_kernel *k, uint32_t attr) {
    uk_extra_state *s = uk_extra(k); uint8_t v[96]; int i;
    uint32_t type, cnt; uint64_t insnsp, licp; char lic[64];
    if (ukx_gread(k, attr, v, 72)) return -UK_EFAULT;
    memcpy(&type, v, 4); memcpy(&cnt, v + 4, 4);
    memcpy(&insnsp, v + 8, 8); memcpy(&licp, v + 16, 8);
    if (type > 32 || !cnt || cnt > 4096) return -UK_EINVAL;
    if (insnsp > UK_MEM || licp > UK_MEM) return -UK_EFAULT;
    if (vm_str(k, (uint32_t)licp, lic, sizeof(lic)))
        return -UK_EFAULT;
    /* 校验: 寄存器域/跳转向前/末尾 EXIT/call helper 已知集 */
    for (i = 0; i < (int)cnt; i++) {
        uint8_t ins[8]; uint8_t code, dst, src; int16_t off; int32_t imm;
        if (ukx_gread(k, (uint32_t)insnsp + i * 8, ins, 8))
            return -UK_EFAULT;
        code = ins[0]; dst = ins[1] & 0xf; src = ins[1] >> 4;
        memcpy(&off, ins + 2, 2); memcpy(&imm, ins + 4, 4);
        if (dst > 10 || src > 10) return -UK_EINVAL;
        if ((code & 0x07) == 0x05) { /* JMP */
            if ((code & 0xf0) == 0x90) { /* EXIT */
                if (i != (int)cnt - 1 && 0) return -UK_EINVAL;
            } else if ((code & 0xf0) == 0x80) { /* CALL helper */
                if (imm != 1 && imm != 2 && imm != 3 && imm != 5 &&
                    imm != 7)
                    return -UK_EINVAL;
            } else if (off < 0 || i + 1 + off >= (int)cnt)
                return -UK_EINVAL;
        }
    }
    { uint8_t ins[8];
      if (ukx_gread(k, (uint32_t)insnsp + (cnt - 1) * 8, ins, 8))
          return -UK_EFAULT;
      if (ins[0] != 0x95) return -UK_EINVAL; /* 末尾须 EXIT */ }
    for (i = 0; i < 8; i++) if (!s->bpfprog[i].used) break;
    if (i == 8) return -UK_ENOSPC;
    memset(&s->bpfprog[i], 0, sizeof(s->bpfprog[i]));
    s->bpfprog[i].insns = (uint8_t *)xmalloc(cnt * 8);
    if (ukx_gread(k, (uint32_t)insnsp, s->bpfprog[i].insns, cnt * 8)) {
        free(s->bpfprog[i].insns); return -UK_EFAULT;
    }
    s->bpfprog[i].used = 1; s->bpfprog[i].ref = 1;
    s->bpfprog[i].type = type; s->bpfprog[i].insn_cnt = cnt;
    snprintf(s->bpfprog[i].license, sizeof(s->bpfprog[i].license),
             "%s", lic);
    return ukx_alloc_fd_kind(k, UK_FD_BPF, 16 + i, 0);
}
/* test_run 子集解释: r1=ctx(伪地址 0x10000), r10=栈(0x20000,512B),
 * map value 指针伪地址 0x30000+槽偏移。ALU/JMP/LDX/STX/ST/LD_IMM64/
 * LD_MAP_FD/call helper 1/2/3/5/7。越界访问 -> -EFAULT。 */
#define UKX_BPF_CTX 0x10000ull
#define UKX_BPF_STK 0x20000ull
#define UKX_BPF_MAPV 0x30000ull
static uint8_t *ukx_bpf_mem(uk_extra_state *s, uint64_t addr,
                            uint32_t n, uint8_t *ctx, uint32_t ctxlen,
                            uint8_t *stk) {
    if (addr >= UKX_BPF_CTX && addr + n <= UKX_BPF_CTX + ctxlen)
        return ctx + (addr - UKX_BPF_CTX);
    if (addr >= UKX_BPF_STK - 512 && addr + n <= UKX_BPF_STK)
        return stk + (addr - (UKX_BPF_STK - 512));
    if (addr >= UKX_BPF_MAPV) {
        uint64_t off = addr - UKX_BPF_MAPV;
        int mi = (int)(off / (1024 * UKX_BPF_ENT));
        uint32_t ei = (uint32_t)((off % (1024 * UKX_BPF_ENT)) /
                                 UKX_BPF_ENT);
        uint32_t vo = (uint32_t)(off % UKX_BPF_ENT);
        if (mi < 16 && s->bpfmap[mi].used &&
            ei < s->bpfmap[mi].max_entries && vo >= 65 &&
            vo + n <= 65 + s->bpfmap[mi].value_size)
            return s->bpfmap[mi].entries + ei * UKX_BPF_ENT + vo;
    }
    return NULL;
}
static int32_t ukx_bpf_test_run(uk_kernel *k, uint32_t attr) {
    uk_extra_state *s = uk_extra(k); uint8_t v[64];
    uint32_t prog_fd, dsz_in, dsz_out, repeat;
    uint64_t din, dout; int pi;
    static uint8_t ctx[4096]; uint8_t stk[512];
    uint64_t r[11]; uint32_t pc = 0, steps = 0;
    if (ukx_gread(k, attr, v, 48)) return -UK_EFAULT;
    memcpy(&prog_fd, v, 4);
    memcpy(&dsz_in, v + 8, 4); memcpy(&dsz_out, v + 12, 4);
    memcpy(&din, v + 16, 8); memcpy(&dout, v + 24, 8);
    memcpy(&repeat, v + 32, 4);
    if (prog_fd >= UK_NFD || !k->fds[prog_fd].used ||
        k->fds[prog_fd].kind != UK_FD_BPF ||
        k->fds[prog_fd].obj < 16 || k->fds[prog_fd].obj >= 24)
        return -UK_EBADF;
    pi = k->fds[prog_fd].obj - 16;
    if (!s->bpfprog[pi].used) return -UK_EBADF;
    if (dsz_in > sizeof(ctx) || repeat > 1000) return -UK_EINVAL;
    memset(ctx, 0, sizeof(ctx)); memset(stk, 0, sizeof(stk));
    if (dsz_in && (din > UK_MEM ||
                   ukx_gread(k, (uint32_t)din, ctx, dsz_in)))
        return -UK_EFAULT;
    memset(r, 0, sizeof(r));
    r[1] = UKX_BPF_CTX; r[10] = UKX_BPF_STK;
    while (pc < s->bpfprog[pi].insn_cnt) {
        uint8_t *ins = s->bpfprog[pi].insns + pc * 8;
        uint8_t code = ins[0], dst = ins[1] & 0xf, src = ins[1] >> 4;
        int16_t off; int32_t imm; uint8_t cls = code & 0x07;
        memcpy(&off, ins + 2, 2); memcpy(&imm, ins + 4, 4);
        if (++steps > 100000) return -UK_EINVAL;
        pc++;
        if (cls == 0x07 || cls == 0x04) { /* ALU64/ALU32 */
            uint64_t a = r[dst];
            uint64_t b = (code & 0x08) ? r[src] : (uint64_t)(int64_t)imm;
            uint64_t res;
            switch (code & 0xf0) {
            case 0x00: res = a + b; break;
            case 0x10: res = a - b; break;
            case 0x20: res = a * b; break;
            case 0x30: res = b ? a / b : 0; break;
            case 0x40: res = a | b; break;
            case 0x50: res = a & b; break;
            case 0x60: res = a << (b & 63); break;
            case 0x70: res = a >> (b & 63); break;
            case 0x80: res = (uint64_t)(-(int64_t)a); break;
            case 0x90: res = b ? a % b : a; break;
            case 0xa0: res = a ^ b; break;
            case 0xb0: res = b; break;
            case 0xc0: res = (uint64_t)((int64_t)a >> (b & 63)); break;
            case 0xd0: /* END */
                if (imm == 16) res = __builtin_bswap16((uint16_t)a);
                else if (imm == 32) res = __builtin_bswap32((uint32_t)a);
                else res = __builtin_bswap64(a);
                break;
            default: return -UK_EINVAL;
            }
            r[dst] = cls == 0x04 ? (uint32_t)res : res;
        } else if (cls == 0x05 || cls == 0x06) { /* JMP/JMP32 */
            uint64_t a = cls == 0x06 ? (uint32_t)r[dst] : r[dst];
            uint64_t b = (code & 0x08) ? r[src] : (uint64_t)(int64_t)imm;
            int take = 0;
            if (cls == 0x06) b = (uint32_t)b;
            switch (code & 0xf0) {
            case 0x00: take = 1; break;
            case 0x10: take = a == b; break;
            case 0x20: take = a > b; break;
            case 0x30: take = a >= b; break;
            case 0x40: take = (a & b) != 0; break;
            case 0x50: take = a != b; break;
            case 0x60: take = (int64_t)a > (int64_t)b; break;
            case 0x70: take = (int64_t)a >= (int64_t)b; break;
            case 0xa0: take = a < b; break;
            case 0xb0: take = a <= b; break;
            case 0xc0: take = (int64_t)a < (int64_t)b; break;
            case 0xd0: take = (int64_t)a <= (int64_t)b; break;
            case 0x80: { /* CALL helper */
                if (imm == 1 || imm == 2 || imm == 3) {
                    int mi = (int)(r[1] - UKX_BPF_MAPV) /
                             (1024 * UKX_BPF_ENT);
                    uint8_t *kp;
                    if (r[1] < UKX_BPF_MAPV || mi >= 16 ||
                        !s->bpfmap[mi].used) { r[0] = 0; break; }
                    kp = ukx_bpf_mem(s, r[2], s->bpfmap[mi].key_size,
                                     ctx, dsz_in ? dsz_in : 1, stk);
                    if (!kp) return -UK_EFAULT;
                    if (imm == 1) {
                        int ei = ukx_bpf_map_find(s, mi, kp);
                        r[0] = ei < 0 ? 0 : UKX_BPF_MAPV +
                            (uint64_t)mi * 1024 * UKX_BPF_ENT +
                            (uint64_t)ei * UKX_BPF_ENT + 65;
                    } else if (imm == 2) {
                        uint8_t *vp = ukx_bpf_mem(s, r[3],
                            s->bpfmap[mi].value_size, ctx,
                            dsz_in ? dsz_in : 1, stk);
                        int ei = ukx_bpf_map_find(s, mi, kp);
                        if (!vp) return -UK_EFAULT;
                        if (ei < 0) {
                            uint32_t i2;
                            if (s->bpfmap[mi].nentries >=
                                s->bpfmap[mi].max_entries) {
                                r[0] = (uint64_t)-28; break;
                            }
                            for (i2 = 0; i2 < s->bpfmap[mi].max_entries;
                                 i2++)
                                if (!s->bpfmap[mi].entries[i2 *
                                        UKX_BPF_ENT]) break;
                            ei = (int)i2;
                            s->bpfmap[mi].entries[ei * UKX_BPF_ENT] = 1;
                            memcpy(s->bpfmap[mi].entries +
                                   ei * UKX_BPF_ENT + 1, kp,
                                   s->bpfmap[mi].key_size);
                            s->bpfmap[mi].nentries++;
                        }
                        memcpy(s->bpfmap[mi].entries +
                               ei * UKX_BPF_ENT + 65, vp,
                               s->bpfmap[mi].value_size);
                        r[0] = 0;
                    } else {
                        int ei = ukx_bpf_map_find(s, mi, kp);
                        if (ei < 0) r[0] = (uint64_t)-2;
                        else {
                            s->bpfmap[mi].entries[ei * UKX_BPF_ENT] = 0;
                            s->bpfmap[mi].nentries--;
                            r[0] = 0;
                        }
                    }
                } else if (imm == 5) r[0] = (uint64_t)ukx_mono_ns();
                else if (imm == 7) {
                    k->rng ^= k->rng << 13; k->rng ^= k->rng >> 7;
                    k->rng ^= k->rng << 17;
                    r[0] = (uint32_t)k->rng;
                } else return -UK_EINVAL;
                break; }
            case 0x90: goto done; /* EXIT */
            default: return -UK_EINVAL;
            }
            if (take && (code & 0xf0) != 0x80) pc += off;
        } else if (cls == 0x01 || cls == 0x02 || cls == 0x03) {
            /* LDX/STX/ST: size 位 0x18: 0=W4 0x08=H2 0x10=B1 0x18=DW8 */
            uint32_t sz = (code & 0x18) == 0x18 ? 8 :
                          (code & 0x18) == 0x10 ? 1 :
                          (code & 0x18) == 0x08 ? 2 : 4;
            if ((code & 0xe0) != 0x60 && (code & 0xe0) != 0x20 &&
                cls != 0x03)
                return -UK_EINVAL; /* 仅 MEM mode */
            if (cls == 0x01) { /* LDX */
                uint8_t *mp = ukx_bpf_mem(s, r[src] + off, sz, ctx,
                                          dsz_in ? dsz_in : 1, stk);
                uint64_t val = 0;
                if (!mp) return -UK_EFAULT;
                memcpy(&val, mp, sz);
                r[dst] = val;
            } else { /* STX/ST */
                uint8_t *mp = ukx_bpf_mem(s, r[dst] + off, sz, ctx,
                                          dsz_in ? dsz_in : 1, stk);
                uint64_t val = cls == 0x03 ? r[src] : (uint32_t)imm;
                if (!mp) return -UK_EFAULT;
                memcpy(mp, &val, sz);
            }
        } else if (cls == 0x00) { /* LD_IMM64 / LD_MAP_FD */
            uint8_t *ins2;
            if (pc >= s->bpfprog[pi].insn_cnt) return -UK_EINVAL;
            ins2 = s->bpfprog[pi].insns + pc * 8;
            if (src == 1) /* LD_MAP_FD: imm=map fd */
                r[dst] = UKX_BPF_MAPV +
                    (uint64_t)(ukx_bpf_fd_map(k, (uint32_t)imm) < 0
                                   ? 0 : ukx_bpf_fd_map(k, (uint32_t)imm)) *
                    1024 * UKX_BPF_ENT;
            else {
                uint32_t hi; memcpy(&hi, ins2 + 4, 4);
                r[dst] = (uint32_t)imm | ((uint64_t)hi << 32);
            }
            pc++;
        } else return -UK_EINVAL;
    }
    return -UK_EINVAL; /* 无 EXIT 落出 */
done:
    { uint32_t retval = (uint32_t)r[0];
      if (ukx_gwrite(k, attr + 4, &retval, 4)) return -UK_EFAULT;
      if (dout && dsz_out) {
          uint32_t n = dsz_out < dsz_in ? dsz_out : dsz_in;
          if (dout > UK_MEM || ukx_gwrite(k, (uint32_t)dout, ctx, n))
              return -UK_EFAULT;
          if (ukx_gwrite(k, attr + 12, &n, 4)) return -UK_EFAULT;
      }
      return 0; }
}
/* ---- userfaultfd: API/REGISTER/COPY/ZEROPAGE/WAKE 真面;
 * 缺页事件投递未接解释器 fault 路径 (登记): 注册区间访存仍走
 * 既有 SIGSEGV 面, read 无事件时 NONBLOCK 回 EAGAIN/阻塞重放 ---- */
static int32_t ukx_uffd_ioctl(uk_kernel *k, uk_fd *f, uint32_t cmd,
                              uint32_t arg) {
    uk_extra_state *s = uk_extra(k); int idx = f->obj;
    uint8_t v[48];
    if (idx < 0 || idx >= 4 || !s->uffd[idx].used) return -UK_EBADF;
    switch (cmd) {
    case 0xc018aa3fu: { /* UFFDIO_API */
        uint64_t api;
        if (ukx_gread(k, arg, v, 24)) return -UK_EFAULT;
        memcpy(&api, v, 8);
        if (api != 0xaa) return -UK_EINVAL;
        memset(v, 0, 24);
        ukx_put64(v, 0, 0xaa);
        ukx_put64(v, 8, 0); /* features: 无 WP/MINOR 宣称 */
        ukx_put64(v, 16, (1ull << 0) | (1ull << 1) | (1ull << 2) |
                         (1ull << 3) | (1ull << 4));
        if (ukx_gwrite(k, arg, v, 24)) return -UK_EFAULT;
        s->uffd[idx].api_done = 1;
        return 0; }
    case 0xc020aa00u: { /* UFFDIO_REGISTER {range{start,len},mode,ioctls} */
        uint64_t start, len; uint32_t mode;
        if (!s->uffd[idx].api_done) return -UK_EINVAL;
        if (ukx_gread(k, arg, v, 32)) return -UK_EFAULT;
        memcpy(&start, v, 8); memcpy(&len, v + 8, 8);
        memcpy(&mode, v + 16, 4);
        if (!len || (start & 4095) || (len & 4095) ||
            start + len > UK_MEM || mode & ~7u || !mode)
            return -UK_EINVAL;
        if (mode & 6u) return -UK_EINVAL; /* WP/MINOR 未宣称 */
        if (s->uffd[idx].nrange >= 16) return -UK_ENOSPC;
        s->uffd[idx].range[s->uffd[idx].nrange].start = start;
        s->uffd[idx].range[s->uffd[idx].nrange].len = len;
        s->uffd[idx].range[s->uffd[idx].nrange].mode = mode;
        s->uffd[idx].nrange++;
        ukx_put64(v, 24, (1ull << 1) | (1ull << 2) | (1ull << 3) |
                         (1ull << 4));
        if (ukx_gwrite(k, arg + 24, v + 24, 8)) return -UK_EFAULT;
        return 0; }
    case 0xc010aa01u: { /* UFFDIO_UNREGISTER {start,len} */
        uint64_t start, len; int i, j;
        if (ukx_gread(k, arg, v, 16)) return -UK_EFAULT;
        memcpy(&start, v, 8); memcpy(&len, v + 8, 8);
        for (i = 0; i < s->uffd[idx].nrange; i++)
            if (s->uffd[idx].range[i].start == start &&
                s->uffd[idx].range[i].len == len) {
                for (j = i + 1; j < s->uffd[idx].nrange; j++)
                    s->uffd[idx].range[j - 1] = s->uffd[idx].range[j];
                s->uffd[idx].nrange--;
                return 0;
            }
        return -UK_EINVAL; }
    case 0xc028aa03u: { /* UFFDIO_COPY {dst,src,len,mode,copy} */
        uint64_t dst, src, len; uint32_t mode;
        if (ukx_gread(k, arg, v, 40)) return -UK_EFAULT;
        memcpy(&dst, v, 8); memcpy(&src, v + 8, 8);
        memcpy(&len, v + 16, 8); memcpy(&mode, v + 24, 4);
        if (!len || (dst & 4095) || (len & 4095) ||
            dst + len > UK_MEM || src + len > UK_MEM ||
            mode & ~3u)
            return -UK_EINVAL;
        if (uk_mem_check(k, (uint32_t)src, (uint32_t)len, 1) ||
            uk_mem_check(k, (uint32_t)dst, (uint32_t)len, 2))
            return -UK_EFAULT;
        memmove(k->mem + dst, k->mem + src, (size_t)len);
        ukx_put64(v, 32, len);
        if (ukx_gwrite(k, arg + 32, v + 32, 8)) return -UK_EFAULT;
        return 0; }
    case 0xc020aa04u: { /* UFFDIO_ZEROPAGE {range,mode,zeropage} */
        uint64_t start, len; uint32_t mode;
        if (ukx_gread(k, arg, v, 32)) return -UK_EFAULT;
        memcpy(&start, v, 8); memcpy(&len, v + 8, 8);
        memcpy(&mode, v + 16, 4);
        if (!len || (start & 4095) || (len & 4095) ||
            start + len > UK_MEM || mode & ~1u)
            return -UK_EINVAL;
        if (uk_mem_check(k, (uint32_t)start, (uint32_t)len, 2))
            return -UK_EFAULT;
        memset(k->mem + start, 0, (size_t)len);
        ukx_put64(v, 24, len);
        if (ukx_gwrite(k, arg + 24, v + 24, 8)) return -UK_EFAULT;
        return 0; }
    case 0xc010aa02u: /* UFFDIO_WAKE {start,len} */
        if (ukx_gread(k, arg, v, 16)) return -UK_EFAULT;
        return 0;
    default:
        return -UK_ENOTTY;
    }
}

/* ---- io_uring: guest 环真面 (SQ/CQ/SQE 在 guest 内存) ---- */
static int ukx_uring_op_supported(uint32_t op) {
    switch (op) {
    case 0: case 1: case 2: case 3: case 6: case 11: case 17:
    case 18: case 19: case 21: case 22: case 23: case 30: case 33:
    case 34: case 35: case 36: case 37: case 38: case 39:
        return 1;
    default: return 0;
    }
}
static int32_t ukx_uring_exec(uk_kernel *k, int idx, const uint8_t *sqe) {
    uk_extra_state *s = uk_extra(k);
    uint8_t op = sqe[0], sflags = sqe[1];
    int32_t fd; uint64_t off, addr; uint32_t len, rwf;
    memcpy(&fd, sqe + 4, 4);
    memcpy(&off, sqe + 8, 8);
    memcpy(&addr, sqe + 16, 8);
    memcpy(&len, sqe + 24, 4);
    memcpy(&rwf, sqe + 32, 4);
    if (sflags & 1) { /* IOSQE_FIXED_FILE */
        if (fd < 0 || fd >= s->uring[idx].nfiles ||
            s->uring[idx].files[fd] < 0)
            return -UK_EBADF;
        fd = s->uring[idx].files[fd];
    }
    switch (op) {
    case 0: return 0; /* NOP */
    case 22: /* READ */
        if ((int64_t)off < 0)
            return ukx_inner(k, 63, fd, (uint32_t)addr, len, 0, 0, 0);
        return ukx_inner(k, 67, fd, (uint32_t)addr, len,
                         (uint32_t)off, 0, 0);
    case 23: /* WRITE */
        if ((int64_t)off < 0)
            return ukx_inner(k, 64, fd, (uint32_t)addr, len, 0, 0, 0);
        return ukx_inner(k, 68, fd, (uint32_t)addr, len,
                         (uint32_t)off, 0, 0);
    case 1: /* READV: len=iovcnt */
        return ukx_inner(k, 69, fd, (uint32_t)addr, len,
                         (uint32_t)off, 0, 0);
    case 2: /* WRITEV */
        return ukx_inner(k, 70, fd, (uint32_t)addr, len,
                         (uint32_t)off, 0, 0);
    case 3: /* FSYNC (rwf bit0=datasync) */
        return ukx_inner(k, (rwf & 1) ? 83 : 82, fd, 0, 0, 0, 0, 0);
    case 6: { /* POLL_ADD: 同步就绪判定 (FAST_POLL 未宣称) */
        uint16_t rev = 0;
        if (fd < 0 || fd >= (int32_t)UK_NFD || !k->fds[fd].used)
            return -UK_EBADF;
        rev = uk_poll_rev(k, &k->fds[fd], NULL);
        return (int32_t)(rev & (uint16_t)rwf); }
    case 11: { /* TIMEOUT: addr=timespec, off=count(须0), rwf flags */
        uint64_t sec, nsec; int64_t ms;
        if (off) return -UK_EINVAL; /* count 完成未建模 */
        if (addr > UK_MEM || uk_mem_check(k, (uint32_t)addr, 16, 1))
            return -UK_EFAULT;
        memcpy(&sec, k->mem + addr, 8);
        memcpy(&nsec, k->mem + addr + 8, 8);
        ms = (int64_t)sec * 1000 + (int64_t)nsec / 1000000;
        if (rwf & 1) { /* ABS: 单调钟绝对时刻 */
            int64_t now = ukx_mono_ns() / 1000000;
            ms = ms > now ? ms - now : 0;
        }
        if (ms > 10000) ms = 10000; /* 宿主睡眠上限登记 */
        if (ms > 0) {
            struct timespec ts;
            ts.tv_sec = ms / 1000; ts.tv_nsec = (ms % 1000) * 1000000;
            nanosleep(&ts, NULL);
        }
        return -62; /* -ETIME */ }
    case 17: /* FALLOCATE: len, rwf=mode, off */
        return ukx_inner(k, 47, fd, rwf, (uint32_t)off, len, 0, 0);
    case 18: /* OPENAT: fd=dirfd addr=path len=mode rwf=flags */
        return ukx_inner(k, 56, fd, (uint32_t)addr, rwf, len, 0, 0);
    case 19: /* CLOSE */
        return ukx_inner(k, 57, fd, 0, 0, 0, 0, 0);
    case 21: /* STATX: addr=path len=flags rwf=mask off=buf */
        return ukx_inner(k, 291, fd, (uint32_t)addr, len, rwf,
                         (uint32_t)off, 0);
    case 30: /* SPLICE: fd=in, off=in_off 指针形态近似 len, addr=out fd
              * (splice_fd_in 在 sqe+52) */
        { uint32_t out_fd; memcpy(&out_fd, sqe + 52, 4);
          return ukx_inner(k, 76, fd, 0, out_fd, 0, len, rwf); }
    case 33: /* TEE */
        { uint32_t out_fd; memcpy(&out_fd, sqe + 52, 4);
          return ukx_inner(k, 77, fd, out_fd, len, rwf, 0, 0); }
    case 34: /* SHUTDOWN: len=how */
        return ukx_inner(k, 210, fd, len, 0, 0, 0, 0);
    case 35: /* RENAMEAT: fd=olddir addr=old off=newdir? 近似:
              * addr2=newpath 在 off, rwf=flags, newdir=splice_fd_in */
        { uint32_t ndir; memcpy(&ndir, sqe + 52, 4);
          return ukx_inner(k, 276, fd, (uint32_t)addr, ndir,
                           (uint32_t)off, rwf, 0); }
    case 36: /* UNLINKAT: fd=dirfd addr=path rwf=flags */
        return ukx_inner(k, 35, fd, (uint32_t)addr, rwf, 0, 0, 0);
    case 37: /* MKDIRAT: len=mode */
        return ukx_inner(k, 34, fd, (uint32_t)addr, len, 0, 0, 0);
    case 38: /* SYMLINKAT: addr=target off=newdir? linkpath 在 len
              * 指针不合形态, 登记 EINVAL */
        return -UK_EINVAL;
    case 39: /* LINKAT: fd=olddir addr=old off=newpath rwf=flags
              * newdir=splice_fd_in */
        { uint32_t ndir; memcpy(&ndir, sqe + 52, 4);
          return ukx_inner(k, 37, fd, (uint32_t)addr, ndir,
                           (uint32_t)off, rwf, 0); }
    default:
        return -UK_EINVAL;
    }
}
static int32_t ukx_uring_enter(uk_kernel *k, uint32_t fd,
                               uint32_t to_submit, uint32_t min_complete,
                               uint32_t flags) {
    uk_extra_state *s = uk_extra(k); int idx;
    uint32_t sq_head, sq_tail, sq_mask, cq_head, cq_tail, cq_mask;
    uint32_t avail, n, i, submitted = 0;
    if (fd >= UK_NFD || !k->fds[fd].used ||
        k->fds[fd].kind != UK_FD_IOURING) return -UK_EBADF;
    idx = k->fds[fd].obj;
    if (idx < 0 || idx >= 4 || !s->uring[idx].used) return -UK_EBADF;
    if (flags & ~0xfu) return -UK_EINVAL; /* GETEVENTS1 SQ_WAKEUP2
                                             SQ_WAIT4 EXT_ARG8(未支持) */
    if (flags & 8) return -UK_EINVAL;
    if (!s->uring[idx].sq_ring || !s->uring[idx].cq_ring ||
        !s->uring[idx].sqes)
        return -UK_EINVAL; /* 环未 mmap */
    sq_head = ukx_rd32(k, s->uring[idx].sq_ring + 0);
    sq_tail = ukx_rd32(k, s->uring[idx].sq_ring + 4);
    sq_mask = ukx_rd32(k, s->uring[idx].sq_ring + 8);
    cq_head = ukx_rd32(k, s->uring[idx].cq_ring + 0);
    cq_tail = ukx_rd32(k, s->uring[idx].cq_ring + 4);
    cq_mask = ukx_rd32(k, s->uring[idx].cq_ring + 8);
    avail = sq_tail - sq_head;
    n = to_submit < avail ? to_submit : avail;
    for (i = 0; i < n; i++) {
        uint32_t sqi = ukx_rd32(k, s->uring[idx].sq_ring + 24 +
                                ((sq_head + i) & sq_mask) * 4);
        uint8_t sqe[64]; int32_t res; uint64_t user_data;
        if (sqi >= s->uring[idx].sq_entries) { res = -UK_EINVAL; }
        else {
            if (ukx_gread(k, s->uring[idx].sqes + sqi * 64, sqe, 64))
                return -UK_EFAULT;
            res = ukx_uring_exec(k, idx, sqe);
            memcpy(&user_data, sqe + 32, 8);
            if (!(sqe[1] & 0x40) || res < 0) { /* CQE_SKIP_SUCCESS */
                uint32_t cqi = (cq_tail & cq_mask);
                uint8_t cqe[16];
                memset(cqe, 0, sizeof(cqe));
                ukx_put64(cqe, 0, user_data);
                uk_put32(cqe, 8, (uint32_t)res);
                if (ukx_gwrite(k, s->uring[idx].cq_ring + 20 +
                               cqi * 16, cqe, 16))
                    return -UK_EFAULT;
                cq_tail++;
            }
        }
        submitted++;
    }
    ukx_wr32(k, s->uring[idx].sq_ring + 0, sq_head + submitted);
    ukx_wr32(k, s->uring[idx].cq_ring + 4, cq_tail);
    if (submitted && s->uring[idx].eventfd_obj >= 0 &&
        s->uring[idx].eventfd_obj < UK_NEVENTFD &&
        k->eventfds[s->uring[idx].eventfd_obj].used) {
        k->eventfds[s->uring[idx].eventfd_obj].counter += submitted;
        k->eventfds[s->uring[idx].eventfd_obj].gen++;
    }
    if ((flags & 1) && min_complete &&
        (cq_tail - cq_head) < min_complete && !submitted) {
        /* GETEVENTS 等待: 阻塞重放 (他线程/进程 submit 可完成) */
        k->block_req.kind = 9; k->block_req.obj = idx;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN;
    }
    return (int32_t)submitted;
}
static int32_t ukx_uring_mmap(uk_kernel *k, uint32_t fd, uint32_t addr,
                              uint32_t len, uint32_t prot,
                              uint32_t flags, uint32_t off) {
    uk_extra_state *s = uk_extra(k); int idx; int32_t r;
    if (fd >= UK_NFD || !k->fds[fd].used ||
        k->fds[fd].kind != UK_FD_IOURING) return -UK_EBADF;
    idx = k->fds[fd].obj;
    if (idx < 0 || idx >= 4 || !s->uring[idx].used) return -UK_EBADF;
    if (off != 0 && off != 0x8000000u && off != 0x10000000u)
        return -UK_EINVAL;
    r = ukx_inner(k, 222, addr, len, prot,
                  (flags & ~0xfu) | 0x21, 0xffffffffu, 0);
    if (r < 0) return r;
    if (off == 0) s->uring[idx].sq_ring = (uint32_t)r;
    else if (off == 0x8000000u) s->uring[idx].cq_ring = (uint32_t)r;
    else s->uring[idx].sqes = (uint32_t)r;
    /* 初始化环头 (guest liburing 亦会读 mask/entries) */
    if (off == 0) {
        ukx_wr32(k, (uint32_t)r + 0, 0);
        ukx_wr32(k, (uint32_t)r + 4, 0);
        ukx_wr32(k, (uint32_t)r + 8, s->uring[idx].sq_entries - 1);
        ukx_wr32(k, (uint32_t)r + 12, s->uring[idx].sq_entries);
    } else if (off == 0x8000000u) {
        ukx_wr32(k, (uint32_t)r + 0, 0);
        ukx_wr32(k, (uint32_t)r + 4, 0);
        ukx_wr32(k, (uint32_t)r + 8, s->uring[idx].cq_entries - 1);
        ukx_wr32(k, (uint32_t)r + 12, s->uring[idx].cq_entries);
    }
    return r;
}
/* ---- guest seccomp filter 强制 (cBPF 评估) ---- */
static int ukx_seccomp_validate(const uint8_t *insns, uint16_t len) {
    int i;
    if (!len || len > 4096) return -1;
    for (i = 0; i < len; i++) {
        uint16_t code; uint8_t jt, jf;
        memcpy(&code, insns + i * 8, 2);
        jt = insns[i * 8 + 2]; jf = insns[i * 8 + 3];
        switch (code) {
        case 0x20: case 0x00: /* LD_W_ABS / LD_W_LEN */
        case 0x04: case 0x0c: case 0x14: case 0x1c: case 0x24:
        case 0x2c: case 0x34: case 0x3c: case 0x44: case 0x4c:
        case 0x54: case 0x5c: case 0x64: case 0x6c: case 0x74:
        case 0x7c: case 0x84: case 0x8c: case 0x94: case 0x9c:
        case 0xa4: case 0xac: /* ALU K/X 全形 */
        case 0x06: case 0x16: /* RET_K / RET_A */
        case 0x07: case 0x17: /* TAX/TXA */
        case 0x02: case 0x03: /* ST / STX */
        case 0x60: case 0x61: /* LD_MEM / LDX_MEM */
            break;
        case 0x05: /* JA: k 为跳距 */
            { uint32_t kk; memcpy(&kk, insns + i * 8 + 4, 4);
              if (i + 1 + (int)kk >= len) return -1; }
            break;
        case 0x15: case 0x1d: case 0x25: case 0x2d: case 0x35:
        case 0x3d: case 0x45: case 0x4d: /* JEQ/JGT/JGE/JSET K/X */
            if (i + 1 + jt >= len || i + 1 + jf >= len) return -1;
            break;
        default:
            return -1;
        }
    }
    { uint16_t code; memcpy(&code, insns + (len - 1) * 8, 2);
      if (code != 0x06 && code != 0x16) return -1; }
    return 0;
}
static uint32_t ukx_seccomp_eval(const uint8_t *insns, uint16_t len,
                                 const uint32_t *data) {
    uint32_t a = 0, x = 0, mem[16]; int pc = 0, guard = 0;
    memset(mem, 0, sizeof(mem));
    while (pc >= 0 && pc < len && guard++ < 8192) {
        uint16_t code; uint8_t jt, jf; uint32_t kk;
        memcpy(&code, insns + pc * 8, 2);
        jt = insns[pc * 8 + 2]; jf = insns[pc * 8 + 3];
        memcpy(&kk, insns + pc * 8 + 4, 4);
        pc++;
        switch (code) {
        case 0x20: a = kk < 64 ? data[kk / 4] : 0; break;
        case 0x00: a = 64; break;
        case 0x60: a = kk < 16 ? mem[kk] : 0; break;
        case 0x61: x = kk < 16 ? mem[kk] : 0; break;
        case 0x02: if (kk < 16) mem[kk] = a; break;
        case 0x03: if (kk < 16) mem[kk] = x; break;
        case 0x07: x = a; break;
        case 0x17: a = x; break;
        case 0x06: return kk;
        case 0x16: return a;
        case 0x05: pc += (int)kk; break;
        case 0x15: pc += a == kk ? jt : jf; break;
        case 0x1d: pc += a == x ? jt : jf; break;
        case 0x25: pc += a > kk ? jt : jf; break;
        case 0x2d: pc += a > x ? jt : jf; break;
        case 0x35: pc += a >= kk ? jt : jf; break;
        case 0x3d: pc += a >= x ? jt : jf; break;
        case 0x45: pc += (a & kk) ? jt : jf; break;
        case 0x4d: pc += (a & x) ? jt : jf; break;
        default: { /* ALU */
            uint32_t b = (code & 0x08) ? x : kk;
            switch (code & 0xf0) {
            case 0x00: a += b; break;
            case 0x10: a -= b; break;
            case 0x20: a *= b; break;
            case 0x30: a = b ? a / b : 0; break;
            case 0x40: a |= b; break;
            case 0x50: a &= b; break;
            case 0x60: a <<= b & 31; break;
            case 0x70: a >>= b & 31; break;
            case 0x80: a = (uint32_t)(-(int32_t)a); break;
            case 0x90: a = b ? a % b : a; break;
            case 0xa0: a ^= b; break;
            case 0xb0: a = b; break;
            case 0xc0: a = (uint32_t)((int32_t)a >> (b & 31)); break;
            default: return 0x80000000u;
            }
            break; }
        }
    }
    return 0x80000000u; /* 越界/超步: KILL 形态 */
}
/* uk_sys_inner 入口调用: 返回 1 已处置 (r 为 syscall 返回值)。
 * 只评估 guest 直接 syscall: 内部合成调用 (sys_depth>0 的
 * ukx_inner 等) 不经此面, 防 splice/shmat 合成号误杀。 */
static int uk_extra_seccomp_check(uk_kernel *k, uint32_t nr,
                                  int32_t *out) {
    uk_extra_state *s = uk_extra(k);
    uk_proc *p = uk_cur_proc(k);
    uint32_t data[16]; int i, depth;
    uint32_t pid = p->pid;
    if (nr >= 1000) return 0; /* 私有号不进 guest filter 面 */
    if (ukx_internal_depth > 0) return 0; /* 内部合成号不评估 */
    for (depth = 0; depth < 8 && pid; depth++) {
        int slot = -1;
        for (i = 0; i < 32; i++)
            if (s->seccomp_px[i].used && s->seccomp_px[i].pid == pid)
                slot = i;
        if (slot >= 0 &&
            (s->seccomp_px[slot].strict || s->seccomp_px[slot].nfilt)) {
            uint32_t action = 0x7fff0000u;
            if (s->seccomp_px[slot].strict) {
                /* STRICT: read/write/exit/exit_group/rt_sigreturn */
                if (nr != 63 && nr != 64 && nr != 93 && nr != 94 &&
                    nr != 139)
                    action = 0x80000000u;
            } else {
                memset(data, 0, sizeof(data));
                data[0] = nr;
                data[1] = 0xC00000B7u; /* AUDIT_ARCH_AARCH64 */
                data[2] = k->pc; data[3] = 0;
                for (i = 0; i < 6; i++) {
                    data[4 + i * 2] = k->reg[i];
                    data[5 + i * 2] = 0;
                }
                for (i = 0; i < s->seccomp_px[slot].nfilt; i++) {
                    uint32_t act = ukx_seccomp_eval(
                        s->seccomp_px[slot].filt[i].insns,
                        s->seccomp_px[slot].filt[i].len, data);
                    /* 多 filter: 取最严 (action 高位小者严) */
                    if ((act & 0xffff0000u) < (action & 0xffff0000u) ||
                        action == 0x7fff0000u)
                        action = act;
                    if ((action & 0xffff0000u) == 0) break;
                }
            }
            switch (action & 0xffff0000u) {
            case 0x7fff0000u: return 0;              /* ALLOW */
            case 0x7ffc0000u: return 0;              /* LOG: 放行 */
            case 0x00050000u:                        /* ERRNO */
                *out = -(int32_t)(action & 0xfff);
                if (!*out) *out = -UK_EINVAL;
                return 1;
            case 0x00030000u:                        /* TRAP */
                uk_sig_send(k, p, 31);               /* SIGSYS */
                *out = -UK_ENOSYS;
                return 1;
            case 0x7ff00000u:                        /* TRACE 无 tracer */
            case 0x7fc00000u:                        /* USER_NOTIF 无 supervisor */
                *out = -UK_ENOSYS;
                return 1;
            default:                                 /* KILL_PROCESS/THREAD */
                uk_tls_halted = 1; uk_tls_exitcode = 128 + 31;
                if (k->mm_owner == 1000) {
                    k->halted = 1; k->exitcode = 128 + 31;
                }
                *out = -UK_ENOSYS;
                return 1;
            }
        }
        { uk_proc *par = uk_proc_find(k, pid);
          pid = par ? par->ppid : 0; }
    }
    return 0;
}

/* ---- semop 原子尝试 (阻塞重放/waiter 共用) ---- */
static int32_t ukx_sem_try(uk_kernel *k, int semid, uint32_t sembuf,
                           uint32_t nsops, uint32_t pid,
                           const uint8_t *mem) {
    uk_extra_state *s = uk_extra(k); uint32_t i;
    int sim[32]; int can = 1;
    if (semid < 0 || semid >= 16 || !s->sem[semid].used)
        return -UK_EINVAL;
    if (!nsops || nsops > 32) return -UK_EINVAL;
    if (sembuf > UK_MEM || nsops * 6u > UK_MEM - sembuf)
        return -UK_EFAULT;
    memcpy(sim, s->sem[semid].val, sizeof(sim));
    for (i = 0; i < nsops; i++) {
        uint16_t num; int16_t op;
        memcpy(&num, mem + sembuf + i * 6, 2);
        memcpy(&op, mem + sembuf + i * 6 + 2, 2);
        if (num >= s->sem[semid].nsems) return -UK_EINVAL;
        if (op < 0 && sim[num] < -op) can = 0;
        if (op == 0 && sim[num] != 0) can = 0;
        sim[num] += op;
    }
    if (!can) return -UK_EAGAIN;
    for (i = 0; i < nsops; i++) {
        uint16_t num; int16_t op; uint16_t fl;
        memcpy(&num, mem + sembuf + i * 6, 2);
        memcpy(&op, mem + sembuf + i * 6 + 2, 2);
        memcpy(&fl, mem + sembuf + i * 6 + 4, 2);
        s->sem[semid].val[num] += op;
        if ((fl & 0x1000) && op) { /* SEM_UNDO 登记 */
            int j;
            for (j = 0; j < 64; j++)
                if (s->semundo[j].used && s->semundo[j].pid == pid &&
                    s->semundo[j].semid == semid &&
                    s->semundo[j].num == num) break;
            if (j == 64)
                for (j = 0; j < 64; j++)
                    if (!s->semundo[j].used) break;
            if (j < 64) {
                s->semundo[j].used = 1; s->semundo[j].pid = pid;
                s->semundo[j].semid = semid; s->semundo[j].num = num;
                s->semundo[j].adj -= op;
            }
        }
    }
    s->sem[semid].last_pid = pid;
    return 0;
}
/* ---- AIO 完成收集 (io_getevents/waiter 共用) ---- */
static int32_t ukx_aio_collect(uk_kernel *k, int idx, uint32_t min_nr,
                               uint32_t max_nr, uint32_t events,
                               uint8_t *mem) {
    uk_extra_state *s = uk_extra(k); uint32_t i, n;
    if (idx < 0 || idx >= 8 || !s->aio[idx].used) return -UK_EINVAL;
    n = max_nr < (uint32_t)s->aio[idx].qlen ? max_nr
                                             : (uint32_t)s->aio[idx].qlen;
    if (n < min_nr) return -UK_EAGAIN;
    if (events > UK_MEM || n * 32u > UK_MEM - events)
        return -UK_EFAULT;
    for (i = 0; i < n; i++) {
        int h = s->aio[idx].qhead; uint8_t v[32];
        memset(v, 0, sizeof(v));
        ukx_put64(v, 0, s->aio[idx].q[h].data);
        ukx_put64(v, 8, s->aio[idx].q[h].obj);
        ukx_put64(v, 16, (uint64_t)s->aio[idx].q[h].res);
        ukx_put64(v, 24, (uint64_t)s->aio[idx].q[h].res2);
        memcpy(mem + events + i * 32, v, 32);
        s->aio[idx].qhead = (h + 1) % 64;
        s->aio[idx].qlen--;
    }
    return (int32_t)n;
}
/* waiter kind 10=AIO getevents 11=semop: 就绪则 copy-out/apply 并
 * 给出唤醒结果; 超时由 uk_service_waiters 按 deadline 处置。 */
static void ukx_acct_on_exit(uk_kernel *k, uint32_t pid);
static int uk_extra_waiter_complete(uk_kernel *k, uk_waiter *w,
                                    int32_t *result) {
    if (w->kind == 10) {
        int32_t r = ukx_aio_collect(k, w->obj, w->options, w->len,
                                    w->buf, w->mem);
        if (r == -UK_EAGAIN) return 0;
        *result = r;
        return 1;
    }
    if (w->kind == 11) {
        int32_t r = ukx_sem_try(k, w->obj, w->buf, w->len, w->pid,
                                w->mem);
        if (r == -UK_EAGAIN) return 0;
        *result = r;
        return 1;
    }
    return 0;
}
static void uk_extra_on_proc_exit(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i;
    ukx_acct_on_exit(k, pid);
    for (i = 0; i < UK_NPROC; i++)
        if (s->rseq[i].used && s->rseq[i].pid == pid)
            s->rseq[i].used = 0;
    for (i = 0; i < 64; i++)
        if (s->mseal[i].used && s->mseal[i].pid == pid)
            s->mseal[i].used = 0;
    for (i = 0; i < 64; i++) { /* SEM_UNDO 回滚 */
        if (s->semundo[i].used && s->semundo[i].pid == pid) {
            int id = s->semundo[i].semid;
            if (id >= 0 && id < 16 && s->sem[id].used) {
                int nv = s->sem[id].val[s->semundo[i].num] +
                         s->semundo[i].adj;
                s->sem[id].val[s->semundo[i].num] = nv < 0 ? 0 : nv;
            }
            s->semundo[i].used = 0;
        }
    }
    for (i = 0; i < 32; i++) /* shm detach 记账 */
        if (s->shmatt[i].used && s->shmatt[i].pid == pid) {
            int id = s->shmatt[i].shmid;
            s->shmatt[i].used = 0;
            if (id >= 0 && id < 16 && s->shm[id].used) {
                if (s->shm[id].nattch > 0) s->shm[id].nattch--;
                if (s->shm[id].destroyed && !s->shm[id].nattch) {
                    if (s->shm[id].file >= 0)
                        k->files[s->shm[id].file].used = 0;
                    s->shm[id].used = 0;
                }
            }
        }
    for (i = 0; i < 32; i++) /* seccomp 登记清理 */
        if (s->seccomp_px[i].used && s->seccomp_px[i].pid == pid) {
            int j;
            for (j = 0; j < s->seccomp_px[i].nfilt; j++)
                free(s->seccomp_px[i].filt[j].insns);
            memset(&s->seccomp_px[i], 0, sizeof(s->seccomp_px[i]));
        }
}
/* ---- 新 fd kind 的 write/ioctl 面 ---- */
static int32_t uk_extra_waiter_timeout(uk_kernel *k, uk_waiter *w) {
    uk_extra_state *s = uk_extra(k);
    if (w->kind == 10) /* AIO 超时回已集数 */
        return ukx_aio_collect(k, w->obj, 0, w->len, w->buf, w->mem);
    (void)s;
    return -UK_EAGAIN; /* semtimedop 超时 */
}
static int32_t uk_extra_write(uk_kernel *k, uint32_t fd, uint32_t buf,
                              uint32_t n) {
    uk_fd *f = &k->fds[fd];
    (void)buf; (void)n;
    switch (f->kind) {
    case UK_FD_FANOTIFY:
        /* permission 事件未建模 (mark 时已拒 PERM mask), 响应写无面 */
        return -UK_EINVAL;
    default:
        return -UK_EINVAL;
    }
}
static int32_t uk_extra_ioctl(uk_kernel *k, uint32_t fd, uint32_t cmd,
                              uint32_t arg) {
    uk_fd *f = &k->fds[fd];
    switch (f->kind) {
    case UK_FD_PERF: return ukx_perf_ioctl(k, f, cmd, arg);
    case UK_FD_UFFD: return ukx_uffd_ioctl(k, f, cmd, arg);
    case UK_FD_FANOTIFY:
        if (cmd == 0x541bu) { /* FIONREAD: 事件字节数 */
            uk_extra_state *s = uk_extra(k); uint8_t v[4];
            ukx_fan_scan(k, f->obj);
            uk_put32(v, 0, (uint32_t)s->fan[f->obj].qlen * 24);
            return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
        }
        return -UK_ENOTTY;
    case UK_FD_IOURING:
        if (cmd == 0x541bu) {
            uk_extra_state *s = uk_extra(k); uint8_t v[4];
            uint32_t avail = 0;
            if (f->obj >= 0 && f->obj < 4 && s->uring[f->obj].cq_ring)
                avail = ukx_rd32(k, s->uring[f->obj].cq_ring + 4) -
                        ukx_rd32(k, s->uring[f->obj].cq_ring + 0);
            uk_put32(v, 0, avail * 16);
            return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
        }
        return -UK_ENOTTY;
    default:
        return -UK_ENOTTY;
    }
}
/* syscall 入口扫描: 上一 syscall 的文件系统变更在此捕获为
 * inotify/fanotify 事件 (快照差分需在下一变更前取样)。 */
static void uk_extra_notify_scan(uk_kernel *k) {
    uk_extra_state *s = uk_extra(k); int i;
    static __thread int in_scan;
    if (in_scan || ukx_internal_depth > 0) return;
    in_scan = 1;
    for (i = 0; i < 8; i++)
        if (s->inotify[i].used) ukx_inotify_scan(k, i);
    for (i = 0; i < 4; i++)
        if (s->fan[i].used) ukx_fan_scan(k, i);
    in_scan = 0;
}
/* ---- phase21: rseq 注册面 (293, 由 ukernel.c inner 转入) ----
 * 单 CPU 画像: cpu_id/node_id/mm_cid 恒 0 真值; rseq_cs 置 0。
 * 临界区 abort 语义未建模 (登记): 调度切换只在 svc 边界,
 * guest rseq_cs 非空时不做 abort 重定向。 */
static int32_t ukx_rseq(uk_kernel *k, uint32_t addr, uint32_t len,
                        uint32_t flags, uint32_t sig, uk_proc *p) {
    uk_extra_state *s = uk_extra(k); int i, slot = -1;
    if (flags & ~1u) return -UK_EINVAL;
    for (i = 0; i < UK_NPROC; i++) {
        if (s->rseq[i].used && s->rseq[i].pid == p->pid) slot = i;
    }
    if (flags & 1u) { /* RSEQ_FLAG_UNREGISTER */
        if (slot < 0 || s->rseq[slot].addr != addr ||
            s->rseq[slot].len != len || s->rseq[slot].sig != sig)
            return -UK_EINVAL;
        s->rseq[slot].used = 0;
        return 0;
    }
    if (len < 32 || (addr & 31u)) return -UK_EINVAL;
    if (uk_mem_check(k, addr, len < 64 ? len : 64, 2)) return -UK_EFAULT;
    if (slot >= 0) return -UK_EBUSY;
    for (i = 0; i < UK_NPROC; i++) if (!s->rseq[i].used) { slot = i; break; }
    if (slot < 0) return -UK_ENOSPC;
    s->rseq[slot].used = 1; s->rseq[slot].pid = p->pid;
    s->rseq[slot].addr = addr; s->rseq[slot].len = len;
    s->rseq[slot].sig = sig;
    { uint8_t v[32]; memset(v, 0, sizeof(v));
      /* cpu_id_start@0, cpu_id@4, rseq_cs@8, flags@16,
       * node_id@20, mm_cid@24 全 0 (单 CPU/单 node) */
      if (vm_write(k, addr, v, 32)) return -UK_EFAULT; }
    return 0;
}
/* ---- phase21: mseal 密封检查 (munmap/mprotect/mremap 共用) ---- */
static int ukx_mseal_check(uk_kernel *k, uint32_t addr, uint32_t len) {
    uk_extra_state *s = uk_extra(k); int i;
    uint32_t pid = uk_cur_proc(k)->pid;
    for (i = 0; i < 64; i++)
        if (s->mseal[i].used && s->mseal[i].pid == pid &&
            addr < s->mseal[i].addr + s->mseal[i].len &&
            s->mseal[i].addr < addr + len)
            return -UK_EPERM;
    return 0;
}
/* ---- phase21: quotactl 面 ---- */
static int ukx_quota_idx(uk_extra_state *s, uint32_t type, uint32_t id,
                         int create) {
    int i, free_i = -1;
    for (i = 0; i < 32; i++) {
        if (s->quota[i].used && s->quota[i].type == type &&
            s->quota[i].id == id) return i;
        if (!s->quota[i].used && free_i < 0) free_i = i;
    }
    if (!create || free_i < 0) return -1;
    memset(&s->quota[free_i], 0, sizeof(s->quota[free_i]));
    s->quota[free_i].used = 1; s->quota[free_i].type = type;
    s->quota[free_i].id = id;
    return free_i;
}
static uint64_t ukx_quota_curspace(uk_kernel *k, uint32_t type,
                                   uint32_t id) {
    uint64_t total = 0; int i;
    for (i = 0; i < UK_NFILE; i++) {
        if (!k->files[i].used) continue;
        if (type == 0 && k->files[i].uid != id) continue;
        if (type == 1 && k->files[i].gid != id) continue;
        total += k->files[i].len;
    }
    return total;
}
/* ---- phase21: acct 退出记账 (struct acct_v3 64B) ---- */
static void ukx_acct_on_exit(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); uk_proc *p; int32_t fi;
    uint8_t v[64];
    if (!s->acct_on) return;
    p = uk_proc_find(k, pid);
    fi = uk_file_find(k, s->acct_path);
    if (fi < 0) return;
    memset(v, 0, sizeof(v));
    v[1] = 3; /* ac_version */
    if (p) {
        uint32_t x;
        x = (uint32_t)(p->exit_status & 0xff); memcpy(v + 4, &x, 4);
        memcpy(v + 8, &p->uid, 4); memcpy(v + 12, &p->gid, 4);
        memcpy(v + 16, &p->pid, 4); memcpy(v + 20, &p->ppid, 4);
        snprintf((char *)v + 48, 16, "%s", p->comm);
    } else memcpy(v + 16, &pid, 4);
    { uint32_t now = (uint32_t)time(NULL); memcpy(v + 24, &now, 4); }
    if (uk_file_ensure(&k->files[fi], k->files[fi].len + 64)) return;
    memcpy(k->files[fi].data + k->files[fi].len, v, 64);
    k->files[fi].len += 64;
    (void)uk_persist_sync_idx(k, fi);
}
/* ---- phase21: listmount/statmount 挂载表 (与 /proc/mounts 同源) ---- */
typedef struct { uint64_t id; const char *source, *point, *fstype;
                 int readonly; } ukx_mnt;
static int ukx_mount_list(uk_kernel *k, ukx_mnt *out, int cap) {
    static const ukx_mnt builtin[5] = {
        {1, "rootfs", "/", "rootfs", 0},
        {2, "proc", "/proc", "proc", 0},
        {3, "sysfs", "/sys", "sysfs", 0},
        {4, "devpts", "/dev/pts", "devpts", 0},
        {5, "tmpfs", "/tmp", "tmpfs", 0},
    };
    int n = 0, i;
    for (i = 0; i < 5 && n < cap; i++) out[n++] = builtin[i];
    for (i = 0; i < UK_NMOUNT && n < cap; i++) {
        if (!k->mounts[i].used) continue;
        out[n].id = 100 + (uint64_t)i;
        out[n].source = k->mounts[i].is_tmpfs ? "tmpfs"
                                              : k->mounts[i].host;
        out[n].point = k->mounts[i].guest;
        out[n].fstype = k->mounts[i].fstype;
        out[n].readonly = k->mounts[i].readonly;
        n++;
    }
    return n;
}
static int uk_extra_handles(uint32_t nr);
static int32_t uk_extra_sys(uk_kernel *k, uint32_t nr) {
    uint32_t a0 = k->reg[0], a1 = k->reg[1], a2 = k->reg[2],
             a3 = k->reg[3], a4 = k->reg[4], a5 = k->reg[5];
    uk_extra_state *s = uk_extra(k);
    uk_proc *p = uk_cur_proc(k);
    char mpath[UK_PATH_CAP]; int e;
    uk_extra_tick(k);
    switch (nr) {
    /* ---- xattr 家族 5-16 + xattrat 463-466 ---- */
    case 5: case 6: case 8: case 9: case 11: case 12:
    case 14: case 15: {
        int mode = nr <= 6 ? 0 : nr <= 9 ? 1 : nr <= 12 ? 2 : 3;
        e = ukx_path(k, (uint32_t)-100, a0, mpath, sizeof(mpath));
        if (e) return e;
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath)) return -UK_ENOENT;
        return ukx_xattr(k, mode, mpath, a1, a2,
                         mode == 3 ? 0 : a3, mode == 0 ? a4 : 0); }
    case 7: case 10: case 13: case 16: {
        int mode = nr == 7 ? 0 : nr == 10 ? 1 : nr == 13 ? 2 : 3;
        e = ukx_fd_path(k, a0, mpath, sizeof(mpath));
        if (e) return e;
        return ukx_xattr(k, mode, mpath, a1, a2,
                         mode == 3 ? 0 : a3, mode == 0 ? a4 : 0); }
    case 463: case 464: case 465: case 466: {
        /* setxattrat/getxattrat(dirfd,path,at_flags,xattr_args*,size)
         * listxattrat(dirfd,path,at_flags,list,size)
         * removexattrat(dirfd,path,at_flags,name) (6.13+)
         * BC3: 旧实现按 (name,value,size) 猜签名, 正确签名下
         * name 读到 args 指针字节/get 回结构大小。xattr_args
         * {const char *name; void *value; u32 size; u32 flags} 24B。 */
        int mode = nr == 463 ? 0 : nr == 464 ? 1 : nr == 465 ? 2 : 3;
        if (a2 & ~0x1100u) return -UK_EINVAL; /* NOFOLLOW|EMPTY_PATH */
        if ((a2 & 0x1000u) && a0 < UK_NFD && k->fds[a0].used) {
            e = ukx_fd_path(k, a0, mpath, sizeof(mpath));
            if (e) return e;
        } else {
            e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
            if (e) return e;
        }
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath)) return -UK_ENOENT; /* BB2 */
        if (mode == 2) /* list: a3=list a4=size */
            return ukx_xattr(k, 2, mpath, a3, a4, 0, 0);
        if (mode == 3) /* remove: a3=name */
            return ukx_xattr(k, 3, mpath, a3, 0, 0, 0);
        { uint8_t v[24]; uint64_t namep, valp; uint32_t vsz, vfl;
          if (a4 < 24) return -UK_EINVAL;
          if (ukx_gread(k, a3, v, 24)) return -UK_EFAULT;
          memcpy(&namep, v, 8); memcpy(&valp, v + 8, 8);
          memcpy(&vsz, v + 16, 4); memcpy(&vfl, v + 20, 4);
          if (namep > UK_MEM || valp > UK_MEM) return -UK_EFAULT;
          return ukx_xattr(k, mode, mpath, (uint32_t)namep,
                           (uint32_t)valp, vsz, vfl); } }
    case 18: /* lookup_dcookie: 无 perf cookie 表, 确定 ENOENT */
        return -UK_ENOENT;
    /* ---- inotify 26-28 ---- */
    case 26: { /* inotify_init1(flags) */
        int i;
        if (a0 & ~0x80800u) return -UK_EINVAL;
        for (i = 0; i < 8; i++) if (!s->inotify[i].used) break;
        if (i == 8) return -UK_ENOSPC;
        memset(&s->inotify[i], 0, sizeof(s->inotify[i]));
        s->inotify[i].used = 1; s->inotify[i].ref = 1;
        s->inotify[i].next_wd = 1;
        return ukx_alloc_fd_kind(k, UK_FD_INOTIFY, i, a0); }
    case 27: { /* inotify_add_watch(fd, path, mask) */
        int idx, w; int32_t fi;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_INOTIFY) return -UK_EBADF;
        idx = k->fds[a0].obj;
        e = ukx_path(k, (uint32_t)-100, a1, mpath, sizeof(mpath));
        if (e) return e;
        fi = uk_file_find(k, mpath);
        if (fi < 0 && !uk_persist_lower_exists(k, mpath) &&
            !ukx_path_is_dir(k, mpath))
            return -UK_ENOENT;
        if ((a2 & 0x1000000u) && !ukx_path_is_dir(k, mpath))
            return -UK_ENOTDIR; /* IN_ONLYDIR */
        for (w = 0; w < 32; w++)
            if (s->inotify[idx].watch[w].wd &&
                !strcmp(s->inotify[idx].watch[w].path, mpath)) {
                s->inotify[idx].watch[w].mask = a2;
                return s->inotify[idx].watch[w].wd;
            }
        for (w = 0; w < 32; w++)
            if (!s->inotify[idx].watch[w].wd) break;
        if (w == 32) return -UK_ENOSPC;
        memset(&s->inotify[idx].watch[w], 0,
               sizeof(s->inotify[idx].watch[w]));
        s->inotify[idx].watch[w].wd = s->inotify[idx].next_wd++;
        snprintf(s->inotify[idx].watch[w].path,
                 sizeof(s->inotify[idx].watch[w].path), "%s", mpath);
        s->inotify[idx].watch[w].mask = a2;
        s->inotify[idx].watch[w].exists = fi >= 0;
        if (fi >= 0) {
            s->inotify[idx].watch[w].len = k->files[fi].len;
            s->inotify[idx].watch[w].mtime_ns = k->files[fi].mtime_ns;
            s->inotify[idx].watch[w].mode = k->files[fi].mode;
        }
        s->inotify[idx].watch[w].is_dir = ukx_path_is_dir(k, mpath);
        if (s->inotify[idx].watch[w].is_dir)
            s->inotify[idx].watch[w].nchild =
                ukx_collect_children(k, mpath,
                    s->inotify[idx].watch[w].child, 48);
        return s->inotify[idx].watch[w].wd; }
    case 28: { /* inotify_rm_watch(fd, wd) */
        int idx, w;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_INOTIFY) return -UK_EBADF;
        idx = k->fds[a0].obj;
        for (w = 0; w < 32; w++)
            if (s->inotify[idx].watch[w].wd == (int)a1) {
                if (s->inotify[idx].qlen < 64) {
                    int pos = (s->inotify[idx].qhead +
                               s->inotify[idx].qlen) % 64;
                    s->inotify[idx].q[pos].wd = (int)a1;
                    s->inotify[idx].q[pos].mask = 0x8000; /* IGNORED */
                    s->inotify[idx].q[pos].cookie = 0;
                    s->inotify[idx].q[pos].name[0] = 0;
                    s->inotify[idx].qlen++;
                }
                s->inotify[idx].watch[w].wd = 0;
                return 0;
            }
        return -UK_EINVAL; }
    /* ---- ioprio 30/31 ---- */
    case 30: case 31: {
        int pi;
        if (a0 < 1 || a0 > 3) return -UK_EINVAL; /* BA2 which */
        pi = ukx_px(k, p->pid);
        if (pi < 0) return -UK_ENOSPC;
        if (nr == 31) return s->px[pi].ioprio;
        if ((a2 >> 13) > 3) return -UK_EINVAL; /* class */
        s->px[pi].ioprio = (int)a2;
        return 0; }
    case 33: { /* mknodat(dirfd, path, mode, dev) */
        int32_t fi; uint32_t type = a2 & 0170000u;
        e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
        if (e) return e;
        if (uk_file_find(k, mpath) >= 0) return -UK_EEXIST;
        if (type && type != 0100000u && type != 0040000u &&
            type != 0010000u && type != 0020000u &&
            type != 0060000u && type != 0140000u)
            return -UK_EINVAL;
        fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, mpath));
        if (fi < 0) return -UK_ENOSPC;
        k->files[fi].mode = (type ? type : 0100000u) |
                            ((a2 & 0777) & ~k->umask_val);
        (void)uk_persist_sync_idx(k, fi);
        return 0; }
    case 42: /* nfsservctl: 内核已移除, 确定 ENOSYS */
        return -UK_ENOSYS;
    case 45: { /* truncate(path, len) */
        int32_t fi; char raw[UK_PATH_CAP], gpath[UK_PATH_CAP];
        { int e_ = vm_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, gpath, sizeof(gpath));
        if (e) return e;
        uk_memfs_path(k, gpath, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi < 0) fi = uk_overlay_copyup(k, gpath, mpath);
        if (fi < 0) return -UK_ENOENT;
        if ((k->files[fi].mode & 0170000u) == 0040000u)
            return -UK_EISDIR;
        if (a1 > UK_FILE_MAX) return -UK_EINVAL;
        if (uk_file_ensure(&k->files[fi], a1)) return -UK_ENOSPC;
        if (a1 > k->files[fi].len)
            memset(k->files[fi].data + k->files[fi].len, 0,
                   a1 - k->files[fi].len);
        k->files[fi].len = a1;
        uk_file_touch(k, fi, 6);
        (void)uk_persist_sync_idx(k, fi);
        return 0; }
    case 47: { /* fallocate(fd, mode, off, len) */
        uk_file *fl; uint32_t end;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].kind) return -UK_EINVAL;
        if (!((k->fds[a0].flags & 3) == 1 ||
              (k->fds[a0].flags & 3) == 2)) return -UK_EBADF;
        fl = &k->files[k->fds[a0].file];
        if (a1 & ~0x1bu) return -UK_EINVAL;
        if (a1 & 0x10u) return -95; /* COLLAPSE/INSERT 不建模 */
        end = a2 + a3;
        if (end < a2 || end > UK_FILE_MAX) return -UK_EINVAL;
        if (a1 & 0x2u) { /* PUNCH_HOLE|KEEP_SIZE: 区间清零 */
            if (!(a1 & 0x1u)) return -UK_EINVAL;
            if (a2 < fl->len) {
                uint32_t z = end < fl->len ? end : fl->len;
                memset(fl->data + a2, 0, z - a2);
            }
            uk_file_touch(k, (int32_t)k->fds[a0].file, 6);
            (void)uk_persist_sync_idx(k, (int32_t)k->fds[a0].file);
            return 0;
        }
        if (uk_file_ensure(fl, end)) return -UK_ENOSPC;
        if (end > fl->len) {
            memset(fl->data + fl->len, 0, end - fl->len);
            if (!(a1 & 0x1u)) fl->len = end; /* 非 KEEP_SIZE 扩长 */
        }
        uk_file_touch(k, (int32_t)k->fds[a0].file, 6);
        (void)uk_persist_sync_idx(k, (int32_t)k->fds[a0].file);
        return 0; }
    case 58: { /* vhangup: 控制终端前台组 SIGHUP+SIGCONT */
        int i;
        if (p->ctty >= 0 && p->ctty < UK_NTTY &&
            k->ttys[p->ctty].fg_pgrp > 0) {
            for (i = 0; i < UK_NPROC; i++)
                if (k->procs[i].used &&
                    (int)k->procs[i].pgid == k->ttys[p->ctty].fg_pgrp) {
                    uk_sig_send(k, &k->procs[i], 1);
                    uk_sig_send(k, &k->procs[i], 18);
                }
        }
        return 0; }
    case 60: case 443: { /* quotactl(cmd,special,id,addr) /
                           * quotactl_fd(fd,cmd,id,addr): 限额真存取,
                           * curspace 由 memfs 属主用量派生; EDQUOT
                           * 强制未建 (登记, 不假装拦截写) */
        uint32_t qcmd = nr == 60 ? a0 : a1;
        uint32_t sub = qcmd >> 8, type = qcmd & 0xff;
        uint32_t id = nr == 60 ? a2 : a2, addr = a3;
        int idx;
        if (type > 2) return -UK_EINVAL;
        if (nr == 443 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        switch (sub) {
        case 0x800001: /* Q_SYNC */
            return 0;
        case 0x800002: /* Q_QUOTAON: id=format, addr=quota 文件 */
            if (id != 0 && id != 2 && id != 4) return -UK_EINVAL;
            if (nr == 60) {
                e = ukx_path(k, (uint32_t)-100, a1, mpath,
                             sizeof(mpath));
                if (e) return e;
            }
            if (s->quota_on[type]) return -UK_EBUSY;
            s->quota_on[type] = 1;
            return 0;
        case 0x800003: /* Q_QUOTAOFF */
            if (!s->quota_on[type]) return -UK_EINVAL;
            s->quota_on[type] = 0;
            return 0;
        case 0x800004: { /* Q_GETFMT */
            uint8_t v[4]; uk_put32(v, 0, 4); /* QFMT_VFS_V1 */
            return vm_write(k, addr, v, 4) ? -UK_EFAULT : 0; }
        case 0x800005: { /* Q_GETINFO: if_dqinfo 24B */
            uint8_t v[24]; memset(v, 0, sizeof(v));
            ukx_put64(v, 0, s->quota_bgrace);
            ukx_put64(v, 8, s->quota_igrace);
            uk_put32(v, 16, s->quota_flags);
            uk_put32(v, 20, 7); /* QIF_BGRACE|IGRACE|FLAGS */
            return vm_write(k, addr, v, 24) ? -UK_EFAULT : 0; }
        case 0x800006: { /* Q_SETINFO */
            uint8_t v[24]; uint32_t valid;
            if (ukx_gread(k, addr, v, 24)) return -UK_EFAULT;
            memcpy(&valid, v + 20, 4);
            if (valid & 1) s->quota_bgrace = ukx_get64(v, 0);
            if (valid & 2) s->quota_igrace = ukx_get64(v, 8);
            if (valid & 4) memcpy(&s->quota_flags, v + 16, 4);
            return 0; }
        case 0x800007: case 0x800009: { /* Q_GETQUOTA/GETNEXTQUOTA */
            uint8_t v[72]; uint32_t want_id = id;
            if (sub == 0x800009) { /* 找 id 之后下一个已登记 */
                int i, best = -1;
                for (i = 0; i < 32; i++)
                    if (s->quota[i].used && s->quota[i].type == type &&
                        s->quota[i].id > id &&
                        (best < 0 ||
                         s->quota[i].id < s->quota[best].id))
                        best = i;
                if (best < 0) return -UKX_ENODATA;
                want_id = s->quota[best].id;
            }
            idx = ukx_quota_idx(s, type, want_id, 0);
            memset(v, 0, sizeof(v));
            if (idx >= 0) {
                ukx_put64(v, 0, s->quota[idx].bhard);
                ukx_put64(v, 8, s->quota[idx].bsoft);
                ukx_put64(v, 24, s->quota[idx].ihard);
                ukx_put64(v, 32, s->quota[idx].isoft);
                ukx_put64(v, 48, s->quota[idx].btime);
                ukx_put64(v, 56, s->quota[idx].itime);
            }
            ukx_put64(v, 16, ukx_quota_curspace(k, type, want_id));
            uk_put32(v, 64, 63); /* QIF_ALL */
            if (sub == 0x800009) uk_put32(v, 68, want_id);
            return vm_write(k, addr, v, 72) ? -UK_EFAULT : 0; }
        case 0x800008: { /* Q_SETQUOTA: 按 valid 掩码存限额 */
            uint8_t v[72]; uint32_t valid;
            if (ukx_gread(k, addr, v, 72)) return -UK_EFAULT;
            memcpy(&valid, v + 64, 4);
            idx = ukx_quota_idx(s, type, id, 1);
            if (idx < 0) return -UK_ENOSPC;
            if (valid & 1) { /* QIF_BLIMITS */
                s->quota[idx].bhard = ukx_get64(v, 0);
                s->quota[idx].bsoft = ukx_get64(v, 8);
            }
            if (valid & 4) { /* QIF_ILIMITS */
                s->quota[idx].ihard = ukx_get64(v, 24);
                s->quota[idx].isoft = ukx_get64(v, 32);
            }
            if (valid & 16) s->quota[idx].btime = ukx_get64(v, 48);
            if (valid & 32) s->quota[idx].itime = ukx_get64(v, 56);
            s->quota[idx].valid = valid;
            return 0; }
        default:
            return -UK_EINVAL;
        } }
    case 69: case 70:
        if ((int32_t)a3 < 0) return -UK_EINVAL; /* BB3 preadv 负偏移 */
        return ukx_preadv(k, nr == 70, a0, a1, a2, a3, 0);
    case 286: return ukx_preadv(k, 0, a0, a1, a2, a3, a5);
    case 287: return ukx_preadv(k, 1, a0, a1, a2, a3, a5);
    case 74: { /* signalfd4(fd, mask, sigsetsize, flags) */
        int i; uint64_t mask = 0;
        if (a2 != 8) return -UK_EINVAL;
        if (a3 & ~0x80800u) return -UK_EINVAL;
        if (uk_mem_check(k, a1, 8, 1)) return -UK_EFAULT;
        memcpy(&mask, k->mem + a1, 8);
        if ((int32_t)a0 >= 0) {
            if (a0 >= UK_NFD || !k->fds[a0].used ||
                k->fds[a0].kind != UK_FD_SIGNALFD) return -UK_EBADF;
            s->signalfds[k->fds[a0].obj].mask = mask;
            return (int32_t)a0;
        }
        for (i = 0; i < 8; i++) if (!s->signalfds[i].used) break;
        if (i == 8) return -UK_ENOSPC;
        s->signalfds[i].used = 1; s->signalfds[i].ref = 1;
        s->signalfds[i].mask = mask;
        return ukx_alloc_fd_kind(k, UK_FD_SIGNALFD, i, a3); }
    /* ---- splice/tee/vmsplice 75-77 ---- */
    case 76: case 77: { /* splice/tee: 经 guest 缓冲中转真搬运 */
        uint32_t want = nr == 76 ? a4 : a2, done = 0;
        /* BC4: SPLICE_F_* 仅 MOVE1/NONBLOCK2/MORE4/GIFT8 */
        if ((nr == 76 ? a5 : a3) & ~0xfu) return -UK_EINVAL;
        if (nr == 76) {
            if (a0 >= UK_NFD || !k->fds[a0].used ||
                a2 >= UK_NFD || !k->fds[a2].used) return -UK_EBADF;
            if (k->fds[a0].kind != UK_FD_PIPE &&
                k->fds[a2].kind != UK_FD_PIPE) return -UK_EINVAL;
            if (a1 && k->fds[a0].kind == UK_FD_PIPE)
                return -UK_ESPIPE;
            if (a3 && k->fds[a2].kind == UK_FD_PIPE)
                return -UK_ESPIPE;
        }
        uint32_t in_fd = a0, out_fd = nr == 76 ? a2 : a1;
        static uint8_t bounce[8192];
        if (!s->scratch_addr) {
            uint32_t save[9]; int32_t r;
            memcpy(save, k->reg, sizeof(save));
            k->reg[0] = 0; k->reg[1] = 8192; k->reg[2] = 3;
            k->reg[3] = 0x22; k->reg[4] = 0xffffffffu; k->reg[5] = 0;
            k->reg[8] = 222;
            r = ukx_sys_inner_nofilter(k);
            memcpy(k->reg, save, sizeof(save));
            if (r < 0) return r;
            s->scratch_addr = (uint32_t)r;
        }
        if (nr == 77) {
            if (in_fd >= UK_NFD || !k->fds[in_fd].used ||
                k->fds[in_fd].kind != UK_FD_PIPE) return -UK_EINVAL;
            if (out_fd >= UK_NFD || !k->fds[out_fd].used ||
                k->fds[out_fd].kind != UK_FD_PIPE) return -UK_EINVAL;
        }
        while (done < want) {
            uint32_t chunk = want - done; int32_t r;
            uint32_t save[9];
            if (chunk > sizeof(bounce)) chunk = sizeof(bounce);
            /* 读入宿主 bounce: 经临时 guest 页 0x8000 中转 */
            memcpy(save, k->reg, sizeof(save));
            k->reg[0] = in_fd; k->reg[1] = s->scratch_addr; k->reg[2] = chunk;
            k->reg[8] = 63;
            if (nr == 76 && a1) { /* in_off 指针: pread 形态 */
                uint64_t off;
                if (uk_mem_check(k, a1, 8, 1)) return -UK_EFAULT;
                memcpy(&off, k->mem + a1, 8);
                k->reg[3] = (uint32_t)off; k->reg[8] = 67;
            }
            { const char *sv = k->guest_hook_comm;
              k->guest_hook_comm = nr == 76 ? "splice" : "tee";
              r = ukx_sys_inner_nofilter(k); k->guest_hook_comm = sv; }
            memcpy(k->reg, save, sizeof(save));
            if (r < 0) return done ? (int32_t)done : r;
            if (!r) break;
            memcpy(bounce, k->mem + s->scratch_addr, (uint32_t)r);
            if (nr == 77) { /* tee 不消费: 读后把数据放回源 pipe 头 */
                uk_pipe *pp = &k->pipes[k->fds[in_fd].obj];
                uint32_t i2;
                for (i2 = 0; i2 < (uint32_t)r; i2++) {
                    pp->head = (pp->head + UK_PIPE_CAP - 1) % UK_PIPE_CAP;
                    pp->buf[pp->head] = bounce[(uint32_t)r - 1 - i2];
                    pp->len++;
                }
            }
            memcpy(k->mem + s->scratch_addr, bounce, (uint32_t)r);
            memcpy(save, k->reg, sizeof(save));
            k->reg[0] = out_fd; k->reg[1] = s->scratch_addr;
            k->reg[2] = (uint32_t)r; k->reg[8] = 64;
            if (nr == 76 && a3) {
                uint64_t off;
                if (uk_mem_check(k, a3, 8, 1)) return -UK_EFAULT;
                memcpy(&off, k->mem + a3, 8);
                k->reg[3] = (uint32_t)off; k->reg[8] = 68;
            }
            { int32_t w; const char *sv = k->guest_hook_comm;
              k->guest_hook_comm = nr == 76 ? "splice" : "tee";
              w = ukx_sys_inner_nofilter(k); k->guest_hook_comm = sv;
              memcpy(k->reg, save, sizeof(save));
              if (w < 0) return done ? (int32_t)done : w;
              done += (uint32_t)w;
              if (w < r) break; }
            if (nr == 76 && a1) {
                uint64_t off; memcpy(&off, k->mem + a1, 8);
                off += (uint32_t)r; memcpy(k->mem + a1, &off, 8);
            }
            if (nr == 76 && a3) {
                uint64_t off; memcpy(&off, k->mem + a3, 8);
                off += (uint32_t)r; memcpy(k->mem + a3, &off, 8);
            }
            if ((uint32_t)r < chunk) break;
        }
        return (int32_t)done; }
    case 75: { /* vmsplice(fd, iov, nr_segs, flags): 写 pipe */
        uint32_t i, total = 0; uint64_t snap[16][2];
        if (a3 & ~0xfu) return -UK_EINVAL; /* BC4 SPLICE_F_* */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (k->fds[a0].kind != UK_FD_PIPE) return -UK_EINVAL;
        if (a2 > 16) return -UK_EINVAL;
        if (uk_mem_check(k, a1, a2 * 16u, 1)) return -UK_EFAULT;
        memcpy(snap, k->mem + a1, a2 * 16u);
        for (i = 0; i < a2; i++) {
            uint32_t save[9]; int32_t r;
            if (!snap[i][1]) continue;
            if (snap[i][0] > UK_MEM || snap[i][1] > UK_MEM ||
                snap[i][0] + snap[i][1] > UK_MEM)
                return total ? (int32_t)total : -UK_EFAULT;
            memcpy(save, k->reg, sizeof(save));
            k->reg[0] = a0; k->reg[1] = (uint32_t)snap[i][0];
            k->reg[2] = (uint32_t)snap[i][1]; k->reg[8] = 64;
            { const char *sv = k->guest_hook_comm;
              k->guest_hook_comm = "vmsplice";
              r = ukx_sys_inner_nofilter(k); k->guest_hook_comm = sv; }
            memcpy(k->reg, save, sizeof(save));
            if (r < 0) return total ? (int32_t)total : r;
            total += (uint32_t)r;
            if ((uint32_t)r < snap[i][1]) break;
        }
        return (int32_t)total; }
    /* ---- timerfd 85-87 ---- */
    case 85: { /* timerfd_create(clockid, flags) */
        int i;
        if (a0 > 7) return -UK_EINVAL;
        if (a1 & ~0x80800u) return -UK_EINVAL;
        for (i = 0; i < 16; i++) if (!s->timerfds[i].used) break;
        if (i == 16) return -UK_ENOSPC;
        memset(&s->timerfds[i], 0, sizeof(s->timerfds[i]));
        s->timerfds[i].used = 1; s->timerfds[i].ref = 1;
        s->timerfds[i].clockid = (int)a0;
        return ukx_alloc_fd_kind(k, UK_FD_TIMERFD, i, a1); }
    case 86: case 87: { /* timerfd_settime/gettime */
        int idx; int64_t iv = 0, val = 0, remain;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_TIMERFD) return -UK_EBADF;
        idx = k->fds[a0].obj;
        (void)ukx_timerfd_count(s, idx);
        remain = s->timerfds[idx].expire_ns ?
            s->timerfds[idx].expire_ns - ukx_mono_ns() : 0;
        if (nr == 87) {
            uint8_t v[32]; memset(v, 0, sizeof(v));
            ukx_put64(v, 0, (uint64_t)(s->timerfds[idx].interval_ns /
                                       1000000000ll));
            ukx_put64(v, 8, (uint64_t)(s->timerfds[idx].interval_ns %
                                       1000000000ll));
            ukx_put64(v, 16, (uint64_t)((remain > 0 ? remain : 0) /
                                        1000000000ll));
            ukx_put64(v, 24, (uint64_t)((remain > 0 ? remain : 0) %
                                        1000000000ll));
            return vm_write(k, a1, v, 32) ? -UK_EFAULT : 0;
        }
        if (a3) { /* old_value */
            uint8_t v[32]; memset(v, 0, sizeof(v));
            ukx_put64(v, 16, (uint64_t)((remain > 0 ? remain : 0) /
                                        1000000000ll));
            ukx_put64(v, 24, (uint64_t)((remain > 0 ? remain : 0) %
                                        1000000000ll));
            if (vm_write(k, a3, v, 32)) return -UK_EFAULT;
        }
        if (uk_mem_check(k, a2, 32, 1)) return -UK_EFAULT;
        { uint8_t v[32]; memcpy(v, k->mem + a2, 32);
          iv = (int64_t)ukx_get64(v, 0) * 1000000000ll +
               (int64_t)ukx_get64(v, 8);
          val = (int64_t)ukx_get64(v, 16) * 1000000000ll +
                (int64_t)ukx_get64(v, 24); }
        if (iv < 0 || val < 0) return -UK_EINVAL;
        s->timerfds[idx].interval_ns = iv;
        s->timerfds[idx].expirations = 0;
        if (!val) s->timerfds[idx].expire_ns = 0;
        else if (a1 & 1) /* TFD_TIMER_ABSTIME: 单调钟同源近似 */
            s->timerfds[idx].expire_ns = val;
        else s->timerfds[idx].expire_ns = ukx_mono_ns() + val;
        return 0; }
    case 89: { /* acct(path/NULL): 进程记账开关, 退出时向 memfs
                * 文件追加 acct_v3 64B 记录 (ukx_acct_on_exit) */
        int32_t fi;
        if (!a0) { s->acct_on = 0; s->acct_path[0] = 0; return 0; }
        e = ukx_path(k, (uint32_t)-100, a0, mpath, sizeof(mpath));
        if (e) return e;
        fi = uk_file_find(k, mpath);
        if (fi < 0) {
            fi = uk_file_new(k, mpath,
                            uk_label_for_path(k->pol, mpath));
            if (fi < 0) return -UK_ENOSPC;
            k->files[fi].mode = 0100600u;
        }
        if ((k->files[fi].mode & 0170000u) == 0040000u)
            return -UK_EISDIR;
        snprintf(s->acct_path, sizeof(s->acct_path), "%s", mpath);
        s->acct_on = 1;
        return 0; }
    case 92: { /* personality: 存储回读, 未知位拒绝 */
        int pi = ukx_px(k, p->pid);
        if (pi < 0) return -UK_ENOSPC;
        if (a0 == 0xffffffffu) return s->px[pi].personality;
        /* BC2: persona 低字节已知集 + 已知 flag 位, 99 类拒绝 */
        if ((a0 & 0xffu) > 12 || (a0 & ~0x0ffe00ffu))
            return -UK_EINVAL;
        { int old = s->px[pi].personality;
          s->px[pi].personality = (int)a0; return old; } }
    case 95: { /* waitid(idtype, id, infop, options, rusage) */
        int i, have = 0;
        if (a0 > 3) return -UK_EINVAL;
        if (a3 & ~0xf100000fu) return -UK_EINVAL; /* WNOHANG|WUNTRACED|WEXITED|WCONTINUED|WNOWAIT|__W* */
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i]; int code = 0, status = 0;
            if (!c->used || c->ppid != p->pid) continue;
            if (a0 == 1 && c->pid != a1) continue;      /* P_PID */
            if (a0 == 2 && c->pgid != a1) continue;     /* P_PGID */
            have = 1;
            if (c->state == 3 && (a3 & 4)) {            /* WEXITED */
                code = 1; /* CLD_EXITED */
                status = (c->exit_status & 0x7f) ?
                    (c->exit_status & 0x7f) : (c->exit_status >> 8);
                if (c->exit_status & 0x7f) code = 2; /* CLD_KILLED */
            } else if (c->state == 2 && (a3 & 2) &&
                       !c->stop_reported) {
                code = 5; status = c->stop_sig; /* CLD_STOPPED */
                if (!(a3 & 0x1000000u)) c->stop_reported = 1;
            } else if (c->state == 1 && (a3 & 8) &&
                       !c->cont_reported) {
                code = 6; status = 18; /* CLD_CONTINUED */
                if (!(a3 & 0x1000000u)) c->cont_reported = 1;
            }
            if (code) {
                uint8_t v[128]; memset(v, 0, sizeof(v));
                uk_put32(v, 0, 17); /* SIGCHLD */
                uk_put32(v, 8, (uint32_t)code);
                uk_put32(v, 16, c->pid);
                uk_put32(v, 20, c->uid);
                uk_put32(v, 24, (uint32_t)status);
                if (a2 && vm_write(k, a2, v, 128)) return -UK_EFAULT;
                if (c->state == 3 && !(a3 & 0x1000000u)) c->used = 0;
                return 0;
            }
        }
        if (!have) return -UK_ECHILD;
        if (a3 & 1) { /* WNOHANG: infop 清零 */
            uint8_t v[128]; memset(v, 0, sizeof(v));
            if (a2 && vm_write(k, a2, v, 128)) return -UK_EFAULT;
            return 0;
        }
        k->block_req.kind = 4; k->block_req.obj = -1;
        k->block_req.wait_pid = a0 == 1 ? (int32_t)a1 : -1;
        k->block_req.options = 1 | 2 | 8;
        k->block_req.status_addr = 0;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN; }
    case 97: { /* unshare(flags): rootfs 加载器内核态 user/mount/pid namespace
         * ① CLONE_NEWUSER(0x10000000) 不需任何宿主 cap (宿主 uid2000 无
         *   CAP_SYS_ADMIN): 真 Linux 语义下创建 userns 自动在该 userns 内
         *   获全 capset; 这是 guest 内核态自持的 userns 提权, 只对 guest
         *   内核资源有效, 与宿主 SELinux 是叠的两层 (互不绕过)。
         * ② CLONE_NEWNS(0x00020000) 需 CAP_SYS_ADMIN (userns 内已具备),
         *   分配新 mount namespace id, 后续 mount/pivot_root/umount2 只
         *   作用于 ns==nid 的挂载项。
         * ③ CLONE_NEWPID(0x20000000) 不改变调用者自身 PID, 只登记新 pid ns;
         *   之后 fork 出的第一个子进程才是新 ns 的 PID 1 (见 clone 路径)。
         * 全部在 guest 内核态自持, 不映射宿主真 namespace。 */
        int pi = ukx_px(k, p->pid);
        if (pi < 0) return -UK_ENOSPC;
        if (a0 & ~0x7e020200u) return -UK_EINVAL;
        if (a0 & 0x10000000u) { /* CLONE_NEWUSER: 无需 CAP_SYS_ADMIN */
            uint32_t nid = ++k->next_user_ns;
            if (!nid) nid = ++k->next_user_ns;
            p->user_ns_id = nid;
            /* 创建者在新 userns 内获全 capset (受 bset 约束) */
            uk_cap_ensure(p);
            p->cap_eff[0] = p->cap_perm[0] = p->cap_bset[0];
            p->cap_eff[1] = p->cap_perm[1] = p->cap_bset[1];
        }
        if ((a0 & 0x00020000u) && !uk_cap_has(p, UK_CAP_SYS_ADMIN))
            return -UK_EPERM;
        if (a0 & 0x00020000u) {
            uint32_t nid = ++k->next_mnt_ns;
            if (!nid) nid = ++k->next_mnt_ns;
            /* 新 ns 继承当前挂载视图 (rootfs_host + 已有挂载), 但后续
             * mount/pivot_root/umount2 只作用于 ns==nid 的挂载项;
             * 不改写旧 ns 挂载槽, 保持既有命名空间视图不变。 */
            p->mnt_ns_id = nid;
        }
        if (a0 & 0x20000000u) { /* CLONE_NEWPID: 调用者自身 PID 不变 */
            uint32_t nid = ++k->next_pid_ns;
            if (!nid) nid = ++k->next_pid_ns;
            p->pid_ns_id = nid;
            k->pid1_ns_id = nid; /* 待首个 fork 子进程成为 PID 1 */
        }
        s->px[pi].unshare_flags |= a0;
        if (a0 & (0x00020000u | 0x10000000u | 0x20000000u))
            uk_channel_arbitrate(UK_CD_DEVICE,
                UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
                "unshare_ns", NULL);
        return 0; }
    case 102: case 103: { /* get/setitimer */
        int64_t now_us = ukx_mono_ns() / 1000;
        if (a0 > 2) return -UK_EINVAL;
        if (nr == 102 || a2) {
            uint8_t v[32]; int64_t remain =
                s->itimer[a0].expire_us ?
                s->itimer[a0].expire_us - now_us : 0;
            memset(v, 0, sizeof(v));
            ukx_put64(v, 0, (uint64_t)(s->itimer[a0].interval_us /
                                       1000000));
            ukx_put64(v, 8, (uint64_t)(s->itimer[a0].interval_us %
                                       1000000));
            ukx_put64(v, 16, (uint64_t)((remain > 0 ? remain : 0) /
                                        1000000));
            ukx_put64(v, 24, (uint64_t)((remain > 0 ? remain : 0) %
                                        1000000));
            if (vm_write(k, nr == 102 ? a1 : a2, v, 32))
                return -UK_EFAULT;
            if (nr == 102) return 0;
        }
        if (uk_mem_check(k, a1, 32, 1)) return -UK_EFAULT;
        { uint8_t v[32]; int64_t iv, val;
          memcpy(v, k->mem + a1, 32);
          iv = (int64_t)ukx_get64(v, 0) * 1000000 +
               (int64_t)ukx_get64(v, 8);
          val = (int64_t)ukx_get64(v, 16) * 1000000 +
                (int64_t)ukx_get64(v, 24);
          if (iv < 0 || val < 0) return -UK_EINVAL;
          s->itimer[a0].interval_us = iv;
          s->itimer[a0].expire_us = val ? now_us + val : 0; }
        return 0; }
    case 104: case 105: case 106: case 273: case 294:
        /* kexec/init_module/delete_module/finit_module/
         * kexec_file_load: guest 内核不可替换, 确定 EPERM */
        return -UK_EPERM;
    /* ---- POSIX timer 107-111 ---- */
    case 107: { /* timer_create(clockid, sevp, timerid*) */
        int i, sig = 14; uint64_t value = 0;
        if (a0 > 7) return -UK_EINVAL;
        if (a1) {
            uint8_t v[64];
            if (uk_mem_check(k, a1, 64, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a1, 64);
            value = ukx_get64(v, 0);
            sig = (int)ukx_get64(v, 8) & 0xffffffffu;
            if ((int)ukx_get64(v, 12) == 1) sig = 0; /* SIGEV_NONE */
            if (sig < 0 || sig > 64) return -UK_EINVAL;
        }
        for (i = 0; i < 16; i++) if (!s->timers[i].used) break;
        if (i == 16) return -UK_ENOSPC;
        memset(&s->timers[i], 0, sizeof(s->timers[i]));
        s->timers[i].used = 1; s->timers[i].clockid = (int)a0;
        s->timers[i].sig = sig; s->timers[i].value = value;
        { uint8_t v[8]; ukx_put64(v, 0, (uint64_t)i);
          if (vm_write(k, a2, v, 8)) return -UK_EFAULT; }
        return 0; }
    case 108: case 109: case 110: case 111: {
        int idx = (int)a0;
        if (idx < 0 || idx >= 16 || !s->timers[idx].used)
            return -UK_EINVAL;
        if (nr == 111) { s->timers[idx].used = 0; return 0; }
        if (nr == 109) {
            int o = s->timers[idx].overrun;
            s->timers[idx].overrun = 0;
            return o;
        }
        if (nr == 108 || a3) {
            int64_t remain = s->timers[idx].expire_ns ?
                s->timers[idx].expire_ns - ukx_mono_ns() : 0;
            uint8_t v[32]; memset(v, 0, sizeof(v));
            ukx_put64(v, 0, (uint64_t)(s->timers[idx].interval_ns /
                                       1000000000ll));
            ukx_put64(v, 8, (uint64_t)(s->timers[idx].interval_ns %
                                       1000000000ll));
            ukx_put64(v, 16, (uint64_t)((remain > 0 ? remain : 0) /
                                        1000000000ll));
            ukx_put64(v, 24, (uint64_t)((remain > 0 ? remain : 0) %
                                        1000000000ll));
            if (vm_write(k, nr == 108 ? a1 : a3, v, 32))
                return -UK_EFAULT;
            if (nr == 108) return 0;
        }
        if (a1 & ~1u) return -UK_EINVAL; /* BA2 TIMER_ABSTIME only */
        if (uk_mem_check(k, a2, 32, 1)) return -UK_EFAULT;
        { uint8_t v[32]; int64_t iv, val;
          memcpy(v, k->mem + a2, 32);
          iv = (int64_t)ukx_get64(v, 0) * 1000000000ll +
               (int64_t)ukx_get64(v, 8);
          val = (int64_t)ukx_get64(v, 16) * 1000000000ll +
                (int64_t)ukx_get64(v, 24);
          if (iv < 0 || val < 0) return -UK_EINVAL;
          s->timers[idx].interval_ns = iv;
          s->timers[idx].overrun = 0;
          if (!val) s->timers[idx].expire_ns = 0;
          else if (a1 & 1) s->timers[idx].expire_ns = val;
          else s->timers[idx].expire_ns = ukx_mono_ns() + val; }
        return 0; }
    case 116: { /* syslog(type, buf, len): guest 日志环 */
        if (!s->syslog_len) {
            int n = snprintf(s->syslog_buf, sizeof(s->syslog_buf),
                "[    0.000000] ukernel guest linux boot\n"
                "[    0.000000] SELinux: guest policy allow-only\n");
            s->syslog_len = (uint32_t)n;
        }
        switch (a0) {
        case 0: case 1: case 6: case 7: case 8: return 0;
        case 5: s->syslog_len = 0; return 0;
        case 2: case 3: case 4: {
            uint32_t n = a2 < s->syslog_len ? a2 : s->syslog_len;
            if (uk_mem_check(k, a1, n, 2)) return -UK_EFAULT;
            memcpy(k->mem + a1, s->syslog_buf, n);
            if (a0 != 3) { /* 读出消费 */
                memmove(s->syslog_buf, s->syslog_buf + n,
                        s->syslog_len - n);
                s->syslog_len -= n;
            }
            return (int32_t)n; }
        case 9: case 10: return (int32_t)s->syslog_len;
        default: return -UK_EINVAL;
        } }
    case 117: { /* ptrace: TRACEME 接受, 其余确定 EPERM。
                   N3 (phase20): 先校验 request (未知 EINVAL) 再查 pid,
                   不再 ptrace(999,坏pid) 误报 ESRCH。已知 request 集
                   按 linux/ptrace.h 通用值; 合法但未实现仍 EPERM。 */
        static const uint32_t known[] = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 17, 24,
            0x4200, 0x4201, 0x4202, 0x4203, 0x4204, 0x4205, 0x4206,
            0x4207, 0x4208, 0x4209, 0x420a, 0x420b, 0x420c, 0x420d,
            0x420e };
        unsigned ki; int ok_req = 0;
        for (ki = 0; ki < sizeof(known) / sizeof(known[0]); ki++)
            if (a0 == known[ki]) { ok_req = 1; break; }
        if (!ok_req) return -UK_EINVAL;
        if (a0 == 0) return 0; /* PTRACE_TRACEME */
        if (!uk_proc_find(k, a1) && a1 != p->pid) return -UK_ESRCH;
        return -UK_EPERM; }
    /* ---- sched 118-128, 274/275 ---- */
    case 118: case 119: case 120: case 121: case 274: case 275: {
        uint32_t pid = a0 ? a0 : p->pid; int pi;
        if (pid != p->pid && !uk_proc_find(k, pid)) return -UK_ESRCH;
        pi = ukx_px(k, pid);
        if (pi < 0) return -UK_ENOSPC;
        if (nr == 120) return s->px[pi].sched_policy;
        if (nr == 121) {
            uint8_t v[4]; uk_put32(v, 0, (uint32_t)s->px[pi].sched_prio);
            return vm_write(k, a1, v, 4) ? -UK_EFAULT : 0;
        }
        if (nr == 275) { /* sched_getattr */
            uint8_t v[48]; memset(v, 0, sizeof(v));
            uk_put32(v, 0, 48);
            uk_put32(v, 4, (uint32_t)s->px[pi].sched_policy);
            uk_put32(v, 20, (uint32_t)s->px[pi].sched_prio);
            if (a2 < 48) return -UK_EINVAL;
            return vm_write(k, a1, v, 48) ? -UK_EFAULT : 0;
        }
        if (nr == 274) { /* sched_setattr */
            uint8_t v[48];
            if (a2 < 48 || uk_mem_check(k, a1, 48, 1))
                return -UK_EINVAL;
            memcpy(v, k->mem + a1, 48);
            if (ukx_get64(v, 4) & 0xffffffffu) { /* policy 在 +4 u32 */
                uint32_t pol; memcpy(&pol, v + 4, 4);
                if (pol > 6) return -UK_EINVAL;
                s->px[pi].sched_policy = (int)pol;
            }
            { uint32_t pr; memcpy(&pr, v + 20, 4);
              s->px[pi].sched_prio = (int)pr; }
            return 0;
        }
        /* 118 setparam / 119 setscheduler */
        { uint8_t v[4];
          if (uk_mem_check(k, nr == 118 ? a1 : a2, 4, 1))
              return -UK_EFAULT;
          memcpy(v, k->mem + (nr == 118 ? a1 : a2), 4);
          { int pr; memcpy(&pr, v, 4);
            if (pr < 0 || pr > 99) return -UK_EINVAL;
            s->px[pi].sched_prio = pr; }
          if (nr == 119) {
              if (a1 > 6) return -UK_EINVAL;
              s->px[pi].sched_policy = (int)a1;
          }
          return 0; } }
    case 122: { /* sched_setaffinity: 单 CPU 画像校验 */
        uint8_t v[128]; uint32_t n = a1 < 128 ? a1 : 128;
        if (a0 && a0 != p->pid && !uk_proc_find(k, a0))
            return -UK_ESRCH;
        if (!a1 || uk_mem_check(k, a2, n, 1)) return -UK_EFAULT;
        memcpy(v, k->mem + a2, n);
        if (!(v[0] & 1)) return -UK_EINVAL; /* CPU0 必须在集内 */
        return 0; }
    case 125: return 99;  /* sched_get_priority_max (RT) */
    case 126: return 1;   /* sched_get_priority_min */
    case 127: case 423: { /* sched_rr_get_interval(_time64) */
        if (a0 && a0 != p->pid && !uk_proc_find(k, a0))
            return -UK_ESRCH;
        return ukx_write_ts(k, a1, 100000000ll); /* 100ms */
    }
    case 128: /* restart_syscall: 内部号, 确定 EINTR */
        return -UK_EINTR;
    case 137: case 421: { /* rt_sigtimedwait(_time64) */
        uint64_t mask = 0; int sig;
        if (a3 != 8 && nr == 137) return -UK_EINVAL;
        if (uk_mem_check(k, a0, 8, 1)) return -UK_EFAULT;
        memcpy(&mask, k->mem + a0, 8);
        for (sig = 1; sig <= 64; sig++) {
            uint64_t bit = 1ull << (sig - 1);
            if ((p->pending & bit) && (mask & bit)) {
                p->pending &= ~bit;
                if (a1) {
                    uint8_t v[128]; memset(v, 0, sizeof(v));
                    uk_put32(v, 0, (uint32_t)sig);
                    uk_put32(v, 16, p->sig_sender_pid[sig]);
                    uk_put32(v, 20, p->sig_sender_uid[sig]);
                    if (vm_write(k, a1, v, 128)) return -UK_EFAULT;
                }
                return sig;
            }
        }
        return -UK_EAGAIN; }
    case 138: case 240: { /* rt_sigqueueinfo/rt_tgsigqueueinfo */
        uint32_t pid = a0;
        int sig = nr == 138 ? (int)a1 : (int)a2;
        uk_proc *q;
        if (nr == 240) { /* AY1: tid=a1 必须存在, 坏 tid 不投自身 */
            int gi = uk_gthr_find(k, a1);
            if (gi < 0) return -UK_ESRCH;
            pid = k->gthr[gi].pid;
            if (pid != a0) return -UK_ESRCH;
        }
        q = uk_proc_find(k, pid);
        if (!q || q->state == 3) return -UK_ESRCH;
        if (sig < 0 || sig > 64) return -UK_EINVAL;
        if (sig) uk_sig_send(k, q, sig);
        return 0; }
    case 140: case 141: { /* setpriority/getpriority */
        int pi = ukx_px(k, p->pid);
        if (pi < 0) return -UK_ENOSPC;
        if (a0 > 2) return -UK_EINVAL;
        if (nr == 141) return 20 - s->px[pi].nice;
        { int nice = (int)a2;
          if (nice < -20) nice = -20;
          if (nice > 19) nice = 19;
          s->px[pi].nice = nice; }
        return 0; }
    case 142: { /* reboot: guest 系统关机/重启形态 */
        if (a0 != 0xfee1dead) return -UK_EINVAL;
        if (a1 != 672274793 && a1 != 369367448 &&
            a1 != 85072278 && a1 != 537993216) return -UK_EINVAL;
        /* AX1: cmd=a2 必须校验, 坏 cmd 不得误杀 guest */
        if (a2 != 0x01234567u && a2 != 0xcdef0123u &&
            a2 != 0x4321fedcu && a2 != 0xa1b2c3d4u &&
            a2 != 0xd000fce2u && a2 != 0x45584543u) return -UK_EINVAL;
        if (p->euid != 0) return -UK_EPERM;
        uk_tls_halted = 1; uk_tls_exitcode = 0;
        return 0; }
    case 151: case 152: { /* setfsuid/setfsgid: 回旧值 */
        int pi = ukx_px(k, p->pid); uint32_t old;
        if (pi < 0) return -UK_ENOSPC;
        if (nr == 151) {
            old = s->px[pi].fsuid == 0xffffffffu ? p->uid
                                                 : s->px[pi].fsuid;
            s->px[pi].fsuid = a0;
        } else {
            old = s->px[pi].fsgid == 0xffffffffu ? p->gid
                                                 : s->px[pi].fsgid;
            s->px[pi].fsgid = a0;
        }
        return (int32_t)old; }
    case 161: case 162: { /* sethostname/setdomainname */
        char name[65];
        if (a1 > 64) return -UK_EINVAL;
        if (uk_mem_check(k, a0, a1, 1)) return -UK_EFAULT;
        memcpy(name, k->mem + a0, a1); name[a1] = 0;
        if (nr == 161) {
            snprintf(s->hostname, sizeof(s->hostname), "%s", name);
            s->hostname_set = 1;
        } else {
            snprintf(s->domainname, sizeof(s->domainname), "%s", name);
            s->domainname_set = 1;
        }
        return 0; }
    case 163: case 164: { /* get/setrlimit: 与 prlimit64 默认同源 */
        static const uint64_t deflim[16][2] = {
            {0,0},{0xffffffffffffffffull,0xffffffffffffffffull},
            {0,0},{8u<<20,8u<<20},{0,0},{0xffffffffffffffffull,
            0xffffffffffffffffull},{0,0},{0,0},{0,0},{0,0},
            {0xffffffffffffffffull,0xffffffffffffffffull},
            {0xffffffffffffffffull,0xffffffffffffffffull},
            {0xffffffffffffffffull,0xffffffffffffffffull},
            {0xffffffffffffffffull,0xffffffffffffffffull},
            {0xffffffffffffffffull,0xffffffffffffffffull},
            {0xffffffffffffffffull,0xffffffffffffffffull}};
        uint64_t cur, max;
        if (a0 > 15) return -UK_EINVAL;
        if (s->rlimit_set & (1u << a0)) {
            cur = s->rlimit[a0][0]; max = s->rlimit[a0][1];
        } else if (a0 == 7) { cur = max = UK_NFD; }
        else if (a0 == 9 || a0 == 2) { cur = max = UK_MEM; }
        else if (a0 == 6) { cur = max = UK_NPROC; }
        else { cur = deflim[a0][0]; max = deflim[a0][1]; }
        if (nr == 163) {
            uint8_t v[16]; ukx_put64(v, 0, cur); ukx_put64(v, 8, max);
            return vm_write(k, a1, v, 16) ? -UK_EFAULT : 0;
        }
        if (uk_mem_check(k, a1, 16, 1)) return -UK_EFAULT;
        { uint8_t v[16]; uint64_t nc, nm;
          memcpy(v, k->mem + a1, 16);
          nc = ukx_get64(v, 0); nm = ukx_get64(v, 8);
          if (nc > nm) return -UK_EINVAL;
          s->rlimit[a0][0] = nc; s->rlimit[a0][1] = nm;
          s->rlimit_set |= 1u << a0; }
        return 0; }
    case 170: { /* settimeofday: 虚拟墙钟偏移同源 */
        int64_t ns; struct timespec host;
        if (uk_mem_check(k, a0, 16, 1)) return -UK_EFAULT;
        { uint8_t v[16]; memcpy(v, k->mem + a0, 16);
          ns = (int64_t)ukx_get64(v, 0) * 1000000000ll +
               (int64_t)ukx_get64(v, 8) * 1000; }
        clock_gettime(CLOCK_REALTIME, &host);
        k->wall_off_ns = ns - ((int64_t)host.tv_sec * 1000000000ll +
                               host.tv_nsec);
        return 0; }
    case 171: case 266: case 405: { /* adjtimex/clock_adjtime(64) */
        uint32_t buf = nr == 171 ? a0 : a1; uint32_t modes;
        if (nr != 171 && a0 > 11) return -UK_EINVAL; /* BA2 clockid */
        if (uk_mem_check(k, buf, 208, 1)) return -UK_EFAULT;
        memcpy(&modes, k->mem + buf, 4);
        if (modes & ~0x7fffu) return -UK_EINVAL; /* ADJ_* 位面 */
        return 0; /* TIME_OK, 频率/偏移不建模登记 */ }
    /* ---- POSIX mq 180-185, 418/419 ---- */
    case 180: { /* mq_open(name, oflag, mode, attr) */
        char name[64]; int i;
        if (vm_str(k, a0, name, sizeof(name)))
            return -UK_ENAMETOOLONG;
        for (i = 0; i < 16; i++)
            if (s->mq[i].used && !strcmp(s->mq[i].name, name) &&
                !s->mq[i].unlink_pending) break;
        if (i == 16) {
            if (!(a1 & 0100u)) return -UK_ENOENT; /* O_CREAT */
            for (i = 0; i < 16; i++) if (!s->mq[i].used) break;
            if (i == 16) return -UK_ENOSPC;
            memset(&s->mq[i], 0, sizeof(s->mq[i]));
            s->mq[i].used = 1;
            snprintf(s->mq[i].name, sizeof(s->mq[i].name), "%s", name);
            s->mq[i].maxmsg = 10; s->mq[i].msgsize = 512;
            if (a3) {
                uint8_t v[64];
                if (uk_mem_check(k, a3, 64, 1)) return -UK_EFAULT;
                memcpy(v, k->mem + a3, 64);
                { uint64_t mm = ukx_get64(v, 8), ms = ukx_get64(v, 16);
                  if (mm && mm <= 64) s->mq[i].maxmsg = (uint32_t)mm;
                  if (ms && ms <= 512) s->mq[i].msgsize = (uint32_t)ms; }
            }
        } else if ((a1 & 0300u) == 0300u) return -UK_EEXIST;
        s->mq[i].ref++;
        return ukx_alloc_fd_kind(k, UK_FD_MQ, i, a1); }
    case 181: { /* mq_unlink(name) */
        char name[64]; int i;
        if (vm_str(k, a0, name, sizeof(name)))
            return -UK_ENAMETOOLONG;
        for (i = 0; i < 16; i++)
            if (s->mq[i].used && !strcmp(s->mq[i].name, name) &&
                !s->mq[i].unlink_pending) {
                s->mq[i].unlink_pending = 1;
                if (s->mq[i].ref <= 0) s->mq[i].used = 0;
                return 0;
            }
        return -UK_ENOENT; }
    case 182: case 418: { /* mq_timedsend */
        int idx;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MQ) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (a3 > 31) return -UK_EINVAL; /* BA2 prio 上限 */
        if (a2 > s->mq[idx].msgsize) return -UKX_EMSGSIZE;
        if (s->mq[idx].nmsg >= s->mq[idx].maxmsg) return -UK_EAGAIN;
        if (uk_mem_check(k, a1, a2, 1)) return -UK_EFAULT;
        { uint32_t pos = s->mq[idx].nmsg++;
          s->mq[idx].msg[pos].prio = a3;
          s->mq[idx].msg[pos].len = a2;
          memcpy(s->mq[idx].msg[pos].data, k->mem + a1, a2); }
        if (s->mq[idx].notify_sig && s->mq[idx].nmsg == 1) {
            uk_proc *q = uk_proc_find(k, s->mq[idx].notify_pid);
            if (q) uk_sig_send(k, q, s->mq[idx].notify_sig);
            s->mq[idx].notify_sig = 0;
        }
        return 0; }
    case 183: case 419: { /* mq_timedreceive */
        int idx; uint32_t i, best = 0;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MQ) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (a2 < s->mq[idx].msgsize) return -UKX_EMSGSIZE;
        if (!s->mq[idx].nmsg) return -UK_EAGAIN;
        for (i = 1; i < s->mq[idx].nmsg; i++)
            if (s->mq[idx].msg[i].prio > s->mq[idx].msg[best].prio)
                best = i;
        if (uk_mem_check(k, a1, s->mq[idx].msg[best].len, 2))
            return -UK_EFAULT;
        memcpy(k->mem + a1, s->mq[idx].msg[best].data,
               s->mq[idx].msg[best].len);
        if (a3) {
            uint8_t v[4]; uk_put32(v, 0, s->mq[idx].msg[best].prio);
            if (vm_write(k, a3, v, 4)) return -UK_EFAULT;
        }
        { uint32_t len = s->mq[idx].msg[best].len;
          memmove(&s->mq[idx].msg[best], &s->mq[idx].msg[best + 1],
                  (s->mq[idx].nmsg - best - 1) *
                  sizeof(s->mq[idx].msg[0]));
          s->mq[idx].nmsg--;
          return (int32_t)len; } }
    case 184: { /* mq_notify(fd, sevp) */
        int idx;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MQ) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (!a1) { s->mq[idx].notify_sig = 0; return 0; }
        if (s->mq[idx].notify_sig) return -16; /* EBUSY */
        if (uk_mem_check(k, a1, 64, 1)) return -UK_EFAULT;
        { uint8_t v[64]; memcpy(v, k->mem + a1, 64);
          s->mq[idx].notify_sig = (int)(ukx_get64(v, 8) & 0xffffffffu);
          s->mq[idx].notify_pid = p->pid; }
        return 0; }
    case 185: { /* mq_getsetattr */
        int idx;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MQ) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (a2) {
            uint8_t v[64]; memset(v, 0, sizeof(v));
            ukx_put64(v, 0, k->fds[a0].flags & 0x800u ? 0x800 : 0);
            ukx_put64(v, 8, s->mq[idx].maxmsg);
            ukx_put64(v, 16, s->mq[idx].msgsize);
            ukx_put64(v, 24, s->mq[idx].nmsg);
            if (vm_write(k, a2, v, 64)) return -UK_EFAULT;
        }
        if (a1) {
            uint8_t v[64];
            if (uk_mem_check(k, a1, 64, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a1, 64);
            if (ukx_get64(v, 0) & 0x800u) k->fds[a0].flags |= 0x800u;
            else k->fds[a0].flags &= ~0x800u;
        }
        return 0; }
    /* ---- SysV msg 186-189 ---- */
    case 186: { /* msgget(key, flags) */
        int i;
        for (i = 0; i < 16; i++)
            if (s->msgq[i].used && s->msgq[i].key == (int32_t)a0 &&
                (int32_t)a0 != 0) break;
        if (i < 16) {
            if ((a1 & 0300u) == 0300u) return -UK_EEXIST;
            return i;
        }
        if ((int32_t)a0 != 0 && !(a1 & 01000u)) return -UK_ENOENT;
        for (i = 0; i < 16; i++) if (!s->msgq[i].used) break;
        if (i == 16) return -UK_ENOSPC;
        memset(&s->msgq[i], 0, sizeof(s->msgq[i]));
        s->msgq[i].used = 1; s->msgq[i].key = (int32_t)a0;
        return i; }
    case 187: { /* msgctl(msqid, cmd, buf) */
        if (a0 >= 16 || !s->msgq[a0].used) return -UK_EINVAL;
        if (a1 == 0) { s->msgq[a0].used = 0; return 0; } /* IPC_RMID */
        if (a1 == 1 || a1 == 2) { /* IPC_SET/STAT: msqid_ds 120B */
            if (a1 == 2 && a2) {
                uint8_t v[120]; memset(v, 0, sizeof(v));
                ukx_put64(v, 80, s->msgq[a0].nmsg);
                ukx_put64(v, 88, 16384);
                if (vm_write(k, a2, v, 120)) return -UK_EFAULT;
            }
            return 0;
        }
        return -UK_EINVAL; }
    case 189: { /* msgsnd(msqid, msgp, msgsz, flags) */
        int64_t type;
        if (a3 & ~04000u) return -UK_EINVAL; /* BA2 */
        if (a0 >= 16 || !s->msgq[a0].used) return -UK_EINVAL;
        if (a2 > 512) return -UK_EINVAL;
        if (uk_mem_check(k, a1, 8 + a2, 1)) return -UK_EFAULT;
        memcpy(&type, k->mem + a1, 8);
        if (type < 1) return -UK_EINVAL;
        if (s->msgq[a0].nmsg >= 64) return -UK_EAGAIN;
        { uint32_t pos = s->msgq[a0].nmsg++;
          s->msgq[a0].msg[pos].type = type;
          s->msgq[a0].msg[pos].len = a2;
          memcpy(s->msgq[a0].msg[pos].data, k->mem + a1 + 8, a2); }
        return 0; }
    case 188: { /* msgrcv(msqid, msgp, msgsz, msgtyp, flags) */
        uint32_t i; int found = -1; int64_t want = (int32_t)a3;
        if (a4 & ~(04000u|010000u|020000u|040000u)) return -UK_EINVAL;
        if (a0 >= 16 || !s->msgq[a0].used) return -UK_EINVAL;
        for (i = 0; i < s->msgq[a0].nmsg; i++) {
            int64_t t = s->msgq[a0].msg[i].type;
            int match = want == 0 || (want > 0 &&
                ((a4 & 010000u) ? t != want : t == want)) ||
                (want < 0 && t <= -want);
            if (match) {
                if (want < 0 && found >= 0 &&
                    s->msgq[a0].msg[found].type <= t) continue;
                found = (int)i;
                if (want >= 0) break;
            }
        }
        if (found < 0) return -UKX_ENOMSG;
        if (s->msgq[a0].msg[found].len > a2 && !(a4 & 010000u))
            return -UKX_E2BIG;
        { uint32_t len = s->msgq[a0].msg[found].len;
          if (len > a2) len = a2;
          if (uk_mem_check(k, a1, 8 + len, 2)) return -UK_EFAULT;
          memcpy(k->mem + a1, &s->msgq[a0].msg[found].type, 8);
          memcpy(k->mem + a1 + 8, s->msgq[a0].msg[found].data, len);
          memmove(&s->msgq[a0].msg[found],
                  &s->msgq[a0].msg[found + 1],
                  (s->msgq[a0].nmsg - found - 1) *
                  sizeof(s->msgq[a0].msg[0]));
          s->msgq[a0].nmsg--;
          return (int32_t)len; } }
    /* ---- SysV sem 190-193, 420 ---- */
    case 190: { /* semget(key, nsems, flags) */
        int i;
        for (i = 0; i < 16; i++)
            if (s->sem[i].used && s->sem[i].key == (int32_t)a0 &&
                (int32_t)a0 != 0) break;
        if (i < 16) {
            if ((a2 & 0300u) == 0300u) return -UK_EEXIST;
            return i;
        }
        if ((int32_t)a0 != 0 && !(a2 & 01000u)) return -UK_ENOENT;
        if (!a1 || a1 > 32) return -UK_EINVAL;
        for (i = 0; i < 16; i++) if (!s->sem[i].used) break;
        if (i == 16) return -UK_ENOSPC;
        memset(&s->sem[i], 0, sizeof(s->sem[i]));
        s->sem[i].used = 1; s->sem[i].key = (int32_t)a0;
        s->sem[i].nsems = (int)a1;
        return i; }
    case 191: { /* semctl(semid, semnum, cmd, arg) */
        if (a0 >= 16 || !s->sem[a0].used) return -UK_EINVAL;
        switch (a2) {
        case 0: s->sem[a0].used = 0; return 0;       /* IPC_RMID */
        case 1: case 2: return 0;                    /* IPC_SET/STAT */
        case 11: return (int32_t)s->sem[a0].last_pid; /* GETPID */
        case 12: /* GETVAL */
            if (a1 >= (uint32_t)s->sem[a0].nsems) return -UK_EINVAL;
            return s->sem[a0].val[a1];
        case 14: case 15: { /* GETNCNT/GETZCNT: waiter 表计数 */
            int i2, cnt = 0;
            if (a1 >= (uint32_t)s->sem[a0].nsems) return -UK_EINVAL;
            for (i2 = 0; i2 < UK_NWAIT; i2++) {
                uk_waiter *w = &k->waiters[i2];
                uint32_t j;
                if (!w->used || w->kind != 11 || w->obj != (int32_t)a0)
                    continue;
                for (j = 0; j < w->len; j++) {
                    uint16_t num; int16_t op;
                    if (w->buf + j * 6 + 6 > UK_MEM) break;
                    memcpy(&num, w->mem + w->buf + j * 6, 2);
                    memcpy(&op, w->mem + w->buf + j * 6 + 2, 2);
                    if (num == a1 &&
                        ((a2 == 14 && op < 0) || (a2 == 15 && op == 0)))
                        cnt++;
                }
            }
            return cnt; }
        case 16: /* SETVAL */
            if (a1 >= (uint32_t)s->sem[a0].nsems) return -UK_EINVAL;
            s->sem[a0].val[a1] = (int)a3;
            return 0;
        case 13: { /* GETALL */
            int i; uint8_t v[64];
            for (i = 0; i < s->sem[a0].nsems; i++) {
                uint16_t x = (uint16_t)s->sem[a0].val[i];
                memcpy(v + i * 2, &x, 2);
            }
            return vm_write(k, a3, v,
                            (uint32_t)s->sem[a0].nsems * 2)
                   ? -UK_EFAULT : 0; }
        case 17: { /* SETALL */
            int i; uint8_t v[64];
            if (uk_mem_check(k, a3, (uint32_t)s->sem[a0].nsems * 2, 1))
                return -UK_EFAULT;
            memcpy(v, k->mem + a3, (uint32_t)s->sem[a0].nsems * 2);
            for (i = 0; i < s->sem[a0].nsems; i++) {
                uint16_t x; memcpy(&x, v + i * 2, 2);
                s->sem[a0].val[i] = x;
            }
            return 0; }
        case 18: case 19: return 0; /* SEM_STAT/SEM_INFO 形态接受 */
        default: return -UK_EINVAL;
        } }
    case 192: case 193: case 420: { /* semtimedop/semop: 真阻塞
        * (NOWAIT 回 EAGAIN; 否则 block_req kind11 waiter/重放,
        * semtimedop 超时回 EAGAIN) */
        uint32_t i; int nowait = 0; int32_t r;
        if (a0 >= 16 || !s->sem[a0].used) return -UK_EINVAL;
        if (!a2 || a2 > 32) return -UK_EINVAL;
        if (uk_mem_check(k, a1, a2 * 6u, 1)) return -UK_EFAULT;
        for (i = 0; i < a2; i++) {
            uint16_t fl;
            memcpy(&fl, k->mem + a1 + i * 6 + 4, 2);
            if (fl & 0x800) nowait = 1; /* IPC_NOWAIT */
            if (fl & ~0x1800u) return -UK_EINVAL;
        }
        r = ukx_sem_try(k, (int)a0, a1, a2, p->pid, k->mem);
        if (r != -UK_EAGAIN) {
            if (!r) uk_service_waiters(k);
            return r;
        }
        if (nowait) return -UK_EAGAIN;
        k->block_req.kind = 11; k->block_req.obj = (int32_t)a0;
        k->block_req.buf = a1; k->block_req.len = a2;
        k->block_req.timeout_ms = -1;
        if (nr == 192 && a3) { /* semtimedop timeout timespec */
            uint64_t sec, nsec;
            if (uk_mem_check(k, a3, 16, 1)) return -UK_EFAULT;
            memcpy(&sec, k->mem + a3, 8);
            memcpy(&nsec, k->mem + a3 + 8, 8);
            k->block_req.timeout_ms =
                (int64_t)sec * 1000 + (int64_t)nsec / 1000000;
            if (!k->block_req.timeout_ms) return -UK_EAGAIN;
        }
        return -UK_EAGAIN; }
    /* ---- SysV shm 194-197 ---- */
    case 194: { /* shmget(key, size, flags): 段由 memfs 隐藏文件承载 */
        int i; char spath[64]; int32_t fi;
        static uint32_t shm_ctr;
        for (i = 0; i < 16; i++)
            if (s->shm[i].used && !s->shm[i].destroyed &&
                s->shm[i].key == (int32_t)a0 && (int32_t)a0 != 0) break;
        if (i < 16) {
            if ((a2 & 0300u) == 0300u) return -UK_EEXIST;
            if (a1 && a1 > s->shm[i].size) return -UK_EINVAL;
            return i;
        }
        if ((int32_t)a0 != 0 && !(a2 & 01000u)) return -UK_ENOENT;
        if (!a1 || a1 > (64u << 20)) return -UK_EINVAL;
        for (i = 0; i < 16; i++) if (!s->shm[i].used) break;
        if (i == 16) return -UK_ENOSPC;
        snprintf(spath, sizeof(spath), "/.uk-shm-%u", shm_ctr++);
        fi = uk_file_new(k, spath, uk_label_for_path(k->pol, "/dev/shm"));
        if (fi < 0) return -UK_ENOSPC;
        if (uk_file_ensure(&k->files[fi], a1)) {
            k->files[fi].used = 0; return -UK_ENOSPC;
        }
        memset(k->files[fi].data, 0, a1);
        k->files[fi].len = a1;
        k->files[fi].mode = 0100600u;
        memset(&s->shm[i], 0, sizeof(s->shm[i]));
        s->shm[i].used = 1; s->shm[i].key = (int32_t)a0;
        s->shm[i].size = a1; s->shm[i].file = fi;
        return i; }
    case 195: { /* shmctl(shmid, cmd, buf) */
        if (a0 >= 16 || !s->shm[a0].used) return -UK_EINVAL;
        if (a1 == 0) { /* IPC_RMID */
            s->shm[a0].destroyed = 1;
            s->shm[a0].key = 0;
            if (!s->shm[a0].nattch) {
                if (s->shm[a0].file >= 0)
                    k->files[s->shm[a0].file].used = 0;
                s->shm[a0].used = 0;
            }
            return 0;
        }
        if (a1 == 11 || a1 == 12) return 0; /* SHM_LOCK/UNLOCK 登记 */
        if (a1 == 1 || a1 == 2 || a1 == 13 || a1 == 14) {
            if ((a1 == 2 || a1 == 13) && a2) {
                uint8_t v[112]; memset(v, 0, sizeof(v));
                ukx_put64(v, 48, s->shm[a0].size);
                ukx_put64(v, 96, (uint64_t)s->shm[a0].nattch);
                if (vm_write(k, a2, v, 112)) return -UK_EFAULT;
            }
            return 0;
        }
        return -UK_EINVAL; }
    case 196: { /* shmat(shmid, addr, flags): MAP_SHARED 真共享映射
                   * (并发 attach 经 syscall 边界 sync/refresh 互见,
                   * 非拷贝入/出; 纯自旋无 syscall 不刷新为登记边界) */
        int i, tfd; int32_t r; uint32_t hint = a1, mflags = 1;
        if (a0 >= 16 || !s->shm[a0].used || s->shm[a0].destroyed)
            return -UK_EINVAL;
        if (a2 & ~0xf000u) return -UK_EINVAL;
        if (hint && (hint & 4095)) {
            if (a2 & 0x2000u) hint &= ~4095u; /* SHM_RND */
            else return -UK_EINVAL;
        }
        if (a2 & 0x4000u) mflags |= 0x10; /* SHM_REMAP -> MAP_FIXED */
        tfd = uk_alloc_fd(k);
        if (tfd < 0) return -UK_ENOSPC;
        memset(&k->fds[tfd], 0, sizeof(uk_fd));
        k->fds[tfd].used = 1; k->fds[tfd].kind = UK_FD_FILE;
        k->fds[tfd].file = (uint32_t)s->shm[a0].file;
        k->fds[tfd].flags = 2; k->fds[tfd].ofd = -1;
        k->fds[tfd].ctx = k->files[s->shm[a0].file].ctx;
        r = ukx_inner(k, 222, hint, s->shm[a0].size,
                      (a2 & 0x1000u) ? 1 : 3, /* SHM_RDONLY */
                      mflags, (uint32_t)tfd, 0);
        k->fds[tfd].used = 0;
        if (r < 0) return r;
        for (i = 0; i < 32; i++) if (!s->shmatt[i].used) break;
        if (i < 32) {
            s->shmatt[i].used = 1; s->shmatt[i].pid = p->pid;
            s->shmatt[i].shmid = (int)a0;
            s->shmatt[i].addr = (uint32_t)r;
            s->shm[a0].nattch++;
        }
        return r; }
    case 197: { /* shmdt(addr): munmap (共享写回由 maps sync 承接) */
        int i;
        for (i = 0; i < 32; i++)
            if (s->shmatt[i].used && s->shmatt[i].addr == a0 &&
                s->shmatt[i].pid == p->pid) break;
        if (i == 32) return -UK_EINVAL;
        { int id = s->shmatt[i].shmid;
          (void)ukx_inner(k, 215, a0, s->shm[id].size, 0, 0, 0, 0);
          s->shmatt[i].used = 0;
          if (s->shm[id].nattch > 0) s->shm[id].nattch--;
          if (s->shm[id].destroyed && !s->shm[id].nattch) {
              if (s->shm[id].file >= 0)
                  k->files[s->shm[id].file].used = 0;
              s->shm[id].used = 0;
          } }
        return 0; }
    case 213: /* readahead(fd, off, count): 预读提示接受 */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if ((int32_t)a1 < 0) return -UK_EINVAL; /* BA2 */
        return 0;
    /* ---- keyring 217-219 ---- */
    case 217: { /* add_key(type, desc, payload, plen, ringid) */
        char type[32], desc[64]; int i, e_;
        e_ = vm_str(k, a0, type, sizeof(type));
        if (!e_) e_ = vm_str(k, a1, desc, sizeof(desc));
        if (e_) return e_; /* BC4: 坏指针 EFAULT 非 ENAMETOOLONG */
        if (a3 > 512) return -UK_EINVAL;
        if (uk_mem_check(k, a2, a3, 1)) return -UK_EFAULT;
        for (i = 0; i < 32; i++)
            if (s->keys[i].used && !strcmp(s->keys[i].type, type) &&
                !strcmp(s->keys[i].desc, desc) &&
                !s->keys[i].revoked) break;
        if (i == 32) {
            for (i = 0; i < 32; i++) if (!s->keys[i].used) break;
            if (i == 32) return -UK_ENOSPC;
            memset(&s->keys[i], 0, sizeof(s->keys[i]));
            s->keys[i].used = 1;
            s->keys[i].id = s->next_key_id++;
            snprintf(s->keys[i].type, sizeof(s->keys[i].type),
                     "%s", type);
            snprintf(s->keys[i].desc, sizeof(s->keys[i].desc),
                     "%s", desc);
        }
        memcpy(s->keys[i].payload, k->mem + a2, a3);
        s->keys[i].plen = a3;
        return s->keys[i].id; }
    case 218: { /* request_key(type, desc, callout, ringid) */
        char type[32], desc[64]; int i, e_;
        e_ = vm_str(k, a0, type, sizeof(type));
        if (!e_) e_ = vm_str(k, a1, desc, sizeof(desc));
        if (e_) return e_;
        for (i = 0; i < 32; i++)
            if (s->keys[i].used && !strcmp(s->keys[i].type, type) &&
                !strcmp(s->keys[i].desc, desc)) {
                if (s->keys[i].revoked) return -UKX_EKEYREVOKED;
                return s->keys[i].id;
            }
        return -UK_ENOENT; }
    case 219: { /* keyctl(cmd, ...) */
        int i;
        switch (a0) {
        case 0: case 1: /* GET_KEYRING_ID/JOIN_SESSION */
            return 1;
        case 3: /* REVOKE */
            for (i = 0; i < 32; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    s->keys[i].revoked = 1; return 0;
                }
            return -UK_ENOENT;
        case 2: case 4: case 5: case 7: case 8: case 9: case 10:
            return 0; /* UPDATE/CHOWN/SETPERM/CLEAR/LINK/UNLINK/SEARCH */
        case 6: { /* DESCRIBE */
            for (i = 0; i < 32; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    char buf[160];
                    int n = snprintf(buf, sizeof(buf), "%s;0;0;3f010000;%s",
                                     s->keys[i].type, s->keys[i].desc);
                    if (a3 < (uint32_t)n + 1) return n + 1;
                    return vm_write(k, a2, (const uint8_t *)buf,
                                    (uint32_t)n + 1)
                           ? -UK_EFAULT : n + 1;
                }
            return -UK_ENOENT; }
        case 11: { /* READ */
            for (i = 0; i < 32; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    if (s->keys[i].revoked) return -UKX_EKEYREVOKED;
                    if (a3 < s->keys[i].plen)
                        return (int32_t)s->keys[i].plen;
                    if (vm_write(k, a2, s->keys[i].payload,
                                 s->keys[i].plen)) return -UK_EFAULT;
                    return (int32_t)s->keys[i].plen;
                }
            return -UK_ENOENT; }
        default: return -UK_EINVAL;
        } }
    case 223: /* fadvise64(fd, off, len, advice) */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (a3 > 8) return -UK_EINVAL;
        return 0;
    case 224: case 225: { /* swapon/swapoff: guest swap 登记 */
        char path[UK_PATH_CAP];
        if (p->euid != 0) return -UK_EPERM; /* AY2/AU1 特权面 */
        if (nr == 224 && (a1 & ~0x8003u)) return -UK_EINVAL;
        if (vm_str(k, a0, path, sizeof(path)))
            return -UK_ENAMETOOLONG;
        if (nr == 224) {
            e = ukx_path(k, (uint32_t)-100, a0, mpath, sizeof(mpath));
            if (e) return e;
            if (uk_file_find(k, mpath) < 0) return -UK_ENOENT;
            if (s->swap_active) return -UK_EINVAL;
            snprintf(s->swap_path, sizeof(s->swap_path), "%s", path);
            s->swap_active = 1;
            return 0;
        }
        if (!s->swap_active || strcmp(s->swap_path, path))
            return -UK_EINVAL;
        s->swap_active = 0;
        return 0; }
    case 228: case 229: case 284: { /* mlock/munlock/mlock2 */
        int i;
        if (a1 > UK_MEM) return -UK_EINVAL;
        if (nr == 284 && (a2 & ~1u)) return -UK_EINVAL;
        for (i = 0; i < 32; i++) {
            if (nr == 229) {
                if (s->mlock_ranges[i].len &&
                    s->mlock_ranges[i].addr == a0)
                    s->mlock_ranges[i].len = 0;
            } else if (!s->mlock_ranges[i].len) {
                s->mlock_ranges[i].addr = a0;
                s->mlock_ranges[i].len = a1;
                break;
            }
        }
        return 0; }
    case 230: case 231: /* mlockall/munlockall */
        if (nr == 230 && (a0 & ~3u)) return -UK_EINVAL;
        s->mlockall_flags = nr == 230 ? (int)a0 : 0;
        return 0;
    case 232: { /* mincore(addr, len, vec): 常驻页回 1 */
        uint32_t pages = (a1 + 4095) / 4096;
        if (uk_mem_check(k, a2, pages, 2)) return -UK_EFAULT;
        memset(k->mem + a2, 1, pages);
        return 0; }
    case 234: { /* remap_file_pages(addr,len,prot,pgoff,flags):
                 * 非线性文件页重映射真面: 共享文件映射区间内容
                 * 换为文件 pgoff 页起数据, 区域 file_off 同步;
                 * 非共享文件映射确定 EINVAL (同 Linux) */
        uk_mmap_region *r;
        uint32_t len, src;
        if (a0 & (UK_PG - 1)) return -UK_EINVAL;
        if (a2 & ~7u) return -UK_EINVAL;
        if (a4) return -UK_EINVAL; /* flags 须 0 */
        len = (a1 + UK_PG - 1) & ~(UK_PG - 1);
        if (!a1 || a0 > UK_MEM || len > UK_MEM - a0)
            return -UK_EINVAL;
        r = uk_region_at(k, a0);
        if (!r || !r->shared || r->file < 0) return -UK_EINVAL;
        if (a0 + len > r->addr + r->len) return -UK_EINVAL;
        src = a3 * UK_PG;
        if (src / UK_PG != a3) return -UK_EINVAL;
        if (uk_mem_check(k, a0, len, 2)) return -UK_EFAULT;
        { uk_file *f = &k->files[r->file]; uint32_t n = 0;
          memset(k->mem + a0, 0, len);
          if (src < f->len) {
              n = f->len - src; if (n > len) n = len;
              memcpy(k->mem + a0, f->data + src, n);
          } }
        if (a0 == r->addr && len == r->len) {
            r->file_off = src; r->sync_valid = 0;
        }
        return 0; }
    case 235: case 237: case 450: { /* mbind/set_mempolicy/home_node */
        /* BC2: mode 低半字节 0..6 (MPOL_*), 高位仅
         * MPOL_F_NUMA_BALANCING/RELATIVE/STATIC (0xe000);
         * 99 类垃圾值不再假成功。单节点 0 画像: nodemask
         * 指针真校验, home_node 非 0 节点不存在 EINVAL。 */
        uint32_t mode = nr == 237 ? a0 : nr == 235 ? a2 : 0;
        uint32_t mask_addr = nr == 237 ? a1 : nr == 235 ? a3 : 0;
        uint32_t maxnode = nr == 237 ? a2 : nr == 235 ? a4 : 0;
        if (nr != 450 && ((mode & 0xfu) > 6 || (mode & ~0xe00fu)))
            return -UK_EINVAL;
        if (nr == 235) {
            if (a0 & (UK_PG - 1)) return -UK_EINVAL;
            if (a5 & ~0xfu) return -UK_EINVAL; /* MPOL_MF_* */
        }
        if (nr == 450) { /* (start,len,home_node,flags) */
            if (a0 & (UK_PG - 1)) return -UK_EINVAL;
            if (a2 != 0) return -UK_EINVAL;    /* 仅 node0 */
            if (a3) return -UK_EINVAL;
            return 0;
        }
        if (maxnode) {
            uint32_t bytes = (maxnode + 7) / 8;
            if (bytes > 1024) return -UK_EINVAL;
            if (!mask_addr || uk_mem_check(k, mask_addr, bytes, 1))
                return -UK_EFAULT;
            /* BIND/INTERLEAVE 等须含 node0 才可满足 */
            if ((mode & 0xfu) == 2 || (mode & 0xfu) == 3 ||
                (mode & 0xfu) == 5 || (mode & 0xfu) == 6) {
                if (!(k->mem[mask_addr] & 1)) return -UK_EINVAL;
            }
        }
        return 0; }
    case 236: { /* get_mempolicy(mode*, nodemask, maxnode, addr, flags) */
        if (a4 & ~0x3u) return -UK_EINVAL; /* BA2 MPOL_F_* */
        if (a0) {
            uint8_t v[4]; uk_put32(v, 0, 0); /* MPOL_DEFAULT */
            if (vm_write(k, a0, v, 4)) return -UK_EFAULT;
        }
        if (a1 && a2) {
            uint32_t bytes = (a2 + 7) / 8;
            if (uk_mem_check(k, a1, bytes, 2)) return -UK_EFAULT;
            memset(k->mem + a1, 0, bytes);
            k->mem[a1] = 1; /* node0 */
        }
        return 0; }
    case 238: case 239: { /* migrate_pages/move_pages: 单节点无迁移 */
        /* BC2: pages/nodes/status 指针与 flags 真校验 */
        if (nr == 239) { /* move_pages(pid,count,pages,nodes,status,flags) */
            if (a5 & ~0x3u) return -UK_EINVAL; /* MPOL_MF_MOVE(_ALL) */
            if (a1 && a1 > 4096) return -UK_EINVAL;
            if (a1 && uk_mem_check(k, a2, a1 * 8u, 1))
                return -UK_EFAULT;
            if (a3 && a1 && uk_mem_check(k, a3, a1 * 4u, 1))
                return -UK_EFAULT;
            if (a4 && a1) {
                uint32_t i;
                if (uk_mem_check(k, a4, a1 * 4u, 2))
                    return -UK_EFAULT;
                for (i = 0; i < a1; i++)
                    uk_put32(k->mem + a4, i * 4, 0);
            }
        } else { /* migrate_pages(pid,maxnode,old,new) */
            if (a1) {
                uint32_t bytes = (a1 + 7) / 8;
                if (bytes > 1024) return -UK_EINVAL;
                if (uk_mem_check(k, a2, bytes, 1) ||
                    uk_mem_check(k, a3, bytes, 1))
                    return -UK_EFAULT;
            }
        }
        return 0; }
    case 241: { /* perf_event_open(attr,pid,cpu,group_fd,flags):
                   * 计数面真面, 采样(sample_period/type)确定 EOPNOTSUPP */
        uint8_t v[128]; uint32_t type, asize; uint64_t config;
        uint64_t sample_period, sample_type, read_format, aflags;
        int i;
        if (ukx_gread(k, a0, v, 64)) return -UK_EFAULT;
        memcpy(&type, v, 4); memcpy(&asize, v + 4, 4);
        memcpy(&config, v + 8, 8);
        memcpy(&sample_period, v + 16, 8);
        memcpy(&sample_type, v + 24, 8);
        memcpy(&read_format, v + 32, 8);
        memcpy(&aflags, v + 40, 8);
        if (asize < 64) return -UK_EINVAL;
        if (sample_period || sample_type) return -UK_ENOTSUP;
        if (read_format & ~0xfull) return -UK_EINVAL;
        if (a3 != 0xffffffffu) return -UK_EINVAL; /* group 未建模 */
        if (a4 & ~0xfu) return -UK_EINVAL;
        if (type == 0) { /* HARDWARE: cycles0/instructions1 */
            if (config > 1) return -UK_ENOENT;
        } else if (type == 1) { /* SOFTWARE */
            if (config != 0 && config != 1 && config != 3 &&
                config != 9)
                return -UK_ENOENT;
        } else return -UK_EINVAL;
        for (i = 0; i < 16; i++) if (!s->perf[i].used) break;
        if (i == 16) return -UK_ENOSPC;
        memset(&s->perf[i], 0, sizeof(s->perf[i]));
        s->perf[i].used = 1; s->perf[i].ref = 1;
        s->perf[i].type = type; s->perf[i].config = config;
        s->perf[i].read_format = read_format;
        s->perf[i].disabled = (aflags & 1) != 0;
        s->perf[i].base_steps = k->steps;
        s->perf[i].base_vclock = k->vclock;
        s->perf[i].base_ns = ukx_mono_ns();
        return ukx_alloc_fd_kind(k, UK_FD_PERF, i,
                                 (a4 & 8) ? 0x80000u : 0); }
    case 244: /* arch_specific_syscall 占位号 */
        return -UK_ENOSYS;
    case 262: { /* fanotify_init(flags, event_f_flags) */
        int i;
        /* FAN_CLOEXEC1 NONBLOCK2 CLASS bits 4/8/12 REPORT_FID0x200
         * REPORT_TID0x100 REPORT_DIR_FID0x400 REPORT_NAME0x800
         * REPORT_TARGET_FID0x1000: FID 面未建模确定 EINVAL */
        if (a0 & ~0x1f03u) return -UK_EINVAL;
        if (a0 & 0x1e00u) return -UK_EINVAL;
        if (a1 & ~0x80803u) return -UK_EINVAL;
        for (i = 0; i < 4; i++) if (!s->fan[i].used) break;
        if (i == 4) return -UK_ENOSPC;
        memset(&s->fan[i], 0, sizeof(s->fan[i]));
        s->fan[i].used = 1; s->fan[i].ref = 1;
        s->fan[i].flags = a0; s->fan[i].event_flags = a1;
        return ukx_alloc_fd_kind(k, UK_FD_FANOTIFY, i,
                                 (a0 & 2) ? 0x800u : 0); }
    case 263: { /* fanotify_mark(fd,flags,mask,dirfd,path) */
        int idx, m; int32_t fi; uint64_t mask;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_FANOTIFY) return -UK_EBADF;
        idx = k->fds[a0].obj;
        mask = a2; /* 64 位 mask 低半 (guest 寄存器面) */
        if (a1 & 0x80u) { /* FAN_MARK_FLUSH */
            for (m = 0; m < 16; m++) s->fan[idx].mark[m].used = 0;
            return 0;
        }
        /* permission 事件 (ACCESS_PERM0x20000 OPEN_PERM0x10000
         * OPEN_EXEC_PERM0x40000) 未建模: 确定 EINVAL 不假装拦截 */
        if (mask & 0x70000ull) return -UK_EINVAL;
        if (mask & ~0x40000fffbull) return -UK_EINVAL;
        e = ukx_path(k, a3, a4, mpath, sizeof(mpath));
        if (e) return e;
        fi = uk_file_find(k, mpath);
        if (fi < 0 && !uk_persist_lower_exists(k, mpath) &&
            !ukx_path_is_dir(k, mpath))
            return -UK_ENOENT;
        for (m = 0; m < 16; m++)
            if (s->fan[idx].mark[m].used &&
                !strcmp(s->fan[idx].mark[m].path, mpath)) break;
        if (a1 & 2) { /* FAN_MARK_REMOVE */
            if (m == 16) return -UK_ENOENT;
            s->fan[idx].mark[m].mask &= ~mask;
            if (!s->fan[idx].mark[m].mask)
                s->fan[idx].mark[m].used = 0;
            return 0;
        }
        if (!(a1 & 1)) return -UK_EINVAL; /* 须 FAN_MARK_ADD */
        if (m == 16) {
            for (m = 0; m < 16; m++)
                if (!s->fan[idx].mark[m].used) break;
            if (m == 16) return -UK_ENOSPC;
            memset(&s->fan[idx].mark[m], 0,
                   sizeof(s->fan[idx].mark[m]));
            s->fan[idx].mark[m].used = 1;
            snprintf(s->fan[idx].mark[m].path,
                     sizeof(s->fan[idx].mark[m].path), "%s", mpath);
            s->fan[idx].mark[m].exists = fi >= 0;
            if (fi >= 0) {
                s->fan[idx].mark[m].len = k->files[fi].len;
                s->fan[idx].mark[m].mode = k->files[fi].mode;
                s->fan[idx].mark[m].mtime_ns = k->files[fi].mtime_ns;
            }
            s->fan[idx].mark[m].is_dir = ukx_path_is_dir(k, mpath);
            if (s->fan[idx].mark[m].is_dir)
                s->fan[idx].mark[m].nchild = ukx_collect_children(k,
                    mpath, s->fan[idx].mark[m].child, 48);
        }
        s->fan[idx].mark[m].mask |= mask;
        return 0; }
    case 268: /* setns: 无命名空间 fd 面, 确定 EINVAL */
        return -UK_EINVAL;
    case 270: case 271: { /* process_vm_readv/writev */
        uk_proc *q = uk_proc_find(k, a0);
        uint8_t *remote;
        uint32_t i, j, total = 0;
        uint64_t liov[16][2], riov[16][2];
        if (!q) return -UK_ESRCH;
        if (a2 > 16 || a4 > 16) return -UK_EINVAL;
        if (uk_mem_check(k, a1, a2 * 16u, 1) ||
            uk_mem_check(k, a3, a4 * 16u, 1)) return -UK_EFAULT;
        memcpy(liov, k->mem + a1, a2 * 16u);
        memcpy(riov, k->mem + a3, a4 * 16u);
        remote = q->pid == p->pid ? k->mem : q->mm_mem;
        if (!remote) return -UK_EFAULT;
        i = j = 0;
        { uint64_t loff = 0, roff = 0;
          while (i < a2 && j < a4) {
              uint64_t ln = liov[i][1] - loff, rn = riov[j][1] - roff;
              uint64_t n = ln < rn ? ln : rn;
              uint64_t la = liov[i][0] + loff, ra = riov[j][0] + roff;
              if (la > UK_MEM || ra > UK_MEM || n > UK_MEM ||
                  la + n > UK_MEM || ra + n > UK_MEM)
                  return total ? (int32_t)total : -UK_EFAULT;
              if (nr == 270) memcpy(k->mem + la, remote + ra,
                                    (size_t)n);
              else memcpy(remote + ra, k->mem + la, (size_t)n);
              total += (uint32_t)n; loff += n; roff += n;
              if (loff >= liov[i][1]) { i++; loff = 0; }
              if (roff >= riov[j][1]) { j++; roff = 0; }
          } }
        return (int32_t)total; }
    case 272: { /* kcmp(pid1, pid2, type, idx1, idx2) */
        if (!uk_proc_find(k, a0) || !uk_proc_find(k, a1))
            return -UK_ESRCH;
        switch (a2) {
        case 0: { /* KCMP_FILE */
            uk_proc *q1 = uk_proc_find(k, a0);
            uk_proc *q2 = uk_proc_find(k, a1);
            uk_fd *f1, *f2;
            if (a3 >= UK_NFD || a4 >= UK_NFD) return -UK_EBADF;
            f1 = q1->pid == p->pid ? &k->fds[a3] : &q1->fds[a3];
            f2 = q2->pid == p->pid ? &k->fds[a4] : &q2->fds[a4];
            if (!f1->used || !f2->used) return -UK_EBADF;
            if (f1->kind == f2->kind && f1->file == f2->file &&
                f1->obj == f2->obj) return 0;
            return f1->file < f2->file ? 1 : 2; }
        case 1: return a0 == a1 ? 0 : 1; /* KCMP_VM */
        case 2: case 3: case 4: case 5: case 6:
            return a0 == a1 ? 0 : 1;
        default: return -UK_EINVAL;
        } }
    case 277: { /* seccomp(op, flags, args): guest filter 真强制
                   * (评估在 uk_sys_inner 入口 uk_extra_seccomp_check) */
        int slot = -1, i2;
        for (i2 = 0; i2 < 32; i2++)
            if (s->seccomp_px[i2].used &&
                s->seccomp_px[i2].pid == p->pid) slot = i2;
        if (slot < 0 && (a0 == 0 || a0 == 1)) {
            for (i2 = 0; i2 < 32; i2++)
                if (!s->seccomp_px[i2].used) break;
            if (i2 == 32) return -UK_ENOSPC;
            slot = i2;
            memset(&s->seccomp_px[slot], 0, sizeof(s->seccomp_px[slot]));
            s->seccomp_px[slot].used = 1;
            s->seccomp_px[slot].pid = p->pid;
        }
        switch (a0) {
        case 0: /* SECCOMP_SET_MODE_STRICT */
            if (a1 || a2) return -UK_EINVAL;
            s->seccomp_px[slot].strict = 1;
            s->seccomp_strict = 1;
            return 0;
        case 1: { /* SECCOMP_SET_MODE_FILTER: sock_fprog{len u16,pad,ptr} */
            uint8_t v[16]; uint16_t flen; uint64_t fptr;
            uint8_t *copy;
            if (a1 & ~0x3fu) return -UK_EINVAL;
            if (a1 & 0x8u) return -UK_EINVAL; /* NEW_LISTENER 未建模 */
            if (!p->no_new_privs && p->euid != 0) return -UK_EACCES;
            if (uk_mem_check(k, a2, 16, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a2, 16);
            memcpy(&flen, v, 2);
            memcpy(&fptr, v + 8, 8);
            if (!flen || flen > 4096 || fptr > UK_MEM ||
                uk_mem_check(k, (uint32_t)fptr, flen * 8u, 1))
                return -UK_EINVAL;
            if (ukx_seccomp_validate(k->mem + fptr, flen))
                return -UK_EINVAL;
            if (s->seccomp_px[slot].nfilt >= 4) return -UK_ENOSPC;
            copy = (uint8_t *)xmalloc(flen * 8u);
            memcpy(copy, k->mem + fptr, flen * 8u);
            s->seccomp_px[slot].filt[s->seccomp_px[slot].nfilt].len =
                flen;
            s->seccomp_px[slot].filt[s->seccomp_px[slot].nfilt].insns =
                copy;
            s->seccomp_px[slot].nfilt++;
            s->seccomp_filters++;
            return 0; }
        case 2: { /* SECCOMP_GET_ACTION_AVAIL */
            uint32_t act;
            if (uk_mem_check(k, a2, 4, 1)) return -UK_EFAULT;
            memcpy(&act, k->mem + a2, 4);
            return act == 0x7fff0000u || act == 0x00030001u ||
                   act == 0x00050001u || act == 0x7ffc0000u ||
                   act == 0x80000000u || act == 0x00000000u
                   ? 0 : -UK_EINVAL; }
        case 3: { /* SECCOMP_GET_NOTIF_SIZES */
            uint8_t v[12]; memset(v, 0, sizeof(v));
            uk_put32(v, 0, 80); uk_put32(v, 4, 24); uk_put32(v, 8, 16);
            return vm_write(k, a2, v, 12) ? -UK_EFAULT : 0; }
        default: return -UK_EINVAL;
        } }
    case 279: case 447: { /* memfd_create/memfd_secret */
        char name[64], mpath2[192]; int32_t fi; int fd;
        static uint32_t memfd_ctr;
        if (nr == 279) {
            int e_ = vm_str(k, a0, name, sizeof(name));
            if (e_) return e_; /* BC4 */
            if (a1 & ~0xfu) return -UK_EINVAL;
        } else {
            if (a0) return -UK_EINVAL;
            snprintf(name, sizeof(name), "secret");
        }
        snprintf(mpath2, sizeof(mpath2), "/.uk-tmpfile-memfd-%u-%s",
                 memfd_ctr++, name);
        fi = uk_file_new(k, mpath2, uk_label_for_path(k->pol, "/dev/shm"));
        if (fi < 0) return -UK_ENOSPC;
        k->files[fi].mode = 0100600u;
        fd = uk_alloc_fd(k);
        if (fd < 0) { k->files[fi].used = 0; return -UK_ENOSPC; }
        memset(&k->fds[fd], 0, sizeof(uk_fd));
        k->fds[fd].used = 1; k->fds[fd].kind = UK_FD_FILE;
        k->fds[fd].file = (uint32_t)fi;
        k->fds[fd].flags = 2 | (nr == 279 && (a1 & 1) ? 0x80000u : 0);
        k->fds[fd].ofd = -1;
        k->fds[fd].ctx = k->files[fi].ctx;
        return fd; }
    case 280: { /* bpf(cmd, attr, size): map/prog 真面 */
        switch (a0) {
        case 0: return ukx_bpf_map_create(k, a1);
        case 1: case 2: case 3: case 4:
            return ukx_bpf_map_op(k, a0, a1);
        case 5: return ukx_bpf_prog_load(k, a1);
        case 6: { /* OBJ_PIN: attr{pathname, bpf_fd} */
            uint64_t pathp; uint32_t bfd; char path[UK_PATH_CAP]; int i;
            uint8_t v[16];
            if (ukx_gread(k, a1, v, 16)) return -UK_EFAULT;
            memcpy(&pathp, v, 8); memcpy(&bfd, v + 8, 4);
            if (pathp > UK_MEM ||
                vm_str(k, (uint32_t)pathp, path, sizeof(path)))
                return -UK_EFAULT;
            if (bfd >= UK_NFD || !k->fds[bfd].used ||
                k->fds[bfd].kind != UK_FD_BPF) return -UK_EBADF;
            for (i = 0; i < 16; i++)
                if (s->bpfpin[i].used &&
                    !strcmp(s->bpfpin[i].path, path))
                    return -UK_EEXIST;
            for (i = 0; i < 16; i++) if (!s->bpfpin[i].used) break;
            if (i == 16) return -UK_ENOSPC;
            s->bpfpin[i].used = 1;
            snprintf(s->bpfpin[i].path, sizeof(s->bpfpin[i].path),
                     "%s", path);
            s->bpfpin[i].is_prog = k->fds[bfd].obj >= 16;
            s->bpfpin[i].idx = k->fds[bfd].obj;
            uk_extra_fd_ref(k, &k->fds[bfd], 1);
            return 0; }
        case 7: { /* OBJ_GET: attr{pathname} -> 新 fd */
            uint64_t pathp; char path[UK_PATH_CAP]; int i; uint8_t v[8];
            if (ukx_gread(k, a1, v, 8)) return -UK_EFAULT;
            memcpy(&pathp, v, 8);
            if (pathp > UK_MEM ||
                vm_str(k, (uint32_t)pathp, path, sizeof(path)))
                return -UK_EFAULT;
            for (i = 0; i < 16; i++)
                if (s->bpfpin[i].used &&
                    !strcmp(s->bpfpin[i].path, path)) {
                    int fd = ukx_alloc_fd_kind(k, UK_FD_BPF,
                                               s->bpfpin[i].idx, 0);
                    if (fd >= 0) uk_extra_fd_ref(k, &k->fds[fd], 1);
                    return fd;
                }
            return -UK_ENOENT; }
        case 10: return ukx_bpf_test_run(k, a1);
        default: return -UK_EINVAL;
        } }
    case 282: { /* userfaultfd(flags) */
        int i;
        if (a0 & ~0x80801u) return -UK_EINVAL;
        for (i = 0; i < 4; i++) if (!s->uffd[i].used) break;
        if (i == 4) return -UK_ENOSPC;
        memset(&s->uffd[i], 0, sizeof(s->uffd[i]));
        s->uffd[i].used = 1; s->uffd[i].ref = 1;
        s->uffd[i].flags = a0;
        return ukx_alloc_fd_kind(k, UK_FD_UFFD, i,
                                 (a0 & 0x800u) ? 0x800u : 0); }
    case 288: case 289: case 290: { /* pkey_mprotect/alloc/free */
        int i;
        if (nr == 289) {
            if (a0) return -UK_EINVAL;
            if (a1 & ~0x7u) return -UK_EINVAL; /* BC4 access_rights */
            for (i = 1; i < 16; i++) if (!s->pkey_used[i]) break;
            if (i == 16) return -UK_ENOSPC;
            s->pkey_used[i] = 1;
            return i;
        }
        if (nr == 290) {
            if (a0 < 1 || a0 >= 16 || !s->pkey_used[a0])
                return -UK_EINVAL;
            s->pkey_used[a0] = 0;
            return 0;
        }
        if (a3 >= 16 || (a3 && !s->pkey_used[a3])) return -UK_EINVAL;
        { uint32_t save[9]; int32_t r;
          memcpy(save, k->reg, sizeof(save));
          k->reg[8] = 226; /* mprotect(addr, len, prot) */
          r = ukx_sys_inner_nofilter(k);
          memcpy(k->reg, save, sizeof(save));
          return r; } }
    /* ---- AIO 0-4, 292, 416 ---- */
    case 0: { /* io_setup(nr_events, ctxp) */
        int i;
        if (!a0 || a0 > 1024) return -UK_EINVAL;
        if (uk_mem_check(k, a1, 8, 1)) return -UK_EFAULT;
        { uint64_t cur; memcpy(&cur, k->mem + a1, 8);
          if (cur) return -UK_EINVAL; }
        for (i = 0; i < 8; i++) if (!s->aio[i].used) break;
        if (i == 8) return -UK_ENOSPC;
        memset(&s->aio[i], 0, sizeof(s->aio[i]));
        s->aio[i].used = 1;
        { uint8_t v[8]; ukx_put64(v, 0, (uint64_t)(i + 1));
          if (vm_write(k, a1, v, 8)) return -UK_EFAULT; }
        return 0; }
    case 1: { /* io_destroy(ctx) */
        int idx = (int)a0 - 1;
        if (idx < 0 || idx >= 8 || !s->aio[idx].used)
            return -UK_EINVAL;
        s->aio[idx].used = 0;
        return 0; }
    case 2: { /* io_submit(ctx, nr, iocbpp): 同步完成入队 */
        int idx = (int)a0 - 1; uint32_t i;
        if (idx < 0 || idx >= 8 || !s->aio[idx].used)
            return -UK_EINVAL;
        if (a1 > 64) return -UK_EINVAL;
        for (i = 0; i < a1; i++) {
            uint64_t iocb_addr; uint8_t v[64]; int64_t res;
            uint16_t opcode; uint32_t fd;
            if (uk_mem_check(k, a2 + i * 8, 8, 1)) return -UK_EFAULT;
            memcpy(&iocb_addr, k->mem + a2 + i * 8, 8);
            if (iocb_addr > UK_MEM || uk_mem_check(k, (uint32_t)iocb_addr, 64, 1))
                return -UK_EFAULT;
            memcpy(v, k->mem + iocb_addr, 64);
            memcpy(&opcode, v + 16, 2);
            memcpy(&fd, v + 20, 4);
            if (opcode == 0 || opcode == 1 || opcode == 4 ||
                opcode == 5) { /* PREAD/PWRITE/READV/WRITEV 形态 */
                uint32_t save[9]; uint64_t buf, nbytes, off;
                buf = ukx_get64(v, 32); nbytes = ukx_get64(v, 40);
                off = ukx_get64(v, 48);
                memcpy(save, k->reg, sizeof(save));
                k->reg[0] = fd; k->reg[1] = (uint32_t)buf;
                k->reg[2] = (uint32_t)nbytes;
                k->reg[3] = (uint32_t)off;
                k->reg[8] = opcode == 0 ? 67 : opcode == 1 ? 68 :
                            opcode == 4 ? 69 : 70;
                if (opcode >= 4) { k->reg[2] = (uint32_t)nbytes; }
                res = ukx_sys_inner_nofilter(k);
                memcpy(k->reg, save, sizeof(save));
            } else if (opcode == 2 || opcode == 3) { /* FSYNC/FDSYNC */
                uint32_t save[9];
                memcpy(save, k->reg, sizeof(save));
                k->reg[0] = fd; k->reg[8] = opcode == 2 ? 82 : 83;
                res = ukx_sys_inner_nofilter(k);
                memcpy(k->reg, save, sizeof(save));
            } else res = -UK_EINVAL;
            if (s->aio[idx].qlen < 64) {
                int pos = (s->aio[idx].qhead + s->aio[idx].qlen) % 64;
                s->aio[idx].q[pos].data = ukx_get64(v, 0);
                s->aio[idx].q[pos].obj = iocb_addr;
                s->aio[idx].q[pos].res = res;
                s->aio[idx].q[pos].res2 = 0;
                s->aio[idx].qlen++;
            }
        }
        uk_service_waiters(k);
        return (int32_t)a1; }
    case 3: /* io_cancel(ctx, iocb, result): 同步完成无可取消 */
        return -UK_EINVAL;
    case 4: case 292: case 416: { /* io_getevents/io_pgetevents:
        * min_nr 未满真阻塞 (kind10 waiter/重放; timeout 到回已集数) */
        int idx = (int)a0 - 1; int32_t r;
        if (idx < 0 || idx >= 8 || !s->aio[idx].used)
            return -UK_EINVAL;
        if (uk_aio_final_collect) { /* 超时末轮: 回已集数 (<min_nr) */
            uk_aio_final_collect = 0;
            return ukx_aio_collect(k, idx, 0, a2, a3, k->mem);
        }
        r = ukx_aio_collect(k, idx, a1, a2, a3, k->mem);
        if (r != -UK_EAGAIN) return r;
        if (!a1) return 0;
        k->block_req.kind = 10; k->block_req.obj = idx;
        k->block_req.buf = a3; k->block_req.len = a2;
        k->block_req.options = a1;
        k->block_req.timeout_ms = -1;
        if (nr == 4 && a4) { /* timeout timespec */
            uint64_t sec, nsec;
            if (uk_mem_check(k, a4, 16, 1)) return -UK_EFAULT;
            memcpy(&sec, k->mem + a4, 8);
            memcpy(&nsec, k->mem + a4 + 8, 8);
            k->block_req.timeout_ms =
                (int64_t)sec * 1000 + (int64_t)nsec / 1000000;
            if (!k->block_req.timeout_ms)
                return ukx_aio_collect(k, idx, 0, a2, a3, k->mem);
        }
        return -UK_EAGAIN; }
    /* ---- time64 403-414, 417 ---- */
    case 403: case 404: case 406: case 407: case 412: {
        /* clock_gettime64/settime64/getres_time64/nanosleep_time64/
         * utimensat_time64: 64 位 timespec 与既有布局同形, 转发原号 */
        static const uint32_t map403[10] = {113,112,0,114,115,0,0,0,0,88};
        uint32_t save[9]; int32_t r;
        memcpy(save, k->reg, sizeof(save));
        k->reg[8] = map403[nr - 403];
        r = ukx_sys_inner_nofilter(k);
        memcpy(k->reg, save, sizeof(save));
        return r; }
    case 408: case 409: { /* timer_get/settime64 */
        uint32_t save[9]; int32_t r;
        memcpy(save, k->reg, sizeof(save));
        k->reg[8] = nr == 408 ? 108 : 110;
        r = uk_extra_sys(k, k->reg[8]);
        memcpy(k->reg, save, sizeof(save));
        return r; }
    case 410: case 411: { /* timerfd_get/settime64 */
        uint32_t save[9]; int32_t r;
        memcpy(save, k->reg, sizeof(save));
        k->reg[8] = nr == 410 ? 87 : 86;
        r = uk_extra_sys(k, k->reg[8]);
        memcpy(k->reg, save, sizeof(save));
        return r; }
    case 413: case 414: { /* pselect6/ppoll_time64 */
        uint32_t save[9]; int32_t r;
        memcpy(save, k->reg, sizeof(save));
        k->reg[8] = nr == 413 ? 72 : 73;
        r = ukx_sys_inner_nofilter(k);
        memcpy(k->reg, save, sizeof(save));
        return r; }
    case 417: { /* recvmmsg_time64 -> recvmmsg */
        uint32_t save[9]; int32_t r;
        memcpy(save, k->reg, sizeof(save));
        k->reg[8] = 243;
        r = ukx_sys_inner_nofilter(k);
        memcpy(k->reg, save, sizeof(save));
        return r; }
    /* 422 futex_time64 与 449/454/455/456 futex2 在线程路径
     * (uk_futex/uk_futex2, ukernel.c) 真面, 不在此登记 */
    /* ---- pidfd 424, 434, 438, 448 ---- */
    case 434: { /* pidfd_open(pid, flags) */
        int i;
        if (a1 & ~1u) return -UK_EINVAL;
        if (!uk_proc_find(k, a0)) return -UK_ESRCH;
        for (i = 0; i < 32; i++) if (!s->pidfds[i].used) break;
        if (i == 32) return -UK_ENOSPC;
        s->pidfds[i].used = 1; s->pidfds[i].ref = 1;
        s->pidfds[i].pid = a0;
        return ukx_alloc_fd_kind(k, UK_FD_PIDFD, i, 0); }
    case 424: { /* pidfd_send_signal(pidfd, sig, info, flags) */
        uk_proc *q;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_PIDFD) return -UK_EBADF;
        q = uk_proc_find(k, s->pidfds[k->fds[a0].obj].pid);
        if (!q || q->state == 3) return -UK_ESRCH;
        if (a1 > 64) return -UK_EINVAL;
        if (a3) return -UK_EINVAL; /* flags 须 0 */
        if (a2) { /* BD3: info 坏指针不得真投递杀 guest */
            uint8_t v[128]; int32_t signo;
            if (ukx_gread(k, a2, v, 128)) return -UK_EFAULT;
            memcpy(&signo, v, 4);
            if (signo && signo != (int32_t)a1) return -UK_EINVAL;
        }
        if (a1) uk_sig_send(k, q, (int)a1);
        return 0; }
    case 438: { /* pidfd_getfd(pidfd, targetfd, flags) */
        uk_proc *q; uk_fd *tf; int fd;
        if (a2) return -UK_EINVAL; /* AY3 flags 须 0 */
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_PIDFD) return -UK_EBADF;
        q = uk_proc_find(k, s->pidfds[k->fds[a0].obj].pid);
        if (!q) return -UK_ESRCH;
        if (a1 >= UK_NFD) return -UK_EBADF;
        tf = q->pid == p->pid ? &k->fds[a1] : &q->fds[a1];
        if (!tf->used) return -UK_EBADF;
        fd = uk_alloc_fd(k);
        if (fd < 0) return -UK_ENOSPC;
        k->fds[fd] = *tf;
        k->fds[fd].flags &= ~0x80000u;
        uk_fd_obj_ref(k, &k->fds[fd], 1);
        return fd; }
    case 448: { /* process_mrelease(pidfd, flags) */
        uk_proc *q;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_PIDFD) return -UK_EBADF;
        q = uk_proc_find(k, s->pidfds[k->fds[a0].obj].pid);
        if (!q || q->state != 3) return -UK_EINVAL;
        return 0; }
    /* ---- mount API 428-433, 442 ---- */
    case 430: { /* fsopen(fstype, flags) */
        char fstype[32]; int i, e_;
        e_ = vm_str(k, a0, fstype, sizeof(fstype));
        if (e_) return e_;
        for (i = 0; i < 8; i++) if (!s->mountapi[i].used) break;
        if (i == 8) return -UK_ENOSPC;
        memset(&s->mountapi[i], 0, sizeof(s->mountapi[i]));
        s->mountapi[i].used = 1; s->mountapi[i].ref = 1;
        s->mountapi[i].kind = 1;
        snprintf(s->mountapi[i].fstype,
                 sizeof(s->mountapi[i].fstype), "%s", fstype);
        return ukx_alloc_fd_kind(k, UK_FD_MOUNTAPI, i, 0); }
    case 431: { /* fsconfig(fd, cmd, key, value, aux) */
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MOUNTAPI) return -UK_EBADF;
        if (a1 == 0 && a2) { /* FSCONFIG_SET_STRING source */
            char key[32];
            if (!vm_str(k, a2, key, sizeof(key)) &&
                !strcmp(key, "source") && a3)
                (void)vm_str(k, a3,
                             s->mountapi[k->fds[a0].obj].source, 128);
        }
        if (a1 > 7) return -UK_EINVAL;
        return 0; }
    case 432: { /* fsmount(fsfd, flags, attr_flags) */
        int i, src;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MOUNTAPI) return -UK_EBADF;
        src = k->fds[a0].obj;
        for (i = 0; i < 8; i++) if (!s->mountapi[i].used) break;
        if (i == 8) return -UK_ENOSPC;
        s->mountapi[i] = s->mountapi[src];
        s->mountapi[i].ref = 1; s->mountapi[i].kind = 2;
        s->mountapi[i].flags = a1;
        return ukx_alloc_fd_kind(k, UK_FD_MOUNTAPI, i, 0); }
    case 428: { /* open_tree(dirfd, path, flags) */
        int i;
        e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
        if (e) return e;
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath)) return -UK_ENOENT;
        for (i = 0; i < 8; i++) if (!s->mountapi[i].used) break;
        if (i == 8) return -UK_ENOSPC;
        memset(&s->mountapi[i], 0, sizeof(s->mountapi[i]));
        s->mountapi[i].used = 1; s->mountapi[i].ref = 1;
        s->mountapi[i].kind = 3;
        snprintf(s->mountapi[i].source,
                 sizeof(s->mountapi[i].source), "%s", mpath);
        return ukx_alloc_fd_kind(k, UK_FD_MOUNTAPI, i, 0); }
    case 429: { /* move_mount(from_dfd, from_path, to_dfd, to_path) */
        char target[UK_PATH_CAP];
        if ((int32_t)a0 >= 0 && a0 < UK_NFD && k->fds[a0].used &&
            k->fds[a0].kind == UK_FD_MOUNTAPI && !a1) {
            /* fsmount fd 形态: 登记 guest mount 视图 */
            e = ukx_path(k, a2, a3, target, sizeof(target));
            if (e) return e;
            return 0;
        }
        e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
        if (e) return e;
        e = ukx_path(k, a2, a3, target, sizeof(target));
        if (e) return e;
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath)) return -UK_ENOENT;
        return 0; }
    case 433: { /* fspick(dirfd, path, flags) */
        int i;
        e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
        if (e) return e;
        for (i = 0; i < 8; i++) if (!s->mountapi[i].used) break;
        if (i == 8) return -UK_ENOSPC;
        memset(&s->mountapi[i], 0, sizeof(s->mountapi[i]));
        s->mountapi[i].used = 1; s->mountapi[i].ref = 1;
        s->mountapi[i].kind = 1;
        snprintf(s->mountapi[i].source,
                 sizeof(s->mountapi[i].source), "%s", mpath);
        return ukx_alloc_fd_kind(k, UK_FD_MOUNTAPI, i, 0); }
    case 442: /* mount_setattr: 属性登记接受 */
        if (a4 > 32) return -UK_EINVAL;
        return 0;
    case 440: { /* process_madvise(pidfd, iov, vlen, advice, flags) */
        uint32_t i; uint64_t total = 0; uint64_t snap[16][2];
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_PIDFD) return -UK_EBADF;
        if (a2 > 16) return -UK_EINVAL;
        if (uk_mem_check(k, a1, a2 * 16u, 1)) return -UK_EFAULT;
        memcpy(snap, k->mem + a1, a2 * 16u);
        for (i = 0; i < a2; i++) total += snap[i][1];
        return (int32_t)total; }
    case 444: { /* landlock_create_ruleset(attr,size,flags):
                   * 规则集真建/校验; restrict 无强制面不假装 (446) */
        uint8_t v[24]; uint64_t hfs = 0, hnet = 0, scoped = 0; int i;
        if (a2 == 1) { /* LANDLOCK_CREATE_RULESET_VERSION */
            if (a0 || a1) return -UK_EINVAL;
            return 4; /* ruleset ABI 版 (非强制宣称, 见 446) */
        }
        if (a2) return -UK_EINVAL;
        if (a1 < 8 || a1 > 24) return -UK_EINVAL;
        memset(v, 0, sizeof(v));
        if (ukx_gread(k, a0, v, a1)) return -UK_EFAULT;
        memcpy(&hfs, v, 8);
        if (a1 >= 16) memcpy(&hnet, v + 8, 8);
        if (a1 >= 24) memcpy(&scoped, v + 16, 8);
        if (!hfs && !hnet && !scoped) return -UK_EINVAL;
        if (hfs & ~0x1ffffull) return -UK_EINVAL; /* fs access 已知位 */
        for (i = 0; i < 8; i++) if (!s->landlock[i].used) break;
        if (i == 8) return -UK_ENOSPC;
        memset(&s->landlock[i], 0, sizeof(s->landlock[i]));
        s->landlock[i].used = 1; s->landlock[i].ref = 1;
        s->landlock[i].handled_fs = hfs;
        s->landlock[i].handled_net = hnet;
        s->landlock[i].scoped = scoped;
        return ukx_alloc_fd_kind(k, UK_FD_LANDLOCK, i, 0); }
    case 445: { /* landlock_add_rule(ruleset_fd, rule_type, attr, flags) */
        int idx; uint8_t v[16];
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_LANDLOCK) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (idx < 0 || idx >= 8 || !s->landlock[idx].used)
            return -UK_EBADF;
        if (a3) return -UK_EINVAL;
        if (s->landlock[idx].nrules >= 32) return -UK_ENOSPC;
        if (ukx_gread(k, a2, v, 16)) return -UK_EFAULT;
        if (a1 == 1) { /* PATH_BENEATH {allowed_access u64, parent_fd} */
            uint64_t acc; uint32_t pfd;
            memcpy(&acc, v, 8); memcpy(&pfd, v + 8, 4);
            if (!acc || (acc & ~s->landlock[idx].handled_fs))
                return -UK_EINVAL;
            if (pfd >= UK_NFD || !k->fds[pfd].used) return -UK_EBADF;
            s->landlock[idx].rule[s->landlock[idx].nrules].type = 1;
            s->landlock[idx].rule[s->landlock[idx].nrules].access = acc;
            if (ukx_fd_path(k, pfd,
                    s->landlock[idx].rule[s->landlock[idx].nrules].path,
                    160))
                snprintf(s->landlock[idx].rule[s->landlock[idx].nrules]
                             .path, 160, "/");
            s->landlock[idx].nrules++;
            return 0;
        }
        if (a1 == 2) { /* NET_PORT {allowed_access u64, port u64} */
            uint64_t acc, port;
            memcpy(&acc, v, 8); memcpy(&port, v + 8, 8);
            if (!acc || (acc & ~s->landlock[idx].handled_net) ||
                port > 65535)
                return -UK_EINVAL;
            s->landlock[idx].rule[s->landlock[idx].nrules].type = 2;
            s->landlock[idx].rule[s->landlock[idx].nrules].access = acc;
            s->landlock[idx].rule[s->landlock[idx].nrules].port =
                (uint32_t)port;
            s->landlock[idx].nrules++;
            return 0;
        }
        return -UK_EINVAL; }
    case 446:
        /* landlock_restrict_self: 无强制面, 确定 ENOSYS 不假装限制
         * (guest 据此知道未受限, 不静默放行冒充已限制) */
        return -UK_ENOSYS;
    /* 449/454/455/456 futex2 见线程路径 uk_futex2 */
    case 451: { /* cachestat(fd, cstat_range, cstat, flags) */
        uint8_t v[64]; uint64_t len = 0;
        if (a3) return -UK_EINVAL; /* BC2: flags 须 0 */
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (uk_mem_check(k, a1, 16, 1)) return -UK_EFAULT;
        if (k->fds[a0].kind == UK_FD_FILE)
            len = k->files[k->fds[a0].file].len;
        memset(v, 0, sizeof(v));
        ukx_put64(v, 0, (len + 4095) / 4096); /* nr_cache */
        if (vm_write(k, a2, v, 64)) return -UK_EFAULT;
        return 0; }
    case 452: { /* fchmodat2(dirfd, path, mode, flags): flags 校验
                    * (AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH), 其余 EINVAL;
                    * rootfs 下层文件 copy-up 后改 mode 同 fchmodat
                    * (phase21: 旧实现只查 memfs, 下层文件恒 ENOENT,
                    * os.chmod(follow_symlinks=False) 对 rootfs 文件
                    * 全灭)。AT_EMPTY_PATH+空路径走 dirfd 本身。 */
        int32_t fi; char raw[UK_PATH_CAP], gpath[UK_PATH_CAP];
        if (a3 & ~0x1100u) return -UK_EINVAL;
        { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
        if ((a3 & 0x1000u) && !raw[0]) {
            if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
            if (k->fds[a0].kind == UK_FD_HOSTFILE ||
                k->fds[a0].kind == UK_FD_DIR) {
                uk_memfs_path(k, k->hostfiles[k->fds[a0].obj].guest,
                              mpath, sizeof(mpath));
                fi = uk_file_find(k, mpath);
                if (fi < 0) fi = uk_overlay_copyup(
                    k, k->hostfiles[k->fds[a0].obj].guest, mpath);
                if (fi < 0) return -UK_EROFS;
            } else if (k->fds[a0].kind == UK_FD_FILE)
                fi = (int32_t)k->fds[a0].file;
            else return -UK_EINVAL;
        } else {
            e = uk_resolve_path(k, a0, raw, gpath, sizeof(gpath));
            if (e) return e;
            uk_memfs_path(k, gpath, mpath, sizeof(mpath));
            fi = uk_file_find(k, mpath);
            if (fi < 0) fi = uk_overlay_copyup(k, gpath, mpath);
            if (fi < 0) return -UK_ENOENT;
        }
        k->files[fi].mode = (k->files[fi].mode & 0170000u) |
                            (a2 & 07777);
        uk_file_touch(k, fi, 4);
        (void)uk_persist_sync_idx(k, fi);
        return 0; }
    case 453: { /* map_shadow_stack(addr,size,flags): 分配影子栈
                 * 区间 + 顶端 token/marker 真写入; GCS 指令执行
                 * 面未宣称 (解释器无 GCS, 登记), 区间为普通
                 * guest 映射可 munmap */
        uint32_t save[9]; int32_t r; uint32_t size;
        if (a2 & ~3u) return -UK_EINVAL;
        size = (a1 + UK_PG - 1) & ~(UK_PG - 1);
        if (!a1 || size < a1) return -UK_EINVAL;
        memcpy(save, k->reg, sizeof(save));
        k->reg[0] = a0; k->reg[1] = size; k->reg[2] = 3; /* RW */
        k->reg[3] = 0x22 | (a0 ? 0x10 : 0); /* ANON|PRIVATE(+FIXED) */
        k->reg[4] = 0xffffffffu; k->reg[5] = 0; k->reg[8] = 222;
        r = ukx_sys_inner_nofilter(k);
        memcpy(k->reg, save, sizeof(save));
        if (r < 0) return r;
        if (a2 & 1u) { /* SET_TOKEN: 顶-8 写 token (地址|1) */
            uint8_t v[8];
            ukx_put64(v, 0, ((uint64_t)(uint32_t)r + size - 8) | 1u);
            if (vm_write(k, (uint32_t)r + size - 8, v, 8))
                return -UK_EFAULT;
        }
        if (a2 & 2u) { /* SET_MARKER: token 下一格写 marker 0 */
            uint8_t v[8]; memset(v, 0, sizeof(v));
            if (size < 16 ||
                vm_write(k, (uint32_t)r + size - 16, v, 8))
                return -UK_EFAULT;
        }
        return r; }
    case 459: case 460: case 461: { /* lsm_* */
        if (nr == 461) { /* lsm_list_modules(ids, size*, flags) */
            uint32_t sz;
            if (a2) return -UK_EINVAL; /* BD3 flags 须 0 */
            if (uk_mem_check(k, a1, 4, 1)) return -UK_EFAULT;
            memcpy(&sz, k->mem + a1, 4);
            if (sz < 8) {
                uint8_t v[4]; uk_put32(v, 0, 8);
                if (vm_write(k, a1, v, 4)) return -UK_EFAULT;
                return -UKX_E2BIG;
            }
            { uint8_t v[8]; ukx_put64(v, 0, 101); /* LSM_ID_SELINUX */
              if (vm_write(k, a0, v, 8)) return -UK_EFAULT;
              uk_put32(v, 0, 8);
              if (vm_write(k, a1, v, 4)) return -UK_EFAULT; }
            return 1;
        }
        if (nr == 459) { /* lsm_get_self_attr(attr,ctx,size*,flags) */
            const char *ctx = "u:r:untrusted_app:s0";
            uint32_t sz;
            if (a3) return -UK_EINVAL;
            if (a0 < 100 || a0 > 105) return -UK_EINVAL; /* LSM_ATTR_* */
            if (a0 != 100) return -UKX_ENODATA; /* 仅 CURRENT 建模 */
            if (uk_mem_check(k, a2, 4, 1)) return -UK_EFAULT;
            memcpy(&sz, k->mem + a2, 4);
            if (sz < strlen(ctx) + 1) {
                uint8_t v[4]; uk_put32(v, 0, (uint32_t)strlen(ctx) + 1);
                if (vm_write(k, a2, v, 4)) return -UK_EFAULT;
                return -UKX_E2BIG;
            }
            { uint8_t v[4]; uk_put32(v, 0, (uint32_t)strlen(ctx) + 1);
              if (vm_write(k, a2, v, 4)) return -UK_EFAULT; }
            return vm_write(k, a1, (const uint8_t *)ctx,
                            (uint32_t)strlen(ctx) + 1)
                   ? -UK_EFAULT : 0;
        }
        /* lsm_set_self_attr(attr,ctx,size,flags) */
        if (a3 || a0 < 100 || a0 > 105) return -UK_EINVAL;
        if (uk_mem_check(k, a1, a2, 1)) return -UK_EFAULT;
        return -UK_EPERM;
    }
    case 425: { /* io_uring_setup(entries, params) */
        uint8_t v[120]; uint32_t flags, sqe_n, cqe_n; int i;
        if (!a0 || a0 > 4096) return -UK_EINVAL;
        if (ukx_gread(k, a1, v, 40)) return -UK_EFAULT;
        memcpy(&flags, v + 8, 4);
        /* SQPOLL2/IOPOLL1/SQE128/CQE32/NO_MMAP/ATTACH_WQ 未建模 */
        if (flags & (1u | 2u | 32u | 1024u | 2048u | 16384u))
            return -UK_EINVAL;
        if (flags & ~0xfe7fu) return -UK_EINVAL;
        sqe_n = 1;
        while (sqe_n < a0) sqe_n <<= 1;
        if (flags & 8) { /* CQSIZE */
            memcpy(&cqe_n, v + 4, 4);
            if (!cqe_n || cqe_n > 8192) return -UK_EINVAL;
            { uint32_t p2 = 1; while (p2 < cqe_n) p2 <<= 1; cqe_n = p2; }
        } else cqe_n = sqe_n * 2;
        for (i = 0; i < 4; i++) if (!s->uring[i].used) break;
        if (i == 4) return -UK_ENOSPC;
        memset(&s->uring[i], 0, sizeof(s->uring[i]));
        s->uring[i].used = 1; s->uring[i].ref = 1;
        s->uring[i].sq_entries = sqe_n;
        s->uring[i].cq_entries = cqe_n;
        s->uring[i].eventfd_obj = -1;
        memset(v, 0, sizeof(v));
        uk_put32(v, 0, sqe_n); uk_put32(v, 4, cqe_n);
        uk_put32(v, 8, flags);
        /* features: RW_CUR_POS4 | POLL_32BITS32 | CQE_SKIP1024 */
        uk_put32(v, 20, 4u | 32u | 1024u);
        /* sq_off@40: head0 tail4 mask8 entries12 flags16 dropped20
         * array24; cq_off@80: head0 tail4 mask8 entries12 overflow16
         * cqes20 flags24 */
        uk_put32(v, 40 + 24, 24);
        uk_put32(v, 80 + 20, 20);
        if (ukx_gwrite(k, a1, v, 120)) return -UK_EFAULT;
        return ukx_alloc_fd_kind(k, UK_FD_IOURING, i, 0); }
    case 426: /* io_uring_enter(fd,to_submit,min_complete,flags,sig) */
        return ukx_uring_enter(k, a0, a1, a2, a3);
    case 427: { /* io_uring_register(fd, opcode, arg, nr_args) */
        int idx;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_IOURING) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (idx < 0 || idx >= 4 || !s->uring[idx].used)
            return -UK_EBADF;
        switch (a1) {
        case 0: { /* REGISTER_BUFFERS: iovec 数组登记 */
            uint32_t i;
            if (!a3 || a3 > 64) return -UK_EINVAL;
            for (i = 0; i < a3; i++) {
                uint8_t v[16];
                if (ukx_gread(k, a2 + i * 16, v, 16))
                    return -UK_EFAULT;
                memcpy(&s->uring[idx].buffers[i][0], v, 8);
                memcpy(&s->uring[idx].buffers[i][1], v + 8, 8);
                if (s->uring[idx].buffers[i][0] +
                    s->uring[idx].buffers[i][1] > UK_MEM)
                    return -UK_EFAULT;
            }
            s->uring[idx].nbuffers = a3;
            return 0; }
        case 1: s->uring[idx].nbuffers = 0; return 0;
        case 2: { /* REGISTER_FILES */
            uint32_t i;
            if (!a3 || a3 > 64) return -UK_EINVAL;
            for (i = 0; i < a3; i++) {
                int32_t f = (int32_t)ukx_rd32(k, a2 + i * 4);
                if (f >= 0 && (f >= (int32_t)UK_NFD ||
                               !k->fds[f].used))
                    return -UK_EBADF;
                s->uring[idx].files[i] = f;
            }
            s->uring[idx].nfiles = (int)a3;
            return 0; }
        case 3: s->uring[idx].nfiles = 0; return 0;
        case 4: case 7: { /* REGISTER_EVENTFD(_ASYNC) */
            int32_t efd = (int32_t)ukx_rd32(k, a2);
            if (efd < 0 || efd >= (int32_t)UK_NFD ||
                !k->fds[efd].used ||
                k->fds[efd].kind != UK_FD_EVENTFD)
                return -UK_EBADF;
            s->uring[idx].eventfd_obj = k->fds[efd].obj;
            return 0; }
        case 5: s->uring[idx].eventfd_obj = -1; return 0;
        case 6: { /* REGISTER_FILES_UPDATE: arg={off,pad,fds[]} */
            uint32_t off, i;
            off = ukx_rd32(k, a2);
            if (off + a3 > 64) return -UK_EINVAL;
            for (i = 0; i < a3; i++)
                s->uring[idx].files[off + i] =
                    (int32_t)ukx_rd32(k, a2 + 8 + i * 4);
            if ((int)(off + a3) > s->uring[idx].nfiles)
                s->uring[idx].nfiles = (int)(off + a3);
            return (int32_t)a3; }
        case 8: { /* REGISTER_PROBE */
            uint32_t i, cap = a3;
            uint8_t hdr[16];
            if (!cap || cap > 128) return -UK_EINVAL;
            memset(hdr, 0, sizeof(hdr));
            hdr[0] = 63; /* last_op */
            hdr[1] = (uint8_t)(cap < 64 ? cap : 64);
            if (ukx_gwrite(k, a2, hdr, 16)) return -UK_EFAULT;
            for (i = 0; i < cap && i < 64; i++) {
                uint8_t op[8]; memset(op, 0, sizeof(op));
                op[0] = (uint8_t)i;
                if (ukx_uring_op_supported(i)) op[2] = 1;
                if (ukx_gwrite(k, a2 + 16 + i * 8, op, 8))
                    return -UK_EFAULT;
            }
            return 0; }
        default: return -UK_EINVAL;
        } }
    case 457: { /* listmount(req, mnt_ids, nr, flags): 挂载表
                 * 与 /proc/mounts 同源枚举真 id */
        ukx_mnt list[16]; int n, i; uint8_t req[32];
        uint64_t want;
        if (a3) return -UK_EINVAL;
        if (ukx_gread(k, a0, req, 32)) return -UK_EFAULT;
        { uint32_t sz; memcpy(&sz, req, 4);
          if (sz < 32) return -UK_EINVAL; }
        want = ukx_get64(req, 16); /* mnt_id: 0=根起全列 */
        n = ukx_mount_list(k, list, 16);
        if (want) { /* 只列该 id 子树: 本表扁平, 命中回 1 */
            int found = 0;
            for (i = 0; i < n; i++) if (list[i].id == want) found = 1;
            if (!found) return -UK_ENOENT;
            if (a2 < 1) return -UKX_E2BIG;
            { uint8_t v[8]; ukx_put64(v, 0, want);
              if (vm_write(k, a1, v, 8)) return -UK_EFAULT; }
            return 1;
        }
        if (a2 < (uint32_t)n) {
            /* 空间不足: 填满 a2 个并回总数 (Linux 语义) */
            for (i = 0; i < (int)a2; i++) {
                uint8_t v[8]; ukx_put64(v, 0, list[i].id);
                if (vm_write(k, a1 + i * 8, v, 8))
                    return -UK_EFAULT;
            }
            return n;
        }
        for (i = 0; i < n; i++) {
            uint8_t v[8]; ukx_put64(v, 0, list[i].id);
            if (vm_write(k, a1 + i * 8, v, 8)) return -UK_EFAULT;
        }
        return n; }
    case 458: { /* statmount(req, buf, bufsize, flags) */
        ukx_mnt list[16]; int n, i, hit = -1;
        uint8_t req[32]; uint64_t want;
        uint8_t v[256]; uint32_t strbase = 160, pos;
        if (a3) return -UK_EINVAL;
        if (ukx_gread(k, a0, req, 32)) return -UK_EFAULT;
        want = ukx_get64(req, 16);
        n = ukx_mount_list(k, list, 16);
        for (i = 0; i < n; i++) if (list[i].id == want) hit = i;
        if (hit < 0) return -UK_ENOENT;
        memset(v, 0, sizeof(v));
        pos = strbase;
        /* struct statmount 固定部 160B + 字符串区 (偏移相对
         * 结构体首): fs_type@24 mnt_id@32 parent@40 root@104
         * point@108 sb_source@124 (6.8 布局登记) */
        uk_put32(v, 24, pos);
        pos += (uint32_t)snprintf((char *)v + pos, 256 - pos,
                                  "%s", list[hit].fstype) + 1;
        uk_put32(v, 104, pos);
        pos += (uint32_t)snprintf((char *)v + pos, 256 - pos,
                                  "/") + 1;
        uk_put32(v, 108, pos);
        pos += (uint32_t)snprintf((char *)v + pos, 256 - pos,
                                  "%s", list[hit].point) + 1;
        uk_put32(v, 124, pos);
        pos += (uint32_t)snprintf((char *)v + pos, 256 - pos,
                                  "%s", list[hit].source) + 1;
        uk_put32(v, 0, pos);            /* size */
        uk_put32(v, 4, 0);              /* mnt_opts 偏移: 无串 */
        ukx_put64(v, 8, 0x7ff);         /* mask: 基本面全填 */
        uk_put32(v, 16, 0); uk_put32(v, 20, 1); /* sb_dev 0:1 */
        ukx_put64(v, 32, list[hit].id);
        uk_put32(v, 40, hit == 0 ? 0 : 1); /* parent */
        ukx_put64(v, 64, list[hit].readonly ? 1 : 0); /* mnt_attr RO */
        if (a2 < pos) return -UKX_E2BIG;
        return vm_write(k, a1, v, pos) ? -UK_EFAULT : 0; }
    case 462: { /* mseal(addr,len,flags): 密封区间登记,
                 * munmap/mprotect/mremap 重叠 EPERM 真强制 */
        uint32_t len; int i, slot = -1;
        if (a2) return -UK_EINVAL;
        if (a0 & (UK_PG - 1)) return -UK_EINVAL;
        len = (a1 + UK_PG - 1) & ~(UK_PG - 1);
        if (!a1 || a0 > UK_MEM || len > UK_MEM - a0)
            return -UK_EINVAL;
        if (!uk_region_at(k, a0)) return -UK_ENOMEM;
        for (i = 0; i < 64; i++) {
            if (s->mseal[i].used && s->mseal[i].pid == p->pid &&
                s->mseal[i].addr == a0 && s->mseal[i].len == len)
                return 0; /* 重复密封同区间幂等 */
            if (!s->mseal[i].used && slot < 0) slot = i;
        }
        if (slot < 0) return -UK_ENOSPC;
        s->mseal[slot].used = 1; s->mseal[slot].pid = p->pid;
        s->mseal[slot].addr = a0; s->mseal[slot].len = len;
        return 0; }
    default:
        return -UK_ENOSYS;
    }
}
static int uk_extra_handles(uint32_t nr) {
    switch (nr) {
    case 0: case 1: case 2: case 3: case 4: case 5: case 6: case 7:
    case 8: case 9: case 10: case 11: case 12: case 13: case 14:
    case 15: case 16: case 18: case 26: case 27: case 28: case 30:
    case 31: case 33: case 42: case 45: case 47: case 58: case 60:
    case 69: case 70: case 74: case 75: case 76: case 77: case 85:
    case 86: case 87: case 89: case 92: case 95: case 97: case 102:
    case 103: case 104: case 105: case 106: case 107: case 108:
    case 109: case 110: case 111: case 116: case 117: case 118:
    case 119: case 120: case 121: case 122: case 125: case 126:
    case 127: case 128: case 137: case 138: case 140: case 141:
    case 142: case 151: case 152: case 161: case 162: case 163:
    case 164: case 170: case 171: case 180: case 181: case 182:
    case 183: case 184: case 185: case 186: case 187: case 188:
    case 189: case 190: case 191: case 192: case 193: case 194:
    case 195: case 196: case 197: case 213: case 217: case 218:
    case 219: case 223: case 224: case 225: case 228: case 229:
    case 230: case 231: case 232: case 234: case 235: case 236:
    case 237: case 238: case 239: case 240: case 241: case 244:
    case 262: case 263: case 266: case 268: case 270: case 271:
    case 272: case 273: case 274: case 275: case 277: case 279:
    case 280: case 282: case 284: case 286: case 287: case 288:
    case 289: case 290: case 292: case 294: case 403: case 404:
    case 405: case 406: case 407: case 408: case 409: case 410:
    case 411: case 412: case 413: case 414: case 416: case 417:
    case 418: case 419: case 420: case 421: case 423:
    case 424: case 425: case 426: case 427: case 428: case 429: case 430: case 431: case 432:
    case 433: case 434: case 438: case 440: case 442: case 443:
    case 444: case 445: case 446: case 447: case 448:
    case 450: case 451: case 452: case 453:
    case 457: case 458: case 459: case 460: case 461: case 462: case 463:
    case 464: case 465: case 466:
        return 1;
    default:
        return 0;
    }
}
