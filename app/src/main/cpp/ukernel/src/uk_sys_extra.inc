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

/* 目录子项快照 (inotify/fanotify 目录事件差分共用)。
 * distro phase55: 旧定长 48 内嵌截断改堆上懒分配上限 256。
 * distro phase82: 256 仍截断 (超 256 子项第 257 项起漏报),
 * 改动态扩容 256 起倍增无固定上限 (受 UK_NFILE 约束);
 * child_cap 随槽记录, 释放点 rm_watch/ONESHOT/实例关闭
 * (inotify) 与 REMOVE/FLUSH/实例关闭 (fanotify) 同步清零,
 * 槽位复用前指针必 NULL 且 cap 必 0。 */
#define UKX_CHILD_CAP 256
typedef struct { char name[64]; uint32_t len, mode, uid, gid;
                 int64_t mtime_ns;
                 uint64_t xfp; /* rootfs-boot phase25 xattr 指纹 */
                 uint32_t mod_gen, attr_gen; /* phase26 生成计数 */ }
    ukx_child;
static ukx_child *ukx_child_snap(ukx_child **slot, int *cap, int need) {
    if (*cap < need) {
        int nc = *cap ? *cap : UKX_CHILD_CAP;
        while (nc < need) nc *= 2;
        *slot = (ukx_child *)xrealloc(*slot,
                                      sizeof(ukx_child) * (size_t)nc);
        *cap = nc;
    }
    return *slot;
}
static void ukx_child_free(ukx_child **slot, int *cap) {
    free(*slot); *slot = NULL; *cap = 0;
}
typedef struct {
    char hostname[65], domainname[65]; int hostname_set, domainname_set;
    /* rlimit 已迁 uk_proc per-proc 单源 (distro phase33) */
    struct { int used; uint32_t pid; int nice, ioprio, personality;
             int sched_policy, sched_prio; uint32_t fsuid, fsgid;
             uint32_t unshare_flags;
             /* phase69 亲和性请求集截断形 (mask & online);
              * 0=未设置, getaffinity 回 online 全集。guest
              * 画像单 CPU online={0}; 直调有效集判定面见
              * uk_chip_profile_affinity_effective。 */
             uint64_t affinity_mask; } px[UK_NPROC];
    struct { int used; char path[UK_PATH_CAP], name[64]; uint8_t val[256];
             uint32_t vlen; } xattr[128];
    /* RSEQ-TIMEOUT-fix: itimer/POSIX timer 按 owner pid 分表。
     * 旧全局单表 + tick 只在 extra 分发入口以 cur_proc 为收信人:
     * timeout 父进程阻塞 sigsuspend/wait4、子进程 nanosleep 时
     * 无 extra syscall, SIGALRM 永不生成 (DU2 rc0 假成功, DU1
     * 挂死 timeout 杀不掉); 且谁做 extra syscall 谁收信号。
     * Linux 口径: itimer 每进程一份 (fork 不继承, exec 保留),
     * POSIX timer 每进程 (fork 不继承, exec 删除)。 */
    struct { uint32_t pid; int64_t interval_us[3], expire_us[3]; }
        itimer[UK_NPROC];
    struct { int used, clockid, sig, overrun; uint32_t pid;
             uint64_t value;
             int64_t interval_ns, expire_ns; } timers[UK_NTIMER];
    struct { int used, ref, clockid, settime_flags;
             int64_t interval_ns, expire_ns;
             uint64_t expirations; } timerfds[UK_NTIMERFD];
    struct { int used, ref; uint64_t mask; } signalfds[UK_NSIGNALFD];
    struct { int used, ref, next_wd, qhead, qlen;
             struct { int wd; char path[UK_PATH_CAP]; uint32_t mask;
                      int exists; uint32_t len; int64_t mtime_ns;
                      uint32_t mode; int is_dir, nchild, child_cap;
                      uint64_t xfp; /* phase25 xattr 指纹 */
                      uint32_t mod_gen, attr_gen; /* phase26 */
                      ukx_child *child; } watch[UK_NWATCH];
             struct { int wd; uint32_t mask, cookie;
                      char name[64]; } q[UK_NINOTIFYQ]; } inotify[UK_NINOTIFY];
    /* distro phase56: mq/msgq 槽 data 指针化懒分配 (发送按实际
     * len 堆分配), 条长扩 8192 不内嵌 (旧内嵌两表各
     * 64x256x8192 ~134MB 且整表 memset)。不变量: 槽 >=nmsg
     * 的 data 必 NULL; 接收/销毁释放后清尾槽, 复用无陈旧。 */
    struct { int used, ref, unlink_pending; char name[64];
             uint32_t maxmsg, msgsize, nmsg;
             struct { uint32_t prio, len;
                      uint8_t *data; } msg[UK_NMQMSG];
             int notify_sig; uint32_t notify_pid; } mq[UK_NMQ];
    struct { int used; int32_t key; uint32_t nmsg;
             uint32_t qbytes, cbytes, lspid, lrpid; /* phase47 msgmnb */
             /* phase48 ipc_perm + 时间面 */
             uint32_t uid, gid, cuid, cgid, mode, seq;
             int64_t stime, rtime, ctime;
             struct { int64_t type; uint32_t len;
                      uint8_t *data; }
               msg[UK_NMSGQMSG]; } msgq[UK_NMSGQ];
    uint32_t msgq_seq; /* phase48 seq 递增源 */
    struct { int used; int32_t key; int nsems; int val[32];
             uint32_t last_pid;
             /* phase49 ipc_perm + 时间面 */
             uint32_t uid, gid, cuid, cgid, mode, seq;
             int64_t otime, ctime; } sem[UK_NSEM];
    uint32_t sem_seq; /* phase49 seq 递增源 */
    /* SEM_UNDO 登记: 进程退出时回滚 (uk_extra_on_proc_exit) */
    struct { int used; uint32_t pid; int semid, num, adj; } semundo[UK_NSEMUNDO];
    /* phase20 shm 真共享: 段由 memfs 隐藏文件承载, shmat=MAP_SHARED
     * 映射该文件, 跨进程经 syscall 边界 sync/refresh 同源可见 */
    struct { int used; int32_t key; uint32_t size; int32_t file;
             int nattch, destroyed, locked; /* phase51 SHM_LOCK */
             /* phase49 ipc_perm + 时间面 */
             uint32_t uid, gid, cuid, cgid, mode, seq;
             int64_t atime, dtime, ctime;
             uint32_t cpid, lpid; } shm[UK_NSHM];
    uint32_t shm_seq; /* phase49 seq 递增源 */
    struct { int used; uint32_t pid; int shmid; uint32_t addr; } shmatt[UK_NSHMATT];
    struct { int used, qhead, qlen;
             struct { uint64_t data, obj; int64_t res, res2; } q[UK_NAIOQ];
           } aio[UK_NAIO];
    struct { int used, revoked; int32_t id; char type[32], desc[64];
             uint8_t payload[512]; uint32_t plen;
             char se_label[96]; } keys[UK_NKEYS]; /* 本体 phase3 keycreate */
    int pkey_used[16];
    struct { int used, ref; uint32_t pid; } pidfds[UK_NPIDFD];
    struct { int used, ref, kind; char fstype[32], source[128];
             uint32_t flags; } mountapi[UK_NMOUNTAPI];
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
           } uring[UK_NURING];
    struct { int used, ref; uint32_t flags, event_flags;
             int qhead, qlen;
             struct { int used; char path[UK_PATH_CAP];
                      uint64_t mask, ignored_mask;
                      int ignored_surv; /* phase22 SURV_MODIFY */
                      int ignored_new; /* phase23 FAN_MARK_IGNORE */
                      int exists; uint32_t len, mode, uid, gid;
                      int64_t mtime_ns;
                      uint64_t xfp; /* phase25 xattr 指纹 */
                      uint32_t mod_gen, attr_gen; /* phase26 */
                      int is_dir, nchild, child_cap; ukx_child *child; } mark[UK_NMARK];
             struct { uint64_t mask; int32_t file; uint32_t pid; }
                 q[UK_NFANQ]; } fan[UK_NFAN];
    struct { int used, ref; uint32_t type; uint64_t config;
             uint64_t read_format; int disabled;
             uint64_t accum, base_steps, base_vclock;
             int64_t base_ns, enabled_ns; } perf[UK_NPERF];
    struct { int used, ref; uint32_t type, key_size, value_size,
                 max_entries, nentries; uint8_t *entries;
             /* 每条目: used u8 + key[64] + val[512] 定长槽 */ } bpfmap[UK_NBPFMAP];
    struct { int used, ref; uint32_t type, insn_cnt; uint8_t *insns;
             char license[64]; } bpfprog[UK_NBPFPROG];
    struct { int used; char path[UK_PATH_CAP]; int is_prog, idx; } bpfpin[UK_NBPFPIN];
    struct { int used, ref; uint32_t flags; int api_done;
             struct { uint64_t start, len; uint32_t mode; } range[UK_NRANGE];
             int nrange; } uffd[UK_NUFFD];
    struct { int used, ref; uint64_t handled_fs, handled_net, scoped;
             int nrules;
             struct { uint32_t type; uint64_t access; uint32_t port;
                      char path[UK_PATH_CAP]; } rule[UK_NRULE]; } landlock[UK_NLANDLOCK];
    uint32_t landlock_next_dom; /* phase30: 域实例 id 分配计数 */
    /* guest seccomp filter 强制: 按 (pid,tid) 登记 cBPF 程序
     * (堆拷贝), 评估在 uk_sys_inner 入口
     * (uk_extra_seccomp_check)。CVE phase17 逐线程槽: tid=0 为
     * TSYNC 线程组槽 (全线程), tid!=0 只限该线程; clone/fork
     * 时创建者适用栈快照复制到新线程/子进程槽
     * (uk_extra_seccomp_inherit)。fork 另经 ppid 链取最严
     * (父后装影响已 fork 子进程为过限登记偏差, 安全方向)。 */
    struct { int used; uint32_t pid, tid; int strict;
             /* CVE phase18: filt.id 为安装身份 (继承复制同 id),
              * TSYNC 祖先判定按身份不按字节 (同程序分别装
              * 仍分歧, 同真内核 filter 树节点)。 */
             struct { uint16_t len; uint8_t *insns;
                      uint32_t id; } filt[UK_NFILT];
             int nfilt; } seccomp_px[UK_NSECCOMP_PX];
    uint32_t seccomp_filt_seq; /* CVE phase18: filter 身份分配 */
    uint32_t move_cookie; /* inotify MOVED_FROM/TO 配对 cookie */
    /* syscall FAIL phase21: guest 模块登记表 (init/finit/delete;
     * 只登记不执行 initcall, 无宿主特权, 同 bpf 无 attach 口径) */
    struct { int used; char name[64]; uint32_t size; } module[32];
    /* ---- phase21 FAIL 面真面状态 ---- */
    /* quotactl: 按 (type,id) 存限额/宽限, curspace 由 memfs 用量派生;
     * 不做 EDQUOT 强制 (登记: 限额面真存取, 强制面未建) */
    struct { int used; uint32_t type, id;
             uint64_t bhard, bsoft, ihard, isoft, btime, itime;
             uint32_t valid; } quota[UK_NQUOTA];
    uint64_t quota_bgrace, quota_igrace; uint32_t quota_flags;
    int quota_on[3]; /* USRQUOTA/GRPQUOTA/PRJQUOTA 开关登记 */
    char acct_path[UK_PATH_CAP]; int acct_on; /* acct 记账文件 (memfs 路径) */
    /* RSEQ-TIMEOUT-fix: rseq 按 tid 分槽 (rseq(2): 每线程一份,
     * EBUSY 只针对本线程已注册)。旧按 pid 分槽: glibc 主线程
     * 启动注册后, curl resolver 线程 pthread 创建再注册同 pid
     * 恒 EBUSY -> Fatal glibc error: rseq registration failed
     * 后整会话挂死 (DU1)。槽数 512 = 进程表 + 线程表上界。 */
    struct { int used; uint32_t pid, tid, addr, len, sig; } rseq[512];
    /* mseal 密封区间: munmap/mprotect/mremap 重叠即 EPERM 真强制 */
    struct { int used; uint32_t pid, addr, len; } mseal[UK_NMSEAL];
} uk_extra_state;

/* distro phase56: mq/msgq 待收消息释放 (销毁/RMID/unlink+close
 * 与槽位复用前)。全槽扫描不依赖 nmsg, 防任一路径漏清后
 * memset 丢指针泄漏; 释放后 nmsg/cbytes 归零。 */
static void ukx_mq_clear_msgs(uk_extra_state *s, int idx) {
    uint32_t i;
    for (i = 0; i < UK_NMQMSG; i++) {
        free(s->mq[idx].msg[i].data);
        s->mq[idx].msg[i].data = NULL;
        s->mq[idx].msg[i].prio = s->mq[idx].msg[i].len = 0;
    }
    s->mq[idx].nmsg = 0;
}
static void ukx_msgq_clear_msgs(uk_extra_state *s, int idx) {
    uint32_t i;
    for (i = 0; i < UK_NMSGQMSG; i++) {
        free(s->msgq[idx].msg[i].data);
        s->msgq[idx].msg[i].data = NULL;
        s->msgq[idx].msg[i].type = 0;
        s->msgq[idx].msg[i].len = 0;
    }
    s->msgq[idx].nmsg = 0;
    s->msgq[idx].cbytes = 0;
}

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
/* Linux内核 phase4: /proc/sys/kernel/{hostname,domainname} 写面
 * 与 sethostname 同存储单源 (uname nodename 同步)。 */
static void uk_extra_set_hostname(uk_kernel *k, const char *name,
                                  int is_domain) {
    uk_extra_state *s = uk_extra(k);
    if (is_domain) {
        snprintf(s->domainname, sizeof(s->domainname), "%s", name);
        s->domainname_set = 1;
    } else {
        snprintf(s->hostname, sizeof(s->hostname), "%s", name);
        s->hostname_set = 1;
    }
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
static int64_t ukx_wall_sec(uk_kernel *k) {
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    uk_adj_integrate(k); /* phase31: 与 uk_wall_apply 同源 */
    return ts.tv_sec + k->wall_off_ns / 1000000000ll;
}
/* phase49 ipc64_perm 填/改 (msgq phase48 同布局:
 * key@0 uid@4 gid@8 cuid@12 cgid@16 mode@20 seq@24) */
static void ukx_ipc_perm_fill(uint8_t *v, int32_t key, uint32_t uid,
                              uint32_t gid, uint32_t cuid, uint32_t cgid,
                              uint32_t mode, uint32_t seq) {
    uint16_t md = (uint16_t)mode, sq = (uint16_t)seq;
    memcpy(v + 0, &key, 4); memcpy(v + 4, &uid, 4);
    memcpy(v + 8, &gid, 4); memcpy(v + 12, &cuid, 4);
    memcpy(v + 16, &cgid, 4); memcpy(v + 20, &md, 2);
    memcpy(v + 24, &sq, 2);
}
/* IPC_SET 只改 uid/gid/mode (mask 0777); key/cuid/cgid/seq 不可改 */
static void ukx_ipc_perm_set(const uint8_t *v, uint32_t *uid,
                             uint32_t *gid, uint32_t *mode) {
    uint16_t md;
    memcpy(uid, v + 4, 4); memcpy(gid, v + 8, 4);
    memcpy(&md, v + 20, 2); *mode = md & 0777u;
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
/* itimer 分槽: 按 pid 找/建 (create=0 时无槽回 -1, getitimer
 * 未设置进程回全零)。pid 复用防线: 进程退出时清槽
 * (uk_extra_on_proc_exit), 新进程同 pid 不继承旧 timer。 */
static int ukx_itimer_slot(uk_extra_state *s, uint32_t pid, int create) {
    int i, free_i = -1;
    for (i = 0; i < UK_NPROC; i++) {
        if (s->itimer[i].pid == pid) return i;
        if (!s->itimer[i].pid && free_i < 0) free_i = i;
    }
    if (!create || free_i < 0) return -1;
    memset(&s->itimer[free_i], 0, sizeof(s->itimer[free_i]));
    s->itimer[free_i].pid = pid;
    return free_i;
}
/* 到期投递 (RSEQ-TIMEOUT-fix): 信号投 owner 进程, 与当前做
 * syscall 的进程无关。调用面须覆盖阻塞等待: svc 入口 (信号
 * 投递判定前) + 阻塞重放外层 kind6/7 切片 + extra 分发入口。
 * 旧面只有 extra 入口: timeout 父 sigsuspend/wait4 + 子
 * nanosleep 全程无 extra syscall, SIGALRM 永不生成。信号经
 * uk_sig_send 进 pending 并唤醒 waiter, 与 kill 同面。 */
static void uk_extra_tick(uk_kernel *k) {
    uk_extra_state *s = uk_extra(k);
    int64_t now_ns = ukx_mono_ns(), now_us = now_ns / 1000;
    int i, j;
    static const int itimer_sig[3] = {14, 26, 27}; /* ALRM/VTALRM/PROF */
    for (i = 0; i < UK_NPROC; i++) {
        if (!s->itimer[i].pid) continue;
        for (j = 0; j < 3; j++) {
            if (s->itimer[i].expire_us[j] &&
                now_us >= s->itimer[i].expire_us[j]) {
                uk_proc *p = uk_proc_find(k, s->itimer[i].pid);
                if (s->itimer[i].interval_us[j])
                    s->itimer[i].expire_us[j] =
                        now_us + s->itimer[i].interval_us[j];
                else s->itimer[i].expire_us[j] = 0;
                if (p && p->state != 3)
                    uk_sig_send(k, p, itimer_sig[j]);
                else if (!p) { /* owner 已回收: 整槽清, 防 pid 复用串扰 */
                    memset(&s->itimer[i], 0, sizeof(s->itimer[i]));
                    break;
                }
            }
        }
    }
    for (i = 0; i < UK_NTIMER; i++) {
        if (s->timers[i].used && s->timers[i].expire_ns &&
            now_ns >= s->timers[i].expire_ns) {
            uk_proc *p = uk_proc_find(k, s->timers[i].pid);
            if (s->timers[i].interval_ns) {
                int64_t late = now_ns - s->timers[i].expire_ns;
                s->timers[i].overrun +=
                    (int)(late / s->timers[i].interval_ns);
                s->timers[i].expire_ns +=
                    (late / s->timers[i].interval_ns + 1) *
                    s->timers[i].interval_ns;
            } else s->timers[i].expire_ns = 0;
            if (p && p->state != 3) {
                if (s->timers[i].sig)
                    uk_sig_send(k, p, s->timers[i].sig);
            } else if (!p) s->timers[i].used = 0; /* owner 已回收 */
        }
    }
}
static uint64_t ukx_timerfd_count(uk_extra_state *s, int idx) {
    int64_t now = ukx_mono_ns();
    if (idx < 0 || idx >= UK_NTIMERFD || !s->timerfds[idx].used) return 0;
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
/* rootfs-boot phase19: fdinfo 类型专属行 (signalfd/timerfd/
 * inotify, 宿主 Linux 形实测钉版; ino/sdev/f_handle 模型值
 * 同 mnt_id 口径)。旁表未建/对象失效回 0 不虚构。
 * phase20: pidfd Pid/NSpid (宿主实测形, 观察者视图 pid
 * 不泄漏全局号) + fanotify mark 行 (内核形, 沙箱 EPERM
 * 未宿主实测登记); mq/landlock 宿主实测无专属行不虚构,
 * io_uring/perf/bpf/uffd 沙箱不可建维持登记。 */
static int uk_extra_fdinfo(uk_kernel *k, uk_fd *f, char *out,
                           size_t cap) {
    uk_extra_state *s;
    if (!k->sys_extra || !cap) return 0;
    s = (uk_extra_state *)k->sys_extra;
    if (f->kind == UK_FD_SIGNALFD && f->obj >= 0 &&
        f->obj < UK_NSIGNALFD && s->signalfds[f->obj].used)
        return snprintf(out, cap, "sigmask:\t%016llx\n",
                        (unsigned long long)s->signalfds[f->obj].mask);
    if (f->kind == UK_FD_TIMERFD && f->obj >= 0 &&
        f->obj < UK_NTIMERFD && s->timerfds[f->obj].used) {
        int64_t rem = 0, iv = s->timerfds[f->obj].interval_ns;
        uint64_t ticks = ukx_timerfd_count(s, f->obj);
        if (s->timerfds[f->obj].expire_ns) {
            rem = s->timerfds[f->obj].expire_ns - ukx_mono_ns();
            if (rem < 0) rem = 0;
        }
        return snprintf(out, cap,
            "clockid: %d\nticks: %llu\nsettime flags: %02x\n"
            "it_value: (%lld, %lld)\nit_interval: (%lld, %lld)\n",
            s->timerfds[f->obj].clockid,
            (unsigned long long)ticks,
            (unsigned)s->timerfds[f->obj].settime_flags,
            (long long)(rem / 1000000000ll),
            (long long)(rem % 1000000000ll),
            (long long)(iv / 1000000000ll),
            (long long)(iv % 1000000000ll));
    }
    if (f->kind == UK_FD_PIDFD && f->obj >= 0 &&
        f->obj < UK_NPIDFD && s->pidfds[f->obj].used) {
        uk_proc *q = uk_proc_find(k, s->pidfds[f->obj].pid);
        uint32_t vp = q ? uk_view_pid(q) : s->pidfds[f->obj].pid;
        return snprintf(out, cap, "Pid:\t%u\nNSpid:\t%u\n", vp, vp);
    }
    if (f->kind == UK_FD_FANOTIFY && f->obj >= 0 &&
        f->obj < UK_NFAN && s->fan[f->obj].used) {
        int m, n = 0;
        for (m = 0; m < UK_NMARK && (size_t)n < cap; m++) {
            int fi;
            if (!s->fan[f->obj].mark[m].used) continue;
            fi = uk_file_find(k, s->fan[f->obj].mark[m].path);
            n += snprintf(out + n, cap - (size_t)n,
                "fanotify ino:%x sdev:0 mflags:0 mask:%llx "
                "ignored_mask:%llx fhandle-bytes:0 fhandle-type:0 "
                "f_handle:\n",
                fi >= 0 ? (unsigned)(fi + 1) : 0u,
                (unsigned long long)s->fan[f->obj].mark[m].mask,
                (unsigned long long)
                    s->fan[f->obj].mark[m].ignored_mask);
        }
        return n;
    }
    if (f->kind == UK_FD_INOTIFY && f->obj >= 0 &&
        f->obj < UK_NINOTIFY && s->inotify[f->obj].used) {
        int w, n = 0;
        for (w = 0; w < UK_NWATCH && (size_t)n < cap; w++) {
            int fi;
            if (!s->inotify[f->obj].watch[w].wd) continue;
            fi = uk_file_find(k, s->inotify[f->obj].watch[w].path);
            n += snprintf(out + n, cap - (size_t)n,
                "inotify wd:%d ino:%x sdev:0 mask:%x "
                "ignored_mask:0 fhandle-bytes:0 fhandle-type:0 "
                "f_handle:\n",
                s->inotify[f->obj].watch[w].wd,
                fi >= 0 ? (unsigned)(fi + 1) : 0u,
                s->inotify[f->obj].watch[w].mask);
        }
        return n;
    }
    return 0;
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
/* rootfs-boot phase25: xattr 指纹 (FNV-1a 64, 名+值+
 * security.selinux guest_label)。fanotify/inotify 快照
 * 差分 ATTRIB 面: setxattr 新增/改值、removexattr、落标
 * 指纹变即投递; rootfs-boot phase27: 成功 set/remove
 * 另经 uk_file_touch(which=4) 增 attr_gen 并更新 ctime,
 * 同值 set 指纹不变亦无条件 ATTRIB (真内核
 * fsnotify_xattr 口径), 失败面不增。
 * mpath 为 memfs 路径 (xattr 表键同源), fi 为文件下标
 * (guest_label 面, -1 无)。表序稳定, 增删改均变指纹。 */
static uint64_t ukx_xattr_fp(uk_kernel *k, const char *mpath,
                             int32_t fi) {
    uk_extra_state *s = uk_extra(k);
    uint64_t h = 1469598103934665603ull; int i;
    const uint8_t *p;
    for (i = 0; i < 128; i++) {
        uint32_t j;
        if (!s->xattr[i].used || strcmp(s->xattr[i].path, mpath))
            continue;
        for (p = (const uint8_t *)s->xattr[i].name; *p; p++)
            h = (h ^ *p) * 1099511628211ull;
        h = (h ^ 0xffu) * 1099511628211ull;
        for (j = 0; j < s->xattr[i].vlen; j++)
            h = (h ^ s->xattr[i].val[j]) * 1099511628211ull;
        h = (h ^ 0xfeu) * 1099511628211ull;
    }
    if (fi >= 0)
        for (p = (const uint8_t *)k->files[fi].guest_label; *p; p++)
            h = (h ^ *p) * 1099511628211ull;
    return h;
}
/* 收集目录直接子项快照 (phase82 动态扩容, 不截断) */
static int ukx_collect_children(uk_kernel *k, const char *path,
                                ukx_child **outp, int *capp) {
    uint32_t i; size_t pl = strlen(path); int n = 0;
    ukx_child *out;
    for (i = 0; i < UK_NFILE; i++) {
        const char *rest;
        if (!k->files[i].used) continue;
        if (strncmp(k->files[i].path, path, pl) ||
            k->files[i].path[pl] != '/') continue;
        rest = k->files[i].path + pl + 1;
        if (!*rest || strchr(rest, '/')) continue;
        out = ukx_child_snap(outp, capp, n + 1);
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "%s", rest);
        out[n].len = k->files[i].len;
        out[n].mode = k->files[i].mode;
        out[n].uid = k->files[i].uid; /* rootfs-boot phase24 */
        out[n].gid = k->files[i].gid;
        out[n].mtime_ns = k->files[i].mtime_ns;
        out[n].xfp = ukx_xattr_fp(k, k->files[i].path, (int32_t)i);
        out[n].mod_gen = k->files[i].mod_gen; /* phase26 */
        out[n].attr_gen = k->files[i].attr_gen;
        n++;
    }
    return n;
}
static void ukx_inotify_push(uk_kernel *k, int idx, int wd,
                             uint32_t mask, uint32_t cookie,
                             const char *name) {
    uk_extra_state *s = uk_extra(k); int pos;
    if (s->inotify[idx].qlen >= UK_NINOTIFYQ - 1) {
        /* 末槽保留 IN_Q_OVERFLOW (wd=-1), 其后事件丢弃同 Linux */
        if (s->inotify[idx].qlen == UK_NINOTIFYQ - 1) {
            pos = (s->inotify[idx].qhead + s->inotify[idx].qlen) %
                  UK_NINOTIFYQ;
            s->inotify[idx].q[pos].wd = -1;
            s->inotify[idx].q[pos].mask = 0x4000; /* IN_Q_OVERFLOW */
            s->inotify[idx].q[pos].cookie = 0;
            s->inotify[idx].q[pos].name[0] = 0;
            s->inotify[idx].qlen++;
        }
        return;
    }
    pos = (s->inotify[idx].qhead + s->inotify[idx].qlen) % UK_NINOTIFYQ;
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
    if (idx < 0 || idx >= UK_NINOTIFY || !s->inotify[idx].used) return;
    for (w = 0; w < UK_NWATCH; w++) {
        int32_t fi; int exists; uint32_t len = 0, mode = 0;
        int64_t mt = 0; uint32_t ev = 0; uint64_t xfp = 0;
        uint32_t mg = 0, ag = 0; /* phase26 生成计数 */
        if (!s->inotify[idx].watch[w].wd) continue;
        fi = uk_file_find(k, s->inotify[idx].watch[w].path);
        exists = fi >= 0;
        if (exists) {
            len = k->files[fi].len; mode = k->files[fi].mode;
            mt = k->files[fi].mtime_ns;
            mg = k->files[fi].mod_gen; ag = k->files[fi].attr_gen;
            xfp = ukx_xattr_fp(k, s->inotify[idx].watch[w].path, fi);
        }
        if (s->inotify[idx].watch[w].exists && !exists &&
            !s->inotify[idx].watch[w].is_dir)
            ev |= 0x400; /* IN_DELETE_SELF */
        else if (!s->inotify[idx].watch[w].exists && exists &&
                 !s->inotify[idx].watch[w].is_dir)
            ev |= 0x100; /* IN_CREATE 形态 */
        else if (exists) {
            /* phase26: MODIFY/ATTRIB 独立判定。写面 mod_gen
             * (同长写亦真), 属性面 attr_gen (utimens atime/
             * mtime/NULL/同值、chmod/chown); mtime 变而两
             * 计数皆不变为非 touch 写者兜底仍 MODIFY。 */
            if (!s->inotify[idx].watch[w].is_dir &&
                (len != s->inotify[idx].watch[w].len ||
                 mg != s->inotify[idx].watch[w].mod_gen ||
                 (mt != s->inotify[idx].watch[w].mtime_ns &&
                  ag == s->inotify[idx].watch[w].attr_gen)))
                ev |= 0x2;   /* IN_MODIFY */
            if (mode != s->inotify[idx].watch[w].mode ||
                (s->inotify[idx].watch[w].exists &&
                 ag != s->inotify[idx].watch[w].attr_gen))
                ev |= 0x4;   /* IN_ATTRIB */
        }
        /* phase25: xattr 指纹变 ATTRIB (与 MODIFY 同扫描合并位) */
        if (exists && s->inotify[idx].watch[w].exists &&
            xfp != s->inotify[idx].watch[w].xfp)
            ev |= 0x4;
        if (ev && (ev & s->inotify[idx].watch[w].mask))
            ukx_inotify_push(k, idx, s->inotify[idx].watch[w].wd,
                             ev, 0, "");
        if (s->inotify[idx].watch[w].is_dir) {
            ukx_child *cur = NULL; int cur_cap = 0;
            ukx_child *snap;
            int ncur, i, j;
            uint32_t mask = s->inotify[idx].watch[w].mask;
            ncur = ukx_collect_children(k,
                        s->inotify[idx].watch[w].path, &cur,
                        &cur_cap);
            snap = ukx_child_snap(&s->inotify[idx].watch[w].child,
                        &s->inotify[idx].watch[w].child_cap, ncur);
            /* 删除/移出 + 修改/属性 */
            for (i = 0; i < s->inotify[idx].watch[w].nchild; i++) {
                ukx_child *old = &snap[i];
                int found = -1;
                for (j = 0; j < ncur; j++)
                    if (!strcmp(cur[j].name, old->name)) found = j;
                if (found < 0) {
                    /* rename 配对: 新子项同 len+mtime -> MOVED_FROM */
                    int pair = -1; uint32_t cookie = 0;
                    for (j = 0; j < ncur; j++) {
                        int seen = 0, t;
                        for (t = 0; t < s->inotify[idx].watch[w].nchild; t++)
                            if (!strcmp(snap[t].name,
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
                        cur[found].mod_gen != old->mod_gen ||
                        (cur[found].mtime_ns != old->mtime_ns &&
                         cur[found].attr_gen == old->attr_gen))
                        cev |= 0x2; /* phase26 */
                    if (cur[found].mode != old->mode ||
                        cur[found].xfp != old->xfp ||
                        cur[found].attr_gen != old->attr_gen)
                        cev |= 0x4; /* phase25/26 */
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
                    ukx_child *old = &snap[i2];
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
            memcpy(snap, cur, sizeof(ukx_child) * (size_t)ncur);
            s->inotify[idx].watch[w].nchild = ncur;
            free(cur);
        }
        s->inotify[idx].watch[w].exists = exists;
        s->inotify[idx].watch[w].len = len;
        s->inotify[idx].watch[w].mtime_ns = mt;
        s->inotify[idx].watch[w].mode = mode;
        s->inotify[idx].watch[w].xfp = xfp; /* phase25 */
        s->inotify[idx].watch[w].mod_gen = mg; /* phase26 */
        s->inotify[idx].watch[w].attr_gen = ag;
        /* IN_ONESHOT: 发过事件后自动移除 + IN_IGNORED */
        if ((s->inotify[idx].watch[w].mask & 0x80000000u) &&
            s->inotify[idx].qlen) {
            ukx_inotify_push(k, idx, s->inotify[idx].watch[w].wd,
                             0x8000, 0, "");
            s->inotify[idx].watch[w].wd = 0;
            s->inotify[idx].watch[w].nchild = 0;
            ukx_child_free(&s->inotify[idx].watch[w].child, &s->inotify[idx].watch[w].child_cap);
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
        if (f->obj < 0 || f->obj >= UK_NSIGNALFD || !s->signalfds[f->obj].used)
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
        if (f->obj < 0 || f->obj >= UK_NINOTIFY || !s->inotify[f->obj].used)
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
            s->inotify[f->obj].qhead = (h + 1) % UK_NINOTIFYQ;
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
        if (f->obj >= 0 && f->obj < UK_NSIGNALFD && s->signalfds[f->obj].used &&
            (p->pending & s->signalfds[f->obj].mask)) rev = 1;
        break; }
    case UK_FD_INOTIFY:
        ukx_inotify_scan(k, f->obj);
        if (f->obj >= 0 && f->obj < UK_NINOTIFY && s->inotify[f->obj].qlen) rev = 1;
        break;
    case UK_FD_MQ:
        if (f->obj >= 0 && f->obj < UK_NMQ && s->mq[f->obj].used) {
            if (s->mq[f->obj].nmsg) rev |= 1;
            if (s->mq[f->obj].nmsg < s->mq[f->obj].maxmsg) rev |= 4;
        }
        break;
    case UK_FD_PIDFD: {
        uk_proc *q = NULL;
        if (f->obj >= 0 && f->obj < UK_NPIDFD && s->pidfds[f->obj].used)
            q = uk_proc_find(k, s->pidfds[f->obj].pid);
        if (!q || q->state == 3) rev = 1;
        break; }
    case UK_FD_FANOTIFY:
        ukx_fan_scan(k, f->obj);
        if (f->obj >= 0 && f->obj < UK_NFAN && s->fan[f->obj].qlen) rev = 1;
        break;
    case UK_FD_IOURING:
        if (f->obj >= 0 && f->obj < UK_NURING && s->uring[f->obj].cq_ring &&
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
        if (f->obj >= 0 && f->obj < UK_NTIMERFD) {
            s->timerfds[f->obj].ref += delta;
            if (s->timerfds[f->obj].ref <= 0)
                s->timerfds[f->obj].used = 0;
        } break;
    case UK_FD_SIGNALFD:
        if (f->obj >= 0 && f->obj < UK_NSIGNALFD) {
            s->signalfds[f->obj].ref += delta;
            if (s->signalfds[f->obj].ref <= 0)
                s->signalfds[f->obj].used = 0;
        } break;
    case UK_FD_INOTIFY:
        if (f->obj >= 0 && f->obj < UK_NINOTIFY) {
            s->inotify[f->obj].ref += delta;
            if (s->inotify[f->obj].ref <= 0) {
                int w;
                for (w = 0; w < UK_NWATCH; w++) {
                    s->inotify[f->obj].watch[w].wd = 0;
                    s->inotify[f->obj].watch[w].nchild = 0;
                    ukx_child_free(&s->inotify[f->obj].watch[w].child, &s->inotify[f->obj].watch[w].child_cap);
                }
                s->inotify[f->obj].used = 0;
            }
        } break;
    case UK_FD_MQ:
        if (f->obj >= 0 && f->obj < UK_NMQ) {
            s->mq[f->obj].ref += delta;
            if (s->mq[f->obj].ref <= 0 &&
                s->mq[f->obj].unlink_pending) {
                ukx_mq_clear_msgs(s, f->obj);
                s->mq[f->obj].used = 0;
            }
        } break;
    case UK_FD_PIDFD:
        if (f->obj >= 0 && f->obj < UK_NPIDFD) {
            s->pidfds[f->obj].ref += delta;
            if (s->pidfds[f->obj].ref <= 0)
                s->pidfds[f->obj].used = 0;
        } break;
    case UK_FD_MOUNTAPI:
        if (f->obj >= 0 && f->obj < UK_NMOUNTAPI) {
            s->mountapi[f->obj].ref += delta;
            if (s->mountapi[f->obj].ref <= 0)
                s->mountapi[f->obj].used = 0;
        } break;
    case UK_FD_IOURING:
        if (f->obj >= 0 && f->obj < UK_NURING) {
            s->uring[f->obj].ref += delta;
            if (s->uring[f->obj].ref <= 0) s->uring[f->obj].used = 0;
        } break;
    case UK_FD_FANOTIFY:
        if (f->obj >= 0 && f->obj < UK_NFAN) {
            s->fan[f->obj].ref += delta;
            if (s->fan[f->obj].ref <= 0) {
                int m;
                for (m = 0; m < UK_NMARK; m++) {
                    s->fan[f->obj].mark[m].used = 0;
                    s->fan[f->obj].mark[m].nchild = 0;
                    ukx_child_free(&s->fan[f->obj].mark[m].child, &s->fan[f->obj].mark[m].child_cap);
                }
                s->fan[f->obj].used = 0;
            }
        } break;
    case UK_FD_PERF:
        if (f->obj >= 0 && f->obj < UK_NPERF) {
            s->perf[f->obj].ref += delta;
            if (s->perf[f->obj].ref <= 0) s->perf[f->obj].used = 0;
        } break;
    case UK_FD_BPF:
        if (f->obj >= 0 && f->obj < UK_NBPFMAP) {
            s->bpfmap[f->obj].ref += delta;
            if (s->bpfmap[f->obj].ref <= 0) {
                free(s->bpfmap[f->obj].entries);
                s->bpfmap[f->obj].entries = NULL;
                s->bpfmap[f->obj].used = 0;
            }
        } else if (f->obj >= UK_NBPFMAP &&
                   f->obj < UK_NBPFMAP + UK_NBPFPROG) {
            int pi = f->obj - UK_NBPFMAP;
            s->bpfprog[pi].ref += delta;
            if (s->bpfprog[pi].ref <= 0) {
                free(s->bpfprog[pi].insns);
                s->bpfprog[pi].insns = NULL;
                s->bpfprog[pi].used = 0;
            }
        } break;
    case UK_FD_UFFD:
        if (f->obj >= 0 && f->obj < UK_NUFFD) {
            s->uffd[f->obj].ref += delta;
            if (s->uffd[f->obj].ref <= 0) s->uffd[f->obj].used = 0;
        } break;
    case UK_FD_LANDLOCK:
        if (f->obj >= 0 && f->obj < UK_NLANDLOCK) {
            s->landlock[f->obj].ref += delta;
            if (s->landlock[f->obj].ref <= 0)
                s->landlock[f->obj].used = 0;
        } break;
    default: break;
    }
}
static int ukx_alloc_fd_kind(uk_kernel *k, int kind, int obj,
                             uint32_t flags) {
    /* linux_kernel phase11: extra fd (timerfd/signalfd/inotify/
     * mq/perf/fanotify/uffd/landlock/pidfd/mountapi/iouring/bpf)
     * 同计 file-max OFD, 此前 ofd=-1 不计数达上限仍成功。
     * 创建点在 obj 分配前先查 ENFILE 防 obj 漏占。 */
    int fd;
    if (uk_file_max_reached(k)) return -UK_ENFILE;
    fd = uk_alloc_fd(k);
    if (fd < 0) return -UK_EMFILE;
    memset(&k->fds[fd], 0, sizeof(uk_fd));
    k->fds[fd].used = 1; k->fds[fd].kind = (uint8_t)kind;
    k->fds[fd].obj = obj; k->fds[fd].flags = flags;
    k->fds[fd].ofd = uk_ofd_new_host(k);
    if (k->fds[fd].ofd < 0) {
        k->fds[fd].used = 0; return -UK_ENFILE;
    }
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
/* guest phase17: security.capability (VFS_CAP) 解析。
 * rev2 20B: magic_etc(rev|eff位) + {permitted,inheritable}x2;
 * rev3 24B 尾加 rootid (本面只存不判 userns 映射, 登记)。
 * magic 其它位/尺寸与 rev 不符/超 CAP_LAST_CAP(40) 位 EINVAL。 */
static int uk_fcaps_parse(const uint8_t *v, uint32_t size,
                          uint32_t perm[2], uint32_t inh[2],
                          int *eff) {
    uint32_t magic;
    if (size < 20) return -UK_EINVAL;
    memcpy(&magic, v, 4);
    if ((magic & ~1u) == 0x02000000u) { if (size != 20) return -UK_EINVAL; }
    else if ((magic & ~1u) == 0x03000000u) {
        if (size != 24) return -UK_EINVAL;
    } else return -UK_EINVAL;
    memcpy(&perm[0], v + 4, 4); memcpy(&inh[0], v + 8, 4);
    memcpy(&perm[1], v + 12, 4); memcpy(&inh[1], v + 16, 4);
    if ((perm[1] | inh[1]) & ~0x1ffu) return -UK_EINVAL;
    *eff = (int)(magic & 1u);
    return 0;
}
/* exec 面按 mpath 取文件能力; 无/畸形回 0 (畸形设时已拒)。 */
static int uk_file_caps_lookup(uk_kernel *k, const char *mpath,
                               uint32_t perm[2], uint32_t inh[2],
                               int *eff) {
    uk_extra_state *s = uk_extra(k);
    int idx = ukx_xattr_idx(s, mpath, "security.capability", 0);
    if (idx < 0) return 0;
    return uk_fcaps_parse(s->xattr[idx].val, s->xattr[idx].vlen,
                          perm, inh, eff) == 0;
}
/* killpriv 面清文件能力 (mpath 同 xattr 键)。 */
static void uk_file_caps_clear(uk_kernel *k, const char *mpath) {
    uk_extra_state *s = uk_extra(k);
    int idx = ukx_xattr_idx(s, mpath, "security.capability", 0);
    if (idx >= 0) s->xattr[idx].used = 0;
}
/* xattr 通用: mode 0=set 1=get 2=list 3=remove; path 已是 memfs 路径,
 * fd 形态由调用方先转路径。security.selinux 由 SELinux 本体面
 * (uk_selinux_core.inc) 与文件标签存储同源承接: get 回显式标/
 * filecon 推导标, set 落 guest_label (+persist meta), list 恒
 * 含该名, remove 清显式标回推导标。只放行不拒绝。 */
static int32_t ukx_xattr(uk_kernel *k, int mode, const char *mpath,
                         uint32_t name_addr, uint32_t val_addr,
                         uint32_t size, uint32_t flags) {
    uk_extra_state *s = uk_extra(k); char name[64]; int idx;
    if (mode == 2) { /* list: name_addr=buf, val_addr=size (listxattr 形态) */
        uint32_t need = 0, pos = 0; int i, has_trusted = 0;
        size = val_addr; val_addr = name_addr;
        need = (uint32_t)sizeof("security.selinux"); /* 本体面恒在 */
        for (i = 0; i < 128; i++)
            if (s->xattr[i].used && !strcmp(s->xattr[i].path, mpath) &&
                strcmp(s->xattr[i].name, "security.selinux")) {
                need += (uint32_t)strlen(s->xattr[i].name) + 1;
                if (!strncmp(s->xattr[i].name, "trusted.", 8))
                    has_trusted = 1;
            }
        /* intercept phase40: listxattr 含 trusted. 名的可见性
         * 面此前零决策 (phase39 登记)。真内核 trusted.*
         * 仅 CAP_SYS_ADMIN 可见, 列表含 trusted 名的成功面
         * (含 size=0 长度查询) -> capability:sys_admin
         * point=listxattr; 无 trusted 名/ERANGE/EFAULT
         * 不决策。统一试走最好只放行结果不变。 */
        if (!size) {
            if (has_trusted)
                uk_cap_hook(k, "sys_admin", "listxattr");
            return (int32_t)need;
        }
        if (size < need) return -UK_ERANGE;
        if (uk_mem_check(k, val_addr, need, 2)) return -UK_EFAULT;
        if (has_trusted)
            uk_cap_hook(k, "sys_admin", "listxattr");
        memcpy(k->mem + val_addr, "security.selinux",
               sizeof("security.selinux"));
        pos = (uint32_t)sizeof("security.selinux");
        for (i = 0; i < 128; i++)
            if (s->xattr[i].used && !strcmp(s->xattr[i].path, mpath) &&
                strcmp(s->xattr[i].name, "security.selinux")) {
                uint32_t nl = (uint32_t)strlen(s->xattr[i].name) + 1;
                memcpy(k->mem + val_addr + pos, s->xattr[i].name, nl);
                pos += nl;
            }
        return (int32_t)need;
    }
    { int e_ = vm_str(k, name_addr, name, sizeof(name));
      if (e_) return e_; /* BC3: 坏 name 指针 EFAULT */ }
    if (!name[0]) return -UK_EINVAL;
    if (mode == 0 || mode == 3) { /* boot phase6 ro set/remove EROFS */
        int re_ = uk_mount_ro_check_mpath(k, mpath);
        if (re_) return re_;
    }
    /* intercept phase39: xattr 命名空间校验此前全缺, 任意名
     * (system. 前缀/未知前缀/空后缀) 假成功存储。宿主实测:
     * system.* 与未知前缀通用面 EOPNOTSUPP(95), 空后缀
     * EINVAL; user./security./trusted. 非空后缀照常
     * (security.selinux 本体面、security.capability 格式面
     * 不变)。system.posix_acl_* ACL 面未建模同 EOPNOTSUPP
     * 登记 (宿主 get ENODATA/set 格式 EINVAL)。ro EROFS
     * 在前 (既有序), 失败不决策。 */
    { const char *dot = strchr(name, '.');
      if (!dot || !dot[1]) return -UK_EINVAL;
      if (strncmp(name, "user.", 5) &&
          strncmp(name, "security.", 9) &&
          strncmp(name, "trusted.", 8))
          return -95; /* EOPNOTSUPP: system. 与未知命名空间 */ }
    if (!strcmp(name, "security.selinux"))
        return uk_secore_xattr(k, mode, mpath, val_addr, size, flags);
    if (!strcmp(name, "security.capability") && mode != 1) {
        /* guest phase17: 设/删文件能力须 CAP_SETFCAP(31),
         * 设时格式校验 (capabilities(7)); get 照常。 */
        if (!uk_has_cap(uk_cur_proc(k), 31)) return -UK_EPERM;
        if (mode == 0) {
            uint32_t perm[2], inh[2]; int eff;
            if (size > 256) return -UK_EINVAL;
            if (uk_mem_check(k, val_addr, size, 1)) return -UK_EFAULT;
            if (uk_fcaps_parse(k->mem + val_addr, size,
                               perm, inh, &eff))
                return -UK_EINVAL;
        }
    }
    idx = ukx_xattr_idx(s, mpath, name, 0);
    if (mode == 0) { /* set */
        if (size > 256) return -UK_EINVAL;
        if ((flags & 1) && idx >= 0) return -UK_EEXIST;      /* CREATE */
        if ((flags & 2) && idx < 0) return -UKX_ENODATA;     /* REPLACE */
        if (flags & ~3u) return -UK_EINVAL;
        if (uk_mem_check(k, val_addr, size, 1)) return -UK_EFAULT;
        if (idx < 0) idx = ukx_xattr_idx(s, mpath, name, 1);
        if (idx < 0) return -UK_ENOSPC;
        /* intercept phase38: security. 与 trusted. 前缀 设属性
         * 须 CAP_SYS_ADMIN, security.capability 须
         * CAP_SETFCAP, 此前成功面零 cap 决策 (selinux 名
         * 走本体面早返不在此列)。校验全过成功面评估,
         * user. 前缀不决策, 失败 (EEXIST/ENODATA/EINVAL/
         * EFAULT/EROFS/EPERM) 不决策。统一试走最好
         * 只放行, would-deny FINDING granted=1 结果不变。 */
        if (!strcmp(name, "security.capability"))
            uk_cap_hook(k, "setfcap", "setxattr");
        else if (!strncmp(name, "security.", 9) ||
                 !strncmp(name, "trusted.", 8))
            uk_cap_hook(k, "sys_admin", "setxattr");
        memcpy(s->xattr[idx].val, k->mem + val_addr, size);
        s->xattr[idx].vlen = size;
        /* rootfs-boot phase27: 成功 set 无条件 ATTRIB 面
         * (同值亦然) + ctime 更新; 下层文件未 copy-up
         * 时 fi<0 无面登记。 */
        uk_file_touch(k, uk_file_find(k, mpath), 4);
        return 0;
    }
    if (mode == 1) { /* get */
        if (idx < 0) return -UKX_ENODATA;
        if (size && size < s->xattr[idx].vlen) return -UK_ERANGE;
        if (size && vm_write(k, val_addr, s->xattr[idx].val,
                     s->xattr[idx].vlen)) return -UK_EFAULT;
        /* intercept phase39: trusted. 前缀读面此前零决策。
         * 真内核 trusted.* 仅 CAP_SYS_ADMIN 可见可读 ->
         * capability:sys_admin point=getxattr, 成功面
         * (含 size=0 长度查询) 评估; ENODATA/ERANGE/
         * EFAULT 不决策。security. 非 selinux/capability
         * 名读面为 LSM 专属面无通用 cap, 不决策登记;
         * listxattr 含 trusted 名的可见性面未建模登记。
         * 统一试走最好只放行结果不变。 */
        if (!strncmp(name, "trusted.", 8))
            uk_cap_hook(k, "sys_admin", "getxattr");
        return (int32_t)s->xattr[idx].vlen;
    }
    /* remove */
    if (idx < 0) return -UKX_ENODATA;
    /* intercept phase38: 同 set 面, removexattr 成功面
     * security. 与 trusted. 前缀 -> sys_admin, capability 名
     * -> setfcap; ENODATA 不决策。 */
    if (!strcmp(name, "security.capability"))
        uk_cap_hook(k, "setfcap", "removexattr");
    else if (!strncmp(name, "security.", 9) ||
             !strncmp(name, "trusted.", 8))
        uk_cap_hook(k, "sys_admin", "removexattr");
    s->xattr[idx].used = 0;
    uk_file_touch(k, uk_file_find(k, mpath), 4); /* phase27 */
    return 0;
}
/* phase21 landlock fs 强制: 每层 handled 位内的所需访问须有
 * PATH_BENEATH 规则前缀覆盖并授予全部所需位, 否则 EACCES。
 * guest 自装自限 (同 seccomp), 非 SELinux 拒绝 (只放行不变)。 */
static int uk_landlock_mpath_check(uk_kernel *k, const char *mpath,
                                   uint64_t need) {
    uk_extra_state *s = uk_extra(k); uk_proc *p = uk_cur_proc(k);
    int li;
    if (!p->nlandlock || !need) return 0;
    { int i;
      for (li = 0; li < p->nlandlock; li++) {
        int idx = p->landlock_idx[li]; uint64_t req; int ok = 0;
        if (idx < 0 || idx >= UK_NLANDLOCK || !s->landlock[idx].used)
            continue;
        req = need & s->landlock[idx].handled_fs;
        if (!req) continue;
        for (i = 0; i < s->landlock[idx].nrules; i++) {
            const char *rp; size_t rl;
            if (s->landlock[idx].rule[i].type != 1) continue;
            if ((s->landlock[idx].rule[i].access & req) != req) continue;
            rp = s->landlock[idx].rule[i].path; rl = strlen(rp);
            if (!strcmp(rp, "/") || !strncmp(mpath, rp, rl) &&
                (mpath[rl] == 0 || mpath[rl] == '/' ||
                 rp[rl - 1] == '/')) { ok = 1; break; }
        }
        if (!ok) return -UK_EACCES;
      } }
    return 0;
}
/* phase22: 通用路径面 (mkdir/symlink/unlink/rename/link/exec) */
static int uk_landlock_path_check(uk_kernel *k, const char *path,
                                  uint64_t need) {
    char mpath[UK_PATH_CAP];
    if (!uk_cur_proc(k)->nlandlock || !need) return 0;
    uk_memfs_path(k, path, mpath, sizeof(mpath));
    return uk_landlock_mpath_check(k, mpath, need);
}
/* phase25 landlock REFER 真语义 (phase22/23/24 登记边界):
 * 同目录 rename/link 不需 REFER, 只需父目录 REMOVE_x/MAKE_x
 * (link 只 MAKE_*); 跨目录 (reparent) 须双亲 REFER + 源亲
 * REMOVE_x + 目标亲 MAKE_x; 任一 fs 层未 handled REFER 时
 * 跨目录一律 EACCES (Linux ABI 兼容口径: 旧策略不能表达
 * reparent 即全拒; 纯 net 层 handled_fs=0 不限制 fs)。
 * EXCHANGE 双向同判; WHITEOUT 源亲另需 MAKE_CHAR。
 * guest 自装自限, SELinux 只放行不变。 */
static void uk_parent_of(const char *path, char *out, size_t cap) {
    const char *sl = strrchr(path, '/');
    if (!sl || sl == path) snprintf(out, cap, "/");
    else snprintf(out, cap, "%.*s", (int)(sl - path), path);
}
static uint64_t uk_landlock_make_bit(uint32_t mode) {
    switch (mode & 0170000u) {
    case 0040000u: return 1ull << 7;   /* MAKE_DIR */
    case 0020000u: return 1ull << 6;   /* MAKE_CHAR */
    case 0060000u: return 1ull << 11;  /* MAKE_BLOCK */
    case 0010000u: return 1ull << 10;  /* MAKE_FIFO */
    case 0140000u: return 1ull << 9;   /* MAKE_SOCK */
    case 0120000u: return 1ull << 12;  /* MAKE_SYM */
    default: return 1ull << 8;         /* MAKE_REG */
    }
}
static int uk_landlock_refer_check(uk_kernel *k, const char *oldp,
                                   const char *newp, uint32_t src_mode,
                                   int is_rename, uint32_t rflags) {
    uk_extra_state *s = uk_extra(k); uk_proc *p = uk_cur_proc(k);
    char po[UK_PATH_CAP], pn[UK_PATH_CAP];
    uint64_t make = uk_landlock_make_bit(src_mode);
    uint64_t rem = (src_mode & 0170000u) == 0040000u
                       ? (1ull << 4) : (1ull << 5);
    uint64_t need_o = 0, need_n = make;
    int li, le;
    if (!p->nlandlock) return 0;
    uk_parent_of(oldp, po, sizeof(po));
    uk_parent_of(newp, pn, sizeof(pn));
    if (strcmp(po, pn)) {              /* reparent */
        for (li = 0; li < p->nlandlock; li++) {
            int idx = p->landlock_idx[li];
            if (idx < 0 || idx >= UK_NLANDLOCK ||
                !s->landlock[idx].used) continue;
            if (s->landlock[idx].handled_fs &&
                !(s->landlock[idx].handled_fs & (1ull << 13)))
                return -UK_EACCES;     /* REFER 未 handled 全拒 */
        }
        need_o |= 1ull << 13;
        need_n |= 1ull << 13;
    }
    if (is_rename) need_o |= rem;
    if (rflags & 2u) {                 /* EXCHANGE 双向 */
        need_o |= rem | make;
        need_n |= rem | make;
    }
    if (rflags & 4u) need_o |= 1ull << 6; /* WHITEOUT MAKE_CHAR */
    le = uk_landlock_path_check(k, po, need_o);
    if (le) return le;
    return uk_landlock_path_check(k, pn, need_n);
}
static int uk_landlock_open_check(uk_kernel *k, const char *path,
                                  uint32_t flags) {
    uint64_t need = 0;
    if ((flags & 3) != 1)                      /* READ_FILE/READ_DIR */
        need |= (flags & 0x4000u) ? (1ull << 3) : (1ull << 2);
    if (flags & 3) need |= 1ull << 1;               /* WRITE_FILE */
    if (flags & 0x40) need |= 1ull << 8;            /* MAKE_REG */
    if (flags & 0x200) need |= 1ull << 14;          /* TRUNCATE */
    if (flags & 0x200000u) need = 0;                /* O_PATH 不判 */
    return uk_landlock_path_check(k, path, need);
}
/* phase23 landlock net_port 强制: need bit0=BIND_TCP bit1=
 * CONNECT_TCP; 每层 handled_net 内所需位须有 NET_PORT 规则
 * 同端口授予, 否则 EACCES。phase26 钉版 bind 端口 0:
 * port=0 规则即允许请求 bind(0) 并自动分配临时端口
 * (Linux 口径), 具体端口规则不放行 bind(0)。guest 自装
 * 自限, SELinux 只放行。 */
static int uk_landlock_net_check(uk_kernel *k, uint64_t need,
                                 uint32_t port) {
    uk_extra_state *s = uk_extra(k); uk_proc *p = uk_cur_proc(k);
    int li, i;
    if (!p->nlandlock || !need) return 0;
    for (li = 0; li < p->nlandlock; li++) {
        int idx = p->landlock_idx[li]; uint64_t req; int ok = 0;
        if (idx < 0 || idx >= UK_NLANDLOCK || !s->landlock[idx].used)
            continue;
        req = need & s->landlock[idx].handled_net;
        if (!req) continue;
        for (i = 0; i < s->landlock[idx].nrules; i++) {
            if (s->landlock[idx].rule[i].type != 2) continue;
            if (s->landlock[idx].rule[i].port != port) continue;
            if ((s->landlock[idx].rule[i].access & req) == req) {
                ok = 1; break;
            }
        }
        if (!ok) return -UK_EACCES;
    }
    return 0;
}
/* phase27 landlock scoped SIGNAL 强制 (phase26 登记候选):
 * 发送者每层 scoped&2 时, 目标须在同域或嵌套域 (phase30:
 * 目标 landlock_dom 含发送者该层域实例 id; 自身与 restrict
 * 后 fork 子进程同域、子再 restrict 为嵌套域放行, 同
 * ruleset 分别 restrict 的无关进程为不同域拒), 否则 EPERM。
 * guest 自装自限, SELinux 只放行不变。 */
static int uk_landlock_signal_check(uk_kernel *k, uk_proc *q) {
    uk_extra_state *s = uk_extra(k); uk_proc *p = uk_cur_proc(k);
    int li, i;
    if (!p->nlandlock) return 0;
    for (li = 0; li < p->nlandlock; li++) {
        int idx = p->landlock_idx[li], ok = 0;
        if (idx < 0 || idx >= UK_NLANDLOCK || !s->landlock[idx].used)
            continue;
        if (!(s->landlock[idx].scoped & 2ull)) continue;
        for (i = 0; i < q->nlandlock; i++)
            if (q->landlock_dom[i] == p->landlock_dom[li]) {
                ok = 1; break; }
        if (!ok) return -UK_EPERM;
    }
    return 0;
}
/* phase28 landlock scoped ABSTRACT_UNIX_SOCKET 强制
 * (phase27 登记候选): 发送/连接者每层 scoped&1 时, 目标
 * abstract socket 的 bind 者须同属该层 (landlock_idx 含同
 * idx), 否则 EPERM。srv=NULL 为 init notify 端点 (域外)。
 * pathname socket 不判。guest 自装自限, SELinux 只放行。
 * phase29: 域归属改判 bind 时落 socket 的域快照, bind 者
 * 退出/socket 经 fork 继承后仍按 bind 时域判, 不再查 owner
 * 进程存活。phase30: 快照为域实例 id (ll_dom), 同 ruleset
 * 分别 restrict 不算同域, bind 者为连接者嵌套域放行。 */
static int uk_landlock_abstract_check(uk_kernel *k, void *srvp) {
    uk_extra_state *s = uk_extra(k); uk_proc *p = uk_cur_proc(k);
    uk_sock *srv = (uk_sock *)srvp;
    int li, i;
    if (!p->nlandlock) return 0;
    if (srv && srv->abstract != 1) return 0;
    for (li = 0; li < p->nlandlock; li++) {
        int idx = p->landlock_idx[li], ok = 0;
        if (idx < 0 || idx >= UK_NLANDLOCK || !s->landlock[idx].used)
            continue;
        if (!(s->landlock[idx].scoped & 1ull)) continue;
        if (srv)
            for (i = 0; i < srv->nll; i++)
                if (srv->ll_dom[i] == p->landlock_dom[li]) {
                    ok = 1; break; }
        if (!ok) return -UK_EPERM;
    }
    return 0;
}
/* phase23 /proc/modules 生成面 (模块登记表同源, 格式
 * name size refcount deps state address; 只登记不执行) */
static int uk_modules_gen(uk_kernel *k, char *out, size_t cap) {
    uk_extra_state *s = uk_extra(k); int i, n = 0;
    if (cap) out[0] = 0;
    for (i = 0; i < 32; i++) {
        if (!s->module[i].used) continue;
        n += snprintf(out + n, cap - (size_t)n,
                      "%s %u 0 - Live 0x0000000000000000\n",
                      s->module[i].name, s->module[i].size);
        if ((size_t)n >= cap) break;
    }
    return n;
}

/* phase24 /sys/module 面 (phase23 登记边界): 与模块登记表同源。
 * /sys/module 目录恒存在; 已登记模块有 <name>/{refcnt,initstate,
 * coresize,holders/}; 未登记名 ENOENT (gen 回 -1/is_dir 回 0),
 * delete_module 后整树消失。只登记不执行, refcnt 恒 0。 */
static int uk_module_find(uk_kernel *k, const char *name, size_t len) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < 32; i++)
        if (s->module[i].used && strlen(s->module[i].name) == len &&
            !strncmp(s->module[i].name, name, len)) return i;
    return -1;
}
static int uk_sys_module_parse(uk_kernel *k, const char *guest,
                               const char **leaf) {
    const char *rest, *sl; size_t nl;
    if (strncmp(guest, "/sys/module/", 12)) return -1;
    rest = guest + 12;
    if (!*rest) return -1;
    sl = strchr(rest, '/');
    nl = sl ? (size_t)(sl - rest) : strlen(rest);
    if (leaf) *leaf = sl ? sl + 1 : "";
    return uk_module_find(k, rest, nl);
}
static int uk_sys_module_is_dir(uk_kernel *k, const char *guest) {
    const char *leaf;
    if (!strcmp(guest, "/sys/module")) return 1;
    if (uk_sys_module_parse(k, guest, &leaf) < 0) return 0;
    return !*leaf || !strcmp(leaf, "holders");
}
static int uk_sys_module_gen(uk_kernel *k, const char *guest,
                             char *out, size_t cap) {
    const char *leaf; int i = uk_sys_module_parse(k, guest, &leaf);
    uk_extra_state *s;
    if (i < 0) return -1;
    s = uk_extra(k);
    if (!strcmp(leaf, "refcnt")) return snprintf(out, cap, "0\n");
    if (!strcmp(leaf, "initstate")) return snprintf(out, cap, "live\n");
    if (!strcmp(leaf, "coresize"))
        return snprintf(out, cap, "%u\n", s->module[i].size);
    return -1;
}
static void uk_sys_module_dir_add(uk_kernel *k, uk_hostfile *h,
                                  const char *guest) {
    uk_extra_state *s = uk_extra(k); const char *leaf; int i;
    if (!strcmp(guest, "/sys")) {
        uk_dir_add(h, "module", 4, 270);
        return;
    }
    if (!strcmp(guest, "/sys/module")) {
        for (i = 0; i < 32; i++)
            if (s->module[i].used)
                uk_dir_add(h, s->module[i].name, 4, 271 + (uint64_t)i);
        return;
    }
    if (uk_sys_module_parse(k, guest, &leaf) >= 0 && !*leaf) {
        uk_dir_add(h, "refcnt", 8, 310);
        uk_dir_add(h, "initstate", 8, 311);
        uk_dir_add(h, "coresize", 8, 312);
        uk_dir_add(h, "holders", 4, 313);
    }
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
    if (s->fan[idx].qlen >= UK_NFANQ - 1) {
        /* 末槽保留 FAN_Q_OVERFLOW (file=-1), 其后事件丢弃 */
        if (s->fan[idx].qlen == UK_NFANQ - 1) {
            pos = (s->fan[idx].qhead + s->fan[idx].qlen) % UK_NFANQ;
            s->fan[idx].q[pos].mask = 0x4000; /* FAN_Q_OVERFLOW */
            s->fan[idx].q[pos].file = -1;
            s->fan[idx].q[pos].pid = k->cur_pid;
            s->fan[idx].qlen++;
        }
        return;
    }
    pos = (s->fan[idx].qhead + s->fan[idx].qlen) % UK_NFANQ;
    s->fan[idx].q[pos].mask = mask;
    s->fan[idx].q[pos].file = file;
    s->fan[idx].q[pos].pid = k->cur_pid;
    s->fan[idx].qlen++;
}
/* rootfs-boot phase23: ignore 判定。旧 IGNORED_MASK 面
 * 无条件抑制; FAN_MARK_IGNORE 面 ONDIR/EVENT_ON_CHILD
 * 在 ignore mask 生效: 目录事件无 ONDIR 不忽略, 子项
 * 事件 (child modify) 无 EVENT_ON_CHILD 不忽略。CREATE/
 * DELETE 是目录自身事件, 只受 ONDIR 门。man 口径。 */
static int ukx_fan_ignored(uint64_t im, int is_new, uint64_t ev,
                           int dir_ev, int child_ev) {
    if (!(im & ev)) return 0;
    if (!is_new) return 1;
    if (dir_ev && !(im & 0x40000000ull)) return 0;   /* FAN_ONDIR */
    if (child_ev && !(im & 0x08000000ull)) return 0; /* EVENT_ON_CHILD */
    return 1;
}
static void ukx_fan_scan(uk_kernel *k, int idx) {
    uk_extra_state *s = uk_extra(k); int m;
    if (idx < 0 || idx >= UK_NFAN || !s->fan[idx].used) return;
    for (m = 0; m < UK_NMARK; m++) {
        int32_t fi; int exists; uint32_t len = 0, mode = 0;
        uint32_t uid = 0, gid = 0; /* rootfs-boot phase24 */
        int64_t mt = 0; uint64_t ev = 0, xfp = 0; /* phase25 */
        uint32_t mg = 0, ag = 0; /* phase26 生成计数 */
        if (!s->fan[idx].mark[m].used) continue;
        fi = uk_file_find(k, s->fan[idx].mark[m].path);
        exists = fi >= 0;
        if (exists) {
            len = k->files[fi].len; mode = k->files[fi].mode;
            uid = k->files[fi].uid; gid = k->files[fi].gid;
            mt = k->files[fi].mtime_ns;
            mg = k->files[fi].mod_gen; ag = k->files[fi].attr_gen;
            xfp = ukx_xattr_fp(k, s->fan[idx].mark[m].path, fi);
        }
        if (!s->fan[idx].mark[m].is_dir) {
            /* phase24: MODIFY/ATTRIB 独立判定合并一事件
             * 双位; ignore 逐位过滤。phase26: 写面 mod_gen
             * (同长写亦 MODIFY), 属性面 attr_gen (utimens
             * atime/mtime/NULL/同值、chmod/chown) 与 mode/
             * uid/gid/xattr 同 ATTRIB; mtime 变而两计数皆
             * 不变为非 touch 写者兜底仍 MODIFY。 */
            if (s->fan[idx].mark[m].exists && !exists) ev |= 0x400;
            else if (exists) {
                if (len != s->fan[idx].mark[m].len ||
                    mg != s->fan[idx].mark[m].mod_gen ||
                    (mt != s->fan[idx].mark[m].mtime_ns &&
                     ag == s->fan[idx].mark[m].attr_gen))
                    ev |= 0x2;   /* FAN_MODIFY */
                if (mode != s->fan[idx].mark[m].mode ||
                    uid != s->fan[idx].mark[m].uid ||
                    gid != s->fan[idx].mark[m].gid ||
                    (s->fan[idx].mark[m].exists &&
                     (xfp != s->fan[idx].mark[m].xfp ||
                      ag != s->fan[idx].mark[m].attr_gen)))
                    ev |= 0x4;   /* FAN_ATTRIB (phase25/26) */
            }
            { uint64_t deliver = 0, bit;
              for (bit = 1; bit <= 0x400; bit <<= 1)
                  if ((ev & bit) &&
                      (s->fan[idx].mark[m].mask & bit) &&
                      !ukx_fan_ignored(
                          s->fan[idx].mark[m].ignored_mask,
                          s->fan[idx].mark[m].ignored_new,
                          bit, 0, 0))
                      deliver |= bit;
              if (deliver) ukx_fan_push(k, idx, deliver, fi); }
            /* rootfs-boot phase22: FAN_MARK_IGNORED_SURV_
             * MODIFY 未设时 modify 事件发生即清 ignored_
             * mask (本次仍按旧 ignored 抑制, 下次真投递);
             * 设 SURV 则跨 modify 存活。man 口径, 宿主
             * 沙箱 fanotify EPERM 不可实测登记。 */
            if ((ev & 0x2) && !s->fan[idx].mark[m].ignored_surv)
                s->fan[idx].mark[m].ignored_mask = 0;
        } else {
            ukx_child *cur = NULL; int cur_cap = 0;
            ukx_child *snap;
            int ncur, i, j;
            int child_modify = 0; /* phase22 */
            uint64_t mask = s->fan[idx].mark[m].mask; /* phase23 逐事件 ignore 判定 */
            ncur = ukx_collect_children(k, s->fan[idx].mark[m].path,
                                        &cur, &cur_cap);
            snap = ukx_child_snap(&s->fan[idx].mark[m].child,
                        &s->fan[idx].mark[m].child_cap, ncur);
            for (i = 0; i < s->fan[idx].mark[m].nchild; i++) {
                ukx_child *old = &snap[i];
                int found = -1;
                for (j = 0; j < ncur; j++)
                    if (!strcmp(cur[j].name, old->name)) found = j;
                if (found < 0) {
                    if ((mask & 0x200u) && !ukx_fan_ignored(
                            s->fan[idx].mark[m].ignored_mask,
                            s->fan[idx].mark[m].ignored_new, 0x200u,
                            (old->mode & 0170000u) == 0040000u, 0)) {
                        char cp[224]; int32_t cf;
                        snprintf(cp, sizeof(cp), "%s/%s",
                                 s->fan[idx].mark[m].path, old->name);
                        cf = uk_file_find(k, cp);
                        ukx_fan_push(k, idx, 0x200u |
                            ((old->mode & 0170000u) == 0040000u
                                 ? 0x40000000ull : 0), cf);
                    }
                } else {
                    /* phase24: 子项 MODIFY/ATTRIB 独立合并,
                     * ignore 逐位过滤 (EVENT_ON_CHILD 面) */
                    uint64_t cev = 0, deliver = 0, bit;
                    int isdir = (cur[found].mode & 0170000u) ==
                                0040000u;
                    if (cur[found].len != old->len ||
                        cur[found].mod_gen != old->mod_gen ||
                        (cur[found].mtime_ns != old->mtime_ns &&
                         cur[found].attr_gen == old->attr_gen))
                        cev |= 0x2; /* phase26 */
                    if (cur[found].mode != old->mode ||
                        cur[found].uid != old->uid ||
                        cur[found].gid != old->gid ||
                        cur[found].xfp != old->xfp ||
                        cur[found].attr_gen != old->attr_gen)
                        cev |= 0x4; /* phase25/26 */
                    if (cev & 0x2) child_modify = 1; /* phase22 */
                    for (bit = 0x2; bit <= 0x4; bit <<= 1)
                        if ((cev & bit) && (mask & bit) &&
                            !ukx_fan_ignored(
                                s->fan[idx].mark[m].ignored_mask,
                                s->fan[idx].mark[m].ignored_new,
                                bit, isdir, 1))
                            deliver |= bit;
                    if (deliver) {
                        char cp[224];
                        snprintf(cp, sizeof(cp), "%s/%s",
                                 s->fan[idx].mark[m].path, old->name);
                        ukx_fan_push(k, idx, deliver |
                            (isdir ? 0x40000000ull : 0),
                            uk_file_find(k, cp));
                    }
                }
            }
            for (j = 0; j < ncur; j++) {
                int seen = 0, i2;
                for (i2 = 0; i2 < s->fan[idx].mark[m].nchild; i2++)
                    if (!strcmp(snap[i2].name,
                                cur[j].name)) seen = 1;
                if (!seen && (mask & 0x100u) && !ukx_fan_ignored(
                        s->fan[idx].mark[m].ignored_mask,
                        s->fan[idx].mark[m].ignored_new, 0x100u,
                        (cur[j].mode & 0170000u) == 0040000u, 0)) {
                    char cp[224];
                    snprintf(cp, sizeof(cp), "%s/%s",
                             s->fan[idx].mark[m].path, cur[j].name);
                    ukx_fan_push(k, idx, 0x100u |
                        ((cur[j].mode & 0170000u) == 0040000u
                             ? 0x40000000ull : 0),
                        uk_file_find(k, cp));
                }
            }
            memcpy(snap, cur, sizeof(ukx_child) * (size_t)ncur);
            s->fan[idx].mark[m].nchild = ncur;
            free(cur);
            /* phase24: 目录自身属性变化 ATTRIB|ONDIR */
            if (exists && s->fan[idx].mark[m].exists &&
                (mode != s->fan[idx].mark[m].mode ||
                 uid != s->fan[idx].mark[m].uid ||
                 gid != s->fan[idx].mark[m].gid ||
                 xfp != s->fan[idx].mark[m].xfp ||
                 ag != s->fan[idx].mark[m].attr_gen) &&
                (mask & 0x4u) && !ukx_fan_ignored(
                    s->fan[idx].mark[m].ignored_mask,
                    s->fan[idx].mark[m].ignored_new, 0x4u, 1, 0))
                ukx_fan_push(k, idx, 0x4u | 0x40000000ull, fi);
            if (child_modify && !s->fan[idx].mark[m].ignored_surv)
                s->fan[idx].mark[m].ignored_mask = 0; /* phase22 */
        }
        s->fan[idx].mark[m].exists = exists;
        s->fan[idx].mark[m].len = len;
        s->fan[idx].mark[m].mtime_ns = mt;
        s->fan[idx].mark[m].mode = mode;
        s->fan[idx].mark[m].uid = uid; /* phase24 */
        s->fan[idx].mark[m].gid = gid;
        s->fan[idx].mark[m].xfp = xfp; /* phase25 */
        s->fan[idx].mark[m].mod_gen = mg; /* phase26 */
        s->fan[idx].mark[m].attr_gen = ag;
    }
}
static int32_t ukx_fan_read(uk_kernel *k, uk_fd *f, uint32_t buf,
                            uint32_t n) {
    uk_extra_state *s = uk_extra(k); uint32_t pos = 0;
    if (f->obj < 0 || f->obj >= UK_NFAN || !s->fan[f->obj].used)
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
        /* rootfs-boot phase14: metadata pid 存储全局号, 投递
         * 按观察者视图翻译 (ns 内回 ns_pid, ns 外发送者回 0,
         * ns 外观察者回全局号; 此前恒全局号泄漏)。 */
        uk_put32(v, 20, (int32_t)uk_pid_for_viewer(k,
                     uk_cur_proc(k), s->fan[f->obj].q[h].pid));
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
        s->fan[f->obj].qhead = (h + 1) % UK_NFANQ;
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
    if (f->obj < 0 || f->obj >= UK_NPERF || !s->perf[f->obj].used)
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
    if (idx < 0 || idx >= UK_NPERF || !s->perf[idx].used) return -UK_EBADF;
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
    if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
    if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
    for (i = 0; i < UK_NBPFMAP; i++) if (!s->bpfmap[i].used) break;
    if (i == UK_NBPFMAP) return -UK_ENOSPC;
    uk_cap_hook(k, "bpf", "bpf_map_create"); /* phase14 */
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
    /* bpf fd obj 编码: map [0,UK_NBPFMAP), prog 其后 UK_NBPFPROG 个 */
    if (fd >= UK_NFD || !k->fds[fd].used ||
        k->fds[fd].kind != UK_FD_BPF) return -1;
    if (k->fds[fd].obj < 0 || k->fds[fd].obj >= UK_NBPFMAP) return -1;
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
        uk_cap_hook(k, "bpf", "bpf_map_delete"); /* phase15 */
        s->bpfmap[idx].entries[ei * UKX_BPF_ENT] = 0;
        s->bpfmap[idx].nentries--;
        return 0;
    }
    /* UPDATE cmd==2: flags 在 attr+24 (BPF_ANY0 NOEXIST1 EXIST2) */
    { uint64_t fl; memcpy(&fl, v + 24, 8);
      if (fl > 2) return -UK_EINVAL;
      if (ei >= 0 && fl == 1) return -UK_EEXIST;
      if (ei < 0 && fl == 2) return -UK_ENOENT;
      if (valp > UK_MEM) return -UK_EFAULT;
      uk_cap_hook(k, "bpf", "bpf_map_update"); /* phase15 */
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
    if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
    if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
    for (i = 0; i < UK_NBPFPROG; i++) if (!s->bpfprog[i].used) break;
    if (i == UK_NBPFPROG) return -UK_ENOSPC;
    uk_cap_hook(k, "bpf", "bpf_prog_load"); /* phase14 */
    memset(&s->bpfprog[i], 0, sizeof(s->bpfprog[i]));
    s->bpfprog[i].insns = (uint8_t *)xmalloc(cnt * 8);
    if (ukx_gread(k, (uint32_t)insnsp, s->bpfprog[i].insns, cnt * 8)) {
        free(s->bpfprog[i].insns); return -UK_EFAULT;
    }
    s->bpfprog[i].used = 1; s->bpfprog[i].ref = 1;
    s->bpfprog[i].type = type; s->bpfprog[i].insn_cnt = cnt;
    snprintf(s->bpfprog[i].license, sizeof(s->bpfprog[i].license),
             "%s", lic);
    return ukx_alloc_fd_kind(k, UK_FD_BPF, UK_NBPFMAP + i, 0);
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
        if (mi < UK_NBPFMAP && s->bpfmap[mi].used &&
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
        k->fds[prog_fd].obj < UK_NBPFMAP ||
        k->fds[prog_fd].obj >= UK_NBPFMAP + UK_NBPFPROG)
        return -UK_EBADF;
    pi = k->fds[prog_fd].obj - UK_NBPFMAP;
    if (!s->bpfprog[pi].used) return -UK_EBADF;
    if (dsz_in > sizeof(ctx) || repeat > 1000) return -UK_EINVAL;
    uk_cap_hook(k, "bpf", "bpf_prog_test_run"); /* phase15 */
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
                    if (r[1] < UKX_BPF_MAPV || mi >= UK_NBPFMAP ||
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
    if (idx < 0 || idx >= UK_NUFFD || !s->uffd[idx].used) return -UK_EBADF;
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
        if (s->uffd[idx].nrange >= UK_NRANGE) return -UK_ENOSPC;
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
/* intercept-coverage phase2: io_uring 入口决策。此前
 * setup/enter/register/mmap 入口无单独决策; SQE 操作经
 * ukx_inner 回到 syscall 面逐点钩子 (openat/read/write/
 * splice 等已覆盖), 但 NOP/POLL_ADD/TIMEOUT 不经 syscall
 * 面, 且环本身是提交通道。入口尝试即记 file:read+write
 * (环双向), 只放行不参与拒绝。 */
static void ukx_uring_hook(uk_kernel *k, const char *comm) {
    static const char *rp[] = {"read", "write"};
    (void)uk_hook_named_path(k, k->curctx, NULL, "file", rp, 2,
                             comm);
}
/* intercept-coverage phase3: io_uring register 逐 opcode
 * 分级。此前 register 只记通用入口; 登记面本身有别:
 * buffers 把 guest 内存钉给环做 DMA 式读写 (read+write),
 * files/files_update 把 fd 表导入环 (后续 SQE 使用时经
 * ukx_inner 逐点钩子, 登记尝试另记), eventfd 登记完成
 * 通知通道, probe 只读能力面 (read), 注销面与未知
 * opcode 尝试亦记。尝试即记录 (fd/opcode 校验前, 同
 * phase2 口径), 只放行不参与拒绝。 */
static void ukx_uring_reg_hook(uk_kernel *k, uint32_t opcode) {
    static const char *rw[] = {"read", "write"};
    static const char *ro[] = {"read"};
    const char *point;
    /* intercept phase23: opcode 9..26 此前全落 unknown,
     * FINDING 无从分辨登记面。现逐面命名 (personality
     * 凭据登记/restrictions 限制面/enable_rings 启用/
     * files2/buffers2 同 files/buffers 面/iowq 亲和与
     * worker 上限/ring_fds 环 fd 登记/pbuf_ring 供给
     * 缓冲环/sync_cancel 同步取消/file_alloc_range
     * fd 分配区间/pbuf_status 只读状态); 实现面仍
     * EINVAL (尝试即记录同 phase3 口径), 只放行不变。
     * USE_REGISTERED_RING (bit31) 剥离后命名。 */
    opcode &= 0x7fffffffu;
    switch (opcode) {
    case 0: case 15: case 16:
        point = "io_uring_reg_buffers"; break;
    case 1: point = "io_uring_unreg_buffers"; break;
    case 2: case 6: case 13: case 14:
        point = "io_uring_reg_files"; break;
    case 3: point = "io_uring_unreg_files"; break;
    case 4: case 7: point = "io_uring_reg_eventfd"; break;
    case 5: point = "io_uring_unreg_eventfd"; break;
    case 8: point = "io_uring_reg_probe"; break;
    case 9: case 10: point = "io_uring_reg_personality"; break;
    case 11: point = "io_uring_reg_restrictions"; break;
    case 12: point = "io_uring_reg_enable_rings"; break;
    case 17: case 18: case 19:
        point = "io_uring_reg_iowq"; break;
    case 20: case 21: point = "io_uring_reg_ring_fds"; break;
    case 22: case 23: point = "io_uring_reg_pbuf_ring"; break;
    case 24: point = "io_uring_reg_sync_cancel"; break;
    case 25: point = "io_uring_reg_file_alloc_range"; break;
    case 26: point = "io_uring_reg_pbuf_status"; break;
    default: point = "io_uring_reg_unknown"; break;
    }
    (void)uk_hook_named_path(k, k->curctx, NULL, "file",
                             (opcode == 8 || opcode == 26) ? ro : rw,
                             (opcode == 8 || opcode == 26) ? 1 : 2,
                             point);
}
static int32_t ukx_uring_enter(uk_kernel *k, uint32_t fd,
                               uint32_t to_submit, uint32_t min_complete,
                               uint32_t flags) {
    uk_extra_state *s = uk_extra(k); int idx;
    ukx_uring_hook(k, "io_uring_enter"); /* phase2 尝试即记录 */
    uint32_t sq_head, sq_tail, sq_mask, cq_head, cq_tail, cq_mask;
    uint32_t avail, n, i, submitted = 0;
    if (fd >= UK_NFD || !k->fds[fd].used ||
        k->fds[fd].kind != UK_FD_IOURING) return -UK_EBADF;
    idx = k->fds[fd].obj;
    if (idx < 0 || idx >= UK_NURING || !s->uring[idx].used) return -UK_EBADF;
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
    ukx_uring_hook(k, "io_uring_mmap"); /* phase2 尝试即记录 */
    if (fd >= UK_NFD || !k->fds[fd].used ||
        k->fds[fd].kind != UK_FD_IOURING) return -UK_EBADF;
    idx = k->fds[fd].obj;
    if (idx < 0 || idx >= UK_NURING || !s->uring[idx].used) return -UK_EBADF;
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
/* CVE phase17: 槽适用判定 (组槽 tid=0 全线程; 逐线程槽只限
 * 本 tid; 祖先面以其 pid 为主线程 tid 近似)。 */
static int ukx_seccomp_applies(uint32_t slot_tid, uint32_t want_tid) {
    return !slot_tid || slot_tid == want_tid;
}
/* clone/fork 继承: 创建者适用栈 (组槽 + 创建者 tid 槽) 快照
 * 深拷贝到 (dst_pid,dst_tid) 槽, 合并 strict 与 filter 序
 * (组槽先、逐线程后; 评估取最严序不敏感)。无适用栈回 0
 * 不建槽; 槽满回 -1 调用方拒 clone (防新线程绕过自限)。 */
static int uk_extra_seccomp_inherit(uk_kernel *k, uint32_t src_pid,
                                    uint32_t src_tid,
                                    uint32_t dst_pid,
                                    uint32_t dst_tid) {
    uk_extra_state *s = uk_extra(k);
    int i, j, dst = -1, any = 0;
    if (!src_tid) src_tid = src_pid;
    for (i = 0; i < UK_NSECCOMP_PX; i++)
        if (s->seccomp_px[i].used &&
            s->seccomp_px[i].pid == src_pid &&
            ukx_seccomp_applies(s->seccomp_px[i].tid, src_tid) &&
            (s->seccomp_px[i].strict || s->seccomp_px[i].nfilt))
            any = 1;
    if (!any) return 0;
    for (i = 0; i < UK_NSECCOMP_PX; i++)
        if (s->seccomp_px[i].used &&
            s->seccomp_px[i].pid == dst_pid &&
            s->seccomp_px[i].tid == dst_tid) dst = i;
    if (dst < 0) {
        for (i = 0; i < UK_NSECCOMP_PX; i++)
            if (!s->seccomp_px[i].used) { dst = i; break; }
        if (dst < 0) return -1;
        memset(&s->seccomp_px[dst], 0, sizeof(s->seccomp_px[dst]));
        s->seccomp_px[dst].used = 1;
        s->seccomp_px[dst].pid = dst_pid;
        s->seccomp_px[dst].tid = dst_tid;
    }
    for (i = 0; i < UK_NSECCOMP_PX; i++) {
        if (!s->seccomp_px[i].used || i == dst ||
            s->seccomp_px[i].pid != src_pid ||
            !ukx_seccomp_applies(s->seccomp_px[i].tid, src_tid))
            continue;
        if (s->seccomp_px[i].strict) s->seccomp_px[dst].strict = 1;
        for (j = 0; j < s->seccomp_px[i].nfilt; j++) {
            int d = s->seccomp_px[dst].nfilt;
            if (d >= UK_NFILT) return 0; /* 满: 祖先链兜底取严 */
            s->seccomp_px[dst].filt[d].len =
                s->seccomp_px[i].filt[j].len;
            s->seccomp_px[dst].filt[d].id =
                s->seccomp_px[i].filt[j].id; /* phase18 身份随继承 */
            s->seccomp_px[dst].filt[d].insns = (uint8_t *)xmalloc(
                s->seccomp_px[i].filt[j].len * 8u);
            memcpy(s->seccomp_px[dst].filt[d].insns,
                   s->seccomp_px[i].filt[j].insns,
                   s->seccomp_px[i].filt[j].len * 8u);
            s->seccomp_px[dst].nfilt++;
        }
    }
    return 0;
}
/* CVE phase18: TSYNC 部分同步失败判定 (宿主 Linux 实测
 * 2026-12-29)。兄弟线程持有非调用者祖先的 filter (身份
 * 不在调用者适用栈) 或 strict 而调用者非 strict 时分歧:
 * TSYNC 原子失败新 filter 全组不装, 回分歧兄弟 tid;
 * 带 TSYNC_ESRCH 回 -ESRCH。祖先栈 (继承同 id) 同步成功。
 * 多分歧兄弟回最小 tid (确定性; 真内核回其一)。guest
 * 自限面, 只放行不变。 */
static uint32_t ukx_seccomp_tsync_divergent(uk_extra_state *s,
                                            uint32_t pid,
                                            uint32_t caller_tid) {
    uint32_t ids[UK_NFILT * 2]; int nids = 0, cstrict = 0;
    uint32_t div = 0; int i, j, m;
    for (i = 0; i < UK_NSECCOMP_PX; i++) {
        if (!s->seccomp_px[i].used || s->seccomp_px[i].pid != pid ||
            !ukx_seccomp_applies(s->seccomp_px[i].tid, caller_tid))
            continue;
        if (s->seccomp_px[i].strict) cstrict = 1;
        for (j = 0; j < s->seccomp_px[i].nfilt &&
                    nids < UK_NFILT * 2; j++)
            ids[nids++] = s->seccomp_px[i].filt[j].id;
    }
    for (i = 0; i < UK_NSECCOMP_PX; i++) {
        int bad = 0;
        if (!s->seccomp_px[i].used || s->seccomp_px[i].pid != pid ||
            !s->seccomp_px[i].tid ||
            s->seccomp_px[i].tid == caller_tid)
            continue;
        if (s->seccomp_px[i].strict && !cstrict) bad = 1;
        for (j = 0; j < s->seccomp_px[i].nfilt && !bad; j++) {
            uint32_t id = s->seccomp_px[i].filt[j].id;
            int found = 0;
            for (m = 0; m < nids; m++)
                if (ids[m] == id && id) found = 1;
            if (!found) bad = 1;
        }
        if (bad && (!div || s->seccomp_px[i].tid < div))
            div = s->seccomp_px[i].tid;
    }
    return div;
}
/* PR_GET_SECCOMP 逐线程模式: 本进程适用槽 + 祖先组/主线程
 * 槽; strict=1 filter=2 无=0 (CVE phase17)。 */
static int uk_extra_seccomp_mode(uk_kernel *k, uint32_t pid,
                                 uint32_t tid) {
    uk_extra_state *s = uk_extra(k);
    uint32_t seen[UK_NPROC]; int depth, i, mode = 0;
    if (!tid) tid = pid;
    for (depth = 0; depth < UK_NPROC && pid; depth++) {
        for (i = 0; i < depth; i++)
            if (seen[i] == pid) { pid = 0; break; }
        if (!pid) break;
        seen[depth] = pid;
        for (i = 0; i < UK_NSECCOMP_PX; i++) {
            if (!s->seccomp_px[i].used ||
                s->seccomp_px[i].pid != pid ||
                !ukx_seccomp_applies(s->seccomp_px[i].tid,
                                     depth == 0 ? tid : pid))
                continue;
            if (s->seccomp_px[i].strict) return 1;
            if (s->seccomp_px[i].nfilt) mode = 2;
        }
        { uk_proc *par = uk_proc_find(k, pid);
          pid = par ? par->ppid : 0; }
    }
    return mode;
}
/* CVE phase20: action 优先级 (Linux seccomp(2) 口径)
 * KILL_PROCESS > KILL_THREAD > TRAP > ERRNO > USER_NOTIF >
 * TRACE > LOG > ALLOW。旧数值比较把 KILL_PROCESS(0x8000)
 * 排在 ALLOW(0x7fff) 之后, 叠装 ALLOW filter 可放宽
 * KILL_PROCESS。未知 action 按 KILL_THREAD 档 (default
 * 处置同 kill)。guest 自限面, 只放行不变。 */
static int ukx_seccomp_rank(uint32_t action) {
    switch (action & 0xffff0000u) {
    case 0x80000000u: return 0;              /* KILL_PROCESS */
    case 0x00000000u: return 1;              /* KILL_THREAD */
    case 0x00030000u: return 2;              /* TRAP */
    case 0x00050000u: return 3;              /* ERRNO */
    case 0x7fc00000u: return 4;              /* USER_NOTIF */
    case 0x7ff00000u: return 5;              /* TRACE */
    case 0x7ffc0000u: return 6;              /* LOG */
    case 0x7fff0000u: return 7;              /* ALLOW */
    default: return 1;
    }
}
static int uk_extra_seccomp_check(uk_kernel *k, uint32_t nr,
                                  int32_t *out) {
    uk_extra_state *s = uk_extra(k);
    uk_proc *p = uk_cur_proc(k);
    uint32_t data[16]; int i, depth;
    uint32_t pid = p->pid;
    /* CVE phase15: 祖先链走满进程表 (旧上限深度 8, 深链漏继承)
     * + 环守卫, 全祖先取最严动作 (旧面近祖 ALLOW 提前返回,
     * 子进程装 allow-all 可放宽严祖 filter)。guest 自限面,
     * 非 SELinux 拒绝, 只放行不变。 */
    uint32_t seccomp_seen[UK_NPROC];
    uint32_t best = 0x7fff0000u; int found = 0, best_strict = 0;
    if (nr >= 1000) return 0; /* 私有号不进 guest filter 面 */
    if (ukx_internal_depth > 0) return 0; /* 内部合成号不评估 */
    for (depth = 0; depth < UK_NPROC && pid; depth++) {
        for (i = 0; i < depth; i++)
            if (seccomp_seen[i] == pid) { pid = 0; break; }
        if (!pid) break;
        seccomp_seen[depth] = pid;
        /* CVE phase17: 同 pid 多槽 (组槽 tid=0 + 逐线程槽)。
         * 本进程只评组槽与本 tid 槽 (无 TSYNC 装者独限,
         * 既存兄弟线程不受限同 Linux); 祖先评组槽与其主
         * 线程槽 (fork 继承近似, 快照复制为主面)。 */
        int slot;
        for (slot = 0; slot < UK_NSECCOMP_PX; slot++) {
        if (!s->seccomp_px[slot].used ||
            s->seccomp_px[slot].pid != pid) continue;
        if (s->seccomp_px[slot].tid &&
            s->seccomp_px[slot].tid !=
                (depth == 0 && uk_tls_tid ? uk_tls_tid : pid)) continue;
        if (s->seccomp_px[slot].strict || s->seccomp_px[slot].nfilt) {
            uint32_t action = 0x7fff0000u; int act_strict = 0;
            if (s->seccomp_px[slot].strict) {
                /* CVE phase22 STRICT: 只 read/write/exit/
                 * rt_sigreturn (seccomp(2), exit_group 不在列,
                 * 旧面误放 94); 违规 SIGKILL 杀调用线程,
                 * 单线程全进程 137, 非 SIGSYS/process 档。 */
                if (nr != 63 && nr != 64 && nr != 93 && nr != 139) {
                    action = 0x80000000u; act_strict = 1;
                }
            } else {
                memset(data, 0, sizeof(data));
                data[0] = nr;
                data[1] = 0xC00000B7u; /* AUDIT_ARCH_AARCH64 */
                /* CVE phase21: args/ip 全 64 位。旧面 hi32 恒零,
                 * 查 arg 高位的 filter 永不触发 (自限绕过);
                 * svc 分发快照 uk_tls_seccomp_args/ip 为准,
                 * 无快照载体 (32 位 reg 模型) 回退 low32。 */
                if (uk_tls_seccomp_args_valid) {
                    data[2] = (uint32_t)uk_tls_seccomp_ip;
                    data[3] = (uint32_t)(uk_tls_seccomp_ip >> 32);
                    for (i = 0; i < 6; i++) {
                        data[4 + i * 2] =
                            (uint32_t)uk_tls_seccomp_args[i];
                        data[5 + i * 2] = (uint32_t)
                            (uk_tls_seccomp_args[i] >> 32);
                    }
                } else {
                    data[2] = k->pc;
                    for (i = 0; i < 6; i++)
                        data[4 + i * 2] = k->reg[i];
                }
                int j;
                for (j = 0; j < s->seccomp_px[slot].nfilt; j++) {
                    uint32_t act = ukx_seccomp_eval(
                        s->seccomp_px[slot].filt[j].insns,
                        s->seccomp_px[slot].filt[j].len, data);
                    /* 多 filter: 取最严 (CVE phase20 优先级表) */
                    if (ukx_seccomp_rank(act) <
                        ukx_seccomp_rank(action))
                        action = act;
                    if (ukx_seccomp_rank(action) == 0) break;
                }
            }
            /* CVE phase15/20: 与已见祖先取最严, 不提前放行 */
            if (!found ||
                ukx_seccomp_rank(action) < ukx_seccomp_rank(best)) {
                best = action; best_strict = act_strict;
            }
            found = 1;
        }
        if (found && ukx_seccomp_rank(best) == 0) break;
        }
        if (found && ukx_seccomp_rank(best) == 0) break;
        { uk_proc *par = uk_proc_find(k, pid);
          pid = par ? par->ppid : 0; }
    }
    if (found) {
            uint32_t action = best;
            switch (action & 0xffff0000u) {
            case 0x7fff0000u: return 0;              /* ALLOW */
            case 0x7ffc0000u: return 0;              /* LOG: 放行 */
            case 0x00050000u:                        /* ERRNO */
                *out = -(int32_t)(action & 0xfff);
                if (!*out) *out = -UK_EINVAL;
                return 1;
            case 0x00030000u:                        /* TRAP */
                /* CVE phase22: siginfo 面登记 (si_code=
                 * SYS_SECCOMP/si_errno=RET_DATA/si_call_addr=
                 * svc/si_syscall/si_arch, 帧构建消费);
                 * 标准信号合并保留首个, pending 已有不覆盖。
                 * 回值 arm64 rollback = 原 arg0 (分发层置
                 * 帧 x0/result64), 非 -ENOSYS; 此处 out 仅
                 * 非分发载体回退。guest 自限, 只放行不变。 */
                if (!(p->pending & (1ull << 30))) {
                    p->sig_sys_valid = 1;
                    p->sig_sys_errno = action & 0xffffu;
                    p->sig_sys_nr = nr;
                    p->sig_sys_call = uk_tls_seccomp_args_valid
                        ? uk_tls_seccomp_ip : k->pc;
                }
                uk_sig_send(k, p, 31);               /* SIGSYS */
                /* CVE phase20: 分发层在 syscall 返回 guest 前
                 * 同步投递 (宿主实测 handler 先于返回执行),
                 * 不再迟至下一 syscall 入口。 */
                uk_tls_seccomp_trap = 1;
                *out = -UK_ENOSYS;
                return 1;
            case 0x7ff00000u:                        /* TRACE 无 tracer */
            case 0x7fc00000u:                        /* USER_NOTIF 无 supervisor */
                *out = -UK_ENOSYS;
                return 1;
            default: {                               /* KILL_* */
                /* CVE phase20: 区分 KILL_THREAD(0x0000, 只杀
                 * 本线程) 与 KILL_PROCESS(0x8000, 杀全进程)。
                 * CVE phase22: STRICT 违规同线程档但
                 * SIGKILL 137 (seccomp(2); 宿主 strict 安装
                 * 因既有 filter EINVAL, 语义按 man 钉版)。
                 * 范围经 uk_tls_seccomp_kill 交分发层。 */
                uk_tls_seccomp_kill = best_strict ? 1 :
                    (action & 0xffff0000u) == 0x80000000u ? 2 : 1;
                uk_tls_halted = 1;
                uk_tls_exitcode = best_strict ? 128 + 9 : 128 + 31;
                if (uk_tls_seccomp_kill == 2 &&
                    k->mm_owner == 1000) {
                    k->halted = 1; k->exitcode = 128 + 31;
                }
                *out = -UK_ENOSYS;
                return 1; }
            }
    }
    return 0;
}

/* phase53: SETVAL/SETALL/IPC_RMID 清 SEM_UNDO adj
 * (宿主实测: SETVAL 后子进程退出不再回滚; num<0 清整组) */
static void ukx_semundo_clear(uk_extra_state *s, int semid, int num) {
    int i;
    for (i = 0; i < UK_NSEMUNDO; i++)
        if (s->semundo[i].used && s->semundo[i].semid == semid &&
            (num < 0 || s->semundo[i].num == num)) {
            s->semundo[i].used = 0;
            s->semundo[i].adj = 0; /* phase54: 防槽位复用陈旧 adj */
        }
}
/* ---- semop 原子尝试 (阻塞重放/waiter 共用) ---- */
static int32_t ukx_sem_try(uk_kernel *k, int semid, uint32_t sembuf,
                           uint32_t nsops, uint32_t pid,
                           const uint8_t *mem) {
    uk_extra_state *s = uk_extra(k); uint32_t i;
    int sim[32]; int adjsim[32]; int can = 1;
    uint8_t adjhave[32]; uint8_t adjneed[32]; /* phase54 表满面 */
    if (semid < 0 || semid >= UK_NSEM || !s->sem[semid].used)
        return -UK_EINVAL;
    if (!nsops || nsops > 32) return -UK_EINVAL;
    if (sembuf > UK_MEM || nsops * 6u > UK_MEM - sembuf)
        return -UK_EFAULT;
    memcpy(sim, s->sem[semid].val, sizeof(sim));
    /* phase53 SEMAEM: adj 累计模拟起点 = 本进程既有 adj */
    memset(adjsim, 0, sizeof(adjsim));
    memset(adjhave, 0, sizeof(adjhave));
    memset(adjneed, 0, sizeof(adjneed));
    { int j;
      for (j = 0; j < UK_NSEMUNDO; j++)
          if (s->semundo[j].used && s->semundo[j].pid == pid &&
              s->semundo[j].semid == semid &&
              s->semundo[j].num >= 0 && s->semundo[j].num < 32) {
              adjsim[s->semundo[j].num] = s->semundo[j].adj;
              adjhave[s->semundo[j].num] = 1;
          } }
    for (i = 0; i < nsops; i++) {
        uint16_t num; int16_t op; uint16_t fl;
        memcpy(&num, mem + sembuf + i * 6, 2);
        memcpy(&op, mem + sembuf + i * 6 + 2, 2);
        memcpy(&fl, mem + sembuf + i * 6 + 4, 2);
        if (num >= s->sem[semid].nsems) return -UK_EINVAL;
        if (op < 0 && sim[num] < -op) can = 0;
        if (op == 0 && sim[num] != 0) can = 0;
        sim[num] += op;
        /* phase52 SEMVMX: 累计超 32767 ERANGE; 顺序相关
         * (宿主实测: 先阻塞后溢出回 EAGAIN 阻塞面,
         * 先溢出回 ERANGE), 故仅 can 仍真时报溢出。 */
        if (can && sim[num] > 32767) return -UK_ERANGE;
        /* phase53 SEMAEM=32767: SEM_UNDO adj 累计绝对值
         * 超限 ERANGE 整组原子不变 (宿主多进程实测:
         * 他进程补值后同进程再 -20000 undo 使 adj 达
         * 40000 回 ERANGE; SETVAL 会清 adj 故单进程
         * 探不到)。顺序口径同 phase52: 仅 can 时报。 */
        if (fl & 0x1000) {
            if (op) adjneed[num] = 1;
            adjsim[num] -= op;
            if (can && (adjsim[num] > 32767 ||
                        adjsim[num] < -32767))
                return -UK_ERANGE;
        }
    }
    /* phase54: semundo 表满新 adj 此前静默丢弃假成功。
     * Linux semop(2): undo 结构分配失败回 ENOMEM 整组不执行;
     * undo 分配先于阻塞判定, 故 ENOMEM 先于 EAGAIN。
     * 既有条目不占新槽; 多 op 同 num 只需一槽。 */
    { int j, freecnt = 0, neednew = 0;
      for (j = 0; j < 32; j++)
          if (adjneed[j] && !adjhave[j]) neednew++;
      if (neednew) {
          for (j = 0; j < UK_NSEMUNDO; j++)
              if (!s->semundo[j].used) freecnt++;
          if (neednew > freecnt) return -UK_ENOMEM;
      } }
    if (!can) return -UK_EAGAIN;
    for (i = 0; i < nsops; i++) {
        uint16_t num; int16_t op; uint16_t fl;
        memcpy(&num, mem + sembuf + i * 6, 2);
        memcpy(&op, mem + sembuf + i * 6 + 2, 2);
        memcpy(&fl, mem + sembuf + i * 6 + 4, 2);
        s->sem[semid].val[num] += op;
        if ((fl & 0x1000) && op) { /* SEM_UNDO 登记 */
            int j;
            for (j = 0; j < UK_NSEMUNDO; j++)
                if (s->semundo[j].used && s->semundo[j].pid == pid &&
                    s->semundo[j].semid == semid &&
                    s->semundo[j].num == num) break;
            if (j == UK_NSEMUNDO) {
                for (j = 0; j < UK_NSEMUNDO; j++)
                    if (!s->semundo[j].used) break;
                /* phase54: 新槽 adj 清零, 防复用叠加陈旧 adj
                 * (旧实现退出回滚把 val 推错, 实测 100->130) */
                if (j < UK_NSEMUNDO) s->semundo[j].adj = 0;
            }
            if (j < UK_NSEMUNDO) {
                s->semundo[j].used = 1; s->semundo[j].pid = pid;
                s->semundo[j].semid = semid; s->semundo[j].num = num;
                s->semundo[j].adj -= op;
            }
        }
    }
    s->sem[semid].last_pid = pid;
    s->sem[semid].otime = ukx_wall_sec(k); /* phase49 */
    return 0;
}
/* distro phase76: waiter 完成面 prot 检查 (phase72 登记缺口)。
 * 登记后 sibling 线程 mprotect/munmap 缓冲, servicer 上下文
 * k->maps 非等待方 mm, 旧面照写照消费。等待方 mm 取:
 * mm_owner==waiter pid (sibling 发) 用 k 当前 maps/pg_state;
 * 否则 (跨进程发, switch 时已 save) 用 proc 保存态
 * mm_maps/mm_pg。EFAULT 不消费, 换可写缓冲可再收。 */
static int uk_waiter_mem_check(uk_kernel *k, uk_waiter *w,
                               uint32_t addr, uint32_t len,
                               int access) {
    uk_mmap_region *maps; uint8_t *pg; uint32_t end, a;
    if (!len) return addr <= UK_MEM ? 0 : 11;
    if (addr == 0 && (access & 3)) return 11;
    if (addr >= UK_MEM || len > UK_MEM - addr) return 11;
    if (k->mm_owner == w->pid) { maps = k->maps; pg = k->pg_state; }
    else {
        uk_proc *pr = uk_proc_by_pid(k, w->pid);
        if (!pr || !pr->mm_maps) return 11;
        maps = pr->mm_maps; pg = pr->mm_pg;
    }
    end = addr + len;
    for (a = addr; a < end; ) {
        uint32_t pg_end = (a & ~(UK_PG - 1)) + UK_PG; int i;
        uk_mmap_region *r = NULL;
        if (pg_end > end) pg_end = end;
        if (pg && pg[a / UK_PG] == 2) return 11;
        for (i = 0; i < UK_NMAP; i++)
            if (maps[i].used && a >= maps[i].addr &&
                a - maps[i].addr < maps[i].len) { r = &maps[i]; break; }
        if (r) {
            if ((access & 1) && !(r->prot & 3)) return 11;
            if ((access & 2) && !(r->prot & 2)) return 11;
            if (uk_region_bus(k, r, a)) return 7;
            if (pg_end > r->addr + r->len) pg_end = r->addr + r->len;
        }
        a = pg_end;
    }
    return 0;
}
/* ---- SysV msg 单次尝试 (阻塞重放/waiter 共用, phase71) ----
 * 满/空无匹配回 -EAGAIN 哨兵 (调用方按 IPC_NOWAIT 译
 * EAGAIN/ENOMSG 或登记 kind13 阻塞); 队列已删回 -EIDRM。
 * flags: IPC_NOWAIT 04000 MSG_NOERROR 010000 MSG_EXCEPT
 * 020000 MSG_COPY 040000 (旧面 EXCEPT 误用 NOERROR 位、
 * COPY 照常消费, 本轮一并修正)。mem 为调用方/等待方 mm。 */
static int32_t ukx_msg_try(uk_kernel *k, int idx, int is_recv,
                           uint32_t buf, uint32_t len, int64_t msgtyp,
                           uint32_t flags, uint32_t pid, uint8_t *mem,
                           int prot_check, uk_waiter *w) {
    uk_extra_state *s = uk_extra(k);
    if (idx < 0 || idx >= UK_NMSGQ || !s->msgq[idx].used)
        return -UKX_EIDRM;
    if (!is_recv) {
        int64_t type;
        if (buf > UK_MEM || 8u + len > UK_MEM - buf) return -UK_EFAULT;
        /* phase76: waiter 发送面登记后缓冲被改 PROT_NONE 同查读面 */
        if (prot_check == 2 && uk_waiter_mem_check(k, w, buf, 8u + len, 1))
            return -UK_EFAULT;
        memcpy(&type, mem + buf, 8);
        if (type < 1) return -UK_EINVAL;
        if (s->msgq[idx].nmsg >= UK_NMSGQMSG ||
            s->msgq[idx].cbytes + len > s->msgq[idx].qbytes)
            return -UK_EAGAIN; /* 满: 阻塞哨兵 */
        { uint32_t pos = s->msgq[idx].nmsg;
          s->msgq[idx].msg[pos].data = (uint8_t *)xmalloc(len ? len : 1);
          s->msgq[idx].msg[pos].type = type;
          s->msgq[idx].msg[pos].len = len;
          memcpy(s->msgq[idx].msg[pos].data, mem + buf + 8, len);
          s->msgq[idx].nmsg++; }
        s->msgq[idx].cbytes += len;
        s->msgq[idx].lspid = pid;
        s->msgq[idx].stime = ukx_wall_sec(k);
        return 0;
    }
    { uint32_t i; int found = -1;
      for (i = 0; i < s->msgq[idx].nmsg; i++) {
          int64_t t = s->msgq[idx].msg[i].type;
          int match = msgtyp == 0 || (msgtyp > 0 &&
              ((flags & 020000u) ? t != msgtyp : t == msgtyp)) ||
              (msgtyp < 0 && t <= -msgtyp);
          if (match) {
              if (msgtyp < 0 && found >= 0 &&
                  s->msgq[idx].msg[found].type <= t) continue;
              found = (int)i;
              if (msgtyp >= 0) break;
          }
      }
      if (found < 0) return -UK_EAGAIN; /* 无匹配: 阻塞哨兵 */
      if (s->msgq[idx].msg[found].len > len && !(flags & 010000u))
          return -UKX_E2BIG;
      { uint32_t n = s->msgq[idx].msg[found].len;
        if (n > len) n = len;
        /* phase72: copy-out 写保护面 (旧面只查边界, RO/NULL/
         * 空洞照写照消费消息真丢)。prot_check 仅入口/重放
         * 面 (k->maps 为调用方 mm); waiter 完成面在 servicer
         * 上下文 maps 非等待方, 靠登记前入口预查, 不在此查。
         * EFAULT 不消费, 换可写缓冲可再收。 */
        if (prot_check == 1 && uk_mem_check(k, buf, 8u + n, 2))
            return -UK_EFAULT;
        if (prot_check == 2 &&
            uk_waiter_mem_check(k, w, buf, 8u + n, 2))
            return -UK_EFAULT;
        if (buf > UK_MEM || 8u + n > UK_MEM - buf) return -UK_EFAULT;
        memcpy(mem + buf, &s->msgq[idx].msg[found].type, 8);
        memcpy(mem + buf + 8, s->msgq[idx].msg[found].data, n);
        if (!(flags & 040000u)) { /* MSG_COPY 只窥不消费 */
            s->msgq[idx].cbytes -= s->msgq[idx].msg[found].len;
            s->msgq[idx].lrpid = pid;
            s->msgq[idx].rtime = ukx_wall_sec(k);
            free(s->msgq[idx].msg[found].data);
            memmove(&s->msgq[idx].msg[found],
                    &s->msgq[idx].msg[found + 1],
                    (s->msgq[idx].nmsg - found - 1) *
                    sizeof(s->msgq[idx].msg[0]));
            s->msgq[idx].nmsg--;
            s->msgq[idx].msg[s->msgq[idx].nmsg].data = NULL;
            s->msgq[idx].msg[s->msgq[idx].nmsg].type = 0;
            s->msgq[idx].msg[s->msgq[idx].nmsg].len = 0;
        }
        return (int32_t)n; } }
}
/* ---- AIO 完成收集 (io_getevents/waiter 共用) ---- */
static int32_t ukx_aio_collect(uk_kernel *k, int idx, uint32_t min_nr,
                               uint32_t max_nr, uint32_t events,
                               uint8_t *mem, int prot_check,
                               uk_waiter *w) {
    uk_extra_state *s = uk_extra(k); uint32_t i, n;
    if (idx < 0 || idx >= UK_NAIO || !s->aio[idx].used) return -UK_EINVAL;
    n = max_nr < (uint32_t)s->aio[idx].qlen ? max_nr
                                             : (uint32_t)s->aio[idx].qlen;
    if (n < min_nr) return -UK_EAGAIN;
    /* phase72: events copy-out 写保护面同 msgrcv (旧面只查
     * 边界, RO 照写照消费事件真丢); EFAULT 不消费。 */
    if (prot_check == 1 && n && uk_mem_check(k, events, n * 32u, 2))
        return -UK_EFAULT;
    if (prot_check == 2 && n &&
        uk_waiter_mem_check(k, w, events, n * 32u, 2))
        return -UK_EFAULT;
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
        s->aio[idx].qhead = (h + 1) % UK_NAIOQ;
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
                                    w->buf, w->mem, 2, w);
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
    if (w->kind == 13) { /* SysV msg 阻塞完成 (phase71) */
        int32_t r = ukx_msg_try(k, w->obj, !!(w->options & 0x80000000u),
                                w->buf, w->len, w->wait_pid,
                                w->options & 0x7fffffffu, w->pid, w->mem,
                                2, w); /* phase76 waiter 面 prot 查 */
        if (r == -UK_EAGAIN) return 0;
        *result = r; /* 含队列已删 -EIDRM */
        return 1;
    }
    if (w->kind == 12) { /* POSIX mq 阻塞完成 (sibling 线程面) */
        uk_extra_state *s = uk_extra(k); int idx = w->obj;
        if (idx < 0 || idx >= UK_NMQ || !s->mq[idx].used) return 0;
        if (w->options & 0x80000000u) { /* receive */
            uint32_t i, best = 0, len;
            if (!s->mq[idx].nmsg) return 0;
            for (i = 1; i < s->mq[idx].nmsg; i++)
                if (s->mq[idx].msg[i].prio > s->mq[idx].msg[best].prio)
                    best = i;
            len = s->mq[idx].msg[best].len;
            /* phase76: mq waiter 同形, 登记后缓冲改 RO/munmap
             * 回 EFAULT 不消费 (含 prio 出参面) */
            if (uk_waiter_mem_check(k, w, w->buf, len, 2) ||
                (w->status_addr &&
                 uk_waiter_mem_check(k, w, w->status_addr, 4, 2))) {
                *result = -UK_EFAULT; return 1;
            }
            memcpy(w->mem + w->buf, s->mq[idx].msg[best].data, len);
            if (w->status_addr) {
                uint32_t pr = s->mq[idx].msg[best].prio;
                memcpy(w->mem + w->status_addr, &pr, 4);
            }
            free(s->mq[idx].msg[best].data);
            memmove(&s->mq[idx].msg[best], &s->mq[idx].msg[best + 1],
                    (s->mq[idx].nmsg - best - 1) *
                    sizeof(s->mq[idx].msg[0]));
            s->mq[idx].nmsg--;
            s->mq[idx].msg[s->mq[idx].nmsg].data = NULL;
            *result = (int32_t)len;
            return 1;
        }
        if (s->mq[idx].nmsg >= s->mq[idx].maxmsg) return 0;
        if (uk_waiter_mem_check(k, w, w->buf, w->len, 1)) {
            *result = -UK_EFAULT; return 1;
        }
        { uint32_t pos = s->mq[idx].nmsg;
          s->mq[idx].msg[pos].data = (uint8_t *)xmalloc(w->len ? w->len : 1);
          s->mq[idx].msg[pos].prio = w->options & 31u;
          s->mq[idx].msg[pos].len = w->len;
          memcpy(s->mq[idx].msg[pos].data, w->mem + w->buf, w->len);
          s->mq[idx].nmsg++; }
        *result = 0;
        return 1;
    }
    return 0;
}
static void uk_extra_on_proc_exit(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i;
    ukx_acct_on_exit(k, pid);
    for (i = 0; i < 512; i++)
        if (s->rseq[i].used && s->rseq[i].pid == pid)
            s->rseq[i].used = 0;
    /* RSEQ-TIMEOUT-fix: itimer/POSIX timer 随进程退出清,
     * 防 pid 复用后新进程收到旧 timer 信号。 */
    { int ti = ukx_itimer_slot(s, pid, 0);
      if (ti >= 0) memset(&s->itimer[ti], 0, sizeof(s->itimer[ti])); }
    for (i = 0; i < UK_NTIMER; i++)
        if (s->timers[i].used && s->timers[i].pid == pid)
            s->timers[i].used = 0;
    for (i = 0; i < UK_NMSEAL; i++)
        if (s->mseal[i].used && s->mseal[i].pid == pid)
            s->mseal[i].used = 0;
    for (i = 0; i < UK_NSEMUNDO; i++) { /* SEM_UNDO 回滚 */
        if (s->semundo[i].used && s->semundo[i].pid == pid) {
            int id = s->semundo[i].semid;
            if (id >= 0 && id < UK_NSEM && s->sem[id].used) {
                int nv = s->sem[id].val[s->semundo[i].num] +
                         s->semundo[i].adj;
                /* phase53: 回滚双向钳 0..32767 (宿主实测
                 * val32767+adj20000 退出后仍 32767) */
                s->sem[id].val[s->semundo[i].num] =
                    nv < 0 ? 0 : (nv > 32767 ? 32767 : nv);
            }
            s->semundo[i].used = 0;
            s->semundo[i].adj = 0; /* phase54: 防复用陈旧 adj */
        }
    }
    for (i = 0; i < UK_NSHMATT; i++) /* shm detach 记账 */
        if (s->shmatt[i].used && s->shmatt[i].pid == pid) {
            int id = s->shmatt[i].shmid;
            s->shmatt[i].used = 0;
            if (id >= 0 && id < UK_NSHM && s->shm[id].used) {
                if (s->shm[id].nattch > 0) s->shm[id].nattch--;
                s->shm[id].dtime = ukx_wall_sec(k); /* phase49 */
                s->shm[id].lpid = pid;
                if (s->shm[id].destroyed && !s->shm[id].nattch) {
                    if (s->shm[id].file >= 0)
                        k->files[s->shm[id].file].used = 0;
                    s->shm[id].used = 0;
                }
            }
        }
    for (i = 0; i < UK_NSECCOMP_PX; i++) /* seccomp 登记清理 */
        if (s->seccomp_px[i].used && s->seccomp_px[i].pid == pid) {
            int j;
            for (j = 0; j < s->seccomp_px[i].nfilt; j++)
                free(s->seccomp_px[i].filt[j].insns);
            memset(&s->seccomp_px[i], 0, sizeof(s->seccomp_px[i]));
        }
}
/* ---- 新 fd kind 的 write/ioctl 面 ---- */
/* distro phase70: mq abs_timeout 校验 + 阻塞登记。
 * abs 为 CLOCK_REALTIME 绝对时刻 (guest 墙钟含 wall_off 同源);
 * 返回 0 并填剩余 ms (-1 无超时), 或 -EINVAL/-EFAULT/-ETIMEDOUT。 */
static int32_t ukx_mq_abs(uk_kernel *k, uint32_t abs_addr,
                          int64_t *remain_ms) {
    int64_t sec, nsec, deadline, now; struct timespec ts;
    *remain_ms = -1;
    if (!abs_addr) return 0;
    if (uk_mem_check(k, abs_addr, 16, 1)) return -UK_EFAULT;
    memcpy(&sec, k->mem + abs_addr, 8);
    memcpy(&nsec, k->mem + abs_addr + 8, 8);
    if (sec < 0 || nsec < 0 || nsec >= 1000000000ll) return -UK_EINVAL;
    deadline = sec > (int64_t)4e12 ? (int64_t)4e18
               : sec * 1000000000ll + nsec;
    clock_gettime(CLOCK_REALTIME, &ts);
    uk_adj_integrate(k); /* phase31: 墙钟速率同源 */
    now = (int64_t)ts.tv_sec * 1000000000ll + ts.tv_nsec + k->wall_off_ns;
    if (deadline <= now) return -UK_ETIMEDOUT;
    *remain_ms = (deadline - now + 999999ll) / 1000000ll;
    return 0;
}
static int32_t ukx_mq_block(uk_kernel *k, uint32_t fd, int idx,
                            int is_recv, uint32_t buf, uint32_t len,
                            uint32_t prio_or_ptr, int64_t remain_ms) {
    if (k->fds[fd].flags & 0x800u) return -UK_EAGAIN; /* O_NONBLOCK */
    k->block_req.kind = 12; k->block_req.obj = idx;
    k->block_req.buf = buf; k->block_req.len = len;
    k->block_req.options = is_recv ? 0x80000000u : (prio_or_ptr & 31u);
    k->block_req.status_addr = is_recv ? prio_or_ptr : 0;
    k->block_req.timeout_ms = remain_ms;
    return -UK_EAGAIN;
}
static int32_t uk_extra_waiter_timeout(uk_kernel *k, uk_waiter *w) {
    uk_extra_state *s = uk_extra(k);
    if (w->kind == 10) /* AIO 超时回已集数 */
        return ukx_aio_collect(k, w->obj, 0, w->len, w->buf, w->mem, 2, w);
    if (w->kind == 12) /* mq abs_timeout 到期 */
        return -UK_ETIMEDOUT;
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
    case UK_FD_INOTIFY:
        if (cmd == 0x541bu) { /* FIONREAD: 事件字节数 */
            uk_extra_state *s = uk_extra(k); uint8_t v[4];
            uint32_t bytes = 0; int i;
            if (f->obj < 0 || f->obj >= UK_NINOTIFY ||
                !s->inotify[f->obj].used) return -UK_EBADF;
            ukx_inotify_scan(k, f->obj);
            for (i = 0; i < s->inotify[f->obj].qlen; i++) {
                int h = (s->inotify[f->obj].qhead + i) % UK_NINOTIFYQ;
                uint32_t nl =
                    (uint32_t)strlen(s->inotify[f->obj].q[h].name);
                bytes += 16 + (nl ? (nl + 1 + 3) & ~3u : 0);
            }
            uk_put32(v, 0, bytes);
            return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
        }
        return -UK_ENOTTY;
    case UK_FD_FANOTIFY:
        if (cmd == 0x541bu) { /* FIONREAD: 事件字节数 */
            uk_extra_state *s = uk_extra(k); uint8_t v[4];
            if (f->obj < 0 || f->obj >= UK_NFAN ||
                !s->fan[f->obj].used) return -UK_EBADF;
            ukx_fan_scan(k, f->obj);
            uk_put32(v, 0, (uint32_t)s->fan[f->obj].qlen * 24);
            return vm_write(k, arg, v, 4) ? -UK_EFAULT : 0;
        }
        return -UK_ENOTTY;
    case UK_FD_IOURING:
        if (cmd == 0x541bu) {
            uk_extra_state *s = uk_extra(k); uint8_t v[4];
            uint32_t avail = 0;
            if (f->obj >= 0 && f->obj < UK_NURING && s->uring[f->obj].cq_ring)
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
    for (i = 0; i < UK_NINOTIFY; i++)
        if (s->inotify[i].used) ukx_inotify_scan(k, i);
    for (i = 0; i < UK_NFAN; i++)
        if (s->fan[i].used) ukx_fan_scan(k, i);
    in_scan = 0;
}
/* ---- phase21 + RSEQ-TIMEOUT-fix: rseq 注册面 (293) ----
 * rseq(2) 口径: 每线程一份注册, EBUSY 只针对本线程; glibc
 * 主线程启动 + 每 pthread 创建各注册自己的 TLS 区, 线程退出
 * 注销 (主线程靠进程退出隐式注销)。旧按 pid 分槽致第二线程
 * 恒 EBUSY, glibc 对非 ENOSYS 失败 __libc_fatal (DU1 curl
 * resolver 线程)。单 CPU 画像: cpu_id/node_id/mm_cid 恒 0
 * 真值; rseq_cs 置 0。临界区 abort 语义未建模 (登记): 调度
 * 切换只在 svc 边界, guest rseq_cs 非空时不做 abort 重定向。
 * 当前 tid 经 uk_tls_tid (svc 入口按 ctx->tid 置); VM/JNI 等
 * 无线程 ctx 路径 tid 退化为 pid (主线程形)。 */
static int32_t ukx_rseq(uk_kernel *k, uint32_t addr, uint32_t len,
                        uint32_t flags, uint32_t sig, uk_proc *p) {
    uk_extra_state *s = uk_extra(k); int i, slot = -1;
    uint32_t tid = (uk_tls_pid == p->pid && uk_tls_tid)
                       ? uk_tls_tid : p->pid;
    if (flags & ~1u) return -UK_EINVAL;
    for (i = 0; i < 512; i++) {
        if (s->rseq[i].used && s->rseq[i].tid == tid) slot = i;
    }
    if (flags & 1u) { /* RSEQ_FLAG_UNREGISTER */
        if (slot < 0 || s->rseq[slot].addr != addr ||
            s->rseq[slot].len != len)
            return -UK_EINVAL;
        if (s->rseq[slot].sig != sig) return -UK_EPERM; /* man 口径 */
        s->rseq[slot].used = 0;
        return 0;
    }
    if (len < 32 || (addr & 31u)) return -UK_EINVAL;
    if (uk_mem_check(k, addr, len < 64 ? len : 64, 2)) return -UK_EFAULT;
    if (slot >= 0) return -UK_EBUSY; /* 本线程已注册 */
    for (i = 0; i < 512; i++) if (!s->rseq[i].used) { slot = i; break; }
    if (slot < 0) return -UK_ENOSPC;
    s->rseq[slot].used = 1; s->rseq[slot].pid = p->pid;
    s->rseq[slot].tid = tid;
    s->rseq[slot].addr = addr; s->rseq[slot].len = len;
    s->rseq[slot].sig = sig;
    { uint8_t v[32]; memset(v, 0, sizeof(v));
      /* cpu_id_start@0, cpu_id@4, rseq_cs@8, flags@16,
       * node_id@20, mm_cid@24 全 0 (单 CPU/单 node) */
      if (vm_write(k, addr, v, 32)) {
          s->rseq[slot].used = 0;
          return -UK_EFAULT;
      } }
    return 0;
}
/* 线程退出隐式注销 (glibc 主线程不显式注销; raw clone 线程
 * exit(93) 亦然): 只清本 tid 槽, 不动同进程其它线程。 */
static void uk_extra_on_thread_exit(uk_kernel *k, uint32_t tid) {
    uk_extra_state *s = uk_extra(k); int i, j;
    for (i = 0; i < 512; i++)
        if (s->rseq[i].used && s->rseq[i].tid == tid)
            s->rseq[i].used = 0;
    /* CVE phase17: 本 tid seccomp 槽随线程消亡 (组槽 tid=0
     * 与兄弟槽不动; tid 全局唯一不误清他进程)。 */
    for (i = 0; i < UK_NSECCOMP_PX; i++)
        if (s->seccomp_px[i].used && tid &&
            s->seccomp_px[i].tid == tid) {
            for (j = 0; j < s->seccomp_px[i].nfilt; j++)
                free(s->seccomp_px[i].filt[j].insns);
            memset(&s->seccomp_px[i], 0, sizeof(s->seccomp_px[i]));
        }
}
/* exec 成功点清理: rseq 注册随旧 mm 消亡 (新镜像主线程重新
 * 注册, 同 pid/tid 不得撞 EBUSY), POSIX timer 删除; itimer
 * 跨 exec 保留 (Linux 口径, timeout 自 exec 场景靠此)。 */
static void uk_extra_on_exec(uk_kernel *k, uint32_t pid) {
    uk_extra_state *s = uk_extra(k); int i;
    for (i = 0; i < 512; i++)
        if (s->rseq[i].used && s->rseq[i].pid == pid)
            s->rseq[i].used = 0;
    for (i = 0; i < UK_NTIMER; i++)
        if (s->timers[i].used && s->timers[i].pid == pid)
            s->timers[i].used = 0;
}
/* ---- phase21: mseal 密封检查 (munmap/mprotect/mremap 共用) ---- */
static int ukx_mseal_check(uk_kernel *k, uint32_t addr, uint32_t len) {
    uk_extra_state *s = uk_extra(k); int i;
    uint32_t pid = uk_cur_proc(k)->pid;
    for (i = 0; i < UK_NMSEAL; i++)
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
    for (i = 0; i < UK_NQUOTA; i++) {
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
        if (!uk_mount_live(k, &k->mounts[i])) continue;
        out[n].id = 100 + (uint64_t)i;
        out[n].source = k->mounts[i].is_tmpfs ? "tmpfs"
                                              : "bind"; /* EXEC-PATH-fix 同 mounts */
        out[n].point = k->mounts[i].guest;
        out[n].fstype = k->mounts[i].fstype;
        out[n].readonly = k->mounts[i].readonly;
        n++;
    }
    return n;
}
static int uk_extra_handles(uint32_t nr);
/* guest phase26: mount API 家族同 phase25 mount 口径:
 * guest mount ns 为自有 userns 模型, 非 root ns 内面维持
 * 放行; euid0 已 capset 清 effective 者显式放弃特权,
 * 须 CAP_SYS_ADMIN(21) effective。SELinux 只放行不变。 */
static int uk_mountapi_denied(uk_proc *p) {
    return p->euid == 0 && !uk_has_cap(p, 21);
}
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
        int i, w;
        if (a0 & ~0x80800u) return -UK_EINVAL;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase11 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NINOTIFY; i++) if (!s->inotify[i].used) break;
        if (i == UK_NINOTIFY) return -UK_ENOSPC;
        for (w = 0; w < UK_NWATCH; w++)
            ukx_child_free(&s->inotify[i].watch[w].child, &s->inotify[i].watch[w].child_cap);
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
        /* intercept phase29: inotify_add_watch 此前零决策。
         * 真内核 security_path_notify(path, mask, INODE)
         * -> selinux file/dir:watch 基线, mask 含读事件
         * (IN_ACCESS/IN_CLOSE_NOWRITE) 加 watch_reads。
         * 存在性/ONLYDIR 校验全过后、已有 watch 更新前
         * 评估 (真内核更新面同样经钩子); 校验失败不
         * 决策。统一试走最好只放行, 结果不变。 */
        { char lab[128]; const char *wp[2]; int nw = 0;
          wp[nw++] = "watch";
          if (a2 & 0x11u) wp[nw++] = "watch_reads";
          uk_secore_label_for_mpath(k, mpath, lab, sizeof(lab));
          uk_secore_obj_hook(k, lab,
              ukx_path_is_dir(k, mpath) ? "dir" : "file",
              wp, nw, "inotify_add_watch"); }
        for (w = 0; w < UK_NWATCH; w++)
            if (s->inotify[idx].watch[w].wd &&
                !strcmp(s->inotify[idx].watch[w].path, mpath)) {
                s->inotify[idx].watch[w].mask = a2;
                return s->inotify[idx].watch[w].wd;
            }
        for (w = 0; w < UK_NWATCH; w++)
            if (!s->inotify[idx].watch[w].wd) break;
        if (w == UK_NWATCH) return -UK_ENOSPC;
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
            s->inotify[idx].watch[w].xfp =
                ukx_xattr_fp(k, mpath, fi); /* phase25 */
            s->inotify[idx].watch[w].mod_gen =
                k->files[fi].mod_gen; /* phase26 */
            s->inotify[idx].watch[w].attr_gen =
                k->files[fi].attr_gen;
        }
        s->inotify[idx].watch[w].is_dir = ukx_path_is_dir(k, mpath);
        if (s->inotify[idx].watch[w].is_dir)
            s->inotify[idx].watch[w].nchild =
                ukx_collect_children(k, mpath,
                    &s->inotify[idx].watch[w].child,
                    &s->inotify[idx].watch[w].child_cap);
        return s->inotify[idx].watch[w].wd; }
    case 28: { /* inotify_rm_watch(fd, wd) */
        int idx, w;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_INOTIFY) return -UK_EBADF;
        idx = k->fds[a0].obj;
        for (w = 0; w < UK_NWATCH; w++)
            if (s->inotify[idx].watch[w].wd == (int)a1) {
                ukx_inotify_push(k, idx, (int)a1, 0x8000, 0, "");
                s->inotify[idx].watch[w].wd = 0;
                s->inotify[idx].watch[w].nchild = 0;
                ukx_child_free(&s->inotify[idx].watch[w].child, &s->inotify[idx].watch[w].child_cap);
                return 0;
            }
        return -UK_EINVAL; }
    /* ---- ioprio 30/31 ---- */
    case 30: case 31: {
        int pi; uk_proc *tq = p;
        if (a0 < 1 || a0 > 3) return -UK_EINVAL; /* BA2 which */
        /* rootfs-boot phase12: which=PROCESS who 按调用者
         * 视图反查并真作用目标 (此前忽略 who 恒作用自身、
         * 坏 who 假成功, ns 内全局号可达); 组/用户面
         * 近似自身登记不变 */
        if (a0 == 1 && a1) {
            tq = uk_pid_param_target(k, p, a1);
            if (!tq) return -UK_ESRCH;
        }
        pi = ukx_px(k, tq->pid);
        if (pi < 0) return -UK_ENOSPC;
        if (nr == 31) return s->px[pi].ioprio;
        if ((a2 >> 13) > 3) return -UK_EINVAL; /* class */
        /* intercept-coverage phase12: ioprio_set 此前无决策点;
         * 真内核 security_task_setioprio -> process:setnice
         * 评估目标上下文。which=1 who=pid 解析目标, 组/用户
         * 面目标集近似自身登记。统一试全部走最好: allow
         * 直通不记 FINDING, would-deny 模拟档记 FINDING
         * granted=1, 只放行结果不变。现行策略 process 类
         * 无 setnice 权限面, perm-absent FINDING 为预期,
         * 补权限属策略线未冒充直通。 */
        uk_secore_proc_hook(k, tq, "setnice", "ioprio_set");
        s->px[pi].ioprio = (int)a2;
        return 0; }
    case 33: { /* mknodat(dirfd, path, mode, dev) */
        int32_t fi; uint32_t type = a2 & 0170000u;
        e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
        if (e) return e;
        { uint64_t ln = type == 0020000u ? (1ull << 6) :   /* MAKE_CHAR */
                        type == 0040000u ? (1ull << 7) :   /* MAKE_DIR */
                        type == 0010000u ? (1ull << 10) :  /* MAKE_FIFO */
                        type == 0060000u ? (1ull << 11) :  /* MAKE_BLOCK */
                        type == 0140000u ? (1ull << 9) :   /* MAKE_SOCK */
                                           (1ull << 8);     /* MAKE_REG */
          int le = uk_landlock_mpath_check(k, mpath, ln);
          if (le) return le; } /* phase22 landlock 强制 */
        { int re_ = uk_mount_ro_check_mpath(k, mpath);
          if (re_) return re_; } /* boot phase5 ro EROFS */
        if (uk_file_find(k, mpath) >= 0) return -UK_EEXIST;
        if (type && type != 0100000u && type != 0040000u &&
            type != 0010000u && type != 0020000u &&
            type != 0060000u && type != 0140000u)
            return -UK_EINVAL;
        /* distro phase74: 父目录须存在 (旧面 /no/x 假成功造
         * 孤儿节点)、下层既有条目 EEXIST (同 symlinkat 面);
         * dev 号真存 rdev (旧面丢弃, stat rdev 恒 0)。 */
        { char par[UK_PATH_CAP]; const char *sl = strrchr(mpath, '/');
          if (sl && sl != mpath) {
              int32_t pf;
              snprintf(par, sizeof(par), "%.*s",
                       (int)(sl - mpath), mpath);
              pf = uk_file_find(k, par);
              if (pf >= 0 &&
                  (k->files[pf].mode & 0170000u) != 0040000u)
                  return -UK_ENOTDIR;
              if (pf < 0 && !uk_persist_lower_exists(k, par) &&
                  !uk_synth_exists(k, par))
                  return -UK_ENOENT;
          } }
        if (!uk_persist_whiteouted(k, mpath) &&
            uk_persist_lower_exists(k, mpath))
            return -UK_EEXIST;
        fi = uk_file_new(k, mpath, uk_label_for_path(k->pol, mpath));
        if (fi < 0) return -UK_ENOSPC;
        /* intercept phase35: mknodat 设备节点此前零决策。
         * 真内核字符/块设备节点须 CAP_MKNOD ->
         * capability:mknod; FIFO/reg/dir/sock 无 cap 面
         * 不决策。校验全过成功面评估, 统一试走最好
         * 只放行, would-deny 只记 FINDING granted=1
         * 结果不变; capability 类不在现行类表
         * class-absent FINDING 为预期未冒充直通。 */
        if (type == 0020000u || type == 0060000u)
            uk_cap_hook(k, "mknod", "mknodat");
        uk_secore_fscreate_apply(k, fi);
        k->files[fi].mode = (type ? type : 0100000u) |
                            ((a2 & 0777) & ~k->umask_val);
        k->files[fi].rdev = (type == 0020000u || type == 0060000u)
                                ? a3 : 0;
        (void)uk_persist_sync_force(k, fi);
        return 0; }
    case 42: /* nfsservctl: 内核已移除, 确定 ENOSYS */
        return -UK_ENOSYS;
    case 45: { /* truncate(path, len) */
        int32_t fi; char raw[UK_PATH_CAP], gpath[UK_PATH_CAP];
        { int e_ = vm_str(k, a0, raw, sizeof(raw)); if (e_) return e_; }
        e = uk_resolve_path(k, (uint32_t)-100, raw, gpath, sizeof(gpath));
        if (e) return e;
        { int re_ = uk_mount_ro_check(k, gpath);
          if (re_) return re_; } /* boot phase5 ro EROFS */
        uk_memfs_path(k, gpath, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi < 0) fi = uk_overlay_copyup(k, gpath, mpath);
        if (fi < 0) return -UK_ENOENT;
        if ((k->files[fi].mode & 0170000u) == 0040000u)
            return -UK_EISDIR;
        /* guest phase9: truncate(path) 须写权限 (DAC 面,
         * SELinux 只放行不变)。此前不判: 他人 0600 文件可被
         * 任意 guest 清空。copy-up 条目 uid 为宿主原始值,
         * 与 phase8 open 写面同口径 (uid 映射面登记)。 */
        { int32_t de = uk_dac_check(k, fi, 2u, 0);
          if (de) return de; }
        if (a1 > UK_FILE_MAX) return -UK_EINVAL;
        if (uk_file_ensure(&k->files[fi], a1)) return -UK_ENOSPC;
        /* intercept phase38: truncate 写权限位不授写时成功
         * 依赖 CAP_DAC_OVERRIDE -> capability:dac_override,
         * 此前零决策。位面授写 (属主/组/other 任一命中类)
         * 不决策; DAC 校验失败/EISDIR/ENOENT/EINVAL 在此
         * 之前返回不决策。ftruncate 经已打开写 fd 无此面。
         * 统一试走最好只放行结果不变。 */
        { uint32_t uid_ = uk_p_fsuid(p), gid_ = uk_p_fsgid(p), bits_;
          int ing_ = gid_ == k->files[fi].gid;
          uint32_t gi_;
          for (gi_ = 0; gi_ < p->ngroups && gi_ < 32; gi_++)
              if (p->groups[gi_] == k->files[fi].gid) ing_ = 1;
          bits_ = uid_ == k->files[fi].uid
                      ? (k->files[fi].mode >> 6) & 7u
                      : ing_ ? (k->files[fi].mode >> 3) & 7u
                             : k->files[fi].mode & 7u;
          if (!(bits_ & 2u))
              uk_cap_hook(k, "dac_override", "truncate"); }
        if (a1 > k->files[fi].len)
            memset(k->files[fi].data + k->files[fi].len, 0,
                   a1 - k->files[fi].len);
        k->files[fi].len = a1;
        uk_killpriv(k, fi); /* guest phase6 */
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
        if (!a3 || (int32_t)a2 < 0 || (int32_t)a3 < 0)
            return -UK_EINVAL; /* BP1: len<=0/off<0 不假成功不膨胀 */
        if (a1 & 0x10u) return -95; /* COLLAPSE/INSERT 不建模 */
        end = a2 + a3;
        if (end < a2 || end > UK_FILE_MAX) return -UK_EINVAL;
        { /* rootfs-boot phase7: ro 挂载 fallocate (含 punch)
           * EROFS, UID0 不绕过, 参数校验 EINVAL 先行 */
          int re_ = uk_mount_ro_check_mpath(k, fl->path);
          if (re_) return re_; }
        if (a1 & 0x2u) { /* PUNCH_HOLE|KEEP_SIZE: 区间清零 */
            if (!(a1 & 0x1u)) return -UK_EINVAL;
            if (a2 < fl->len) {
                uint32_t z = end < fl->len ? end : fl->len;
                memset(fl->data + a2, 0, z - a2);
            }
            uk_killpriv(k, (int32_t)k->fds[a0].file); /* guest phase6 */
            uk_file_touch(k, (int32_t)k->fds[a0].file, 6);
            (void)uk_persist_sync_idx(k, (int32_t)k->fds[a0].file);
            return 0;
        }
        if (uk_file_ensure(fl, end)) return -UK_ENOSPC;
        if (end > fl->len) {
            memset(fl->data + fl->len, 0, end - fl->len);
            if (!(a1 & 0x1u)) fl->len = end; /* 非 KEEP_SIZE 扩长 */
        }
        uk_killpriv(k, (int32_t)k->fds[a0].file); /* guest phase6 */
        uk_file_touch(k, (int32_t)k->fds[a0].file, 6);
        (void)uk_persist_sync_idx(k, (int32_t)k->fds[a0].file);
        return 0; }
    case 58: { /* vhangup: 控制终端前台组 SIGHUP+SIGCONT */
        int i;
        /* intercept phase35: vhangup 此前零决策。真内核
         * 须 CAP_SYS_TTY_CONFIG -> capability:
         * sys_tty_config。成功面评估, 统一试走最好
         * 只放行, would-deny 只记 FINDING granted=1
         * 结果不变; class-absent FINDING 为预期。 */
        uk_cap_hook(k, "sys_tty_config", "vhangup");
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
        case 0x800001: { /* Q_SYNC */
            /* intercept phase27: Q_SYNC 无 CAP 面 (真内核
             * check_quotactl_permission 免特权) 但
             * selinux_quotactl 评 filesystem:quotamod,
             * 此前零决策 -> 自域评估, 只放行结果不变。 */
            const char *pn[1] = { "quotamod" };
            uk_secore_obj_hook(k, "", "filesystem", pn, 1,
                               "quotactl");
            return 0; }
        case 0x800002: /* Q_QUOTAON: id=format, addr=quota 文件 */
            if (id != 0 && id != 2 && id != 4) return -UK_EINVAL;
            if (nr == 60) {
                e = ukx_path(k, (uint32_t)-100, a1, mpath,
                             sizeof(mpath));
                if (e) return e;
            }
            if (s->quota_on[type]) return -UK_EBUSY;
            uk_cap_hook(k, "sys_admin", "quotactl"); /* phase14 */
            s->quota_on[type] = 1;
            return 0;
        case 0x800003: /* Q_QUOTAOFF */
            if (!s->quota_on[type]) return -UK_EINVAL;
            uk_cap_hook(k, "sys_admin", "quotactl"); /* phase14 */
            s->quota_on[type] = 0;
            return 0;
        case 0x800004: { /* Q_GETFMT */
            uint8_t v[4]; uk_put32(v, 0, 4); /* QFMT_VFS_V1 */
            /* intercept phase27: Q_GETFMT/Q_GETINFO/
             * Q_GETQUOTA 无 CAP 面但 selinux_quotactl
             * 评 filesystem:quotaget, 此前零决策;
             * 坏 addr EFAULT 不决策。 */
            const char *pn[1] = { "quotaget" };
            if (uk_mem_check(k, addr, 4, 2)) return -UK_EFAULT;
            uk_secore_obj_hook(k, "", "filesystem", pn, 1,
                               "quotactl");
            return vm_write(k, addr, v, 4) ? -UK_EFAULT : 0; }
        case 0x800005: { /* Q_GETINFO: if_dqinfo 24B */
            uint8_t v[24]; memset(v, 0, sizeof(v));
            const char *pn[1] = { "quotaget" }; /* phase27 */
            if (uk_mem_check(k, addr, 24, 2)) return -UK_EFAULT;
            uk_secore_obj_hook(k, "", "filesystem", pn, 1,
                               "quotactl");
            ukx_put64(v, 0, s->quota_bgrace);
            ukx_put64(v, 8, s->quota_igrace);
            uk_put32(v, 16, s->quota_flags);
            uk_put32(v, 20, 7); /* QIF_BGRACE|IGRACE|FLAGS */
            return vm_write(k, addr, v, 24) ? -UK_EFAULT : 0; }
        case 0x800006: { /* Q_SETINFO */
            uint8_t v[24]; uint32_t valid;
            if (ukx_gread(k, addr, v, 24)) return -UK_EFAULT;
            memcpy(&valid, v + 20, 4);
            uk_cap_hook(k, "sys_admin", "quotactl"); /* phase14 */
            if (valid & 1) s->quota_bgrace = ukx_get64(v, 0);
            if (valid & 2) s->quota_igrace = ukx_get64(v, 8);
            if (valid & 4) memcpy(&s->quota_flags, v + 16, 4);
            return 0; }
        case 0x800007: case 0x800009: { /* Q_GETQUOTA/GETNEXTQUOTA */
            uint8_t v[72]; uint32_t want_id = id;
            if (sub == 0x800009) { /* 找 id 之后下一个已登记 */
                int i, best = -1;
                for (i = 0; i < UK_NQUOTA; i++)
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
            /* intercept phase26: Q_GETNEXTQUOTA 此前零决策;
             * 真内核 quotactl_permission 仅自身 Q_GETQUOTA
             * 免 CAP_SYS_ADMIN, GETNEXT 枚举他 id 属特权面
             * -> capability sys_admin。 */
            if (sub == 0x800009) {
                if (uk_mem_check(k, addr, 72, 2)) return -UK_EFAULT;
                uk_cap_hook(k, "sys_admin", "quotactl");
            } else {
                /* intercept phase27: Q_GETQUOTA (含自身)
                 * selinux_quotactl 评 filesystem:quotaget;
                 * GETNEXT 不在 selinux 表内 (default 0),
                 * 只保留 phase26 capability 面。 */
                const char *pn[1] = { "quotaget" };
                if (uk_mem_check(k, addr, 72, 2)) return -UK_EFAULT;
                uk_secore_obj_hook(k, "", "filesystem", pn, 1,
                                   "quotactl");
            }
            uk_put32(v, 64, 63); /* QIF_ALL */
            if (sub == 0x800009) uk_put32(v, 68, want_id);
            return vm_write(k, addr, v, 72) ? -UK_EFAULT : 0; }
        case 0x800008: { /* Q_SETQUOTA: 按 valid 掩码存限额 */
            uint8_t v[72]; uint32_t valid;
            if (ukx_gread(k, addr, v, 72)) return -UK_EFAULT;
            memcpy(&valid, v + 64, 4);
            idx = ukx_quota_idx(s, type, id, 1);
            if (idx < 0) return -UK_ENOSPC;
            uk_cap_hook(k, "sys_admin", "quotactl"); /* phase14 */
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
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase11 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NSIGNALFD; i++) if (!s->signalfds[i].used) break;
        if (i == UK_NSIGNALFD) return -UK_ENOSPC;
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
            /* distro phase65: 消费源数据前先校验 offset 指针并按
             * 目标 pipe 剩余空间封顶 chunk。旧面先读走再写,
             * 目标空间不足回 EAGAIN/部分写时已读未落入字节
             * 直接消失; offset 指针 EFAULT 同样在消费后才查。
             * 空间为零未消费先回 EAGAIN, 无读者未消费先
             * SIGPIPE/EPIPE。 */
            if (nr == 76 && a1 && uk_mem_check(k, a1, 8, 1))
                return done ? (int32_t)done : -UK_EFAULT;
            if (nr == 76 && a3 && uk_mem_check(k, a3, 8, 1))
                return done ? (int32_t)done : -UK_EFAULT;
            if (out_fd < UK_NFD && k->fds[out_fd].used &&
                k->fds[out_fd].kind == UK_FD_PIPE &&
                k->fds[out_fd].obj >= 0 &&
                k->fds[out_fd].obj < UK_NPIPE) {
                uk_pipe *op = &k->pipes[k->fds[out_fd].obj];
                uint32_t free_cap = UK_PIPE_CAP - op->len;
                if (op->readers <= 0) {
                    if (done) return (int32_t)done;
                    uk_sig_send(k, uk_cur_proc(k), 13);
                    return -UK_EPIPE;
                }
                if (!free_cap) {
                    if (done) return (int32_t)done;
                    /* distro phase66: 阻塞等待显式置 kind8 重放,
                     * 不靠内层残留 block_req 偶然重放; NONBLOCK
                     * 标志/fd O_NONBLOCK 清除残留立即 EAGAIN。 */
                    if (!((nr == 76 ? a5 : a3) & 2u) &&
                        !(k->fds[out_fd].flags & 0x800u)) {
                        k->block_req.kind = 8;
                        k->block_req.obj = k->fds[out_fd].obj;
                        k->block_req.timeout_ms = -1;
                        /* distro phase87: pipe->pipe 置 options
                         * 6=splice/7=tee waiter (buf=源 pipe obj,
                         * len=want), sibling 交调度器等腾空由
                         * uk_service_waiters 真搬运; 旧面
                         * options=0 无 waiter 服务, sibling
                         * 阻塞 splice/tee 永不唤醒 (phase86
                         * 登记)。
                         * distro phase95: splice 文件源
                         * (memfs/hostfile) 目标 pipe 满同病,
                         * 复用 options=8 服务面 (同 sendfile/
                         * cfr 源快照布局: iov[0]={源类,下标}
                         * [1]={源 offset, off_in guest 址或 0}
                         * [2]={in_fd,0} [3]={0,0} 目标 pipe
                         * off_out 恒空), 腾空后真搬运推进
                         * off_in 指针/游标, EOF 回 0, 读者关
                         * EPIPE 源不消费。旧面 options=0 无
                         * 服务 sibling 永不唤醒。其余非 pipe
                         * 源 (sock/pty/dev) 维持 options=0。 */
                        if (k->fds[in_fd].kind == UK_FD_PIPE &&
                            k->fds[in_fd].obj >= 0 &&
                            k->fds[in_fd].obj < UK_NPIPE) {
                            k->block_req.options = nr == 76 ? 6 : 7;
                            k->block_req.buf =
                                (uint32_t)k->fds[in_fd].obj;
                            k->block_req.len = want - done;
                            k->block_req.iovcnt = 0;
                        } else if (nr == 76 &&
                                   (k->fds[in_fd].kind == 0 ||
                                    k->fds[in_fd].kind ==
                                        UK_FD_HOSTFILE)) {
                            uint64_t ioff = k->fds[in_fd].off;
                            if (a1) memcpy(&ioff, k->mem + a1, 8);
                            k->block_req.options = 8;
                            k->block_req.buf = 0;
                            k->block_req.len = want - done;
                            k->block_req.iov[0][0] =
                                k->fds[in_fd].kind == 0 ? 0 : 1;
                            k->block_req.iov[0][1] =
                                k->fds[in_fd].kind == 0
                                    ? k->fds[in_fd].file
                                    : (uint64_t)(uint32_t)
                                          k->fds[in_fd].obj;
                            k->block_req.iov[1][0] = ioff;
                            k->block_req.iov[1][1] = a1;
                            k->block_req.iov[2][0] = in_fd;
                            k->block_req.iov[2][1] = 0;
                            k->block_req.iov[3][0] = 0;
                            k->block_req.iov[3][1] = 0;
                            k->block_req.iovcnt = 4;
                        } else if (nr == 76 &&
                                   ((k->fds[in_fd].kind ==
                                         UK_FD_SOCK &&
                                     k->fds[in_fd].obj >= 0 &&
                                     k->fds[in_fd].obj < UK_NSOCK &&
                                     k->socks[k->fds[in_fd].obj]
                                         .used &&
                                     (k->socks[k->fds[in_fd].obj]
                                              .type == 1 ||
                                      k->socks[k->fds[in_fd].obj]
                                              .type == 2) &&
                                     k->socks[k->fds[in_fd].obj]
                                             .family == 1 &&
                                     k->socks[k->fds[in_fd].obj]
                                             .hostfd < 0) ||
                                    ((k->fds[in_fd].kind ==
                                          UK_FD_PTY_SLAVE ||
                                      k->fds[in_fd].kind ==
                                          UK_FD_PTY_MASTER) &&
                                     k->fds[in_fd].obj >= 0 &&
                                     k->fds[in_fd].obj < UK_NTTY) ||
                                    (k->fds[in_fd].kind ==
                                         UK_FD_DEVNULL &&
                                     k->fds[in_fd].dev <= 4))) {
                            /* distro phase98: splice sock/
                             * pty 源目标 pipe 满 (phase97
                             * 登记)。源未消费, 置 kind8
                             * options=12 waiter (obj=目标
                             * pipe, iov[0]={源类 2 pty
                             * slave/3 sock/4 pty master,
                             * 源 obj} [1]={in_fd,0}),
                             * 服务面腾空后真 recv/read
                             * 搬运恰消费源, 读者关 EPIPE
                             * 源不消费; 旧面 options=0
                             * sibling 永不唤醒。
                             * distro phase99: dgram sock
                             * (源类 5, 只搬一报文余段
                             * 丢弃/空报文回 0) 与 dev
                             * zero/random/urandom (源类
                             * 6, iov[0][1]=dev) 同接
                             * options=12 (phase98 登记);
                             * distro phase100: dev null/
                             * full 同接 options=12 (full
                             * 腾空搬零字节、null 腾空后
                             * EINVAL, 宿主实测口径);
                             * 宿主转发 sock 维持
                             * options=0 登记。 */
                            k->block_req.options = 12;
                            k->block_req.buf = 0;
                            k->block_req.len = want - done;
                            k->block_req.iov[0][0] =
                                k->fds[in_fd].kind ==
                                        UK_FD_PTY_SLAVE
                                    ? 2
                                    : k->fds[in_fd].kind ==
                                              UK_FD_PTY_MASTER
                                          ? 4
                                          : k->fds[in_fd].kind ==
                                                    UK_FD_DEVNULL
                                                ? 6
                                                : k->socks[k->fds
                                                              [in_fd]
                                                                  .obj]
                                                          .type ==
                                                      2
                                                      ? 5
                                                      : 3;
                            k->block_req.iov[0][1] =
                                k->fds[in_fd].kind ==
                                        UK_FD_DEVNULL
                                    ? (uint64_t)(uint32_t)
                                          k->fds[in_fd].dev
                                    : (uint64_t)(uint32_t)
                                          k->fds[in_fd].obj;
                            k->block_req.iov[1][0] = in_fd;
                            k->block_req.iov[1][1] = 0;
                            k->block_req.iovcnt = 2;
                        } else {
                            k->block_req.options = 0;
                            k->block_req.iovcnt = 0;
                        }
                    } else k->block_req.kind = 0;
                    return -UK_EAGAIN;
                }
                if (chunk > free_cap) chunk = free_cap;
            }
            /* distro phase100: splice dev null 源 / dev full
             * 目标 EINVAL (宿主实测; len=0 不入循环回 0)。
             * 置于目标 pipe 满/无读者判定之后 (满先阻塞/
             * EAGAIN、腾空后经 options=12 服务面 EINVAL,
             * 无读者先 EPIPE)、源消费与 pipe 源空预检之前
             * (pipe->full 源空亦 EINVAL 不阻塞, 源不消费)。
             * write(2)/cfr 到 /dev/full 仍 ENOSPC 不变。 */
            if (nr == 76 && !done &&
                ((k->fds[in_fd].kind == UK_FD_DEVNULL &&
                  k->fds[in_fd].dev == 0) ||
                 (out_fd < UK_NFD && k->fds[out_fd].used &&
                  k->fds[out_fd].kind == UK_FD_DEVNULL &&
                  k->fds[out_fd].dev == 2)))
                return -UK_EINVAL;
            /* distro phase87: pipe 源空预检。旧面内层 read 置
             * kind1 waiter, sibling 时服务面把数据 copy-out 到
             * scratch 并以读量唤醒, splice/tee 误回读量且
             * 数据未入目标 pipe。现 pipe->pipe 源空阻塞置
             * options 6/7 waiter 等数据真搬运; NONBLOCK/
             * fd O_NONBLOCK 立即 EAGAIN 不消费; 已搬运
             * done>0 回部分量不阻塞 (同旧面)。 */
            if (k->fds[in_fd].kind == UK_FD_PIPE &&
                k->fds[in_fd].obj >= 0 &&
                k->fds[in_fd].obj < UK_NPIPE &&
                out_fd < UK_NFD && k->fds[out_fd].used &&
                k->fds[out_fd].kind == UK_FD_PIPE &&
                !k->pipes[k->fds[in_fd].obj].len &&
                k->pipes[k->fds[in_fd].obj].writers > 0) {
                if (done) return (int32_t)done;
                if (((nr == 76 ? a5 : a3) & 2u) ||
                    (k->fds[in_fd].flags & 0x800u)) {
                    k->block_req.kind = 0;
                    return -UK_EAGAIN;
                }
                k->block_req.kind = 8;
                k->block_req.options = nr == 76 ? 6 : 7;
                k->block_req.obj = k->fds[out_fd].obj;
                k->block_req.buf = (uint32_t)k->fds[in_fd].obj;
                k->block_req.len = want - done;
                k->block_req.timeout_ms = -1;
                return -UK_EAGAIN;
            }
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
              /* lk24: tee 不消费源, 内层读不发源写端 FASYNC
               * (宿主实测仅目标读端发); splice 源写端发 */
              if (nr == 77) k->fasync_suppress = 1;
              r = ukx_sys_inner_nofilter(k); k->guest_hook_comm = sv;
              k->fasync_suppress = 0; }
            memcpy(k->reg, save, sizeof(save));
            if (r < 0) {
                /* distro phase66: SPLICE_F_NONBLOCK 源空立即
                 * EAGAIN, 清内层 read 置的 block_req 防外层
                 * 重放挂起 (旧面非阻塞 splice/tee 挂死)。 */
                if ((nr == 76 ? a5 : a3) & 2u) k->block_req.kind = 0;
                return done ? (int32_t)done : r;
            }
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
              /* distro phase65: 写失败/部分写时未落入尾巴放回
               * 源 pipe 头 (tee 已全量放回不重复), offset 只按
               * 实际落入量推进, 不再静默丢字节/跳 offset。 */
              if (nr == 76 && w < r &&
                  in_fd < UK_NFD && k->fds[in_fd].used &&
                  k->fds[in_fd].kind == UK_FD_PIPE &&
                  k->fds[in_fd].obj >= 0 &&
                  k->fds[in_fd].obj < UK_NPIPE) {
                  uk_pipe *pp = &k->pipes[k->fds[in_fd].obj];
                  uint32_t keep = w > 0 ? (uint32_t)w : 0, i2;
                  for (i2 = (uint32_t)r; i2 > keep; i2--) {
                      pp->head = (pp->head + UK_PIPE_CAP - 1) %
                                 UK_PIPE_CAP;
                      pp->buf[pp->head] = bounce[i2 - 1];
                      pp->len++;
                  }
              } else if (nr == 76 && w < r && !a1) {
                  /* 源为可 seek 文件: fd offset 退回未落入量;
                   * 不可 seek 源 (socket 等) lseek 失败忽略,
                   * 该面登记未闭。 */
                  uint32_t keep = w > 0 ? (uint32_t)w : 0;
                  memcpy(save, k->reg, sizeof(save));
                  k->reg[0] = in_fd;
                  k->reg[1] = (uint32_t)(-(int32_t)((uint32_t)r - keep));
                  k->reg[2] = 1; /* SEEK_CUR */
                  k->reg[8] = 62;
                  (void)ukx_sys_inner_nofilter(k);
                  memcpy(k->reg, save, sizeof(save));
              }
              if (nr == 76 && a1 && w > 0) {
                  uint64_t off; memcpy(&off, k->mem + a1, 8);
                  off += (uint32_t)w; memcpy(k->mem + a1, &off, 8);
              }
              if (nr == 76 && a3 && w > 0) {
                  uint64_t off; memcpy(&off, k->mem + a3, 8);
                  off += (uint32_t)w; memcpy(k->mem + a3, &off, 8);
              }
              if (w < 0 || !w) {
                  /* distro phase97: splice pipe/文件源目标
                   * pty slave/socket 满 (phase96 登记)。
                   * 内层 write 置 TTY/kind9 通用写 waiter
                   * 重放 scratch, 源已放回 pipe 头/退回文件
                   * 游标却以落入量唤醒, 数据重复且源不
                   * 消费。现阻塞面覆盖为 phase96 options=11
                   * waiter (源未消费快照), 服务面腾空后
                   * 重读源真搬运并推进 offset, 对端关
                   * EPIPE 源不消费; NONBLOCK/其余源形态
                   * (sock/pty/dev) 维持原样登记。 */
                  if (nr == 76 && !done &&
                      (w == -UK_EAGAIN || !w) && !(a5 & 2u) &&
                      in_fd < UK_NFD && k->fds[in_fd].used &&
                      out_fd < UK_NFD && k->fds[out_fd].used &&
                      !(k->fds[out_fd].flags & 0x800u) &&
                      (k->fds[in_fd].kind == UK_FD_PIPE ||
                       k->fds[in_fd].kind == 0 ||
                       k->fds[in_fd].kind == UK_FD_HOSTFILE) &&
                      (k->fds[out_fd].kind == UK_FD_PTY_SLAVE ||
                       k->fds[out_fd].kind == UK_FD_SOCK)) {
                      int64_t ioff = -1, ooff = -1;
                      if (a1) memcpy(&ioff, k->mem + a1, 8);
                      if (a3) memcpy(&ooff, k->mem + a3, 8);
                      uk_copy_block_target(
                          k, in_fd, a1, ioff, out_fd, a3, ooff,
                          &k->fds[in_fd], &k->fds[out_fd],
                          want - done);
                      return -UK_EAGAIN;
                  }
                  if ((nr == 76 ? a5 : a3) & 2u) k->block_req.kind = 0;
                  return done ? (int32_t)done
                              : (w ? w : -UK_EAGAIN);
              }
              done += (uint32_t)w;
              if (w < r) break; }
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
        /* distro phase65: vmsplice 总长 <=PIPE_BUF 原子口径
         * (同 writev phase64): 空间不足整段零落入 EAGAIN,
         * 不逐 iov 部分落入。无读者走原 EPIPE 面不预检。 */
        if (k->fds[a0].obj >= 0 && k->fds[a0].obj < UK_NPIPE &&
            k->pipes[k->fds[a0].obj].readers > 0) {
            uint64_t tot = 0;
            for (i = 0; i < a2; i++) tot += snap[i][1];
            /* phase68: 总长 >PIPE_BUF 阻塞同整段等待
             * (SPLICE_F_NONBLOCK/fd 非阻塞保留部分写)。
             * distro phase93: 总长 >容量且管道满阻塞面同置
             * options=5 waiter (服务面有空间跨段部分推进);
             * 空间 >0 不入队逐段即时推进。旧面首段
             * options=3 整段等待, 腾小块不唤醒。 */
            if (tot && tot <= 0x7fffffffull &&
                (tot <= 4096 ||
                 (tot <= UK_PIPE_CAP && !(a3 & 2u) &&
                  !(k->fds[a0].flags & 0x800u)) ||
                 (tot > UK_PIPE_CAP && !(a3 & 2u) &&
                  !(k->fds[a0].flags & 0x800u) &&
                  k->pipes[k->fds[a0].obj].len >= UK_PIPE_CAP)) &&
                UK_PIPE_CAP - k->pipes[k->fds[a0].obj].len < tot) {
                /* distro phase66: 阻塞 vmsplice 空间不足置
                 * kind8 等待重放; NONBLOCK 清残留立即回。
                 * phase86: options=5 + iov 快照入 block_req,
                 * sibling 交调度器等腾空多段 copy-in (同
                 * phase85 writev options=4 服务面); 旧面
                 * options=0 无 waiter 服务, sibling 阻塞
                 * vmsplice 永不唤醒 (phase85 登记)。 */
                if (!(a3 & 2u) && !(k->fds[a0].flags & 0x800u)) {
                    k->block_req.kind = 8; k->block_req.options = 5;
                    k->block_req.obj = k->fds[a0].obj;
                    k->block_req.buf = a1;
                    k->block_req.len = (uint32_t)tot;
                    k->block_req.timeout_ms = -1;
                    memcpy(k->block_req.iov, snap, a2 * 16u);
                    k->block_req.iovcnt = a2;
                } else k->block_req.kind = 0;
                return -UK_EAGAIN;
            }
        }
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
            if (r < 0) {
                if (a3 & 2u) k->block_req.kind = 0;
                return total ? (int32_t)total : r;
            }
            total += (uint32_t)r;
            if ((uint32_t)r < snap[i][1]) break;
        }
        return (int32_t)total; }
    /* ---- timerfd 85-87 ---- */
    case 85: { /* timerfd_create(clockid, flags) */
        int i;
        if (a0 > 7) return -UK_EINVAL;
        if (a1 & ~0x80800u) return -UK_EINVAL;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase11 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NTIMERFD; i++) if (!s->timerfds[i].used) break;
        if (i == UK_NTIMERFD) return -UK_ENOSPC;
        memset(&s->timerfds[i], 0, sizeof(s->timerfds[i]));
        s->timerfds[i].used = 1; s->timerfds[i].ref = 1;
        s->timerfds[i].clockid = (int)a0;
        return ukx_alloc_fd_kind(k, UK_FD_TIMERFD, i, a1); }
    case 86: case 87: { /* timerfd_settime/gettime */
        int idx; int64_t iv = 0, val = 0, remain;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_TIMERFD) return -UK_EBADF;
        idx = k->fds[a0].obj;
        /* rootfs-boot phase21: settime flags 只认 ABSTIME|
         * CANCEL_ON_SET (宿主实测 ~3 位 EINVAL 且旧值不变);
         * gettime flags 面忽略同宿主。 */
        if (nr == 86 && (a1 & ~3u)) return -UK_EINVAL;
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
        s->timerfds[idx].settime_flags = (int)(a1 & 3u);
        s->timerfds[idx].expirations = 0;
        if (!val) s->timerfds[idx].expire_ns = 0;
        else if (a1 & 1) /* TFD_TIMER_ABSTIME: 单调钟同源近似 */
            s->timerfds[idx].expire_ns = val;
        else s->timerfds[idx].expire_ns = ukx_mono_ns() + val;
        return 0; }
    case 89: { /* acct(path/NULL): 进程记账开关, 退出时向 memfs
                * 文件追加 acct_v3 64B 记录 (ukx_acct_on_exit) */
        int32_t fi;
        if (!a0) { s->acct_on = 0; s->acct_path[0] = 0;
                   uk_cap_hook(k, "sys_pacct", "acct"); /* phase13 */
                   return 0; }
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
        uk_cap_hook(k, "sys_pacct", "acct"); /* phase13 */
        /* intercept phase28: acct 文件面此前只有 capability
         * 决策; 真内核 security_acct(file) 对记账文件评
         * file:append (selinux_acct, 记录追加写), NULL 关
         * 闭面 file=NULL 不评 (上方已返回)。统一试走最好
         * 只放行, 校验失败 (EISDIR/坏路径) 不决策。 */
        { char lab[128]; const char *pn[1] = { "append" };
          uk_secore_label_for_mpath(k, mpath, lab, sizeof(lab));
          uk_secore_obj_hook(k, lab, "file", pn, 1, "acct"); }
        return 0; }
    case 92: { /* personality: 存储回读, 未知位拒绝 */
        int pi = ukx_px(k, p->pid);
        if (pi < 0) return -UK_ENOSPC;
        if (a0 == 0xffffffffu) return s->px[pi].personality;
        /* BC2: persona 低字节已知集 + 已知 flag 位, 99 类拒绝 */
        if ((a0 & 0xffu) > 12 || (a0 & ~0x0ffe00ffu))
            return -UK_EINVAL;
        /* intercept phase22: personality 写面此前零决策点;
         * 进程属性写评 process:setattr 自域, READ_IMPLIES_EXEC
         * (0x0400000) 另评 process:execmem (真内核同面)。
         * 统一试走最好只放行, 查询/校验失败不决策。 */
        uk_secore_proc_hook(k, p, "setattr", "personality");
        if (a0 & 0x0400000u)
            uk_secore_proc_hook(k, p, "execmem",
                                "personality_execmem");
        { int old = s->px[pi].personality;
          s->px[pi].personality = (int)a0; return old; } }
    case 95: { /* waitid(idtype, id, infop, options, rusage) */
        int i, have = 0;
        if (a0 > 3) return -UK_EINVAL;
        if (a3 & ~0xf100000fu) return -UK_EINVAL; /* WNOHANG|WUNTRACED|WEXITED|WCONTINUED|WNOWAIT|__W* */
        for (i = 0; i < UK_NPROC; i++) {
            uk_proc *c = &k->procs[i]; int code = 0, status = 0;
            if (!c->used || c->ppid != p->pid) continue;
            /* rootfs-boot phase9: P_PID/si_pid 按等待者视图 */
            if (a0 == 1 &&
                (p->ns_pid ? uk_view_pid(c) : c->pid) != a1) continue;
            if (a0 == 2 && c->pgid != a1) continue;     /* P_PGID */
            have = 1;
            if (c->state == 3 && (a3 & 4)) {            /* WEXITED */
                code = 1; /* CLD_EXITED */
                status = (c->exit_status & 0x7f) ?
                    (c->exit_status & 0x7f) : (c->exit_status >> 8);
                /* CVE phase23: 信号编码 status 解码——
                 * seccomp KILL/STRICT zombie 现为信号号
                 * 本身, 此处 CLD_KILLED/si_status=信号号;
                 * core 位 (0x80, SIGQUIT 面) 为 CLD_DUMPED,
                 * 旧面一律 CLD_KILLED。 */
                if (c->exit_status & 0x7f)
                    code = (c->exit_status & 0x80) ? 3 : 2;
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
                uk_put32(v, 16, p->ns_pid ? uk_view_pid(c) : c->pid);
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
    case 97: { /* unshare(flags): linux_kernel phase10 自判
        * (解读 B 用户态自研内核, 不求宿主授权, SELinux 只
        * 放行)。此前只登记 unshare_flags, NEWUSER 后身份
        * 不变、NEWPID 后子进程非 PID1, 引导链 unshare 形
        * 起不来。真内核口径: NEWUSER 自身造 UID0 全 caps
        * (guest root 非宿主真 root), uid/gid_map 待写;
        * NEWPID 自身 pid 不变, 下一子进程为新 ns PID1。 */
        int pi = ukx_px(k, p->pid);
        if (pi < 0) return -UK_ENOSPC;
        if (a0 & ~0x7e020200u) return -UK_EINVAL;
        /* intercept phase32: unshare 此前零决策点。真内核
         * NEWNS/NEWUTS/NEWIPC/NEWNET/NEWPID/NEWCGROUP 须
         * 当前 userns CAP_SYS_ADMIN; NEWUSER 本身无 cap
         * 门, 与 NEWUSER 组合时其余 ns 归新 userns 父
         * userns 亦无 cap 门 (intercept phase33 修正
         * phase32 组合形过度评估), CLONE_FS 不决策。
         * 校验全过生效前评估, 统一试走最好只放行,
         * would-deny 只记 FINDING granted=1 结果不变。 */
        if ((a0 & 0x6e020000u) && !(a0 & 0x10000000u))
            uk_cap_hook(k, "sys_admin", "unshare");
        s->px[pi].unshare_flags |= a0;        if (a0 & (0x00020000u | 0x10000000u | 0x20000000u))
            uk_channel_arbitrate(UK_CD_DEVICE,
                UK_CH_BIT(UK_CH_HOST_DIRECT) | UK_CH_BIT(UK_CH_VIRTUAL),
                "unshare_ns", NULL);

        if (a0 & 0x10000000u) {                 /* NEWUSER */
            p->outer_uid = p->uid; p->outer_gid = p->gid;
            p->uid_map[0] = p->gid_map[0] = 0;
            p->setgroups_deny = 0;
            p->uid = p->gid = p->euid = p->egid = 0;
            p->suid = p->sgid = p->fsuid = p->fsgid = 0;
            p->fsuid_set = p->fsgid_set = 1;
            p->ngroups = 0; p->in_userns = 1;
            p->cap_init = 1;
            p->cap_eff[0] = p->cap_perm[0] = 0xffffffffu;
            p->cap_eff[1] = p->cap_perm[1] = 0x1ffu;
            p->cap_bset[0] = 0xffffffffu; p->cap_bset[1] = 0x1ffu;
            /* guest phase30: NEWUSER 经典 securebits 重置,
             * exec 自限位 (0xf00) 保留不可脱 (宿主实测) */
            p->cap_securebits &= 0xf00; p->cap_keepcaps = 0;
        }
        if ((a0 & 0x20000000u) && !p->pending_pidns_next)
            p->pending_pidns_next = 1;          /* NEWPID */
        /* linux_kernel phase26: ns 身份 ino 分配 (pid 只动
         * pid_for_children, 自身 pid ns 不变同真内核) */
        { int i;
          for (i = 0; i < 8; i++) {
              if (!(a0 & uk_ns_clone_flags[i])) continue;
              if (i == 3) {
                  if (a0 & 0x20000000u)
                      p->ns_ino_pid_child = uk_ns_new_ino(k);
              } else if (i != 7) {
                  uint32_t old_mnt = uk_ns_ino_of(p, 0, 0);
                  p->ns_ino[i] = uk_ns_new_ino(k);
                  /* phase27: NEWNS 分叉登记继承链 */
                  if (i == 0)
                      uk_ns_mnt_register(k, p->ns_ino[0],
                                         old_mnt);
              }
          } }
        return 0; }
    case 102: case 103: { /* get/setitimer: 每进程一份 (owner pid) */
        int64_t now_us = ukx_mono_ns() / 1000;
        int ti;
        if (a0 > 2) return -UK_EINVAL;
        ti = ukx_itimer_slot(s, p->pid, nr == 103);
        if (nr == 103 && ti < 0) return -UK_ENOSPC;
        if (nr == 102 || a2) {
            uint8_t v[32]; int64_t remain =
                ti >= 0 && s->itimer[ti].expire_us[a0] ?
                s->itimer[ti].expire_us[a0] - now_us : 0;
            int64_t iv = ti >= 0 ? s->itimer[ti].interval_us[a0] : 0;
            memset(v, 0, sizeof(v));
            ukx_put64(v, 0, (uint64_t)(iv / 1000000));
            ukx_put64(v, 8, (uint64_t)(iv % 1000000));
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
          s->itimer[ti].interval_us[a0] = iv;
          s->itimer[ti].expire_us[a0] = val ? now_us + val : 0; }
        return 0; }
    case 104: case 294:
        /* kexec_load/kexec_file_load: guest 内核不可替换, 确定 EPERM */
        return -UK_EPERM;
    case 105: case 273: { /* init_module/finit_module: guest 模块
         * 登记 (校验 ELF ET_REL, 名字 finit 取 fd 路径基名去 .ko,
         * init 取 params 前段或 moduleN; 只登记不执行 initcall,
         * 不授予宿主特权, 重复 EEXIST) */
        char name[64] = ""; uint32_t msize = 0; int i;
        if (nr == 273) { /* finit_module(fd, params, flags) */
            char mp[UK_PATH_CAP]; const char *base; size_t nl;
            if (a2 & ~3u) return -UK_EINVAL;
            if (a0 >= UK_NFD || !k->fds[a0].used ||
                k->fds[a0].kind != UK_FD_FILE) return -UK_EBADF;
            { uint32_t fi = k->fds[a0].file;
              if (fi >= UK_NFILE || !k->files[fi].used)
                  return -UK_EBADF;
              if (k->files[fi].len < 18 || !k->files[fi].data ||
                  memcmp(k->files[fi].data, "\x7f" "ELF", 4) ||
                  k->files[fi].data[16] != 1) /* ET_REL */
                  return -UK_ENOEXEC;
              msize = k->files[fi].len; }
            if (ukx_fd_path(k, a0, mp, sizeof(mp))) return -UK_EBADF;
            base = strrchr(mp, '/'); base = base ? base + 1 : mp;
            snprintf(name, sizeof(name), "%s", base);
            nl = strlen(name);
            if (nl > 3 && !strcmp(name + nl - 3, ".ko")) name[nl - 3] = 0;
        } else { /* init_module(image, len, params) */
            uint8_t hdr[18];
            if (a1 < 18 || ukx_gread(k, a0, hdr, 18)) return -UK_EFAULT;
            if (memcmp(hdr, "\x7f" "ELF", 4) || hdr[16] != 1)
                return -UK_ENOEXEC;
            msize = (uint32_t)a1;
            if (a2) { char prm[64];
                if (vm_str(k, a2, prm, sizeof(prm)) == 0 && prm[0]) {
                    size_t j; snprintf(name, sizeof(name), "%s", prm);
                    for (j = 0; name[j]; j++)
                        if (name[j] == ' ' || name[j] == '=') name[j] = 0;
                } }
            if (!name[0]) snprintf(name, sizeof(name), "module%u",
                                   (unsigned)(a1 & 0xffff));
        }
        if (!name[0]) return -UK_EINVAL;
        for (i = 0; i < 32; i++)
            if (s->module[i].used && !strcmp(s->module[i].name, name))
                return -UK_EEXIST;
        for (i = 0; i < 32; i++) if (!s->module[i].used) break;
        if (i == 32) return -UK_ENOSPC;
        uk_cap_hook(k, "sys_module", nr == 273 ? "finit_module" : "init_module"); /* phase14, intercept phase34 点名区分 */
        s->module[i].used = 1; s->module[i].size = msize;
        snprintf(s->module[i].name, sizeof(s->module[i].name),
                 "%s", name);
        return 0; }
    case 106: { /* delete_module(name, flags) */
        char name[64]; int i;
        if (vm_str(k, a0, name, sizeof(name))) return -UK_EFAULT;
        for (i = 0; i < 32; i++)
            if (s->module[i].used && !strcmp(s->module[i].name, name)) {
                uk_cap_hook(k, "sys_module", "delete_module"); /* phase14 */
                s->module[i].used = 0; return 0; }
        return -UK_ENOENT; }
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
        for (i = 0; i < UK_NTIMER; i++) if (!s->timers[i].used) break;
        if (i == UK_NTIMER) return -UK_ENOSPC;
        memset(&s->timers[i], 0, sizeof(s->timers[i]));
        s->timers[i].used = 1; s->timers[i].clockid = (int)a0;
        s->timers[i].pid = p->pid; /* owner: tick 投递/退出清理 */
        s->timers[i].sig = sig; s->timers[i].value = value;
        { uint8_t v[8]; ukx_put64(v, 0, (uint64_t)i);
          if (vm_write(k, a2, v, 8)) return -UK_EFAULT; }
        return 0; }
    case 108: case 109: case 110: case 111: {
        int idx = (int)a0;
        /* POSIX timer id 每进程命名空间: 他进程 id 不可见 EINVAL */
        if (idx < 0 || idx >= UK_NTIMER || !s->timers[idx].used ||
            s->timers[idx].pid != p->pid)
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
        case 0: case 1: return 0;
        case 6: case 7: case 8:
            uk_cap_hook(k, "sys_admin", "syslog"); /* phase13 */
            return 0;
        case 5: s->syslog_len = 0;
            uk_cap_hook(k, "sys_admin", "syslog"); /* phase13 */
            return 0;
        case 2: case 3: case 4: {
            uint32_t n = a2 < s->syslog_len ? a2 : s->syslog_len;
            if (uk_mem_check(k, a1, n, 2)) return -UK_EFAULT;
            /* intercept phase26: syslog 读面 (READ/READ_ALL/
             * READ_CLEAR) 此前零决策; 真内核 dmesg 读面
             * security_syslog + CAP_SYS_ADMIN 面 -> capability
             * sys_admin。size(9/10)/open/close 不决策。 */
            uk_cap_hook(k, "sys_admin", "syslog");
            memcpy(k->mem + a1, s->syslog_buf, n);
            if (a0 != 3) { /* 读出消费 */
                memmove(s->syslog_buf, s->syslog_buf + n,
                        s->syslog_len - n);
                s->syslog_len -= n;
            }
            return (int32_t)n; }
        case 9: case 10: {
            /* intercept phase27: syslog size 面此前零决策;
             * selinux_syslog: SIZE_BUFFER(10) 评
             * system:syslog_read, SIZE_UNREAD(9) 落
             * default 评 system:syslog_mod。open/close
             * 真内核 check_syslog_permissions 先行返回
             * 不经 security_syslog, 维持不决策。 */
            const char *pn[1] = { a0 == 10 ? "syslog_read"
                                           : "syslog_mod" };
            uk_secore_obj_hook(k, "", "system", pn, 1, "syslog");
            return (int32_t)s->syslog_len; }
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
        /* rootfs-boot phase12: pid 参数按调用者视图反查
         * (ns 内 ns_pid/ns_tid, 全局号 ESRCH) */
        { uk_proc *q = a0 == 0 ? p
                               : uk_pid_param_target(k, p, a1);
          if (!q && !p->ns_pid && a1 == p->pid) q = p;
          if (a0 != 0 && !q) return -UK_ESRCH;
          uk_secore_proc_hook(k, q, "ptrace", "ptrace"); }
        if (a0 == 0) return 0; /* PTRACE_TRACEME */
        return -UK_EPERM; }
    /* ---- sched 118-128, 274/275 ---- */
    case 118: case 119: case 120: case 121: case 274: case 275: {
        /* rootfs-boot phase11: pid 参数按调用者视图反查
         * (ns 内 ns_pid/ns_tid, 全局号 ESRCH) */
        uk_proc *tq = a0 ? uk_pid_param_target(k, p, a0) : p;
        uint32_t pid; int pi;
        if (!tq) return -UK_ESRCH;
        pid = tq->pid;
        pi = ukx_px(k, pid);
        if (pi < 0) return -UK_ENOSPC;
        if (nr == 120) return s->px[pi].sched_policy;
        if (nr == 121) {
            uint8_t v[4]; uk_put32(v, 0, (uint32_t)s->px[pi].sched_prio);
            return vm_write(k, a1, v, 4) ? -UK_EFAULT : 0;
        }
        if (nr == 275) { /* sched_getattr */
            uint8_t v[48]; memset(v, 0, sizeof(v));
            if (a3) return -UK_EINVAL; /* flags 须 0 (BV8) */
            uk_put32(v, 0, 48);
            uk_put32(v, 4, (uint32_t)s->px[pi].sched_policy);
            uk_put32(v, 20, (uint32_t)s->px[pi].sched_prio);
            if (a2 < 48) return -UK_EINVAL;
            return vm_write(k, a1, v, 48) ? -UK_EFAULT : 0;
        }
        if (nr == 274) { /* sched_setattr(pid, attr, flags) BU6:
                           * a2 是 flags 非 size, size 在 attr 首 u32 */
            uint8_t v[48]; uint32_t asz;
            if (a2 & ~1u) return -UK_EINVAL; /* 仅 RESET_ON_FORK */
            if (uk_mem_check(k, a1, 48, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a1, 48);
            memcpy(&asz, v, 4);
            if (asz < 48) return -UK_EINVAL;
            /* intercept phase34: policy 校验须在决策之前
             * (此前坏 policy EINVAL 亦记 FINDING, 与 phase12
             * setparam 口径不一致)。 */
            { uint32_t pol; memcpy(&pol, v + 4, 4);
              if (pol > 6) return -UK_EINVAL; }
            /* intercept-coverage phase12: sched_setattr 此前
             * 无决策点; 真内核 security_task_setscheduler ->
             * process:setsched 评估目标 (pid=0 自身)。校验后
             * 生效前决策, 只放行结果不变; 策略无 setsched
             * 权限面 perm-absent FINDING 预期。 */
            { uk_proc *q = pid == p->pid ? p : uk_proc_find(k, pid);
              uk_secore_proc_hook(k, q ? q : p, "setsched",
                                  "sched_setattr"); }
            if (ukx_get64(v, 4) & 0xffffffffu) { /* policy 在 +4 u32 */
                uint32_t pol; memcpy(&pol, v + 4, 4);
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
            if (nr == 119 && a1 > 6) return -UK_EINVAL;
            /* intercept-coverage phase12: sched_setparam/
             * setscheduler 此前无决策点; 真内核
             * security_task_setscheduler -> process:setsched
             * 评估目标。校验全过后生效前决策, 只放行结果
             * 不变 (坏 policy 此前已改 prio 的副作用一并
             * 消除, EINVAL 结果本身不变)。 */
            { uk_proc *q = pid == p->pid ? p
                                          : uk_proc_find(k, pid);
              uk_secore_proc_hook(k, q ? q : p, "setsched",
                                  nr == 118 ? "sched_setparam"
                                            : "sched_setscheduler"); }
            s->px[pi].sched_prio = pr; }
          if (nr == 119)
              s->px[pi].sched_policy = (int)a1;
          return 0; } }
    case 122: { /* sched_setaffinity(pid, size, mask) phase69:
                 * 请求集存 per-proc 表供 getaffinity 回读。
                 * 宿主 Linux 实测口径: size=0 EINVAL; size<8
                 * 只读 size 字节 (size=1 mask=1 成功); 超集位
                 * (含不存在 cpu) 截断存储不报错; 与 online
                 * 交集空 EINVAL 且不改旧集; 坏 pid ESRCH。
                 * guest 画像单 CPU online={0}。 */
        uint8_t v[128]; uint32_t n = a1 < 128 ? a1 : 128;
        uint64_t mask = 0; int pi;
        /* rootfs-boot phase11: pid 参数视图反查 */
        uk_proc *tq = a0 ? uk_pid_param_target(k, p, a0) : p;
        if (!tq) return -UK_ESRCH;
        if (!a1) return -UK_EINVAL;
        if (uk_mem_check(k, a2, n, 1)) return -UK_EFAULT;
        memset(v, 0, sizeof(v));
        memcpy(v, k->mem + a2, n);
        memcpy(&mask, v, 8);
        if (!(mask & uk_guest_online_mask())) return -UK_EINVAL;
        /* intercept-coverage phase12: sched_setaffinity
         * 此前无决策点; 真内核 security_task_setscheduler
         * -> process:setsched 评估目标。只放行结果不变。 */
        uk_secore_proc_hook(k, tq, "setsched",
                            "sched_setaffinity");
        pi = ukx_px(k, tq->pid);
        if (pi < 0) return -UK_ENOSPC;
        s->px[pi].affinity_mask = mask & uk_guest_online_mask();
        return 0; }
    case 125: case 126: { /* sched_get_priority_max/min(policy) BU6 */
        /* OTHER0/FIFO1/RR2/BATCH3/IDLE5/DEADLINE6; 4 与 >6 无效 */
        if (a0 == 1 || a0 == 2) return nr == 125 ? 99 : 1;
        if (a0 == 0 || a0 == 3 || a0 == 5 || a0 == 6) return 0;
        return -UK_EINVAL; }
    case 127: case 423: { /* sched_rr_get_interval(_time64) */
        /* rootfs-boot phase11: pid 参数视图反查 */
        if (a0 && !uk_pid_param_target(k, p, a0))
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
        int sig = nr == 138 ? (int)a1 : (int)a2;
        /* rootfs-boot phase11: tgid/tid 参数按调用者视图
         * 反查 (ns 内 ns_pid/ns_tid, 全局号 ESRCH) */
        uk_proc *q = p->ns_pid ? uk_proc_find_view(k, p, a0)
                               : uk_proc_find(k, a0);
        if (nr == 240) { /* AY1: tid=a1 必须存在, 坏 tid 不投自身 */
            int gi = uk_gthr_find_view(k, p, a1);
            if (gi < 0 || !q || k->gthr[gi].pid != q->pid)
                return -UK_ESRCH;
        }
        if (!q || q->state == 3) return -UK_ESRCH;
        if (sig < 0 || sig > 64) return -UK_EINVAL;
        /* intercept phase21: sigqueue 面此前绕过 kill 的
         * process:signal 决策 (跨进程余面核查)。统一试
         * 走最好, allow 直通不记 FINDING, would-deny 记
         * FINDING granted=1, 只放行结果不变; sig=0 存在
         * 性面同 kill 口径决策。landlock scoped SIGNAL
         * 未接此面登记 (syscall 线口径, 本轮不改结果)。 */
        uk_secore_proc_hook(k, q, "signal",
                            nr == 138 ? "rt_sigqueueinfo"
                                      : "rt_tgsigqueueinfo");
        if (sig) uk_sig_send(k, q, sig);
        return 0; }
    case 140: case 141: { /* setpriority/getpriority */
        /* rootfs-boot phase11: which=PRIO_PROCESS 时 who 按
         * 调用者视图反查并真作用目标 (此前忽略 who 恒作用
         * 自身, 坏 who 假成功); 组/用户面近似自身登记 */
        uk_proc *tq = p; int pi;
        if (a0 > 2) return -UK_EINVAL;
        if (a0 == 0 && a1) {
            tq = uk_pid_param_target(k, p, a1);
            if (!tq) return -UK_ESRCH;
        }
        pi = ukx_px(k, tq->pid);
        if (pi < 0) return -UK_ENOSPC;
        if (nr == 141) return 20 - s->px[pi].nice;
        /* intercept-coverage phase12: setpriority 此前无
         * 决策点; 真内核 security_task_setnice ->
         * process:setnice 评估目标。which=0 who=pid 解析
         * 目标, 组/用户面近似自身登记。只放行结果不变;
         * 策略无 setnice 权限面 perm-absent 预期。 */
        uk_secore_proc_hook(k, tq, "setnice", "setpriority");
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
        if (!uk_has_cap(p, 22)) return -UK_EPERM; /* phase24 CAP_SYS_BOOT */
        uk_cap_hook(k, "sys_boot", "reboot"); /* phase14 */
        uk_tls_halted = 1; uk_tls_exitcode = 0;
        return 0; }
    case 151: case 152: { /* setfsuid/setfsgid (guest phase3):
        * 与凭据三元组同源 (uk_proc), 此前旁表无权限检查非
        * root 可写 0、回旧值取 real。Linux 口径: 新值属
        * {ruid,euid,suid,fsuid} 或 euid=0 才生效, 恒回旧
        * fsuid 不报错; -1 只查询不改。SELinux 只放行。 */
        uint32_t old;
        if (nr == 151) {
            old = uk_p_fsuid(p);
            if (a0 != 0xffffffffu &&
                (uk_has_cap(p, 7) || a0 == p->uid || a0 == p->euid ||
                 a0 == p->suid || a0 == old)) {
                uk_cap_hook(k, "setuid", "setfsuid"); /* intercept phase20 */
                p->fsuid = a0; p->fsuid_set = 1;
            }
        } else {
            old = uk_p_fsgid(p);
            if (a0 != 0xffffffffu &&
                (uk_has_cap(p, 6) || a0 == p->gid || a0 == p->egid ||
                 a0 == p->sgid || a0 == old)) {
                uk_cap_hook(k, "setgid", "setfsgid"); /* intercept phase20 */
                p->fsgid = a0; p->fsgid_set = 1;
            }
        }
        return (int32_t)old; }
    case 161: case 162: { /* sethostname/setdomainname */
        char name[65];
        /* Linux内核 phase4: 需 CAP_SYS_ADMIN (真内核口径), 此前
         * 非 root guest 可直接改 hostname (与 chroot 洞同类);
         * DAC 面 EPERM, SELinux 只放行不变。 */
        if (!uk_has_cap(p, 21)) /* guest phase24 CAP_SYS_ADMIN */
            return -UK_EPERM;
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
        uk_cap_hook(k, "sys_admin",
                    nr == 161 ? "sethostname" : "setdomainname");
        return 0; }
    case 163: case 164: { /* get/setrlimit: phase33 per-proc
                           * 单源, 与 prlimit64 同表 (CJ1) */
        uint64_t cur, max;
        if (a0 > 15) return -UK_EINVAL;
        uk_rlimit_get(k, p, a0, &cur, &max);
        if (nr == 163) {
            uint8_t v[16]; ukx_put64(v, 0, cur); ukx_put64(v, 8, max);
            return vm_write(k, a1, v, 16) ? -UK_EFAULT : 0;
        }
        if (uk_mem_check(k, a1, 16, 1)) return -UK_EFAULT;
        { uint8_t v[16]; uint64_t nc, nm;
          memcpy(v, k->mem + a1, 16);
          nc = ukx_get64(v, 0); nm = ukx_get64(v, 8);
          if (nc > nm) return -UK_EINVAL;
          if (nm > max && !uk_has_cap(p, 24))
              return -UK_EPERM; /* guest phase25 CAP_SYS_RESOURCE */
          /* intercept phase22: setrlimit 写面此前零决策点,
           * 评 process:setrlimit 自域, 只放行结果不变。 */
          uk_secore_proc_hook(k, p, "setrlimit", "setrlimit");
          /* intercept phase36: 硬限抬升须 CAP_SYS_RESOURCE,
           * 此前只有 process:setrlimit 面、capability 面
           * 零决策。校验全过成功面评估 capability:
           * sys_resource; 软限调整/降硬限无 cap 面不决策,
           * EINVAL/EPERM 校验失败不决策。统一试走最好
           * 只放行, would-deny 只记 FINDING granted=1
           * 结果不变; capability 类不在现行类表
           * class-absent FINDING 为预期未冒充直通。 */
          if (nm > max)
              uk_cap_hook(k, "sys_resource", "setrlimit");
          p->rlimit[a0][0] = nc; p->rlimit[a0][1] = nm;
          p->rlimit_set |= 1u << a0; }
        return 0; }
    case 170: { /* settimeofday: 虚拟墙钟偏移同源 */
        int64_t ns, sec, usec; struct timespec host;
        if (uk_mem_check(k, a0, 16, 1)) return -UK_EFAULT;
        { uint8_t v[16]; memcpy(v, k->mem + a0, 16);
          sec = (int64_t)ukx_get64(v, 0);
          usec = (int64_t)ukx_get64(v, 8); }
        /* guest phase27: 形态校验先于 cap 同 clock_settime
         * (宿主实测坏形态无 cap 亦 EINVAL); 此前无范围
         * 校验, usec>=1e6/负 sec 静默设偏移、巨 sec 乘
         * 1e9 int64 溢出 UB。sec 上限同 UK_WALL_SEC_MAX。 */
        if (sec < 0 || sec > UK_WALL_SEC_MAX ||
            usec < 0 || usec >= 1000000ll) return -UK_EINVAL;
        ns = sec * 1000000000ll + usec * 1000;
        /* guest phase26: settimeofday 须 CAP_SYS_TIME(25)
         * effective, euid0 本身不绕过 (此前无 DAC 检查)。 */
        if (!uk_has_cap(p, 25)) return -UK_EPERM;
        clock_gettime(CLOCK_REALTIME, &host);
        uk_cap_hook(k, "sys_time", "settimeofday"); /* phase14 */
        k->wall_off_ns = ns - ((int64_t)host.tv_sec * 1000000000ll +
                               host.tv_nsec);
        return 0; }
    case 171: case 266: case 405: { /* adjtimex/clock_adjtime(64) */
        /* guest phase28: 虚拟 NTP 状态真存真读 (phase27
         * 登记销账)。旧面恒回 0 不填 timex、写面全忽略、
         * clock_adjtime 收 0..11、singleshot 被位面误拒、
         * 未知位反被接受。宿主实测序: singleshot 坏组合
         * EINVAL 先行; clock_adjtime 仅 REALTIME 其余
         * EOPNOTSUPP; 写面 cap 检查先于未知位/范围校验
         * (无 cap 未知位回 EPERM); SS_READ/modes=0 只读
         * 无 cap。只动 guest 状态/虚拟墙钟。 */
        uint32_t buf = nr == 171 ? a0 : a1; uint32_t modes;
        uint8_t v[208]; int64_t f[10]; int32_t status_in, tai_in;
        int nano, state, leap_arm = 0;
        if (nr != 171 && a0 != 0) return -UK_ENOTSUP;
        if (uk_mem_check(k, buf, 208, 1) ||
            uk_mem_check(k, buf, 208, 2)) return -UK_EFAULT;
        memcpy(v, k->mem + buf, 208);
        memcpy(&modes, v, 4);
        if ((modes & 0x8000u) && modes != 0x8001u &&
            modes != 0xa001u) return -UK_EINVAL;
        /* guest phase31: 入口先积分旧 freq/phase (写面
         * 设新值前衰减已生效部分, 不银行预算; 只读面
         * 回的剩余量为当前值非设入值)。 */
        uk_adj_integrate(k);
        if (!k->adj_init) { /* 默认同宿主量级: tick 10000,
                               constant 2, 其余零/同步 */
            k->adj_init = 1; k->adj_tick = 10000;
            k->adj_constant = 2;
        }
        if (modes && modes != 0xa001u &&
            !uk_has_cap(p, 25)) return -UK_EPERM;
        if (modes && modes != 0xa001u)
            uk_cap_hook(k, "sys_time", "adjtimex"); /* phase14 */
        if (modes == 0x8001u) { /* singleshot: 与 ADJ_OFFSET
                                 * 同一 phase remaining (us 入,
                                 * 钳 MAXPHASE 同 offset 面) */
            int64_t us = (int64_t)ukx_get64(v, 8);
            k->adj_offset_ns = (us > 500000ll ? 500000ll :
                us < -500000ll ? -500000ll : us) * 1000ll;
            k->adj_slew_rem = 0;
        } else if (modes && modes != 0xa001u) {
            int64_t unit;
            if (modes & ~0x71bfu) return -UK_EINVAL;
            /* 本单输入单位: NANO 置/MICRO 清, 同单双置
             * MICRO 胜 (内核序); 未置沿用现分辨率。 */
            nano = (modes & 0x1000u) ? 0 :
                   (modes & 0x2000u) ? 1 : k->adj_nano;
            unit = nano ? 1 : 1000;
            f[0] = (int64_t)ukx_get64(v, 8);   /* offset */
            f[1] = (int64_t)ukx_get64(v, 16);  /* freq */
            f[2] = (int64_t)ukx_get64(v, 24);  /* maxerror */
            f[3] = (int64_t)ukx_get64(v, 32);  /* esterror */
            memcpy(&status_in, v + 40, 4);
            f[4] = (int64_t)ukx_get64(v, 48);  /* constant */
            f[5] = (int64_t)ukx_get64(v, 72);  /* time sec */
            f[6] = (int64_t)ukx_get64(v, 80);  /* time sub */
            f[7] = (int64_t)ukx_get64(v, 88);  /* tick */
            memcpy(&tai_in, v + 160, 4);
            /* 全校验后整单生效, 不部分应用。 */
            if ((modes & 0x4000u) &&
                (f[7] < 9000 || f[7] > 11000))
                return -UK_EINVAL;
            if ((modes & 0x4u) && f[2] < 0) return -UK_EINVAL;
            if ((modes & 0x8u) && f[3] < 0) return -UK_EINVAL;
            if (modes & 0x100u) { /* SEToffset 子秒范围 */
                int64_t lim = nano ? 1000000000ll : 1000000ll;
                if (f[6] < 0 || f[6] >= lim ||
                    f[5] > 1000000000ll || f[5] < -1000000000ll)
                    return -UK_EINVAL;
            }
            if (modes & 0x2000u) k->adj_nano = 1;
            if (modes & 0x1000u) k->adj_nano = 0;
            if (modes & 0x1u) { /* offset 钳 MAXPHASE */
                int64_t ns = f[0] > 500000000ll / unit ?
                    500000000ll : f[0] < -500000000ll / unit ?
                    -500000000ll : f[0] * unit;
                k->adj_offset_ns = ns;
                k->adj_slew_rem = 0; /* phase31 新剩余量起算 */
            }
            if (modes & 0x2u)
                k->adj_freq = f[1] > 32768000ll ? 32768000ll :
                    f[1] < -32768000ll ? -32768000ll : f[1];
            if (modes & 0x4u) k->adj_maxerror_ns =
                f[2] > (int64_t)4e15 ? (int64_t)4e15 : f[2] * unit;
            if (modes & 0x8u) k->adj_esterror_ns =
                f[3] > (int64_t)4e15 ? (int64_t)4e15 : f[3] * unit;
            if (modes & 0x10u) { /* status 只写低八位 */
                k->adj_status = status_in & 0xff;
                /* guest phase32: INS/DEL 武装闰秒状态机
                 * (同写 INS 优先, 宿主无 CAP_SYS_TIME
                 * 写面 EPERM 先行未实测此形); 无 INS/DEL
                 * 取消待插入 (OOP/WAIT 不受写面取消)。 */
                if (status_in & 0x10) leap_arm = 1;
                else if (status_in & 0x20) leap_arm = 2;
                else if (k->adj_leap_state == 1 ||
                         k->adj_leap_state == 2)
                    k->adj_leap_state = 0;
            }
            if (modes & 0x20u)
                k->adj_constant = f[4] < 0 ? 0 :
                    f[4] > 6 ? 6 : f[4];
            if (modes & 0x80u) {
                k->adj_tai = tai_in; k->adj_tai_set = 1;
                k->adj_leap_tai = 0; /* phase32 绝对值覆盖 */
            }
            if (modes & 0x100u) /* 真加虚拟墙钟 */
                k->wall_off_ns += f[5] * 1000000000ll +
                    f[6] * unit;
            if (modes & 0x4000u) k->adj_tick = f[7];
            if (leap_arm) {
                /* 触发界按本单全部写面生效后墙钟算:
                 * 下一 UTC 午夜 (INS) / 午夜前一秒起点
                 * (DEL, 已入最后一秒则顺延一日)。 */
                struct timespec now; int64_t wall, q, at;
                uk_now_real(k, &now);
                wall = (int64_t)now.tv_sec * 1000000000ll +
                       now.tv_nsec;
                q = now.tv_sec / 86400;
                if (now.tv_sec % 86400 < 0) q--;
                at = (q + 1) * 86400ll * 1000000000ll;
                if (leap_arm == 2) at -= 1000000000ll;
                if (at <= wall) at += 86400ll * 1000000000ll;
                k->adj_leap_at_ns = at;
                k->adj_leap_state = leap_arm;
            }
        }
        /* 回填全 timex (pad 清零), time=虚拟墙钟。 */
        memset(v, 0, sizeof(v));
        memcpy(v, &modes, 4);
        nano = k->adj_nano;
        /* SS_READ 恒 us (adjtime 形), modes=0 按现分辨率;
         * 两面同一剩余量 (phase31 统一)。 */
        ukx_put64(v, 8, (uint64_t)(modes == 0xa001u ?
            k->adj_offset_ns / 1000 :
            k->adj_offset_ns / (nano ? 1 : 1000)));
        ukx_put64(v, 16, (uint64_t)k->adj_freq);
        ukx_put64(v, 24, (uint64_t)
            (k->adj_maxerror_ns / (nano ? 1 : 1000)));
        ukx_put64(v, 32, (uint64_t)
            (k->adj_esterror_ns / (nano ? 1 : 1000)));
        { int32_t st = k->adj_status | (nano ? 0x2000 : 0);
          memcpy(v + 40, &st, 4); }
        ukx_put64(v, 48, (uint64_t)k->adj_constant);
        ukx_put64(v, 56, 1); /* precision */
        ukx_put64(v, 64, 32768000ll); /* tolerance */
        { struct timespec now; uk_now_real(k, &now);
          ukx_put64(v, 72, (uint64_t)now.tv_sec);
          ukx_put64(v, 80, (uint64_t)(now.tv_nsec / 1000)); }
        ukx_put64(v, 88, (uint64_t)k->adj_tick);
        { int32_t tai = k->adj_tai;
          if (!k->adj_tai_set) { /* 宿主 tai-real 差 */
              struct timespec rt, tt;
              tai = 0;
#ifdef CLOCK_TAI
              if (!clock_gettime(CLOCK_REALTIME, &rt) &&
                  !clock_gettime(CLOCK_TAI, &tt))
                  tai = (int32_t)(tt.tv_sec - rt.tv_sec);
#else
              (void)rt; (void)tt;
#endif
              tai += k->adj_leap_tai; /* phase32 闰秒步进 */
          }
          memcpy(v + 160, &tai, 4); }
        if (vm_write(k, buf, v, 208)) return -UK_EFAULT;
        /* 返回 clock state: UNSYNC=TIME_ERROR 优先, 余
         * 闰秒状态机 INS/DEL/OOP/WAIT, 其余 TIME_OK。
         * guest phase32: WAIT 只回一次, 回后转 OK
         * (UNSYNC 遮蔽时不消费, 清 UNSYNC 后仍回)。 */
        state = (k->adj_status & 0x40) ? 5 : k->adj_leap_state;
        if (state == 4) k->adj_leap_state = 0;
        return state; }
    /* ---- POSIX mq 180-185, 418/419 ---- */
    case 180: { /* mq_open(name, oflag, mode, attr) */
        char name[64]; int i;
        if (vm_str(k, a0, name, sizeof(name)))
            return -UK_ENAMETOOLONG;
        for (i = 0; i < UK_NMQ; i++)
            if (s->mq[i].used && !strcmp(s->mq[i].name, name) &&
                !s->mq[i].unlink_pending) break;
        if (i == UK_NMQ) {
            uint32_t want_maxmsg = 10, want_msgsize = UK_MQ_MSGSIZE_MAX;
            if (!(a1 & 0100u)) return -UK_ENOENT; /* O_CREAT */
            if (a3) { /* attr 先校验后建队列: 失败不留半建队列。
                       * Linux: maxmsg/msgsize <=0 或超上限 EINVAL,
                       * 此前超限静默回落默认, 应用以为开了大队列。 */
                uint8_t v[64]; uint64_t mm, ms;
                if (uk_mem_check(k, a3, 64, 1)) return -UK_EFAULT;
                memcpy(v, k->mem + a3, 64);
                mm = ukx_get64(v, 8); ms = ukx_get64(v, 16);
                if (!mm || mm > UK_NMQMSG ||
                    !ms || ms > UK_MQ_MSGSIZE_MAX)
                    return -UK_EINVAL;
                want_maxmsg = (uint32_t)mm;
                want_msgsize = (uint32_t)ms;
            }
            if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
            if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
            for (i = 0; i < UK_NMQ; i++) if (!s->mq[i].used) break;
            if (i == UK_NMQ) return -UK_ENOSPC;
            ukx_mq_clear_msgs(s, i); /* 复用槽防陈旧指针 */
            memset(&s->mq[i], 0, sizeof(s->mq[i]));
            s->mq[i].used = 1;
            snprintf(s->mq[i].name, sizeof(s->mq[i].name), "%s", name);
            s->mq[i].maxmsg = want_maxmsg;
            s->mq[i].msgsize = want_msgsize;
        } else if ((a1 & 0300u) == 0300u) return -UK_EEXIST;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        s->mq[i].ref++;
        return ukx_alloc_fd_kind(k, UK_FD_MQ, i, a1); }
    case 181: { /* mq_unlink(name) */
        char name[64]; int i;
        if (vm_str(k, a0, name, sizeof(name)))
            return -UK_ENAMETOOLONG;
        for (i = 0; i < UK_NMQ; i++)
            if (s->mq[i].used && !strcmp(s->mq[i].name, name) &&
                !s->mq[i].unlink_pending) {
                s->mq[i].unlink_pending = 1;
                if (s->mq[i].ref <= 0) {
                    ukx_mq_clear_msgs(s, i);
                    s->mq[i].used = 0;
                }
                return 0;
            }
        return -UK_ENOENT; }
    case 182: case 418: { /* mq_timedsend: 满时阻塞 fd 真等待
        * (kind12 重放/waiter), O_NONBLOCK EAGAIN, abs 到期
        * ETIMEDOUT (phase70) */
        int idx; int64_t remain_ms; int32_t ae;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MQ) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (a3 > 31) return -UK_EINVAL; /* BA2 prio 上限 */
        if (a2 > s->mq[idx].msgsize) return -UKX_EMSGSIZE;
        ae = ukx_mq_abs(k, a4, &remain_ms);
        if (ae == -UK_EINVAL || ae == -UK_EFAULT) return ae;
        if (uk_mem_check(k, a1, a2, 1)) return -UK_EFAULT;
        if (s->mq[idx].nmsg >= s->mq[idx].maxmsg) {
            if (ae) return ae; /* 已过期 ETIMEDOUT */
            return ukx_mq_block(k, a0, idx, 0, a1, a2, a3, remain_ms);
        }
        { uint32_t pos = s->mq[idx].nmsg;
          s->mq[idx].msg[pos].data =
              (uint8_t *)xmalloc(a2 ? a2 : 1);
          s->mq[idx].msg[pos].prio = a3;
          s->mq[idx].msg[pos].len = a2;
          memcpy(s->mq[idx].msg[pos].data, k->mem + a1, a2);
          s->mq[idx].nmsg++; }
        if (s->mq[idx].notify_sig && s->mq[idx].nmsg == 1) {
            uk_proc *q = uk_proc_find(k, s->mq[idx].notify_pid);
            if (q) uk_sig_send(k, q, s->mq[idx].notify_sig);
            s->mq[idx].notify_sig = 0;
        }
        uk_service_waiters(k); /* 唤醒阻塞 receive 的 sibling */
        return 0; }
    case 183: case 419: { /* mq_timedreceive: 空时阻塞 fd 真等待
        * (kind12), 口径同 send (phase70) */
        int idx; uint32_t i, best = 0; int64_t remain_ms; int32_t ae;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MQ) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (a2 < s->mq[idx].msgsize) return -UKX_EMSGSIZE;
        ae = ukx_mq_abs(k, a4, &remain_ms);
        if (ae == -UK_EINVAL || ae == -UK_EFAULT) return ae;
        if (uk_mem_check(k, a1, s->mq[idx].msgsize, 2))
            return -UK_EFAULT;
        if (a3 && uk_mem_check(k, a3, 4, 2)) return -UK_EFAULT;
        if (!s->mq[idx].nmsg) {
            if (ae) return ae; /* 已过期 ETIMEDOUT */
            return ukx_mq_block(k, a0, idx, 1, a1, a2, a3, remain_ms);
        }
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
          free(s->mq[idx].msg[best].data);
          memmove(&s->mq[idx].msg[best], &s->mq[idx].msg[best + 1],
                  (s->mq[idx].nmsg - best - 1) *
                  sizeof(s->mq[idx].msg[0]));
          s->mq[idx].nmsg--;
          s->mq[idx].msg[s->mq[idx].nmsg].data = NULL;
          s->mq[idx].msg[s->mq[idx].nmsg].prio = 0;
          s->mq[idx].msg[s->mq[idx].nmsg].len = 0;
          uk_service_waiters(k); /* 唤醒阻塞 send 的 sibling */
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
        for (i = 0; i < UK_NMSGQ; i++)
            if (s->msgq[i].used && s->msgq[i].key == (int32_t)a0 &&
                (int32_t)a0 != 0) break;
        if (i < UK_NMSGQ) {
            if ((a1 & 0300u) == 0300u) return -UK_EEXIST;
            return i;
        }
        if ((int32_t)a0 != 0 && !(a1 & 01000u)) return -UK_ENOENT;
        for (i = 0; i < UK_NMSGQ; i++) if (!s->msgq[i].used) break;
        if (i == UK_NMSGQ) return -UK_ENOSPC;
        ukx_msgq_clear_msgs(s, i); /* 复用槽防陈旧指针 */
        memset(&s->msgq[i], 0, sizeof(s->msgq[i]));
        s->msgq[i].used = 1; s->msgq[i].key = (int32_t)a0;
        s->msgq[i].qbytes = UK_MSGQ_QBYTES_MAX;
        s->msgq[i].uid = s->msgq[i].cuid = p->euid;
        s->msgq[i].gid = s->msgq[i].cgid = p->egid;
        s->msgq[i].mode = a1 & 0777u;
        s->msgq[i].seq = ++s->msgq_seq & 0xffffu;
        s->msgq[i].ctime = ukx_wall_sec(k);
        return i; }
    case 187: { /* msgctl(msqid, cmd, buf) */
        if (a1 == 3 || a1 == 12) { /* IPC_INFO/MSG_INFO (phase50):
            * 忽略 msqid, 回最高 used 下标 (空表 0, 同宿主 Linux);
            * msginfo 32B: pool@0 map@4 max@8 mnb@12 mni@16
            * ssz@20 tql@24 seg@28(u16)。MSG_INFO 三面为实况
            * (队列数/消息数/字节数), IPC_INFO 为上限口径。 */
            uint8_t v[32]; int i, used = 0, maxid = 0;
            uint32_t nmsg = 0, cbytes = 0;
            if (!a2) return -UK_EFAULT;
            for (i = 0; i < UK_NMSGQ; i++) if (s->msgq[i].used) {
                used++; maxid = i;
                nmsg += s->msgq[i].nmsg; cbytes += s->msgq[i].cbytes;
            }
            memset(v, 0, sizeof(v));
            if (a1 == 12) {
                memcpy(v + 0, &used, 4);
                memcpy(v + 4, &nmsg, 4);
                memcpy(v + 24, &cbytes, 4);
            } else {
                int pool = UK_NMSGQ * (UK_MSGQ_QBYTES_MAX / 1024);
                int map = UK_NMSGQ * UK_NMSGQMSG;
                memcpy(v + 0, &pool, 4);
                memcpy(v + 4, &map, 4);
                memcpy(v + 24, &map, 4);
            }
            { int mx = UK_MSGQ_MSGSIZE_MAX, mnb = UK_MSGQ_QBYTES_MAX;
              int mni = UK_NMSGQ, ssz = UK_MSGQ_MSGSIZE_MAX;
              uint16_t seg = (uint16_t)(UK_NMSGQ * UK_NMSGQMSG);
              memcpy(v + 8, &mx, 4); memcpy(v + 12, &mnb, 4);
              memcpy(v + 16, &mni, 4); memcpy(v + 20, &ssz, 4);
              memcpy(v + 28, &seg, 2); }
            if (vm_write(k, a2, v, 32)) return -UK_EFAULT;
            return maxid;
        }
        if (a0 >= UK_NMSGQ || !s->msgq[a0].used) return -UK_EINVAL;
        if (a1 == 0) { /* IPC_RMID: 待收消息一并释放 */
            ukx_msgq_clear_msgs(s, (int)a0);
            s->msgq[a0].used = 0;
            uk_service_waiters(k); /* phase71: 等待者回 EIDRM */
            return 0; }
        if (a1 == 1) { /* IPC_SET: qbytes@88 (phase47) + perm (phase48) */
            uint8_t v[120]; uint64_t qb; uint16_t md;
            if (uk_mem_check(k, a2, 120, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a2, 120);
            qb = ukx_get64(v, 88);
            /* 校验先行: 失败时 perm/qbytes 原子不变 */
            if (!qb || qb > UK_MSGQ_QBYTES_MAX) return -UK_EINVAL;
            s->msgq[a0].qbytes = (uint32_t)qb;
            memcpy(&s->msgq[a0].uid, v + 4, 4);
            memcpy(&s->msgq[a0].gid, v + 8, 4);
            memcpy(&md, v + 20, 2);
            s->msgq[a0].mode = md & 0777u;
            /* key/cuid/cgid/seq 不可改 (Linux ipc_set_perm 口径) */
            s->msgq[a0].ctime = ukx_wall_sec(k);
            return 0;
        }
        if (a1 == 2 || a1 == 11 || a1 == 13) { /* IPC_STAT/
            * MSG_STAT/MSG_STAT_ANY: msqid_ds 120B, 后两者回 id
            * (phase50; ANY 与 STAT 同面, allow-only 无权限差) */
            if (a2) {
                uint8_t v[120]; memset(v, 0, sizeof(v));
                memcpy(v + 0, &s->msgq[a0].key, 4);
                memcpy(v + 4, &s->msgq[a0].uid, 4);
                memcpy(v + 8, &s->msgq[a0].gid, 4);
                memcpy(v + 12, &s->msgq[a0].cuid, 4);
                memcpy(v + 16, &s->msgq[a0].cgid, 4);
                { uint16_t md = (uint16_t)s->msgq[a0].mode;
                  uint16_t sq = (uint16_t)s->msgq[a0].seq;
                  memcpy(v + 20, &md, 2); memcpy(v + 24, &sq, 2); }
                ukx_put64(v, 48, (uint64_t)s->msgq[a0].stime);
                ukx_put64(v, 56, (uint64_t)s->msgq[a0].rtime);
                ukx_put64(v, 64, (uint64_t)s->msgq[a0].ctime);
                ukx_put64(v, 72, s->msgq[a0].cbytes);
                ukx_put64(v, 80, s->msgq[a0].nmsg);
                ukx_put64(v, 88, s->msgq[a0].qbytes);
                /* phase13 lspid/lrpid 观察者视图 */
                ukx_put64(v, 96, uk_pid_for_viewer(k, p, s->msgq[a0].lspid));
                ukx_put64(v, 104, uk_pid_for_viewer(k, p, s->msgq[a0].lrpid));
                if (vm_write(k, a2, v, 120)) return -UK_EFAULT;
            }
            return a1 == 2 ? 0 : (int32_t)a0;
        }
        return -UK_EINVAL; }
    case 189: { /* msgsnd(msqid, msgp, msgsz, flags): 满时无
        * IPC_NOWAIT 真阻塞 kind13 (phase71), NOWAIT 回 EAGAIN */
        int32_t r;
        if (a3 & ~04000u) return -UK_EINVAL; /* BA2 */
        if (a0 >= UK_NMSGQ || !s->msgq[a0].used)
            return uk_tls_block_kind == 13 ? -UKX_EIDRM : -UK_EINVAL;
        if (a2 > UK_MSGQ_MSGSIZE_MAX) return -UK_EINVAL;
        if (uk_mem_check(k, a1, 8 + a2, 1)) return -UK_EFAULT;
        r = ukx_msg_try(k, (int)a0, 0, a1, a2, 0, a3, p->pid, k->mem, 1, NULL);
        if (r != -UK_EAGAIN) {
            if (!r) uk_service_waiters(k);
            return r;
        }
        if (a3 & 04000u) return -UK_EAGAIN; /* IPC_NOWAIT */
        k->block_req.kind = 13; k->block_req.obj = (int32_t)a0;
        k->block_req.buf = a1; k->block_req.len = a2;
        k->block_req.options = a3; k->block_req.wait_pid = 0;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN; }
    case 188: { /* msgrcv(msqid, msgp, msgsz, msgtyp, flags):
        * 无匹配无 IPC_NOWAIT 真阻塞 kind13 (phase71),
        * NOWAIT 回 ENOMSG */
        int32_t r;
        if (a4 & ~(04000u|010000u|020000u|040000u)) return -UK_EINVAL;
        if (a0 >= UK_NMSGQ || !s->msgq[a0].used)
            return uk_tls_block_kind == 13 ? -UKX_EIDRM : -UK_EINVAL;
        r = ukx_msg_try(k, (int)a0, 1, a1, a2, (int32_t)a3, a4,
                        p->pid, k->mem, 1, NULL);
        if (r != -UK_EAGAIN) {
            if (r >= 0) uk_service_waiters(k);
            return r;
        }
        if (a4 & 04000u) return -UKX_ENOMSG; /* IPC_NOWAIT */
        /* phase72: 登记阻塞前预查 copy-out 写面 (实际条长
         * <=8192, 查 8+min(msgsz,8192)); waiter 完成面不查
         * prot, 靠此预查。真内核到达后才 copy, 坏缓冲先
         * 阻塞后 EFAULT, 时序差登记。 */
        if (uk_mem_check(k, a1,
                         8u + (a2 > UK_MSGQ_MSGSIZE_MAX
                                   ? UK_MSGQ_MSGSIZE_MAX : a2), 2))
            return -UK_EFAULT;
        k->block_req.kind = 13; k->block_req.obj = (int32_t)a0;
        k->block_req.buf = a1; k->block_req.len = a2;
        k->block_req.options = 0x80000000u | a4;
        k->block_req.wait_pid = (int32_t)a3;
        k->block_req.timeout_ms = -1;
        return -UK_EAGAIN; }
    /* ---- SysV sem 190-193, 420 ---- */
    case 190: { /* semget(key, nsems, flags) */
        int i;
        for (i = 0; i < UK_NSEM; i++)
            if (s->sem[i].used && s->sem[i].key == (int32_t)a0 &&
                (int32_t)a0 != 0) break;
        if (i < UK_NSEM) {
            if ((a2 & 0300u) == 0300u) return -UK_EEXIST;
            return i;
        }
        if ((int32_t)a0 != 0 && !(a2 & 01000u)) return -UK_ENOENT;
        if (!a1 || a1 > 32) return -UK_EINVAL;
        for (i = 0; i < UK_NSEM; i++) if (!s->sem[i].used) break;
        if (i == UK_NSEM) return -UK_ENOSPC;
        memset(&s->sem[i], 0, sizeof(s->sem[i]));
        s->sem[i].used = 1; s->sem[i].key = (int32_t)a0;
        s->sem[i].nsems = (int)a1;
        s->sem[i].uid = s->sem[i].cuid = p->euid;
        s->sem[i].gid = s->sem[i].cgid = p->egid;
        s->sem[i].mode = a2 & 0777u;
        s->sem[i].seq = ++s->sem_seq & 0xffffu;
        s->sem[i].ctime = ukx_wall_sec(k);
        return i; }
    case 191: { /* semctl(semid, semnum, cmd, arg) */
        if (a2 == 3 || a2 == 19) { /* IPC_INFO/SEM_INFO (phase50):
            * 忽略 semid, 回最高 used 下标 (空表 0); seminfo 40B
            * 十个 int: map/mni/mns/mnu/msl/opm/ume/usz/vmx/aem。
            * SEM_INFO 的 usz/aem 为实况 (组数/信号量总数),
            * IPC_INFO 为上限 (usz=undo 条目字节数 20)。 */
            uint8_t v[40]; int i, used = 0, maxid = 0, nsems = 0;
            int f[10];
            if (!a3) return -UK_EFAULT;
            for (i = 0; i < UK_NSEM; i++) if (s->sem[i].used) {
                used++; maxid = i; nsems += s->sem[i].nsems;
            }
            f[0] = UK_NSEM; f[1] = UK_NSEM;
            f[2] = UK_NSEM * 32; f[3] = UK_NSEMUNDO;
            f[4] = 32; f[5] = 32; f[6] = UK_NSEMUNDO;
            f[7] = a2 == 19 ? used : 20;
            f[8] = 32767;
            f[9] = a2 == 19 ? nsems : 32767;
            memcpy(v, f, sizeof(v));
            if (vm_write(k, a3, v, 40)) return -UK_EFAULT;
            return maxid;
        }
        if (a0 >= UK_NSEM || !s->sem[a0].used) return -UK_EINVAL;
        switch (a2) {
        case 0: /* IPC_RMID (phase53: 清 adj 防槽位复用串扰) */
            ukx_semundo_clear(s, (int)a0, -1);
            s->sem[a0].used = 0; return 0;
        case 1: { /* IPC_SET: perm 面 (phase49), 坏指针原子不变 */
            uint8_t v[88];
            if (uk_mem_check(k, a3, 88, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a3, 88);
            ukx_ipc_perm_set(v, &s->sem[a0].uid, &s->sem[a0].gid,
                             &s->sem[a0].mode);
            s->sem[a0].ctime = ukx_wall_sec(k);
            return 0; }
        case 2: case 18: case 20: { /* IPC_STAT/SEM_STAT/
            * SEM_STAT_ANY: semid64_ds 88B, 后两者回 id (phase50) */
            if (a3) {
                uint8_t v[88]; memset(v, 0, sizeof(v));
                ukx_ipc_perm_fill(v, s->sem[a0].key, s->sem[a0].uid,
                                  s->sem[a0].gid, s->sem[a0].cuid,
                                  s->sem[a0].cgid, s->sem[a0].mode,
                                  s->sem[a0].seq);
                ukx_put64(v, 48, (uint64_t)s->sem[a0].otime);
                ukx_put64(v, 56, (uint64_t)s->sem[a0].ctime);
                ukx_put64(v, 64, (uint64_t)s->sem[a0].nsems);
                if (vm_write(k, a3, v, 88)) return -UK_EFAULT;
            }
            return a2 == 2 ? 0 : (int32_t)a0; }
        case 11: /* GETPID (phase52: 坏 semnum EINVAL, 宿主实测) */
            if (a1 >= (uint32_t)s->sem[a0].nsems) return -UK_EINVAL;
            return (int32_t)uk_pid_for_viewer(k, p, s->sem[a0].last_pid); /* phase13 GETPID 视图 */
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
        case 16: /* SETVAL (phase52: 值域 0..32767, 超限
            * ERANGE 原值不变, 宿主实测 32768/-1 皆然) */
            if (a1 >= (uint32_t)s->sem[a0].nsems) return -UK_EINVAL;
            if ((int32_t)a3 < 0 || (int32_t)a3 > 32767)
                return -UK_ERANGE;
            s->sem[a0].val[a1] = (int)a3;
            /* phase53: SETVAL 清该 sem 全部进程 adj (宿主实测) */
            ukx_semundo_clear(s, (int)a0, (int)a1);
            s->sem[a0].ctime = ukx_wall_sec(k); /* phase49 */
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
            /* phase52: 任一超 32767 整组 ERANGE 原子不变 */
            for (i = 0; i < s->sem[a0].nsems; i++) {
                uint16_t x; memcpy(&x, v + i * 2, 2);
                if (x > 32767) return -UK_ERANGE;
            }
            for (i = 0; i < s->sem[a0].nsems; i++) {
                uint16_t x; memcpy(&x, v + i * 2, 2);
                s->sem[a0].val[i] = x;
            }
            /* phase53: SETALL 清整组 adj (宿主实测) */
            ukx_semundo_clear(s, (int)a0, -1);
            s->sem[a0].ctime = ukx_wall_sec(k); /* phase49 */
            return 0; }
        default: return -UK_EINVAL;
        } }
    case 192: case 193: case 420: { /* semtimedop/semop: 真阻塞
        * (NOWAIT 回 EAGAIN; 否则 block_req kind11 waiter/重放,
        * semtimedop 超时回 EAGAIN) */
        uint32_t i; int nowait = 0; int32_t r;
        if (a0 >= UK_NSEM || !s->sem[a0].used) return -UK_EINVAL;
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
        for (i = 0; i < UK_NSHM; i++)
            if (s->shm[i].used && !s->shm[i].destroyed &&
                s->shm[i].key == (int32_t)a0 && (int32_t)a0 != 0) break;
        if (i < UK_NSHM) {
            if ((a2 & 0300u) == 0300u) return -UK_EEXIST;
            if (a1 && a1 > s->shm[i].size) return -UK_EINVAL;
            return i;
        }
        if ((int32_t)a0 != 0 && !(a2 & 01000u)) return -UK_ENOENT;
        if (!a1 || a1 > (64u << 20)) return -UK_EINVAL;
        for (i = 0; i < UK_NSHM; i++) if (!s->shm[i].used) break;
        if (i == UK_NSHM) return -UK_ENOSPC;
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
        s->shm[i].uid = s->shm[i].cuid = p->euid;
        s->shm[i].gid = s->shm[i].cgid = p->egid;
        s->shm[i].mode = a2 & 0777u;
        s->shm[i].seq = ++s->shm_seq & 0xffffu;
        s->shm[i].ctime = ukx_wall_sec(k);
        s->shm[i].cpid = p->pid;
        return i; }
    case 195: { /* shmctl(shmid, cmd, buf) */
        if (a1 == 3 || a1 == 14) { /* IPC_INFO/SHM_INFO (phase50):
            * 忽略 shmid, 回最高 used 下标 (空表 0)。IPC_INFO 回
            * shminfo64 72B (max/min/mni/seg/all 五个 u64 + unused);
            * SHM_INFO 回 shm_info 48B: used_ids@0(i32, 含已 RMID
            * 未 detach 段) tot@8 rss@16 swp@24 attempts@32
            * successes@40 (u64, tot/rss 以页计; memfs 全分配
            * 故 rss=tot, 无 swap 三面 0)。 */
            int i, used = 0, maxid = 0;
            uint64_t pages = 0;
            if (!a2) return -UK_EFAULT;
            for (i = 0; i < UK_NSHM; i++) if (s->shm[i].used) {
                used++; maxid = i;
                pages += (s->shm[i].size + 4095u) / 4096u;
            }
            if (a1 == 3) {
                uint8_t v[72]; memset(v, 0, sizeof(v));
                ukx_put64(v, 0, 64ull << 20);      /* shmmax */
                ukx_put64(v, 8, 1);                /* shmmin */
                ukx_put64(v, 16, UK_NSHM);         /* shmmni */
                ukx_put64(v, 24, UK_NSHMATT);      /* shmseg */
                ukx_put64(v, 32, (uint64_t)UK_NSHM *
                                 ((64ull << 20) / 4096)); /* shmall 页 */
                if (vm_write(k, a2, v, 72)) return -UK_EFAULT;
            } else {
                uint8_t v[48]; memset(v, 0, sizeof(v));
                memcpy(v + 0, &used, 4);
                ukx_put64(v, 8, pages);
                ukx_put64(v, 16, pages);
                if (vm_write(k, a2, v, 48)) return -UK_EFAULT;
            }
            return maxid;
        }
        if (a0 >= UK_NSHM || !s->shm[a0].used) return -UK_EINVAL;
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
        if (a1 == 11 || a1 == 12) { /* SHM_LOCK/UNLOCK (phase51):
            * 宿主 Linux 实测: 幂等回 0 (重复 lock/unlock 皆然),
            * 锁不随进程退出解除 (段级状态非进程级), destroyed
            * 未 detach 段仍可 lock/unlock; STAT mode 置
            * SHM_LOCKED 02000。allow-only 不查 CAP_IPC_LOCK/
            * RLIMIT_MEMLOCK。memfs 全驻留无 swap, 锁为状态面。 */
            s->shm[a0].locked = (a1 == 11);
            return 0; }
        if (a1 == 1) { /* IPC_SET: perm 面 (phase49), 坏指针原子不变 */
            uint8_t v[112];
            if (uk_mem_check(k, a2, 112, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a2, 112);
            ukx_ipc_perm_set(v, &s->shm[a0].uid, &s->shm[a0].gid,
                             &s->shm[a0].mode);
            s->shm[a0].ctime = ukx_wall_sec(k);
            return 0;
        }
        if (a1 == 2 || a1 == 13 || a1 == 15) { /* IPC_STAT/
            * SHM_STAT/SHM_STAT_ANY: shmid64_ds 112B, nattch@88
            * (旧 @96 错位修正), 后两者回 id (phase50) */
            if (a2) {
                uint8_t v[112]; memset(v, 0, sizeof(v));
                ukx_ipc_perm_fill(v, s->shm[a0].key, s->shm[a0].uid,
                                  s->shm[a0].gid, s->shm[a0].cuid,
                                  s->shm[a0].cgid,
                                  s->shm[a0].mode
                                  | (s->shm[a0].locked ? 02000u : 0)
                                  | (s->shm[a0].destroyed ? 01000u : 0),
                                  s->shm[a0].seq);
                ukx_put64(v, 48, s->shm[a0].size);
                ukx_put64(v, 56, (uint64_t)s->shm[a0].atime);
                ukx_put64(v, 64, (uint64_t)s->shm[a0].dtime);
                ukx_put64(v, 72, (uint64_t)s->shm[a0].ctime);
                memcpy(v + 80, &s->shm[a0].cpid, 4);
                memcpy(v + 84, &s->shm[a0].lpid, 4);
                ukx_put64(v, 88, (uint64_t)s->shm[a0].nattch);
                if (vm_write(k, a2, v, 112)) return -UK_EFAULT;
            }
            return a1 == 2 ? 0 : (int32_t)a0;
        }
        return -UK_EINVAL; }
    case 196: { /* shmat(shmid, addr, flags): MAP_SHARED 真共享映射
                   * (并发 attach 经 syscall 边界 sync/refresh 互见,
                   * 非拷贝入/出; 纯自旋无 syscall 不刷新为登记边界) */
        int i, tfd; int32_t r; uint32_t hint = a1, mflags = 1;
        if (a0 >= UK_NSHM || !s->shm[a0].used || s->shm[a0].destroyed)
            return -UK_EINVAL;
        if (a2 & ~0xf000u) return -UK_EINVAL;
        if (hint && (hint & 4095)) {
            if (a2 & 0x2000u) hint &= ~4095u; /* SHM_RND */
            else return -UK_EINVAL;
        }
        if (a2 & 0x4000u) mflags |= 0x10; /* SHM_REMAP -> MAP_FIXED */
        tfd = uk_alloc_fd(k);
        if (tfd < 0) return -UK_EMFILE;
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
        s->shm[a0].atime = ukx_wall_sec(k); /* phase49 */
        s->shm[a0].lpid = p->pid;
        for (i = 0; i < UK_NSHMATT; i++) if (!s->shmatt[i].used) break;
        if (i < UK_NSHMATT) {
            s->shmatt[i].used = 1; s->shmatt[i].pid = p->pid;
            s->shmatt[i].shmid = (int)a0;
            s->shmatt[i].addr = (uint32_t)r;
            s->shm[a0].nattch++;
        }
        return r; }
    case 197: { /* shmdt(addr): munmap (共享写回由 maps sync 承接) */
        int i;
        for (i = 0; i < UK_NSHMATT; i++)
            if (s->shmatt[i].used && s->shmatt[i].addr == a0 &&
                s->shmatt[i].pid == p->pid) break;
        if (i == UK_NSHMATT) return -UK_EINVAL;
        { int id = s->shmatt[i].shmid;
          (void)ukx_inner(k, 215, a0, s->shm[id].size, 0, 0, 0, 0);
          s->shmatt[i].used = 0;
          if (s->shm[id].nattch > 0) s->shm[id].nattch--;
          s->shm[id].dtime = ukx_wall_sec(k); /* phase49 */
          s->shm[id].lpid = p->pid;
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
        for (i = 0; i < UK_NKEYS; i++)
            if (s->keys[i].used && !strcmp(s->keys[i].type, type) &&
                !strcmp(s->keys[i].desc, desc) &&
                !s->keys[i].revoked) break;
        if (i == UK_NKEYS) {
            for (i = 0; i < UK_NKEYS; i++) if (!s->keys[i].used) break;
            if (i == UK_NKEYS) return -UK_ENOSPC;
            memset(&s->keys[i], 0, sizeof(s->keys[i]));
            s->keys[i].used = 1;
            s->keys[i].id = s->next_key_id++;
            snprintf(s->keys[i].type, sizeof(s->keys[i].type),
                     "%s", type);
            snprintf(s->keys[i].desc, sizeof(s->keys[i].desc),
                     "%s", desc);
            /* SELinux 本体 phase3: keycreate 落标 (未设=创建者域) */
            uk_secore_create_label(k, p->se_keycreate,
                                   s->keys[i].se_label,
                                   sizeof(s->keys[i].se_label));
        }
        memcpy(s->keys[i].payload, k->mem + a2, a3);
        s->keys[i].plen = a3;
        /* 本体 phase6: key 标签参与评估 (keycreate 落标) */
        { static const char *kp[] = { "write" };
          uk_secore_obj_hook(k, s->keys[i].se_label, "key", kp, 1,
                             "add_key"); }
        return s->keys[i].id; }
    case 218: { /* request_key(type, desc, callout, ringid) */
        char type[32], desc[64]; int i, e_;
        e_ = vm_str(k, a0, type, sizeof(type));
        if (!e_) e_ = vm_str(k, a1, desc, sizeof(desc));
        if (e_) return e_;
        for (i = 0; i < UK_NKEYS; i++)
            if (s->keys[i].used && !strcmp(s->keys[i].type, type) &&
                !strcmp(s->keys[i].desc, desc)) {
                if (s->keys[i].revoked) return -UKX_EKEYREVOKED;
                { static const char *kp[] = { "search" };
                  uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                     kp, 1, "request_key"); }
                return s->keys[i].id;
            }
        return -UK_ENOENT; }
    case 219: { /* keyctl(cmd, ...) */
        int i;
        switch (a0) {
        case 0: case 1: { /* GET_KEYRING_ID/JOIN_SESSION */
            /* intercept phase19: 钥匙环定位/加入此前零决策点
             * 直接 return 1。模型无 keyring 客体对象, 同
             * phase18 空标自域评估登记, 不伪造客体:
             * GET_KEYRING_ID 定位既有环评 search,
             * JOIN_SESSION 加入/新建会话环评 create
             * (真内核 security_key_alloc 面)。统一试走
             * 最好: allow 直通不记 FINDING, would-deny
             * 记 FINDING granted=1, 只放行结果不变。
             * key 类不在现行策略类表, class-absent 为
             * 预期, 补类属策略线, 未冒充直通。未实现
             * cmd (INSTANTIATE 等) 确定 EINVAL 无成功面
             * 不决策、登记。 */
            const char *kp[1] = { a0 == 0 ? "search" : "create" };
            uk_secore_obj_hook(k, "", "key", kp, 1,
                               a0 == 0 ? "keyctl_get_keyring_id"
                                       : "keyctl_join_session");
            return 1; }
        case 3: /* REVOKE */
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    static const char *kp[] = { "setattr" };
                    uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                       kp, 1, "keyctl_revoke");
                    s->keys[i].revoked = 1; return 0;
                }
            return -UK_ENOENT;
        case 2: case 4: case 5: case 7: case 8: case 9: case 10: {
            /* intercept phase18: keyctl 写/搜面此前零决策点
             * 直接 return 0。真内核 selinux_key_* 以 key
             * 标签为客体评估 key 类: UPDATE/CLEAR/UNLINK
             * write、CHOWN/SETPERM setattr、LINK link、
             * SEARCH search。统一试走最好: allow 直通不记
             * FINDING, would-deny 记 FINDING granted=1,
             * 只放行结果不变 (含 key 不存在既有 return 0
             * 面, 以空标自域评估登记, 不伪造客体)。key 类
             * 不在现行策略类表, class-absent 为预期, 补类
             * 属策略线, 未冒充直通。 */
            const char *perm = a0 == 4 || a0 == 5 ? "setattr"
                : a0 == 8 ? "link" : a0 == 10 ? "search" : "write";
            const char *comm = a0 == 2 ? "keyctl_update"
                : a0 == 4 ? "keyctl_chown"
                : a0 == 5 ? "keyctl_setperm"
                : a0 == 7 ? "keyctl_clear"
                : a0 == 8 ? "keyctl_link"
                : a0 == 9 ? "keyctl_unlink" : "keyctl_search";
            const char *kp[1] = { perm };
            const char *lab = "";
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    lab = s->keys[i].se_label; break;
                }
            uk_secore_obj_hook(k, lab, "key", kp, 1, comm);
            return 0; }
        case 6: { /* DESCRIBE */
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    static const char *kp[] = { "view" };
                    char buf[160];
                    uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                       kp, 1, "keyctl_describe");
                    int n = snprintf(buf, sizeof(buf), "%s;0;0;3f010000;%s",
                                     s->keys[i].type, s->keys[i].desc);
                    if (a3 < (uint32_t)n + 1) return n + 1;
                    return vm_write(k, a2, (const uint8_t *)buf,
                                    (uint32_t)n + 1)
                           ? -UK_EFAULT : n + 1;
                }
            return -UK_ENOENT; }
        case 16: { /* GET_SECURITY: key 标签 (本体 phase3 keycreate) */
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    static const char *kp[] = { "view" };
                    const char *lab;
                    uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                       kp, 1, "keyctl_get_security");
                    lab = s->keys[i].se_label[0]
                        ? s->keys[i].se_label
                        : "u:object_r:unlabeled:s0";
                    uint32_t ll = (uint32_t)strlen(lab) + 1;
                    if (a3 < ll) return (int32_t)ll;
                    return vm_write(k, a2, (const uint8_t *)lab, ll)
                           ? -UK_EFAULT : (int32_t)ll;
                }
            return -UK_ENOENT; }
        case 11: { /* READ */
            for (i = 0; i < UK_NKEYS; i++)
                if (s->keys[i].used && s->keys[i].id == (int32_t)a1) {
                    static const char *kp[] = { "read" };
                    if (s->keys[i].revoked) return -UKX_EKEYREVOKED;
                    uk_secore_obj_hook(k, s->keys[i].se_label, "key",
                                       kp, 1, "keyctl_read");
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
            uk_cap_hook(k, "sys_admin", "swapon"); /* phase13 */
            return 0;
        }
        if (!s->swap_active || strcmp(s->swap_path, path))
            return -UK_EINVAL;
        s->swap_active = 0;
        uk_cap_hook(k, "sys_admin", "swapoff"); /* phase13 */
        return 0; }
    case 228: case 229: case 284: { /* mlock/munlock/mlock2 */
        int i;
        if (a1 > UK_MEM) return -UK_EINVAL;
        if (!a0 && a1) return -UK_ENOMEM; /* BV1: NULL 区未映射 */
        if (a0 > UK_MEM || a1 > UK_MEM - a0) return -UK_ENOMEM;
        if (nr == 284 && (a2 & ~1u)) return -UK_EINVAL;
        /* intercept phase25: mlock/mlock2 此前零决策点;
         * 真内核超 RLIMIT_MEMLOCK 需 CAP_IPC_LOCK ->
         * capability:ipc_lock (模型无 rlimit 面, 成功面
         * 统一登记); munlock 释放面不决策。统一试走
         * 最好只放行, 结果不变。 */
        if (nr != 229)
            uk_cap_hook(k, "ipc_lock",
                        nr == 284 ? "mlock2" : "mlock");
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
        /* intercept phase25: mlockall 同 mlock 面
         * capability:ipc_lock; munlockall 不决策。 */
        if (nr == 230) uk_cap_hook(k, "ipc_lock", "mlockall");
        s->mlockall_flags = nr == 230 ? (int)a0 : 0;
        return 0;
    case 232: { /* mincore(addr, len, vec): 常驻页回 1 */
        uint32_t pages = (a1 + 4095) / 4096;
        if (!a1) return -UK_EINVAL;
        if (!a0 || a0 > UK_MEM || a1 > UK_MEM - a0)
            return -UK_ENOMEM; /* BV1 */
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
        /* intercept phase26: mbind MPOL_MF_MOVE_ALL 此前零
         * 决策; 真内核跨进程页迁移需 CAP_SYS_NICE ->
         * capability sys_nice。MOVE/set_mempolicy/home_node
         * 自身面不决策。 */
        if (nr == 235 && (a5 & 4u))
            uk_cap_hook(k, "sys_nice", "mbind");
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
        /* rootfs-boot phase12: pid 参数此前完全忽略、坏
         * pid 假成功; pid!=0 按调用者视图反查, 不存在
         * ESRCH (ns 内全局号不可达) */
        uk_proc *tq = a0 ? uk_pid_param_target(k, p, a0) : p;
        if (a0 && !tq) return -UK_ESRCH;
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
        /* intercept phase25: 跨进程 pid 此前零决策点;
         * 真内核他进程 migrate/move 需 CAP_SYS_NICE ->
         * capability:sys_nice; pid=0/自身不决策。校验
         * 全过生效前评估, 统一试走最好只放行不变。 */
        if (tq->pid != p->pid)
            uk_cap_hook(k, "sys_nice",
                        nr == 239 ? "move_pages" : "migrate_pages");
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
        /* rootfs-boot phase12: pid 参数此前完全忽略;
         * -1 cpu-wide、0 自身, 其余按调用者视图反查 */
        uk_proc *tq = (a1 != 0xffffffffu && a1)
                          ? uk_pid_param_target(k, p, a1) : NULL;
        if (a1 != 0xffffffffu && a1 && !tq)
            return -UK_ESRCH;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NPERF; i++) if (!s->perf[i].used) break;
        if (i == UK_NPERF) return -UK_ENOSPC;
        /* intercept phase25: pid>0 目标进程面此前零决策
         * (只有 capability:perfmon); 真内核 ptrace_may_
         * access -> process:ptrace 评估目标上下文。
         * pid=0/-1 无目标面不决策。统一试走最好只放行。 */
        if (tq) uk_secore_proc_hook(k, tq, "ptrace",
                                    "perf_event_open");
        uk_cap_hook(k, "perfmon", "perf_event_open"); /* phase14 */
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
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NFAN; i++) if (!s->fan[i].used) break;
        if (i == UK_NFAN) return -UK_ENOSPC;
        uk_cap_hook(k, "sys_admin", "fanotify_init"); /* phase14 */
        { int m; for (m = 0; m < UK_NMARK; m++)
              ukx_child_free(&s->fan[i].mark[m].child, &s->fan[i].mark[m].child_cap); }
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
        /* rootfs-boot phase22: mark flags 校验此前缺失
         * (未知位/ADD|REMOVE 同设静默接受)。已知位
         * ADD1 REMOVE2 DONT_FOLLOW4 ONLYDIR8 MOUNT10
         * IGNORED20 SURV40 FLUSH80 FILESYSTEM100
         * EVICTABLE200 IGNORE400 (phase23 真建模)。 */
        if (a1 & ~0x7ffu) return -UK_EINVAL;
        if ((a1 & 3u) == 3u) return -UK_EINVAL;
        /* phase23: IGNORE 与 IGNORED_MASK 互斥 (头文件口径) */
        if ((a1 & 0x420u) == 0x420u) return -UK_EINVAL;
        if (a1 & 0x80u) { /* FAN_MARK_FLUSH */
            for (m = 0; m < UK_NMARK; m++) {
                s->fan[idx].mark[m].used = 0;
                s->fan[idx].mark[m].nchild = 0;
                ukx_child_free(&s->fan[idx].mark[m].child, &s->fan[idx].mark[m].child_cap);
            }
            return 0;
        }
        /* permission 事件 (ACCESS_PERM0x20000 OPEN_PERM0x10000
         * OPEN_EXEC_PERM0x40000) 未建模: 确定 EINVAL 不假装拦截 */
        if (mask & 0x70000ull) return -UK_EINVAL;
        /* phase23: 放行 FAN_ONDIR/FAN_EVENT_ON_CHILD 位
         * (此前校验拒, IGNORE 语义无从表达);
         * phase24: 放行 FAN_ATTRIB 位 (0x4, 此前扫描面
         * 已生成却被校验拒订阅)。 */
        if (mask & ~0x4800ffffull) return -UK_EINVAL;
        e = ukx_path(k, a3, a4, mpath, sizeof(mpath));
        if (e) return e;
        fi = uk_file_find(k, mpath);
        if (fi < 0 && !uk_persist_lower_exists(k, mpath) &&
            !ukx_path_is_dir(k, mpath))
            return -UK_ENOENT;
        if ((a1 & 8u) && !ukx_path_is_dir(k, mpath))
            return -UK_ENOTDIR; /* FAN_MARK_ONLYDIR phase22 */
        for (m = 0; m < UK_NMARK; m++)
            if (s->fan[idx].mark[m].used &&
                !strcmp(s->fan[idx].mark[m].path, mpath)) break;
        /* rootfs-boot phase23: FAN_MARK_IGNORE 校验 (man
         * 口径, 沙箱 EPERM 不可实测)。用过 IGNORE 的 mark
         * 再用 IGNORED_MASK 回 EEXIST 不可降级; surviving
         * ignore 无 SURV 的 ADD 更新回 EEXIST; ADD ignore
         * 于 mount/filesystem 缺 SURV 回 EINVAL、目录
         * inode 缺 SURV 回 EISDIR; 非目录设 ONDIR/CHILD
         * 事件位回 ENOTDIR。校验全过才生效/评估。 */
        if (m < UK_NMARK && s->fan[idx].mark[m].ignored_new &&
            (a1 & 0x20u)) return -UK_EEXIST;
        if ((a1 & 0x401u) == 0x401u) { /* ADD|IGNORE */
            if (!(a1 & 0x40u)) {
                if (a1 & 0x110u) return -UK_EINVAL; /* MOUNT/FS */
                if (ukx_path_is_dir(k, mpath)) return -UK_EISDIR;
            }
            if (m < UK_NMARK && s->fan[idx].mark[m].ignored_new &&
                s->fan[idx].mark[m].ignored_surv && !(a1 & 0x40u))
                return -UK_EEXIST;
            if ((mask & 0x48000000ull) &&
                !ukx_path_is_dir(k, mpath)) return -UK_ENOTDIR;
        }
        if (a1 & 2) { /* FAN_MARK_REMOVE */
            if (m == UK_NMARK) return -UK_ENOENT;
            /* rootfs-boot phase21/23: IGNORED_MASK/IGNORE
             * 面只动 ignored_mask, 不动事件 mask。 */
            if (a1 & 0x420u)
                s->fan[idx].mark[m].ignored_mask &= ~mask;
            else s->fan[idx].mark[m].mask &= ~mask;
            if (a1 & 0x400u) s->fan[idx].mark[m].ignored_new = 1;
            if (a1 & 0x40u) /* REMOVE SURV 面 phase22 */
                s->fan[idx].mark[m].ignored_surv = 0;
            if (!s->fan[idx].mark[m].mask &&
                !s->fan[idx].mark[m].ignored_mask) {
                s->fan[idx].mark[m].used = 0;
                s->fan[idx].mark[m].nchild = 0;
                ukx_child_free(&s->fan[idx].mark[m].child, &s->fan[idx].mark[m].child_cap);
            }
            return 0;
        }
        if (!(a1 & 1)) return -UK_EINVAL; /* 须 FAN_MARK_ADD */
        /* intercept phase29: fanotify_mark 此前零决策
         * (init 的 capability sys_admin phase14 在位)。
         * 真内核 ADD 面 security_path_notify(path, mask,
         * obj_type): inode 评 file/dir:watch, MOUNT 评
         * file:watch_mount, FILESYSTEM 评 file:watch_sb
         * + filesystem:watch; 读事件 (FAN_ACCESS/
         * FAN_CLOSE_NOWRITE) 加 watch_reads。REMOVE/
         * FLUSH 真内核不经钩子维持不决策; permission
         * 事件 mask 本模型 EINVAL 未建模, watch_with_perm
         * 面登记待 permission 事件落地时同步接。校验
         * 全过生效前评估, 统一试走最好只放行。 */
        { char lab[128]; const char *wp[2]; int nw = 0;
          uk_secore_label_for_mpath(k, mpath, lab, sizeof(lab));
          if (a1 & 0x100u) { /* FAN_MARK_FILESYSTEM */
              const char *fw[1] = { "watch" };
              wp[nw++] = "watch_sb";
              if (mask & 0x11ull) wp[nw++] = "watch_reads";
              uk_secore_obj_hook(k, lab, "file", wp, nw,
                                 "fanotify_mark");
              uk_secore_obj_hook(k, "", "filesystem", fw, 1,
                                 "fanotify_mark");
          } else if (a1 & 0x10u) { /* FAN_MARK_MOUNT */
              wp[nw++] = "watch_mount";
              if (mask & 0x11ull) wp[nw++] = "watch_reads";
              uk_secore_obj_hook(k, lab, "file", wp, nw,
                                 "fanotify_mark");
          } else {
              wp[nw++] = "watch";
              if (mask & 0x11ull) wp[nw++] = "watch_reads";
              uk_secore_obj_hook(k, lab,
                  ukx_path_is_dir(k, mpath) ? "dir" : "file",
                  wp, nw, "fanotify_mark");
          } }
        if (m == UK_NMARK) {
            for (m = 0; m < UK_NMARK; m++)
                if (!s->fan[idx].mark[m].used) break;
            if (m == UK_NMARK) return -UK_ENOSPC;
            memset(&s->fan[idx].mark[m], 0,
                   sizeof(s->fan[idx].mark[m]));
            s->fan[idx].mark[m].used = 1;
            snprintf(s->fan[idx].mark[m].path,
                     sizeof(s->fan[idx].mark[m].path), "%s", mpath);
            s->fan[idx].mark[m].exists = fi >= 0;
            if (fi >= 0) {
                s->fan[idx].mark[m].len = k->files[fi].len;
                s->fan[idx].mark[m].mode = k->files[fi].mode;
                s->fan[idx].mark[m].uid = k->files[fi].uid;
                s->fan[idx].mark[m].gid = k->files[fi].gid;
                s->fan[idx].mark[m].mtime_ns = k->files[fi].mtime_ns;
                s->fan[idx].mark[m].xfp =
                    ukx_xattr_fp(k, mpath, fi); /* phase25 */
                s->fan[idx].mark[m].mod_gen =
                    k->files[fi].mod_gen; /* phase26 */
                s->fan[idx].mark[m].attr_gen =
                    k->files[fi].attr_gen;
            }
            s->fan[idx].mark[m].is_dir = ukx_path_is_dir(k, mpath);
            if (s->fan[idx].mark[m].is_dir)
                s->fan[idx].mark[m].nchild = ukx_collect_children(k,
                    mpath, &s->fan[idx].mark[m].child,
                    &s->fan[idx].mark[m].child_cap);
        }
        if (a1 & 0x420u) /* IGNORED_MASK / IGNORE phase23 */
            s->fan[idx].mark[m].ignored_mask |= mask;
        else s->fan[idx].mark[m].mask |= mask;
        if (a1 & 0x400u) s->fan[idx].mark[m].ignored_new = 1;
        if (a1 & 0x40u) /* FAN_MARK_IGNORED_SURV_MODIFY */
            s->fan[idx].mark[m].ignored_surv = 1;
        return 0; }
    case 264: { /* name_to_handle_at(dirfd,path,handle,mount_id,flags)
                 * Linux内核专线phase1: 此前未登记恒 ENOSYS。handle
                 * 为自造 fs 不透明编码 (type=1): "UKFH"+gen+pathlen+
                 * guest路径+FNV校验; memfs gen 使 unlink/重建后旧
                 * handle 在 open_by_handle_at 回 ESTALE (真语义)。
                 * flags 只认 AT_SYMLINK_FOLLOW(0x400)/AT_EMPTY_PATH
                 * (0x1000); 缓冲不足写所需 handle_bytes 回 EOVERFLOW
                 * (man 口径)。proc/dev 合成面无稳定 inode 登记 ENOENT。 */
        char raw[UK_PATH_CAP], guest[UK_PATH_CAP], cur[UK_PATH_CAP];
        uint8_t hdr[8]; uint32_t cap, need, plen, gen = 0, i, sum;
        int32_t fi;
        if (a4 & ~0x1400u) return -UK_EINVAL;
        if ((a4 & 0x1000u) && a0 < UK_NFD && k->fds[a0].used) {
            e = ukx_fd_path(k, a0, guest, sizeof(guest));
            if (e) return e;
        } else {
            { int e_ = vm_str(k, a1, raw, sizeof(raw)); if (e_) return e_; }
            e = uk_resolve_path(k, a0, raw, guest, sizeof(guest));
            if (e) return e;
        }
        uk_memfs_path(k, guest, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (fi >= 0 && (k->files[fi].mode & 0170000u) == 0120000u &&
            (a4 & 0x400u)) {
            int32_t fr = uk_memfs_follow(k, guest, cur, sizeof(cur));
            if (fr == -2) return -UK_ELOOP;
            if (fr == -3) return -UK_ENAMETOOLONG;
            if (fr == -4) return -UK_EACCES; /* guest phase11 */
            snprintf(guest, sizeof(guest), "%s", cur);
            uk_memfs_path(k, guest, mpath, sizeof(mpath));
            fi = fr;
        }
        if (fi >= 0) gen = k->files[fi].gen;
        else if (uk_persist_whiteouted(k, mpath) ||
                 (!uk_persist_lower_exists(k, mpath) &&
                  !ukx_path_is_dir(k, mpath) && strcmp(guest, "/")))
            return -UK_ENOENT;
        /* intercept phase28: name_to_handle_at 此前零决策。
         * 真内核无专用 LSM 钩子, 决策在路径 lookup 面:
         * 父目录 dir:search (inode_permission MAY_EXEC) +
         * 目标 inode 身份暴露近似 file:getattr (同 stat/
         * faccessat 面口径, 登记近似不冒充专用钩子)。
         * 存在性校验全过后、handle 缓冲 EOVERFLOW 前评估
         * (lookup 已发生); ENOENT/EINVAL 不决策。统一试
         * 走最好只放行, 结果不变。open_by_handle_at 复核:
         * capability dac_read_search (phase17) + 内层
         * openat file:open/read/write+dir:search 已覆盖
         * 真内核 CAP+DAC+security_file_open 面, 无
         * filesystem 类专用钩子, 不重复虚构。 */
        { char lab[128];
          const char *sp[1] = { "search" };
          const char *gp[1] = { "getattr" };
          uk_secore_label_for_mpath(k, "/", lab, sizeof(lab));
          uk_secore_obj_hook(k, lab, "dir", sp, 1,
                             "name_to_handle_at");
          uk_secore_label_for_mpath(k, mpath, lab, sizeof(lab));
          uk_secore_obj_hook(k, lab, "file", gp, 1,
                             "name_to_handle_at"); }
        if (ukx_gread(k, a2, hdr, 8)) return -UK_EFAULT;
        memcpy(&cap, hdr, 4);
        plen = (uint32_t)strlen(guest);
        need = 16u + plen;
        { uint32_t one = 1;
          if (a3 && ukx_gwrite(k, a3, &one, 4)) return -UK_EFAULT; }
        if (cap < need) {
            if (ukx_gwrite(k, a2, &need, 4)) return -UK_EFAULT;
            return -UK_EOVERFLOW;
        }
        { uint8_t buf[16 + UK_PATH_CAP]; uint32_t type = 1;
          memcpy(buf, "UKFH", 4);
          memcpy(buf + 4, &gen, 4);
          memcpy(buf + 8, &plen, 4);
          memcpy(buf + 12, guest, plen);
          sum = 2166136261u;
          for (i = 0; i < 12u + plen; i++) {
              sum ^= buf[i]; sum *= 16777619u;
          }
          memcpy(buf + 12 + plen, &sum, 4);
          if (ukx_gwrite(k, a2, &need, 4) ||
              ukx_gwrite(k, a2 + 4, &type, 4) ||
              ukx_gwrite(k, a2 + 8, buf, need))
              return -UK_EFAULT; }
        return 0; }
    case 265: { /* open_by_handle_at(mount_fd,handle,flags)
                 * 需 CAP_DAC_READ_SEARCH (guest root/cap bit2), 否则
                 * EPERM (man 口径, DAC 面非 SELinux 拒绝)。handle
                 * 校验失败 EINVAL, 目标已删/重建 ESTALE。打开走
                 * 合成 openat 全路径 (权限/标签/whiteout 同源)。 */
        uint8_t hdr[8], buf[16 + UK_PATH_CAP];
        uint32_t bytes, type, gen, plen, i, sum, stored;
        char guest[UK_PATH_CAP]; int32_t fi, r;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        if (!uk_has_cap(p, 2)) /* guest phase25 CAP_DAC_READ_SEARCH */
            return -UK_EPERM;
        if (ukx_gread(k, a1, hdr, 8)) return -UK_EFAULT;
        memcpy(&bytes, hdr, 4); memcpy(&type, hdr + 4, 4);
        if (type != 1 || bytes < 17 || bytes > 16u + UK_PATH_CAP - 1)
            return -UK_EINVAL;
        if (ukx_gread(k, a1 + 8, buf, bytes)) return -UK_EFAULT;
        if (memcmp(buf, "UKFH", 4)) return -UK_EINVAL;
        memcpy(&gen, buf + 4, 4); memcpy(&plen, buf + 8, 4);
        if (!plen || plen >= UK_PATH_CAP || bytes != 16u + plen)
            return -UK_EINVAL;
        sum = 2166136261u;
        for (i = 0; i < 12u + plen; i++) {
            sum ^= buf[i]; sum *= 16777619u;
        }
        memcpy(&stored, buf + 12 + plen, 4);
        if (sum != stored) return -UK_EINVAL;
        memcpy(guest, buf + 12, plen); guest[plen] = 0;
        if (guest[0] != '/' || strlen(guest) != plen)
            return -UK_EINVAL;
        uk_memfs_path(k, guest, mpath, sizeof(mpath));
        fi = uk_file_find(k, mpath);
        if (gen && (fi < 0 || k->files[fi].gen != gen))
            return -UKX_ESTALE;
        uk_cap_hook(k, "dac_read_search", "open_by_handle_at"); /* intercept phase17 */
        snprintf(k->oa2_override, sizeof(k->oa2_override), "%s", guest);
        k->oa2_override_valid = 1;
        r = ukx_inner(k, 56, (uint32_t)-100, 0, a2, 0, 0, 0);
        k->oa2_override_valid = 0;
        return r == -UK_ENOENT ? -UKX_ESTALE : r; }
    case 268: { /* setns(fd, nstype): linux_kernel phase26
         * 真面。坏 fd EBADF, 非 ns fd/类型不符 EINVAL, 同
         * 身份成功, 异身份须 CAP_SYS_ADMIN (目标 userns
         * 口径近似为当前 effective, 登记) 否则 EPERM。
         * pid/time 只动 for_children 身份 (自身不变);
         * user 切换只动身份/in_userns, 凭据不变登记;
         * mnt 切换只动身份, 挂载表隔离未建登记。
         * intercept phase34: 成功面评 capability:sys_admin,
         * 统一试走最好只放行, 结果不变。 */
        uk_fd *f;
        int idx, fc;
        uint32_t target;
        if (a0 >= UK_NFD || !k->fds[a0].used) return -UK_EBADF;
        f = &k->fds[a0];
        if (f->kind != UK_FD_NS) return -UK_EINVAL;
        idx = f->obj & 7; fc = f->dev;
        if (a1 && a1 != uk_ns_clone_flags[idx]) return -UK_EINVAL;
        target = f->file;
        if (idx == 3 || idx == 7) {
            uint32_t cur = uk_ns_ino_of(p, idx, 1);
            if (target != cur && !uk_has_cap(p, 21))
                return -UK_EPERM;
            uk_cap_hook(k, "sys_admin", "setns");
            if (idx == 3) {
                p->ns_ino_pid_child =
                    target == uk_ns_ino_of(p, 3, 0) ? 0 : target;
                if (target != uk_ns_ino_of(p, 3, 0) &&
                    !p->pending_pidns_next)
                    p->pending_pidns_next = 1;
            }
            /* time_for_children 身份存储未建, 同身份/异身份
             * 均只登记成功面 (登记) */
            (void)fc;
            return 0;
        }
        if (target != uk_ns_ino_of(p, idx, 0) &&
            !uk_has_cap(p, 21))
            return -UK_EPERM;
        uk_cap_hook(k, "sys_admin", "setns");
        p->ns_ino[idx] =
            target == uk_ns_initial_ino(idx) ? 0 : target;
        if (idx == 4)
            p->in_userns = target != uk_ns_initial_ino(4);
        return 0; }
    case 270: case 271: { /* process_vm_readv/writev
        intercept-coverage phase11: 跨进程内存读写此前无
        任何决策点; 真内核 ptrace_may_access ->
        process:ptrace 评估目标上下文。统一试全部走
        最好: allow 记录直通不记 FINDING, would-deny
        模拟档记 FINDING granted=1, 只放行结果不变。 */
        /* rootfs-boot phase12: pid 按调用者视图反查 */
        uk_proc *q = uk_pid_param_target(k, p, a0);
        uint8_t *remote;
        uint32_t i, j, total = 0;
        uint64_t liov[16][2], riov[16][2];
        if (!q) return -UK_ESRCH;
        uk_secore_proc_hook(k, q, "ptrace",
                            nr == 270 ? "process_vm_readv"
                                      : "process_vm_writev");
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
    case 272: { /* kcmp(pid1, pid2, type, idx1, idx2)
        intercept-coverage phase11: 真内核对两目标均
        ptrace_may_access; 同 pid 只决策一次。
        rootfs-boot phase12: 两 pid 按调用者视图反查,
        比较按解析后进程 (ns_pid 与同进程 ns_tid 同体)。 */
        uk_proc *q1 = uk_pid_param_target(k, p, a0);
        uk_proc *q2 = uk_pid_param_target(k, p, a1);
        if (!q1 || !q2) return -UK_ESRCH;
        uk_secore_proc_hook(k, q1, "ptrace", "kcmp");
        if (q2->pid != q1->pid)
            uk_secore_proc_hook(k, q2, "ptrace", "kcmp");
        switch (a2) {
        case 0: { /* KCMP_FILE */
            uk_fd *f1, *f2;
            if (a3 >= UK_NFD || a4 >= UK_NFD) return -UK_EBADF;
            f1 = q1->pid == p->pid ? &k->fds[a3] : &q1->fds[a3];
            f2 = q2->pid == p->pid ? &k->fds[a4] : &q2->fds[a4];
            if (!f1->used || !f2->used) return -UK_EBADF;
            if (f1->kind == f2->kind && f1->file == f2->file &&
                f1->obj == f2->obj) return 0;
            return f1->file < f2->file ? 1 : 2; }
        case 1: return q1->pid == q2->pid ? 0 : 1; /* KCMP_VM */
        case 2: case 3: case 4: case 5: case 6:
            return q1->pid == q2->pid ? 0 : 1;
        default: return -UK_EINVAL;
        } }
    case 277: { /* seccomp(op, flags, args): guest filter 真强制
                   * (评估在 uk_sys_inner 入口 uk_extra_seccomp_check) */
        int slot = -1, i2;
        /* CVE phase17 逐线程槽: STRICT 与无 TSYNC filter 只进
         * 装者 tid 槽; TSYNC filter 进组槽 tid=0 全线程适用
         * (含既存兄弟, 同 Linux; CVE phase18 TSYNC 部分
         * 同步失败回分歧 tid / TSYNC_ESRCH 回 -ESRCH,
         * 原子不装)。guest 自限, 只放行不变。 */
        uint32_t want_tid = (a0 == 1 && (a1 & 0x1u)) ? 0
            : (uk_tls_tid ? uk_tls_tid : p->pid);
        for (i2 = 0; i2 < UK_NSECCOMP_PX; i2++)
            if (s->seccomp_px[i2].used &&
                s->seccomp_px[i2].pid == p->pid &&
                s->seccomp_px[i2].tid == want_tid) slot = i2;
        if (slot < 0 && (a0 == 0 || a0 == 1)) {
            for (i2 = 0; i2 < UK_NSECCOMP_PX; i2++)
                if (!s->seccomp_px[i2].used) break;
            if (i2 == UK_NSECCOMP_PX) return -UK_ENOSPC;
            slot = i2;
            memset(&s->seccomp_px[slot], 0, sizeof(s->seccomp_px[slot]));
            s->seccomp_px[slot].used = 1;
            s->seccomp_px[slot].pid = p->pid;
            s->seccomp_px[slot].tid = want_tid;
        }
        switch (a0) {
        case 0: /* SECCOMP_SET_MODE_STRICT */
            if (a1 || a2) return -UK_EINVAL;
            /* intercept phase24: seccomp 自我限制安装面此前
             * 零决策点 (phase23 候选 5 特权成功面盘点)。
             * 真内核 SELinux 无 seccomp 专用钩子, 本面为
             * 拦截覆盖模型登记点: 进程安全状态写评
             * process:setattr 自域 (同 prctl no_new_privs
             * phase21 口径), 不冒充真钩子。统一试走最好
             * 只放行, 结果不变; GET 面只读不决策。 */
            uk_secore_proc_hook(k, p, "setattr",
                                "seccomp_set_mode_strict");
            s->seccomp_px[slot].strict = 1;
            s->seccomp_strict = 1;
            return 0;
        case 1: { /* SECCOMP_SET_MODE_FILTER: sock_fprog{len u16,pad,ptr} */
            uint8_t v[16]; uint16_t flen; uint64_t fptr;
            uint8_t *copy;
            if (a1 & ~0x3fu) return -UK_EINVAL;
            if (a1 & 0x8u) return -UK_EINVAL; /* NEW_LISTENER 未建模 */
            /* CVE phase16: flags 组合校验 (真内核 seccomp(2)):
             * TSYNC_ESRCH(16) 无 TSYNC(1) 无意义 EINVAL;
             * WAIT_KILLABLE_RECV(32) 须 NEW_LISTENER, 本面未
             * 建模同 EINVAL。旧面掩码内任意组合假接受。
             * CVE phase17 起 TSYNC 进组槽、无 TSYNC 只限装者
             * tid 槽 (phase16 过限偏差已销)。guest 自限面,
             * 只放行不变。 */
            if ((a1 & 0x10u) && !(a1 & 0x1u)) return -UK_EINVAL;
            if (a1 & 0x20u) return -UK_EINVAL;
            if (!p->no_new_privs && !uk_has_cap(p, 21))
                return -UK_EACCES; /* guest phase25 CAP_SYS_ADMIN */
            if (uk_mem_check(k, a2, 16, 1)) return -UK_EFAULT;
            memcpy(v, k->mem + a2, 16);
            memcpy(&flen, v, 2);
            memcpy(&fptr, v + 8, 8);
            if (!flen || flen > 4096 || fptr > UK_MEM ||
                uk_mem_check(k, (uint32_t)fptr, flen * 8u, 1))
                return -UK_EINVAL;
            if (ukx_seccomp_validate(k->mem + fptr, flen))
                return -UK_EINVAL;
            /* CVE phase18: 校验全过后 TSYNC 同步判定 (无效
             * filter EINVAL 先于同步失败, 宿主实测); 分歧
             * 原子失败不装, 回 tid 或 -ESRCH。 */
            if (a1 & 0x1u) {
                uint32_t div = ukx_seccomp_tsync_divergent(
                    s, p->pid,
                    uk_tls_tid ? uk_tls_tid : p->pid);
                if (div)
                    return (a1 & 0x10u) ? -UK_ESRCH : (int32_t)div;
            }
            if (s->seccomp_px[slot].nfilt >= UK_NFILT) return -UK_ENOSPC;
            /* intercept phase24: filter 安装同 strict 面,
             * 校验全过生效前评 process:setattr 自域。 */
            uk_secore_proc_hook(k, p, "setattr",
                                "seccomp_set_mode_filter");
            copy = (uint8_t *)xmalloc(flen * 8u);
            memcpy(copy, k->mem + fptr, flen * 8u);
            s->seccomp_px[slot].filt[s->seccomp_px[slot].nfilt].len =
                flen;
            s->seccomp_px[slot].filt[s->seccomp_px[slot].nfilt].insns =
                copy;
            s->seccomp_px[slot].filt[s->seccomp_px[slot].nfilt].id =
                ++s->seccomp_filt_seq; /* phase18 安装身份 */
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
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase11 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        snprintf(mpath2, sizeof(mpath2), "/.uk-tmpfile-memfd-%u-%s",
                 memfd_ctr++, name);
        fi = uk_file_new(k, mpath2, uk_label_for_path(k->pol, "/dev/shm"));
        if (fi < 0) return -UK_ENOSPC;
        k->files[fi].mode = 0100600u;
        fd = uk_alloc_fd(k);
        if (fd < 0) { k->files[fi].used = 0; return -UK_EMFILE; }
        memset(&k->fds[fd], 0, sizeof(uk_fd));
        k->fds[fd].used = 1; k->fds[fd].kind = UK_FD_FILE;
        k->fds[fd].file = (uint32_t)fi;
        k->fds[fd].flags = 2 | (nr == 279 && (a1 & 1) ? 0x80000u : 0);
        k->fds[fd].ofd = uk_ofd_new(k, (uint32_t)fi); /* phase11 计数 */
        if (k->fds[fd].ofd < 0) {
            k->fds[fd].used = 0; k->files[fi].used = 0;
            return -UK_ENFILE;
        }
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
            for (i = 0; i < UK_NBPFPIN; i++)
                if (s->bpfpin[i].used &&
                    !strcmp(s->bpfpin[i].path, path))
                    return -UK_EEXIST;
            for (i = 0; i < UK_NBPFPIN; i++) if (!s->bpfpin[i].used) break;
            if (i == UK_NBPFPIN) return -UK_ENOSPC;
            uk_cap_hook(k, "bpf", "bpf_obj_pin"); /* phase14 */
            s->bpfpin[i].used = 1;
            snprintf(s->bpfpin[i].path, sizeof(s->bpfpin[i].path),
                     "%s", path);
            s->bpfpin[i].is_prog = k->fds[bfd].obj >= UK_NBPFMAP;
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
            for (i = 0; i < UK_NBPFPIN; i++)
                if (s->bpfpin[i].used &&
                    !strcmp(s->bpfpin[i].path, path)) {
                    uk_cap_hook(k, "bpf", "bpf_obj_get"); /* phase16 */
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
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NUFFD; i++) if (!s->uffd[i].used) break;
        if (i == UK_NUFFD) return -UK_ENOSPC;
        /* intercept phase23: userfaultfd 创建面此前零决策
         * (ioctl 面 phase8 已分级)。校验全过、生效前评估:
         * 缺页拦截通道创建评 file:read+write (目标同
         * phase8 /dev/uk_extra 标签); 无 UFFD_USER_MODE_ONLY
         * (bit0) 的内核区间形真内核须 CAP_SYS_PTRACE
         * (或 unprivileged sysctl), 另评 capability:
         * sys_ptrace。统一试走最好只放行, 结果不变;
         * EINVAL/ENFILE/EMFILE/ENOSPC 不决策。 */
        { static const char *rw[] = {"read", "write"};
          (void)uk_hook_named_path(k, k->curctx, "/dev/uk_extra",
                                   "file", rw, 2,
                                   "userfaultfd_create"); }
        if (!(a0 & 1u))
            uk_cap_hook(k, "sys_ptrace", "userfaultfd_kernel");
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
        for (i = 0; i < UK_NAIO; i++) if (!s->aio[i].used) break;
        if (i == UK_NAIO) return -UK_ENOSPC;
        memset(&s->aio[i], 0, sizeof(s->aio[i]));
        s->aio[i].used = 1;
        { uint8_t v[8]; ukx_put64(v, 0, (uint64_t)(i + 1));
          if (vm_write(k, a1, v, 8)) return -UK_EFAULT; }
        return 0; }
    case 1: { /* io_destroy(ctx) */
        int idx = (int)a0 - 1;
        if (idx < 0 || idx >= UK_NAIO || !s->aio[idx].used)
            return -UK_EINVAL;
        s->aio[idx].used = 0;
        return 0; }
    case 2: { /* io_submit(ctx, nr, iocbpp): 同步完成入队 */
        int idx = (int)a0 - 1; uint32_t i;
        if (idx < 0 || idx >= UK_NAIO || !s->aio[idx].used)
            return -UK_EINVAL;
        for (i = 0; i < a1; i++) {
            uint64_t iocb_addr; uint8_t v[64]; int64_t res;
            uint16_t opcode; uint32_t fd;
            /* 完成队列满: 部分提交回已提交数, 零提交 -EAGAIN;
             * 未提交 iocb 不执行 (旧: 执行后完成静默丢弃假报全量) */
            if (s->aio[idx].qlen >= UK_NAIOQ) break;
            if (uk_mem_check(k, a2 + i * 8, 8, 1)) {
                if (!i) return -UK_EFAULT;
                break;
            }
            memcpy(&iocb_addr, k->mem + a2 + i * 8, 8);
            if (iocb_addr > UK_MEM || uk_mem_check(k, (uint32_t)iocb_addr, 64, 1)) {
                if (!i) return -UK_EFAULT;
                break;
            }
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
            { int pos = (s->aio[idx].qhead + s->aio[idx].qlen) %
                        UK_NAIOQ;
              s->aio[idx].q[pos].data = ukx_get64(v, 0);
              s->aio[idx].q[pos].obj = iocb_addr;
              s->aio[idx].q[pos].res = res;
              s->aio[idx].q[pos].res2 = 0;
              s->aio[idx].qlen++; }
        }
        uk_service_waiters(k);
        if (!i && a1) return -UK_EAGAIN;
        return (int32_t)i; }
    case 3: /* io_cancel(ctx, iocb, result): 同步完成无可取消 */
        return -UK_EINVAL;
    case 4: case 292: case 416: { /* io_getevents/io_pgetevents:
        * min_nr 未满真阻塞 (kind10 waiter/重放; timeout 到回已集数) */
        int idx = (int)a0 - 1; int32_t r;
        if (idx < 0 || idx >= UK_NAIO || !s->aio[idx].used)
            return -UK_EINVAL;
        if (uk_aio_final_collect) { /* 超时末轮: 回已集数 (<min_nr) */
            uk_aio_final_collect = 0;
            return ukx_aio_collect(k, idx, 0, a2, a3, k->mem, 1, NULL);
        }
        r = ukx_aio_collect(k, idx, a1, a2, a3, k->mem, 1, NULL);
        if (r != -UK_EAGAIN) return r;
        if (!a1) return 0;
        /* phase72: 登记阻塞前预查 events 写面 (队列上限
         * UK_NAIOQ 条), waiter 完成面靠此预查。 */
        if (uk_mem_check(k, a3,
                         (a2 > UK_NAIOQ ? UK_NAIOQ : a2) * 32u, 2))
            return -UK_EFAULT;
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
                return ukx_aio_collect(k, idx, 0, a2, a3, k->mem, 1, NULL);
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
        int i; uk_proc *q;
        if (a1 & ~1u) return -UK_EINVAL;
        /* rootfs-boot phase12: pid 按调用者视图反查, 存
         * 全局 pid 使 send_signal/getfd/process_madvise/
         * mrelease 后续面内部匹配不变 */
        q = uk_pid_param_target(k, p, a0);
        if (!q) return -UK_ESRCH;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NPIDFD; i++) if (!s->pidfds[i].used) break;
        if (i == UK_NPIDFD) return -UK_ENOSPC;
        s->pidfds[i].used = 1; s->pidfds[i].ref = 1;
        s->pidfds[i].pid = q->pid;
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
        /* intercept phase21: pidfd_send_signal 此前无
         * process:signal 决策, 同 sigqueue 口径接线;
         * 校验失败 (EBADF/ESRCH/EINVAL/EFAULT) 不决策。 */
        uk_secore_proc_hook(k, q, "signal", "pidfd_send_signal");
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
        /* intercept-coverage phase11: 真内核
         * ptrace_may_access(process:ptrace) 后才复制 fd。 */
        uk_secore_proc_hook(k, q, "ptrace", "pidfd_getfd");
        fd = uk_alloc_fd(k);
        if (fd < 0) return -UK_EMFILE;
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
        /* intercept-coverage phase11: 跨进程回收面决策。 */
        uk_secore_proc_hook(k, q, "ptrace",
                            "process_mrelease");
        return 0; }
    /* ---- mount API 428-433, 442 ---- */
    case 430: { /* fsopen(fstype, flags) */
        static const char *known[] = {
            "ext4", "ext3", "ext2", "tmpfs", "proc", "sysfs",
            "devtmpfs", "overlay", "vfat", "exfat", "f2fs",
            "erofs", "ramfs", "devpts", "cgroup", "cgroup2",
            "bpf", "tracefs", "debugfs", "securityfs", "pstore",
            "configfs", "fusectl", "mqueue", "hugetlbfs", "autofs",
            "binfmt_misc", "efivarfs", "selinuxfs", "smbfs", "nfs",
            "xfs", "btrfs", "squashfs", "iso9660", "udf", NULL };
        char fstype[32]; int i, e_;
        if (a1 & ~1u) return -UK_EINVAL; /* 仅 FSOPEN_CLOEXEC (BT2) */
        e_ = vm_str(k, a0, fstype, sizeof(fstype));
        if (e_) return e_;
        for (i = 0; known[i]; i++)
            if (!strcmp(fstype, known[i])) break;
        if (!known[i]) return -UK_ENODEV; /* 未知文件系统 (BT2) */
        if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
        uk_cap_hook(k, "sys_admin", "fsopen"); /* intercept phase17 */
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NMOUNTAPI; i++) if (!s->mountapi[i].used) break;
        if (i == UK_NMOUNTAPI) return -UK_ENOSPC;
        memset(&s->mountapi[i], 0, sizeof(s->mountapi[i]));
        s->mountapi[i].used = 1; s->mountapi[i].ref = 1;
        s->mountapi[i].kind = 1;
        snprintf(s->mountapi[i].fstype,
                 sizeof(s->mountapi[i].fstype), "%s", fstype);
        return ukx_alloc_fd_kind(k, UK_FD_MOUNTAPI, i, 0); }
    case 431: { /* fsconfig(fd, cmd, key, value, aux) */
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MOUNTAPI) return -UK_EBADF;
        if (a1 > 7) return -UK_EINVAL;
        if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
        if (a1 == 0 && a2) { /* FSCONFIG_SET_STRING source */
            char key[32];
            if (!vm_str(k, a2, key, sizeof(key)) &&
                !strcmp(key, "source") && a3)
                (void)vm_str(k, a3,
                             s->mountapi[k->fds[a0].obj].source, 128);
        }
        if (a1 >= 6) {
            /* intercept phase30: fsconfig CREATE 此前只有
             * capability。真内核 get_tree ->
             * security_sb_mount -> filesystem:mount;
             * RECONFIGURE -> filesystem:remount。
             * 统一试走最好只放行, 结果不变。 */
            const char *fp[1] = { a1 == 6 ? "mount" : "remount" };
            uk_secore_obj_hook(k, "", "filesystem", fp, 1,
                               "fsconfig");
            uk_cap_hook(k, "sys_admin", "fsconfig"); /* intercept phase17 */
        }
        return 0; }
    case 432: { /* fsmount(fsfd, flags, attr_flags) */
        int i, src;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_MOUNTAPI) return -UK_EBADF;
        src = k->fds[a0].obj;
        if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
        /* intercept phase31: fsmount 此前只有 capability。
         * 真内核 fsmount 建 detached mount 走
         * security_sb_mount -> filesystem:mount。
         * 统一试走最好只放行, 结果不变。fsopen/fspick
         * 只建上下文无 sb 钩子, 不虚构决策点 (登记)。 */
        { static const char *mp[] = { "mount" };
          uk_secore_obj_hook(k, "", "filesystem", mp, 1,
                             "fsmount"); }
        uk_cap_hook(k, "sys_admin", "fsmount"); /* intercept phase17 */
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NMOUNTAPI; i++) if (!s->mountapi[i].used) break;
        if (i == UK_NMOUNTAPI) return -UK_ENOSPC;
        s->mountapi[i] = s->mountapi[src];
        s->mountapi[i].ref = 1; s->mountapi[i].kind = 2;
        s->mountapi[i].flags = a1;
        return ukx_alloc_fd_kind(k, UK_FD_MOUNTAPI, i, 0); }
    case 428: { /* open_tree(dirfd, path, flags) */
        int i;
        /* CLONE1|AT_SYMLINK_NOFOLLOW100|AT_NO_AUTOMOUNT800|
         * AT_EMPTY_PATH1000|OPEN_TREE_CLOEXEC 02000000 (BT2) */
        if (a2 & ~0x81911u) return -UK_EINVAL;
        if ((int32_t)a0 != -100 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
        if (e) return e;
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath) &&
            !uk_is_dir_guest(k, mpath)) return -UK_ENOENT;
        /* guest phase26: OPEN_TREE_CLONE 建 detached mount
         * 同 mount 口径; 非 clone 只打开路径不查。 */
        if ((a2 & 1u) && uk_mountapi_denied(p)) return -UK_EPERM;
        /* intercept phase31: open_tree 此前只有 capability。
         * OPEN_TREE_CLONE(1) 建 detached mount 真内核走
         * security_sb_mount -> filesystem:mount; 非 clone
         * 只打开路径, lookup 面 dir:search+file:getattr
         * (同 name_to_handle phase28 近似登记)。校验全过
         * 评估, 只放行结果不变。 */
        if (a2 & 1u) {
            static const char *mp[] = { "mount" };
            uk_secore_obj_hook(k, "", "filesystem", mp, 1,
                               "open_tree");
        } else {
            static const char *sp[] = { "search" };
            static const char *gp[] = { "getattr" };
            char lab[128];
            uk_secore_label_for_mpath(k, mpath, lab, sizeof(lab));
            uk_secore_obj_hook(k, lab, "dir", sp, 1, "open_tree");
            uk_secore_obj_hook(k, lab, "file", gp, 1, "open_tree");
        }
        uk_cap_hook(k, "sys_admin", "open_tree"); /* intercept phase17 */
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NMOUNTAPI; i++) if (!s->mountapi[i].used) break;
        if (i == UK_NMOUNTAPI) return -UK_ENOSPC;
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
            if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
            /* intercept phase30: move_mount 此前只有
             * capability。真内核 security_sb_mount ->
             * filesystem:mount + 目标 dir:mounton。
             * 校验全过评估, 只放行结果不变。 */
            { static const char *mp[] = { "mount" };
              static const char *mo[] = { "mounton" };
              char lab[128];
              uk_secore_obj_hook(k, "", "filesystem", mp, 1,
                                 "move_mount");
              uk_secore_label_for_mpath(k, target, lab,
                                        sizeof(lab));
              uk_secore_obj_hook(k, lab, "dir", mo, 1,
                                 "move_mount"); }
            uk_cap_hook(k, "sys_admin", "move_mount"); /* intercept phase17 */
            return 0;
        }
        /* BT2: 坏 dirfd 是 EBADF 非 ENOENT; flags 校验 */
        if (a4 & ~0x377u) return -UK_EINVAL; /* MOVE_MOUNT_* 已知位 */
        if ((int32_t)a0 != -100 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        if ((int32_t)a2 != -100 && (a2 >= UK_NFD || !k->fds[a2].used))
            return -UK_EBADF;
        e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
        if (e) return e;
        e = ukx_path(k, a2, a3, target, sizeof(target));
        if (e) return e;
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath) &&
            !uk_is_dir_guest(k, mpath)) return -UK_ENOENT;
        if (uk_file_find(k, target) < 0 &&
            !uk_persist_lower_exists(k, target) &&
            !uk_is_dir_guest(k, target)) return -UK_ENOENT;
        if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
        /* intercept phase30: 同 fsmount 形态 filesystem:
         * mount + dir:mounton, 只放行结果不变。 */
        { static const char *mp[] = { "mount" };
          static const char *mo[] = { "mounton" };
          char lab[128];
          uk_secore_obj_hook(k, "", "filesystem", mp, 1,
                             "move_mount");
          uk_secore_label_for_mpath(k, target, lab, sizeof(lab));
          uk_secore_obj_hook(k, lab, "dir", mo, 1, "move_mount"); }
        uk_cap_hook(k, "sys_admin", "move_mount"); /* intercept phase17 */
        return 0; }
    case 433: { /* fspick(dirfd, path, flags) */
        int i;
        if (a2 & ~0xfu) return -UK_EINVAL; /* CLOEXEC|NOFOLLOW|NO_AUTOMOUNT|EMPTY_PATH */
        if ((int32_t)a0 != -100 && (a0 >= UK_NFD || !k->fds[a0].used))
            return -UK_EBADF;
        e = ukx_path(k, a0, a1, mpath, sizeof(mpath));
        if (e) return e;
        if (uk_file_find(k, mpath) < 0 &&
            !uk_persist_lower_exists(k, mpath) &&
            !uk_is_dir_guest(k, mpath)) return -UK_ENOENT;
        if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
        uk_cap_hook(k, "sys_admin", "fspick"); /* intercept phase17 */
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NMOUNTAPI; i++) if (!s->mountapi[i].used) break;
        if (i == UK_NMOUNTAPI) return -UK_ENOSPC;
        memset(&s->mountapi[i], 0, sizeof(s->mountapi[i]));
        s->mountapi[i].used = 1; s->mountapi[i].ref = 1;
        s->mountapi[i].kind = 1;
        snprintf(s->mountapi[i].source,
                 sizeof(s->mountapi[i].source), "%s", mpath);
        return ukx_alloc_fd_kind(k, UK_FD_MOUNTAPI, i, 0); }
    case 442: /* mount_setattr: 属性登记接受 */
        if (a4 > 32) return -UK_EINVAL;
        if (uk_mountapi_denied(p)) return -UK_EPERM; /* guest phase26 */
        /* intercept phase31: mount_setattr 此前只有
         * capability。改挂载属性真内核经 mount_setattr
         * LSM 面, SELinux 侧近似 filesystem:remount
         * 登记不冒充真钩子名; relabel/idmap 面同此点。
         * 校验全过评估, 只放行结果不变。 */
        { static const char *rp[] = { "remount" };
          uk_secore_obj_hook(k, "", "filesystem", rp, 1,
                             "mount_setattr"); }
        uk_cap_hook(k, "sys_admin", "mount_setattr"); /* intercept phase17 */
        return 0;
    case 440: { /* process_madvise(pidfd, iov, vlen, advice, flags)
        intercept-coverage phase11: 真内核
        ptrace_may_access; 目标已亡时既有结果不变,
        仅存活目标记决策。 */
        uint32_t i; uint64_t total = 0; uint64_t snap[16][2];
        uk_proc *q;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_PIDFD) return -UK_EBADF;
        q = uk_proc_find(k, s->pidfds[k->fds[a0].obj].pid);
        if (q) uk_secore_proc_hook(k, q, "ptrace",
                                   "process_madvise");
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
        /* phase26: handled_net 已知 BIND_TCP|CONNECT_TCP,
         * scoped 已知 ABSTRACT_UNIX_SOCKET|SIGNAL, 未知位
         * EINVAL (Linux 口径, 不静默接受未强制面) */
        if (hnet & ~3ull) return -UK_EINVAL;
        if (scoped & ~3ull) return -UK_EINVAL;
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NLANDLOCK; i++) if (!s->landlock[i].used) break;
        if (i == UK_NLANDLOCK) return -UK_ENOSPC;
        /* intercept phase24: landlock 三面此前零决策点
         * (phase23 候选 5)。真内核 SELinux 无 landlock
         * 专用钩子 (landlock 为独立 LSM), 本面为拦截
         * 覆盖模型登记点不冒充真钩子: 规则集对象创建
         * 评 file:read+write (同 uffd 创建 phase23,
         * 目标 /dev/uk_extra 标签), add_rule 写对象评
         * file:write, restrict_self 进程安全状态写评
         * process:setattr 自域 (同 prctl phase21)。
         * 统一试走最好只放行, 结果不变; VERSION 查询
         * 只读、校验失败不决策。 */
        { static const char *rw[] = {"read", "write"};
          (void)uk_hook_named_path(k, k->curctx, "/dev/uk_extra",
                                   "file", rw, 2,
                                   "landlock_create_ruleset"); }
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
        if (idx < 0 || idx >= UK_NLANDLOCK || !s->landlock[idx].used)
            return -UK_EBADF;
        if (a3) return -UK_EINVAL;
        if (s->landlock[idx].nrules >= UK_NRULE) return -UK_ENOSPC;
        if (ukx_gread(k, a2, v, 16)) return -UK_EFAULT;
        if (a1 == 1) { /* PATH_BENEATH {allowed_access u64, parent_fd} */
            uint64_t acc; uint32_t pfd;
            memcpy(&acc, v, 8); memcpy(&pfd, v + 8, 4);
            if (!acc || (acc & ~s->landlock[idx].handled_fs))
                return -UK_EINVAL;
            if (pfd >= UK_NFD || !k->fds[pfd].used) return -UK_EBADF;
            { static const char *wp[] = {"write"};
              (void)uk_hook_named_path(k, k->curctx,
                                       "/dev/uk_extra", "file",
                                       wp, 1,
                                       "landlock_add_rule"); }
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
            { static const char *wp[] = {"write"};
              (void)uk_hook_named_path(k, k->curctx,
                                       "/dev/uk_extra", "file",
                                       wp, 1,
                                       "landlock_add_rule"); }
            s->landlock[idx].rule[s->landlock[idx].nrules].type = 2;
            s->landlock[idx].rule[s->landlock[idx].nrules].access = acc;
            s->landlock[idx].rule[s->landlock[idx].nrules].port =
                (uint32_t)port;
            s->landlock[idx].nrules++;
            return 0;
        }
        return -UK_EINVAL; }
    case 446: { /* landlock_restrict_self(ruleset_fd, flags):
         * 真强制层叠加 (openat 面 uk_landlock_open_check);
         * 须 no_new_privs 或 euid0 (Linux 门), 层上限 8 */
        int idx;
        if (a1) return -UK_EINVAL;
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_LANDLOCK) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (idx < 0 || idx >= UK_NLANDLOCK || !s->landlock[idx].used)
            return -UK_EBADF;
        if (!p->no_new_privs && !uk_has_cap(p, 21))
            return -UK_EPERM; /* guest phase25 CAP_SYS_ADMIN */
        if (p->nlandlock >= 8) return -UK_E2BIG;
        /* intercept phase24: restrict_self 安全状态写,
         * 校验全过生效前评 process:setattr 自域。 */
        uk_secore_proc_hook(k, p, "setattr",
                            "landlock_restrict_self");
        p->landlock_idx[p->nlandlock] = idx;
        /* phase30: 每次 restrict_self 新建域实例 (真内核口径) */
        p->landlock_dom[p->nlandlock] = ++s->landlock_next_dom;
        if (!p->landlock_dom[p->nlandlock])
            p->landlock_dom[p->nlandlock] = ++s->landlock_next_dom;
        p->nlandlock++;
        s->landlock[idx].ref++;
        return 0; }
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
            if (fi < 0) {
                if (uk_is_dir_guest(k, gpath)) return 0; /* BT2 合成目录 */
                return -UK_ENOENT;
            }
        }
        { uint32_t nm; /* guest phase5: DAC 属主/CAP_FOWNER 同 fchmodat */
          e = uk_chmod_check(k, fi, a2, &nm); if (e) return e;
          k->files[fi].mode = (k->files[fi].mode & 0170000u) | nm; }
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
        ukx_uring_hook(k, "io_uring_setup"); /* phase2 */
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
        if (uk_file_max_reached(k)) return -UK_ENFILE; /* phase12 */
        if (!uk_fd_room(k, 1)) return -UK_EMFILE; /* phase13 */
        for (i = 0; i < UK_NURING; i++) if (!s->uring[i].used) break;
        if (i == UK_NURING) return -UK_ENOSPC;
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
        ukx_uring_hook(k, "io_uring_register"); /* phase2 */
        ukx_uring_reg_hook(k, a1); /* intercept-coverage phase3 */
        if (a0 >= UK_NFD || !k->fds[a0].used ||
            k->fds[a0].kind != UK_FD_IOURING) return -UK_EBADF;
        idx = k->fds[a0].obj;
        if (idx < 0 || idx >= UK_NURING || !s->uring[idx].used)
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
        for (i = 0; i < UK_NMSEAL; i++) {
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
    case 262: case 263: case 264: case 265: case 266: case 268:
    case 270: case 271:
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
